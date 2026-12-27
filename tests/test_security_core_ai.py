"""Regression tests for SentriAI ai behavior."""

from security_core_support import (
    AIChatMessage,
    AIExplanationVersion,
    AIUsageEvent,
    Base,
    DastEndpointInventory,
    Finding,
    MemoryRateLimiter,
    Project,
    ScanRun,
    SessionLocal,
    Team,
    TeamMember,
    User,
    _ai_dast_context,
    _local_runtime_setup_answer,
    _reserve_gemini_request,
    app,
    approved_ai_preview,
    chat_prompt,
    create_engine,
    finding_evidence_pack,
    generate_gemini_text,
    generate_grounded_finding_analysis,
    generate_grounded_remediation,
    grounded_remediation_prompt,
    hash_password,
    json,
    migrate_schema,
    pytest,
    remediation_request_bundle,
    scanner_guidance,
    session_csrf,
    sessionmaker,
    text,
    time,
    validate_evidence_citations,
)


def test_project_assistant_returns_public_run_card_for_setup_question(monkeypatch):
    # Keep this check independent from the shared login limiter.
    monkeypatch.setattr("app.rate_limiter", MemoryRateLimiter())
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]

    monkeypatch.setattr("app.cached_repository_setup_run_card", lambda _url: "RUN CARD: npm.cmd run dev")
    page = client.get("/project/1/assistant")
    assert page.status_code == 200
    assert "Hướng dẫn tải và chạy dự án để quét" in page.get_data(as_text=True)

    monkeypatch.setattr("app.generate_gemini_text", lambda _prompt: pytest.fail("Run Card must bypass Gemini"))
    response = client.post(
        "/project/1/assistant/chat",
        json={"message": "Hãy hướng dẫn clone và chạy repository này"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    assert response.get_json()["answer"] == "RUN CARD: npm.cmd run dev"
    assert response.get_json()["source"] == "repository_run_card"


def test_project_ai_receives_only_non_secret_dast_context():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="AI DAST"), name="tenant", repo_url="unused",
                      dast_enabled=1, dast_profile="active", dast_scan_preset="fast",
                      dast_auth_enabled=1, dast_auth_mode="browser",
                      dast_target_url="http://localhost:3000",
                      dast_auth_username_enc="person@example.test",
                      dast_auth_password_enc="never-share-this")
    session.add(project); session.commit()
    code_run = ScanRun(project_id=project.id, scan_scope="code", status="completed",
                       code_coverage_json=json.dumps({"routes": {"items": [
                           {"method": "GET", "path": "/login", "file": "src/app/login/page.tsx", "mount_unknown": False},
                           {"method": "GET", "path": "/app", "file": "src/app/app/page.tsx", "mount_unknown": False},
                           {"method": "GET", "path": "/order/create/", "auth_required": True, "mount_unknown": False},
                       ]}}))
    session.add_all([
        code_run,
        DastEndpointInventory(
            project_id=project.id, repository_generation=project.repository_generation,
            origin_scope="target", target_key="http://localhost:3000", method="GET", path="/app",
            source_dast=1, observed_by_zap=1, seed_eligible=1,
        ),
        DastEndpointInventory(
            project_id=project.id, repository_generation=project.repository_generation,
            origin_scope="target", target_key="http://localhost:3000", method="POST", path="/orders",
            source_code=1,
        ),
        ScanRun(
            project_id=project.id, repository_generation=project.repository_generation,
            scan_scope="dast", status="failed", scan_profile="active",
            error_message="Authorization: private-token\\nTarget preflight failed",
        ),
    ])
    session.commit()

    context = _ai_dast_context(session, project)
    assert "Giới hạn riêng của bước Active cho lượt mới: Tiêu chuẩn · tối đa 4 phút" in context
    project.dast_profile = "baseline"
    assert "bước Active cho lượt mới" not in _ai_dast_context(session, project)
    project.dast_profile = "active"
    assert "/login" in context and "/app" in context
    assert "/order/create/" not in context
    assert "person@example.test" not in context and "never-share-this" not in context
    assert "Endpoint inventory DAST: 2 endpoint" in context
    assert "private-token" not in context
    prompt = chat_prompt(project, "", [], "Hướng dẫn DAST", context)
    assert "/login" in prompt and "Không cung cấp hoặc suy luận credential/token" in prompt
    assert "Đã xác minh" in prompt and "Bước tiếp theo" in prompt


def test_project_assistant_returns_local_manifest_commands_without_gemini():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Runtime guide"), name="runtime", repo_url="unused")
    session.add(project); session.commit()
    readiness = {
        "version": 1,
        "methods": [{
            "kind": "node", "label": "Node.js (npm)", "source": "package.json",
            "setup_command": "npm ci", "command": "npm run dev",
        }],
        "requirements": [],
        "runtime_candidates": [{"url": "http://localhost:3000", "source": "package.json · script dev"}],
    }
    session.add(ScanRun(project_id=project.id, repository_generation=project.repository_generation,
                        scan_scope="code", status="completed",
                        code_coverage_json=json.dumps({"runtime_readiness": readiness})))
    session.commit()

    answer = _local_runtime_setup_answer(session, project, "Cho mình lệnh chạy dự án")

    assert "```powershell\nnpm.cmd ci\n```" in answer
    assert "```powershell\nnpm.cmd run dev\n```" in answer
    assert "http://localhost:3000" in answer
    assert _local_runtime_setup_answer(session, project, "Finding này có ảnh hưởng gì?") is None


def test_gemini_quota_error_is_safe_and_not_retried(monkeypatch):
    from services.ai_policy import approved_provider_prompt
    class QuotaError(Exception):
        status_code = 429

    calls = []

    class Client:
        class models:
            @staticmethod
            def generate_content(**_kwargs):
                calls.append(True)
                raise QuotaError("429 quota: should never be shown to a user")

    monkeypatch.setattr("services.ai_service._gemini_client", lambda: Client())
    with approved_provider_prompt('password = "do-not-send"'):
        with pytest.raises(Exception) as raised:
            generate_gemini_text('password = "do-not-send"')
    assert len(calls) == 1
    assert "quota" in str(raised.value).lower()
    assert "do-not-send" not in str(raised.value)


def test_gemini_quota_is_shared_by_chat_finding_and_remediation(monkeypatch):
    """Only provider-bound requests consume the common hourly allowance."""
    monkeypatch.setattr("app.AI_HOURLY_REQUEST_LIMIT", 3)
    db = SessionLocal()
    user = db.query(User).filter_by(email="ddung@student.edu.vn").first()
    assert user is not None
    db.query(AIUsageEvent).filter_by(project_id=1, user_id=user.id).delete()
    db.commit()
    try:
        assert _reserve_gemini_request(db, 1, user.id, "chat")
        assert _reserve_gemini_request(db, 1, user.id, "finding_question")
        assert _reserve_gemini_request(db, 1, user.id, "remediation_detail")
        assert not _reserve_gemini_request(db, 1, user.id, "remediation_quick")
        assert [event.action for event in db.query(AIUsageEvent).filter_by(
            project_id=1, user_id=user.id,
        ).order_by(AIUsageEvent.id)] == ["chat", "finding_question", "remediation_detail"]
    finally:
        db.query(AIUsageEvent).filter_by(project_id=1, user_id=user.id).delete()
        db.commit()
        db.close()


def test_assistant_history_redacts_accidentally_pasted_password(monkeypatch):
    monkeypatch.setattr("app.rate_limiter", MemoryRateLimiter())
    prompts = []
    monkeypatch.setattr(
        "app.generate_gemini_text",
        lambda prompt: prompts.append(prompt) or "Trả lời có căn cứ.",
    )
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    message = 'Giúp với password = "not-for-history"'
    preview = approved_ai_preview(client, token, action="chat", question=message)
    response = client.post(
        "/project/1/assistant/chat", json={"message": preview["question"], "ai_preview_token": preview["token"]},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    assert response.get_json()["source"] == "gemini_project_context"
    message = "Hãy nói tiếp theo ngữ cảnh câu hỏi trước."
    preview = approved_ai_preview(client, token, action="chat", question=message)
    follow_up = client.post(
        "/project/1/assistant/chat",
        json={"message": preview["question"], "ai_preview_token": preview["token"]},
        headers={"X-CSRF-Token": token},
    )
    assert follow_up.status_code == 200
    assert all("not-for-history" not in prompt for prompt in prompts)
    db = SessionLocal()
    try:
        saved = (db.query(AIChatMessage).filter_by(project_id=1, role="user")
                 .order_by(AIChatMessage.created_at.desc()).first())
        assert "not-for-history" not in saved.content
        assistant_message = (db.query(AIChatMessage).filter_by(project_id=1, role="assistant")
                             .order_by(AIChatMessage.created_at.desc()).first())
        assert assistant_message.source_kind == "gemini_project_context"
        history = client.get("/project/1/assistant/history").get_json()
        assert history["messages"][-1]["source"] == "gemini_project_context"
    finally:
        db.close()


def test_ai_preview_allows_edits_but_only_sends_reviewed_redacted_prompt(monkeypatch):
    calls = []
    monkeypatch.setattr("app.generate_gemini_text", lambda prompt: calls.append(prompt) or "Gợi ý an toàn.")
    monkeypatch.setattr("app.rate_limiter", MemoryRateLimiter())
    client = app.test_client()
    client.get("/")
    csrf = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": csrf})
    with client.session_transaction() as session:
        csrf = session["_csrf_token"]
    headers = {"X-CSRF-Token": csrf}
    original = "Giải thích finding này"
    assert client.post("/project/1/assistant/chat", json={"message": original}, headers=headers).status_code == 400
    draft_response = client.post("/project/1/assistant/preview", json={"action": "chat", "question": original}, headers=headers)
    assert draft_response.status_code == 200
    draft = draft_response.get_json()
    assert draft["kind"] == "chat" and not calls
    blocked = client.post("/project/1/assistant/preview", json={
        "review_token": draft["token"], "content": 'Ngữ cảnh đã chỉnh. password = "fake secret value"',
        "question": "Giải thích lỗi SQL",
    }, headers=headers)
    assert blocked.status_code == 400 and not calls
    review_response = client.post("/project/1/assistant/preview", json={
        "review_token": draft["token"], "content": draft['content'], "question": draft['question'],
    }, headers=headers)
    assert review_response.status_code == 200
    review = review_response.get_json()
    assert "fake secret value" not in review["prompt"]
    assert not calls
    tampered = review["token"][:-3] + "abc"
    assert client.post("/project/1/assistant/chat", json={
        "message": review["question"], "ai_preview_token": tampered}, headers=headers).status_code == 400
    sent = client.post("/project/1/assistant/chat", json={
        "message": review["question"], "ai_preview_token": review["token"]}, headers=headers)
    assert sent.status_code == 200
    assert calls == [review["prompt"]]
    assert client.post("/project/1/assistant/chat", json={
        "message": review["question"], "ai_preview_token": review["token"]}, headers=headers).status_code == 400


def test_ai_finding_preview_keeps_scanner_identity_and_labels_edits(monkeypatch):
    calls = []
    monkeypatch.setattr("app.rate_limiter", MemoryRateLimiter())
    def generate(finding, mode, *, prepared):
        calls.append(prepared)
        return "Xem [E1].", prepared[1], {"verified": True, "cited_ids": ["E1"]}
    monkeypatch.setattr("app.generate_grounded_remediation", generate)
    client = app.test_client()
    client.get("/")
    csrf = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": csrf})
    with client.session_transaction() as session:
        csrf = session["_csrf_token"]
    db = SessionLocal()
    project = db.get(Project, 1)
    original_mode, original_revision = project.ai_share_mode, project.ai_policy_revision
    project.ai_share_mode = 'detailed'
    project.ai_policy_revision += 1
    db.commit()
    run = ScanRun(project_id=1, repository_generation=project.repository_generation, scan_scope="code", status="completed")
    db.add(run); db.flush()
    finding = Finding(scan_run_id=run.id, tool="bandit", severity="high", title="SQL issue", rule_id="B608",
                      file_path="private/path.py", line_number=4, fingerprint="preview-edit-test",
                      raw_output=json.dumps({"issue_severity": "HIGH"}), code_snippet="cursor.execute(sql)")
    db.add(finding); db.commit()
    fid = finding.id
    headers = {"X-CSRF-Token": csrf}
    try:
        draft = client.post("/project/1/assistant/preview", json={"action": "quick", "finding_id": fid}, headers=headers).get_json()
        assert draft["kind"] == "finding" and not calls
        edits = {item["id"]: item["content"] for item in draft["sources"] if item["id"] != "E1"}
        edits["E1"] = "FAKE SCANNER IDENTITY"
        assert client.post("/project/1/assistant/preview", json={"review_token": draft["token"], "sources": edits}, headers=headers).status_code == 400
        edits.pop('E1')
        snippet_id = next(item['id'] for item in draft['sources'] if item['label'] == 'Đoạn mã đã lọc')
        edits[snippet_id] = 'cursor.execute'
        review = client.post("/project/1/assistant/preview", json={"review_token": draft["token"], "sources": edits}, headers=headers)
        assert review.status_code == 200
        preview = review.get_json()
        assert "FAKE SCANNER IDENTITY" not in preview["prompt"]
        assert "B608" in preview["prompt"] and "private/path.py" not in preview["prompt"]
        assert "Nội dung người dùng đã chỉnh" in preview["prompt"] and not calls
        sent = client.post(f"/project/1/findings/{fid}/ai-remediation", data={
            "mode": "quick", "_csrf_token": csrf, "ai_preview_token": preview["token"]})
        assert sent.status_code == 302 and len(calls) == 1
        assert calls[0][0] == preview["prompt"]
        assert "bandit" in calls[0][1]["sources"][0]["content"]
        fresh = client.post('/project/1/assistant/preview', json={'action': 'quick', 'finding_id': fid}, headers=headers).get_json()
        update_session = SessionLocal()
        update_session.get(Finding, fid).code_snippet = 'changed snippet'
        update_session.commit()
        SessionLocal.remove()
        assert client.post('/project/1/assistant/preview', json={
            'review_token': fresh['token'],
            'sources': {item['id']: item['content'] for item in fresh['sources'] if item['id'] != 'E1'},
        }, headers=headers).status_code == 409
        assert len(calls) == 1
        finding.raw_output = json.dumps({"issue_severity": "HIGH", "changed": True})
        db.commit()
        stale = client.post(f"/project/1/findings/{fid}/ai-remediation", data={
            "mode": "quick", "_csrf_token": csrf, "ai_preview_token": preview["token"]})
        assert stale.status_code in {302, 400} and len(calls) == 1
    finally:
        db.query(AIExplanationVersion).filter_by(finding_id=fid).delete()
        db.delete(finding); db.delete(run)
        project.ai_share_mode, project.ai_policy_revision = original_mode, original_revision
        db.commit(); db.close()


def test_finding_preview_filters_secrets_before_mock_provider(monkeypatch, caplog):
    from types import SimpleNamespace

    calls = []
    class FakeModels:
        def generate_content(self, **kwargs):
            calls.append(kwargs['contents'])
            return SimpleNamespace(text='Kiểm tra câu truy vấn theo [E1].')
    monkeypatch.setattr('services.ai_service._gemini_client', lambda: SimpleNamespace(models=FakeModels()))
    monkeypatch.setattr('app.rate_limiter', MemoryRateLimiter())
    client = app.test_client()
    client.get('/')
    csrf = session_csrf(client)
    client.post('/login', data={'email': 'ddung@student.edu.vn', 'password': 'demo1234', '_csrf_token': csrf})
    with client.session_transaction() as state:
        csrf = state['_csrf_token']
    headers = {'X-CSRF-Token': csrf}
    db = SessionLocal()
    project = db.get(Project, 1)
    original_mode, original_revision = project.ai_share_mode, project.ai_policy_revision
    project.ai_share_mode = 'detailed'
    project.ai_policy_revision += 1
    db.commit()
    run = ScanRun(project_id=1, repository_generation=project.repository_generation, scan_scope='code', status='completed')
    db.add(run); db.flush()
    finding = Finding(scan_run_id=run.id, tool='bandit', severity='high', title='SQL issue', rule_id='B608',
                      file_path='private/path.py', line_number=4, fingerprint='preview-redaction-test',
                      raw_output=json.dumps({'issue_severity': 'HIGH'}), code_snippet=(
                          'email=person@example.test\n'
                          'url=https://example.test/a;jsessionid=fake-session-123\n'
                          'password = """line-one-secret\nline-two-secret"""\n'
                          'value="opaque-secret-value"\n'
                          'cursor.execute(sql)'))
    db.add(finding); db.commit()
    fid = finding.id
    canaries = ('person@example.test', 'fake-session-123', 'line-one-secret', 'line-two-secret', 'opaque-secret-value')
    try:
        draft_response = client.post('/project/1/assistant/preview', json={'action': 'quick', 'finding_id': fid}, headers=headers)
        assert draft_response.status_code == 200
        draft = draft_response.get_json()
        assert all(value not in draft_response.get_data(as_text=True) for value in canaries)
        edits = {item['id']: item['content'] for item in draft['sources'] if item['id'] != 'E1'}
        review_response = client.post('/project/1/assistant/preview',
                                      json={'review_token': draft['token'], 'sources': edits}, headers=headers)
        assert review_response.status_code == 200
        review = review_response.get_json()
        assert all(value not in review['prompt'] for value in canaries)
        assert not calls
        result = client.post(f'/project/1/findings/{fid}/ai-remediation', data={
            'mode': 'quick', '_csrf_token': csrf, 'ai_preview_token': review['token']})
        assert result.status_code == 302
        assert calls == [review['prompt']]
        assert all(value not in calls[0] and value not in caplog.text for value in canaries)
    finally:
        db.query(AIExplanationVersion).filter_by(finding_id=fid).delete()
        db.delete(finding); db.delete(run)
        project.ai_share_mode, project.ai_policy_revision = original_mode, original_revision
        db.commit(); db.close()


def test_ai_preview_http_policy_permissions_cancel_and_single_use(monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace
    from services.ai_preview_store import preview_store

    app.test_client().get('/')
    calls = []
    class FakeModels:
        def generate_content(self, **kwargs):
            calls.append(kwargs['contents'])
            return SimpleNamespace(text='Phân tích phòng thủ tham khảo.')
    monkeypatch.setattr('services.ai_service._gemini_client', lambda: SimpleNamespace(models=FakeModels()))
    monkeypatch.setattr('app.rate_limiter', MemoryRateLimiter())
    db = SessionLocal()
    tag = str(time.time_ns())
    users = [User(name=role, email=f'{role}.{tag}@example.test', password_hash=hash_password('FakePass!123456'),
                  is_email_verified=1) for role in ('owner', 'member', 'viewer', 'outsider')]
    team = Team(name='AI test ' + tag)
    db.add_all([team, *users]); db.flush()
    for user, role in zip(users[:3], ('owner', 'member', 'viewer')):
        db.add(TeamMember(team_id=team.id, user_id=user.id, role=role))
    project = Project(team_id=team.id, name='AI test', repo_url='https://github.com/example/test')
    other_project = Project(team_id=team.id, name='Other AI test', repo_url='https://github.com/example/other')
    db.add_all([project, other_project]); db.commit()
    pid, other_pid, team_id, user_ids = project.id, other_project.id, team.id, [user.id for user in users]
    member_id = db.query(TeamMember).filter_by(team_id=team_id, user_id=user_ids[1]).one().id
    SessionLocal.remove()

    def client_for(user_id):
        client = app.test_client()
        client.get('/login')
        with client.session_transaction() as state:
            state['_user_id'] = str(user_id)
            state['_fresh'] = True
            csrf = state['_csrf_token']
        return client, {'X-CSRF-Token': csrf}

    owner, owner_headers = client_for(user_ids[0])
    member, member_headers = client_for(user_ids[1])
    viewer, viewer_headers = client_for(user_ids[2])
    outsider, outsider_headers = client_for(user_ids[3])
    url = f'/project/{pid}/assistant/preview'
    payload = {'action': 'chat', 'question': 'Giải thích lỗi SQL'}
    assert owner.post(url, json=payload).status_code == 400
    assert viewer.post(url, json=payload, headers=viewer_headers).status_code == 403
    assert outsider.post(url, json=payload, headers=outsider_headers).status_code == 404
    draft_response = owner.post(url, json=payload, headers=owner_headers)
    assert draft_response.status_code == 200
    assert draft_response.headers['Cache-Control'] == 'no-store'
    draft = draft_response.get_json()
    assert draft['policy'] == 'minimal' and len(draft['token']) < 60
    assert draft['question'] != payload['question'] and 'SQL Injection' in draft['question']
    assert 'câu hỏi khái quát' in owner.get(f'/project/{pid}/settings').get_data(as_text=True)
    assert 'SQL' not in draft['token'] and not calls
    assert owner.post(f'/project/{other_pid}/assistant/preview', json={
        'review_token': draft['token'], 'question': draft['question'], 'content': draft['content']
    }, headers=owner_headers).status_code == 400
    assert member.post(url, json={'review_token': draft['token'], 'question': draft['question'],
                                 'content': draft['content']}, headers=member_headers).status_code == 400
    assert owner.post(url, json={'review_token': draft['token'], 'question': draft['question'],
                                'content': draft['content'] + ' fake-secret'}, headers=owner_headers).status_code == 400
    review_response = owner.post(url, json={'review_token': draft['token'], 'question': draft['question'],
                                           'content': draft['content']}, headers=owner_headers)
    review = review_response.get_json()
    assert review_response.status_code == 200 and not calls
    assert owner.post(url, json={'cancel_token': draft['token']}, headers=owner_headers).get_json()['cancelled']
    assert owner.post(f'/project/{pid}/assistant/chat', json={'message': review['question'],
                      'ai_preview_token': review['token']}, headers=owner_headers).status_code == 400
    assert not calls

    draft = owner.post(url, json=payload, headers=owner_headers).get_json()
    review = owner.post(url, json={'review_token': draft['token'], 'question': draft['question'],
                                   'content': draft['content']}, headers=owner_headers).get_json()
    barrier = threading.Barrier(2)
    def send_once():
        client, headers = client_for(user_ids[0])
        barrier.wait(timeout=10)
        return client.post(f'/project/{pid}/assistant/chat', json={'message': review['question'],
                           'ai_preview_token': review['token']}, headers=headers).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _: send_once(), range(2)))
    assert sorted(statuses) == [200, 400]
    assert calls == [review['prompt']]
    assert preview_store.read(draft['token'], user_id=user_ids[0], project_id=pid) is None

    draft = owner.post(url, json=payload, headers=owner_headers).get_json()
    review = owner.post(url, json={'review_token': draft['token'], 'question': draft['question'],
                                   'content': draft['content']}, headers=owner_headers).get_json()
    settings = {'_csrf_token': owner_headers['X-CSRF-Token'], 'name': 'AI test',
                'repo_url': 'https://github.com/example/test', 'ai_share_mode': 'off'}
    assert member.post(f'/project/{pid}/settings', data=dict(settings, _csrf_token=member_headers['X-CSRF-Token'])).status_code == 403
    assert owner.post(f'/project/{pid}/settings', data=settings).status_code == 302
    assert owner.post(f'/project/{pid}/assistant/chat', json={'message': review['question'],
                      'ai_preview_token': review['token']}, headers=owner_headers).status_code == 400
    assert owner.post(url, json=payload, headers=owner_headers).status_code == 403
    assert len(calls) == 1
    settings['ai_share_mode'] = 'minimal'
    assert owner.post(f'/project/{pid}/settings', data=settings).status_code == 302
    draft = member.post(url, json=payload, headers=member_headers).get_json()
    review = member.post(url, json={'review_token': draft['token'], 'question': draft['question'],
                                    'content': draft['content']}, headers=member_headers).get_json()
    assert owner.post(f'/team/{team_id}/members/{member_id}/role',
                      data={'_csrf_token': owner_headers['X-CSRF-Token'], 'role': 'viewer'}).status_code == 302
    assert member.post(f'/project/{pid}/assistant/chat', json={'message': review['question'],
                       'ai_preview_token': review['token']}, headers=member_headers).status_code == 403
    assert len(calls) == 1


def test_ai_chat_migration_adds_source_kind_to_existing_database():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("""CREATE TABLE ai_chat_messages (
            id INTEGER PRIMARY KEY, project_id INTEGER, user_id INTEGER,
            role VARCHAR(20), content TEXT
        )"""))
    migrate_schema(engine)
    with engine.connect() as connection:
        columns = {row[1] for row in connection.execute(text("PRAGMA table_info(ai_chat_messages)"))}
    assert "source_kind" in columns


def test_ai_trust_and_finding_admission_criteria_are_visible():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    }).status_code == 302
    assistant_page = client.get("/project/1/assistant")
    assert assistant_page.status_code == 200
    assistant_body = assistant_page.get_data(as_text=True)
    assert "data-ai-trust" in assistant_body
    assert "Nguồn trả lời và cách kiểm chứng" in assistant_body
    assert "gemini-2.5-flash" in assistant_body
    assert "Google không công bố đầy đủ tập dữ liệu huấn luyện" in assistant_body
    assert "OWASP Top 10" in assistant_body
    assert "MITRE CWE" in assistant_body
    assert "OSV" in assistant_body
    assert "Ngữ cảnh hội thoại" not in assistant_body

    findings_page = client.get("/project/1/findings?scope=code")
    assert findings_page.status_code == 200
    findings_body = findings_page.get_data(as_text=True)
    assert "data-finding-criteria" in findings_body
    assert "Điều kiện ghi nhận phát hiện" in findings_body
    assert "Biên nhận evidence" not in findings_body
    assert "Trợ lý AI" in findings_body


def test_ai_explanation_migration_adds_reuse_hash_to_existing_database():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE ai_explanation_versions (id INTEGER PRIMARY KEY, response TEXT)"))
    migrate_schema(engine)
    with engine.connect() as connection:
        columns = {row[1] for row in connection.execute(text("PRAGMA table_info(ai_explanation_versions)"))}
        indexes = {row[1] for row in connection.execute(text("PRAGMA index_list(ai_explanation_versions)"))}
    assert "input_hash" in columns
    assert "ix_ai_explanation_versions_input_hash" in indexes


def test_remediation_reuses_verified_matching_evidence_without_gemini(monkeypatch):
    monkeypatch.setattr("app.rate_limiter", MemoryRateLimiter())
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]

    db = SessionLocal()
    project = db.get(Project, 1)
    run = ScanRun(project_id=project.id, repository_generation=project.repository_generation,
                  scan_scope="code", status="completed")
    db.add(run); db.flush()
    finding = Finding(scan_run_id=run.id, tool="bandit", severity="high", title="Hardcoded password",
                      file_path="app.py", line_number=4, fingerprint="cache-test-finding",
                      raw_output=json.dumps({"issue_severity": "HIGH"}), code_snippet="password = 'fixture'")
    db.add(finding); db.commit()
    finding_id = finding.id
    calls = []

    def fake_remediation(finding_arg, mode, *, prepared):
        calls.append((finding_arg.id, mode))
        _prompt, evidence, _hash = prepared
        return "Khắc phục theo [E1].", evidence, {"verified": True, "cited_ids": ["E1"]}

    monkeypatch.setattr("app.generate_grounded_remediation", fake_remediation)
    try:
        preview = approved_ai_preview(client, token, action="quick", finding_id=finding_id)
        first = client.post(
            f"/project/1/findings/{finding_id}/ai-remediation",
            data={"mode": "quick", "_csrf_token": token, "ai_preview_token": preview["token"]}, follow_redirects=False,
        )
        preview = approved_ai_preview(client, token, action="quick", finding_id=finding_id)
        second = client.post(
            f"/project/1/findings/{finding_id}/ai-remediation",
            data={"mode": "quick", "_csrf_token": token, "ai_preview_token": preview["token"]}, follow_redirects=False,
        )
        assert first.status_code == 302 and second.status_code == 302
        assert calls == [(finding_id, "quick")]
        versions = db.query(AIExplanationVersion).filter_by(finding_id=finding_id, mode="quick").all()
        assert len(versions) == 2
        assert all(version.input_hash and version.citation_verified == 1 for version in versions)
    finally:
        db.query(AIExplanationVersion).filter_by(finding_id=finding_id).delete()
        db.delete(finding); db.delete(run); db.commit(); db.close()


def test_scanner_guidance_is_deterministic_for_dependency_cve():
    class FindingStub:
        tool = "osv-scanner"
        rule_id = "CVE-2024-0001"
        title = "Vulnerable dependency"
        raw_output = ""

    guidance = scanner_guidance(FindingStub())
    assert guidance["source"] == "osv-scanner · CVE-2024-0001"
    assert guidance["reference"] == "https://osv.dev/vulnerability/CVE-2024-0001"
    assert "package" in guidance["triage"].lower()


def test_grounded_ai_evidence_pack_and_citation_validation():
    class FindingStub:
        tool = "bandit"
        severity = "high"
        rule_id = "B105"
        file_path = "app.py"
        line_number = 12
        title = "Possible hardcoded password"
        code_snippet = "password = 'not-a-real-secret'"
        raw_output = ""

    pack = finding_evidence_pack(FindingStub())
    assert [source["id"] for source in pack["sources"]] == ["E1", "E2", "E3"]
    assert validate_evidence_citations("Nhận định dựa trên [E1] và [E2].", pack)["verified"]
    invalid = validate_evidence_citations("Nguồn không tồn tại [E99].", pack)
    assert invalid["verified"] is False
    assert invalid["invalid_ids"] == ["E99"]


def test_remediation_cache_input_is_stable_and_uses_redacted_evidence():
    class FindingStub:
        tool = "bandit"
        severity = "high"
        rule_id = "B105"
        file_path = "app.py"
        line_number = 12
        title = "Hardcoded password"
        fingerprint = "stable-fingerprint"
        code_snippet = 'password = "never-send-this"'
        raw_output = ""

    first = remediation_request_bundle(FindingStub(), "quick")
    second = remediation_request_bundle(FindingStub(), "quick")
    prompt, evidence, request_hash = first
    assert request_hash == second[2] and len(request_hash) == 64
    assert "never-send-this" not in prompt
    assert "never-send-this" not in json.dumps(evidence)


def test_sca_ai_evidence_can_include_bounded_official_osv_snapshot(monkeypatch):
    class Response:
        status_code = 200

        def json(self):
            return {"id": "GHSA-demo-1234", "summary": "Official summary", "details": "Official details",
                    "aliases": ["CVE-2026-0001"], "references": [{"url": "https://example.org/advisory"}]}

    class FindingStub:
        tool = "osv-scanner"
        rule_id = "GHSA-demo-1234"
        severity = "high"
        file_path = "package-lock.json"
        line_number = 8
        title = "Demo dependency advisory"
        code_snippet = ""
        raw_output = "{}"

    monkeypatch.setattr("services.ai_service.requests.get", lambda *args, **kwargs: Response())
    pack = finding_evidence_pack(FindingStub(), include_official_advisory=True)
    assert any(source["label"].startswith("Snapshot advisory") for source in pack["sources"])
    assert any("Official summary" in source["content"] for source in pack["sources"])


def test_grounded_ai_rejects_missing_citation_without_second_provider_call(monkeypatch):
    class FindingStub:
        tool = "bandit"
        rule_id = "B105"
        severity = "high"
        file_path = "app.py"
        line_number = 12
        title = "Possible hardcoded password"
        code_snippet = "password = 'demo'"
        raw_output = ""

    calls = []
    monkeypatch.setattr("services.ai_service.generate_gemini_text", lambda _prompt: calls.append(True) or "Không có citation.")
    with pytest.raises(Exception, match="không tự gọi lại lần hai"):
        generate_grounded_finding_analysis(FindingStub())
    assert len(calls) == 1


def test_remediation_prompts_are_action_first_and_evidence_gated():
    class FindingStub:
        tool = "bandit"
        rule_id = "B105"
        severity = "high"
        file_path = "app.py"
        line_number = 12
        title = "Possible hardcoded password"
        code_snippet = "password = 'demo'"
        raw_output = ""

    evidence = finding_evidence_pack(FindingStub())
    quick = grounded_remediation_prompt(FindingStub(), evidence, "quick")
    detail = grounded_remediation_prompt(FindingStub(), evidence, "detail")

    assert "## Việc cần làm trước" in quick
    assert "không viết diff" in quick
    assert "## Kế hoạch khắc phục ưu tiên" in detail
    assert "Không đủ context để tạo diff an toàn." in detail
    assert "OSV-Scanner" in detail and "OWASP ZAP" in detail


def test_grounded_remediation_rejects_missing_citation_without_second_provider_call(monkeypatch):
    class FindingStub:
        tool = "bandit"
        rule_id = "B105"
        severity = "high"
        file_path = "app.py"
        line_number = 12
        title = "Possible hardcoded password"
        code_snippet = "password = 'demo'"
        raw_output = ""

    calls = []
    monkeypatch.setattr("services.ai_service.generate_gemini_text", lambda _prompt: calls.append(True) or "Không có citation.")
    with pytest.raises(Exception, match="không tự gọi lại lần hai"):
        generate_grounded_remediation(FindingStub(), "quick")
    assert len(calls) == 1
