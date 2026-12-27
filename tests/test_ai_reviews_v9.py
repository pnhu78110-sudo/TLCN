"""V9 integration checks on the isolated security suite database."""
import json
import uuid
import pytest
from security_core_support import (app, SessionLocal, Project, ScanRun, Finding, Team, TeamMember,
                                   User, AIExplanationVersion, approved_ai_preview, session_csrf)
from models import AIResponseReview, AuditLog
from services.ai_service import AIServiceError


@pytest.fixture
def case(monkeypatch):
    app.test_client().get("/")
    db = SessionLocal()
    p = db.get(Project, 1)
    old = p.ai_share_mode
    p.ai_share_mode = "detailed"
    run = ScanRun(project_id=1, repository_generation=p.repository_generation, scan_scope="code", status="completed")
    db.add(run)
    db.flush()
    f = Finding(scan_run_id=run.id, tool="bandit", severity="high", title="SQL issue", rule_id="B608",
                file_path="sample.py", line_number=4, fingerprint=uuid.uuid4().hex,
                raw_output=json.dumps({"issue_severity": "HIGH"}), code_snippet="cursor.execute(sql)")
    db.add(f)
    db.flush()
    versions = {}
    for mode in ("quick", "detail"):
        v = AIExplanationVersion(finding_id=f.id, mode=mode, response="Gợi ý ban đầu [E1]")
        db.add(v)
        db.flush()
        versions[mode] = v.id
    users = {}
    for role in ("owner", "member", "viewer", "outside"):
        u = User(email=uuid.uuid4().hex+"@example.test", name=role, password_hash="unused", is_email_verified=1)
        db.add(u)
        db.flush()
        users[role] = u.id
        if role != "outside":
            db.add(TeamMember(team_id=p.team_id, user_id=u.id, role=role))
    fid, rid = f.id, run.id
    db.commit()
    def client(role="owner"):
        c = app.test_client()
        with c.session_transaction() as state:
            state["_user_id"] = str(users[role])
            state["_fresh"] = True
        return c, session_csrf(c)
    calls = []
    def fake(finding, mode, *, prepared):
        calls.append(prepared[0])
        return "Đã điều chỉnh gợi ý [E1]", prepared[1], {"verified": True, "cited_ids": ["E1"]}
    monkeypatch.setattr("app.generate_grounded_remediation", fake)
    monkeypatch.setattr("app._reserve_gemini_request", lambda *args: True)
    yield client, fid, versions, calls
    db = SessionLocal()
    db.get(Project, 1).ai_share_mode = old
    db.delete(db.get(ScanRun, rid))
    db.flush()
    db.query(AuditLog).filter(AuditLog.actor_user_id.in_(list(users.values()))).delete(synchronize_session=False)
    db.query(TeamMember).filter(TeamMember.user_id.in_(list(users.values()))).delete(synchronize_session=False)
    db.query(User).filter(User.id.in_(list(users.values()))).delete(synchronize_session=False)
    db.commit()
    SessionLocal.remove()


PREVIEW = "/project/1/assistant/preview"


@pytest.mark.parametrize("mode", ["quick", "detail"])
def test_review_roundtrip(case, mode):
    client, fid, versions, calls = case
    c, csrf = client()
    vid = versions[mode]
    url = f"/project/1/findings/{fid}"
    save = url + f"/ai-review/{vid}"
    fields = dict(_csrf_token=csrf, accuracy="2", safety="0", clarity="1", feasibility="unknown",
                  comment="Kiểm tra lại <script>alert(1)</script>\npassword=secret-sample")
    assert c.post(save, data=fields).status_code == 302
    html = c.get(url).get_data(as_text=True)
    assert 'name="safety" value="0" checked' in html and "Tạo lại gợi ý theo phản hồi" in html
    assert "secret-sample" not in html and "<script>alert(1)" not in html
    assert 'name="feasibility" value="unknown" checked' in html
    assert not calls
    payload = dict(action=mode, finding_id=fid, review_version=vid)
    final = approved_ai_preview(c, csrf, **payload)
    assert "Tính an toàn" in final["prompt"] and "secret-sample" not in final["prompt"]
    submit = dict(_csrf_token=csrf, mode=mode, ai_preview_token=final["token"])
    c.post(save, data=dict(fields, comment="Kiểm tra phiên bản"))
    assert c.post(url+"/ai-remediation", data=submit).status_code == 409 and not calls
    final = approved_ai_preview(c, csrf, **payload)
    submit["ai_preview_token"] = final["token"]
    assert c.post(url+"/ai-remediation", data=submit).status_code == 302
    assert c.post(url+"/ai-remediation", data=submit).status_code == 400
    assert calls == [final["prompt"]]
    db = SessionLocal()
    rows = db.query(AIExplanationVersion).filter_by(finding_id=fid, mode=mode).order_by(AIExplanationVersion.id).all()
    assert len(rows) == 2 and rows[0].response.startswith("Gợi ý ban đầu")
    assert len(rows[0].reviews) == 1 and not rows[1].reviews
    assert "context" not in json.loads(rows[0].reviews[0].scores)
    assert c.get(url).status_code == 200


def test_review_permissions(case):
    client, fid, versions, calls = case
    vid = versions["quick"]
    url = f"/project/1/findings/{fid}/ai-review/{vid}"
    for role in ("viewer", "outside","member","owner"):
        c, csrf = client(role)
        assert c.post(url, data={"safety":"1"}).status_code in (400,403)
        res = c.post(url, data=dict(_csrf_token=csrf, safety="1", comment=role))
        if role in ("viewer", "outside"):
            assert res.status_code in (403,404)
        else:
            assert res.status_code == 302
    assert SessionLocal().query(AIResponseReview).filter_by(version_id=vid).count() == 2
    for bad in ({}, {"accuracy":"3"}, {"safety":["0","2"]}, {"context":"1","comment":"a"*2001}):
        assert c.post(url, data=dict(bad, _csrf_token=csrf)).status_code == 400
    assert c.post(url.replace(f"/{fid}/ai-", "/9999999/ai-"), data=dict(_csrf_token=csrf,safety="0")).status_code==404
    assert not calls


@pytest.mark.parametrize("failure", ["off","quota","provider","cancel","new_version","minimal"])
def test_review_failure(case, monkeypatch, failure):
    client, fid, versions, calls = case
    c, csrf = client()
    vid = versions["detail"]
    url = f"/project/1/findings/{fid}"
    payload = dict(action="detail",finding_id=fid,review_version=vid)
    headers = {"X-CSRF-Token":csrf}
    c.post(url+f"/ai-review/{vid}",data=dict(_csrf_token=csrf,context="1",comment="Riêng tư"))
    if failure in ("off","minimal"):
        db = SessionLocal()
        db.get(Project,1).ai_share_mode = failure
        db.commit()
    draft = c.post(PREVIEW,json=payload,headers=headers)
    if failure=="off":
        assert draft.status_code==403
    elif failure=="minimal":
        assert "Riêng tư" not in approved_ai_preview(c,csrf,**payload)["prompt"]
    elif failure=="cancel":
        token=draft.get_json()["token"]
        c.post(PREVIEW,json={"cancel_token":token},headers=headers)
        assert c.post(PREVIEW,json={"review_token":token,"sources":{}},headers=headers).status_code==400
    else:
        final=approved_ai_preview(c,csrf,**payload)
        if failure=="quota":
            monkeypatch.setattr("app._reserve_gemini_request",lambda *a:False)
        elif failure=="provider":
            def fail(*args, **kwargs):
                raise AIServiceError("Timeout")
            monkeypatch.setattr("app.generate_grounded_remediation",fail)
        else:
            db=SessionLocal()
            db.add(AIExplanationVersion(finding_id=fid,mode="detail",response="New [E1]"))
            db.commit()
        result=c.post(url+"/ai-remediation",data=dict(_csrf_token=csrf,mode="detail",ai_preview_token=final["token"]))
        assert result.status_code==(409 if failure=="new_version" else 302)
    assert not calls
    db=SessionLocal()
    assert db.get(AIExplanationVersion,vid).response.startswith("Gợi ý ban đầu")
    assert db.query(AIResponseReview).filter_by(version_id=vid).count()==1
    assert db.query(AIExplanationVersion).filter_by(finding_id=fid).count()==2+(failure=="new_version")
