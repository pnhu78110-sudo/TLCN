import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from dast.dast_endpoint_inventory import (
    clear_dast_endpoint_observations, coverage_state, endpoint_inventory_summary, entries_from_discovery,
    entries_from_openapi_routes, entries_from_routes, openapi_route_metadata,
    prune_repeated_scope_base_observations, refresh_endpoint_seed_safety,
    rebuild_endpoint_inventory_from_history, replace_code_route_entries, upsert_endpoint_entries,
)
from dast.dast_coverage import newly_discovered_dast_findings
from models import Base, DastEndpointInventory, Finding, Project, ScanRun, Team
from scanning.pipeline import _dast_active_guidance, _dast_seed_guidance, _dast_auth_context_key
from core.db_migrations import migrate_schema


def _project_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project)
    session.commit()
    return session, project


def test_masked_history_is_kept_as_evidence_but_excluded_from_seed_lists(monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "isolated-fixture-key")
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    key = _dast_auth_context_key(project.id, None, None, target)
    snapshot = json.dumps({
        "auth_context_kind": "public", "auth_context_key": key,
        "urls": [target + "/[REDACTED]", target + "/help"],
        "requests": {"items": [{"method": "GET", "url": target + "/%5BMASKED%5D/profile"}]},
    })
    previous = ScanRun(project_id=project.id, scan_scope="dast", scan_profile="baseline", status="completed",
                       dast_target_snapshot=target, dast_discovery_json=snapshot)
    session.add(previous)
    session.flush()
    upsert_endpoint_entries(session, project.id, entries_from_discovery(json.loads(snapshot), target), previous.id)
    session.add(DastEndpointInventory(project_id=project.id, target_key=target, origin_scope="target",
                                     method="GET", path="/api/[REDACTED]", source_openapi=1, seed_eligible=1))
    session.commit()

    result = _dast_seed_guidance(session, project.id, target, isolate_context=True)
    assert result["urls"] == result["eligible_urls"] == [target + "/help"]
    assert result["metadata"]["_blocked_history_urls"] is True
    active = _dast_active_guidance(session, project.id, target, None, 1, target, "demo", context_key=key)
    assert active["urls"] == [target + "/help"]
    assert active["metadata"]["_blocked_history_urls"] is True
    assert previous.dast_discovery_json == snapshot
    assert session.query(DastEndpointInventory).count() == 4
    session.close()


def test_planner_flags_a_masked_exclusion_separately_from_a_seed(monkeypatch):
    from scanning import pipeline

    monkeypatch.setenv("SECRETS_ENCRYPTION_KEY", "isolated-history-test-key")
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    path = "/[REDACTED]/page"
    session.add(DastEndpointInventory(project_id=project.id, target_key=target, origin_scope="target",
                                     method="GET", path=path, source_dast=1, seed_eligible=0))
    session.flush()
    route_id = pipeline._active_route_private_id("GET", target + path)
    monkeypatch.setattr(pipeline, "_active_attempted_routes_from_history",
                        lambda *args, **kwargs: ({("GET", "hmac:" + route_id)}, [], {}))

    result = _dast_active_guidance(session, project.id, target, None, 1, target, "demo", allowed_seed_urls=[])
    assert result["metadata"]["_blocked_exclusion_urls"] is True
    assert "_blocked_history_urls" not in result["metadata"]
    assert not result["metadata"]["excluded_urls"]
    assert session.query(DastEndpointInventory).one().path == path
    session.close()


def test_inventory_migration_keeps_rows_and_adds_repository_generation_to_unique_key():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY)"))
        connection.execute(text("INSERT INTO projects (id) VALUES (1)"))
        connection.execute(text("""
            CREATE TABLE dast_endpoint_inventory (
                id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL,
                repository_generation INTEGER NOT NULL DEFAULT 1,
                origin_scope VARCHAR(12) NOT NULL DEFAULT 'target',
                target_key VARCHAR(600) NOT NULL DEFAULT '', method VARCHAR(12) NOT NULL DEFAULT 'GET',
                path VARCHAR(500) NOT NULL, source_code INTEGER NOT NULL DEFAULT 0,
                source_dast INTEGER NOT NULL DEFAULT 0, source_site_tree INTEGER NOT NULL DEFAULT 0,
                source_openapi INTEGER NOT NULL DEFAULT 0, observed_by_zap INTEGER NOT NULL DEFAULT 0,
                dynamic_path INTEGER NOT NULL DEFAULT 0, seed_eligible INTEGER NOT NULL DEFAULT 0,
                first_seen_run_id INTEGER, last_seen_run_id INTEGER, created_at DATETIME, updated_at DATETIME,
                CONSTRAINT uq_dast_endpoint_inventory_route UNIQUE
                    (project_id, origin_scope, target_key, method, path)
            )
        """))
        connection.execute(text("""
            INSERT INTO dast_endpoint_inventory (id, project_id, repository_generation, target_key, path)
            VALUES (7, 1, 1, 'http://scan.test', '/health')
        """))

    migrate_schema(engine)
    with engine.connect() as connection:
        unique_indexes = connection.execute(text("PRAGMA index_list('dast_endpoint_inventory')")).all()
        index_columns = [
            [column[2] for column in connection.execute(text(f"PRAGMA index_info('{index[1]}')")).all()]
            for index in unique_indexes if index[2]
        ]
    assert ["project_id", "repository_generation", "origin_scope", "target_key", "method", "path"] in index_columns
    migrate_schema(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT id, path FROM dast_endpoint_inventory")).one() == (7, "/health")


def test_migration_removes_only_an_empty_legacy_ai_review_table():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE ai_explanation_reviews (id INTEGER PRIMARY KEY)"))
    migrate_schema(engine)
    assert "ai_explanation_reviews" not in inspect(engine).get_table_names()


def test_inventory_bootstraps_safe_historic_dast_paths_and_reuses_them():
    session, project = _project_session()
    historic = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast",
        dast_target_snapshot="http://localhost:3000",
        dast_discovery_json=json.dumps({"requests": {"items": [
            {"method": "GET", "url": "http://host.docker.internal:3000/app?token=not-stored"},
            {"method": "GET", "url": "http://host.docker.internal:3000/logout"},
            {"method": "POST", "url": "http://host.docker.internal:3000/orders"},
        ]}}),
    )
    session.add(historic)
    session.commit()

    first = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000")
    session.commit()
    second = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000")

    assert first["urls"] == ["http://host.docker.internal:3000/app"]
    assert second["urls"] == first["urls"]
    assert first["metadata"]["from_endpoint_inventory"] == 1
    assert endpoint_inventory_summary(session, project.id)["observed_by_zap"] == 3
    saved = session.query(DastEndpointInventory).filter_by(project_id=project.id, path="/app").one()
    assert saved.source_dast == 1 and saved.seed_eligible == 1


def test_incremental_active_guidance_skips_receipted_routes_but_deep_keeps_full_scope():
    session, project = _project_session()
    target_snapshot = "http://localhost:3000"
    target = "http://host.docker.internal:3000"
    previous = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_target_snapshot=target_snapshot,
        dast_discovery_json=json.dumps({"requests": {"items": [{"method": "GET", "url": target + "/already"}]},
            "active_routes": {"context_key": "same-context",
            "receipt_available": True, "evidence": "zap_har_after_active_marker", "attempted": [
            {"method": "GET", "url": target + "/already"},
        ]}}),
    )
    session.add_all([
        previous,
        DastEndpointInventory(project_id=project.id, repository_generation=1,
                              origin_scope="target", target_key=target, method="GET", path="/already",
                              source_dast=1, observed_by_zap=1, seed_eligible=1),
        DastEndpointInventory(project_id=project.id, repository_generation=1,
                              origin_scope="target", target_key=target, method="GET", path="/not-yet",
                              source_dast=1, observed_by_zap=1, seed_eligible=1),
    ])
    session.commit()

    incremental = _dast_active_guidance(
        session, project.id, target, None, 1, target_snapshot, "fast", context_key="same-context",
    )
    assert incremental["urls"] == [target + "/not-yet"]
    assert incremental["metadata"]["previously_attempted_total"] == 1
    assert incremental["metadata"]["planned_total"] == 1
    assert incremental["metadata"]["planned"][0]["url"] == target + "/not-yet"
    assert incremental["metadata"]["excluded_urls"] == [target + "/already"]

    other_context = _dast_active_guidance(
        session, project.id, target, None, 1, target_snapshot, "fast", context_key="other-context",
    )
    assert other_context["metadata"]["previously_attempted_total"] == 0
    assert target + "/already" in other_context["urls"]

    deep = _dast_active_guidance(session, project.id, target, None, 1, target_snapshot, "deep")
    assert set(deep["urls"]) == {target + "/already", target + "/not-yet"}
    assert deep["metadata"]["mode"] == "full_scope"
    assert deep["metadata"]["planned_total"] == 2


def test_active_skips_latest_404_only_in_the_same_context():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    for path in ("/private", "/unknown", "/recovered", "/mixed", "/new-unknown"):
        session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
            origin_scope="target", target_key=target, method="GET", path=path,
            source_dast=1, observed_by_zap=1, seed_eligible=1))
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    def observed(context, path, statuses, when):
        return ScanRun(project_id=project.id, repository_generation=1, status="completed", scan_scope="dast",
            scan_profile="baseline", dast_target_snapshot=target, created_at=when,
            dast_discovery_json=json.dumps({"auth_context_key": context, "requests": {"items": [
                {"method": "GET", "url": target + path, "http_statuses": statuses}]}}))
    session.add_all([
        observed("public", "/private", [404], now),
        observed("auth", "/private", [200], now + timedelta(seconds=1)),
        observed("public", "/recovered", [404], now),
        observed("public", "/recovered", [200], now + timedelta(seconds=1)),
        observed("public", "/mixed", [404, 200], now),
        observed("public", "/new-unknown", [404], now),
        observed("public", "/new-unknown", [], now + timedelta(seconds=1)),
    ])
    session.commit()
    public = _dast_active_guidance(session, project.id, target, None, 1, target, "demo", context_key="public")
    auth = _dast_active_guidance(session, project.id, target, None, 1, target, "demo", context_key="auth")
    deep = _dast_active_guidance(session, project.id, target, None, 1, target, "deep", context_key="public")
    assert set(public["urls"]) == {target + "/unknown", target + "/recovered", target + "/mixed", target + "/new-unknown"}
    all_urls = {target + path for path in ("/private", "/unknown", "/recovered", "/mixed", "/new-unknown")}
    assert set(auth["urls"]) == all_urls
    assert set(deep["urls"]) == all_urls


def test_masked_route_history_only_skips_exact_receipt_and_same_context(monkeypatch):
    from scanning.pipeline import _active_route_private_id
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-private-route-key")
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY", raising=False)
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    route_id = _active_route_private_id("GET", target + "/orders/123")
    item = {"method": "GET", "url": target + "/orders/{value}", "route_id": route_id}
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_target_snapshot=target, dast_discovery_json=json.dumps({"active_routes": {
        "context_key": "same", "receipt_available": True, "evidence": "zap_har_after_active_marker",
        "route_evidence_version": 2, "mode": "incremental", "planned": [item], "attempted": [item]}}))
    session.add(previous)
    for path in ("/orders/123", "/orders/456"):
        session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
            origin_scope="target", target_key=target, method="GET", path=path,
            source_dast=1, observed_by_zap=1, seed_eligible=1))
    session.commit()
    same = _dast_active_guidance(session, project.id, target, None, 1, target, "fast", context_key="same")
    assert same["urls"] == [target + "/orders/456"]
    other = _dast_active_guidance(session, project.id, target, None, 1, target, "fast", context_key="other")
    assert set(other["urls"]) == {target + "/orders/123", target + "/orders/456"}


def test_seed_and_active_guidance_include_more_than_eighty_unattempted_routes():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    for index in range(125):
        session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
            origin_scope="target", target_key=target, method="GET", path=f"/page-{index:03}",
            source_code=1, seed_eligible=1))
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_target_snapshot=target, dast_discovery_json=json.dumps({"requests": {"items": [
            {"method": "GET", "url": target + "/page-000"}]}, "active_routes": {
            "context_key": "same-context", "receipt_available": True, "receipt_truncated": True,
            "evidence": "zap_har_after_active_marker", "attempted": [
                {"method": "GET", "url": target + "/page-000"},
            ]}}))
    session.add(previous); session.commit()
    seed = _dast_seed_guidance(session, project.id, target)
    assert len(seed["urls"]) == 125
    assert seed["metadata"]["limit"] is None
    active = _dast_active_guidance(session, project.id, target, None, 1, target, "demo",
                                   context_key="same-context", allowed_seed_urls=seed["eligible_urls"])
    assert len(active["urls"]) == 124
    assert active["metadata"]["planned_total"] == 124
    assert active["metadata"]["excluded_urls"] == [target + "/page-000"]
    deep = _dast_active_guidance(session, project.id, target, None, 1, target, "deep",
                                 context_key="same-context", allowed_seed_urls=seed["eligible_urls"])
    assert len(deep["urls"]) == 125
    assert deep["metadata"]["mode"] == "full_scope"


def test_verification_route_with_dynamic_identifier_is_not_excluded():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_target_snapshot=target, dast_discovery_json=json.dumps({"active_routes": {
            "context_key": "same-context", "receipt_available": True, "evidence": "zap_har_after_active_marker",
            "attempted": [{"method": "GET", "url": target + "/orders/{value}"}]}}))
    session.add(previous); session.flush()
    session.add(Finding(scan_run_id=previous.id, tool="zap", severity="medium", status="pending_verification",
        title="test", fingerprint="verify-dynamic", file_path=target + "/orders/123", raw_output="{}"))
    session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
        origin_scope="target", target_key=target, method="GET", path="/orders/123",
        source_dast=1, observed_by_zap=1, seed_eligible=1))
    session.commit()
    result = _dast_active_guidance(session, project.id, target, None, 1, target, "fast", context_key="same-context")
    assert target + "/orders/123" in result["urls"]
    assert target + "/orders/123" not in result["metadata"]["excluded_urls"]
    assert result["metadata"]["_verification_urls"] == [target + "/orders/123"]


def test_normalized_receipt_does_not_skip_a_different_concrete_url():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_target_snapshot=target, dast_discovery_json=json.dumps({"active_routes": {
            "context_key": "same-context", "receipt_available": True, "evidence": "zap_har_after_active_marker",
            "attempted": [{"method": "GET", "url": target + "/orders/{value}"}]}}))
    session.add(previous)
    for path in ("/orders/1", "/orders/2"):
        session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
            origin_scope="target", target_key=target, method="GET", path=path,
            source_dast=1, observed_by_zap=1, seed_eligible=1))
    session.commit()
    result = _dast_active_guidance(session, project.id, target, None, 1, target, "fast", context_key="same-context")
    assert set(result["urls"]) == {target + "/orders/1", target + "/orders/2"}
    assert not result["metadata"]["excluded_urls"]


def test_inventory_does_not_add_urls_only_seen_in_active_requests():
    from dast.dast_endpoint_inventory import entries_from_discovery
    target = "http://example.test"
    data = {"active_routes": {"receipt_available": True, "evidence": "zap_har_after_active_marker",
                              "attempted": [{"method": "GET", "url": target + "/fresh"}]}}
    assert entries_from_discovery(data, target) == []
    data["requests"] = {"items": [{"method": "GET", "url": target + "/fresh"}]}
    assert any(item["path"] == "/fresh" for item in entries_from_discovery(data, target))
    data.pop("requests")
    data["active_routes"]["evidence"] = "zap_har_before_after_delta"
    assert entries_from_discovery(data, target) == []


def test_existing_inventory_prunes_only_active_generated_requests():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    discovery = {"urls": [target + "/observed"], "requests": {"items": []},
                 "active_routes": {"route_evidence_version": 2, "discovery_isolated": True, "receipt_available": True, "evidence": "zap_har_after_active_marker",
                                   "attempted": [{"method": "GET", "url": target + "/generated"}]}}
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                       dast_target_snapshot=target, dast_discovery_json=json.dumps(discovery))
    session.add(previous); session.flush()
    for name in ("observed", "generated"):
        session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
            origin_scope="target", target_key=target, method="GET", path="/" + name,
            source_dast=1, observed_by_zap=1, seed_eligible=1))
    session.commit()
    result = _dast_seed_guidance(session, project.id, target)
    assert target + "/generated" not in result["eligible_urls"]
    assert target + "/observed" in result["eligible_urls"]
    assert session.get(ScanRun, previous.id) is not None


def test_legacy_active_discovery_does_not_become_automatic_route_without_corroboration():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    old = {"urls": [target + "/ambiguous"], "requests": {"items": []},
           "active_routes": {"receipt_available": True, "evidence": "zap_har_after_active_marker",
                             "attempted": [{"method": "GET", "url": target + "/ambiguous"}]}}
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                  dast_target_snapshot=target, dast_discovery_json=json.dumps(old))
    session.add(run); session.flush()
    session.add(DastEndpointInventory(project_id=project.id, repository_generation=1,
        origin_scope="target", target_key=target, method="GET", path="/ambiguous",
        source_dast=1, observed_by_zap=1, seed_eligible=1))
    session.commit()
    assert target + "/ambiguous" not in _dast_seed_guidance(session, project.id, target)["eligible_urls"]
    assert json.loads(session.get(ScanRun, run.id).dast_discovery_json) == old


def test_v2_active_discovery_may_contain_old_requestor_seeds():
    from dast.dast_endpoint_inventory import is_legacy_active_discovery
    run = ScanRun(scan_profile="active")
    assert is_legacy_active_discovery(run, {"active_routes": {"route_evidence_version": 2}})
    assert not is_legacy_active_discovery(run, {"active_routes": {
        "route_evidence_version": 2, "discovery_isolated": True}})


def test_baseline_discoveries_are_reused_only_in_their_auth_context(monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "fixture-context-key")
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    auth = {"mode": "form", "username": "test-user"}
    public_key = _dast_auth_context_key(project.id, None, None, target, None)
    auth_key = _dast_auth_context_key(project.id, auth, None, target, None)
    for context, paths in ((public_key, ["/shared", "/public"]), (auth_key, ["/shared", "/private"])):
        data = {"auth_context_key": context, "urls": [target + path for path in paths], "requests": {"items": []}}
        run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
                      dast_target_snapshot=target, dast_discovery_json=json.dumps(data))
        session.add(run); session.flush()
        upsert_endpoint_entries(session, project.id, entries_from_discovery(data, target), run.id)
    session.commit()
    seeds = _dast_seed_guidance(session, project.id, target, auth=auth, isolate_context=True)
    assert set(seeds["eligible_urls"]) == {target + "/shared", target + "/private"}
    public = _dast_seed_guidance(session, project.id, target, isolate_context=True)
    assert set(public["eligible_urls"]) == {target + "/shared", target + "/public"}
    assert session.query(DastEndpointInventory).count() == 3


def test_next_active_keeps_compatible_discoveries_and_never_adds_probe_urls(monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-only-context-key")
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    auth = {"mode": "form", "username": "test-user"}
    public_key = _dast_auth_context_key(project.id, None, None, target, None)
    auth_key = _dast_auth_context_key(project.id, auth, None, target, None)
    def save(profile, data):
        run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile=profile,
                      dast_target_snapshot=target, dast_discovery_json=json.dumps(data))
        session.add(run); session.flush()
        upsert_endpoint_entries(session, project.id, entries_from_discovery(data, target), run.id)
    for key, paths in ((public_key, ["/shared", "/public"]), (auth_key, ["/shared", "/private"])):
        save("baseline", {"auth_context_key": key, "urls": [target + path for path in paths], "requests": {"items": []}})
    route = {"method": "GET", "url": target + "/shared"}
    save("active", {"auth_context_key": auth_key, "urls": [target + "/new"],
        "requests": {"items": [{"method": "GET", "url": target + "/new"}]}, "active_routes": {
            "context_key": auth_key, "mode": "incremental", "route_evidence_version": 2, "discovery_isolated": True,
            "receipt_available": True, "evidence": "zap_har_after_active_marker", "planned": [route],
            "attempted": [route, {"method": "GET", "url": target + "/probe"}]}})
    session.commit()
    seeds = _dast_seed_guidance(session, project.id, target, auth=auth, isolate_context=True)
    assert set(seeds["eligible_urls"]) == {target + path for path in ("/shared", "/private", "/new")}
    active = _dast_active_guidance(session, project.id, target, None, 1, target, "demo",
                                   context_key=auth_key, allowed_seed_urls=seeds["eligible_urls"])
    assert set(active["urls"]) == {target + path for path in ("/private", "/new")}
    assert active["metadata"]["excluded_urls"] == [target + "/shared"]
    public_seeds = _dast_seed_guidance(session, project.id, target, isolate_context=True)
    public = _dast_active_guidance(session, project.id, target, None, 1, target, "demo",
                                   context_key=public_key, allowed_seed_urls=public_seeds["eligible_urls"])
    assert set(public["urls"]) == {target + "/shared", target + "/public"}


def test_incremental_does_not_exclude_url_with_known_unattempted_method():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    previous = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_target_snapshot=target,
        dast_discovery_json=json.dumps({"active_routes": {"context_key": "same-context",
            "receipt_available": True, "evidence": "zap_har_after_active_marker", "attempted": [
                {"method": "GET", "url": target + "/submit"},
            ]}}),
    )
    session.add(previous)
    for method in ("GET", "POST"):
        session.add(DastEndpointInventory(
            project_id=project.id, repository_generation=1, origin_scope="target", target_key=target,
            method=method, path="/submit", source_dast=1, observed_by_zap=1,
            seed_eligible=1 if method == "GET" else 0,
        ))
    session.commit()
    result = _dast_active_guidance(session, project.id, target, None, 1, target, "fast", context_key="same-context")
    assert target + "/submit" not in result["metadata"]["excluded_urls"]


def test_dast_seed_history_is_isolated_by_account_and_only_uses_completed_runs(monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-context-key")
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    auth = {"mode": "form", "username": "account-one", "login_url": target + "/login"}
    context_key = _dast_auth_context_key(project.id, auth, None, target, None)
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
                  dast_target_snapshot=target, dast_discovery_json=json.dumps({
                      "auth_context_key": context_key,
                      "requests": {"items": [{"method": "GET", "url": target + "/private"}]},
                  }))
    session.add(run); session.commit()
    upsert_endpoint_entries(session, project.id, entries_from_discovery(
        json.loads(run.dast_discovery_json), target), run.id)
    session.commit()
    same = _dast_seed_guidance(session, project.id, target, auth=auth, isolate_context=True)
    other = _dast_seed_guidance(session, project.id, target,
                                auth={**auth, "username": "account-two"}, isolate_context=True)
    public = _dast_seed_guidance(session, project.id, target, isolate_context=True)
    assert target + "/private" in same["urls"]
    assert target + "/private" not in other["urls"]
    assert target + "/private" not in public["urls"]
    assert "account-one" not in json.dumps(same["metadata"])
    run.status = "stopped"; session.commit()
    assert target + "/private" not in _dast_seed_guidance(
        session, project.id, target, auth=auth, isolate_context=True)["urls"]


def test_incremental_active_guidance_never_plans_unsafe_inventory_history():
    """Discovery history must not turn dynamic or dangerous paths into Active seeds."""
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    target_snapshot = "http://localhost:3000"
    session.add_all([
        DastEndpointInventory(project_id=project.id, repository_generation=1,
                              origin_scope="target", target_key=target, method="GET", path="/safe",
                              source_dast=1, observed_by_zap=1, seed_eligible=1),
        DastEndpointInventory(project_id=project.id, repository_generation=1,
                              origin_scope="target", target_key=target, method="GET", path="/orders/{value}",
                              source_dast=1, observed_by_zap=1, seed_eligible=1),
        DastEndpointInventory(project_id=project.id, repository_generation=1,
                              origin_scope="target", target_key=target, method="GET", path="/logout",
                              source_dast=1, observed_by_zap=1, seed_eligible=1),
    ])
    session.commit()

    guidance = _dast_active_guidance(
        session, project.id, target, None, 1, target_snapshot, "fast",
    )

    assert guidance["urls"] == [target + "/safe"]
    assert guidance["metadata"]["planned_total"] == 1


def test_new_dast_discovery_counts_active_only_risks_without_touching_workflow():
    """A dashboard discovery metric must not depend on same-profile diff state."""
    now = datetime.now(timezone.utc)
    old_baseline = SimpleNamespace(
        id=1, created_at=now - timedelta(minutes=3),
        findings=[SimpleNamespace(fingerprint="seen-in-baseline", status="pending_verification")],
    )
    latest_baseline = SimpleNamespace(
        id=2, created_at=now - timedelta(minutes=2),
        findings=[SimpleNamespace(fingerprint="seen-in-baseline", status="pending_verification")],
    )
    latest_active = SimpleNamespace(
        id=3, created_at=now - timedelta(minutes=1),
        findings=[
            SimpleNamespace(fingerprint="seen-in-baseline", status="pending_verification"),
            SimpleNamespace(fingerprint="active-only-risk", status="pending_verification"),
        ],
    )

    discovered = newly_discovered_dast_findings(
        [latest_baseline, latest_active],
        [old_baseline, latest_baseline, latest_active],
        lambda findings: findings,
    )

    assert [finding.fingerprint for finding in discovered] == ["active-only-risk"]
    # The helper is read-only: it cannot mark a finding fixed/open/reassigned.
    assert latest_active.findings[1].status == "pending_verification"


def test_discovery_drops_a_path_created_by_duplicate_target_base_joining():
    target = "http://host.docker.internal/Project-Taaza/"
    entries = entries_from_discovery({"urls": [
        "http://host.docker.internal/Project-Taaza/index.php",
        "http://host.docker.internal/Project-Taaza/Project-Taaza/index.php",
    ]}, target)
    assert [(entry["method"], entry["path"]) for entry in entries] == [
        ("GET", "/Project-Taaza/index.php"),
    ]


def test_prune_removes_old_duplicate_base_inventory_observations_only():
    session, project = _project_session()
    target = "http://host.docker.internal/Project-Taaza/"
    session.add_all([
        DastEndpointInventory(
            project_id=project.id, origin_scope="target", target_key=target.rstrip("/"),
            method="GET", path="/Project-Taaza/index.php", source_dast=1,
            observed_by_zap=1, seed_eligible=1,
        ),
        DastEndpointInventory(
            project_id=project.id, origin_scope="target", target_key=target.rstrip("/"),
            method="GET", path="/Project-Taaza/Project-Taaza/index.php", source_dast=1,
            observed_by_zap=1, seed_eligible=1,
        ),
    ])
    session.commit()

    assert prune_repeated_scope_base_observations(session, project.id, target) == 1
    session.commit()
    assert [item.path for item in session.query(DastEndpointInventory).all()] == ["/Project-Taaza/index.php"]


def test_refresh_downgrades_historic_dangerous_filename_seed_without_deleting_evidence():
    session, project = _project_session()
    record = DastEndpointInventory(
        project_id=project.id, origin_scope="target", target_key="http://example.test",
        method="GET", path="/logout.php", source_dast=1, observed_by_zap=1,
        seed_eligible=1,
    )
    session.add(record); session.commit()

    assert refresh_endpoint_seed_safety(session, project.id) == 1
    session.commit()
    saved = session.get(DastEndpointInventory, record.id)
    assert saved is not None and saved.source_dast == 1 and saved.observed_by_zap == 1
    assert saved.seed_eligible == 0


def test_observed_endpoints_are_not_reused_after_target_changes():
    session, project = _project_session()
    historic = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast",
        dast_target_snapshot="http://localhost:3000",
        dast_discovery_json=json.dumps({"urls": ["http://host.docker.internal:3000/app"]}),
    )
    session.add(historic)
    session.commit()
    _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000")
    session.commit()

    changed_target = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3001")
    assert changed_target["urls"] == []


def test_inventory_bootstrap_includes_runs_after_the_first_thirty():
    session, project = _project_session()
    target = "http://host.docker.internal:3000"
    for index in range(35):
        session.add(ScanRun(project_id=project.id, status="completed", scan_scope="dast",
            dast_target_snapshot=target,
            dast_discovery_json=json.dumps({"urls": [f"{target}/page-{index}"]})))
    session.commit()
    result = _dast_seed_guidance(session, project.id, target)
    assert len(result["urls"]) == 35
    assert f"{target}/page-34" in result["urls"]


def test_inventory_isolated_when_one_project_changes_repository_generation():
    session, project = _project_session()
    historic = ScanRun(
        project_id=project.id, repository_generation=1,
        status="completed", scan_scope="dast", dast_target_snapshot="http://localhost:3000",
        dast_discovery_json=json.dumps({"urls": ["http://host.docker.internal:3000/old-repo"]}),
    )
    session.add(historic)
    session.commit()
    original = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000",
                                   repository_generation=1)
    assert original["urls"] == ["http://host.docker.internal:3000/old-repo"]

    # Historic routes cannot seed a changed repository.
    project.repository_generation = 2
    session.query(DastEndpointInventory).filter_by(project_id=project.id).delete()
    session.commit()
    changed = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000",
                                  repository_generation=2)
    assert changed["urls"] == []
    assert endpoint_inventory_summary(session, project.id, 2)["total"] == 0


def test_latest_code_routes_replace_old_candidates_and_keep_dynamic_routes_non_executable():
    session, project = _project_session()
    old_routes = {"items": [
        {"method": "GET", "path": "/old", "file": "routes.ts"},
        {"method": "GET", "path": "/orders/:id", "file": "routes.ts"},
    ]}
    replace_code_route_entries(session, project.id, old_routes, 1)
    new_routes = {"items": [{"method": "GET", "path": "/new", "file": "routes.ts"}]}
    replace_code_route_entries(session, project.id, new_routes, 2)
    session.commit()

    records = session.query(DastEndpointInventory).filter_by(project_id=project.id).all()
    assert [(record.method, record.path, record.seed_eligible) for record in records] == [("GET", "/new", 1)]
    assert entries_from_routes(old_routes)[1]["seed_eligible"] == 0


def test_bootstrap_adds_historic_code_routes_even_when_dast_inventory_already_exists():
    """An upgraded project can have ZAP inventory from before route extraction."""
    session, project = _project_session()
    session.add(DastEndpointInventory(
        project_id=project.id, origin_scope="target", target_key="http://host.docker.internal:3000",
        method="GET", path="/already-observed", source_dast=1, observed_by_zap=1,
        seed_eligible=1,
    ))
    session.add(ScanRun(
        project_id=project.id, status="completed", scan_scope="code",
        code_coverage_json=json.dumps({"routes": {"items": [
            {"method": "GET", "path": "/from-code", "file": "routes.py"},
        ]}}),
    ))
    session.commit()

    guidance = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000")

    assert "http://host.docker.internal:3000/from-code" not in guidance["urls"]
    assert not guidance["metadata"]["code_route_candidates"][0]["eligible"]
    records = {(record.origin_scope, record.path): record
               for record in session.query(DastEndpointInventory).all()}
    assert records[("auto", "/from-code")].source_code == 1
    assert records[("target", "/already-observed")].observed_by_zap == 1


def test_clearing_history_inventory_removes_dast_observations_but_keeps_code_routes():
    session, project = _project_session()
    session.add_all([
        DastEndpointInventory(
            project_id=project.id, origin_scope="target", target_key="http://example.test",
            method="GET", path="/from-zap", source_dast=1, source_site_tree=1,
            observed_by_zap=1, seed_eligible=1,
        ),
        DastEndpointInventory(
            project_id=project.id, origin_scope="auto", target_key="", method="GET",
            path="/from-code", source_code=1, seed_eligible=1,
        ),
    ])
    session.commit()

    assert clear_dast_endpoint_observations(session, project.id) == 1
    session.commit()
    records = session.query(DastEndpointInventory).filter_by(project_id=project.id).all()
    assert [(record.path, record.source_code, record.source_dast, record.observed_by_zap) for record in records] == [
        ("/from-code", 1, 0, 0),
    ]


def test_rebuild_inventory_excludes_deleted_run_and_uses_only_remaining_history():
    """A deleted DAST run must not leave crawl seeds in the derived cache."""
    session, project = _project_session()
    project.dast_target_url = "http://localhost:8000"
    code_run = ScanRun(
        project_id=project.id, status="completed", scan_scope="code", scan_mode="full",
        code_coverage_json=json.dumps({"routes": {"items": [
            {"method": "GET", "path": "/from-code", "file": "urls.py"},
        ]}}),
    )
    deleted_dast = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast",
        dast_target_snapshot="http://localhost:8000",
        dast_discovery_json=json.dumps({"urls": [
            "http://host.docker.internal:8000/only-deleted",
        ]}),
    )
    retained_dast = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast",
        dast_target_snapshot="http://localhost:8000",
        dast_discovery_json=json.dumps({"urls": [
            "http://host.docker.internal:8000/still-present",
        ]}),
    )
    session.add_all([code_run, deleted_dast, retained_dast])
    session.commit()

    # Simulate the stale cache left by an older release before history deletion.
    upsert_endpoint_entries(
        session, project.id,
        entries_from_discovery(json.loads(deleted_dast.dast_discovery_json),
                               "http://host.docker.internal:8000"),
        deleted_dast.id,
    )
    session.commit()

    rebuilt = rebuild_endpoint_inventory_from_history(
        session, project.id, target_snapshot=project.dast_target_url,
        target="http://host.docker.internal:8000", excluded_run_ids=(deleted_dast.id,),
    )
    records = {(record.origin_scope, record.path): record
               for record in session.query(DastEndpointInventory).filter_by(project_id=project.id).all()}

    assert rebuilt["code_run_id"] == code_run.id
    assert rebuilt["dast_runs_replayed"] == 1
    assert ("auto", "/from-code") in records
    assert ("target", "/still-present") in records
    assert ("target", "/only-deleted") not in records
    assert records[("target", "/still-present")].last_seen_run_id == retained_dast.id


def test_openapi_route_inventory_keeps_authorized_origin_and_rejects_other_origin():
    target = "http://example.test:5173"
    extra = "http://example.test:5001"
    discovery = {"openapi_routes": [
        {"method": "GET", "path": "/items", "origin": target},
        {"method": "GET", "path": "/items", "origin": extra},
        {"method": "GET", "path": "/items", "origin": "http://outside.test"},
    ]}
    entries = entries_from_discovery(discovery, target, extra)
    assert {(item["origin_scope"], item["path"]) for item in entries} == {
        ("target", "/items"), ("extra", "/items")}


def test_openapi_route_classification_does_not_leak_to_other_origin():
    from dast.dast_coverage import summarize_dast_discovery_by_origin
    target, extra = "http://example.test:5173", "http://example.test:5001"
    discovery = {"urls": [target + "/items", extra + "/items"],
                 "openapi_routes": [{"method": "GET", "path": "/items", "origin": extra}]}
    groups = {group["origin"]: group for group in summarize_dast_discovery_by_origin(discovery)}
    assert groups[target]["web_other_url_count"] == 1
    assert groups[extra]["api_url_count"] == 1


def test_coverage_distinguishes_openapi_candidates_from_zap_observations():
    session, project = _project_session()
    target = "http://host.docker.internal:8000"
    routes = openapi_route_metadata({
        "openapi": "3.1.0",
        "paths": {
            "/products": {"get": {}, "post": {}},
            "/products/{productId}": {"get": {}},
        },
    })
    upsert_endpoint_entries(session, project.id, entries_from_openapi_routes(routes, target))
    session.commit()

    records = {(item.method, item.path): item for item in session.query(DastEndpointInventory).all()}
    assert coverage_state(records[("GET", "/products")])["key"] == "not_observed"
    assert coverage_state(records[("POST", "/products")])["key"] == "needs_manual_input"
    assert coverage_state(records[("GET", "/products/{productId}")])["key"] == "needs_manual_input"
    summary = endpoint_inventory_summary(session, project.id)
    assert summary["not_observed"] == 1
    assert summary["needs_manual_input"] == 2

    # Preserve both OpenAPI and ZAP provenance.
    discovery = {
        "requests": {"items": [{"method": "GET", "url": f"{target}/products"}]},
        "openapi_routes": routes,
    }
    upsert_endpoint_entries(session, project.id, entries_from_discovery(discovery, target), run_id=7)
    session.commit()
    observed = session.query(DastEndpointInventory).filter_by(method="GET", path="/products").one()
    assert observed.source_openapi == 1 and observed.observed_by_zap == 1
    assert coverage_state(observed)["key"] == "observed"


def _capture_seed_metadata(monkeypatch, target, urls, metadata, *, extra=None, selected=None):
    """Record the generated requestor list without starting Docker or sending requests."""
    from pathlib import Path
    from scanning import pipeline

    requested = []
    def capture(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        plan = json.loads((directory / "automation-plan.json").read_text(encoding="utf-8"))
        requested.extend(entry["url"] for job in plan["jobs"] if job["type"] == "requestor"
                         for entry in job.get("requests", []))
        (directory / "report.json").write_text('{"site": []}', encoding="utf-8")
        (directory / "discovered-urls.txt").write_text(target + "/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    monkeypatch.setattr(pipeline.subprocess, "run", capture)
    result = pipeline.run_zap_scan(
        target, profile="baseline" if selected is None else "active", scan_preset="demo",
        target_type="auto", extra_origin=extra, seed_urls=urls, seed_guidance=metadata,
        active_route_urls=selected, active_guidance={"mode": "incremental"} if selected is not None else None,
    )
    return requested, result.discovery["scan_guidance"]


def test_duplicate_code_and_dast_source_keeps_following_url_and_provenance(monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "isolated-seed-test")
    session, project = _project_session()
    target = "http://example.test"
    routes = {"items": [{"method": "GET", "path": "/alpha", "file": "web.py",
                          "source_kind": "source_code", "mount_unknown": False}]}
    code = ScanRun(project_id=project.id, scan_scope="code", scan_mode="full", status="completed",
                   code_coverage_json=json.dumps({"routes": routes}))
    session.add(code)
    session.flush()
    upsert_endpoint_entries(session, project.id, entries_from_routes(routes), code.id)
    context = _dast_auth_context_key(project.id, None, code.id, target)
    earlier = []
    for paths in (["/alpha", "/books"], ["/help"]):
        data = {"auth_context_key": context, "auth_context_kind": "public",
                "urls": [target + p for p in paths], "requests": {"items": []}}
        run = ScanRun(project_id=project.id, scan_scope="dast", scan_profile="baseline", status="completed",
                      dast_target_snapshot=target, dast_discovery_json=json.dumps(data))
        session.add(run)
        session.flush()
        upsert_endpoint_entries(session, project.id, entries_from_discovery(data, target), run.id)
        earlier.append(run.id)
    session.commit()
    prepared = _dast_seed_guidance(session, project.id, target, isolate_context=True)
    urls = [target + p for p in ("/alpha", "/books", "/help")]
    assert prepared["urls"] == urls
    metadata = prepared["metadata"]
    assert sum(r["url"] == urls[0] for r in metadata["seed_routes"]) == 2
    requested, saved = _capture_seed_metadata(monkeypatch, target, urls, metadata)
    assert requested == urls
    rows = saved["seed_routes"]
    assert [r["url"] for r in rows] == urls
    assert [r["sources"] for r in rows[1:]] == [["DAST trước"], ["DAST trước"]]
    assert set(rows[0]["sources"]) == {"Route Code Scan", "DAST trước"}
    assert rows[0]["source_files"] == ["web.py"]
    assert [r["source_run_id"] for r in rows] == [earlier[0], earlier[0], earlier[1]]
    assert rows[0]["code_run_id"] == code.id and "code_run_id" not in rows[1]
    assert saved["from_endpoint_inventory"] == saved["total"] == 3
    assert saved["from_code_routes"] == 1 and saved["from_previous_discovered_urls"] == 3
    assert saved["previous_dast_run_id"] == earlier[-1]
    session.close()


def test_selected_seed_provenance_survives_reorder_two_origins_and_display_mask(monkeypatch):
    from copy import deepcopy
    from urllib.parse import urlsplit

    target, extra = "http://example.test:3100", "http://example.test:8100"
    urls = [target + "/docs", extra + "/docs", target + "/docs/", target + "/page/101", target + "/page/102"]
    rows = [{"method": "GET", "path": urlsplit(url).path, "url": url,
             "sources": ["DAST trước"], "origin_scope": "extra" if url.startswith(extra) else "target",
             "_source_run_id": i + 11, "observed_by_zap": True} for i, url in enumerate(urls)]
    rows.insert(0, dict(rows[0], sources=["Route Code Scan"], origin_scope="auto", _source_run_id=None))
    metadata = {"seed_routes": list(reversed(rows)), "code_run_id": 8}
    original = deepcopy(metadata)
    selected = [urls[4], urls[1], urls[3], urls[0]]
    requested, saved = _capture_seed_metadata(monkeypatch, target, urls, metadata, extra=extra, selected=selected)
    assert requested == selected
    assert metadata == original
    assert saved["total"] == len(saved["seed_routes"]) == len(selected)
    saved_rows = saved["seed_routes"]
    assert saved_rows[0]["url"] == saved_rows[2]["url"] == target + "/page/{value}"
    assert [x.get("source_run_id") for x in saved_rows] == [15, 12, 14, 11]
    assert saved_rows[1]["origin_scope"] == "extra" and saved_rows[1]["sources"] == ["DAST trước"]
    assert saved_rows[-1]["origin_scope"] == "target"
    assert set(saved_rows[-1]["sources"]) == {"DAST trước", "Route Code Scan"}
    assert all("_source_run_id" not in x for x in saved_rows)


def test_seed_sources_do_not_guess_missing_or_conflicting_ids(monkeypatch):
    target = "http://example.test"
    urls = [target + p for p in ("/one", "/two", "/three", "/four")]
    common = {"method": "GET", "origin_scope": "target", "sources": ["DAST trước"]}
    entries = [
        dict(common, path="/two", _source_run_id=31),
        dict(common, path="/one", _source_run_id=11, url=urls[0], source_files=["web.py"]),
        dict(common, path="/one", _source_run_id=11, url=urls[0], source_files=["web.py", "other.py"]),
        dict(common, path="/two", _source_run_id=32),
        dict(common, path="/three", _source_run_id=True),
        dict(common, path="/four", _source_run_id=55, method="POST"),
        dict(common, path="/four", _source_run_id=66, url="http://outside.test/four"),
        dict(common, path="/four", _source_run_id=77, url=target + "/[REDACTED]"),
        dict(common, path="/four", _source_run_id=88, origin_scope="extra", url=urls[3]),
        dict(common, path="/different", _source_run_id=91, url=urls[3]),
        dict(common, path="/[REDACTED]", _source_run_id=92, url=urls[3]),
    ]
    requested, saved = _capture_seed_metadata(
        monkeypatch, target, urls, {"seed_routes": entries, "previous_dast_run_id": 99})
    assert requested == urls
    first, conflict, missing, unrelated = saved["seed_routes"]
    assert first["source_run_id"] == 11 and first["source_files"] == ["web.py", "other.py"]
    assert first["sources"] == ["DAST trước"]
    assert conflict["source_run_id"] is missing["source_run_id"] is None
    assert unrelated["sources"] == ["Danh sách kiểm thử"] and "source_run_id" not in unrelated
    assert saved["from_endpoint_inventory"] == 3
    assert saved["from_previous_dast"] == 3 and saved["total"] == 4
    assert saved["previous_dast_run_id"] == 11
