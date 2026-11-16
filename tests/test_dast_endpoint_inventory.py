import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from dast.dast_endpoint_inventory import (
    clear_dast_endpoint_observations, coverage_state, endpoint_inventory_summary, entries_from_discovery,
    entries_from_openapi_routes, entries_from_routes, openapi_route_metadata,
    prune_repeated_scope_base_observations, refresh_endpoint_seed_safety,
    rebuild_endpoint_inventory_from_history, replace_code_route_entries, upsert_endpoint_entries,
)
from dast.dast_coverage import newly_discovered_dast_findings
from models import Base, DastEndpointInventory, Project, ScanRun, Team
from scanning.pipeline import _dast_seed_guidance


def _project_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project)
    session.commit()
    return session, project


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

    assert "http://host.docker.internal:3000/from-code" in guidance["urls"]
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
