import json

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from dast_endpoint_inventory import (
    coverage_state, endpoint_inventory_summary, entries_from_discovery,
    entries_from_openapi_routes, entries_from_routes, openapi_route_metadata,
    replace_code_route_entries, upsert_endpoint_entries,
)
from models import Base, DastEndpointInventory, Project, ScanRun, Team
from pipeline import _dast_seed_guidance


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

    # This is the equivalent of editing repo_url in Project settings. Historic
    # rows remain for audit but cannot seed the new repository generation.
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

    # An operation can keep the OpenAPI provenance and subsequently become a
    # ZAP observation. The two facts must not overwrite one another.
    discovery = {
        "requests": {"items": [{"method": "GET", "url": f"{target}/products"}]},
        "openapi_routes": routes,
    }
    upsert_endpoint_entries(session, project.id, entries_from_discovery(discovery, target), run_id=7)
    session.commit()
    observed = session.query(DastEndpointInventory).filter_by(method="GET", path="/products").one()
    assert observed.source_openapi == 1 and observed.observed_by_zap == 1
    assert coverage_state(observed)["key"] == "observed"
