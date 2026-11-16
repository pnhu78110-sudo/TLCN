"""Regression checks for the most important SecPipe security flows."""

import json
import os
import re
import tempfile
import hashlib
import hmac
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

# Set before importing app so tests never touch the developer's app.db.
TEST_DB = Path(tempfile.gettempdir()) / "secpipe_pytest.db"
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["SECPIPE_DATABASE_URL"] = f"sqlite:///{TEST_DB.as_posix()}"
os.environ["FLASK_SECRET_KEY"] = "test-only-secret-key"
# UI tests opt in to demo fixtures in their isolated database.
os.environ["SECPIPE_SEED_DEMO"] = "1"

from app import (app, SessionLocal, assign_project_scan_numbers, build_project_report_data, canonical_github_repo_url,
                 normalize_webhook_public_base_url, project_report_markdown, project_report_pdf,
                 _reject_transient_dast_auth_url, _ai_dast_context,
                 _local_runtime_setup_answer, _public_runtime_setup_answer, _manual_fixed_reappearance,
                 _dast_origin_aggregation, _reserve_gemini_request, _dispatch_next_queued_code_scan,
                 _queue_scan, _next_project_scan_display_order, verify_github_signature)  # noqa: E402
from services.ai_service import chat_prompt, compact_assistant_reply, generate_gemini_text  # noqa: E402
from services.ai_service import (finding_evidence_pack, generate_grounded_finding_analysis,
                        generate_grounded_remediation, grounded_remediation_prompt,
                        redact_sensitive_text, remediation_request_bundle, scanner_guidance,
                        validate_evidence_citations)  # noqa: E402
from scanning.diff_logic import apply_diff_to_status, diff_latest_two_runs  # noqa: E402
from dast.dast_coverage import compare_dast_profiles  # noqa: E402
from core.db_migrations import migrate_schema  # noqa: E402
from models import (AIChatMessage, AIExplanationVersion, AIUsageEvent, AuditLog, Base, DastEndpointInventory, Finding, FindingComment,
                    FindingStatusLog, Notification, PendingCodeChange, Project, ScanRun, ScanToolRun, Team, TeamMember, User)  # noqa: E402
from core.auth import hash_password, password_policy_error  # noqa: E402
from scanning.pipeline import (  # noqa: E402
    _find_dependency_line, _get_api_auth_header, _redact_scan_diagnostic, _write_client_spider_plan, ScanStopped,
    _scan_stop_check, _run_interruptible,
    _configure_form_plan, _dast_scope_regex, _is_dast_url_in_scope, _prepare_form_auth_for_zap,
    _write_zap_form_auth_context, _write_zap_scope_context, parse_dast_form_extra_fields, resolve_code_scan_scope,
    _run_json_command, _not_applicable, normalize_dast_target, validate_dast_target, run_full_scan, run_zap_scan, ScannerError,
    cleanup_repo, clone_repo,
)
from core.security import (MemoryRateLimiter, environment_is_production, rate_limiter,
                           security_response_headers, validate_production_debug,
                           validate_production_secret, trusted_proxy_hops)  # noqa: E402
from core.secrets_store import decrypt_secret, encrypt_secret  # noqa: E402
from repository.push_changes import parse_selected_paths, summarize_push_payload  # noqa: E402
from routes.collaboration_routes import _assignment_due_from_form  # noqa: E402


def csrf_from(response):
    match = re.search(r"name='_csrf_token'.*?value=t", response.get_data(as_text=True))
    # Read the JS token from the signed test session.
    assert match
    return None


def session_csrf(client):
    client.get("/login")
    with client.session_transaction() as flask_session:
        return flask_session["_csrf_token"]


def test_extracted_route_modules_keep_public_endpoint_names():
    endpoints = {rule.endpoint for rule in app.url_map.iter_rules()}
    expected = {
        "overview", "dast_inventory", "findings_list", "finding_detail", "finding_evidence_receipt",
        "index", "empty_workspace", "login", "register", "verify_email", "resend_verification_email",
        "forgot_password", "reset_password", "resend_password_reset_otp", "logout",
        "team_detail", "add_team_member", "update_team_member_role",
        "transfer_team_owner", "remove_team_member", "create_project", "project_settings", "delete_project",
        "project_reports", "export_project_report_markdown", "export_project_report_pdf",
        "github_webhook", "scan_now", "scan_confirmed_push_change", "scan_dast_now", "check_project_dast_readiness",
        "configure_dast",
        "stop_scan_run", "cancel_scan_run", "delete_scan_run", "delete_scan_history",
        "assign_finding", "accept_finding_assignment", "decline_finding_assignment",
        "request_finding_reassignment", "submit_finding_verification",
        "project_notifications", "read_all_notifications", "read_notification",
        "add_finding_comment", "rate_ai_explanation", "update_status",
        "generate_finding_remediation", "generate_finding_explanation", "ask_ai_about_finding",
        "assistant_chat", "assistant_chat_history", "assistant_chat_message",
    }
    assert expected <= endpoints


def test_templates_only_reference_registered_literal_endpoints():
    """A route extraction must not leave a stale ``url_for`` in a template."""
    endpoint_names = {rule.endpoint for rule in app.url_map.iter_rules()}
    references = {}
    pattern = re.compile(r'''url_for\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']''')
    for template_path in (Path(__file__).resolve().parents[1] / "templates").glob("*.html"):
        names = sorted(set(pattern.findall(template_path.read_text(encoding="utf-8"))))
        if names:
            references[template_path.name] = names
    missing = {
        template: sorted(name for name in names if name not in endpoint_names)
        for template, names in references.items()
    }
    missing = {template: names for template, names in missing.items() if names}
    assert not missing, f"Template references missing endpoints: {missing}"


@pytest.mark.parametrize(("password", "message"), [
    ("Aa1!short", "từ 12 đến 256"),
    ("SENTRIAI2026!", "chữ thường"),
    ("sentriai2026!", "chữ hoa"),
    ("SentriAIpolicy!", "chữ số"),
    ("SentriAI2026", "ký hiệu đặc biệt"),
    ("Aa1!" + "x" * 253, "từ 12 đến 256"),
])
def test_password_policy_rejects_each_missing_requirement(password, message):
    assert message in (password_policy_error(password) or "")


def test_password_policy_accepts_a_strong_password():
    assert password_policy_error("SentriAI!2026") is None


def test_password_forms_show_live_requirements_without_relying_on_submission():
    with app.test_request_context("/"):
        register = app.jinja_env.get_template("register.html").render()
        reset = app.jinja_env.get_template("reset_password.html").render(email="test@example.test")
    for page in (register, reset):
        assert "data-password-policy" in page
        assert "data-password-feedback" in page
        assert "password-policy.js" in page
        assert 'minlength="12"' in page and 'maxlength="256"' in page


def test_authenticated_user_without_project_sees_an_empty_workspace():
    rate_limiter._events.clear()
    db = SessionLocal()
    user = User(
        name="No Project User", email="no.project@example.test",
        password_hash=hash_password("Existing-pass-123"), is_email_verified=1,
    )
    db.add(user)
    db.commit()
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "no.project@example.test", "password": "Existing-pass-123", "_csrf_token": token,
    }).status_code == 302
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/workspace")
    page = client.get("/workspace")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "Chưa có dữ liệu quét." in body
    assert "Git repository URL" not in body


def test_owner_can_delete_an_inactive_project_with_its_project_data():
    """The destructive action must not leave direct project foreign keys behind."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Delete Project Owner", email="delete.project.owner@example.test",
        password_hash=hash_password("Delete-project-123!"), is_email_verified=1,
    )
    team = Team(name="Delete Project Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Remove Me", repo_url="https://example.test/remove-me")
    db.add(project)
    db.flush()
    run = ScanRun(
        project_id=project.id, repository_generation=project.repository_generation,
        scan_scope="code", status="completed",
    )
    db.add(run)
    db.flush()
    finding = Finding(
        scan_run_id=run.id, tool="semgrep", severity="medium", title="Delete project finding",
        fingerprint="delete-project-finding", raw_output=json.dumps({"severity": "WARNING"}),
    )
    db.add(finding)
    db.flush()
    db.add_all([
        DastEndpointInventory(project_id=project.id, repository_generation=1, path="/health"),
        Notification(user_id=owner.id, project_id=project.id, finding_id=finding.id, message="Delete me"),
        AIChatMessage(project_id=project.id, user_id=owner.id, role="user", content="Delete me"),
        AIUsageEvent(project_id=project.id, user_id=owner.id, action="assistant_chat"),
        AuditLog(team_id=team.id, project_id=project.id, actor_user_id=owner.id, action="project.created"),
    ])
    db.commit()
    project_id = project.id
    team_id = team.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "delete.project.owner@example.test",
        "password": "Delete-project-123!",
        "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(
        f"/project/{project_id}/delete", data={"_csrf_token": token}, follow_redirects=False,
    )
    assert response.status_code == 302

    db = SessionLocal()
    assert db.get(Project, project_id) is None
    assert not db.query(ScanRun).filter_by(project_id=project_id).count()
    assert not db.query(DastEndpointInventory).filter_by(project_id=project_id).count()
    assert not db.query(Notification).filter_by(project_id=project_id).count()
    assert not db.query(AIChatMessage).filter_by(project_id=project_id).count()
    assert not db.query(AIUsageEvent).filter_by(project_id=project_id).count()
    assert not db.query(AuditLog).filter_by(project_id=project_id).count()
    assert db.query(AuditLog).filter_by(team_id=team_id, action="project.deleted").count() == 1
    SessionLocal.remove()


def test_owner_cannot_delete_project_while_a_scan_is_active():
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Active Delete Owner", email="active.delete.owner@example.test",
        password_hash=hash_password("Active-delete-123!"), is_email_verified=1,
    )
    team = Team(name="Active Delete Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Active Scan", repo_url="https://example.test/active-delete")
    db.add(project)
    db.flush()
    db.add(ScanRun(project_id=project.id, scan_scope="dast", scan_profile="baseline", status="running"))
    db.commit()
    project_id = project.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "active.delete.owner@example.test",
        "password": "Active-delete-123!",
        "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(
        f"/project/{project_id}/delete", data={"_csrf_token": token}, follow_redirects=True,
    )
    assert "Không thể xóa dự án khi còn lượt quét đang chạy." in response.get_data(as_text=True)
    db = SessionLocal()
    assert db.get(Project, project_id) is not None
    SessionLocal.remove()


def test_assignment_due_date_defaults_to_end_of_day_and_accepts_optional_time():
    vietnam = ZoneInfo("Asia/Ho_Chi_Minh")
    date_value = (datetime.now(vietnam) + timedelta(days=2)).date().isoformat()
    end_of_day = _assignment_due_from_form(date_value)
    custom_time = _assignment_due_from_form(date_value, "09:30")
    assert end_of_day.replace(tzinfo=timezone.utc).astimezone(vietnam).strftime("%H:%M") == "23:59"
    assert custom_time.replace(tzinfo=timezone.utc).astimezone(vietnam).strftime("%H:%M") == "09:30"


def test_owner_navigation_and_report_exports_share_the_live_data_flow():
    """Smoke-test the owner journey most likely to drift during route refactors."""
    rate_limiter._events.clear()
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    })
    assert login.status_code == 302

    db_session = SessionLocal()
    finding = db_session.query(Finding).join(ScanRun).filter(ScanRun.project_id == 1).first()
    scan_run = db_session.query(ScanRun).filter_by(project_id=1).first()
    assert finding and scan_run
    finding_id, scan_run_id = finding.id, scan_run.id
    SessionLocal.remove()

    pages = [
        "/project/1",
        f"/project/1?scan_detail={scan_run_id}",
        "/project/1/findings",
        f"/project/1/findings/{finding_id}",
        "/project/1/notifications",
        "/project/1/assistant",
        "/project/1/dast-inventory",
        "/project/1/settings",
        "/project/1/reports",
    ]
    for url in pages:
        response = client.get(url)
        assert response.status_code == 200, url

    markdown = client.get("/project/1/reports/markdown")
    assert markdown.status_code == 200
    assert markdown.mimetype == "text/markdown"
    assert "Nguồn số liệu" in markdown.get_data(as_text=True)
    assert "Content-Disposition" in markdown.headers

    pdf = client.get("/project/1/reports/pdf")
    assert pdf.status_code == 200
    assert pdf.mimetype == "application/pdf"
    assert pdf.data.startswith(b"%PDF")

    selected_report = client.get(f"/project/1/reports?run_id={scan_run_id}")
    assert selected_report.status_code == 200
    assert "Báo cáo theo lượt quét" in selected_report.get_data(as_text=True)
    selected_markdown = client.get(f"/project/1/reports/markdown?run_id={scan_run_id}")
    assert selected_markdown.status_code == 200
    assert "Nguồn số liệu: evidence của đúng lượt quét đã chọn." in selected_markdown.get_data(as_text=True)
    selected_pdf = client.get(f"/project/1/reports/pdf?run_id={scan_run_id}")
    assert selected_pdf.status_code == 200
    assert selected_pdf.data.startswith(b"%PDF")


def test_saving_sla_settings_recalculates_open_finding_deadlines():
    """Changing an SLA must not leave an open finding on its former deadline."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="SLA Owner", email="sla.owner@example.test",
        password_hash=hash_password("owner-pass"), is_email_verified=1,
    )
    team = Team(name="SLA Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(
        team_id=team.id, name="SLA Project", repo_url="https://example.test/sla",
        sla_critical_hours=24, sla_high_hours=24, sla_medium_hours=24,
    )
    db.add(project)
    db.flush()
    detected_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    run = ScanRun(
        project_id=project.id, repository_generation=project.repository_generation,
        scan_scope="code", status="completed", created_at=detected_at,
    )
    db.add(run)
    db.flush()
    findings = [
        Finding(
            scan_run_id=run.id, tool="semgrep", severity=severity,
            title=f"SLA refresh {severity}", fingerprint=f"sla-refresh-{severity}",
            raw_output=json.dumps({"severity": severity.upper()}),
            created_at=detected_at,
            due_at=(detected_at + timedelta(hours=24)) if severity != "low" else None,
        )
        for severity in ("critical", "high", "medium", "low")
    ]
    db.add_all(findings)
    db.commit()
    project_id = project.id
    finding_ids = {finding.severity: finding.id for finding in findings}
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "sla.owner@example.test", "password": "owner-pass", "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(f"/project/{project_id}/settings", data={
        "name": "SLA Project",
        "repo_url": "https://example.test/sla",
        "sla_critical_hours": "200",
        "sla_high_hours": "400",
        "sla_medium_hours": "800",
        "block_release_severity": "critical",
        "code_scan_include_paths": "",
        "code_scan_exclude_paths": "",
        "_csrf_token": token,
    })
    assert response.status_code == 302

    db = SessionLocal()
    for severity, hours in {"critical": 200, "high": 400, "medium": 800}.items():
        refreshed = db.get(Finding, finding_ids[severity])
        expected_due = detected_at + timedelta(hours=hours)
        actual_due = refreshed.due_at.replace(tzinfo=timezone.utc)
        assert abs((actual_due - expected_due).total_seconds()) < 1
        assert actual_due > datetime.now(timezone.utc)
    assert db.get(Finding, finding_ids["low"]).due_at is None
    SessionLocal.remove()


def test_new_team_collaborator_is_added_as_verified_member_by_default():
    """Adding a teammate must grant the collaboration role, not read-only access."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Team Owner", email="team.owner@example.test",
        password_hash=hash_password("owner-pass"), is_email_verified=1,
    )
    collaborator = User(
        name="Team Collaborator", email="team.collaborator@example.test",
        password_hash=hash_password("member-pass"), is_email_verified=1,
    )
    team = Team(name="Collaboration Team")
    db.add_all([owner, collaborator, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    db.add(Project(team_id=team.id, name="Collaboration Project", repo_url="https://example.test/team"))
    db.commit()
    team_id, collaborator_id = team.id, collaborator.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "team.owner@example.test", "password": "owner-pass", "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(f"/team/{team_id}/members", data={
        "email": "team.collaborator@example.test",
        # A crafted request cannot add someone as a read-only collaborator.
        "role": "viewer",
        "_csrf_token": token,
    })
    assert response.status_code == 302

    db = SessionLocal()
    membership = db.query(TeamMember).filter_by(team_id=team_id, user_id=collaborator_id).one()
    assert membership.role == "member"
    SessionLocal.remove()


def test_assignment_requires_acceptance_then_owner_verification():
    """A finding cannot become fixed before assignee evidence and owner review."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Workflow Owner", email="workflow.owner@example.test",
        password_hash=hash_password("owner-pass"), is_email_verified=1,
    )
    team = Team(name="Workflow Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Workflow Project", repo_url="https://example.test/workflow")
    db.add(project)
    db.flush()
    owner_id, team_id, project_id = owner.id, team.id, project.id
    repository_generation = project.repository_generation
    member = User(
        name="Assignment Member", email="assignment.member@example.test",
        password_hash=hash_password("member-pass"), is_email_verified=1,
    )
    db.add(member)
    db.flush()
    db.add(TeamMember(team_id=team_id, user_id=member.id, role="member"))
    run = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope="code", status="completed", created_at=datetime.now(timezone.utc) - timedelta(minutes=2),
    )
    db.add(run)
    db.flush()
    finding = Finding(
        scan_run_id=run.id, tool="bandit", severity="high", title="Assignment workflow test",
        fingerprint="assignment-workflow-test", raw_output=json.dumps({"issue_severity": "HIGH"}),
    )
    db.add(finding)
    db.commit()
    member_id, run_id, finding_id = member.id, run.id, finding.id
    SessionLocal.remove()

    owner_client = app.test_client()
    owner_token = session_csrf(owner_client)
    assert owner_client.post("/login", data={
        "email": "workflow.owner@example.test", "password": "owner-pass", "_csrf_token": owner_token,
    }).status_code == 302
    owner_token = session_csrf(owner_client)
    due_value = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%d")
    assigned = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/assign",
        data={"assignee_user_id": member_id, "assignment_due_at": due_value,
              "assignment_note": "Xử lý ở môi trường demo.", "_csrf_token": owner_token},
    )
    assert assigned.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "assigned"
    assert db.get(Finding, finding_id).assignment_due_at is not None
    SessionLocal.remove()

    member_client = app.test_client()
    member_token = session_csrf(member_client)
    assert member_client.post("/login", data={
        "email": "assignment.member@example.test", "password": "member-pass", "_csrf_token": member_token,
    }).status_code == 302
    member_token = session_csrf(member_client)
    accepted = member_client.post(
        f"/project/{project_id}/findings/{finding_id}/assignment/accept",
        data={"_csrf_token": member_token},
    )
    assert accepted.status_code == 302
    submitted = member_client.post(
        f"/project/{project_id}/findings/{finding_id}/submit-verification",
        data={"verification_note": "Đã sửa, chạy test và quét lại ở môi trường thử nghiệm.",
              "_csrf_token": member_token},
    )
    assert submitted.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "pending_verification"
    assert db.query(FindingComment).filter_by(finding_id=finding_id).count() == 1
    assert db.query(Notification).filter_by(finding_id=finding_id, user_id=owner_id).count() >= 1
    SessionLocal.remove()
    detail = owner_client.get(f"/project/{project_id}/findings/{finding_id}")
    assert detail.status_code == 200
    assert "Chưa có lượt quét hoàn tất mới" in detail.get_data(as_text=True)

    blocked = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đã review thay đổi và đối chiếu kết quả kiểm thử.",
              "_csrf_token": owner_token},
    )
    assert blocked.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "pending_verification"
    detected_rescan = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope="code", scan_mode="full", status="completed",
        created_at=datetime.now(timezone.utc) + timedelta(seconds=30),
    )
    db.add(detected_rescan)
    db.flush()
    db.add(ScanToolRun(scan_run_id=detected_rescan.id, tool="bandit", status="completed"))
    db.add(Finding(
        scan_run_id=detected_rescan.id, tool="bandit", severity="high", title="Assignment workflow test",
        fingerprint="assignment-workflow-test", raw_output=json.dumps({"issue_severity": "HIGH"}),
    ))
    db.commit()
    detected_rescan_id = detected_rescan.id
    SessionLocal.remove()

    still_present = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đối chiếu lượt quét lại.", "_csrf_token": owner_token},
    )
    assert still_present.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "in_progress"
    SessionLocal.remove()
    resubmitted = member_client.post(
        f"/project/{project_id}/findings/{finding_id}/submit-verification",
        data={"verification_note": "Đã sửa lần hai và yêu cầu quét lại.", "_csrf_token": member_token},
    )
    assert resubmitted.status_code == 302

    db = SessionLocal()
    clean_rescan = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope="code", scan_mode="full", status="completed",
        created_at=datetime.now(timezone.utc) + timedelta(minutes=1),
    )
    db.add(clean_rescan)
    db.flush()
    db.add(ScanToolRun(scan_run_id=clean_rescan.id, tool="bandit", status="completed"))
    db.commit()
    clean_rescan_id = clean_rescan.id
    SessionLocal.remove()

    verified = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đã review thay đổi và đối chiếu lượt quét lại.",
              "_csrf_token": owner_token},
    )
    assert verified.status_code == 302
    db = SessionLocal()
    try:
        assert db.get(Finding, finding_id).status == "fixed"
        assert db.query(FindingStatusLog).filter_by(finding_id=finding_id).count() >= 3
        assert db.query(Notification).filter_by(finding_id=finding_id, user_id=member_id).count() >= 1
    finally:
        db.query(Notification).filter_by(finding_id=finding_id).delete()
        db.query(FindingComment).filter_by(finding_id=finding_id).delete()
        db.query(FindingStatusLog).filter_by(finding_id=finding_id).delete()
        db.query(Finding).filter(Finding.scan_run_id.in_([run_id, detected_rescan_id, clean_rescan_id])).delete()
        db.query(ScanToolRun).filter(ScanToolRun.scan_run_id.in_([run_id, detected_rescan_id, clean_rescan_id])).delete()
        db.query(ScanRun).filter(ScanRun.id.in_([run_id, detected_rescan_id, clean_rescan_id])).delete()
        db.query(AuditLog).filter_by(project_id=project_id).delete()
        db.query(TeamMember).filter_by(team_id=team_id, user_id=member_id).delete()
        db.query(TeamMember).filter_by(team_id=team_id, user_id=owner_id).delete()
        db.query(Project).filter_by(id=project_id).delete()
        db.query(Team).filter_by(id=team_id).delete()
        db.query(User).filter_by(id=member_id).delete()
        db.query(User).filter_by(id=owner_id).delete()
        db.commit()
        db.close()


def test_dast_origin_aggregation_exposes_only_safe_count():
    finding = Finding(
        tool="zap",
        raw_output=json.dumps({
            "aggregation": {
                "kind": "origin_configuration", "affected_url_count": 42,
                "request": "Authorization: should-not-be-exposed",
            },
        }),
    )
    assert _dast_origin_aggregation(finding) == {
        "affected_url_count": 42,
        "note": "Cùng cấu hình HTTP/header được ZAP ghi nhận trên nhiều URL của một origin; SentriAI gộp thành một finding để tránh đếm lặp.",
    }
    assert _dast_origin_aggregation(Finding(tool="bandit", raw_output="{}")) is None


def test_csrf_blocks_missing_token_and_allows_login_form():
    client = app.test_client()
    blocked = client.post("/login", data={"email": "nobody@example.com", "password": "bad"})
    assert blocked.status_code == 400

    token = session_csrf(client)
    allowed = client.post("/login", data={"email": "nobody@example.com", "password": "bad", "_csrf_token": token})
    assert allowed.status_code == 200


def test_browser_security_headers_and_authenticated_no_store_policy():
    client = app.test_client()
    response = client.get("/login")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" not in response.headers

    client.get("/")
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    }).status_code == 302
    protected = client.get("/project/1")
    assert protected.headers["Cache-Control"] == "no-store"


def test_security_deployment_helpers_fail_closed_only_in_production():
    assert not environment_is_production({"SENTRIAI_ENV": "development"})
    assert environment_is_production({"SENTRIAI_ENV": "production"})
    validate_production_secret(None, {"SENTRIAI_ENV": "development"})
    with pytest.raises(RuntimeError):
        validate_production_secret("too-short", {"SENTRIAI_ENV": "production"})
    validate_production_secret("x" * 32, {"SENTRIAI_ENV": "production"})
    assert "Strict-Transport-Security" in security_response_headers(https_enabled=True)


def test_trusted_proxy_hops_is_explicit_and_bounded():
    assert trusted_proxy_hops({}) == 0
    assert trusted_proxy_hops({"SENTRIAI_TRUST_PROXY_HOPS": "1"}) == 1
    with pytest.raises(RuntimeError, match="SENTRIAI_TRUST_PROXY_HOPS"):
        trusted_proxy_hops({"SENTRIAI_TRUST_PROXY_HOPS": "outside"})
    with pytest.raises(RuntimeError, match="SENTRIAI_TRUST_PROXY_HOPS"):
        trusted_proxy_hops({"SENTRIAI_TRUST_PROXY_HOPS": "4"})


def test_production_rejects_flask_debug():
    with pytest.raises(RuntimeError, match="FLASK_DEBUG"):
        validate_production_debug({"SENTRIAI_ENV": "production", "FLASK_DEBUG": "1"})
    validate_production_debug({"SENTRIAI_ENV": "development", "FLASK_DEBUG": "1"})


def test_dast_scan_rejects_a_legacy_target_configuration_before_queueing():
    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    }).status_code == 302
    db_session = SessionLocal()
    project = Project(
        team_id=1, name="Legacy DAST", repo_url="https://github.com/example/legacy",
        dast_enabled=1, dast_authorized=1, dast_target_url="http://localhost:8000",
        dast_target_type="web",
    )
    db_session.add(project)
    db_session.commit()
    project_id = project.id
    SessionLocal.remove()

    response = client.post(
        f"/project/{project_id}/scan-dast", data={"_csrf_token": session_csrf(client)},
        follow_redirects=True,
    )
    assert "Cấu hình DAST này thuộc luồng cũ" in response.get_data(as_text=True)
    assert not SessionLocal().query(ScanRun).filter_by(project_id=project_id).count()


def test_public_dast_mode_rejects_hostname_that_resolves_to_private_ip(monkeypatch):
    monkeypatch.setenv("DAST_ALLOW_PRIVATE_TARGETS", "0")
    monkeypatch.setattr(
        "scanning.pipeline.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("10.12.0.9", 0))],
    )
    with pytest.raises(ScannerError, match="địa chỉ nội bộ"):
        validate_dast_target("https://scan.example.test")

    monkeypatch.setattr(
        "scanning.pipeline.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("8.8.8.8", 0))],
    )
    assert validate_dast_target("https://scan.example.test") == "https://scan.example.test"


def test_viewer_cannot_start_scan_even_with_csrf():
    client = app.test_client()
    client.get("/")  # seeds isolated demo database
    token = session_csrf(client)
    login = client.post("/login", data={"email": "gvhd@school.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302
    token = session_csrf(client)
    denied = client.post("/project/1/scan-now", data={"_csrf_token": token})
    assert denied.status_code == 403


def test_dast_inventory_page_shows_only_the_current_project_repository_generation():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302

    db = SessionLocal()
    project = db.get(Project, 1)
    current = DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation,
        origin_scope="target", target_key="http://scan.test", method="GET", path="/safe-current",
        source_dast=1, observed_by_zap=1, seed_eligible=1,
    )
    stale = DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation + 1,
        origin_scope="target", target_key="http://scan.test", method="GET", path="/other-repository",
        source_dast=1, observed_by_zap=1, seed_eligible=1,
    )
    db.add_all([current, stale]); db.commit()
    try:
        response = client.get("/project/1/dast-inventory")
        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert "Endpoint inventory" in body
        assert "/safe-current" in body
        assert "/other-repository" not in body
        assert "ZAP request" in body
        assert "Đã ZAP quan sát" in body
        assert "Tất cả trạng thái ZAP" in body
    finally:
        db.delete(current); db.delete(stale); db.commit(); db.close()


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
    assert "Hướng dẫn clone &amp; chạy repo" in page.get_data(as_text=True)

    monkeypatch.setattr("app.generate_gemini_text", lambda _prompt: pytest.fail("Run Card must bypass Gemini"))
    response = client.post(
        "/project/1/assistant/chat",
        json={"message": "Hãy hướng dẫn clone và chạy repository này"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    assert response.get_json()["answer"] == "RUN CARD: npm.cmd run dev"
    assert response.get_json()["source"] == "repository_run_card"


def test_public_runtime_answer_never_falls_back_to_a_guessed_command(monkeypatch):
    project = Project(name="runtime", repo_url="https://github.com/acme/shop")
    monkeypatch.setattr("app.cached_repository_setup_run_card", lambda _url: "RUN CARD")
    assert _public_runtime_setup_answer(project, "Hướng dẫn chạy project") == "RUN CARD"


def test_owner_cannot_enable_dast_without_explicit_authorization():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    response = client.post("/project/1/dast", data={"_csrf_token": token, "dast_enabled": "1",
                           "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
                           "dast_profile": "baseline"}, follow_redirects=True)
    assert "Cần xác nhận" in response.get_data(as_text=True)
    assert not SessionLocal().get(Project, 1).dast_authorized


def test_owner_cannot_add_backend_without_explicit_origin_authorization():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    project = db.get(Project, 1)
    project.dast_extra_origin = "http://localhost:5001"
    db.commit()
    db.close()
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    response = client.post("/project/1/dast", data={"_csrf_token": token, "dast_enabled": "1",
        "dast_target_url": "http://localhost:5173", "dast_target_type": "auto", "scan_consent": "1",
        "dast_extra_origin": "http://localhost:5001", "dast_profile": "baseline"}, follow_redirects=True)
    assert "xác nhận quyền kiểm thử origin bổ sung" in response.get_data(as_text=True)
    assert not SessionLocal().get(Project, 1).dast_extra_origin


def test_owner_can_save_automatically_detected_oauth2_dast_configuration(monkeypatch):
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    monkeypatch.setattr("app.detect_dast_auth_configuration", lambda *_args, **_kwargs: {
        "mode": "oauth2_password", "login_url": "http://localhost:8000/auth/token",
        "username_field": "username", "password_field": "password",
        "csrf_field": "", "extra_fields": "", "token_path": "access_token",
        "header_name": "Authorization", "header_prefix": "Bearer ",
        "label": "OAuth2 Password Flow", "reason": "test",
    })
    response = client.post("/project/1/dast", data={
        "_csrf_token": token, "dast_enabled": "1", "scan_consent": "1",
        "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
        "dast_profile": "active", "active_scan_consent": "1", "dast_scan_preset": "demo",
        "dast_auth_enabled": "1",
        "dast_auth_login_url": "http://localhost:8000/auth/token",
        "dast_auth_verify_url": "http://localhost:8000/auth/me",
        "dast_auth_username": "demo-user", "dast_auth_password": "demo-password",
    }, follow_redirects=True)
    assert response.status_code == 200
    project = SessionLocal().get(Project, 1)
    assert project.dast_auth_mode == "oauth2_password"
    assert project.dast_auth_token_path == "access_token"
    assert decrypt_secret(project.dast_auth_password_enc) == "demo-password"


def test_owner_can_save_automatically_detected_form_submit_field(monkeypatch):
    # Isolate the process-global login throttling test.
    rate_limiter._events.clear()
    try:
        client = app.test_client()
        client.get("/")
        token = session_csrf(client)
        client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
        with client.session_transaction() as flask_session:
            token = flask_session["_csrf_token"]
        monkeypatch.setattr("app.detect_dast_auth_configuration", lambda *_args, **_kwargs: {
            "mode": "form", "login_url": "http://localhost:8000/app/login.php",
            "username_field": "email", "password_field": "password",
            "csrf_field": "", "extra_fields": "login=", "token_path": "token",
            "header_name": "Authorization", "header_prefix": "Bearer ",
            "label": "Form POST", "reason": "test",
        })
        response = client.post("/project/1/dast", data={
            "_csrf_token": token, "dast_enabled": "1", "scan_consent": "1",
            "dast_target_url": "http://localhost:8000/app/", "dast_target_type": "auto",
            "dast_profile": "baseline", "dast_scan_preset": "balanced",
            "dast_auth_enabled": "1",
            "dast_auth_login_url": "http://localhost:8000/app/login.php",
            "dast_auth_verify_url": "http://localhost:8000/app/dashboard.php",
            "dast_auth_username": "demo-user", "dast_auth_password": "demo-password",
        }, follow_redirects=True)
        assert response.status_code == 200
        project = SessionLocal().get(Project, 1)
        assert project.dast_auth_mode == "form"
        assert project.dast_auth_extra_fields == "login="
    finally:
        rate_limiter._events.clear()


def test_rate_limiter_window():
    limiter = MemoryRateLimiter()
    assert limiter.allowed("login:test", 2, 60)
    assert limiter.allowed("login:test", 2, 60)
    assert not limiter.allowed("login:test", 2, 60)


def test_dast_localhost_is_rewritten_for_zap_docker():
    assert normalize_dast_target("http://localhost:3000") == "http://host.docker.internal:3000"
    assert normalize_dast_target("https://example.org") == "https://example.org"
    with pytest.raises(Exception):
        normalize_dast_target("not-a-url")


def test_dast_rejects_nextjs_rsc_request_as_a_durable_auth_url():
    with pytest.raises(ScannerError, match="nội bộ Next.js"):
        _reject_transient_dast_auth_url("http://localhost:3000/login?_rsc=volatile", "Login URL")
    _reject_transient_dast_auth_url("http://localhost:3000/login?callbackUrl=%2Fapp", "Login URL")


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
                           {"method": "GET", "path": "/login", "file": "src/app/login/page.tsx"},
                           {"method": "GET", "path": "/app", "file": "src/app/app/page.tsx"},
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
    assert "/login" in context and "/app" in context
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


def test_scan_display_number_starts_at_one_for_each_project():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    first = Project(team=team, name="First", repo_url="https://github.com/example/first")
    second = Project(team=team, name="Second", repo_url="https://github.com/example/second")
    session.add_all([team, first, second]); session.commit()
    session.add_all([
        ScanRun(project_id=first.id, trigger="manual", created_at=datetime(2026, 1, 1, tzinfo=timezone.utc)),
        ScanRun(project_id=second.id, trigger="manual", created_at=datetime(2026, 1, 2, tzinfo=timezone.utc)),
        ScanRun(project_id=first.id, trigger="manual", created_at=datetime(2026, 1, 3, tzinfo=timezone.utc)),
    ])
    session.commit()
    first_runs = session.query(ScanRun).filter_by(project_id=first.id).order_by(ScanRun.created_at).all()
    second_run = session.query(ScanRun).filter_by(project_id=second.id).one()
    assign_project_scan_numbers(session, first.id)
    assign_project_scan_numbers(session, second.id)
    assert [run.display_number for run in first_runs] == [1, 2]
    assert second_run.display_number == 1


def test_scan_display_number_reuses_a_deleted_slot_without_rewriting_history():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()

    first = _queue_scan(session, project.id, None, "manual")
    second = _queue_scan(session, project.id, None, "manual")
    third = _queue_scan(session, project.id, None, "manual")
    assert [first.display_order, second.display_order, third.display_order] == [1, 2, 3]

    session.delete(second); session.commit()
    assert _next_project_scan_display_order(session, project.id) == 2
    replacement = _queue_scan(session, project.id, None, "manual")
    assert replacement.display_order == 2
    numbers = assign_project_scan_numbers(session, project.id)
    assert numbers[first.id] == 1
    assert numbers[third.id] == 3
    assert numbers[replacement.id] == 2


def test_overview_template_compiles_after_dast_update():
    assert app.jinja_env.get_template("overview.html") is not None


def test_overview_renders_new_inventory_and_openapi_evidence():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    code = db.query(ScanRun).filter_by(project_id=1, scan_scope="code").order_by(ScanRun.created_at.desc()).first()
    original = code.code_coverage_json
    # Route priority requires verifiable Semgrep evidence.
    next(finding for finding in code.findings if finding.tool == "semgrep").raw_output = json.dumps({"extra": {"severity": "CRITICAL"}})
    code.code_coverage_json = json.dumps({"total": 3, "truncated": False, "excludes": [],
        "counts": {"bandit": {"tool ghi nhận file": 1}},
        "files": [{"path": "routes/orders.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "lỗi phân tích/đọc", "osv-scanner": "chưa xác định"}},
                  {"path": "package-lock.json", "status": {"bandit": "ngoài phạm vi SAST đã chọn", "semgrep": "tool bỏ qua: ignored", "osv-scanner": "nguồn có finding được OSV ghi nhận"}},
                  {"path": "broken.py", "status": {"bandit": "lỗi phân tích/đọc", "semgrep": "chưa xác định (thiếu dữ liệu tool)", "osv-scanner": "chưa xác định"}, "error_details": {"bandit": ["syntax error <parser>"]}}],
        "routes": {"items": [
            {"framework": "NestJS", "method": "GET", "path": "/api/orders", "file": "routes/orders.py", "line": 1, "note": "prefix", "mount_unknown": False},
            {"framework": "NestJS", "method": "GET", "path": "/api/units", "file": "routes/units.py", "line": 2, "note": "prefix", "mount_unknown": False},
            {"framework": "NestJS", "method": "GET", "path": "/api/orders/:id", "file": "routes/orders.py", "line": 3, "note": "route động", "mount_unknown": False}], "notice": "ước lượng", "truncated": True}})
    run = ScanRun(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
        dast_preflight_json=json.dumps({"checks": {"target": {"reachable": True, "http_status": 200}},
            "auth_status": "unverified", "auth_diagnostic": {"verified": False,
                "reason": "authenticated_http_status", "http_status": 401}}),
        dast_discovery_json=json.dumps({"total": 1, "urls": ["http://localhost/api/orders"], "truncated": False,
            "strategy": "automatic", "origins": [], "requests": {"items": [{"method": "GET", "url": "http://localhost/api/units"}], "total": 1, "truncated": False},
            "openapi_import_attempted": True, "openapi_version": "3.1.0",
            "openapi_job": {"job_finished": True, "reported_url_count": 1}}))
    db.add(run); db.commit()
    try:
        response = client.get("/project/1")
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert "Xem chi tiết lượt quét" in body
        assert "ZAP báo job đã kết thúc" not in body
        assert "Critical · ZAP tối đa High" not in body
        assert '<div class="l">Critical</div>' in body
        assert "Chưa xác định" in body
        body = client.get(f"/project/1?scan_detail={run.id}").get_data(as_text=True)
        assert "Đối chiếu route tĩnh" not in body
        assert "3 route trích từ Code Scan" not in body
        assert "Yêu cầu đã ghi nhận" in body
        assert "ALERT THÔ TỪ ZAP" in body
        assert "Quy tắc gộp alert ZAP thành finding" in body
        assert "ZAP báo job đã kết thúc" in body
        code_body = client.get(f"/project/1?scan_detail={code.id}").get_data(as_text=True)
        assert "Kiểm kê 3 file" in code_body
        assert 'data-inventory-tool="bandit"' in code_body
        assert 'data-inventory-tool="semgrep"' in code_body
        assert 'data-inventory-tool="osv-scanner"' in code_body
        assert 'data-inventory-bandit="recorded"' in code_body
        assert 'data-inventory-semgrep="unknown"' in code_body
        assert 'data-inventory-osv-scanner="unknown"' in code_body
        assert 'data-inventory-bandit="not_scanned" data-inventory-semgrep="not_scanned" data-inventory-osv-scanner="recorded"' in code_body
        assert 'data-inventory-bandit="error" data-inventory-semgrep="unknown"' in code_body
        assert "Chi tiết từ bandit:" in code_body
        assert "syntax error &lt;parser&gt;" in code_body
        assert "Không có chi tiết lỗi được lưu cho lượt quét này." in code_body
        assert "Lượt quét này chưa lưu thống kê file loại trừ" in code_body
        assert "Lượt cũ chưa đếm trước khi quét" in code_body

        db = SessionLocal()
        code = db.get(ScanRun, code.id)
        code.code_coverage_json = json.dumps({"total": 3, "truncated": False, "excludes": ["node_modules"],
            "counts": {}, "initial_repository": {"total": 4, "incomplete": False, "walk_error_count": 0},
            "sast_scope_summary": {"default_excluded": 1, "outside_scope": 1,
                "eligible": 1, "walk_incomplete": False, "walk_error_count": 0,
                "default_excluded_dirs": ["node_modules"]},
            "files": [
                {"path": "src/app.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}, "sast_scope_group": "eligible"},
                {"path": "node_modules/dep.py", "status": {"bandit": "chưa xác định", "semgrep": "chưa xác định", "osv-scanner": "nguồn có finding được OSV ghi nhận"}, "sast_scope_group": "default_excluded", "sast_excluded_dir": "node_modules"},
                {"path": "other.py", "status": {"bandit": "ngoài phạm vi SAST đã chọn", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}, "sast_scope_group": "outside_scope"}]})
        db.commit()
        code_body = client.get(f"/project/1?scan_detail={code.id}").get_data(as_text=True)
        assert "Tổng quan file trong repository" in code_body
        assert "TỔNG FILE REPO BAN ĐẦU" in code_body
        assert "<strong>4</strong>" in code_body
        assert "Số ban đầu và số sau quét được đếm ở hai thời điểm" in code_body
        assert 'data-inventory-mode="unrecorded"' not in code_body
        excluded = code_body.split('NGOÀI PHẠM VI', 1)[1]
        assert "node_modules/dep.py" in excluded and "other.py" in excluded
        assert "Trùng thư mục loại trừ: node_modules" in excluded
    finally:
        db = SessionLocal()
        code = db.get(ScanRun, code.id)
        run = db.get(ScanRun, run.id)
        db.delete(run)
        code.code_coverage_json = original
        db.commit()


def test_overview_compares_completed_dast_and_separates_information():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    common = dict(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
                  dast_scan_preset="fast", dast_target_type="auto", dast_target_snapshot="https://repro.example")
    before = ScanRun(**common, created_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    baseline = ScanRun(
        project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="baseline",
        dast_scan_preset="fast", dast_target_type="auto", dast_target_snapshot="https://repro.example",
        created_at=datetime.now(timezone.utc) - timedelta(seconds=30),
    )
    after = ScanRun(**common, created_at=datetime.now(timezone.utc), dast_discovery_json=json.dumps({
        "total": 0, "urls": [], "truncated": False,
        "scan_metadata": {"zap_version": "2.16.1", "image": "zap:stable", "profile": "active",
                          "preset": "fast", "target_type": "auto", "auth_mode": "none",
                          "spider_budget_minutes": 1, "active_budget_minutes": 2,
                          "automation_jobs": ["activeScan"], "active_settings": None}}))
    before.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                               raw_output=json.dumps({"alert": {"riskcode": "2"}}))]
    baseline.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                                 raw_output=json.dumps({"alert": {"riskcode": "2"}}))]
    after.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                              raw_output=json.dumps({"alert": {"riskcode": "2"}})),
                      Finding(tool="zap", severity="informational", status="new", title="Info alert", fingerprint="info",
                              raw_output=json.dumps({"alert": {"riskcode": "0"}}))]
    db.add_all([before, baseline, after]); db.commit()
    try:
        before_display_number = assign_project_scan_numbers(db, 1)[before.id]
        body = client.get("/project/1").get_data(as_text=True)
        assert "1 rủi ro bảo mật · 1 thông tin" in body
        assert "Thông tin đối chiếu cấu hình ZAP" not in body
        body = client.get(f"/project/1?scan_detail={after.id}").get_data(as_text=True)
        assert f"Thay đổi so với lượt #{before_display_number} cùng profile" in body
        assert "So sánh Baseline" in body
        assert "<td>Info alert</td><td>informational</td>" in body
        assert f"/project/1/findings/{after.findings[1].id}" in body
        assert "Phiên bản ZAP từ báo cáo: 2.16.1" in body
        assert "không có nghĩa là đã sửa" in body
        assert "Chưa lưu mức hoàn thành theo từng rule/request" in body
        finding_body = client.get(f"/project/1/findings?scope=dast&run_id={after.id}").get_data(as_text=True)
        assert "CĂN CỨ MỨC ĐỘ" not in finding_body
        assert "ĐỐI CHIẾU" not in finding_body
        detail_body = client.get(
            f"/project/1/findings/{after.findings[0].id}"
        ).get_data(as_text=True)
        assert "Cách xác định" in detail_body
        assert "alert.riskcode = 2" in detail_body
        assert "2 → Medium" in detail_body
    finally:
        db.delete(after); db.delete(baseline); db.delete(before); db.commit(); db.close()


def test_dashboard_dast_new_count_uses_only_the_latest_compatible_stream():
    """An older Baseline discovery must not look new after a later Active scan."""
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    project = db.get(Project, 1)
    original_target = project.dast_target_url
    target = "https://strict-diff.example"
    now = datetime.now(timezone.utc) + timedelta(hours=1)
    common = dict(
        project_id=project.id, repository_generation=project.repository_generation,
        trigger="manual", status="completed", scan_scope="dast",
        dast_scan_preset="balanced", dast_target_type="auto", dast_web_discovery="traditional",
        dast_target_snapshot=target,
        dast_preflight_json=json.dumps({"auth_mode": "none", "auth_status": "not_required", "auth_verify_url": ""}),
    )
    baseline_before = ScanRun(**common, scan_profile="baseline", created_at=now)
    baseline_after = ScanRun(**common, scan_profile="baseline", created_at=now + timedelta(minutes=1))
    active_before = ScanRun(**common, scan_profile="active", created_at=now + timedelta(minutes=2))
    active_after = ScanRun(**common, scan_profile="active", created_at=now + timedelta(minutes=3))
    db.add_all([baseline_before, baseline_after, active_before, active_after])
    db.flush()

    def zap_finding(run, fingerprint, title):
        return Finding(
            scan_run_id=run.id, tool="zap", severity="medium", status="new",
            fingerprint=fingerprint, title=title, file_path=f"{target}/endpoint",
            raw_output=json.dumps({"alert": {"riskcode": "2"}}),
        )

    db.add_all([
        zap_finding(baseline_before, "shared", "Shared alert"),
        zap_finding(baseline_after, "shared", "Shared alert"),
        zap_finding(baseline_after, "baseline-only", "Baseline-only older alert"),
        zap_finding(active_before, "shared", "Shared alert"),
        zap_finding(active_after, "shared", "Shared alert"),
        zap_finding(active_after, "active-new", "Active latest alert"),
    ])
    project.dast_target_url = target
    db.commit()
    try:
        body = client.get("/project/1").get_data(as_text=True)
        card = re.search(r"PHÁT HIỆN THÊM · LƯỢT MỚI NHẤT.*?Xem finding phát hiện thêm", body, re.S)
        assert card
        assert re.search(r"</span>\s*1</strong>", card.group(0))
        assert "RỦI RO MỚI · ALL SCANS" not in body

        changed = client.get("/project/1/findings?scope=all&change=new").get_data(as_text=True)
        assert "Active latest alert" in changed
        assert "Baseline-only older alert" not in changed
        assert "Mới phát hiện trên target" not in changed
    finally:
        db.query(Finding).filter(Finding.scan_run_id.in_([
            baseline_before.id, baseline_after.id, active_before.id, active_after.id,
        ])).delete(synchronize_session=False)
        db.query(ScanRun).filter(ScanRun.id.in_([
            baseline_before.id, baseline_after.id, active_before.id, active_after.id,
        ])).delete(synchronize_session=False)
        project = db.get(Project, 1)
        project.dast_target_url = original_target
        db.commit()
        db.close()


def test_dast_scope_keeps_only_web_and_openapi_targets():
    with pytest.raises(Exception, match="target DAST"):
        run_zap_scan("https://example.org", target_type="graphql")


def test_web_dast_scope_keeps_same_origin_and_rejects_external_links(tmp_path):
    target = "http://host.docker.internal:3000"
    scope_regex = _dast_scope_regex(target)
    assert re.match(scope_regex, "http://host.docker.internal:3000/san-pham")
    assert not re.match(scope_regex, "https://www.facebook.com/login.php")
    assert _is_dast_url_in_scope("http://host.docker.internal:3000/san-pham", target)
    assert not _is_dast_url_in_scope("https://www.facebook.com/login.php", target)
    assert not _is_dast_url_in_scope("http://host.docker.internal:5001/api", target)
    context_path = _write_zap_scope_context(str(tmp_path), target)
    assert scope_regex in Path(context_path).read_text(encoding="utf-8")


def test_form_login_url_uses_docker_host_and_cannot_escape_target_scope():
    target = "http://host.docker.internal:8001"
    auth = {"login_url": "http://localhost:8001/accounts/login/"}
    prepared = _prepare_form_auth_for_zap(target, auth)
    assert prepared["login_url"] == "http://host.docker.internal:8001/accounts/login/"
    assert auth["login_url"] == "http://localhost:8001/accounts/login/"
    with pytest.raises(Exception, match="Login URL Form POST"):
        _prepare_form_auth_for_zap(target, {"login_url": "https://example.org/login"})


def test_form_auth_context_adds_csrf_placeholder_only_when_configured(tmp_path):
    base_auth = {
        "login_url": "http://host.docker.internal:8001/accounts/login/",
        "username": "test@example.org", "password": "not-printed",
        "username_field": "login", "password_field": "password",
    }
    context_path = _write_zap_form_auth_context(
        str(tmp_path), "http://host.docker.internal:8001", base_auth | {"csrf_field": "csrfmiddlewaretoken"},
    )
    rendered = Path(context_path).read_text(encoding="utf-8")
    assert "csrfmiddlewaretoken=sentriai-csrf-placeholder" in rendered
    context_path = _write_zap_form_auth_context(
        str(tmp_path), "http://host.docker.internal:8001", base_auth,
    )
    assert "sentriai-csrf-placeholder" not in Path(context_path).read_text(encoding="utf-8")


def test_form_auth_context_supports_non_secret_submit_field_and_rejects_ambiguous_input(tmp_path):
    taaza_auth = {
        "login_url": "http://host.docker.internal:8001/new-login.php",
        "username": "test@example.org", "password": "not-printed",
        "username_field": "email", "password_field": "password",
        "extra_fields": "login=",
    }
    context_path = _write_zap_form_auth_context(
        str(tmp_path), "http://host.docker.internal:8001", taaza_auth,
    )
    rendered = Path(context_path).read_text(encoding="utf-8")
    assert "login=" in rendered

    plan = {"env": {"contexts": [{}]}}
    _configure_form_plan(plan, taaza_auth["login_url"], taaza_auth)
    assert plan["env"]["contexts"][0]["authentication"]["parameters"]["loginRequestBody"].endswith("&login=")
    with pytest.raises(ScannerError, match="dòng 1"):
        parse_dast_form_extra_fields("not-a-pair")
    with pytest.raises(ScannerError, match="bị lặp"):
        parse_dast_form_extra_fields("login=\nlogin=1")


def test_api_jwt_auth_reads_nested_token_without_logging_credentials(monkeypatch):
    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"authentication": {"token": "test-jwt-token"}}

    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["json"] = kwargs["json"]
        return FakeResponse()

    monkeypatch.setattr("scanning.pipeline.requests.post", fake_post)
    header_name, header_value = _get_api_auth_header({
        "login_url": "http://localhost:3000/rest/user/login",
        "username": "test@example.org", "password": "not-printed",
        "username_field": "email", "password_field": "password",
        "token_path": "authentication.token",
        "header_name": "Authorization", "header_prefix": "Bearer ",
    })
    assert captured["json"] == {"email": "test@example.org", "password": "not-printed"}
    assert header_name == "Authorization"
    assert header_value == "Bearer test-jwt-token"


def test_oauth2_password_auth_uses_standard_form_grant(monkeypatch):
    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"access_token": "test-oauth-token", "token_type": "bearer"}

    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse()

    monkeypatch.setattr("scanning.pipeline.requests.post", fake_post)
    header_name, header_value = _get_api_auth_header({
        "mode": "oauth2_password", "login_url": "http://localhost:8000/auth/login",
        "username": "demo", "password": "not-printed",
        "username_field": "username", "password_field": "password",
        "token_path": "access_token", "header_name": "Authorization", "header_prefix": "Bearer ",
    })
    assert captured["data"] == {"grant_type": "password", "username": "demo", "password": "not-printed"}
    assert "json" not in captured
    assert captured["headers"] == {"Accept": "application/json"}
    assert header_name == "Authorization"
    assert header_value == "Bearer test-oauth-token"


def test_api_jwt_auth_reports_rejected_test_account(monkeypatch):
    class RejectedResponse:
        status_code = 401

    monkeypatch.setattr("scanning.pipeline.requests.post", lambda *_args, **_kwargs: RejectedResponse())
    with pytest.raises(Exception, match="HTTP 401"):
        _get_api_auth_header({
            "login_url": "http://localhost:3000/rest/user/login",
            "username": "test@example.org", "password": "wrong",
            "username_field": "email", "password_field": "password",
            "token_path": "authentication.token",
            "header_name": "Authorization", "header_prefix": "Bearer ",
        })


def test_scan_diagnostic_redacts_jwt():
    token = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6InRlc3QifQ.signature"
    rendered = _redact_scan_diagnostic(f"Authorization: Bearer {token}")
    assert token not in rendered
    assert "[REDACTED]" in rendered
    assert "[REDACTED_JWT]" in _redact_scan_diagnostic(f"token={token}")


def test_json_scanner_accepts_a_warning_prefix(monkeypatch):
    class Result:
        returncode = 1
        stdout = "WARNING: deprecated option\n{\"results\": [{\"id\": \"B101\"}]}"
        stderr = ""

    monkeypatch.setattr("scanning.pipeline.subprocess.run", lambda *args, **kwargs: Result())
    assert _run_json_command(["bandit"], "Bandit", 1)["results"][0]["id"] == "B101"


def test_json_scanner_keeps_a_safe_diagnostic_when_output_is_invalid(monkeypatch):
    class Result:
        returncode = 2
        stdout = "not-json"
        stderr = "SyntaxError: invalid syntax in demo.py"

    monkeypatch.setattr("scanning.pipeline.subprocess.run", lambda *args, **kwargs: Result())
    with pytest.raises(Exception, match="SyntaxError"):
        _run_json_command(["bandit"], "Bandit", 1)


def test_ai_context_redacts_jwt_and_private_key():
    value = "token=abc -----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY----- eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.signature"
    rendered = redact_sensitive_text(value)
    assert "PRIVATE KEY" not in rendered
    assert "[REDACTED_JWT]" in rendered


def test_ai_redaction_covers_quoted_json_keys_and_common_provider_secrets():
    samples = {
        'password = "hunter2secret"': "hunter2secret",
        '{"password": "json-secret-123"}': "json-secret-123",
        'SECRET_KEY = "dev-key-12345"': "dev-key-12345",
        'google="AIza' + "A" * 35 + '"': "AIza" + "A" * 35,
        'aws="AKIA' + "A" * 16 + '"': "AKIA" + "A" * 16,
        "DATABASE_URL=postgresql://user:database-pass@db.example/test": "database-pass",
    }
    for raw, leaked_value in samples.items():
        assert leaked_value not in redact_sensitive_text(raw)
        assert "[REDACTED" in redact_sensitive_text(raw)


def test_gemini_quota_error_is_safe_and_not_retried(monkeypatch):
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
    response = client.post(
        "/project/1/assistant/chat", json={"message": 'Giúp với password = "not-for-history"'},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    assert response.get_json()["source"] == "gemini_project_context"
    follow_up = client.post(
        "/project/1/assistant/chat",
        json={"message": "Hãy nói tiếp theo ngữ cảnh câu hỏi trước."},
        headers={"X-CSRF-Token": token},
    )
    assert follow_up.status_code == 200
    assert "[REDACTED]" in prompts[-1]
    assert "Lịch sử chỉ giúp hiểu câu hỏi tiếp theo" in prompts[-1]
    db = SessionLocal()
    try:
        saved = (db.query(AIChatMessage).filter_by(project_id=1, role="user")
                 .filter(AIChatMessage.content.contains("[REDACTED]"))
                 .order_by(AIChatMessage.created_at.desc()).first())
        assert "not-for-history" not in saved.content
        assert "[REDACTED]" in saved.content
        assistant_message = (db.query(AIChatMessage).filter_by(project_id=1, role="assistant")
                             .order_by(AIChatMessage.created_at.desc()).first())
        assert assistant_message.source_kind == "gemini_project_context"
        history = client.get("/project/1/assistant/history").get_json()
        assert history["messages"][-1]["source"] == "gemini_project_context"
    finally:
        db.close()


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


def test_scan_run_migration_adds_and_backfills_display_order():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("""CREATE TABLE scan_runs (
            id INTEGER PRIMARY KEY, project_id INTEGER, created_at DATETIME
        )"""))
        connection.execute(text("""INSERT INTO scan_runs (id, project_id, created_at)
            VALUES (10, 1, '2026-01-01'), (11, 2, '2026-01-01'), (12, 1, '2026-01-02')"""))
    migrate_schema(engine)
    with engine.connect() as connection:
        rows = connection.execute(text("""
            SELECT id, display_order FROM scan_runs ORDER BY id
        """)).all()
    assert rows == [(10, 1), (11, 1), (12, 2)]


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
    assert "Tiêu chí ghi nhận một finding" in findings_body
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


def test_finding_migration_adds_separate_assignment_deadline():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("""CREATE TABLE findings (
            id INTEGER PRIMARY KEY, status VARCHAR(20), severity VARCHAR(20),
            tool VARCHAR(30), raw_output TEXT
        )"""))
    migrate_schema(engine)
    with engine.connect() as connection:
        columns = {row[1] for row in connection.execute(text("PRAGMA table_info(findings)"))}
    assert {"assignee_user_id", "assignment_due_at", "due_at", "evidence_sha256"} <= columns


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
        first = client.post(
            f"/project/1/findings/{finding_id}/ai-remediation",
            data={"mode": "quick", "_csrf_token": token}, follow_redirects=False,
        )
        second = client.post(
            f"/project/1/findings/{finding_id}/ai-remediation",
            data={"mode": "quick", "_csrf_token": token}, follow_redirects=False,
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


def test_project_assistant_uses_bounded_contracts_for_summary_plan_and_diff_review():
    class ProjectStub:
        name = "assistant contracts"

    scan_context = "Code Scan · finding evidence-backed=2 (high=1, low=1)."
    summary = chat_prompt(
        ProjectStub(), "- [high] semgrep: issue", [], "Hãy tóm tắt lần quét gần nhất", "", scan_context,
    )
    plan = chat_prompt(
        ProjectStub(), "- [high] semgrep: issue", [], "Lập kế hoạch ưu tiên sửa", "", scan_context,
    )
    review = chat_prompt(
        ProjectStub(), "- [high] semgrep: issue", [], "Review diff sau sửa", "", scan_context,
    )

    assert "YÊU CẦU TÁC VỤ: TÓM TẮT LẦN QUÉT" in summary
    assert "YÊU CẦU TÁC VỤ: KẾ HOẠCH KHẮC PHỤC" in plan
    assert "YÊU CẦU TÁC VỤ: REVIEW DIFF SAU SỬA" in review
    assert "Code Scan · finding evidence-backed=2" in summary


def test_project_assistant_defaults_to_a_compact_answer_but_expands_on_explicit_request():
    class ProjectStub:
        name = "assistant concise"

    compact_prompt = chat_prompt(ProjectStub(), "", [], "DAST đang cần làm gì?")
    detailed_prompt = chat_prompt(ProjectStub(), "", [], "Giải thích chi tiết DAST đang cần làm gì?")
    long_answer = ("Một câu trả lời dài. " * 300).strip()

    assert "PHONG CÁCH TRẢ LỜI MẶC ĐỊNH" in compact_prompt
    assert "tối đa khoảng 180 từ" in compact_prompt
    assert "Người dùng đã yêu cầu chi tiết" in detailed_prompt
    compact_answer = compact_assistant_reply("DAST đang cần làm gì?", long_answer)
    assert len(compact_answer) < len(long_answer)
    assert "Đã rút gọn" in compact_answer
    assert compact_assistant_reply("Giải thích chi tiết", long_answer) == long_answer


def test_project_assistant_uses_non_conclusive_contract_for_reappeared_finding():
    class ProjectStub:
        name = "assistant contracts"

    prompt = chat_prompt(
        ProjectStub(), "- [high] bandit: issue", [],
        "Finding tái xuất sau khi đã xác nhận fix, giải thích giúp mình", "",
    )
    assert "FINDING TÁI XUẤT SAU FIX" in prompt
    assert "không được kết luận bản vá thất bại" in prompt


def test_manual_fixed_reappearance_requires_same_repository_generation_and_completed_evidence():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    now = datetime.now(timezone.utc)
    user = User(name="Owner", email="owner@example.test", password_hash="x")
    project = Project(team=Team(name="team"), name="project", repo_url="unused", repository_generation=2)
    session.add_all([user, project]); session.flush()
    old_run = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                      scan_scope="code", created_at=now)
    current_run = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                          scan_scope="code", created_at=now + timedelta(minutes=2))
    session.add_all([old_run, current_run]); session.flush()
    raw = json.dumps({"issue_severity": "HIGH"})
    prior = Finding(scan_run_id=old_run.id, tool="bandit", severity="high", status="fixed",
                    title="same", fingerprint="same-fingerprint", raw_output=raw)
    current = Finding(scan_run_id=current_run.id, tool="bandit", severity="high", status="new",
                      title="same", fingerprint="same-fingerprint", raw_output=raw)
    session.add_all([prior, current]); session.flush()
    session.add(FindingStatusLog(finding_id=prior.id, changed_by=user.id, old_status="new",
                                 new_status="fixed", changed_at=now + timedelta(minutes=1)))
    session.commit()

    event = _manual_fixed_reappearance(session, current)
    assert event is not None
    assert event["prior"].id == prior.id

    # Ignore matching fingerprints from old repositories.
    current_run.repository_generation = 3
    session.commit()
    assert _manual_fixed_reappearance(session, current) is None


def test_diff_ignores_previous_repository_generation():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused", repository_generation=2)
    session.add(project); session.flush()
    old_run = ScanRun(project_id=project.id, repository_generation=1, status="completed")
    current_run = ScanRun(project_id=project.id, repository_generation=2, status="completed")
    session.add_all([old_run, current_run]); session.flush()
    old_run.created_at = datetime.now(timezone.utc)
    current_run.created_at = old_run.created_at + timedelta(seconds=1)
    session.add_all([
        Finding(scan_run_id=old_run.id, tool="bandit", severity="high", status="new", title="old", fingerprint="same"),
        Finding(scan_run_id=current_run.id, tool="bandit", severity="high", status="new", title="current", fingerprint="same"),
    ])
    session.commit()

    result = diff_latest_two_runs(session, project.id)
    assert [finding.title for finding in result["new"]] == ["current"]
    assert result["unchanged"] == []
    assert result["comparison_status"] == "first_completed_run"


def test_osv_dependency_location_points_to_package_lock_version(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text('''{
  "packages": {
    "node_modules/form-data": {
      "version": "3.0.1"
    }
  }
}''', encoding="utf-8")
    assert _find_dependency_line(str(lockfile), "form-data", "3.0.1") == 4


def test_code_scan_scope_is_relative_and_bounded_to_cloned_repository(tmp_path):
    (tmp_path / "server").mkdir()
    targets, excludes = resolve_code_scan_scope(str(tmp_path), "server", "node_modules, dist")
    assert targets == [str((tmp_path / "server").resolve())]
    assert excludes == ["node_modules", "dist"]
    with pytest.raises(Exception, match="đường dẫn tương đối"):
        resolve_code_scan_scope(str(tmp_path), "../outside", "")


def test_diff_never_marks_missing_finding_fixed_automatically():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    user = User(name="Test", email="test@example.org", password_hash="x")
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([user, team, project]); session.commit()
    previous = ScanRun(project_id=project.id, trigger="manual", status="completed")
    latest = ScanRun(project_id=project.id, trigger="manual", status="completed")
    session.add_all([previous, latest]); session.commit()
    old = Finding(scan_run_id=previous.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    same = Finding(scan_run_id=previous.id, tool="bandit", severity="low", status="new", title="Same", fingerprint="same")
    same_new = Finding(scan_run_id=latest.id, tool="bandit", severity="low", status="new", title="Same", fingerprint="same")
    new = Finding(scan_run_id=latest.id, tool="semgrep", severity="medium", status="new", title="New", fingerprint="new")
    session.add_all([old, same, same_new, new]); session.commit()
    result = diff_latest_two_runs(session, project.id)
    assert [finding.fingerprint for finding in result["new"]] == ["new"]
    assert [finding.fingerprint for finding in result["fixed"]] == ["old"]
    assert result["comparison_status"] == "comparable"
    apply_diff_to_status(session, project.id, user.id)
    assert session.get(Finding, old.id).status == "new"


def test_dast_profiles_are_compared_independently():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    baseline = ScanRun(project_id=project.id, trigger="manual", status="completed",
                       scan_scope="dast", scan_profile="baseline")
    active = ScanRun(project_id=project.id, trigger="manual", status="completed",
                     scan_scope="dast", scan_profile="active")
    session.add_all([baseline, active]); session.commit()
    session.add(Finding(scan_run_id=baseline.id, tool="zap", severity="medium",
                        status="new", title="Only baseline", fingerprint="baseline-only"))
    session.add(Finding(scan_run_id=active.id, tool="zap", severity="medium",
                        status="new", title="Only active", fingerprint="active-only"))
    session.commit()

    active_diff = diff_latest_two_runs(session, project.id, "dast", "active")
    baseline_diff = diff_latest_two_runs(session, project.id, "dast", "baseline")
    assert [finding.fingerprint for finding in active_diff["new"]] == ["active-only"]
    assert [finding.fingerprint for finding in baseline_diff["new"]] == ["baseline-only"]
    assert active_diff["fixed"] == []
    assert baseline_diff["fixed"] == []


def test_baseline_active_profile_comparison_is_not_a_fix_diff():
    baseline = [
        SimpleNamespace(id=1, fingerprint="shared", severity="medium", title="Shared"),
        SimpleNamespace(id=2, fingerprint="baseline-only", severity="low", title="Baseline only"),
        SimpleNamespace(fingerprint=None, severity="informational"),
    ]
    active = [
        SimpleNamespace(id=3, fingerprint="shared", severity="medium", title="Shared"),
        SimpleNamespace(id=4, fingerprint="active-only", severity="high", title="Active only"),
    ]

    result = compare_dast_profiles(baseline, active)

    assert result["shared"] == 1
    assert result["baseline_only_total"] == 1
    assert result["active_only_total"] == 1
    assert result["active_only_counts"]["security"] == 1
    assert result["baseline_without_fingerprint"] == 1
    assert [finding.title for finding in result["baseline_only_findings"]] == ["Baseline only"]
    assert [finding.title for finding in result["active_only_findings"]] == ["Active only"]


def test_combined_report_keeps_each_scan_stream_and_exports_cleanly():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Report team")
    project = Project(team=team, name="Report project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    code = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="code",
                   scan_profile="code", created_at=now)
    baseline = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="dast",
                       scan_profile="baseline", created_at=now + timedelta(seconds=1))
    active = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="dast",
                     scan_profile="active", created_at=now + timedelta(seconds=2))
    session.add_all([code, baseline, active]); session.commit()
    session.add_all([
        Finding(scan_run_id=code.id, tool="semgrep", severity="high", status="new", title="Code issue", fingerprint="report-code",
                raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=baseline.id, tool="zap", severity="medium", status="new", title="Baseline issue", fingerprint="report-baseline",
                raw_output=json.dumps({"alert": {"riskcode": "2"}})),
        Finding(scan_run_id=active.id, tool="zap", severity="low", status="fixed", title="Active issue", fingerprint="report-active",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=code.id, tool="semgrep", severity="critical", status="new", title="Legacy row without raw output", fingerprint="report-legacy"),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")
    assert data["total_findings"] == 3
    assert data["unverified_finding_count"] == 1
    assert len(data["latest_dast_runs"]) == 2
    markdown = project_report_markdown(project, data)
    assert "## 1. Nguồn số liệu" in markdown
    assert "Code Scan · Lượt #1" in markdown
    assert "DAST Baseline · Lượt #2" in markdown
    assert "DAST Active · Lượt #3" in markdown
    assert markdown.count("Trạng thái: completed") == 3
    assert "Lần quét dùng làm số liệu" not in markdown
    assert "Đã loại 1 bản ghi thiếu raw output scanner" in markdown

    pdf = project_report_pdf(project, data)
    assert pdf.startswith(b"%PDF")


def test_changed_file_report_exports_only_the_selected_commit_evidence():
    """A narrow push report must not silently mix global Code Scan or DAST data."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Changed report team"), name="Changed report",
                      repo_url="https://github.com/example/changed-report")
    session.add(project)
    session.flush()
    now = datetime.now(timezone.utc)
    full_run = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_profile="code",
                       scan_mode="full", created_at=now)
    changed_run = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_profile="code",
                          scan_mode="changed", code_scan_include_paths="src/new.py\n.env.example",
                          created_at=now + timedelta(seconds=1))
    dast_run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
                       created_at=now + timedelta(seconds=2))
    session.add_all([full_run, changed_run, dast_run])
    session.flush()
    session.add_all([
        Finding(scan_run_id=full_run.id, tool="semgrep", severity="high", title="Older full issue",
                fingerprint="report-full", raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=changed_run.id, tool="semgrep", severity="medium", title="New pushed issue",
                file_path="src/new.py", fingerprint="report-changed",
                raw_output=json.dumps({"extra": {"severity": "WARNING"}})),
        Finding(scan_run_id=dast_run.id, tool="zap", severity="low", title="Unrelated DAST issue",
                fingerprint="report-dast", raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all", changed_run.id)
    assert data["report_mode"] == "selected_run"
    assert data["is_incremental"] is True
    assert data["selected_run"].id == changed_run.id
    assert data["latest_code_run"].id == changed_run.id
    assert data["latest_dast_runs"] == []
    assert [run.id for run in data["recent_runs"]] == [changed_run.id]
    assert [finding.title for finding in data["latest_findings"]] == ["New pushed issue"]
    assert "Older full issue" not in project_report_markdown(project, data)
    markdown = project_report_markdown(project, data)
    assert "# Báo cáo Code Scan phần thay đổi" in markdown
    assert "src/new.py, .env.example" in markdown
    assert "Unrelated DAST issue" not in markdown
    assert project_report_pdf(project, data).startswith(b"%PDF")


def test_report_history_keeps_real_runs_instead_of_a_synthetic_trend():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Report history"), name="project", repo_url="unused")
    session.add(project); session.flush()
    code = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_profile="code")
    dast = ScanRun(project_id=project.id, status="partial", scan_scope="dast", scan_profile="baseline")
    session.add_all([code, dast]); session.flush()
    session.add_all([
        Finding(scan_run_id=code.id, tool="semgrep", severity="medium", title="Code", fingerprint="report-history-code",
                raw_output=json.dumps({"extra": {"severity": "WARNING"}})),
        Finding(scan_run_id=dast.id, tool="zap", severity="low", title="DAST", fingerprint="report-history-dast",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")
    assert "trend" not in data
    assert [run.id for run in data["recent_runs"]] == [dast.id, code.id]
    assert data["recent_run_counts"][dast.id] == 1
    assert data["recent_run_evidence_counts"][code.id] == 1
    markdown = project_report_markdown(project, data)
    assert "DAST Baseline" in markdown
    assert "Trạng thái: partial" in markdown


def test_combined_report_deduplicates_dast_evidence_and_ignores_old_repository_generation():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Report team"), name="Report project", repo_url="unused",
                      repository_generation=2)
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    stale_code = ScanRun(project_id=project.id, repository_generation=1, status="completed",
                         scan_scope="code", scan_profile="code", created_at=now)
    code = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                   scan_scope="code", scan_profile="code", created_at=now + timedelta(seconds=1))
    baseline = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                       scan_scope="dast", scan_profile="baseline", created_at=now + timedelta(seconds=2))
    active = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                     scan_scope="dast", scan_profile="active", created_at=now + timedelta(seconds=3))
    session.add_all([stale_code, code, baseline, active]); session.flush()
    session.add_all([
        Finding(scan_run_id=stale_code.id, tool="semgrep", severity="high", title="Old repo row",
                fingerprint="old", raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=code.id, tool="semgrep", severity="high", title="Current repo row",
                fingerprint="current", raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=baseline.id, tool="zap", severity="low",
                title='X-Content-Type-Options Header Missing', file_path="http://example.test/a",
                rule_id="10021", fingerprint="old-style-path-a",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=active.id, tool="zap", severity="low",
                title='X-Content-Type-Options Header Missing', file_path="http://example.test/b",
                rule_id="10021", fingerprint="old-style-path-b",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert data["total_findings"] == 2
    assert data["deduplicated_dast_evidence_count"] == 1
    assert {finding.title for finding in data["latest_findings"]} == {
        "Current repo row", 'X-Content-Type-Options Header Missing',
    }
    assert {run.id for run in data["latest_dast_runs"]} == {baseline.id, active.id}


def test_consolidated_report_never_mixes_dast_targets():
    """The current project target defines the DAST evidence shown together."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Target isolation"), name="project", repo_url="unused",
                      dast_target_url="https://current.example")
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    current = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                      scan_profile="active", dast_target_snapshot="https://current.example",
                      created_at=now)
    stale = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                    scan_profile="baseline", dast_target_snapshot="https://old.example",
                    created_at=now + timedelta(seconds=1))
    session.add_all([current, stale]); session.flush()
    session.add_all([
        Finding(scan_run_id=current.id, tool="zap", severity="low", title="Current target alert",
                fingerprint="current-target", raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=stale.id, tool="zap", severity="high", title="Stale target alert",
                fingerprint="stale-target", raw_output=json.dumps({"alert": {"riskcode": "3"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert [run.id for run in data["latest_dast_runs"]] == [current.id]
    assert [finding.title for finding in data["latest_findings"]] == ["Current target alert"]


def test_report_keeps_dast_evidence_count_separate_from_normalized_findings_per_run():
    """A repeated response-header alert is evidence twice, not two risks.

    This guards the values rendered by reports.html: the per-run label must
    never call both figures "findings" just because the raw ZAP report has
    multiple URL instances for one origin-wide configuration issue.
    """
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Per-run DAST report"), name="project", repo_url="unused")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                  scan_profile="active", created_at=datetime.now(timezone.utc))
    session.add(run); session.flush()
    session.add_all([
        Finding(scan_run_id=run.id, tool="zap", severity="low",
                title="X-Content-Type-Options Header Missing", rule_id="10021",
                file_path="http://example.test/products",
                fingerprint="header-products",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=run.id, tool="zap", severity="low",
                title="X-Content-Type-Options Header Missing", rule_id="10021",
                file_path="http://example.test/orders",
                fingerprint="header-orders",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert data["finding_count_by_run"][run.id] == 1
    assert data["evidence_count_by_run"][run.id] == 2
    assert data["total_findings"] == 1
    assert data["deduplicated_dast_evidence_count"] == 1


def test_report_semantically_groups_historic_cookie_instances_with_same_cookie_name():
    """Older runs are summarized safely without rewriting their evidence rows."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Historic DAST report"), name="project", repo_url="unused")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                  scan_profile="baseline", created_at=datetime.now(timezone.utc))
    session.add(run); session.flush()
    raw = {"alert": {"riskcode": "1"}, "instance": {"method": "GET", "param": "PHPSESSID"}}
    session.add_all([
        Finding(scan_run_id=run.id, tool="zap", severity="low", title="Cookie No HttpOnly Flag",
                rule_id="10010", file_path="http://example.test/a", fingerprint="legacy-a",
                raw_output=json.dumps(raw)),
        Finding(scan_run_id=run.id, tool="zap", severity="low", title="Cookie No HttpOnly Flag",
                rule_id="10010", file_path="http://example.test/b", fingerprint="legacy-b",
                raw_output=json.dumps(raw)),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert data["evidence_count_by_run"][run.id] == 2
    assert data["finding_count_by_run"][run.id] == 1
    assert data["total_findings"] == 1


def test_empty_stopped_dast_run_does_not_hide_previous_completed_profile_result():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Stopped report"), name="project", repo_url="unused")
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    completed = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                        scan_profile="active", created_at=now)
    stopped = ScanRun(project_id=project.id, status="stopped", scan_scope="dast",
                      scan_profile="active", created_at=now + timedelta(seconds=1))
    session.add_all([completed, stopped]); session.flush()
    session.add(Finding(scan_run_id=completed.id, tool="zap", severity="low", title="Header",
                        file_path="http://example.test/", fingerprint="active-header",
                        raw_output=json.dumps({"alert": {"riskcode": "1"}})))
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert [run.id for run in data["latest_dast_runs"]] == [completed.id]
    assert data["total_findings"] == 1


@pytest.mark.parametrize("incomplete_status", ["partial", "stopped"])
def test_partial_scan_never_declares_missing_finding_fixed(incomplete_status):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    completed = ScanRun(project_id=project.id, trigger="manual", status="completed", created_at=now)
    partial = ScanRun(project_id=project.id, trigger="manual", status=incomplete_status, created_at=now + timedelta(seconds=1))
    session.add_all([completed, partial]); session.commit()
    old = Finding(scan_run_id=completed.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    session.add(old); session.commit()
    result = diff_latest_two_runs(session, project.id)
    assert result["is_partial"] is True
    assert result["fixed"] == []
    apply_diff_to_status(session, project.id)
    assert session.get(Finding, old.id).status == "new"


def test_dast_scan_does_not_clone_repository(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="not-a-repository",
                      dast_enabled=1, dast_authorized=1, dast_target_url="https://example.org", dast_profile="baseline")
    session.add_all([team, project]); session.commit()

    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: pytest.fail("DAST must not clone repo"))
    monkeypatch.setattr("scanning.pipeline.run_zap_scan", lambda *_args, **_kwargs: [])
    monkeypatch.setattr("scanning.pipeline.run_dast_preflight", lambda *_args, **_kwargs: {"checks": {"target": {"reachable": True}}, "auth_status": "not_configured"})
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "completed"


def test_code_scan_counts_initial_repository_before_scanners(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    (tmp_path / "source.py").write_text("pass", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dependency.js").write_text("", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    def scan_then_create_file(*_args):
        (tmp_path / "created-during-scan.py").write_text("pass", encoding="utf-8")
        return []
    monkeypatch.setattr("scanning.pipeline.run_bandit", scan_then_create_file)
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: [])
    run = run_full_scan(session, project, scan_scope="code")
    coverage = json.loads(run.code_coverage_json)
    assert run.status == "completed"
    assert coverage["initial_repository"]["total"] == 2
    assert coverage["total"] == 3


def test_non_applicable_code_tool_does_not_make_scan_partial(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="PHP project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "index.php").write_text("<?php echo 'hello';", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: _not_applicable("Bandit chỉ phân tích mã Python."))
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: _not_applicable("Không có manifest dependency."))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "completed"
    by_tool = {tool.tool: tool for tool in run.tool_runs}
    assert by_tool["bandit"].status == "not_applicable"
    assert by_tool["osv-scanner"].status == "not_applicable"
    assert "Python" in by_tool["bandit"].error_message


def test_code_scan_with_one_failed_tool_and_clean_completed_tools_is_partial(monkeypatch, tmp_path):
    """A clean result from Semgrep/OSV is still valid fail-soft evidence."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)

    def broken_bandit(*_args):
        raise ScannerError("Bandit runtime unavailable")

    monkeypatch.setattr("scanning.pipeline.run_bandit", broken_bandit)
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: [])

    run = run_full_scan(session, project, scan_scope="code")

    assert run.status == "partial"
    assert run.findings == []
    assert {tool.tool: tool.status for tool in run.tool_runs} == {
        "bandit": "failed", "semgrep": "completed", "osv-scanner": "completed",
    }


def test_stopped_code_scan_keeps_completed_tool_findings(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    def stop_during_semgrep(*_args):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "stopping"})
        session.commit()
        raise ScanStopped()
    monkeypatch.setattr("scanning.pipeline.run_semgrep", stop_during_semgrep)
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: pytest.fail("OSV must not start after stop"))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "stopped" and len(run.findings) == 1
    assert [(item.tool, item.status) for item in run.tool_runs] == [("bandit", "completed"), ("semgrep", "stopped")]
    assert diff_latest_two_runs(session, project.id)["is_partial"]
    assert not diff_latest_two_runs(session, project.id)["fixed"]


def test_cancelled_code_scan_discards_findings_and_is_not_used_for_diff(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    old_run = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="code", scan_profile="code")
    session.add(old_run); session.commit()
    old = Finding(scan_run_id=old_run.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    session.add(old); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    def cancel_during_semgrep(*_args):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "cancelling"})
        session.commit()
        raise ScanStopped()
    monkeypatch.setattr("scanning.pipeline.run_semgrep", cancel_during_semgrep)
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: pytest.fail("OSV must not start after cancel"))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "cancelled"
    assert session.query(Finding).filter_by(scan_run_id=run.id).count() == 0
    assert run.code_coverage_json is None
    assert all(tool.finding_count == 0 for tool in run.tool_runs)
    assert diff_latest_two_runs(session, project.id)["fixed"] == []
    apply_diff_to_status(session, project.id)
    assert session.get(Finding, old.id).status == "new"


def test_cancel_during_finding_save_does_not_publish_results(monkeypatch, tmp_path):
    import scanning.pipeline as pipeline
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: [])
    original_fingerprint = pipeline._finding_fingerprint
    def cancel_while_saving(item):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "cancelling"})
        session.commit()
        return original_fingerprint(item)
    monkeypatch.setattr("scanning.pipeline._finding_fingerprint", cancel_while_saving)
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "cancelled"
    assert session.query(Finding).filter_by(scan_run_id=run.id).count() == 0
    assert run.code_coverage_json is None


@pytest.mark.parametrize("inactive_status", ["stopped", "cancelled"])
def test_worker_never_starts_a_stopped_queued_job(monkeypatch, inactive_status):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    run = ScanRun(project_id=project.id, scan_scope="code", status=inactive_status, trigger="manual")
    session.add(run); session.commit()
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: pytest.fail("stopped job must not clone"))
    assert run_full_scan(session, project, scan_scope="code", scan_run=run).status == inactive_status


def test_stop_interrupts_owned_scanner_process():
    started = time.monotonic()
    token = _scan_stop_check.set(lambda: time.monotonic() - started > 0.2)
    try:
        with pytest.raises(ScanStopped):
            _run_interruptible([sys.executable, "-c", "import time; time.sleep(30)"], timeout=10)
        assert time.monotonic() - started < 10
    finally:
        _scan_stop_check.reset(token)


def test_stop_also_terminates_scanner_child_process(tmp_path):
    ready = tmp_path / "ready.txt"
    survivor = tmp_path / "survivor.txt"
    child_code = ("import pathlib,time; pathlib.Path(%r).write_text('ready'); "
                  "time.sleep(3); pathlib.Path(%r).write_text('still running')") % (str(ready), str(survivor))
    parent_code = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',%r]); "
                   "time.sleep(30)") % child_code
    token = _scan_stop_check.set(ready.exists)
    try:
        with pytest.raises(ScanStopped):
            _run_interruptible([sys.executable, "-c", parent_code], timeout=10)
        time.sleep(3.5)
        assert not survivor.exists()
    finally:
        _scan_stop_check.reset(token)


def test_scan_stop_requires_editor_and_keeps_delete_separate():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    queued = ScanRun(project_id=1, trigger="manual", status="queued", scan_scope="code", scan_profile="code")
    running = ScanRun(project_id=1, trigger="manual", status="running", scan_scope="code", scan_profile="code")
    db.add_all([queued, running]); db.commit()
    queued_id, running_id = queued.id, running.id
    with client.session_transaction() as session_data:
        token = session_data["_csrf_token"]
    try:
        response = client.post(f"/project/1/scan-runs/{queued_id}/stop", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, queued_id).status == "stopped"
        response = client.post(f"/project/1/scan-runs/{running_id}/stop", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "stopping"
        response = client.post(f"/project/1/scan-runs/{running_id}/delete", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "stopping"
        response = client.get(f"/project/1/findings?run_id={queued_id}")
        assert response.status_code == 200
        response = client.post(f"/project/1/scan-runs/{queued_id}/delete", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, queued_id) is None
    finally:
        db = SessionLocal()
        for scan_id in (queued_id, running_id):
            scan = db.get(ScanRun, scan_id)
            if scan: db.delete(scan)
        db.commit()


def test_viewer_cannot_stop_scan_even_with_csrf():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "gvhd@school.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as session_data:
        token = session_data["_csrf_token"]
    response = client.post("/project/1/scan-runs/1/stop", data={"_csrf_token": token})
    assert response.status_code == 403
    response = client.post("/project/1/scan-runs/1/cancel", data={"_csrf_token": token})
    assert response.status_code == 403


def test_cancel_queued_or_running_keeps_history_and_prevents_delete_while_stopping():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    queued = ScanRun(project_id=1, trigger="manual", status="queued", scan_scope="code", scan_profile="code")
    running = ScanRun(project_id=1, trigger="manual", status="running", scan_scope="code", scan_profile="code")
    db.add_all([queued, running]); db.commit()
    queued_id, running_id = queued.id, running.id
    with client.session_transaction() as session_data:
        token = session_data["_csrf_token"]
    try:
        assert client.post(f"/project/1/scan-runs/{queued_id}/cancel", data={"_csrf_token": token}).status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, queued_id).status == "cancelled"
        assert client.post(f"/project/1/scan-runs/{running_id}/cancel", data={"_csrf_token": token}).status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "cancelling"
        assert client.post(f"/project/1/scan-runs/{running_id}/delete", data={"_csrf_token": token}).status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "cancelling"
        assert client.get("/project/1").status_code == 200
    finally:
        db = SessionLocal()
        for scan_id in (queued_id, running_id):
            scan = db.get(ScanRun, scan_id)
            if scan: db.delete(scan)
        db.commit()


def test_dast_preflight_failure_is_saved_and_scan_is_not_started(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://example.org/repo",
                      dast_enabled=1, dast_authorized=1, dast_target_url="http://localhost:9999", dast_profile="baseline")
    session.add_all([team, project]); session.commit()
    monkeypatch.setattr("scanning.pipeline.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": False}}, "auth_status": "not_configured"})
    monkeypatch.setattr("scanning.pipeline.run_zap_scan", lambda *_args, **_kwargs: pytest.fail("unreachable target"))
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "failed"
    assert json.loads(run.dast_preflight_json)["checks"]["target"]["reachable"] is False
    assert "Docker/ZAP" in run.error_message


def test_logout_requires_post():
    client = app.test_client()
    assert client.get("/logout").status_code == 405


def test_project_secret_is_encrypted_at_rest():
    encrypted = encrypt_secret("github_pat_test_only")
    assert encrypted.startswith("fernet:v1:")
    assert "github_pat_test_only" not in encrypted
    assert decrypt_secret(encrypted) == "github_pat_test_only"


def test_webhook_url_and_repo_normalization_are_safe():
    assert normalize_webhook_public_base_url("https://demo.trycloudflare.com/") == "https://demo.trycloudflare.com"
    with pytest.raises(ValueError, match="HTTPS"):
        normalize_webhook_public_base_url("http://localhost:5000")
    assert canonical_github_repo_url("git@github.com:Owner/Demo.git") == "github.com/owner/demo"
    assert canonical_github_repo_url("https://github.com/owner/demo.git") == "github.com/owner/demo"


def test_webhook_signature_rejects_tampered_payloads():
    payload = b'{"after":"test"}'
    signature = "sha256=" + hmac.new(b"webhook-secret", payload, hashlib.sha256).hexdigest()
    assert verify_github_signature(payload, signature, "webhook-secret")
    assert not verify_github_signature(payload + b"!", signature, "webhook-secret")
    assert not verify_github_signature(payload, "", "webhook-secret")


def test_webhook_clone_checks_out_the_requested_commit(monkeypatch):
    requested = "a" * 40
    calls = []
    replies = iter([
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "b" * 40 + "\n", ""),
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, requested + "\n", ""),
    ])

    def fake_run(command, **_kwargs):
        calls.append(command)
        return next(replies)

    monkeypatch.setattr("scanning.pipeline.subprocess.run", fake_run)
    repo_path = clone_repo("https://github.com/example/demo.git", commit_hash=requested)
    try:
        assert ["git", "-C", repo_path, "fetch", "--depth", "1", "origin", requested] in calls
        assert ["git", "-C", repo_path, "checkout", "--detach", "FETCH_HEAD"] in calls
    finally:
        cleanup_repo(repo_path)


def test_github_webhook_records_only_signed_default_branch_push_for_review(monkeypatch):
    session = SessionLocal()
    team = Team(name="Webhook team")
    project = Project(team=team, name="Webhook project",
                      repo_url="https://github.com/example/demo.git",
                      webhook_enabled=1, webhook_secret="webhook-test-secret")
    session.add_all([team, project])
    session.commit()
    project_id = project.id
    SessionLocal.remove()
    dispatched = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: dispatched.append((pid, run_id)))

    payload = {"before": "b" * 40, "after": "a" * 40, "ref": "refs/heads/main", "repository": {
        "clone_url": "https://github.com/example/demo.git", "default_branch": "main"},
        "commits": [{"added": ["src/new.py"], "modified": ["src/app.py"], "removed": ["src/old.py"]}]}
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    client = app.test_client()
    response = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push", "X-GitHub-Delivery": "delivery-1"})
    assert response.status_code == 202
    assert not dispatched
    pending = SessionLocal().query(PendingCodeChange).filter_by(project_id=project_id).one()
    assert pending.status == "pending"
    assert pending.after_commit == "a" * 40
    assert json.loads(pending.added_files_json) == ["src/new.py"]
    assert json.loads(pending.modified_files_json) == ["src/app.py"]
    assert json.loads(pending.removed_files_json) == ["src/old.py"]
    assert SessionLocal().query(ScanRun).filter_by(project_id=project_id).count() == 0

    payload["ref"] = "refs/heads/feature"
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    ignored = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push"})
    assert ignored.status_code == 202
    assert not dispatched


def test_confirmed_push_change_queues_exact_commit_with_changed_file_scope(monkeypatch):
    # Ensure the isolated test database contains the demo owner used by the route.
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    membership = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first()
    assert membership
    team = session.get(Team, membership.team_id)
    project = Project(team=team, name="Confirmed webhook project",
                      repo_url="https://github.com/example/queued.git")
    session.add_all([team, project]); session.commit()
    project_id = project.id
    pending = PendingCodeChange(
        project_id=project_id, before_commit="b" * 40, after_commit="c" * 40,
        branch="main", selected_paths="server/app.py\nclient/src/App.tsx",
    )
    session.add(pending); session.commit()
    pending_id = pending.id
    SessionLocal.remove()
    dispatched = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: dispatched.append((pid, run_id)))
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    token = session_csrf(client)
    response = client.post(
        f"/project/{project_id}/pending-changes/{pending_id}/scan",
        data={"_csrf_token": token, "scan_mode": "changed", "selected_paths": "server/app.py\nclient/src/App.tsx"},
    )
    assert response.status_code == 302
    assert dispatched and dispatched[0][0] == project_id
    queued_run = (SessionLocal().query(ScanRun).filter_by(project_id=project_id, commit_hash="c" * 40).one())
    assert queued_run.status == "queued"
    assert queued_run.scan_mode == "changed"
    assert queued_run.code_scan_include_paths == "server/app.py\nclient/src/App.tsx"
    reviewed = SessionLocal().get(PendingCodeChange, pending_id)
    assert reviewed.status == "scanning"
    assert reviewed.scan_run_id == queued_run.id


def test_push_change_scope_keeps_dotfiles_and_rejects_non_repository_paths():
    """A reviewed webhook scope must remain an exact, safe repository scope."""
    selected = parse_selected_paths(
        "./.env.example\n.github/workflows/ci.yml\nsrc/app.py\n../outside.py\nC:\\temp\\bad.py\n/absolute.py"
    )
    assert selected == [".env.example", ".github/workflows/ci.yml", "src/app.py"]

    summary = summarize_push_payload({
        "size": 2,
        "commits": [
            {"added": [".env.example", "src/new.py"], "modified": ["src/app.py"]},
            {"modified": ["src/new.py"], "removed": ["src/old.py"]},
        ],
    })
    assert summary["added"] == [".env.example", "src/new.py"]
    assert summary["modified"] == ["src/app.py"]
    assert summary["removed"] == ["src/old.py"]
    assert summary["default_selection"] == [".env.example", "src/new.py", "src/app.py"]


def test_changed_file_scan_does_not_change_project_wide_new_fixed_comparison():
    """Absence from a narrow scan can never make a full-scope finding fixed."""
    db_session = SessionLocal()
    team = Team(name="Incremental comparison team")
    project = Project(team=team, name="Incremental comparison project",
                      repo_url="https://github.com/example/incremental.git")
    db_session.add_all([team, project])
    db_session.commit()
    project_id = project.id
    baseline = ScanRun(
        project_id=project_id, status="completed", scan_scope="code", scan_profile="code",
        scan_mode="full", repository_generation=project.repository_generation,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=3),
    )
    narrow = ScanRun(
        project_id=project_id, status="completed", scan_scope="code", scan_profile="code",
        scan_mode="changed", repository_generation=project.repository_generation,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=2),
    )
    current = ScanRun(
        project_id=project_id, status="completed", scan_scope="code", scan_profile="code",
        scan_mode="full", repository_generation=project.repository_generation,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    db_session.add_all([baseline, narrow, current])
    db_session.flush()
    db_session.add_all([
        Finding(scan_run_id=baseline.id, tool="semgrep", severity="high", title="Known issue",
                file_path="src/app.py", rule_id="test.rule", fingerprint="incremental-known"),
        Finding(scan_run_id=current.id, tool="semgrep", severity="high", title="Known issue",
                file_path="src/app.py", rule_id="test.rule", fingerprint="incremental-known"),
    ])
    db_session.commit()

    comparison = diff_latest_two_runs(db_session, project_id, "code", "code")
    assert comparison["comparison_status"] == "comparable"
    assert [finding.fingerprint for finding in comparison["unchanged"]] == ["incremental-known"]
    assert not comparison["new"]
    assert not comparison["fixed"]
    SessionLocal.remove()


def test_next_queued_code_scan_starts_only_when_project_is_idle(monkeypatch):
    session = SessionLocal()
    team = Team(name="Queued dispatcher team")
    project = Project(team=team, name="Queued dispatcher project", repo_url="https://github.com/example/dispatcher.git")
    session.add_all([team, project]); session.commit()
    waiting = ScanRun(project_id=project.id, scan_scope="code", scan_profile="code", status="queued")
    session.add(waiting); session.commit()
    project_id, waiting_id = project.id, waiting.id
    SessionLocal.remove()
    dispatched = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: dispatched.append((pid, run_id)))
    _dispatch_next_queued_code_scan(project_id)
    assert dispatched == [(project_id, waiting_id)]
    session = SessionLocal()
    session.add(ScanRun(project_id=project_id, scan_scope="code", scan_profile="code", status="running"))
    next_waiting = ScanRun(project_id=project_id, scan_scope="code", scan_profile="code", status="queued")
    session.add(next_waiting); session.commit(); SessionLocal.remove()
    _dispatch_next_queued_code_scan(project_id)
    assert dispatched == [(project_id, waiting_id)]


def test_dast_test_account_uses_same_encrypted_secret_store():
    encrypted_username = encrypt_secret("dast-test@example.org")
    encrypted_password = encrypt_secret("test-password-only")
    assert encrypted_username.startswith("fernet:v1:")
    assert encrypted_password.startswith("fernet:v1:")
    assert "dast-test@example.org" not in encrypted_username
    assert "test-password-only" not in encrypted_password
    assert decrypt_secret(encrypted_username) == "dast-test@example.org"
    assert decrypt_secret(encrypted_password) == "test-password-only"


def test_client_spider_plan_is_bounded_and_generates_json_report(tmp_path):
    plan_path = _write_client_spider_plan(str(tmp_path), "https://example.org", 2, 4)
    plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    jobs = {job["type"]: job for job in plan["jobs"]}
    assert jobs["spiderClient"]["parameters"]["maxDuration"] == 2
    assert jobs["activeScan"]["parameters"]["maxScanDurationInMins"] == 4
    assert jobs["report"]["parameters"]["reportFile"] == "report.json"
    assert plan["env"]["contexts"][0]["includePaths"] == [_dast_scope_regex("https://example.org")]
