"""Regression checks for the most important SecPipe security flows."""

import json
import os
import re
import tempfile
import hashlib
import hmac
import importlib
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

from app import (app, engine, SessionLocal, assign_project_scan_numbers, build_project_report_data, canonical_github_repo_url,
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
from scanning.severity_evidence import is_scanner_diagnostic, unverified_target_finding_count  # noqa: E402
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
    _run_json_command, _scanner_failure_diagnostic, _not_applicable, normalize_dast_target, validate_dast_target, run_full_scan, run_zap_scan, ScannerError,
    cleanup_repo, clone_repo,
)
from core.security import (MemoryRateLimiter, environment_is_production, rate_limiter,
                           security_response_headers, validate_production_debug,
                           validate_production_secret, trusted_proxy_hops)  # noqa: E402
from core.secrets_store import decrypt_secret, encrypt_secret  # noqa: E402
from repository.push_changes import parse_selected_paths, summarize_push_payload  # noqa: E402
from repository.repository_policy import (  # noqa: E402
    RepositoryUrlError, normalize_repository_url, repository_url_for_display, validate_project_name,
)
from routes.collaboration_routes import _assignment_due_from_form  # noqa: E402
from routes.scan_routes import _dast_form_matches_saved  # noqa: E402




def csrf_from(response):
    match = re.search(r"name='_csrf_token'.*?value=t", response.get_data(as_text=True))
    # Read the JS token from the signed test session.
    assert match
    return None


def session_csrf(client):
    client.get("/login")
    with client.session_transaction() as flask_session:
        return flask_session["_csrf_token"]


def approved_ai_preview(client, csrf, **payload):
    headers = {"X-CSRF-Token": csrf}
    draft = client.post("/project/1/assistant/preview", json=payload, headers=headers)
    assert draft.status_code == 200
    draft = draft.get_json()
    review = {"review_token": draft["token"]}
    if draft["kind"] == "finding":
        review["sources"] = {s["id"]: s["content"] for s in draft["sources"] if s["id"] != "E1"}
    else:
        review["content"] = draft["content"]
        review["question"] = draft["question"]
    result = client.post("/project/1/assistant/preview", json=review, headers=headers)
    assert result.status_code == 200
    return result.get_json()
