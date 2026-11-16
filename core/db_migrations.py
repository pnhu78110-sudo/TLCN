"""Small, dependency-free schema upgrades for the development SQLite database.

For a production deployment, replace this with Alembic migrations.  Keeping the
upgrade here prevents existing ``app.db`` files from silently missing columns
when the SQLAlchemy models evolve during the project.
"""

import hashlib

from sqlalchemy import inspect, text


def _add_column_if_missing(connection, table_name: str, column_name: str, ddl: str) -> None:
    columns = {column["name"] for column in inspect(connection).get_columns(table_name)}
    if column_name not in columns:
        connection.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {ddl}"))


def _backfill_scan_display_orders(connection) -> None:
    """Give legacy rows stable, project-local scan labels."""
    columns = {column["name"] for column in inspect(connection).get_columns("scan_runs")}
    order_by = "created_at ASC, id ASC" if "created_at" in columns else "id ASC"
    rows = connection.execute(text("""
        SELECT id, project_id, display_order
        FROM scan_runs
        ORDER BY project_id ASC, """ + order_by)).mappings().all()
    used_by_project: dict[int, set[int]] = {}
    for row in rows:
        used = used_by_project.setdefault(row["project_id"], set())
        try:
            number = int(row["display_order"] or 0)
        except (TypeError, ValueError):
            number = 0
        if number <= 0 or number in used:
            number = 1
            while number in used:
                number += 1
            connection.execute(text("""
                UPDATE scan_runs SET display_order = :display_order WHERE id = :id
            """), {"display_order": number, "id": row["id"]})
        used.add(number)


def _backfill_finding_evidence_hashes(connection) -> None:
    """Give legacy persisted raw scanner records an integrity digest."""
    rows = connection.execute(text("""
        SELECT id, raw_output, evidence_sha256
        FROM findings
    """)).mappings().all()
    for row in rows:
        raw_output = row["raw_output"]
        if not isinstance(raw_output, str) or not raw_output or row["evidence_sha256"]:
            continue
        digest = hashlib.sha256(raw_output.encode("utf-8")).hexdigest()
        connection.execute(text("""
            UPDATE findings SET evidence_sha256 = :digest WHERE id = :id
        """), {"digest": digest, "id": row["id"]})


def migrate_schema(engine) -> None:
    """Upgrade the local schema without deleting existing scan history."""
    with engine.begin() as connection:
        tables = set(inspect(connection).get_table_names())
        if "users" in tables:
            # Existing demo/users predate email verification and remain usable.
            _add_column_if_missing(connection, "users", "is_email_verified",
                                   "is_email_verified INTEGER NOT NULL DEFAULT 1")
        if "email_verification_otps" in tables:
            _add_column_if_missing(connection, "email_verification_otps", "purpose",
                                   "purpose VARCHAR(30) NOT NULL DEFAULT 'verify_email'")
        if "scan_runs" in tables:
            _add_column_if_missing(connection, "scan_runs", "display_order", "display_order INTEGER")
            _add_column_if_missing(connection, "scan_runs", "repository_generation",
                                   "repository_generation INTEGER NOT NULL DEFAULT 1")
            _add_column_if_missing(connection, "scan_runs", "code_scan_include_paths", "code_scan_include_paths TEXT")
            _add_column_if_missing(connection, "scan_runs", "code_scan_exclude_paths", "code_scan_exclude_paths TEXT")
            _add_column_if_missing(connection, "scan_runs", "code_coverage_json", "code_coverage_json TEXT")
            _add_column_if_missing(connection, "scan_runs", "scan_mode",
                                   "scan_mode VARCHAR(20) NOT NULL DEFAULT 'full'")
            _add_column_if_missing(connection, "scan_runs", "status",
                                   "status VARCHAR(20) NOT NULL DEFAULT 'completed'")
            _add_column_if_missing(connection, "scan_runs", "scan_scope",
                                   "scan_scope VARCHAR(20) NOT NULL DEFAULT 'code'")
            # Preserve old DAST rows as legacy.
            _add_column_if_missing(connection, "scan_runs", "scan_profile",
                                   "scan_profile VARCHAR(20) NOT NULL DEFAULT 'legacy'")
            _add_column_if_missing(connection, "scan_runs", "dast_scan_preset",
                                   "dast_scan_preset VARCHAR(20)")
            _add_column_if_missing(connection, "scan_runs", "dast_target_snapshot", "dast_target_snapshot VARCHAR(500)")
            _add_column_if_missing(connection, "scan_runs", "dast_target_type",
                                   "dast_target_type VARCHAR(20)")
            _add_column_if_missing(connection, "scan_runs", "dast_api_definition_url",
                                   "dast_api_definition_url VARCHAR(500)")
            _add_column_if_missing(connection, "scan_runs", "dast_web_discovery",
                                   "dast_web_discovery VARCHAR(20)")
            _add_column_if_missing(connection, "scan_runs", "dast_discovery_json",
                                   "dast_discovery_json TEXT")
            _add_column_if_missing(connection, "scan_runs", "dast_preflight_json",
                                   "dast_preflight_json TEXT")
            _add_column_if_missing(connection, "scan_runs", "started_at",
                                   "started_at DATETIME")
            _add_column_if_missing(connection, "scan_runs", "finished_at",
                                   "finished_at DATETIME")
            _add_column_if_missing(connection, "scan_runs", "error_message",
                                   "error_message TEXT")
            _add_column_if_missing(connection, "scan_runs", "github_delivery_id",
                                   "github_delivery_id VARCHAR(100)")
            _backfill_scan_display_orders(connection)
        if "dast_endpoint_inventory" in tables:
            # Guard inventory columns for older development databases.
            _add_column_if_missing(connection, "dast_endpoint_inventory", "source_site_tree",
                                   "source_site_tree INTEGER NOT NULL DEFAULT 0")
            _add_column_if_missing(connection, "dast_endpoint_inventory", "repository_generation",
                                   "repository_generation INTEGER NOT NULL DEFAULT 1")
        if "projects" in tables:
            _add_column_if_missing(connection, "projects", "repository_generation",
                                   "repository_generation INTEGER NOT NULL DEFAULT 1")
            _add_column_if_missing(connection, "projects", "webhook_public_base_url", "webhook_public_base_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "code_scan_include_paths", "code_scan_include_paths TEXT NOT NULL DEFAULT ''")
            _add_column_if_missing(connection, "projects", "code_scan_exclude_paths", "code_scan_exclude_paths TEXT NOT NULL DEFAULT 'node_modules,dist,build,.git,coverage,.venv,venv'")
            _add_column_if_missing(connection, "projects", "dast_target_url", "dast_target_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "dast_extra_origin", "dast_extra_origin VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "dast_enabled", "dast_enabled INTEGER NOT NULL DEFAULT 0")
            _add_column_if_missing(connection, "projects", "dast_authorized", "dast_authorized INTEGER NOT NULL DEFAULT 0")
            _add_column_if_missing(connection, "projects", "dast_profile", "dast_profile VARCHAR(20) NOT NULL DEFAULT 'baseline'")
            _add_column_if_missing(connection, "projects", "dast_scan_preset", "dast_scan_preset VARCHAR(20) NOT NULL DEFAULT 'balanced'")
            _add_column_if_missing(connection, "projects", "dast_target_type", "dast_target_type VARCHAR(20) NOT NULL DEFAULT 'web'")
            _add_column_if_missing(connection, "projects", "dast_api_definition_url", "dast_api_definition_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "dast_web_discovery", "dast_web_discovery VARCHAR(20) NOT NULL DEFAULT 'traditional'")
            _add_column_if_missing(connection, "projects", "sla_critical_hours", "sla_critical_hours INTEGER NOT NULL DEFAULT 24")
            _add_column_if_missing(connection, "projects", "sla_high_hours", "sla_high_hours INTEGER NOT NULL DEFAULT 168")
            _add_column_if_missing(connection, "projects", "sla_medium_hours", "sla_medium_hours INTEGER NOT NULL DEFAULT 720")
            _add_column_if_missing(connection, "projects", "block_release_severity", "block_release_severity VARCHAR(20) NOT NULL DEFAULT 'critical'")
            _add_column_if_missing(connection, "projects", "dast_auth_enabled", "dast_auth_enabled INTEGER NOT NULL DEFAULT 0")
            _add_column_if_missing(connection, "projects", "dast_auth_mode", "dast_auth_mode VARCHAR(20) NOT NULL DEFAULT 'form'")
            _add_column_if_missing(connection, "projects", "dast_auth_login_url", "dast_auth_login_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "dast_auth_verify_url", "dast_auth_verify_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "dast_auth_username_env", "dast_auth_username_env VARCHAR(100)")
            _add_column_if_missing(connection, "projects", "dast_auth_password_env", "dast_auth_password_env VARCHAR(100)")
            _add_column_if_missing(connection, "projects", "dast_auth_username_enc", "dast_auth_username_enc TEXT")
            _add_column_if_missing(connection, "projects", "dast_auth_password_enc", "dast_auth_password_enc TEXT")
            _add_column_if_missing(connection, "projects", "dast_auth_username_field", "dast_auth_username_field VARCHAR(100) DEFAULT 'email'")
            _add_column_if_missing(connection, "projects", "dast_auth_password_field", "dast_auth_password_field VARCHAR(100) DEFAULT 'password'")
            _add_column_if_missing(connection, "projects", "dast_auth_csrf_field", "dast_auth_csrf_field VARCHAR(100)")
            _add_column_if_missing(connection, "projects", "dast_auth_extra_fields", "dast_auth_extra_fields TEXT")
            _add_column_if_missing(connection, "projects", "dast_auth_token_path", "dast_auth_token_path VARCHAR(200) DEFAULT 'token'")
            _add_column_if_missing(connection, "projects", "dast_auth_header_name", "dast_auth_header_name VARCHAR(100) DEFAULT 'Authorization'")
            _add_column_if_missing(connection, "projects", "dast_auth_header_prefix", "dast_auth_header_prefix VARCHAR(100) DEFAULT 'Bearer '")
        if "findings" in tables:
            _add_column_if_missing(connection, "findings", "evidence_sha256", "evidence_sha256 VARCHAR(64)")
            _add_column_if_missing(connection, "findings", "occurrence_state", "occurrence_state VARCHAR(20) NOT NULL DEFAULT 'new'")
            _add_column_if_missing(connection, "findings", "assignee_user_id", "assignee_user_id INTEGER")
            _add_column_if_missing(connection, "findings", "assignment_due_at", "assignment_due_at DATETIME")
            _add_column_if_missing(connection, "findings", "due_at", "due_at DATETIME")
            # Reclassify only raw-evidenced legacy ZAP informational alerts.
            if engine.dialect.name == "sqlite":
                connection.execute(text("""
                    UPDATE findings SET severity = 'informational'
                    WHERE tool = 'zap' AND severity = 'low'
                      AND CASE WHEN json_valid(raw_output)
                          THEN CAST(json_extract(raw_output, '$.alert.riskcode') AS TEXT) = '0'
                          ELSE 0 END
                """))
            _backfill_finding_evidence_hashes(connection)
        if "ai_explanation_versions" in tables:
            _add_column_if_missing(connection, "ai_explanation_versions", "input_hash",
                                   "input_hash VARCHAR(64)")
            connection.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_ai_explanation_versions_input_hash "
                "ON ai_explanation_versions (input_hash)"
            ))
            _add_column_if_missing(connection, "ai_explanation_versions", "mode",
                                   "mode VARCHAR(20) NOT NULL DEFAULT 'analysis'")
            _add_column_if_missing(connection, "ai_explanation_versions", "evidence_snapshot", "evidence_snapshot TEXT")
            _add_column_if_missing(connection, "ai_explanation_versions", "citation_checked", "citation_checked INTEGER")
            _add_column_if_missing(connection, "ai_explanation_versions", "citation_verified", "citation_verified INTEGER")
            _add_column_if_missing(connection, "ai_explanation_versions", "citation_ids", "citation_ids VARCHAR(200)")
        if "ai_chat_messages" in tables:
            _add_column_if_missing(connection, "ai_chat_messages", "source_kind", "source_kind VARCHAR(40)")
