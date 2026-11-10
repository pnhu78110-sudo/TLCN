"""Small, dependency-free schema upgrades for the development SQLite database.

For a production deployment, replace this with Alembic migrations.  Keeping the
upgrade here prevents existing ``app.db`` files from silently missing columns
when the SQLAlchemy models evolve during the project.
"""

from sqlalchemy import inspect, text


def _add_column_if_missing(connection, table_name: str, column_name: str, ddl: str) -> None:
    columns = {column["name"] for column in inspect(connection).get_columns(table_name)}
    if column_name not in columns:
        connection.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {ddl}"))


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
