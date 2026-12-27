"""Small, dependency-free schema upgrades for the development SQLite database.

For a production deployment, replace this with Alembic migrations.  Keeping the
upgrade here prevents existing ``app.db`` files from silently missing columns
when the SQLAlchemy models evolve during the project.
"""

import hashlib
import json
from types import SimpleNamespace

from sqlalchemy import inspect, text
from repository.repository_policy import repository_url_for_display
from scanning.fingerprints import stored_sast_fingerprint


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


def _migrate_sast_fingerprints(connection) -> None:
    """Remove legacy source-line dependence from persisted SAST/SCA identities."""
    required = {"id", "tool", "file_path", "rule_id", "title", "raw_output", "fingerprint"}
    if not required.issubset({column["name"] for column in inspect(connection).get_columns("findings")}):
        return
    rows = connection.execute(text("""
        SELECT id, tool, file_path, rule_id, title, raw_output, fingerprint
        FROM findings
        WHERE tool IN ('bandit', 'semgrep', 'osv-scanner')
    """)).mappings().all()
    for row in rows:
        fingerprint = stored_sast_fingerprint(SimpleNamespace(**dict(row)))
        if fingerprint and fingerprint != row["fingerprint"]:
            connection.execute(text("""
                UPDATE findings SET fingerprint = :fingerprint WHERE id = :id
            """), {"fingerprint": fingerprint, "id": row["id"]})


def _redact_legacy_repository_urls(connection) -> None:
    """Remove embedded credentials/query strings from URLs saved by older versions."""
    columns = {column["name"] for column in inspect(connection).get_columns("projects")}
    if "repo_url" not in columns:
        return
    rows = connection.execute(text("SELECT id, repo_url FROM projects")).mappings().all()
    for row in rows:
        safe_value = repository_url_for_display(row["repo_url"])
        if safe_value != row["repo_url"]:
            connection.execute(
                text("UPDATE projects SET repo_url = :repo_url WHERE id = :id"),
                {"repo_url": safe_value, "id": row["id"]},
            )


def _rebuild_inventory_unique_constraint(connection) -> None:
    """Align the SQLite inventory key with repository-generation isolation."""
    expected = ["project_id", "repository_generation", "origin_scope", "target_key", "method", "path"]
    if connection.dialect.name == "sqlite":
        unique_indexes = connection.execute(text("PRAGMA index_list('dast_endpoint_inventory')")).all()
        current = []
        for index in unique_indexes:
            if not index[2]:
                continue
            columns = connection.execute(text(f"PRAGMA index_info('{index[1]}')")).all()
            current.append([column[2] for column in columns])
    else:
        current = [item.get("column_names") for item in
                   inspect(connection).get_unique_constraints("dast_endpoint_inventory")]
    if expected in current:
        return

    connection.execute(text("ALTER TABLE dast_endpoint_inventory RENAME TO _legacy_dast_endpoint_inventory"))
    connection.execute(text("""
        CREATE TABLE dast_endpoint_inventory (
            id INTEGER NOT NULL PRIMARY KEY,
            project_id INTEGER NOT NULL,
            repository_generation INTEGER NOT NULL DEFAULT 1,
            origin_scope VARCHAR(12) NOT NULL DEFAULT 'target',
            target_key VARCHAR(600) NOT NULL DEFAULT '',
            method VARCHAR(12) NOT NULL DEFAULT 'GET',
            path VARCHAR(500) NOT NULL,
            source_code INTEGER NOT NULL DEFAULT 0,
            source_dast INTEGER NOT NULL DEFAULT 0,
            source_site_tree INTEGER NOT NULL DEFAULT 0,
            source_openapi INTEGER NOT NULL DEFAULT 0,
            observed_by_zap INTEGER NOT NULL DEFAULT 0,
            dynamic_path INTEGER NOT NULL DEFAULT 0,
            seed_eligible INTEGER NOT NULL DEFAULT 0,
            first_seen_run_id INTEGER,
            last_seen_run_id INTEGER,
            created_at DATETIME,
            updated_at DATETIME,
            CONSTRAINT uq_dast_endpoint_inventory_route UNIQUE
                (project_id, repository_generation, origin_scope, target_key, method, path),
            FOREIGN KEY(project_id) REFERENCES projects (id)
        )
    """))
    connection.execute(text("""
        INSERT INTO dast_endpoint_inventory (
            id, project_id, repository_generation, origin_scope, target_key, method, path,
            source_code, source_dast, source_site_tree, source_openapi, observed_by_zap,
            dynamic_path, seed_eligible, first_seen_run_id, last_seen_run_id, created_at, updated_at
        )
        SELECT
            id, project_id, repository_generation, origin_scope, target_key, method, path,
            source_code, source_dast, source_site_tree, source_openapi, observed_by_zap,
            dynamic_path, seed_eligible, first_seen_run_id, last_seen_run_id, created_at, updated_at
        FROM _legacy_dast_endpoint_inventory
    """))
    connection.execute(text("DROP TABLE _legacy_dast_endpoint_inventory"))
    connection.execute(text(
        "CREATE INDEX ix_dast_endpoint_inventory_project_id ON dast_endpoint_inventory (project_id)"
    ))
    connection.execute(text(
        "CREATE INDEX ix_dast_endpoint_inventory_repository_generation "
        "ON dast_endpoint_inventory (repository_generation)"
    ))
    connection.execute(text(
        "CREATE INDEX ix_dast_endpoint_inventory_origin_scope ON dast_endpoint_inventory (origin_scope)"
    ))
    connection.execute(text(
        "CREATE INDEX ix_dast_endpoint_inventory_target_key ON dast_endpoint_inventory (target_key)"
    ))


def _drop_empty_legacy_ai_review_table(connection) -> None:
    """Remove only the unused zero-row table left by an earlier AI-review design."""
    tables = set(inspect(connection).get_table_names())
    if "ai_explanation_reviews" not in tables:
        return
    count = connection.execute(text("SELECT COUNT(*) FROM ai_explanation_reviews")).scalar_one()
    if count == 0:
        connection.execute(text("DROP TABLE ai_explanation_reviews"))


def _rename_legacy_dast_deep_preset(connection) -> None:
    """Rename the former eight-minute ``deep`` preset exactly once.

    Earlier releases stored the eight-minute option as ``deep``.  The name is
    now used for the twenty-minute profile, so changing existing rows without
    a marker would also rewrite genuinely new scans after a later restart.
    """
    tables = set(inspect(connection).get_table_names())
    if not {"projects", "scan_runs"} & tables:
        return
    connection.execute(text("""
        CREATE TABLE IF NOT EXISTS schema_migration_markers (
            name VARCHAR(100) NOT NULL PRIMARY KEY
        )
    """))
    marker = "dast_preset_deep_8_to_advanced"
    exists = connection.execute(
        text("SELECT 1 FROM schema_migration_markers WHERE name = :name"), {"name": marker}
    ).first()
    if exists:
        return

    if "projects" in tables:
        project_columns = {column["name"] for column in inspect(connection).get_columns("projects")}
        if "dast_scan_preset" in project_columns:
            connection.execute(text("""
                UPDATE projects SET dast_scan_preset = 'advanced'
                WHERE dast_scan_preset = 'deep'
            """))

    if "scan_runs" in tables:
        run_columns = {column["name"] for column in inspect(connection).get_columns("scan_runs")}
        if "dast_scan_preset" in run_columns:
            connection.execute(text("""
                UPDATE scan_runs SET dast_scan_preset = 'advanced'
                WHERE dast_scan_preset = 'deep'
            """))
        if {"id", "dast_discovery_json"}.issubset(run_columns):
            rows = connection.execute(text("""
                SELECT id, dast_discovery_json FROM scan_runs
                WHERE dast_discovery_json IS NOT NULL AND dast_discovery_json != ''
            """)).mappings().all()
            for row in rows:
                try:
                    discovery = json.loads(row["dast_discovery_json"])
                except (TypeError, ValueError):
                    continue
                metadata = discovery.get("scan_metadata") if isinstance(discovery, dict) else None
                if not isinstance(metadata, dict) or metadata.get("preset") != "deep":
                    continue
                metadata["preset"] = "advanced"
                connection.execute(text("""
                    UPDATE scan_runs SET dast_discovery_json = :payload WHERE id = :id
                """), {"payload": json.dumps(discovery, ensure_ascii=False), "id": row["id"]})

    connection.execute(
        text("INSERT INTO schema_migration_markers (name) VALUES (:name)"), {"name": marker}
    )


def migrate_schema(engine) -> None:
    """Upgrade the local schema without deleting existing scan history."""
    with engine.begin() as connection:
        tables = set(inspect(connection).get_table_names())
        if (engine.dialect.name == "sqlite" and "findings" in tables
                and any(column["name"] == "scan_run_id" for column in inspect(connection).get_columns("findings"))):
            connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_findings_scan_run_id ON findings (scan_run_id)")
        if "users" in tables:
            # Existing demo/users predate email verification and remain usable.
            _add_column_if_missing(connection, "users", "is_email_verified",
                                   "is_email_verified INTEGER NOT NULL DEFAULT 1")
        if "email_verification_otps" in tables:
            _add_column_if_missing(connection, "email_verification_otps", "purpose",
                                   "purpose VARCHAR(30) NOT NULL DEFAULT 'verify_email'")
            _add_column_if_missing(connection, "email_verification_otps", "registration_nonce_hash",
                                   "registration_nonce_hash VARCHAR(64)")
            _add_column_if_missing(connection, "email_verification_otps", "pending_password_hash",
                                   "pending_password_hash VARCHAR(255)")
            _add_column_if_missing(connection, "email_verification_otps", "pending_name",
                                   "pending_name VARCHAR(100)")
        if "finding_status_log" in tables:
            _add_column_if_missing(connection, "finding_status_log", "verification_run_id",
                                   "verification_run_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL")
        if "scan_runs" in tables:
            _add_column_if_missing(connection, "scan_runs", "task_limit_seconds", "task_limit_seconds INTEGER")
            _add_column_if_missing(connection, "scan_runs", "task_end_reason", "task_end_reason VARCHAR(24)")
            _add_column_if_missing(connection, "scan_runs", "task_timing_json", "task_timing_json TEXT")
            _add_column_if_missing(connection, "scan_runs", "display_order", "display_order INTEGER")
            _add_column_if_missing(connection, "scan_runs", "repository_generation",
                                   "repository_generation INTEGER NOT NULL DEFAULT 1")
            _add_column_if_missing(connection, "scan_runs", "code_scan_include_paths", "code_scan_include_paths TEXT")
            _add_column_if_missing(connection, "scan_runs", "code_scan_exclude_paths", "code_scan_exclude_paths TEXT")
            _add_column_if_missing(connection, "scan_runs", "code_scan_include_tests", "code_scan_include_tests INTEGER")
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
            if engine.dialect.name == "sqlite":
                _rebuild_inventory_unique_constraint(connection)
        if "projects" in tables:
            _add_column_if_missing(connection, "projects", "ai_share_mode",
                                   "ai_share_mode VARCHAR(20) NOT NULL DEFAULT 'minimal'")
            _add_column_if_missing(connection, "projects", "ai_policy_revision",
                                   "ai_policy_revision INTEGER NOT NULL DEFAULT 1")
            _redact_legacy_repository_urls(connection)
            _add_column_if_missing(connection, "projects", "repository_generation",
                                   "repository_generation INTEGER NOT NULL DEFAULT 1")
            _add_column_if_missing(connection, "projects", "webhook_public_base_url", "webhook_public_base_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "code_scan_include_paths", "code_scan_include_paths TEXT NOT NULL DEFAULT ''")
            _add_column_if_missing(connection, "projects", "code_scan_include_tests",
                                   "code_scan_include_tests INTEGER NOT NULL DEFAULT 0")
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
        _rename_legacy_dast_deep_preset(connection)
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
            _migrate_sast_fingerprints(connection)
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
        _drop_empty_legacy_ai_review_table(connection)
