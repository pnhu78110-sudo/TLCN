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
            _add_column_if_missing(connection, "scan_runs", "status",
                                   "status VARCHAR(20) NOT NULL DEFAULT 'completed'")
            _add_column_if_missing(connection, "scan_runs", "scan_scope",
                                   "scan_scope VARCHAR(20) NOT NULL DEFAULT 'code'")
            _add_column_if_missing(connection, "scan_runs", "started_at",
                                   "started_at DATETIME")
            _add_column_if_missing(connection, "scan_runs", "finished_at",
                                   "finished_at DATETIME")
            _add_column_if_missing(connection, "scan_runs", "error_message",
                                   "error_message TEXT")
            _add_column_if_missing(connection, "scan_runs", "github_delivery_id",
                                   "github_delivery_id VARCHAR(100)")
        if "projects" in tables:
            _add_column_if_missing(connection, "projects", "dast_target_url", "dast_target_url VARCHAR(500)")
            _add_column_if_missing(connection, "projects", "dast_enabled", "dast_enabled INTEGER NOT NULL DEFAULT 0")
            _add_column_if_missing(connection, "projects", "dast_profile", "dast_profile VARCHAR(20) NOT NULL DEFAULT 'baseline'")
