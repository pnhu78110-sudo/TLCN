"""
models.py - Schema database cho hệ thống trợ lý AI phân tích bảo mật mã nguồn.
Dùng SQLAlchemy ORM, không viết SQL tay.

Chạy thử nhanh:
    python models.py
sẽ tạo file app.db (SQLite) trong thư mục hiện tại theo đúng schema này.
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, Text, DateTime, ForeignKey, UniqueConstraint
)
from sqlalchemy.orm import declarative_base, relationship, object_session
from sqlalchemy import create_engine
from flask_login import UserMixin

Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


# Users
class User(Base, UserMixin):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    is_email_verified = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=utcnow)

    # Memberships through TeamMember.
    team_memberships = relationship("TeamMember", back_populates="user")

    # Finding status changes.
    status_changes = relationship("FindingStatusLog", back_populates="changed_by_user")

    def __repr__(self):
        return f"<User id={self.id} email={self.email}>"


class EmailVerificationOTP(Base):
    """One-time verification codes are stored as hashes, never plaintext."""
    __tablename__ = "email_verification_otps"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    code_hash = Column(String(255), nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at = Column(DateTime, nullable=True)
    attempts = Column(Integer, nullable=False, default=0)
    purpose = Column(String(30), nullable=False, default="verify_email")
    registration_nonce_hash = Column(String(64), nullable=True, index=True)
    pending_password_hash = Column(String(255), nullable=True)
    pending_name = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=utcnow)

    user = relationship("User")


# Teams
class Team(Base):
    __tablename__ = "teams"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    created_at = Column(DateTime, default=utcnow)

    members = relationship("TeamMember", back_populates="team", cascade="all, delete-orphan")
    projects = relationship("Project", back_populates="team", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Team id={self.id} name={self.name}>"


# Team membership
class TeamMember(Base):
    __tablename__ = "team_members"
    __table_args__ = (
        # One role per user and team.
        UniqueConstraint("team_id", "user_id", name="uq_team_user"),
    )

    id = Column(Integer, primary_key=True)
    team_id = Column(Integer, ForeignKey("teams.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    # "owner" | "member" | "viewer"
    role = Column(String(20), nullable=False, default="member")

    team = relationship("Team", back_populates="members")
    user = relationship("User", back_populates="team_memberships")

    def __repr__(self):
        return f"<TeamMember team={self.team_id} user={self.user_id} role={self.role}>"


# Projects
class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True)
    team_id = Column(Integer, ForeignKey("teams.id"), nullable=False)
    name = Column(String(150), nullable=False)
    repo_url = Column(String(500), nullable=False)
    # Isolates route guidance after a repository change.
    repository_generation = Column(Integer, nullable=False, default=1)

    # Encrypted GitHub PAT only.
    github_token_enc = Column(Text, nullable=True)

    # Generated GitHub webhook secret.
    webhook_secret = Column(String(64), nullable=True)

    webhook_enabled = Column(Integer, default=0)  # 0/1, SQLite không có bool riêng
    # Public HTTPS base for webhook display.
    webhook_public_base_url = Column(String(500), nullable=True)
    # Relative Code Scan scope.
    code_scan_include_paths = Column(Text, nullable=False, default="")
    code_scan_include_tests = Column(Integer, nullable=False, default=0, server_default="0")
    code_scan_exclude_paths = Column(Text, nullable=False,
                                     default="node_modules,dist,build,.git,coverage,.venv,venv")
    dast_target_url = Column(String(500), nullable=True)
    # Explicitly authorized additional origin, never inferred from traffic.
    dast_extra_origin = Column(String(500), nullable=True)
    dast_enabled = Column(Integer, nullable=False, default=0)
    # Existing projects must explicitly reconfirm authorization after upgrade.
    dast_authorized = Column(Integer, nullable=False, default=0)
    dast_profile = Column(String(20), nullable=False, default="baseline")
    # Automatic web flow; legacy values remain readable.
    dast_target_type = Column(String(20), nullable=False, default="web")
    dast_api_definition_url = Column(String(500), nullable=True)
    # Traditional handles HTML; client handles JS-heavy apps.
    dast_web_discovery = Column(String(20), nullable=False, default="traditional")
    # Owner-selected DAST time/coverage preset.
    dast_scan_preset = Column(String(20), nullable=False, default="balanced")
    # Legacy SLA fields are retained for existing databases.
    sla_critical_hours = Column(Integer, nullable=False, default=24)
    sla_high_hours = Column(Integer, nullable=False, default=168)
    sla_medium_hours = Column(Integer, nullable=False, default=720)
    block_release_severity = Column(String(20), nullable=False, default="critical")
    ai_share_mode = Column(String(20), nullable=False, default="minimal")
    ai_policy_revision = Column(Integer, nullable=False, default=1)
    # Encrypted opt-in credentials; legacy fields support migration.
    dast_auth_enabled = Column(Integer, nullable=False, default=0)
    # HTML form, JSON/JWT, or OAuth password flow.
    dast_auth_mode = Column(String(20), nullable=False, default="form")
    dast_auth_login_url = Column(String(500), nullable=True)
    dast_auth_verify_url = Column(String(500), nullable=True)
    dast_auth_username_env = Column(String(100), nullable=True)
    dast_auth_password_env = Column(String(100), nullable=True)
    # Encrypted test account; legacy columns support migration.
    dast_auth_username_enc = Column(Text, nullable=True)
    dast_auth_password_enc = Column(Text, nullable=True)
    # Field names use safe same-scope evidence; credentials are never inferred.
    dast_auth_username_field = Column(String(100), nullable=True, default="email")
    dast_auth_password_field = Column(String(100), nullable=True, default="password")
    # Optional anti-CSRF field name.
    dast_auth_csrf_field = Column(String(100), nullable=True)
    # Safe literal form fields only; never secrets.
    dast_auth_extra_fields = Column(Text, nullable=True)
    # JSON token path and request header settings.
    dast_auth_token_path = Column(String(200), nullable=True, default="token")
    dast_auth_header_name = Column(String(100), nullable=True, default="Authorization")
    dast_auth_header_prefix = Column(String(100), nullable=True, default="Bearer ")
    created_at = Column(DateTime, default=utcnow)

    team = relationship("Team", back_populates="projects")
    scan_runs = relationship("ScanRun", back_populates="project", cascade="all, delete-orphan")
    pending_code_changes = relationship("PendingCodeChange", back_populates="project", cascade="all, delete-orphan")
    dast_endpoints = relationship("DastEndpointInventory", back_populates="project",
                                  cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Project id={self.id} name={self.name}>"


class DastEndpointInventory(Base):
    """Project-local, non-sensitive route inventory used to guide later DAST runs.

    This is deliberately not a stored ZAP session. Only a normalized HTTP
    method and path are retained; query strings, headers, bodies and test
    account material are never written to this table.
    """
    __tablename__ = "dast_endpoint_inventory"
    __table_args__ = (
        UniqueConstraint("project_id", "repository_generation", "origin_scope", "target_key", "method", "path",
                         name="uq_dast_endpoint_inventory_route"),
    )

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    repository_generation = Column(Integer, nullable=False, default=1, index=True)
    # target/extra are origins; auto is a repository route.
    origin_scope = Column(String(12), nullable=False, default="target", index=True)
    # Prevents stale target observations becoming seeds.
    target_key = Column(String(600), nullable=False, default="", index=True)
    method = Column(String(12), nullable=False, default="GET")
    path = Column(String(500), nullable=False)
    source_code = Column(Integer, nullable=False, default=0)
    source_dast = Column(Integer, nullable=False, default=0)
    source_site_tree = Column(Integer, nullable=False, default=0)
    source_openapi = Column(Integer, nullable=False, default=0)
    observed_by_zap = Column(Integer, nullable=False, default=0)
    dynamic_path = Column(Integer, nullable=False, default=0)
    seed_eligible = Column(Integer, nullable=False, default=0)
    first_seen_run_id = Column(Integer, nullable=True)
    last_seen_run_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    project = relationship("Project", back_populates="dast_endpoints")

    def __repr__(self):
        return f"<DastEndpointInventory project={self.project_id} {self.method} {self.path}>"


class PendingCodeChange(Base):
    """A signed push awaiting a human decision about Code Scan scope.

    GitHub supplies file names only; no source, credentials or webhook payload
    is retained. Separate pushes remain available for review.
    """
    __tablename__ = "pending_code_changes"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    before_commit = Column(String(40), nullable=True)
    after_commit = Column(String(40), nullable=False, index=True)
    branch = Column(String(200), nullable=False)
    github_delivery_id = Column(String(100), nullable=True, index=True)
    added_files_json = Column(Text, nullable=False, default="[]")
    modified_files_json = Column(Text, nullable=False, default="[]")
    removed_files_json = Column(Text, nullable=False, default="[]")
    payload_incomplete = Column(Integer, nullable=False, default=0)
    # pending -> scanning -> scanned/failed; superseded rows remain auditable.
    status = Column(String(20), nullable=False, default="pending", index=True)
    selected_paths = Column(Text, nullable=True)
    scan_run_id = Column(Integer, nullable=True, index=True)
    received_at = Column(DateTime, default=utcnow, index=True)
    reviewed_at = Column(DateTime, nullable=True)

    project = relationship("Project", back_populates="pending_code_changes")

    def __repr__(self):
        return f"<PendingCodeChange project={self.project_id} commit={self.after_commit[:12]}>"


# Scan history
class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    # Legacy label kept for compatibility with existing databases.
    display_order = Column(Integer, nullable=True)
    # Isolates inventory after a repository change.
    repository_generation = Column(Integer, nullable=False, default=1, index=True)

    commit_hash = Column(String(40), nullable=True)
    # "push" | "manual" | "scheduled"
    trigger = Column(String(20), nullable=False, default="manual")

    # Incomplete runs never establish fixed findings.
    status = Column(String(20), nullable=False, default="queued")
    task_limit_seconds = Column(Integer, nullable=True)
    task_end_reason = Column(String(24), nullable=True)
    task_timing_json = Column(Text, nullable=True)
    # Keep Code Scan and DAST comparison streams separate.
    scan_scope = Column(String(20), nullable=False, default="code", index=True)
    # Compare DAST only within the same profile.
    scan_profile = Column(String(20), nullable=False, default="code", index=True)
    # Preserves the DAST preset for reproducible history.
    dast_scan_preset = Column(String(20), nullable=True)
    dast_target_snapshot = Column(String(500), nullable=True)
    # Immutable DAST input snapshot for a queued/history run.
    dast_target_type = Column(String(20), nullable=True)
    dast_api_definition_url = Column(String(500), nullable=True)
    dast_web_discovery = Column(String(20), nullable=True)
    # Optional, sanitized discovery evidence; NULL for older/unsupported runs.
    dast_discovery_json = Column(Text, nullable=True)
    dast_preflight_json = Column(Text, nullable=True)
    # Immutable Code Scan scope snapshot for reproducible scan history.
    # Full scans support project-wide comparisons; changed scans never do.
    scan_mode = Column(String(20), nullable=False, default="full", index=True)
    code_scan_include_paths = Column(Text, nullable=True)
    code_scan_include_tests = Column(Integer, nullable=True)
    code_scan_exclude_paths = Column(Text, nullable=True)
    code_coverage_json = Column(Text, nullable=True)
    started_at = Column(DateTime, default=utcnow)
    finished_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    github_delivery_id = Column(String(100), nullable=True, index=True)

    created_at = Column(DateTime, default=utcnow, index=True)

    project = relationship("Project", back_populates="scan_runs")
    findings = relationship("Finding", back_populates="scan_run", cascade="all, delete-orphan")
    tool_runs = relationship("ScanToolRun", back_populates="scan_run", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<ScanRun id={self.id} project={self.project_id} trigger={self.trigger}>"

    @classmethod
    def project_display_numbers(cls, session, project_id, *, refresh=False):
        """Number the entire project before applying view filters or pagination."""
        key = ("project_scan_numbers", project_id)
        transaction = session.get_transaction()
        cached = session.info.get(key)
        if not refresh and transaction is not None and cached and cached[0] is transaction:
            return cached[1]
        ordered = (session.query(cls.id).filter(cls.project_id == project_id)
                   .order_by(cls.created_at.asc(), cls.id.asc()))
        numbers = {run_id: number for number, (run_id,) in enumerate(ordered, start=1)}
        session.info[key] = (session.get_transaction(), numbers)
        return numbers

    @property
    def display_number(self):
        """Project-local position of this run in the retained history."""
        session = object_session(self)
        if session is None:
            return getattr(self, "_display_number", None)
        numbers = self.project_display_numbers(session, self.project_id)
        if self.id is not None and self.id not in numbers:
            numbers = self.project_display_numbers(session, self.project_id, refresh=True)
        self._display_number = numbers.get(self.id)
        return self._display_number

    def display_label_for(self, scan_run_id):
        """Show a retained run's ordinal, or its ID when only evidence remains."""
        session = object_session(self)
        numbers = self.project_display_numbers(session, self.project_id) if session is not None else {}
        if scan_run_id in numbers:
            return f"#{numbers[scan_run_id]}"
        return f"ID {scan_run_id}" if scan_run_id is not None else "chưa xác định"


class ScanToolRun(Base):
    """Execution status and diagnostics for one scanner within a ScanRun."""
    __tablename__ = "scan_tool_runs"

    id = Column(Integer, primary_key=True)
    scan_run_id = Column(Integer, ForeignKey("scan_runs.id"), nullable=False, index=True)
    tool = Column(String(30), nullable=False)
    status = Column(String(20), nullable=False, default="running")
    finding_count = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime, default=utcnow)
    finished_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)

    scan_run = relationship("ScanRun", back_populates="tool_runs")


# Findings
class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True)
    scan_run_id = Column(Integer, ForeignKey("scan_runs.id"), nullable=False, index=True)

    # "bandit" | "semgrep" | "zap" | "osv-scanner"
    tool = Column(String(30), nullable=False)

    # Shared severity scale across tools.
    severity = Column(String(20), nullable=False)

    # new | assigned | in_progress | reassignment_requested |
    # pending_verification | fixed | ignored
    status = Column(String(20), nullable=False, default="new")

    title = Column(String(255), nullable=False)
    file_path = Column(String(500), nullable=True)
    line_number = Column(Integer, nullable=True)
    rule_id = Column(String(150), nullable=True)

    # Raw tool output for evidence and AI context.
    raw_output = Column(Text, nullable=True)
    # SHA-256 of the raw scanner record at persistence time.
    evidence_sha256 = Column(String(64), nullable=True)

    # Nearby source from the scanned repository.
    code_snippet = Column(Text, nullable=True)

    # Cached AI explanation and remediation.
    ai_explanation = Column(Text, nullable=True)

    # Stable cross-scan finding identity.
    fingerprint = Column(String(64), nullable=False, index=True)

    # Carries human triage across matching occurrences.
    occurrence_state = Column(String(20), nullable=False, default="new")  # new | existing
    assignee_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    # Owner-set target for the current assignee; due_at is a legacy field.
    assignment_due_at = Column(DateTime, nullable=True, index=True)
    due_at = Column(DateTime, nullable=True, index=True)

    created_at = Column(DateTime, default=utcnow)

    scan_run = relationship("ScanRun", back_populates="findings")
    status_log = relationship("FindingStatusLog", back_populates="finding", cascade="all, delete-orphan")
    assignee = relationship("User", foreign_keys=[assignee_user_id])
    comments = relationship("FindingComment", back_populates="finding", cascade="all, delete-orphan")
    ai_feedback = relationship("AIFeedback", back_populates="finding", cascade="all, delete-orphan")
    ai_explanation_versions = relationship("AIExplanationVersion", back_populates="finding", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Finding id={self.id} tool={self.tool} severity={self.severity} status={self.status}>"


# Finding status history
class FindingStatusLog(Base):
    __tablename__ = "finding_status_log"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    changed_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    old_status = Column(String(20), nullable=True)
    new_status = Column(String(20), nullable=False)
    note = Column(Text, nullable=True)
    verification_run_id = Column(Integer, ForeignKey("scan_runs.id", ondelete="SET NULL"), nullable=True)

    changed_at = Column(DateTime, default=utcnow)

    finding = relationship("Finding", back_populates="status_log")
    changed_by_user = relationship("User", back_populates="status_changes")

    def __repr__(self):
        return f"<FindingStatusLog finding={self.finding_id} {self.old_status}->{self.new_status}>"


class FindingComment(Base):
    """Discussion attached to one scan finding; useful as triage evidence."""
    __tablename__ = "finding_comments"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)
    author_user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=utcnow, index=True)

    finding = relationship("Finding", back_populates="comments")
    author = relationship("User")


class AIFeedback(Base):
    """One user rating per finding, used to evaluate AI remediation quality."""
    __tablename__ = "ai_feedback"
    __table_args__ = (UniqueConstraint("finding_id", "user_id", name="uq_ai_feedback_finding_user"),)

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    rating = Column(String(20), nullable=False)  # helpful | not_helpful
    note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    finding = relationship("Finding", back_populates="ai_feedback")
    user = relationship("User")


class AIExplanationVersion(Base):
    """Immutable AI remediation/analysis answers linked to one evidence snapshot."""
    __tablename__ = "ai_explanation_versions"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)
    requested_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    model_name = Column(String(120), nullable=False, default="gemini")
    prompt_version = Column(String(30), nullable=False, default="finding-v2")
    # Cache key uses redacted evidence, prompt version, and model.
    input_hash = Column(String(64), nullable=True, index=True)
    # analysis is legacy; quick and detail are current views.
    mode = Column(String(20), nullable=False, default="analysis", index=True)
    response = Column(Text, nullable=False)
    evidence_snapshot = Column(Text, nullable=True)
    # Citation gate result; None is a legacy answer.
    citation_checked = Column(Integer, nullable=True)
    citation_verified = Column(Integer, nullable=True)
    citation_ids = Column(String(200), nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)

    finding = relationship("Finding", back_populates="ai_explanation_versions")
    requested_by = relationship("User")


    reviews = relationship("AIResponseReview", cascade="all, delete-orphan")


class AIResponseReview(Base):
    """Project, finding and mode follow the immutable answer, never client fields."""
    __tablename__ = "ai_response_reviews"
    version_id = Column(Integer, ForeignKey("ai_explanation_versions.id", ondelete="CASCADE"), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    scores = Column(Text, nullable=False)
    comment = Column(Text, nullable=False, default="")
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class Notification(Base):
    """An in-app notification for a user action that needs attention."""
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=True, index=True)
    kind = Column(String(40), nullable=False, default="finding_assigned")
    message = Column(String(500), nullable=False)
    is_read = Column(Integer, nullable=False, default=0, index=True)
    created_at = Column(DateTime, default=utcnow, index=True)
    read_at = Column(DateTime, nullable=True)

    user = relationship("User")
    project = relationship("Project")
    finding = relationship("Finding")


class AIChatMessage(Base):
    """Short, project-scoped chat history for the defensive AI assistant."""
    __tablename__ = "ai_chat_messages"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    role = Column(String(20), nullable=False)  # user | assistant
    content = Column(Text, nullable=False)
    # Provenance label for assistant replies; it does not prove factual correctness.
    source_kind = Column(String(40), nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)


class AIUsageEvent(Base):
    """One provider-bound Gemini request, kept without prompt or secret data.

    Chat history is not a reliable billing/control record: deterministic local
    answers do not call Gemini and remediation answers can be served from the
    evidence cache.  This small append-only record therefore tracks only a
    request that is about to be sent to the model provider.
    """
    __tablename__ = "ai_usage_events"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    action = Column(String(40), nullable=False, index=True)
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)

    project = relationship("Project")
    user = relationship("User")


class AuditLog(Base):
    """Append-only record for security-relevant workspace changes."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True)
    team_id = Column(Integer, ForeignKey("teams.id"), nullable=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True, index=True)
    actor_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    action = Column(String(80), nullable=False)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)

    actor = relationship("User")


# Direct schema creation
if __name__ == "__main__":
    engine = create_engine("sqlite:///app.db", echo=True)
    Base.metadata.create_all(engine)
    print("\nĐã tạo xong schema app.db.")
