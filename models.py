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


# ---------------------------------------------------------------------------
# USERS
# ---------------------------------------------------------------------------
class User(Base, UserMixin):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    is_email_verified = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=utcnow)

    # 1 user có thể là thành viên của nhiều team (qua bảng trung gian TeamMember)
    team_memberships = relationship("TeamMember", back_populates="user")

    # 1 user có thể đổi trạng thái của nhiều finding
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
    created_at = Column(DateTime, default=utcnow)

    user = relationship("User")


# ---------------------------------------------------------------------------
# TEAMS
# ---------------------------------------------------------------------------
class Team(Base):
    __tablename__ = "teams"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    created_at = Column(DateTime, default=utcnow)

    members = relationship("TeamMember", back_populates="team", cascade="all, delete-orphan")
    projects = relationship("Project", back_populates="team", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Team id={self.id} name={self.name}>"


# ---------------------------------------------------------------------------
# TEAM_MEMBERS - bảng trung gian, giữ quan hệ nhiều-nhiều + thuộc tính role
# ---------------------------------------------------------------------------
class TeamMember(Base):
    __tablename__ = "team_members"
    __table_args__ = (
        # 1 user chỉ có đúng 1 role trong 1 team, không cho thêm trùng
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


# ---------------------------------------------------------------------------
# PROJECTS
# ---------------------------------------------------------------------------
class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True)
    team_id = Column(Integer, ForeignKey("teams.id"), nullable=False)
    name = Column(String(150), nullable=False)
    repo_url = Column(String(500), nullable=False)
    # Incremented when the project is pointed at another repository. This
    # keeps route guidance from an earlier repository revision out of DAST
    # without deleting the audit history the owner may still need to view.
    repository_generation = Column(Integer, nullable=False, default=1)

    # PAT (Personal Access Token) của GitHub, cần mã hoá trước khi lưu -
    # KHÔNG lưu plaintext, đây chỉ là cột chứa bản đã mã hoá
    github_token_enc = Column(Text, nullable=True)

    # Secret dùng để xác thực webhook GitHub gọi vào (HMAC signature) -
    # tự sinh ngẫu nhiên khi tạo project, KHÔNG để người dùng tự đặt
    webhook_secret = Column(String(64), nullable=True)

    webhook_enabled = Column(Integer, default=0)  # 0/1, SQLite không có bool riêng
    # Optional public HTTPS base URL used only to render the endpoint that
    # GitHub calls. It may be a deployed domain or a temporary tunnel URL.
    webhook_public_base_url = Column(String(500), nullable=True)
    # Owner-controlled scope for large repositories. Values are relative paths,
    # one per line or comma-separated; the pipeline validates them after clone.
    code_scan_include_paths = Column(Text, nullable=False, default="")
    code_scan_exclude_paths = Column(Text, nullable=False,
                                     default="node_modules,dist,build,.git,coverage,.venv,venv")
    dast_target_url = Column(String(500), nullable=True)
    # Explicitly authorized additional origin, never inferred from traffic.
    dast_extra_origin = Column(String(500), nullable=True)
    dast_enabled = Column(Integer, nullable=False, default=0)
    # Existing projects must explicitly reconfirm authorization after upgrade.
    dast_authorized = Column(Integer, nullable=False, default=0)
    dast_profile = Column(String(20), nullable=False, default="baseline")
    # New configurations use the automatic web flow.  Historic values such as
    # ``web`` and ``openapi`` remain readable so older scan records retain an
    # accurate snapshot.  An OpenAPI document is an optional discovery source,
    # not a separate website architecture in the current UI.
    dast_target_type = Column(String(20), nullable=False, default="web")
    dast_api_definition_url = Column(String(500), nullable=True)
    # Traditional spider is fastest for HTML; client spider uses a real browser
    # and is better suited to JavaScript-heavy SPA applications.
    dast_web_discovery = Column(String(20), nullable=False, default="traditional")
    # Active Scan runtime/coverage trade-off selected by the project Owner.
    # Baseline always remains a short passive scan.
    dast_scan_preset = Column(String(20), nullable=False, default="balanced")
    # SLA policy is intentionally project-scoped: different projects can have
    # different risk tolerance without changing global application behaviour.
    sla_critical_hours = Column(Integer, nullable=False, default=24)
    sla_high_hours = Column(Integer, nullable=False, default=168)
    sla_medium_hours = Column(Integer, nullable=False, default=720)
    block_release_severity = Column(String(20), nullable=False, default="critical")
    # Authenticated DAST is opt-in. Credentials are read from environment
    # variables at scan time and never stored in this database.
    dast_auth_enabled = Column(Integer, nullable=False, default=0)
    # form = conventional HTML POST; api_jwt = JSON login returning a token;
    # oauth2_password = OAuth 2.0 password-grant form login returning a token.
    dast_auth_mode = Column(String(20), nullable=False, default="form")
    dast_auth_login_url = Column(String(500), nullable=True)
    dast_auth_verify_url = Column(String(500), nullable=True)
    dast_auth_username_env = Column(String(100), nullable=True)
    dast_auth_password_env = Column(String(100), nullable=True)
    # Test-account credentials entered by an Owner are encrypted at rest.
    # Legacy *_env columns are retained only so old SQLite databases migrate.
    dast_auth_username_enc = Column(Text, nullable=True)
    dast_auth_password_enc = Column(Text, nullable=True)
    # Conventional form-login field names.  They make authenticated ZAP scans
    # explicit and avoid trying to infer credentials from a target application.
    dast_auth_username_field = Column(String(100), nullable=True, default="email")
    dast_auth_password_field = Column(String(100), nullable=True, default="password")
    # Optional form parameter that carries an anti-CSRF token. Kept blank for
    # form logins that do not use a token (for example, simple lab apps).
    dast_auth_csrf_field = Column(String(100), nullable=True)
    # Dot path in the JSON response, e.g. ``authentication.token`` for Juice
    # Shop. Header settings are used by both token API authentication modes.
    dast_auth_token_path = Column(String(200), nullable=True, default="token")
    dast_auth_header_name = Column(String(100), nullable=True, default="Authorization")
    dast_auth_header_prefix = Column(String(100), nullable=True, default="Bearer ")
    created_at = Column(DateTime, default=utcnow)

    team = relationship("Team", back_populates="projects")
    scan_runs = relationship("ScanRun", back_populates="project", cascade="all, delete-orphan")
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
    # target / extra are observed origins. auto is a repository route and is
    # mapped only to the owner-authorized backend origin when appropriate.
    origin_scope = Column(String(12), nullable=False, default="target", index=True)
    # Prevents an observation for an old target becoming a seed after target
    # configuration changes. Code-derived auto entries use an empty key.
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


# ---------------------------------------------------------------------------
# SCAN_RUNS - mỗi lần quét là 1 record, đây là nền tảng cho lịch sử + xu hướng
# ---------------------------------------------------------------------------
class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    # Immutable snapshot used only to isolate route/inventory guidance after
    # the owner changes this project's repository URL.
    repository_generation = Column(Integer, nullable=False, default=1, index=True)

    commit_hash = Column(String(40), nullable=True)
    # "push" | "manual" | "scheduled"
    trigger = Column(String(20), nullable=False, default="manual")

    # queued | running | stopping | stopped | cancelling | cancelled | completed | partial | failed. A stopped/partial/failed run
    # must never be used as the baseline for declaring older findings fixed.
    status = Column(String(20), nullable=False, default="queued")
    # code = SAST/SCA, dast = OWASP ZAP. Keeping scopes separate prevents a
    # DAST run from changing code-scan metrics or diff status.
    scan_scope = Column(String(20), nullable=False, default="code", index=True)
    # code | baseline | active | legacy. DAST fingerprints are only comparable
    # inside the same scan profile; Active and Baseline discover different URL
    # sets and must never mark each other's findings fixed.
    scan_profile = Column(String(20), nullable=False, default="code", index=True)
    # Snapshot the DAST preset used by this run. It makes historical evidence
    # reproducible when the project configuration changes later.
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
    code_scan_include_paths = Column(Text, nullable=True)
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

    @property
    def display_number(self):
        """Project-local scan number for presentation, never the global PK.

        ``id`` remains the immutable internal/database identifier used by URLs,
        foreign keys and audit history.  The web layer assigns this ordinal from
        the project's chronological scan history, so every new project starts
        visibly at scan number 1.
        """
        session = object_session(self)
        numbers = (session.info.get(("project_scan_numbers", self.project_id), {})
                   if session is not None else {})
        return numbers.get(self.id) or getattr(self, "_display_number", None) or self.id

    def display_number_for(self, scan_run_id):
        """Format a related scan ID using this run's project-local mapping."""
        session = object_session(self)
        numbers = (session.info.get(("project_scan_numbers", self.project_id), {})
                   if session is not None else {})
        return numbers.get(scan_run_id, scan_run_id)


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


# ---------------------------------------------------------------------------
# FINDINGS
# ---------------------------------------------------------------------------
class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True)
    scan_run_id = Column(Integer, ForeignKey("scan_runs.id"), nullable=False)

    # "bandit" | "semgrep" | "zap" | "osv-scanner"
    tool = Column(String(30), nullable=False)

    # "critical" | "high" | "medium" | "low" - đã chuẩn hoá chung 1 thang
    # giữa các tool (Bandit HIGH/MEDIUM/LOW, ZAP 0-3, ...)
    severity = Column(String(20), nullable=False)

    # "new" | "in_progress" | "fixed" | "ignored"
    status = Column(String(20), nullable=False, default="new")

    title = Column(String(255), nullable=False)
    file_path = Column(String(500), nullable=True)
    line_number = Column(Integer, nullable=True)
    rule_id = Column(String(150), nullable=True)

    # JSON thô từ tool gốc, lưu để LLM đọc lại giải thích khi cần
    raw_output = Column(Text, nullable=True)

    # Đoạn code xung quanh dòng lỗi (vài dòng trước/sau line_number), lấy từ
    # repo thật tại thời điểm quét - dùng để hiển thị + làm ngữ cảnh cho LLM
    code_snippet = Column(Text, nullable=True)

    # LLM giải thích + gợi ý fix, sinh 1 lần rồi lưu lại (không gọi API lại mỗi lần xem)
    ai_explanation = Column(Text, nullable=True)

    # Mã định danh ổn định (hash của file_path + line_number + rule_id) -
    # dùng để logic diff nhận ra đây là cùng 1 lỗi qua nhiều lần quét
    fingerprint = Column(String(64), nullable=False, index=True)

    # A finding record is an occurrence in one scan. These fields copy forward
    # human workflow information when the same fingerprint reappears.
    occurrence_state = Column(String(20), nullable=False, default="new")  # new | existing
    assignee_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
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


# ---------------------------------------------------------------------------
# FINDING_STATUS_LOG - lịch sử đổi trạng thái, tách riêng khỏi Finding
# ---------------------------------------------------------------------------
class FindingStatusLog(Base):
    __tablename__ = "finding_status_log"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    changed_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    old_status = Column(String(20), nullable=True)
    new_status = Column(String(20), nullable=False)
    note = Column(Text, nullable=True)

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
    """Immutable Gemini answers so a re-analysis never destroys prior evidence."""
    __tablename__ = "ai_explanation_versions"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False, index=True)
    requested_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    model_name = Column(String(120), nullable=False, default="gemini")
    prompt_version = Column(String(30), nullable=False, default="finding-v2")
    response = Column(Text, nullable=False)
    evidence_snapshot = Column(Text, nullable=True)
    # Records the server-side citation gate at generation time. ``None`` is
    # reserved for legacy answers created before evidence validation existed.
    citation_checked = Column(Integer, nullable=True)
    citation_verified = Column(Integer, nullable=True)
    citation_ids = Column(String(200), nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)

    finding = relationship("Finding", back_populates="ai_explanation_versions")
    requested_by = relationship("User")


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
    created_at = Column(DateTime, default=utcnow, index=True)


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


# ---------------------------------------------------------------------------
# Chạy trực tiếp file này để tạo database SQLite theo đúng schema
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    engine = create_engine("sqlite:///app.db", echo=True)
    Base.metadata.create_all(engine)
    print("\nĐã tạo xong app.db với 7 bảng: users, teams, team_members, "
          "projects, scan_runs, findings, finding_status_log")
