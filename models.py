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
from sqlalchemy.orm import declarative_base, relationship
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

    # PAT (Personal Access Token) của GitHub, cần mã hoá trước khi lưu -
    # KHÔNG lưu plaintext, đây chỉ là cột chứa bản đã mã hoá
    github_token_enc = Column(Text, nullable=True)

    # Secret dùng để xác thực webhook GitHub gọi vào (HMAC signature) -
    # tự sinh ngẫu nhiên khi tạo project, KHÔNG để người dùng tự đặt
    webhook_secret = Column(String(64), nullable=True)

    webhook_enabled = Column(Integer, default=0)  # 0/1, SQLite không có bool riêng
    dast_target_url = Column(String(500), nullable=True)
    dast_enabled = Column(Integer, nullable=False, default=0)
    dast_profile = Column(String(20), nullable=False, default="baseline")
    created_at = Column(DateTime, default=utcnow)

    team = relationship("Team", back_populates="projects")
    scan_runs = relationship("ScanRun", back_populates="project", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Project id={self.id} name={self.name}>"


# ---------------------------------------------------------------------------
# SCAN_RUNS - mỗi lần quét là 1 record, đây là nền tảng cho lịch sử + xu hướng
# ---------------------------------------------------------------------------
class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)

    commit_hash = Column(String(40), nullable=True)
    # "push" | "manual" | "scheduled"
    trigger = Column(String(20), nullable=False, default="manual")

    # 0 = chưa gửi Telegram cho lần quét này, 1 = đã gửi rồi -
    # tránh gửi lặp lại mỗi lần người dùng load trang tổng quan
    notified = Column(Integer, default=0)

    # queued | running | completed | partial | failed.  A partial/failed run
    # must never be used as the baseline for declaring older findings fixed.
    status = Column(String(20), nullable=False, default="queued")
    # code = SAST/SCA, dast = OWASP ZAP. Keeping scopes separate prevents a
    # DAST run from changing code-scan metrics or diff status.
    scan_scope = Column(String(20), nullable=False, default="code", index=True)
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

    created_at = Column(DateTime, default=utcnow)

    scan_run = relationship("ScanRun", back_populates="findings")
    status_log = relationship("FindingStatusLog", back_populates="finding", cascade="all, delete-orphan")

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
