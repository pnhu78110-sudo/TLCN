"""
auth.py - Đăng nhập (Flask-Login) và kiểm tra phân quyền Owner/Member/Viewer.

NGUYÊN TẮC QUAN TRỌNG: mọi kiểm tra quyền đều nằm ở TẦNG ROUTE (backend),
không chỉ ẩn nút trên giao diện. Nếu chỉ ẩn nút mà route vẫn xử lý request
gọi thẳng URL, đó chính là lỗi BOLA/IDOR (Broken Object Level Authorization)
- đúng loại lỗi mà bản thân đề tài đang cảnh báo người khác. Dùng chức năng
bảo mật sai cách trong chính hệ thống bảo mật là điều tối kỵ.
"""

from functools import wraps

from flask import abort
from flask_login import LoginManager, current_user
from werkzeug.security import generate_password_hash, check_password_hash

from models import User, TeamMember, Project

login_manager = LoginManager()
login_manager.login_view = "login"


def init_login(app, SessionLocal):
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        session = SessionLocal()
        return session.get(User, int(user_id))


def hash_password(plain_password: str) -> str:
    return generate_password_hash(plain_password)


def verify_password(user: User, plain_password: str) -> bool:
    return check_password_hash(user.password_hash, plain_password)


def get_user_role(session, user_id: int, project_id: int) -> str | None:
    """
    Trả về role ("owner"/"member"/"viewer") của user trong project đó,
    hoặc None nếu user KHÔNG thuộc team sở hữu project này (không có quyền
    truy cập gì cả, kể cả xem).
    """
    project = session.get(Project, project_id)
    if not project:
        return None
    membership = (
        session.query(TeamMember)
        .filter_by(team_id=project.team_id, user_id=user_id)
        .first()
    )
    return membership.role if membership else None


def require_project_access(session_getter):
    """
    Decorator: chặn truy cập nếu user hiện tại KHÔNG thuộc team sở hữu
    project_id trong URL (áp dụng cho mọi route xem dữ liệu - overview,
    findings, finding_detail...). Trả 404 thay vì 403 khi không có quyền
    xem - để không "rò rỉ" thông tin project đó có tồn tại hay không cho
    người không liên quan (403 gián tiếp xác nhận project tồn tại).
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            project_id = kwargs.get("project_id")
            session = session_getter()
            role = get_user_role(session, current_user.id, project_id)
            if role is None:
                abort(404)
            return view_func(*args, **kwargs)
        return wrapped
    return decorator


def require_role(session_getter, allowed_roles: set):
    """
    Decorator: chặn hành động nếu role của user không nằm trong allowed_roles.
    Dùng cho các route THAY ĐỔI dữ liệu (đổi status finding, bấm quét ngay,
    mời thành viên...) - ví dụ Viewer chỉ được xem, không được đổi gì.
    Trả 403 (không phải 404) vì tới đây user ĐÃ được xác nhận có quyền xem
    project (qua require_project_access), chỉ là không đủ quyền HÀNH ĐỘNG.
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            project_id = kwargs.get("project_id")
            session = session_getter()
            role = get_user_role(session, current_user.id, project_id)
            if role not in allowed_roles:
                abort(403)
            return view_func(*args, **kwargs)
        return wrapped
    return decorator