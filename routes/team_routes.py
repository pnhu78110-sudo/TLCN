"""Team membership routes."""

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import AuditLog, Notification, Project, Team, TeamMember, User


def register_team_routes(app, session_factory, write_audit_log):
    """Register team routes while preserving existing endpoint names."""

    def team_role(db_session, team_id: int) -> str | None:
        membership = db_session.query(TeamMember).filter_by(
            team_id=team_id, user_id=current_user.id
        ).first()
        return membership.role if membership else None

    @app.route("/team/<int:team_id>")
    @login_required
    def team_detail(team_id):
        db_session = session_factory()
        team = db_session.get(Team, team_id)
        role = team_role(db_session, team_id)
        if not team or role is None:
            abort(404)
        project = db_session.query(Project).filter_by(team_id=team_id).first()
        if not project:
            flash("Team này chưa có project. Hãy tạo project đầu tiên trước.", "error")
            return redirect(url_for("create_project"))
        audit_logs = (db_session.query(AuditLog).filter_by(team_id=team_id)
                      .order_by(AuditLog.created_at.desc()).limit(12).all())
        return render_template(
            "team.html", team=team, project=project, members=team.members,
            audit_logs=audit_logs, is_owner=(role == "owner"), current_role=role,
        )

    @app.route("/team/<int:team_id>/members", methods=["POST"])
    @login_required
    def add_team_member(team_id):
        db_session = session_factory()
        if team_role(db_session, team_id) != "owner":
            abort(403)
        email = request.form.get("email", "").strip().lower()
        # New collaborators need to receive work and discuss it by default.
        role = "member"
        user = db_session.query(User).filter_by(email=email).first()
        if not user:
            flash("Người này chưa có tài khoản. Hãy yêu cầu họ đăng ký và xác nhận OTP trước.", "error")
        elif not user.is_email_verified:
            flash("Người này chưa xác nhận email. Hãy yêu cầu họ xác nhận OTP trước khi vào team.", "error")
        elif db_session.query(TeamMember).filter_by(team_id=team_id, user_id=user.id).first():
            flash("Người dùng đã là thành viên của team.", "error")
        else:
            db_session.add(TeamMember(team_id=team_id, user_id=user.id, role=role))
            team = db_session.get(Team, team_id)
            anchor_project = (db_session.query(Project).filter_by(team_id=team_id)
                              .order_by(Project.id).first())
            if anchor_project and user.id != current_user.id:
                db_session.add(Notification(
                    user_id=user.id, project_id=anchor_project.id, kind="team_member_added",
                    message=f"Bạn đã được thêm vào nhóm {team.name}.",
                ))
            write_audit_log(
                db_session, "team.member_added", team_id=team_id,
                details=f"Added user_id={user.id} as {role}",
            )
            db_session.commit()
            flash("Đã thêm thành viên vào team.", "success")
        return redirect(url_for("team_detail", team_id=team_id))

    @app.route("/team/<int:team_id>/members/<int:member_id>/role", methods=["POST"])
    @login_required
    def update_team_member_role(team_id, member_id):
        db_session = session_factory()
        if team_role(db_session, team_id) != "owner":
            abort(403)
        member = db_session.get(TeamMember, member_id)
        role = request.form.get("role")
        if not member or member.team_id != team_id or role not in {"member", "viewer"}:
            abort(400)
        if member.user_id == current_user.id:
            flash("Owner không thể tự hạ quyền tại đây.", "error")
        else:
            member.role = role
            write_audit_log(
                db_session, "team.member_role_changed", team_id=team_id,
                details=f"Changed user_id={member.user_id} to {role}",
            )
            db_session.commit()
            flash("Đã cập nhật quyền thành viên.", "success")
        return redirect(url_for("team_detail", team_id=team_id))

    @app.route("/team/<int:team_id>/transfer-owner", methods=["POST"])
    @login_required
    def transfer_team_owner(team_id):
        db_session = session_factory()
        current_membership = db_session.query(TeamMember).filter_by(
            team_id=team_id, user_id=current_user.id
        ).first()
        target_id = request.form.get("member_id", type=int)
        target = db_session.get(TeamMember, target_id) if target_id else None
        if not current_membership or current_membership.role != "owner":
            abort(403)
        if not target or target.team_id != team_id or target.user_id == current_user.id:
            abort(400)
        current_membership.role = "member"
        target.role = "owner"
        write_audit_log(
            db_session, "team.ownership_transferred", team_id=team_id,
            details=f"Ownership transferred from user_id={current_user.id} to user_id={target.user_id}",
        )
        db_session.commit()
        flash("Đã chuyển quyền Owner. Bạn hiện là Member.", "success")
        return redirect(url_for("team_detail", team_id=team_id))

    @app.route("/team/<int:team_id>/members/<int:member_id>/remove", methods=["POST"])
    @login_required
    def remove_team_member(team_id, member_id):
        db_session = session_factory()
        if team_role(db_session, team_id) != "owner":
            abort(403)
        member = db_session.get(TeamMember, member_id)
        if not member or member.team_id != team_id:
            abort(404)
        if member.user_id == current_user.id:
            flash("Owner không thể tự xóa mình. Hãy chuyển quyền Owner trước.", "error")
            return redirect(url_for("team_detail", team_id=team_id))
        write_audit_log(
            db_session, "team.member_removed", team_id=team_id,
            details=f"Removed user_id={member.user_id}",
        )
        db_session.delete(member)
        db_session.commit()
        flash("Đã xóa thành viên khỏi team và toàn bộ project của team.", "success")
        return redirect(url_for("team_detail", team_id=team_id))
