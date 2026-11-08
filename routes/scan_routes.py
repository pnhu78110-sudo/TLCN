"""Webhook and scan-control routes."""

import json
import time
from datetime import datetime, timezone

from flask import abort, flash, jsonify, redirect, request, session as flask_session, url_for
from flask_login import login_required

from models import PendingCodeChange, Project, ScanRun
from repository.push_changes import parse_selected_paths, summarize_push_payload, valid_commit_hash


def register_scan_routes(
    app,
    session_factory,
    project_access_required,
    editor_required,
    owner_required,
    queue_scan,
    dispatch_scan_job,
    verify_github_signature,
    canonical_github_repo_url,
    current_dast_readiness,
    dast_auth_for_readiness,
    dast_readiness_signature,
    dast_readiness_session_key,
    vietnam_tz,
    docker_runtime_status,
    check_dast_readiness,
    write_audit_log,
):
    """Register scan endpoints while preserving their public names."""

    @app.route("/webhook/<int:project_id>", methods=["POST"])
    def github_webhook(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project or not project.webhook_secret or not project.webhook_enabled:
            abort(404)
        signature = request.headers.get("X-Hub-Signature-256", "")
        if not verify_github_signature(request.get_data(), signature, project.webhook_secret):
            abort(403)
        event = request.headers.get("X-GitHub-Event", "")
        if event == "ping":
            return jsonify({"message": "pong"}), 200
        if event != "push":
            return jsonify({"message": f"Bỏ qua sự kiện {event}, chỉ xử lý push"}), 200
        payload = request.get_json(silent=True) or {}
        repository = payload.get("repository") or {}
        payload_repo = (
            repository.get("clone_url") or repository.get("html_url")
            or repository.get("ssh_url") or ""
        )
        if canonical_github_repo_url(payload_repo) != canonical_github_repo_url(project.repo_url):
            return jsonify({"message": "Repository của webhook không khớp dự án"}), 400
        default_branch = repository.get("default_branch", "")
        expected_ref = f"refs/heads/{default_branch}" if default_branch else ""
        ref = payload.get("ref", "")
        if not expected_ref or ref != expected_ref:
            return jsonify({"message": "Bỏ qua push ngoài nhánh mặc định", "ref": ref}), 202
        commit_hash = valid_commit_hash(payload.get("after"))
        if not commit_hash or set(commit_hash) == {"0"}:
            return jsonify({"message": "Bỏ qua sự kiện xóa nhánh"}), 202
        delivery_id = request.headers.get("X-GitHub-Delivery", "").strip()
        if delivery_id and db_session.query(PendingCodeChange).filter_by(
            project_id=project_id, github_delivery_id=delivery_id
        ).first():
            return jsonify({"message": "Đã nhận delivery này trước đó"}), 202
        existing_commit = (db_session.query(PendingCodeChange).filter_by(
            project_id=project_id, after_commit=commit_hash,
        ).order_by(PendingCodeChange.received_at.desc()).first())
        if existing_commit:
            return jsonify({
                "message": "Commit này đang chờ người dùng xác nhận phạm vi quét",
                "pending_change_id": existing_commit.id,
            }), 202
        change = summarize_push_payload(payload)
        # Only the newest pending push remains actionable for this project.
        db_session.query(PendingCodeChange).filter(
            PendingCodeChange.project_id == project_id,
            PendingCodeChange.status == "pending",
        ).update({PendingCodeChange.status: "superseded"}, synchronize_session=False)
        pending_change = PendingCodeChange(
            project_id=project_id,
            before_commit=valid_commit_hash(payload.get("before")) or None,
            after_commit=commit_hash,
            branch=default_branch,
            github_delivery_id=delivery_id or None,
            added_files_json=json.dumps(change["added"], ensure_ascii=False),
            modified_files_json=json.dumps(change["modified"], ensure_ascii=False),
            removed_files_json=json.dumps(change["removed"], ensure_ascii=False),
            payload_incomplete=1 if change["payload_incomplete"] else 0,
            selected_paths="\n".join(change["default_selection"]),
        )
        db_session.add(pending_change)
        db_session.commit()
        return jsonify({
            "message": "Đã nhận commit; chờ người dùng xác nhận trước khi quét",
            "pending_change_id": pending_change.id,
            "added": len(change["added"]),
            "modified": len(change["modified"]),
            "removed": len(change["removed"]),
        }), 202

    @app.route("/project/<int:project_id>/scan-now", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def scan_now(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project:
            abort(404)
        existing = (db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id, ScanRun.scan_scope == "code",
            ScanRun.status.in_(["queued", "running", "stopping", "cancelling"]),
        ).order_by(ScanRun.created_at.desc()).first())
        if existing:
            flash("Project đang có một lần quét chạy nền. Hãy chờ lần đó hoàn tất.", "error")
            return redirect(url_for("overview", project_id=project_id))
        scan_run = queue_scan(db_session, project_id, None, "manual")
        write_audit_log(
            db_session, "scan.code_queued", team_id=project.team_id, project_id=project.id,
            details="Manual full Code Scan queued",
        )
        db_session.commit()
        try:
            dispatch_scan_job(project_id, scan_run.id)
        except Exception as error:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = f"Không thể đưa scan vào worker: {error}"
            db_session.commit()
            flash("Không thể đưa scan vào worker. Hãy kiểm tra Redis/Celery hoặc cấu hình thread local.", "error")
            return redirect(url_for("overview", project_id=project_id))
        flash("Đã đưa lần quét vào nền. Dashboard sẽ tự cập nhật tiến độ.", "success")
        return redirect(url_for("overview", project_id=project_id))

    @app.route("/project/<int:project_id>/pending-changes/<int:change_id>/scan", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def scan_confirmed_push_change(project_id, change_id):
        """Scan a signed pushed commit only after a member confirms the scope."""
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        pending_change = (db_session.query(PendingCodeChange).filter_by(
            id=change_id, project_id=project_id,
        ).first())
        if not project or not pending_change or pending_change.status != "pending":
            abort(404)
        existing = (db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id,
            ScanRun.scan_scope == "code",
            ScanRun.status.in_(["queued", "running", "stopping", "cancelling"]),
        ).first())
        if existing:
            flash("Project đang có Code Scan chạy nền; hãy chờ hoàn tất rồi xác nhận commit này.", "error")
            return redirect(url_for("overview", project_id=project_id))
        scan_mode = request.form.get("scan_mode", "changed")
        if scan_mode not in {"full", "changed"}:
            abort(400)
        selected_paths = parse_selected_paths(request.form.get("selected_paths", ""))
        if scan_mode == "changed" and not selected_paths:
            flash("Chọn ít nhất một file/thư mục còn tồn tại để quét phần thay đổi, hoặc chọn quét toàn bộ commit.", "error")
            return redirect(url_for("overview", project_id=project_id))
        pending_change.selected_paths = "\n".join(selected_paths)
        scan_run = queue_scan(
            db_session, project_id, pending_change.after_commit,
            "push_changed" if scan_mode == "changed" else "push_confirmed",
            code_scan_include_paths=("\n".join(selected_paths) if scan_mode == "changed" else None),
            scan_mode=scan_mode,
        )
        pending_change.status = "scanning"
        pending_change.scan_run_id = scan_run.id
        pending_change.reviewed_at = datetime.now(timezone.utc)
        write_audit_log(
            db_session, "scan.push_confirmed", team_id=project.team_id, project_id=project.id,
            details=f"Confirmed {scan_mode} Code Scan for signed pushed commit; selected_paths={len(selected_paths)}",
        )
        db_session.commit()
        try:
            dispatch_scan_job(project_id, scan_run.id)
        except Exception as error:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = f"Không thể đưa scan vào worker: {error}"
            pending_change.status = "failed"
            db_session.commit()
            flash("Không thể đưa Code Scan vào worker.", "error")
            return redirect(url_for("overview", project_id=project_id))
        label = "các file thay đổi đã xác nhận" if scan_mode == "changed" else "toàn bộ commit mới"
        flash(f"Đã đưa quét {label} vào nền. DAST vẫn chỉ chạy khi bạn bấm nút riêng.", "success")
        return redirect(url_for("overview", project_id=project_id))

    @app.route("/project/<int:project_id>/scan-dast", methods=["POST"])
    @login_required
    @project_access_required
    @owner_required
    def scan_dast_now(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project or not project.dast_enabled or not project.dast_target_url:
            flash("Hãy bật DAST và lưu target URL trước khi quét DAST.", "error")
            return redirect(url_for("overview", project_id=project_id))
        if not project.dast_authorized:
            flash("Hãy xác nhận quyền kiểm thử và lưu lại cấu hình DAST trước khi quét.", "error")
            return redirect(url_for("overview", project_id=project_id))
        if (project.dast_target_type or "auto") != "auto":
            flash("Cấu hình DAST này thuộc luồng cũ. Hãy lưu lại cấu hình để dùng luồng tự động trước khi quét.", "error")
            return redirect(url_for("overview", project_id=project_id))
        readiness = current_dast_readiness(project)
        if not readiness or not readiness.get("ready"):
            flash("Hãy bấm ‘Kiểm tra sẵn sàng DAST’ và chỉ bắt đầu khi các mục bắt buộc đều hợp lệ.", "error")
            return redirect(url_for("overview", project_id=project_id))
        runtime = docker_runtime_status(force=True)
        if runtime["state"] != "ready":
            flash(f"DAST chưa được đưa vào hàng đợi: {runtime['message']}", "error")
            return redirect(url_for("overview", project_id=project_id))
        existing = db_session.query(ScanRun).filter(
            ScanRun.project_id == project_id, ScanRun.scan_scope == "dast",
            ScanRun.status.in_(["queued", "running", "stopping", "cancelling"]),
        ).first()
        if existing:
            flash("Đang có một DAST scan chạy nền cho project này.", "error")
            return redirect(url_for("overview", project_id=project_id))
        scan_run = queue_scan(
            db_session, project_id, None, "manual", "dast", project.dast_profile,
            project.dast_scan_preset or "balanced", "auto",
            project.dast_api_definition_url, project.dast_web_discovery or "traditional",
        )
        write_audit_log(
            db_session, "scan.dast_queued", team_id=project.team_id, project_id=project.id,
            details=(f"Authorized DAST queued; profile={project.dast_profile}; "
                     f"preset={project.dast_scan_preset or 'balanced'}; target not logged"),
        )
        db_session.commit()
        try:
            dispatch_scan_job(project_id, scan_run.id)
        except Exception as error:
            scan_run.status = "failed"
            scan_run.finished_at = datetime.now(timezone.utc)
            scan_run.error_message = f"Không thể đưa DAST vào worker: {error}"
            db_session.commit()
            flash("Không thể đưa DAST vào worker.", "error")
            return redirect(url_for("overview", project_id=project_id))
        flash("Đã đưa DAST scan vào nền. Kết quả sẽ nằm ở luồng DAST riêng.", "success")
        return redirect(url_for("overview", project_id=project_id))

    @app.route("/project/<int:project_id>/dast-readiness", methods=["POST"])
    @login_required
    @project_access_required
    @owner_required
    def check_project_dast_readiness(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        if not project or not project.dast_enabled or not project.dast_target_url:
            flash("Hãy bật DAST, nhập Target và lưu cấu hình trước khi kiểm tra sẵn sàng.", "error")
            return redirect(url_for("overview", project_id=project_id))
        if not project.dast_authorized:
            flash("Cần xác nhận quyền kiểm thử trong cấu hình DAST trước khi kiểm tra.", "error")
            return redirect(url_for("overview", project_id=project_id))
        auth, auth_error = dast_auth_for_readiness(project)
        if auth_error:
            result = {
                "ready": False,
                "items": [{"key": "auth", "state": "failed", "label": "Thiếu cấu hình test account", "message": auth_error}],
            }
        else:
            try:
                result = check_dast_readiness(
                    project.dast_target_url, extra_origin=project.dast_extra_origin,
                    api_definition_url=project.dast_api_definition_url, auth=auth,
                )
            except Exception:
                result = {
                    "ready": False,
                    "items": [{"key": "check", "state": "failed", "label": "Không hoàn tất kiểm tra sẵn sàng", "message": "Kiểm tra Docker Desktop, ZAP image, Target và thử lại."}],
                }
        flask_session[dast_readiness_session_key(project_id)] = {
            "signature": dast_readiness_signature(project),
            "checked_at_epoch": time.time(),
            "checked_at_label": datetime.now(vietnam_tz).strftime("%H:%M:%S %d/%m/%Y"),
            "result": result,
        }
        if result.get("ready"):
            flash("DAST đã sẵn sàng. Bạn có thể bắt đầu quét; hệ thống vẫn kiểm tra lại ở worker trước khi chạy ZAP.", "success")
        else:
            flash("DAST chưa sẵn sàng. Xem từng mục kiểm tra bên dưới; chưa tạo lượt quét nào.", "error")
        return redirect(url_for("overview", project_id=project_id))
