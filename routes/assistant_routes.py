"""AI finding and project-chat endpoints."""
import os

from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from services.ai_service import AIServiceError, chat_prompt
from models import AIChatMessage, Finding, Project
from scanning.severity_evidence import scanner_evidence_state


_CHAT_HISTORY_VIEW_LIMIT = 40
_CHAT_HISTORY_CONTEXT_LIMIT = 12


def _recent_chat_messages(session, project_id: int, user_id: int, limit: int):
    """Return one user's project conversation oldest-first for safe context."""
    messages = (session.query(AIChatMessage)
                .filter_by(project_id=project_id, user_id=user_id)
                .order_by(AIChatMessage.created_at.desc(), AIChatMessage.id.desc())
                .limit(limit).all())
    messages.reverse()
    return messages


def register_assistant_routes(
    app,
    session_factory,
    project_access_required,
    editor_required,
    generate_remediation_response,
    reserve_gemini_request,
    gemini_quota_message,
    redact_sensitive_text,
    generate_gemini_text,
    compact_assistant_reply,
    project_assistant_prompt,
    ai_finding_summaries,
    ai_dast_context,
    ai_repository_setup_context,
    ai_scan_summary_context,
    local_runtime_setup_answer,
    public_runtime_setup_answer,
):
    """Register AI routes while keeping evidence and quota logic injectable."""

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/ai-remediation", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def generate_finding_remediation(project_id, finding_id):
        return generate_remediation_response(
            project_id, finding_id, request.form.get("mode", "").strip().lower(),
        )

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/ai-explanation", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def generate_finding_explanation(project_id, finding_id):
        """Keep the historic endpoint as the detailed-remediation action."""
        return generate_remediation_response(project_id, finding_id, "detail")

    @app.route("/project/<int:project_id>/findings/<int:finding_id>/ask-ai", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def ask_ai_about_finding(project_id, finding_id):
        db_session = session_factory()
        finding = db_session.get(Finding, finding_id)
        question = request.form.get("question", "").strip()
        if not finding or not finding.scan_run or finding.scan_run.project_id != project_id:
            abort(404)
        if not scanner_evidence_state(finding)["severity_consistent"]:
            flash("Finding này thiếu raw output scanner hoặc mức độ không khớp dữ liệu gốc; không dùng làm dữ liệu cho AI. Hãy quét lại để tạo evidence xác thực.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        if not question or len(question) > 1800:
            flash("Câu hỏi cần có từ 1 đến 1800 ký tự.", "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        project = db_session.get(Project, project_id)
        if not reserve_gemini_request(db_session, project_id, current_user.id, "finding_question"):
            flash(gemini_quota_message(), "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        summary = (
            f"- [{finding.severity}] {finding.tool}: {finding.title} "
            f"({finding.file_path or '-'}:{finding.line_number or '-'}, rule={finding.rule_id or '-'})"
        )
        history = [
            (message.role, message.content)
            for message in _recent_chat_messages(
                db_session, project_id, current_user.id, _CHAT_HISTORY_CONTEXT_LIMIT,
            )
        ]
        db_session.add(AIChatMessage(
            project_id=project_id, user_id=current_user.id, role="user",
            content=f"[Finding #{finding.id}] {redact_sensitive_text(question, 1800)}",
        ))
        try:
            answer = compact_assistant_reply(
                question, generate_gemini_text(chat_prompt(project, summary, history, question)),
            )
        except AIServiceError as error:
            db_session.rollback()
            flash(str(error), "error")
            return redirect(url_for("finding_detail", project_id=project_id, finding_id=finding_id))
        db_session.add(AIChatMessage(
            project_id=project_id, user_id=current_user.id, role="assistant", content=answer,
            source_kind="gemini_finding_context",
        ))
        db_session.commit()
        flash("Gemini đã trả lời trong lịch sử chat của project.", "success")
        return redirect(url_for("assistant_chat", project_id=project_id))

    @app.route("/project/<int:project_id>/assistant")
    @login_required
    @project_access_required
    @editor_required
    def assistant_chat(project_id):
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        suggested_question = request.args.get("question", "").strip()[:1800]
        messages = _recent_chat_messages(
            db_session, project_id, current_user.id, _CHAT_HISTORY_VIEW_LIMIT,
        )
        return render_template(
            "assistant_chat.html", project=project, messages=messages,
            suggested_question=suggested_question,
            gemini_model=os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
        )

    @app.route("/project/<int:project_id>/assistant/history")
    @login_required
    @project_access_required
    @editor_required
    def assistant_chat_history(project_id):
        """Return only the active user's short project chat history."""
        db_session = session_factory()
        messages = _recent_chat_messages(
            db_session, project_id, current_user.id, _CHAT_HISTORY_VIEW_LIMIT,
        )
        return jsonify({"messages": [
            {"role": message.role, "content": message.content, "source": message.source_kind}
            for message in messages
        ]})

    @app.route("/project/<int:project_id>/assistant/chat", methods=["POST"])
    @login_required
    @project_access_required
    @editor_required
    def assistant_chat_message(project_id):
        payload = request.get_json(silent=True) or {}
        question = str(payload.get("message", "")).strip()
        if not question or len(question) > 1800:
            return jsonify({"error": "Câu hỏi phải có từ 1 đến 1800 ký tự."}), 400
        db_session = session_factory()
        project = db_session.get(Project, project_id)
        safe_question = redact_sensitive_text(question, 1800)
        local_answer = local_runtime_setup_answer(db_session, project, question)
        if local_answer is not None:
            db_session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                                         role="user", content=safe_question))
            db_session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                                         role="assistant", content=local_answer,
                                         source_kind="runtime_readiness"))
            db_session.commit()
            return jsonify({"answer": local_answer, "source": "runtime_readiness"})
        public_answer = public_runtime_setup_answer(project, question)
        if public_answer is not None:
            db_session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                                         role="user", content=safe_question))
            db_session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                                         role="assistant", content=public_answer,
                                         source_kind="repository_run_card"))
            db_session.commit()
            return jsonify({"answer": public_answer, "source": "repository_run_card"})
        if not reserve_gemini_request(db_session, project_id, current_user.id, "chat"):
            return jsonify({"error": gemini_quota_message()}), 429
        prior_messages = _recent_chat_messages(
            db_session, project_id, current_user.id, _CHAT_HISTORY_CONTEXT_LIMIT,
        )
        history = [(message.role, message.content) for message in prior_messages]
        db_session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                                     role="user", content=safe_question))
        try:
            answer = generate_gemini_text(project_assistant_prompt(
                project, ai_finding_summaries(db_session, project_id), history, question,
                ai_dast_context(db_session, project), ai_repository_setup_context(project, question),
                ai_scan_summary_context(db_session, project),
            ))
            answer = compact_assistant_reply(question, answer)
        except AIServiceError as error:
            db_session.rollback()
            return jsonify({"error": str(error)}), 503
        db_session.add(AIChatMessage(project_id=project_id, user_id=current_user.id,
                                     role="assistant", content=answer,
                                     source_kind="gemini_project_context"))
        db_session.commit()
        return jsonify({"answer": answer, "source": "gemini_project_context"})
