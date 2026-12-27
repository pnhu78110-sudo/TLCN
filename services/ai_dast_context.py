"""Prepare AI context from saved DAST results and project configuration."""

import json

from dast.dast_auth_discovery import code_scan_auth_suggestions
from core.task_lifetime import task_note
from dast.dast_config import (dast_preset_label, dast_preset_needs_reselection,
                              effective_dast_scan_preset, matches_current_dast_target)
from dast.dast_endpoint_inventory import endpoint_inventory_summary
from models import ScanRun
from scanning.pipeline import _redact_scan_diagnostic


def _ai_dast_context(session, project: Project) -> str:
    """Return bounded, non-secret DAST context for the project assistant.

    This makes the assistant useful for configuration without turning it into a
    source of invented URLs or leaking the saved test-account credentials.
    """
    route_catalog, architecture, runtime_readiness = {}, {}, {}
    code_run = (session.query(ScanRun)
                .filter(ScanRun.project_id == project.id,
                        ScanRun.repository_generation == project.repository_generation,
                        ScanRun.scan_scope == "code", ScanRun.scan_mode == "full",
                        ScanRun.status.in_(["completed", "partial", "stopped"]))
                .order_by(ScanRun.created_at.desc()).first())
    if code_run and code_run.code_coverage_json:
        try:
            coverage = json.loads(code_run.code_coverage_json)
            route_catalog = coverage.get("routes", {})
            architecture = coverage.get("architecture", {})
            runtime_readiness = coverage.get("runtime_readiness", {})
        except (TypeError, ValueError, AttributeError):
            route_catalog = {}
    suggestions = code_scan_auth_suggestions(project.dast_target_url, project.dast_extra_origin, route_catalog)
    lines = [
        "Đây là metadata DAST của project, không phải bằng chứng quét hoàn tất.",
        f"DAST đang {'bật' if project.dast_enabled else 'tắt'}. Chế độ hiện tại là {project.dast_profile or 'chưa chọn'}.",
        (f"Đăng nhập được cấu hình: mode={project.dast_auth_mode or 'form'}; "
         f"đã bật={'có' if project.dast_auth_enabled else 'không'}. "
         "Không cung cấp hoặc suy luận credential/token."),
    ]
    if project.dast_profile == "active":
        mode = ("Cần chọn lại" if dast_preset_needs_reselection(project.dast_scan_preset)
                else dast_preset_label(effective_dast_scan_preset(project.dast_scan_preset)))
        lines.append(f"Giới hạn riêng của bước Active cho lượt mới: {mode}.")
    # Inventory distinguishes source routes from ZAP observations.
    inventory = endpoint_inventory_summary(session, project.id, project.repository_generation)
    lines.append(
        "Endpoint inventory DAST: "
        f"{inventory['total']} endpoint lưu an toàn; "
        f"{inventory['observed_by_zap']} đã ZAP quan sát; "
        f"{inventory['from_code']} từ Code Scan; "
        f"{inventory['not_observed']} có trong nguồn nhưng chưa quan sát; "
        f"{inventory['needs_manual_input']} cần request mẫu/thao tác nghiệp vụ."
    )
    if route_catalog:
        lines.append(f"Code Scan #{getattr(code_run, 'display_number', code_run.id)} có "
                     f"{len(route_catalog.get('items', []))} ứng viên route tĩnh.")
    if isinstance(architecture, dict) and architecture.get("label"):
        lines.append("Nhận diện kiến trúc tự động: "
                     f"{architecture['label']} (độ tin cậy {architecture.get('confidence', 'không rõ')}).")
        evidence = architecture.get("evidence")
        if isinstance(evidence, list) and evidence:
            lines.append("Bằng chứng tĩnh: " + "; ".join(str(item) for item in evidence[:5]) + ".")
        lines.append("Đây là phân loại từ source/manifest, không phải kết luận về cấu hình triển khai thực tế.")
    else:
        lines.append("Chưa có dữ liệu nhận diện kiến trúc; cần một Code Scan mới để phân tích manifest/cấu trúc repo.")
    if isinstance(runtime_readiness, dict) and runtime_readiness.get("version"):
        lines.append("Chuẩn bị runtime từ phân tích tĩnh: "
                     f"{runtime_readiness.get('label', 'không rõ')}. "
                     "Đây không phải bằng chứng ứng dụng đang chạy.")
        methods = runtime_readiness.get("methods")
        if isinstance(methods, list) and methods:
            rendered = []
            for method in methods[:4]:
                if not isinstance(method, dict):
                    continue
                label = str(method.get("label") or "runtime")
                command = str(method.get("command") or "")
                rendered.append(f"{label}: {command}" if command else label)
            if rendered:
                lines.append("Lệnh gợi ý đọc từ manifest: " + "; ".join(rendered) + ".")
        lines.append("Không tự chạy lệnh, tạo .env, import database hoặc suy luận URL hoạt động; hãy dùng log runtime và preflight DAST để xác minh.")
    if suggestions["login"]:
        lines.append("Ứng viên trang login từ mã nguồn: " + ", ".join(
            item["path"] for item in suggestions["login"]))
    if suggestions["verify"]:
        lines.append("Ứng viên URL kiểm tra phiên từ mã nguồn (chưa xác minh): " + ", ".join(
            item["path"] for item in suggestions["verify"]))
    if not suggestions["login"] and not suggestions["verify"]:
        lines.append("Chưa có route login/kiểm tra phiên đủ dữ liệu từ Code Scan; không tự đoán URL.")

    dast_candidates = (session.query(ScanRun)
                       .filter(ScanRun.project_id == project.id,
                               ScanRun.repository_generation == project.repository_generation,
                               ScanRun.scan_scope == "dast",
                               ScanRun.status.in_(["completed", "partial", "stopped", "failed"]))
                       .order_by(ScanRun.created_at.desc()).all())
    dast_run = next((run for run in dast_candidates
                     if matches_current_dast_target(run, project.dast_target_url)), None)
    if not dast_run:
        lines.append("Chưa có lượt DAST hoàn tất/thất bại để tham chiếu.")
        return "\n".join(lines)
    lines.append(f"Lượt DAST gần nhất: trạng thái={dast_run.status}; profile={dast_run.scan_profile or 'không rõ'}.")
    if dast_run.scan_profile == "active" and dast_run.dast_scan_preset:
        lines.append(f"Giới hạn bước Active của lượt đã lưu: {dast_preset_label(dast_run.dast_scan_preset)}.")
    if note := task_note(dast_run):
        lines.append(f"Lượt đã lưu · {note}.")
        if dast_run.task_limit_seconds:
            lines.append("Thời gian mục tiêu không cam kết thời điểm hoàn thành.")
    # Redact diagnostics before exposing them to the assistant.
    if dast_run.status in {"failed", "partial", "stopped"} and dast_run.error_message:
        diagnostic = _redact_scan_diagnostic(str(dast_run.error_message)).strip()
        if diagnostic:
            lines.append("Chẩn đoán an toàn từ lượt này: " + diagnostic[:1200])
    try:
        preflight = json.loads(dast_run.dast_preflight_json or "{}")
    except (TypeError, ValueError):
        preflight = {}
    if isinstance(preflight, dict):
        lines.append(f"Xác minh đăng nhập trước quét: {preflight.get('auth_status', 'không có dữ liệu')}.")
        checks = preflight.get("checks", {})
        if isinstance(checks, dict):
            check_labels = {"target": "target", "login": "login", "auth_check": "URL kiểm tra"}
            states = []
            for key, label in check_labels.items():
                check = checks.get(key)
                if isinstance(check, dict):
                    states.append(f"{label}=" + (f"HTTP {check.get('http_status')}" if check.get("reachable")
                                                   else "không kết nối"))
            if states:
                lines.append("Preflight: " + "; ".join(states) + ".")
    try:
        discovery = json.loads(dast_run.dast_discovery_json or "{}")
    except (TypeError, ValueError):
        discovery = {}
    if dast_run.scan_profile == "active":
        from dast.saved_evidence_view import active_summary
        summary, _ = active_summary(dast_run, discovery if isinstance(discovery, dict) else {})
        lines.append(f"Bằng chứng Active · {summary}. Không suy ra đã sửa từ việc thiếu cảnh báo.")
    request_observations = discovery.get("requests", {}) if isinstance(discovery, dict) else {}
    if isinstance(request_observations, dict) and isinstance(request_observations.get("total"), int):
        lines.append(f"Lượt DAST này quan sát {request_observations['total']} method + đường dẫn trước Active; "
                     "không đồng nghĩa tất cả đã được Active kiểm thử.")
    seed = discovery.get("seed_guidance", {}) if isinstance(discovery, dict) else {}
    if isinstance(seed, dict) and isinstance(seed.get("total"), int):
        lines.append(
            "Dẫn đường DAST: dùng "
            f"{seed.get('from_unobserved_catalogue', 0)} GET từ Code Scan/OpenAPI chưa quan sát và "
            f"{seed.get('from_observed_inventory', 0)} GET lịch sử; crawler vẫn tự khám phá URL mới."
        )
        if isinstance(seed.get("inventory_observed_by_zap_after"), int):
            lines.append(
                "Inventory sau lượt: "
                f"{seed['inventory_observed_by_zap_after']} đã ZAP quan sát, "
                f"{seed.get('inventory_not_observed_after', 0)} chưa quan sát, "
                f"{seed.get('inventory_needs_manual_input_after', 0)} cần dữ liệu mẫu/thao tác."
            )
    return "\n".join(lines)
