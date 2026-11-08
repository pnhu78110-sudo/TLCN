"""Read-only DAST readiness checks run before a scan is queued.

The checks deliberately do not create a ``ScanRun``, pull Docker images, or
start an Active Scan.  Their job is to turn the common Docker/URL/auth setup
failures into a short, actionable result while the owner can still change the
configuration.
"""
from __future__ import annotations

from .dast_config import zap_docker_image
from .dast_preflight import probe_openapi_spec
from .dast_runtime import docker_runtime_status, zap_image_status
from scanning.pipeline import ScannerError, run_dast_preflight


def _item(key: str, state: str, label: str, message: str, http_status=None) -> dict:
    result = {"key": key, "state": state, "label": label, "message": message}
    if isinstance(http_status, int):
        result["http_status"] = http_status
    return result


def _target_result(check: dict) -> dict:
    """Explain a response without retaining target response content."""
    if not isinstance(check, dict) or not check.get("reachable"):
        return _item(
            "target", "failed", "Không kết nối được target",
            "Ứng dụng/cổng có thể chưa chạy hoặc Docker không đi được tới máy host. "
            "Kiểm tra URL thực tế rồi chạy lại kiểm tra sẵn sàng.",
        )
    status = check.get("http_status")
    if isinstance(status, int) and 200 <= status < 300:
        return _item("target", "passed", "Target kết nối được", "Target trả HTTP 2xx từ container ZAP.", status)
    if status == 404:
        return _item(
            "target", "failed", "Server sống nhưng route target là 404",
            "Server đã phản hồi nhưng đường dẫn Target không tồn tại. Hãy nhập trang ứng dụng thực tế "
            "(ví dụ frontend, /docs hoặc route có HTTP 200), không dùng cổng database/API root không có route.", status,
        )
    if status in (401, 403):
        if check.get("host_origin_restricted"):
            return _item(
                "target", "failed", "Frontend dev server chặn host của Docker",
                "Server trả 403 do host origin (thường Vite/Django dev restriction). Cho phép host.docker.internal "
                "trong cấu hình dev server hoặc chạy app ở địa chỉ mà Docker truy cập được, rồi kiểm tra lại.", status,
            )
        return _item(
            "target", "failed", "Target yêu cầu xác thực",
            "Endpoint vẫn sống nhưng trả 401/403. Dùng một trang vào ứng dụng trả 200 làm Target; "
            "cấu hình đăng nhập và URL GET bảo vệ ở phần test account nếu cần quét sau đăng nhập.", status,
        )
    if isinstance(status, int) and 300 <= status < 400:
        return _item(
            "target", "failed", "Target chuyển hướng trước khi ZAP bắt đầu",
            "Hãy nhập URL đích cuối cùng trả HTTP 200 thay vì URL chỉ chuyển hướng.", status,
        )
    if isinstance(status, int):
        return _item(
            "target", "failed", f"Target trả HTTP {status}",
            "Server có phản hồi nhưng chưa sẵn sàng để ZAP bắt đầu crawl. Sửa lỗi ứng dụng/route rồi kiểm tra lại.", status,
        )
    return _item("target", "failed", "Target không có phản hồi HTTP hợp lệ", "Kiểm tra URL và ứng dụng rồi thử lại.")


def _auth_result(preflight: dict, configured: bool) -> dict:
    if not configured:
        return _item("auth", "passed", "Không dùng test account", "DAST sẽ chạy như khách chưa đăng nhập.")
    if preflight.get("auth_status") == "preflight_verified":
        return _item("auth", "passed", "Đăng nhập đã xác minh", "URL GET bảo vệ đã được kiểm tra trước và sau đăng nhập.")
    diagnostic = preflight.get("auth_diagnostic")
    reason = diagnostic.get("reason") if isinstance(diagnostic, dict) else ""
    messages = {
        "anonymous_check_not_protected": "URL GET kiểm tra trả 2xx khi chưa đăng nhập; hãy chọn endpoint thật sự yêu cầu đăng nhập.",
        "anonymous_check_unreachable": "Không kết nối được URL GET kiểm tra từ Docker/ZAP.",
        "anonymous_check_unexpected": "URL GET kiểm tra phải trả 401/403 hoặc chuyển về login trước đăng nhập.",
        "target_or_login_unreachable": "Không kết nối được Target hoặc Login URL từ Docker/ZAP.",
        "authenticated_http_status": "Đăng nhập không cho URL GET kiểm tra trả 200; kiểm tra tài khoản test, field, login URL và session/token.",
        "zap_timeout": "Hết thời gian khi kiểm tra đăng nhập; kiểm tra lại ứng dụng và cấu hình đăng nhập.",
        "verification_setup_failed": "Không chuẩn bị được cấu hình kiểm tra đăng nhập; xem lại Login URL và mode xác thực.",
    }
    return _item("auth", "failed", "Chưa xác minh được đăng nhập", messages.get(
        reason, "Kiểm tra Login URL, URL GET bảo vệ và test account; không suy ra chỉ từ đây là sai mật khẩu."
    ))


def check_dast_readiness(target_url: str, *, extra_origin: str | None = None,
                         api_definition_url: str | None = None, auth: dict | None = None) -> dict:
    """Perform a bounded, non-scanning readiness check.

    ``auth`` is used only in-memory for the existing preflight verification;
    neither credentials nor headers are returned in this result.
    """
    items: list[dict] = []
    runtime = docker_runtime_status(force=True, timeout=12)
    items.append(_item("docker", "passed" if runtime["state"] == "ready" else "failed",
                       runtime["label"], runtime["message"]))
    if runtime["state"] != "ready":
        return {"ready": False, "items": items}

    image = zap_image_status(zap_docker_image())
    items.append(_item("image", "passed" if image["state"] == "ready" else "failed",
                       image["label"], image["message"]))
    if image["state"] != "ready":
        return {"ready": False, "items": items}

    try:
        preflight = run_dast_preflight(
            target_url, api_definition_url=api_definition_url,
            auth=auth, extra_origin=extra_origin,
        )
    except ScannerError as error:
        detail = str(error).replace("\n", " ").strip()[:320]
        items.append(_item(
            "target", "failed", "Không thể kiểm tra target từ Docker",
            "Kiểm tra Target, ứng dụng và mạng Docker. " + (detail or ""),
        ))
        return {"ready": False, "items": items}

    checks = preflight.get("checks") if isinstance(preflight, dict) else {}
    checks = checks if isinstance(checks, dict) else {}
    items.append(_target_result(checks.get("target", {})))

    if extra_origin:
        extra = checks.get("extra_origin", {})
        if isinstance(extra, dict) and extra.get("reachable"):
            status = extra.get("http_status")
            message = "Origin backend có phản hồi từ Docker/ZAP."
            if status == 404:
                message += " Route / của backend là 404 nhưng không tự làm origin API vô hiệu."
            items.append(_item("extra_origin", "passed", "Origin bổ sung kết nối được", message, status))
        else:
            items.append(_item("extra_origin", "failed", "Không kết nối được origin bổ sung",
                               "Kiểm tra cổng backend và URL origin đã được ủy quyền."))

    if api_definition_url:
        spec_check = checks.get("openapi", {})
        if not isinstance(spec_check, dict) or not spec_check.get("reachable"):
            items.append(_item("openapi", "failed", "Không kết nối được URL OpenAPI",
                               "Kiểm tra URL tài liệu API và phạm vi target."))
        elif spec_check.get("http_status") != 200 or not spec_check.get("openapi_json_detected"):
            items.append(_item("openapi", "failed", "OpenAPI không hợp lệ",
                               "URL phải trả HTTP 200 và JSON Swagger 2.0 hoặc OpenAPI được hỗ trợ.",
                               spec_check.get("http_status")))
        else:
            spec = probe_openapi_spec(target_url, explicit_url=api_definition_url)
            if isinstance(spec, dict) and spec.get("status") == "unsupported_version":
                items.append(_item("openapi", "failed", "Phiên bản OpenAPI chưa hỗ trợ",
                                   f"SentriAI nhận Swagger 2.0, OpenAPI 3.0.x và 3.1.x; tài liệu đang là {spec.get('version', 'không rõ')}."))
            elif isinstance(spec, dict) and spec.get("document"):
                items.append(_item("openapi", "passed", "OpenAPI hợp lệ", "Tài liệu được dùng làm nguồn endpoint bổ sung."))
            else:
                items.append(_item("openapi", "failed", "OpenAPI không nhập được an toàn",
                                   "Kiểm tra JSON, version và $ref nội bộ của tài liệu API."))

    if auth:
        login = checks.get("login", {})
        if isinstance(login, dict) and login.get("reachable"):
            items.append(_item("login_url", "passed", "Login URL kết nối được", "ZAP có thể mở URL đăng nhập đã cấu hình.", login.get("http_status")))
        else:
            items.append(_item("login_url", "failed", "Không kết nối được Login URL", "Kiểm tra URL đăng nhập và cổng ứng dụng."))
    items.append(_auth_result(preflight, bool(auth)))
    return {"ready": not any(item["state"] == "failed" for item in items), "items": items}
