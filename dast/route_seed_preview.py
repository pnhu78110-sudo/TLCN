"""Explain saved Code Scan routes against the current DAST configuration."""
from urllib.parse import urlsplit

from dast.dast_endpoint_inventory import path_flags
from dast.dast_scope import is_dast_url_in_scope
from scanning.pipeline import (
    ScannerError,
    _dast_seed_url_from_inventory_path,
    _repository_openapi_seed_origins,
    normalize_dast_target,
)


def _assessment(route, target, backend, auth_enabled):
    method, path = route.get("method"), route.get("path")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 500 or "?" in path or "#" in path:
        return "excluded", "Đường dẫn không hợp lệ.", None
    declared = _repository_openapi_seed_origins(route, target, backend) if target else {}
    url = next(iter(declared)) if len(declared) == 1 else None
    if method not in (None, "UNKNOWN", "GET"):
        return "excluded", "Chỉ dùng GET làm seed.", url
    if not method or method == "UNKNOWN":
        return "conditional", "Chưa xác định phương thức HTTP.", url
    dynamic, safe = path_flags(path)
    if dynamic:
        return "excluded", "Đường dẫn cần giá trị tham số.", url
    if not safe:
        return "excluded", "Tài nguyên tĩnh hoặc đường dẫn thao tác bị loại.", url
    if not target:
        return "conditional", "Chưa có phạm vi DAST hợp lệ để đánh giá.", None
    if len(declared) > 1:
        return "conditional", "Nhiều URL server phù hợp.", None
    if not url:
        if route.get("server_bases"):
            return "excluded", "Server khai báo nằm ngoài phạm vi hoặc URL không hợp lệ.", None
        if route.get("source_kind") == "repository_openapi":
            return "conditional", "Tài liệu chưa xác định server tuyệt đối.", None
        if route.get("mount_unknown") is not False:
            return "conditional", "Chưa xác định tiền tố đường dẫn.", None
        if backend:
            return "conditional", "Chưa xác định route thuộc target hay backend.", None
        url = _dast_seed_url_from_inventory_path(target, path, (target,))
        if not url:
            return "excluded", "Ngoài phạm vi DAST hoặc đường dẫn không an toàn.", None
    if route.get("auth_required"):
        reason = ("Cần phiên đăng nhập tương thích được xác minh trong lượt DAST."
                  if auth_enabled else "Route cần đăng nhập. DAST hiện chưa bật đăng nhập.")
        return "conditional", reason, url
    return "eligible", "GET tĩnh trong phạm vi đã xác định.", url


def code_route_seed_preview(catalog, project, repository_current):
    """Render a static assessment. The run-specific receipt records actual use."""
    target = backend = None
    if repository_current and project.dast_enabled and project.dast_authorized and project.dast_target_url:
        try:
            target = normalize_dast_target(project.dast_target_url)
            raw_backend = project.dast_extra_origin
            if raw_backend:
                parts = urlsplit(raw_backend)
                if parts.path not in ("", "/") or parts.fragment or parts.query:
                    raise ValueError("invalid backend scope")
                backend = normalize_dast_target(raw_backend)
            if not is_dast_url_in_scope(target, target) or (backend and not is_dast_url_in_scope(backend, backend)):
                target = backend = None
        except (ScannerError, ValueError):
            target = backend = None

    rows = []
    counts = dict.fromkeys(("eligible", "conditional", "excluded"), 0)
    for route in catalog.get("items", []):
        if not isinstance(route, dict):
            continue
        state, reason, url = _assessment(route, target, backend, project.dast_auth_enabled)
        counts[state] += 1
        parts = urlsplit(url) if url else None
        rows.append({"route": route, "state": state, "reason": reason,
                     "origin": f"{parts.scheme}://{parts.netloc}" if parts else None})
    return {"rows": rows, "counts": counts}
