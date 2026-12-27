"""Stable, centrally configured DAST runtime defaults."""

import os
from urllib.parse import urlsplit


# Pin ZAP's release tag for reproducible demonstrations.
DEFAULT_ZAP_DOCKER_IMAGE = "ghcr.io/zaproxy/zaproxy:2.16.1"


DEFAULT_DAST_SCAN_PRESET = "balanced"
NEW_DAST_SCAN_PRESETS = frozenset({"demo", "balanced", "deep"})
RESELECT_DAST_PRESET_MESSAGE = "Chế độ thời gian DAST không hợp lệ cho lượt mới. Hãy chọn lại mức thời lượng Active và lưu cấu hình."


def effective_dast_scan_preset(saved_preset: str | None) -> str:
    """Use the default for new scans when an old project still stores fast."""
    return DEFAULT_DAST_SCAN_PRESET if saved_preset in (None, "", "fast") else saved_preset


def dast_preset_needs_reselection(saved_preset: str | None) -> bool:
    return effective_dast_scan_preset(saved_preset) not in NEW_DAST_SCAN_PRESETS


# Keep the retired preset labels available for saved runs.
DAST_PRESET_LABELS = {
    "demo": "Nhanh · tối đa 1 phút",
    "fast": "Nhanh · 2 phút (cũ)",
    "balanced": "Tiêu chuẩn · tối đa 4 phút",
    "advanced": "Nâng cao · 8 phút (cũ)",
    "deep": "Chuyên sâu · tối đa 20 phút",
}


def dast_preset_label(value: str | None) -> str:
    """Return the stable Vietnamese label for a persisted DAST preset."""
    return DAST_PRESET_LABELS.get((value or "").strip().lower(), "Chưa xác định")


def zap_docker_image() -> str:
    """Return the explicit deployment override or the reproducible default."""
    return os.environ.get("ZAP_DOCKER_IMAGE", DEFAULT_ZAP_DOCKER_IMAGE).strip() or DEFAULT_ZAP_DOCKER_IMAGE


def matches_current_dast_target(scan_run, target_url: str | None) -> bool:
    """Keep aggregate views from mixing evidence from different targets."""
    current = (target_url or "").strip()
    # Historical views remain available when DAST has no configured target.
    if not current:
        return True
    saved = (getattr(scan_run, "dast_target_snapshot", None) or "").strip()
    if not saved:
        return False

    def identity(value):
        try:
            parts = urlsplit(value)
            if (parts.scheme.lower() not in {"http", "https"} or not parts.hostname
                    or parts.username or parts.password):
                return None
            port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
            # Only an empty root path and `/` are equivalent. Non-root slash
            # variants can be different application routes and must not mix.
            path = parts.path or "/"
            return (parts.scheme.lower(), parts.hostname.lower(), port, path, parts.query)
        except (TypeError, ValueError):
            return None

    saved_identity, current_identity = identity(saved), identity(current)
    return bool(saved_identity and current_identity and saved_identity == current_identity)
