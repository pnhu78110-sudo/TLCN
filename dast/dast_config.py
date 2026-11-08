"""Stable, centrally configured DAST runtime defaults."""

import os


# Pin ZAP's release tag for reproducible demonstrations.
DEFAULT_ZAP_DOCKER_IMAGE = "ghcr.io/zaproxy/zaproxy:2.16.1"


def zap_docker_image() -> str:
    """Return the explicit deployment override or the reproducible default."""
    return os.environ.get("ZAP_DOCKER_IMAGE", DEFAULT_ZAP_DOCKER_IMAGE).strip() or DEFAULT_ZAP_DOCKER_IMAGE


def matches_current_dast_target(scan_run, target_url: str | None) -> bool:
    """Keep aggregate views from mixing evidence from different targets."""
    current = (target_url or "").strip()
    # Historical views remain available when DAST has no configured target.
    if not current:
        return True
    return getattr(scan_run, "dast_target_snapshot", None) == current
