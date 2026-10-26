"""Stable, centrally configured DAST runtime defaults."""

import os


# A release tag is intentional: ZAP's ``stable`` tag is rebuilt regularly
# with changing add-ons, which makes demonstration results hard to reproduce.
# Deployments may override this with another release tag or an immutable image
# digest through ZAP_DOCKER_IMAGE after validating it in their own lab.
DEFAULT_ZAP_DOCKER_IMAGE = "ghcr.io/zaproxy/zaproxy:2.16.1"


def zap_docker_image() -> str:
    """Return the explicit deployment override or the reproducible default."""
    return os.environ.get("ZAP_DOCKER_IMAGE", DEFAULT_ZAP_DOCKER_IMAGE).strip() or DEFAULT_ZAP_DOCKER_IMAGE
