from dast.dast_config import DEFAULT_ZAP_DOCKER_IMAGE, zap_docker_image


def test_default_zap_image_is_a_pinned_release(monkeypatch):
    monkeypatch.delenv("ZAP_DOCKER_IMAGE", raising=False)
    assert zap_docker_image() == DEFAULT_ZAP_DOCKER_IMAGE
    assert ":stable" not in DEFAULT_ZAP_DOCKER_IMAGE
    assert "@sha256:" in DEFAULT_ZAP_DOCKER_IMAGE or DEFAULT_ZAP_DOCKER_IMAGE.rsplit(":", 1)[-1][0].isdigit()


def test_zap_image_can_be_explicitly_overridden(monkeypatch):
    monkeypatch.setenv("ZAP_DOCKER_IMAGE", "ghcr.io/zaproxy/zaproxy@sha256:demo")
    assert zap_docker_image() == "ghcr.io/zaproxy/zaproxy@sha256:demo"
