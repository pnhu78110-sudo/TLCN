"""Small, safe runtime checks used by the DAST configuration screen.

The scanner itself still performs a fresh Docker check immediately before it
runs. This module is only for giving a clear answer *before* a user creates a
scan run, rather than leaving a failed run whose only useful information is a
Docker pipe error.
"""
from __future__ import annotations

import subprocess
import time


_CACHE_SECONDS = 15
_cached_status: dict | None = None
_cached_at = 0.0


def ensure_zap_image_available(image: str, *, timeout: int = 480) -> str:
    """Ensure the configured, pinned ZAP image is local before a scan starts.

    ``docker run`` does pull a missing image automatically, but combining that
    first download with a short HTTP preflight made the first DAST run fail on
    slower networks. Pull it as an explicit, bounded preparation step so the
    scan either starts with a usable image or reports an actionable image/
    network error.

    Returns ``present`` or ``pulled``. It never starts a scanner container.
    """
    image = (image or "").strip()
    if not image:
        raise RuntimeError("Chưa cấu hình ZAP Docker image.")
    try:
        inspected = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
        )
    except FileNotFoundError as error:
        raise RuntimeError("Không tìm thấy Docker CLI để chuẩn bị ZAP image.") from error
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Docker Desktop không phản hồi khi kiểm tra ZAP image.") from error
    except OSError as error:
        raise RuntimeError("Không thể kiểm tra ZAP image qua Docker Desktop.") from error
    if inspected.returncode == 0:
        return "present"

    try:
        pulled = subprocess.run(
            ["docker", "pull", image],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=max(60, int(timeout)),
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            f"Tải ZAP image lần đầu chưa xong sau {max(60, int(timeout))} giây. "
            "Kiểm tra mạng Docker rồi quét lại; các lần sau sẽ dùng image đã tải."
        ) from error
    except (FileNotFoundError, OSError) as error:
        raise RuntimeError("Không thể tải ZAP image qua Docker Desktop.") from error
    if pulled.returncode != 0:
        raise RuntimeError(
            f"Không tải được ZAP image {image}. Kiểm tra mạng Docker hoặc cấu hình ZAP_DOCKER_IMAGE."
        )
    return "pulled"


def docker_runtime_status(*, force: bool = False, timeout: int = 4) -> dict:
    """Return a redacted readiness state for the Docker engine.

    No container is started and no image is pulled by this check. We cache the
    dashboard result briefly because ``overview`` can refresh while a scan is
    running. Callers starting a scan use ``force=True``.
    """
    global _cached_at, _cached_status
    now = time.monotonic()
    if not force and _cached_status is not None and now - _cached_at < _CACHE_SECONDS:
        return dict(_cached_status)

    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.OSType}}|{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1, int(timeout)),
        )
    except FileNotFoundError:
        status = {
            "state": "unavailable",
            "label": "Docker CLI chưa được cài",
            "message": "Cài Docker Desktop rồi mở lại trước khi quét DAST.",
        }
    except subprocess.TimeoutExpired:
        status = {
            "state": "unavailable",
            "label": "Docker Desktop chưa phản hồi",
            "message": "Mở hoặc khởi động lại Docker Desktop, chờ Engine sẵn sàng rồi quét lại.",
        }
    except OSError:
        status = {
            "state": "unavailable",
            "label": "Không gọi được Docker Desktop",
            "message": "Kiểm tra Docker Desktop rồi thử lại trước khi quét DAST.",
        }
    else:
        raw = (result.stdout or "").strip()
        os_type, separator, version = raw.partition("|")
        if result.returncode == 0 and separator and os_type.lower() == "linux" and version:
            status = {
                "state": "ready",
                "label": "Docker sẵn sàng",
                "message": f"Docker Engine {version} đang sẵn sàng cho ZAP.",
            }
        elif result.returncode == 0 and separator and os_type:
            status = {
                "state": "unavailable",
                "label": "Docker chưa ở Linux containers",
                "message": "ZAP cần Linux containers. Hãy chuyển Docker Desktop sang Linux containers rồi quét lại.",
            }
        else:
            status = {
                "state": "unavailable",
                "label": "Docker Engine chưa sẵn sàng",
                "message": "Mở Docker Desktop và chờ Linux Engine chạy xong trước khi quét DAST.",
            }

    _cached_status = status
    _cached_at = now
    return dict(status)


def zap_image_status(image: str, *, timeout: int = 8) -> dict:
    """Check whether the pinned ZAP image is already available locally.

    This is deliberately read-only: unlike :func:`ensure_zap_image_available`,
    it never pulls an image and therefore makes a readiness check predictable.
    """
    image = (image or "").strip()
    if not image:
        return {
            "state": "unavailable", "image": "",
            "label": "Chưa cấu hình ZAP image",
            "message": "Kiểm tra biến ZAP_DOCKER_IMAGE trước khi quét DAST.",
        }
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=max(1, int(timeout)),
        )
    except FileNotFoundError:
        return {
            "state": "unavailable", "image": image,
            "label": "Không gọi được Docker CLI",
            "message": "Mở Docker Desktop rồi kiểm tra lại ZAP image.",
        }
    except subprocess.TimeoutExpired:
        return {
            "state": "unavailable", "image": image,
            "label": "Docker chưa phản hồi khi kiểm tra image",
            "message": "Chờ Docker Desktop sẵn sàng rồi kiểm tra lại.",
        }
    except OSError:
        return {
            "state": "unavailable", "image": image,
            "label": "Không kiểm tra được ZAP image",
            "message": "Kiểm tra Docker Desktop rồi thử lại.",
        }
    if result.returncode == 0:
        return {
            "state": "ready", "image": image,
            "label": "ZAP image đã sẵn sàng",
            "message": "Image ZAP đã có trên máy; bước kiểm tra sẽ không tải thêm image.",
        }
    return {
        "state": "missing", "image": image,
        "label": "Chưa có ZAP image",
        "message": f"Tải image một lần bằng: docker pull {image}",
    }
