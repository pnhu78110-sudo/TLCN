"""Static, bounded runtime preparation hints for a repository.

This module bridges Code Scan and DAST without trying to be a deployment
engine.  It reads only names and small manifest files already present in the
checked-out repository.  It never executes a project command, creates an
``.env`` file, imports a database, or reads a real ``.env`` value.

The result is deliberately advisory: the DAST preflight remains the authority
on whether a URL is currently reachable from the ZAP container.
"""

from __future__ import annotations

import json
import os
from pathlib import Path


_EXCLUDED_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "coverage"}
_COMPOSE_NAMES = {"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"}
_MAX_FILES = 5_000
_MAX_MANIFEST_BYTES = 512 * 1024
_MAX_METHODS = 6


def _read_text(path: Path, max_bytes: int = _MAX_MANIFEST_BYTES) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _safe_json(path: Path) -> dict:
    raw = _read_text(path)
    if raw is None:
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _command_for_manifest(relative: str, command: str) -> str:
    """Format a command without treating a repository string as shell code."""
    # We only ever produce fixed command templates and a JSON key.  Package
    # script names cannot inject shell syntax into the displayed command
    # because package scripts are selected from a small literal allow-list.
    return command if relative == "package.json" else f"cd {relative.rsplit('/', 1)[0]} && {command}"


def _node_package_manager(directory: Path) -> tuple[str, str]:
    if (directory / "pnpm-lock.yaml").is_file():
        return "pnpm", "pnpm install"
    if (directory / "yarn.lock").is_file():
        return "yarn", "yarn install"
    if (directory / "package-lock.json").is_file():
        return "npm", "npm ci"
    return "npm", "npm install"


def _method(kind: str, label: str, source: str, command: str | None = None,
            setup_command: str | None = None, note: str | None = None) -> dict:
    item = {"kind": kind, "label": label, "source": source}
    if command:
        item["command"] = command
    if setup_command:
        item["setup_command"] = setup_command
    if note:
        item["note"] = note
    return item


def analyze_runtime_readiness(root, architecture: dict | None = None, max_files: int = _MAX_FILES) -> dict:
    """Return non-executing, traceable runtime preparation hints.

    ``architecture`` is the result of :func:`analyze_web_architecture`; only
    its public runtime candidates are copied.  The function stays useful when
    it is absent so tests and future scan flows do not depend on ordering.
    """
    root = Path(root)
    files: list[Path] = []
    truncated = False
    try:
        for directory, names, filenames in os.walk(root, followlinks=False):
            names[:] = sorted(
                name for name in names
                if name not in _EXCLUDED_DIRS and not (Path(directory) / name).is_symlink()
            )
            for name in sorted(filenames):
                path = Path(directory) / name
                if path.is_symlink():
                    continue
                files.append(path)
                if len(files) >= max_files:
                    truncated = True
                    break
            if truncated:
                break
    except OSError:
        files = []

    relative_paths = {_relative(root, path): path for path in files}
    methods: list[dict] = []
    requirements: list[str] = []
    notices: list[str] = []

    def add_method(item: dict) -> None:
        if len(methods) >= _MAX_METHODS:
            return
        key = (item.get("kind"), item.get("source"), item.get("command"))
        if not any((candidate.get("kind"), candidate.get("source"), candidate.get("command")) == key
                   for candidate in methods):
            methods.append(item)

    compose_files = [relative for relative in relative_paths if Path(relative).name.lower() in _COMPOSE_NAMES]
    for relative in sorted(compose_files):
        command = "docker compose up --build" if "/" not in relative else f"docker compose -f {relative} up --build"
        add_method(_method(
            "docker_compose", "Docker Compose", relative, command=command,
            note="Bật Docker Desktop trước. Nếu file Compose yêu cầu .env, database hoặc migration, hãy làm theo README của repo; SentriAI không tự tạo các dữ liệu đó.",
        ))

    for relative, path in sorted(relative_paths.items()):
        if Path(relative).name != "package.json":
            continue
        package = _safe_json(path)
        scripts = package.get("scripts")
        if not isinstance(scripts, dict):
            continue
        selected = next((name for name in ("dev", "start", "serve")
                         if isinstance(scripts.get(name), str) and scripts[name].strip()), None)
        if not selected:
            continue
        package_manager, install = _node_package_manager(path.parent)
        command = f"{package_manager} run {selected}"
        add_method(_method(
            "node", f"Node.js ({package_manager})", relative,
            command=_command_for_manifest(relative, command),
            setup_command=_command_for_manifest(relative, install),
            note=f"Script '{selected}' được đọc từ package.json; cổng thực tế vẫn phải lấy từ log khi chạy.",
        ))

    manage_paths = [relative for relative in relative_paths if Path(relative).name == "manage.py"]
    for relative in sorted(manage_paths):
        prefix = "python manage.py" if relative == "manage.py" else f"python {relative}"
        add_method(_method(
            "django", "Django development server", relative,
            command=f"{prefix} runserver",
            setup_command=("python -m pip install -r requirements.txt"
                           if "requirements.txt" in relative_paths else None),
            note="Django thường mở ở http://localhost:8000 khi không chỉ định cổng; xác nhận lại từ log trước khi quét.",
        ))

    artisan_paths = [relative for relative in relative_paths if Path(relative).name == "artisan"]
    for relative in sorted(artisan_paths):
        prefix = "php artisan" if relative == "artisan" else f"php {relative}"
        composer_path = str(Path(relative).parent / "composer.json").replace(".", "", 1).lstrip("/")
        add_method(_method(
            "laravel", "Laravel development server", relative,
            command=f"{prefix} serve",
            setup_command=("composer install" if composer_path in relative_paths else None),
            note="Laravel có thể cần .env, APP_KEY, database và migration. Không dùng dữ liệu thật khi chuẩn bị DAST.",
        ))

    php_files = [relative for relative in relative_paths if relative.lower().endswith(".php")]
    has_public_php = "public/index.php" in relative_paths or "index.php" in relative_paths
    if php_files and not artisan_paths:
        source = "public/index.php" if "public/index.php" in relative_paths else "index.php" if "index.php" in relative_paths else php_files[0]
        add_method(_method(
            "php_apache", "PHP / Apache (có thể dùng XAMPP)", source,
            note="Bật Apache (và MySQL nếu dự án cần) trong XAMPP hoặc web server tương đương. Đặt repo dưới htdocs/cấu hình VirtualHost, rồi nhập URL thực tế vào Target; SentriAI không tự đoán đường dẫn localhost của XAMPP.",
        ))

    if any(Path(relative).name in {".env.example", "example.env", ".env.sample"}
           for relative in relative_paths):
        requirements.append("Có file mẫu môi trường (.env.example/.env.sample): sao chép và điền giá trị theo tài liệu của repo. SentriAI không đọc hoặc tạo .env.")
    if compose_files:
        requirements.append("Compose có thể khởi động nhiều dịch vụ; chỉ chọn URL HTTP của ứng dụng, không dùng cổng database/cache làm Target DAST.")
    if not methods:
        notices.append("Không nhận diện được lệnh chạy đủ chắc chắn từ manifest tĩnh. Mở README hoặc hỏi trợ lý AI, sau đó chỉ nhập Target khi ứng dụng đã chạy.")
    if truncated:
        notices.append(f"Chỉ đọc tối đa {max_files} file khi nhận diện runtime; kết quả có thể thiếu cấu hình ở phần repository chưa đọc.")

    candidates = []
    if isinstance(architecture, dict):
        raw_candidates = architecture.get("runtime_candidates")
        if isinstance(raw_candidates, list):
            for candidate in raw_candidates:
                if not isinstance(candidate, dict) or not candidate.get("url"):
                    continue
                candidates.append({
                    "url": str(candidate["url"]),
                    "source": str(candidate.get("source") or "source tĩnh"),
                })

    state = "guided" if methods else "needs_manual_runtime"
    return {
        "version": 1,
        "state": state,
        "label": "Có hướng dẫn runtime tĩnh" if methods else "Cần xác nhận runtime thủ công",
        "methods": methods,
        "requirements": requirements,
        "notices": notices,
        "runtime_candidates": candidates,
        "files_examined": len(files),
        "truncated": truncated,
        "notice": (
            "SentriAI chỉ phân tích manifest và đường dẫn tĩnh để hướng dẫn chuẩn bị. "
            "Hệ thống không tự chạy lệnh, sửa source, tạo .env, import database hoặc xác nhận URL đang hoạt động; "
            "DAST sẽ kiểm tra kết nối lại trước khi quét."
        ),
    }
