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
import re
from pathlib import Path


_EXCLUDED_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "coverage"}
_COMPOSE_FILE = re.compile(
    r"^(?:(?:docker-)?compose)(?:[._-][a-z0-9][a-z0-9._-]*)?\.ya?ml$", re.I,
)
_ENV_TEMPLATE = re.compile(
    r"^\.env(?:[._-][a-z0-9][a-z0-9._-]*)?\.(?:example|sample|template)$", re.I,
)
_MAX_FILES = 5_000
_MAX_MANIFEST_BYTES = 512 * 1024
_MAX_METHODS = 10
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RUNTIME_QUESTION = re.compile(
    r"(?:\b(?:run|start|install|clone|command|docker|npm|pnpm|yarn|pip|xampp|setup|"
    r"url|link|localhost|target)\b|"
    r"(?:chạy|chay|khởi\s*động|khoi\s*đong|cài|cai|lệnh|lenh|hướng\s*dẫn\s*chạy|"
    r"huong\s*dan\s*chay|đường\s*dẫn|duong\s*dan|mở\s*web|mo\s*web|link\s*(?:chạy|web)?|"
    r"url\s*(?:chạy|web)?|địa\s*chỉ\s*web|dia\s*chi\s*web))",
    re.IGNORECASE,
)


def _read_text(path: Path, max_bytes: int = _MAX_MANIFEST_BYTES) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _shell_script_has_crlf(path: Path) -> bool:
    """Detect a Linux entrypoint script saved with Windows line endings."""
    try:
        with path.open("rb") as handle:
            head = handle.read(8 * 1024)
    except OSError:
        return False
    return head.startswith(b"#!") and b"\r\n" in head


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
    """Format an auditable PowerShell command without executing repository text."""
    # Build commands only from allow-listed script names.
    if relative == "package.json":
        return command
    directory = relative.rsplit("/", 1)[0] if "/" in relative else ""
    # Quote only safe relative paths for PowerShell.
    if not directory or any(ord(character) < 32 for character in directory):
        return command
    escaped = directory.replace("'", "''")
    return f"Set-Location -LiteralPath '{escaped}'\n{command}"


def _compose_command(relative: str) -> str | None:
    if any(ord(character) < 32 for character in relative):
        return None
    if "/" not in relative and Path(relative).name.casefold() in {
        "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml",
    }:
        return "docker compose up --build"
    return "docker compose -f '" + relative.replace("'", "''") + "' up --build"


def _is_compose_file(relative: str) -> bool:
    return bool(_COMPOSE_FILE.fullmatch(Path(relative).name))


def _is_env_template(relative: str) -> bool:
    return bool(_ENV_TEMPLATE.fullmatch(Path(relative).name))


def _compose_priority(relative: str) -> tuple[int, str]:
    """Choose a development Compose file when a repository offers variants."""
    name = Path(relative).name.casefold()
    if re.search(r"(?:^|[._-])(dev|development)(?:[._-]|\.)", name):
        return 0, name
    if re.search(r"(?:^|[._-])local(?:[._-]|\.)", name):
        return 1, name
    if name in {"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"}:
        return 2, name
    if re.search(r"(?:^|[._-])(prod|production)(?:[._-]|\.)", name):
        return 9, name
    return 4, name


def _environment_template_priority(relative: str) -> tuple[int, str]:
    name = Path(relative).name.casefold()
    if re.search(r"(?:dev|development|local)", name):
        return 0, name
    if name == ".env.example":
        return 1, name
    return 2, name


def _environment_template_requirements(relative_paths: dict[str, Path], templates: list[str]) -> dict[str, list[str]]:
    """Collect environment variable names only, never values from a template."""
    keys: list[str] = []
    blank: list[str] = []
    for relative in templates[:4]:
        raw = _read_text(relative_paths[relative]) if relative in relative_paths else None
        if not raw:
            continue
        for line in raw.splitlines():
            match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
            if not match:
                continue
            key, value = match.group(1), match.group(2).split("#", 1)[0].strip()
            if key not in keys:
                keys.append(key)
            if not value and key not in blank:
                blank.append(key)
    return {"keys": keys[:30], "blank": blank[:20]}


def _makefile_django_steps(relative_paths: dict[str, Path], compose_relative: str | None) -> list[dict]:
    """Expose only literal ``migrate``/``loaddata`` recipes from a Makefile.

    This never executes or copies arbitrary Makefile shell content.  It gives
    a user the two common follow-up steps only when the repository itself
    contains an auditable Docker Compose Django recipe.
    """
    if not compose_relative:
        return []
    makefile = next((path for relative, path in relative_paths.items()
                     if Path(relative).name.casefold() == "makefile"), None)
    raw = _read_text(makefile) if makefile else None
    if not raw:
        return []
    selected = Path(compose_relative).name.casefold()
    pattern = re.compile(
        r"(?im)^\s*@?(?:docker-compose|docker\s+compose)\s+-f\s+['\"]?"
        r"(?P<compose>[A-Za-z0-9_./-]+)['\"]?\s+(?P<mode>run\s+--rm|exec)\s+"
        r"(?P<service>[A-Za-z0-9_.-]+)\s+python\s+(?:\./)?manage\.py\s+"
        r"(?P<operation>migrate|loaddata)(?:\s+(?P<argument>[A-Za-z0-9_./-]+))?"
        r"(?:\s+\$\(cmd\))?\s*$"
    )
    steps: list[dict] = []
    for match in pattern.finditer(raw):
        if Path(match.group("compose")).name.casefold() != selected:
            continue
        mode = "run --rm" if match.group("mode").startswith("run") else "exec"
        command = (
            f"docker compose -f '{compose_relative}' {mode} {match.group('service')} "
            f"python manage.py {match.group('operation')}"
        )
        argument = match.group("argument")
        if argument:
            command += f" {argument}"
        item = {
            "label": "Chạy migration" if match.group("operation") == "migrate" else "Nạp dữ liệu mẫu",
            "source": "Makefile",
            "command": command,
        }
        if item not in steps:
            steps.append(item)
    return steps[:4]


def _node_package_manager(directory: Path) -> tuple[str, str]:
    if (directory / "pnpm-lock.yaml").is_file():
        return "pnpm", "pnpm install"
    if (directory / "yarn.lock").is_file():
        return "yarn", "yarn install"
    if (directory / "package-lock.json").is_file():
        return "npm", "npm ci"
    return "npm", "npm install"


def _python_setup_command(relative_paths: dict[str, Path], directory: Path) -> str | None:
    """Return an install command only when a conventional Python manifest exists.

    This deliberately does not infer Poetry, uv or Conda commands from a
    dependency name.  The displayed command must come from an actual manifest
    and remain easy for the owner to audit before they run it.
    """
    prefix = "" if str(directory) in {"", "."} else directory.as_posix() + "/"
    requirements = prefix + "requirements.txt"
    if requirements in relative_paths:
        return _command_for_manifest(requirements, "python -m pip install -r requirements.txt")
    pyproject = prefix + "pyproject.toml"
    if pyproject in relative_paths:
        return _command_for_manifest(pyproject, "python -m pip install .")
    pipfile = prefix + "Pipfile"
    if pipfile in relative_paths:
        return _command_for_manifest(pipfile, "python -m pip install pipenv\npipenv install --dev")
    return None


def _python_entrypoint(relative_paths: dict[str, Path], framework: str) -> tuple[str, str] | None:
    """Find a conventional ``variable = Framework(...)`` declaration.

    It is intentionally a small, static parser: a dynamic factory, import, or
    generated module is reported as ambiguous rather than turned into a shell
    command.  The file path and identifier come from repository filenames and
    an identifier-only regex respectively.
    """
    constructor = "FastAPI" if framework == "fastapi" else "Flask"
    pattern = re.compile(rf"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*{constructor}\s*\(")
    for relative, path in sorted(relative_paths.items()):
        if path.suffix.lower() != ".py" or "/migrations/" in "/" + relative.lower():
            continue
        raw = _read_text(path)
        if not raw:
            continue
        match = pattern.search(raw)
        if match and _SAFE_IDENTIFIER.fullmatch(match.group(1)):
            return relative, match.group(1)
    return None


def _first_spring_port(relative_paths: dict[str, Path], project_dir: Path) -> int:
    """Read Spring's conventional port setting, otherwise use its documented default."""
    prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
    for relative, path in sorted(relative_paths.items()):
        name = Path(relative).name.lower()
        if name not in {"application.properties", "application.yml", "application.yaml"}:
            continue
        if not relative.startswith(prefix):
            continue
        raw = _read_text(path)
        if not raw:
            continue
        match = re.search(r"(?mi)^\s*server\.port\s*[=:]\s*(\d{2,5})\b", raw)
        if not match:
            match = re.search(r"(?mi)^\s*server\s*:\s*(?:#.*)?\n(?:[ \t]+[^\n]*\n){0,3}?[ \t]+port\s*:\s*(\d{2,5})\b", raw)
        if match:
            port = int(match.group(1))
            if 1 <= port <= 65535:
                return port
    return 8080


def _dotnet_launch_url(relative_paths: dict[str, Path], project_dir: Path) -> str | None:
    """Read a local HTTP URL from launchSettings.json without executing .NET."""
    prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
    candidates = [
        relative for relative in relative_paths
        if relative.startswith(prefix) and Path(relative).name == "launchSettings.json"
    ]
    for relative in sorted(candidates):
        raw = _read_text(relative_paths[relative])
        if not raw:
            continue
        match = re.search(r'"applicationUrl"\s*:\s*"([^"]+)"', raw)
        if not match:
            continue
        for value in match.group(1).split(";"):
            value = value.strip()
            if re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):\d{2,5}", value, re.I):
                return value
    return None


def _go_http_port(relative_paths: dict[str, Path], project_dir: Path) -> int | None:
    """Return a literal local port only when Go source contains one."""
    prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
    pattern = re.compile(
        r"(?:ListenAndServe|ListenAndServeTLS)\s*\(\s*[`\"](?:localhost|0\.0\.0\.0)?:?(\d{2,5})[`\"]",
        re.I,
    )
    for relative, path in sorted(relative_paths.items()):
        if not relative.startswith(prefix) or path.suffix.lower() != ".go":
            continue
        raw = _read_text(path)
        match = pattern.search(raw or "")
        if match:
            port = int(match.group(1))
            if 1 <= port <= 65535:
                return port
    return None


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
    candidates: list[dict] = []
    candidate_urls: set[str] = set()

    def add_candidate(url: str, source: str) -> None:
        """Keep a bounded, de-duplicated list of non-binding HTTP hints."""
        if not isinstance(url, str) or not re.fullmatch(
                r"http://(?:localhost|127\.0\.0\.1):\d{2,5}", url, re.I):
            return
        if url in candidate_urls or len(candidates) >= 10:
            return
        candidate_urls.add(url)
        candidates.append({"url": url, "source": source})

    if isinstance(architecture, dict):
        raw_candidates = architecture.get("runtime_candidates")
        if isinstance(raw_candidates, list):
            for candidate in raw_candidates:
                if not isinstance(candidate, dict) or not candidate.get("url"):
                    continue
                add_candidate(str(candidate["url"]), str(candidate.get("source") or "source tĩnh"))

    def add_method(item: dict) -> None:
        if len(methods) >= _MAX_METHODS:
            return
        key = (item.get("kind"), item.get("source"), item.get("command"))
        if not any((candidate.get("kind"), candidate.get("source"), candidate.get("command")) == key
                   for candidate in methods):
            methods.append(item)

    compose_files = [relative for relative in relative_paths if _is_compose_file(relative)]
    preferred_compose = min(compose_files, key=_compose_priority) if compose_files else None
    if preferred_compose:
        command = _compose_command(preferred_compose)
        add_method(_method(
            "docker_compose", "Docker Compose (ưu tiên)", preferred_compose, command=command,
            note="Đây là file Compose ưu tiên cho môi trường phát triển/local nếu repository có nhiều biến thể. Bật Docker Desktop trước; kiểm tra .env, database và migration theo cấu hình repo.",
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
        if preferred_compose:
            # Compose commonly supplies settings/database variables. Avoid a
            # misleading bare runserver command when it is available.
            continue
        project_dir = Path(relative).parent
        add_method(_method(
            "django", "Django development server", relative,
            command=_command_for_manifest(relative, "python manage.py runserver"),
            setup_command=_python_setup_command(relative_paths, project_dir),
            note="Django thường mở ở http://localhost:8000 khi không chỉ định cổng; xác nhận lại từ log trước khi quét.",
        ))
        add_candidate("http://localhost:8000", f"{relative} · Django development default")

    # Require a visible app object before suggesting a Python command.
    fastapi_entry = _python_entrypoint(relative_paths, "fastapi")
    if fastapi_entry:
        relative, variable = fastapi_entry
        project_dir = Path(relative).parent
        module = Path(relative).stem
        add_method(_method(
            "fastapi", "FastAPI / Uvicorn", relative,
            command=_command_for_manifest(relative, f"python -m uvicorn {module}:{variable} --reload"),
            setup_command=_python_setup_command(relative_paths, project_dir),
            note="Lệnh được suy ra từ đối tượng FastAPI trong source; Uvicorn mặc định mở cổng 8000. Xác nhận lại từ log trước khi quét.",
        ))
        add_candidate("http://localhost:8000", f"{relative} · Uvicorn default")

    flask_entry = _python_entrypoint(relative_paths, "flask")
    if flask_entry:
        relative, variable = flask_entry
        project_dir = Path(relative).parent
        module = Path(relative).stem
        add_method(_method(
            "flask", "Flask development server", relative,
            command=_command_for_manifest(relative, f"python -m flask --app {module}:{variable} run"),
            setup_command=_python_setup_command(relative_paths, project_dir),
            note="Lệnh được suy ra từ đối tượng Flask trong source; Flask mặc định mở cổng 5000. Không dùng development server cho môi trường thật.",
        ))
        add_candidate("http://localhost:5000", f"{relative} · Flask development default")

    artisan_paths = [relative for relative in relative_paths if Path(relative).name == "artisan"]
    for relative in sorted(artisan_paths):
        project_dir = Path(relative).parent
        composer_path = ("composer.json" if str(project_dir) in {"", "."}
                         else project_dir.as_posix() + "/composer.json")
        add_method(_method(
            "laravel", "Laravel development server", relative,
            command=_command_for_manifest(relative, "php artisan serve"),
            setup_command=(_command_for_manifest(composer_path, "composer install")
                           if composer_path in relative_paths else None),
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

    # Prefer wrapper commands detected from build metadata.
    for relative, path in sorted(relative_paths.items()):
        name = Path(relative).name.lower()
        if name not in {"pom.xml", "build.gradle", "build.gradle.kts"}:
            continue
        raw = (_read_text(path) or "").lower()
        if "spring-boot" not in raw and "org.springframework.boot" not in raw:
            continue
        project_dir = Path(relative).parent
        prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
        if name == "pom.xml":
            command = ".\\mvnw.cmd spring-boot:run" if prefix + "mvnw.cmd" in relative_paths else "mvn spring-boot:run"
        else:
            command = ".\\gradlew.bat bootRun" if prefix + "gradlew.bat" in relative_paths else "gradle bootRun"
        add_method(_method(
            "spring_boot", "Spring Boot", relative,
            command=_command_for_manifest(relative, command),
            note="Cổng được đọc từ application.properties/YAML nếu có; nếu không, Spring Boot thường dùng 8080. Xác nhận lại từ log trước khi quét.",
        ))
        spring_port = _first_spring_port(relative_paths, project_dir)
        add_candidate(f"http://localhost:{spring_port}", f"{relative} · Spring Boot configuration")

    # Use only a literal ASP.NET launch URL.
    for relative, path in sorted(relative_paths.items()):
        if path.suffix.lower() != ".csproj":
            continue
        project_dir = Path(relative).parent
        project_raw = (_read_text(path) or "").lower()
        prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
        program = relative_paths.get(prefix + "Program.cs")
        program_raw = (_read_text(program) or "") if program else ""
        if "microsoft.net.sdk.web" not in project_raw and "webapplication.createbuilder" not in program_raw.lower():
            continue
        add_method(_method(
            "aspnet_core", "ASP.NET Core", relative,
            command=_command_for_manifest(relative, "dotnet run"),
            setup_command=_command_for_manifest(relative, "dotnet restore"),
            note="URL chỉ được gợi ý khi launchSettings.json khai báo HTTP cục bộ; nếu không, lấy URL từ log dotnet run.",
        ))
        dotnet_url = _dotnet_launch_url(relative_paths, project_dir)
        if dotnet_url:
            add_candidate(dotnet_url, f"{relative} · launchSettings.json")

    # Rails' binstub/Gemfile carries enough evidence for a safe fixed command.
    for relative, path in sorted(relative_paths.items()):
        if Path(relative).name != "Gemfile":
            continue
        raw = (_read_text(path) or "").lower()
        project_dir = Path(relative).parent
        prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
        if "gem 'rails'" not in raw and 'gem "rails"' not in raw and prefix + "bin/rails" not in relative_paths:
            continue
        add_method(_method(
            "rails", "Ruby on Rails", relative,
            command=_command_for_manifest(relative, "bundle exec rails server"),
            setup_command=_command_for_manifest(relative, "bundle install"),
            note="Rails development server thường mở cổng 3000; xác nhận lại từ log và chuẩn bị database/migration theo README trước khi quét.",
        ))
        add_candidate("http://localhost:3000", f"{relative} · Rails development default")

    # Suggest Go only with visible main and literal port.
    for relative, path in sorted(relative_paths.items()):
        if Path(relative).name != "go.mod":
            continue
        project_dir = Path(relative).parent
        prefix = "" if str(project_dir) in {"", "."} else project_dir.as_posix() + "/"
        main_path = relative_paths.get(prefix + "main.go")
        if not main_path or not re.search(r"(?m)^\s*package\s+main\b", _read_text(main_path) or ""):
            continue
        add_method(_method(
            "go", "Go module", relative,
            command=_command_for_manifest(relative, "go run ."),
            setup_command=_command_for_manifest(relative, "go mod download"),
            note="Go không có cổng mặc định. Chỉ có URL gợi ý khi source chứa cổng ListenAndServe dạng literal; nếu không, lấy URL từ log ứng dụng.",
        ))
        go_port = _go_http_port(relative_paths, project_dir)
        if go_port:
            add_candidate(f"http://localhost:{go_port}", f"{relative} · ListenAndServe trong source")

    environment_templates = sorted(
        (relative for relative in relative_paths if _is_env_template(relative)),
        key=_environment_template_priority,
    )
    environment_requirements = _environment_template_requirements(relative_paths, environment_templates)
    if environment_templates:
        requirements.append("Có file mẫu môi trường (.env.example/.env.sample): sao chép và điền giá trị theo tài liệu của repo. SentriAI không đọc hoặc tạo .env.")
    if compose_files:
        requirements.append("Compose có thể khởi động nhiều dịch vụ; chỉ chọn URL HTTP của ứng dụng, không dùng cổng database/cache làm Target DAST.")
        crlf_scripts = [
            relative for relative, path in relative_paths.items()
            if path.suffix.casefold() == ".sh" and _shell_script_has_crlf(path)
        ]
        if crlf_scripts:
            requirements.append(
                "Script shell có CRLF trong repo Docker: " + ", ".join(crlf_scripts[:5])
                + ". Container Linux có thể báo '/bin/sh^M' hoặc '/bin/bash^M'; chuyển file đó sang LF trước khi chạy."
            )
    if not methods:
        notices.append("Không nhận diện được lệnh chạy đủ chắc chắn từ manifest tĩnh. Mở README hoặc hỏi trợ lý AI, sau đó chỉ nhập Target khi ứng dụng đã chạy.")
    if truncated:
        notices.append(f"Chỉ đọc tối đa {max_files} file khi nhận diện runtime; kết quả có thể thiếu cấu hình ở phần repository chưa đọc.")

    state = "guided" if methods else "needs_manual_runtime"
    return {
        "version": 1,
        "state": state,
        "label": "Có hướng dẫn runtime tĩnh" if methods else "Cần xác nhận runtime thủ công",
        "methods": methods,
        "environment_templates": environment_templates[:4],
        "environment_requirements": environment_requirements,
        "post_start_commands": _makefile_django_steps(relative_paths, preferred_compose),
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


def is_runtime_setup_question(question: str) -> bool:
    """Return whether a chat message asks for preparation/start commands."""
    return bool(_RUNTIME_QUESTION.search(question or ""))


def _windows_powershell_command(command: str, kind: str) -> str:
    """Avoid the common Windows PowerShell ``npm.ps1`` execution-policy trap.

    The web UI explicitly labels generated blocks as PowerShell.  Calling the
    ``.cmd`` shim remains the same Node package-manager command but bypasses a
    locally disabled PowerShell script policy. Other runtime commands are
    returned untouched because their executable form is already explicit.
    """
    if kind != "node" or not isinstance(command, str):
        return command
    return re.sub(r"(?m)^(npm|pnpm|yarn)(?=\s)", r"\1.cmd", command)


def _repository_folder_from_clone_url(clone_url: str) -> str:
    """Return a safe default checkout folder for a canonical Git clone URL."""
    candidate = (clone_url or "").strip().rstrip("/").rsplit("/", 1)[-1]
    if candidate.casefold().endswith(".git"):
        candidate = candidate[:-4]
    return candidate if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", candidate) else ""


def render_runtime_setup_answer(readiness: dict, clone_url: str = "") -> str:
    """Render a deterministic, copyable answer from Code Scan evidence.

    This avoids wasting a Gemini request or letting a model omit commands when
    the static scanner already has an exact, bounded answer. It intentionally
    never exposes environment-file contents, credentials, tokens, or an
    invented target URL.
    """
    methods = readiness.get("methods") if isinstance(readiness, dict) else []
    if not isinstance(methods, list) or not methods:
        notices = readiness.get("notices") if isinstance(readiness, dict) else []
        detail = next((str(item) for item in notices if item), "Chưa có dữ liệu runtime từ Code Scan.")
        return (
            "## Chưa có lệnh chạy đủ căn cứ\n\n"
            f"{detail}\n\n"
            "Hãy chạy **Code Scan** cho repository này hoặc cung cấp link GitHub công khai. "
            "SentriAI không tự bịa lệnh, URL, `.env`, database hay tài khoản test."
        )

    lines = [
        "## Lệnh chạy được xác minh từ manifest đã quét",
        "",
        "Các lệnh dưới đây được tạo từ file cấu hình tĩnh của repository; SentriAI không tự chạy chúng.",
    ]
    if clone_url:
        lines.extend([
            "", "### Nếu chưa clone repository", "```powershell",
            f"git clone {clone_url}", "```",
            "Sau đó mở PowerShell tại thư mục repository vừa clone trước khi chạy các lệnh bên dưới.",
        ])
    templates = readiness.get("environment_templates") if isinstance(readiness, dict) else []
    if isinstance(templates, list) and templates:
        template = next((str(item) for item in templates if isinstance(item, str) and item), "")
        if template:
            lines.extend([
                "", "### File môi trường", f"Nguồn: `{template}`. Chỉ chạy nếu repository chưa có `.env`.",
                "```powershell", f"Copy-Item '{template}' .env", "```",
                "Mở `.env` và điền giá trị test theo tài liệu/cấu hình của repo. SentriAI không đọc hay ghi secret.",
            ])
            environment = readiness.get("environment_requirements") if isinstance(readiness, dict) else {}
            blank = environment.get("blank") if isinstance(environment, dict) else []
            keys = environment.get("keys") if isinstance(environment, dict) else []
            if isinstance(blank, list) and blank:
                lines.append("Các biến đang để trống trong file mẫu: `" + "`, `".join(
                    str(item) for item in blank if isinstance(item, str)
                ) + "`. Cần điền giá trị test trước khi chạy.")
            if any(isinstance(method, dict) and method.get("kind") == "docker_compose" for method in methods):
                if isinstance(keys, list) and "ALLOWED_HOSTS" in keys:
                    lines.append("DAST qua Docker có thể dùng host khác `localhost`; hãy kiểm tra `ALLOWED_HOSTS`/host allow-list trước khi preflight.")
    for method in methods:
        if not isinstance(method, dict):
            continue
        label = str(method.get("label") or "Runtime")
        source = str(method.get("source") or "manifest")
        kind = str(method.get("kind") or "")
        lines.extend(["", f"### {label}", f"Nguồn: `{source}`"])
        setup_command = method.get("setup_command")
        if isinstance(setup_command, str) and setup_command:
            lines.extend(["Cài dependency (PowerShell):", "```powershell",
                          _windows_powershell_command(setup_command, kind), "```"])
        command = method.get("command")
        if isinstance(command, str) and command:
            lines.extend(["Chạy ứng dụng (PowerShell):", "```powershell",
                          _windows_powershell_command(command, kind), "```"])
        note = method.get("note")
        if isinstance(note, str) and note:
            lines.append(f"Lưu ý: {note}")

    post_start = readiness.get("post_start_commands") if isinstance(readiness, dict) else []
    if isinstance(post_start, list) and post_start:
        lines.extend(["", "### Bước sau khi service đã chạy"])
        for item in post_start:
            if not isinstance(item, dict) or not item.get("command"):
                continue
            lines.extend([
                f"{item.get('label') or 'Lệnh chuẩn bị'} (nguồn: `{item.get('source') or 'manifest'}`):",
                "```powershell", str(item["command"]), "```",
            ])

    # PHP paths remain manual unless a known clone folder applies.
    is_php_apache = any(
        isinstance(method, dict) and method.get("kind") == "php_apache"
        for method in methods
    )
    repository_folder = _repository_folder_from_clone_url(clone_url)
    if is_php_apache and repository_folder:
        lines.extend([
            "", "### URL dự kiến nếu dùng XAMPP mặc định",
            f"Chỉ khi project nằm tại `C:\\xampp\\htdocs\\{repository_folder}` và Apache đang chạy, hãy mở:",
            f"- `http://localhost/{repository_folder}/`",
            "Nếu dùng VirtualHost, tên thư mục khác, hoặc entry `public/`, hãy dùng URL thực tế trên trình duyệt thay thế.",
        ])

    requirements = readiness.get("requirements")
    if isinstance(requirements, list) and requirements:
        lines.extend(["", "### Cần tự xác nhận"])
        lines.extend(f"- {item}" for item in requirements if item)
    candidates = readiness.get("runtime_candidates")
    if isinstance(candidates, list) and candidates:
        lines.extend([
            "", "### URL dự kiến sau khi chạy",
            "Chỉ mở các URL này sau khi lệnh trên chạy thành công. Chúng được suy ra từ manifest/source; "
            "nếu terminal báo cổng khác thì dùng URL thực tế ở terminal.",
        ])
        lines.extend(f"- `{item.get('url')}` — {item.get('source', 'source tĩnh')}"
                     for item in candidates if isinstance(item, dict) and item.get("url"))
    lines.extend([
        "",
        "Chỉ nhập Target sau khi app chạy. DAST sẽ preflight lại từ ZAP; URL suy ra từ source không phải bằng chứng app đang hoạt động.",
    ])
    return "\n".join(lines)
