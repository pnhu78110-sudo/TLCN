"""Bounded, local-only web architecture classification for DAST guidance.

The classifier reads manifest metadata and file paths, never executes project
code and never uploads a repository.  Its result is an aid for selecting a
crawler, not proof of how a deployed application behaves.
"""
import json
import os
import re


_EXCLUDE = {"node_modules", ".git", ".venv", "venv", "dist", "build", "coverage"}
_MANIFEST_NAMES = {"package.json", "requirements.txt", "pyproject.toml", "pipfile", "composer.json"}
_COMPOSE_FILE = re.compile(
    r"^(?:(?:docker-)?compose)(?:[._-][a-z0-9][a-z0-9._-]*)?\.ya?ml$", re.I,
)
_NON_HTTP_PORTS = {
    # Exclude database, cache, and broker ports from DAST candidates.
    1433, 1521, 2181, 3306, 4222, 5432, 5672, 6379, 9042, 9092, 11211,
    27017,
}
_NON_HTTP_SERVICE_MARKERS = {
    "postgres", "postgis", "mysql", "mariadb", "mongo", "redis",
    "memcached", "cassandra", "influxdb", "neo4j", "rabbitmq", "kafka",
    "zookeeper", "nats", "database", "db", "cache", "broker",
}
_LABELS = {
    "traditional_mpa": "Web truyền thống / MPA",
    "spa": "Web SPA",
    "full_stack_hybrid": "Web full-stack / hybrid",
    "spa_separate_backend": "SPA + backend tách rời",
    "api_service_or_unknown": "Dịch vụ API hoặc web chưa đủ dấu hiệu",
    "unknown": "Chưa xác định kiến trúc web",
}


def _read_text(path, max_bytes=None):
    try:
        if max_bytes is not None and os.path.getsize(path) > max_bytes:
            return None
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeError):
        return None


def _is_compose_file(name):
    """Recognise Compose development/production filename variants."""
    return bool(_COMPOSE_FILE.fullmatch(os.path.basename(name)))


def _compose_priority(name):
    """Prefer a development/local Compose file when variants are present."""
    lower = os.path.basename(name).casefold()
    if re.search(r"(?:^|[._-])(dev|development)(?:[._-]|\.)", lower):
        return 0, lower
    if re.search(r"(?:^|[._-])local(?:[._-]|\.)", lower):
        return 1, lower
    if lower in {"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"}:
        return 2, lower
    if re.search(r"(?:^|[._-])(prod|production)(?:[._-]|\.)", lower):
        return 9, lower
    return 4, lower


def _package_dependencies(raw):
    try:
        package = json.loads(raw)
    except (TypeError, ValueError):
        return set()
    if not isinstance(package, dict):
        return set()
    dependencies = set()
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        values = package.get(key)
        if isinstance(values, dict):
            dependencies.update(str(name).lower() for name in values)
    return dependencies


def _python_dependencies(name, raw):
    if name == "requirements.txt":
        return {match.group(1).lower() for match in re.finditer(
                r"(?m)^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:[<>=!~].*)?$", raw)}
    # Use bounded TOML hints only.
    return {item.lower() for item in re.findall(
        r"\b(django|flask|fastapi|starlette|uvicorn)\b", raw, re.I)}


def _port_candidates_from_command(command):
    """Return likely local development ports from a package script.

    This is deliberately advisory only: a script or Compose file cannot prove
    which process is running now. It saves users from having to rediscover the
    usual URL while keeping the final target/authorization decision explicit.
    """
    if not isinstance(command, str):
        return []
    ports = []
    for match in re.finditer(r"(?:--port|-p|runserver)\s*(?:=\s*)?(\d{2,5})\b", command):
        ports.append(int(match.group(1)))
    lower = command.lower()
    if not ports:
        if "vite" in lower:
            ports.append(5173)
        elif "next" in lower or "nuxt" in lower or "nest start" in lower:
            ports.append(3000)
        elif "ng serve" in lower:
            ports.append(4200)
        elif "flask run" in lower:
            ports.append(5000)
        elif "uvicorn" in lower or "runserver" in lower:
            ports.append(8000)
    return [port for port in ports if 1 <= port <= 65535 and port not in _NON_HTTP_PORTS]


def _command_uses_framework_default(command):
    """Whether a command produced only a framework's guessed default port."""
    if not isinstance(command, str):
        return False
    return not bool(re.search(r"(?:--port|-p|runserver)\s*(?:=\s*)?(\d{2,5})\b", command))


def _compose_service_blocks(raw):
    """Return shallow Compose service blocks without evaluating YAML.

    This bounded, data-only inspection is sufficient to avoid offering a
    database port as a web target. It does not interpolate or execute Compose.
    """
    if not isinstance(raw, str):
        return []
    blocks, service_name, lines = [], None, []
    in_services = False
    for line in raw.replace("\r\n", "\n").split("\n"):
        if not in_services:
            if re.match(r"^services\s*:\s*(?:#.*)?$", line):
                in_services = True
            continue
        if line and not line[0].isspace() and re.match(r"^[A-Za-z][\w.-]*\s*:", line):
            if service_name is not None:
                blocks.append((service_name, "\n".join(lines)))
            break
        match = re.match(r"^ {2}([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$", line)
        if match:
            if service_name is not None:
                blocks.append((service_name, "\n".join(lines)))
            service_name, lines = match.group(1), []
        elif service_name is not None:
            lines.append(line)
    if service_name is not None:
        blocks.append((service_name, "\n".join(lines)))
    return blocks


def _is_non_http_compose_service(name, block):
    value = f"{name}\n{block}".lower()
    return any(re.search(rf"(?<![a-z0-9]){re.escape(marker)}(?![a-z0-9])", value)
               for marker in _NON_HTTP_SERVICE_MARKERS)


def _port_candidates_from_compose(raw):
    """Read only host-side port mappings from a Compose document.

    A full YAML parser is intentionally unnecessary here. We never interpret
    commands, variables or arbitrary YAML; the small regex accepts only normal
    numeric host:container mappings and long-syntax ``published`` values.
    """
    ports = []
    mapping = re.compile(
        r"(?m)^\s*-\s*['\"]?(?:\d{1,3}(?:\.\d{1,3}){3}:)?(\d{2,5}):\d{2,5}(?:/(?:tcp|udp))?['\"]?\s*(?:#.*)?$"
    )
    published = re.compile(r"(?mi)^\s*published\s*:\s*['\"]?(\d{2,5})['\"]?\s*(?:#.*)?$")
    service_blocks = _compose_service_blocks(raw)
    # Keep safe candidates if Compose parsing is incomplete.
    candidates = service_blocks or [("", raw)]
    for service_name, block in candidates:
        if _is_non_http_compose_service(service_name, block):
            continue
        for match in mapping.finditer(block):
            ports.append(int(match.group(1)))
        for match in published.finditer(block):
            ports.append(int(match.group(1)))
    return [port for port in ports if 1 <= port <= 65535 and port not in _NON_HTTP_PORTS]


def _auth_mode_hint(classification):
    """Return a non-binding auth UI hint based on the detected architecture."""
    if classification in {"spa", "full_stack_hybrid", "spa_separate_backend"}:
        return {
            "mode": "browser",
            "label": "Đăng nhập trình duyệt",
            "reason": "Ứng dụng có dấu hiệu điều hướng/tương tác JavaScript.",
        }
    if classification == "traditional_mpa":
        return {
            "mode": "form",
            "label": "Form POST",
            "reason": "Ứng dụng có dấu hiệu server-rendered form/session.",
        }
    return None


def analyze_web_architecture(root, routes=None, max_files=None):
    """Classify a repository from evidence that is stable across deployments.

    ``routes`` is optional metadata produced by ``collect_route_candidates``.
    Returning ``unknown`` is intentional when the evidence is weak.
    """
    root = os.fspath(root)
    files_seen, truncated = 0, False
    node_dependencies, python_dependencies = set(), set()
    file_paths, evidence = set(), []
    # Keep only relative filenames as static OpenAPI/Swagger evidence.  This
    # is a hint for a bounded runtime probe, never a claim that the document
    # is enabled in the deployed application.
    openapi_spec_files = []
    runtime_hints, runtime_candidates, compose_port_hints = [], [], []
    candidate_keys = set()

    def add_evidence(value):
        if value not in evidence and len(evidence) < 8:
            evidence.append(value)

    def add_runtime_candidate(port, source, *, source_kind="script", inferred_default=False):
        if (not isinstance(port, int) or not 1 <= port <= 65535
                or port in _NON_HTTP_PORTS):
            return
        runtime_hints.append({
            "port": port,
            "source": source,
            "source_kind": source_kind,
            "inferred_default": inferred_default,
        })

    for directory, names, files in os.walk(root, followlinks=False):
        names[:] = sorted(name for name in names
                           if name not in _EXCLUDE and not os.path.islink(os.path.join(directory, name)))
        relative_dir = os.path.relpath(directory, root).replace("\\", "/")
        for name in sorted(files):
            path = os.path.join(directory, name)
            if os.path.islink(path):
                continue
            files_seen += 1
            if max_files is not None and files_seen > max_files:
                truncated = True
                break
            relative = (name if relative_dir == "." else relative_dir + "/" + name)
            lower = relative.lower()
            if re.search(r"(?:^|/)(?:openapi|swagger)(?:[-_.][a-z0-9_.-]+)?\.(?:json|ya?ml)$", lower):
                if len(openapi_spec_files) < 4:
                    openapi_spec_files.append(relative)
            if name.lower() in _MANIFEST_NAMES:
                raw = _read_text(path)
                if raw is not None:
                    if name.lower() == "package.json":
                        node_dependencies.update(_package_dependencies(raw))
                        try:
                            scripts = json.loads(raw).get("scripts", {})
                        except (TypeError, ValueError):
                            scripts = {}
                        if isinstance(scripts, dict):
                            for script_name, command in scripts.items():
                                for port in _port_candidates_from_command(command):
                                    add_runtime_candidate(
                                        port, f"{relative} · script {script_name}",
                                        inferred_default=_command_uses_framework_default(command),
                                    )
                    elif name.lower() in {"requirements.txt", "pyproject.toml", "pipfile"}:
                        python_dependencies.update(_python_dependencies(name.lower(), raw))
            if _is_compose_file(name):
                raw = _read_text(path)
                if raw is not None:
                    compose_port_hints.append((relative, _port_candidates_from_compose(raw)))
            elif name.lower() == "manage.py":
                # Django defaults to port 8000.
                add_runtime_candidate(8000, f"{relative} · Django development default", inferred_default=True)
            if name in {"next.config.js", "next.config.mjs", "next.config.ts", "vite.config.js", "vite.config.ts",
                        "angular.json", "svelte.config.js", "nuxt.config.ts", "nuxt.config.js", "manage.py", "artisan"}:
                file_paths.add(name.lower())
            if "/templates/" in "/" + lower or lower.startswith("templates/"):
                file_paths.add("templates")
            if re.search(r"(?:^|/)(?:src/)?app(?:/|$)", lower):
                file_paths.add("app_router_directory")
            if re.search(r"(?:^|/)(?:src/)?pages(?:/|$)", lower):
                file_paths.add("pages_router_directory")
        if truncated:
            break

    # A repository may provide both development and production Compose files.
    # Only surface the development/local mapping for DAST preparation.
    if compose_port_hints:
        compose_relative, compose_ports = min(compose_port_hints, key=lambda item: _compose_priority(item[0]))
        for port in compose_ports:
            add_runtime_candidate(port, f"{compose_relative} · port Docker Compose", source_kind="compose")

    # Compose ports override framework defaults.
    has_compose_runtime = any(item["source_kind"] == "compose" for item in runtime_hints)
    ordered_runtime_hints = sorted(
        runtime_hints, key=lambda item: 0 if item["source_kind"] == "compose" else 1,
    )
    for item in ordered_runtime_hints:
        if item["inferred_default"] and has_compose_runtime:
            continue
        url = f"http://localhost:{item['port']}"
        if url in candidate_keys or len(runtime_candidates) >= 8:
            continue
        candidate_keys.add(url)
        runtime_candidates.append({"url": url, "source": item["source"]})

    route_items = routes.get("items", []) if isinstance(routes, dict) else []
    route_frameworks = {str(item.get("framework", "")) for item in route_items
                        if isinstance(item, dict)}
    next_present = "next" in node_dependencies or "next.config.js" in file_paths or "next.config.mjs" in file_paths
    nuxt_present = "nuxt" in node_dependencies or "nuxt.config.ts" in file_paths or "nuxt.config.js" in file_paths
    sveltekit_present = "@sveltejs/kit" in node_dependencies or "svelte.config.js" in file_paths
    spa_packages = {"react", "react-dom", "vue", "@angular/core", "svelte"}
    spa_present = bool(node_dependencies & spa_packages) or "vite.config.js" in file_paths or "vite.config.ts" in file_paths or "angular.json" in file_paths
    django_present = "django" in python_dependencies or "manage.py" in file_paths or any("Django" in item for item in route_frameworks)
    flask_present = "flask" in python_dependencies or any("Flask" in item for item in route_frameworks)
    fastapi_present = bool(python_dependencies & {"fastapi", "starlette"})
    node_backend_present = bool(node_dependencies & {"@nestjs/core", "express", "koa", "fastify"}) or any(
        item in route_frameworks for item in {"NestJS", "Express"})
    server_template_present = "templates" in file_paths
    openapi_dependencies = {
        "@nestjs/swagger", "swagger-ui-express", "swagger-jsdoc", "express-openapi",
        "tsoa", "drf-spectacular", "drf-yasg", "flask-openapi3", "flask-smorest",
    }
    openapi_dependency_present = bool((node_dependencies | python_dependencies) & openapi_dependencies)

    if next_present or nuxt_present or sveltekit_present:
        classification, confidence = "full_stack_hybrid", "high"
        if next_present:
            add_evidence("Phát hiện Next.js trong package/config")
        elif nuxt_present:
            add_evidence("Phát hiện Nuxt trong package/config")
        else:
            add_evidence("Phát hiện SvelteKit trong package/config")
        if "app_router_directory" in file_paths or "pages_router_directory" in file_paths:
            add_evidence("Có thư mục route theo file-system")
    elif spa_present and (django_present or flask_present or fastapi_present or node_backend_present):
        classification, confidence = "spa_separate_backend", "high"
        add_evidence("Có framework frontend render JavaScript")
        add_evidence("Có framework backend/API trong cùng repository")
    elif django_present or (flask_present and server_template_present) or "artisan" in file_paths:
        classification, confidence = "traditional_mpa", "high" if django_present or "artisan" in file_paths else "medium"
        add_evidence("Phát hiện framework server-rendered/template")
        if server_template_present:
            add_evidence("Có thư mục templates")
    elif spa_present:
        classification, confidence = "spa", "medium"
        add_evidence("Phát hiện framework frontend render JavaScript")
        if "vite.config.js" in file_paths or "vite.config.ts" in file_paths:
            confidence = "high"
            add_evidence("Có cấu hình Vite")
    elif fastapi_present or node_backend_present or flask_present:
        classification, confidence = "api_service_or_unknown", "medium"
        add_evidence("Phát hiện framework backend/API nhưng chưa đủ dấu hiệu giao diện web")
    else:
        classification, confidence = "unknown", "low"
        add_evidence("Không tìm thấy manifest/cấu trúc đủ mạnh để phân loại")

    client_spider_hint = classification in {"spa", "full_stack_hybrid", "spa_separate_backend"}
    openapi_probe_reasons = []
    if openapi_spec_files:
        openapi_probe_reasons.append("Có tệp đặc tả OpenAPI/Swagger trong repository")
    if fastapi_present:
        # FastAPI publishes /openapi.json by default unless the application
        # explicitly disables it, therefore a bounded probe is worthwhile.
        openapi_probe_reasons.append("Phát hiện FastAPI có đặc tả OpenAPI mặc định")
    if openapi_dependency_present:
        openapi_probe_reasons.append("Phát hiện thư viện tạo tài liệu OpenAPI/Swagger")
    for reason in openapi_probe_reasons:
        add_evidence(reason)
    return {
        "version": 1,
        "classification": classification,
        "label": _LABELS[classification],
        "confidence": confidence,
        "client_spider_hint": client_spider_hint,
        "openapi_probe_hint": bool(openapi_probe_reasons),
        "openapi_probe_reasons": openapi_probe_reasons,
        "possible_separate_backend": classification == "spa_separate_backend",
        "runtime_candidates": runtime_candidates,
        "auth_mode_hint": _auth_mode_hint(classification),
        "evidence": evidence,
        "files_examined": files_seen if not truncated else max_files,
        "truncated": truncated,
        "notice": ("Phân loại tự động dựa trên manifest và đường dẫn tĩnh trong repository; "
                   "không chạy code và không khẳng định cấu hình triển khai thực tế."),
    }
