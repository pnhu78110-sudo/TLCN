"""Conservative route *candidates*, never execute project code or send requests."""
import ast
import os
import re
from urllib.parse import urlsplit, urlunsplit

METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_EXCLUDE = {"node_modules", ".git", ".venv", "venv", "dist", "build", "coverage", "vendor"}
_JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx")
_SOURCE_SUFFIXES = _JS_SUFFIXES + (".py", ".php", ".java", ".cs", ".rb", ".go")
_LOGIN_PATH = re.compile(r"(?:^|/)[^/]*(?:login|log-in|signin|sign-in)[^/]*(?:/|$)", re.I)
_VERIFY_PATH_RANK = {
    "/app": 0, "/dashboard": 1, "/account": 2, "/profile": 3,
    "/settings": 4, "/me": 5, "/home": 6, "/admin": 7,
}
_AUTH_UNSAFE_PATH = re.compile(r"(?:^|/)(?:login|log-in|signin|sign-in|logout|signout|"
                               r"register|signup|sign-up|reset|forgot|verify)(?:/|$)", re.I)


def _verify_path_rank(path):
    """Rank common, static post-login endpoints; runtime preflight proves access."""
    clean = path.rstrip("/").lower()
    if clean in _VERIFY_PATH_RANK:
        return _VERIFY_PATH_RANK[clean]
    segments = [segment for segment in clean.split("/") if segment]
    if not segments:
        return None
    last = segments[-1]
    if "." in last:
        stem, extension = last.rsplit(".", 1)
        if extension in {"php", "aspx", "jsp", "html", "htm"}:
            last = stem
    ranks = {"me": 0, "dashboard": 1, "account": 2, "profile": 3,
             "settings": 4, "home": 5, "whoami": 6}
    return ranks.get(last)


def _join(*parts):
    return "/" + "/".join(p.strip("/") for p in parts if p and p.strip("/"))


def _next_dynamic_segment(segment):
    """Represent a Next.js file-system dynamic segment without inventing a value."""
    optional_catch_all = re.fullmatch(r"\[\[\.\.\.([^\]/]+)\]\]", segment)
    catch_all = re.fullmatch(r"\[\.\.\.([^\]/]+)\]", segment)
    plain = re.fullmatch(r"\[([^\]/]+)\]", segment)
    if optional_catch_all:
        return "{" + optional_catch_all.group(1) + "...}"
    if catch_all:
        return "{..." + catch_all.group(1) + "}"
    if plain:
        return "{" + plain.group(1) + "}"
    return segment


def _next_path(parts):
    """Return a conservative URL path for a Next file-system route.

    Route groups do not appear in a Next.js URL. Parallel and intercepted
    routes are intentionally skipped because their public URL depends on the
    parent layout/navigation and cannot be derived safely from one filename.
    """
    output = []
    for part in parts:
        if part.startswith("@") or part.startswith("_") or part.startswith("."):
            return None
        if part.startswith("(") and part.endswith(")"):
            if part.startswith("(."):
                return None
            continue
        output.append(_next_dynamic_segment(part))
    return _join(*output)


def _next_route_entries(relative, text):
    """Extract static Next.js App Router/Pages Router candidates from a file.

    This reads filenames and explicit exported HTTP handlers only. It does not
    execute JavaScript, infer middleware rewrites, or claim that a route is
    authenticated.
    """
    parts = relative.replace("\\", "/").split("/")
    if not parts or not relative.endswith(_JS_SUFFIXES):
        return []
    stem = parts[-1].rsplit(".", 1)[0]
    entries = []

    # App Router routes expose explicit methods only.
    if "app" in parts:
        app_index = parts.index("app")
        if stem in {"page", "route"}:
            path = _next_path(parts[app_index + 1:-1])
            if path is not None:
                if stem == "page":
                    entries.append(("GET", path, "Next.js App Router file-system page"))
                else:
                    methods = [match.group(1).upper() for match in re.finditer(
                        r"\bexport\s+(?:async\s+)?(?:function|const)\s+"
                        r"(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b", text)]
                    for method in dict.fromkeys(methods):
                        entries.append((method, path, "Next.js App Router route handler"))
                    if not methods:
                        entries.append(("UNKNOWN", path,
                                        "Next.js App Router handler; method is not a literal export"))
        return entries

    # Pages Router maps files to paths.
    if "pages" in parts and stem not in {"_app", "_document", "_error"}:
        pages_index = parts.index("pages")
        path_parts = parts[pages_index + 1:-1] + ([] if stem == "index" else [stem])
        path = _next_path(path_parts)
        if path is not None:
            entries.append(("GET", path, "Next.js Pages Router file-system page/API candidate"))
    return entries


def _catalog_url(target, path):
    """Build a display-only root-relative suggestion from a target URL."""
    try:
        parsed = urlsplit(target or "")
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None
    base_path = parsed.path.rstrip("/")
    # A target may be hosted under /Project-Taaza rather than the origin root.
    # Source routes are project-relative, unless they already include that base.
    if base_path and path != base_path and not path.startswith(base_path + "/"):
        path = _join(base_path, path)
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _django_module_name(relative):
    """Return the import-like name for a literal Django ``urls.py`` file."""
    if not relative.endswith(".py"):
        return None
    return relative[:-3].replace("\\", ".").replace("/", ".")


def _django_view_name(value):
    """Read a literal ``SomeView.as_view()`` or function name without evaluation."""
    if isinstance(value, ast.Name):
        return value.id
    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and
            value.func.attr == "as_view" and isinstance(value.func.value, ast.Name)):
        return value.func.value.id
    return None


def _django_route_entries(sources):
    """Expand conservative literal Django URLConf entries.

    Django commonly spreads URLs over ``include()`` modules.  The generic
    collector deliberately leaves such paths uncertain; this small resolver
    only joins literal ``path()`` declarations and never imports the project.
    It also records views visibly protected by Django's common auth primitives
    so they can be *candidates* for an authentication verification URL.
    """
    protected_views = set()
    urlconfs = {}
    parsed_sources = []
    for relative, text in sources:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        parsed_sources.append((relative, tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                bases = [base.id for base in node.bases if isinstance(base, ast.Name)]
                if "LoginRequiredMixin" in bases:
                    protected_views.add(node.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any((isinstance(item, ast.Name) and item.id == "login_required") or
                       (isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and
                        item.func.id == "login_required") for item in node.decorator_list):
                    protected_views.add(node.name)
    # Resolve URLs in a second pass: views.py can sort after urls.py, but its
    # LoginRequiredMixin marker must still be available to the URL declaration.
    for relative, tree in parsed_sources:
        if not relative.endswith("urls.py"):
            continue
        module = _django_module_name(relative)
        if not module:
            continue
        entries = []
        for node in ast.walk(tree):
            value = None
            if (isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and
                    target.id == "urlpatterns" for target in node.targets)):
                value = node.value
            elif (isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and
                  node.target.id == "urlpatterns"):
                value = node.value
            if not isinstance(value, (ast.List, ast.Tuple)):
                continue
            for item in value.elts:
                if (not isinstance(item, ast.Call) or not isinstance(item.func, ast.Name) or
                        item.func.id != "path" or len(item.args) < 2):
                    continue
                route, view = item.args[:2]
                if not isinstance(route, ast.Constant) or not isinstance(route.value, str):
                    continue
                prefix = route.value
                if (isinstance(view, ast.Call) and isinstance(view.func, ast.Name) and
                        view.func.id == "include" and view.args and
                        isinstance(view.args[0], ast.Constant) and isinstance(view.args[0].value, str)):
                    entries.append(("include", prefix, view.args[0].value, item.lineno, None))
                else:
                    name = _django_view_name(view)
                    entries.append(("route", prefix, name, item.lineno,
                                    bool(name and name in protected_views)))
        if entries:
            urlconfs[module] = {"file": relative, "entries": entries}

    included = {target for data in urlconfs.values() for kind, _prefix, target, _line, _auth
                in data["entries"] if kind == "include" and target in urlconfs}
    roots = sorted(set(urlconfs) - included) or sorted(urlconfs)
    results, emitted = [], set()

    def emit(path, file, line, note, auth_required=False):
        has_trailing_slash = str(path).endswith("/")
        path = _join(path)
        if has_trailing_slash and path != "/":
            path += "/"
        key = (path, file, line)
        if key in emitted:
            return
        emitted.add(key)
        results.append({"framework": "Django", "method": "GET", "path": path,
                        "file": file, "line": line, "note": note,
                        "auth_required": auth_required, "mount_unknown": False})

    def visit(module, prefix, ancestors):
        if module in ancestors or module not in urlconfs:
            return
        data = urlconfs[module]
        for kind, path, target, line, auth_required in data["entries"]:
            joined = _join(prefix, path)
            if path.endswith("/") and joined != "/":
                joined += "/"
            if kind == "route":
                # Do not turn a generic Django path() into a claimed GET route:
                # Django views may allow any method. Only auth-decorated views
                # are needed here as candidates for the verification request.
                if auth_required:
                    emit(joined, data["file"], line,
                         "Literal Django path() whose view uses LoginRequiredMixin/login_required.", True)
            elif target in urlconfs:
                visit(target, joined, ancestors | {module})
            elif target in {"allauth.urls", "django.contrib.auth.urls"}:
                # These packages publish a stable login suffix; the include
                # itself is source evidence, not a request-derived guess.
                emit(joined.rstrip("/") + "/login/", data["file"], line,
                     "Login route supplied by a literal Django authentication URLConf include().")

    for root in roots:
        visit(root, "", set())
    return results


def _common_framework_route_entries(sources):
    """Read literal route strings from common server frameworks without execution."""
    entries = []

    def add(framework, method, path, file, line, note, auth_required=False, uncertain=False):
        if not path or not path.startswith("/") or re.search(r"[{}<>:*]", path):
            return
        entries.append({"framework": framework, "method": method.upper(), "path": path,
                        "file": file, "line": line, "note": note,
                        "auth_required": auth_required, "mount_unknown": uncertain})

    for relative, text in sources:
        lower = relative.lower()
        if lower.endswith(".php"):
            found_declaration = False
            for match in re.finditer(r"\bRoute::(get|post|put|patch|delete)\s*\(\s*['\"](/[^'\"]*)", text, re.I):
                found_declaration = True
                add("Laravel", match.group(1), match.group(2), relative,
                    text.count("\n", 0, match.start()) + 1,
                    "Literal Laravel route declaration.")
            for match in re.finditer(r"#\[Route\s*\(\s*['\"](/[^'\"]*)['\"]([^\)]*)\)\]", text, re.I):
                found_declaration = True
                methods = re.search(r"methods\s*:\s*\[\s*['\"](GET|POST|PUT|PATCH|DELETE)", match.group(2), re.I)
                add("Symfony", methods.group(1) if methods else "UNKNOWN", match.group(1), relative,
                    text.count("\n", 0, match.start()) + 1,
                    "Literal Symfony Route attribute.")
            if not found_declaration:
                # Plain PHP/XAMPP often exposes the file path directly. This is
                # still only a candidate; preflight must prove it is reachable.
                path = "/" + relative.replace("\\", "/")
                if path.endswith("/index.php"):
                    path = path[:-9] or "/"
                elif path == "/index.php":
                    path = "/"
                add("PHP file", "GET", path, relative, 1,
                    "Project-relative PHP file candidate; document root must be confirmed.", uncertain=True)
        elif lower.endswith(".java"):
            class_prefix = ""
            prefix_match = re.search(r"@RequestMapping\s*\(\s*(?:value|path)?\s*=?\s*['\"]([^'\"]*)", text)
            if prefix_match:
                class_prefix = prefix_match.group(1)
            protected = bool(re.search(r"@(?:PreAuthorize|Secured|RolesAllowed)\b", text))
            pattern = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*"
                                 r"(?:\(\s*(?:(?:value|path)\s*=\s*)?['\"]([^'\"]*)['\"])?", re.I)
            for match in pattern.finditer(text):
                kind, path = match.group(1).lower(), match.group(2) or ""
                method = "UNKNOWN" if kind == "request" else kind.upper()
                add("Spring", method, _join(class_prefix, path), relative,
                    text.count("\n", 0, match.start()) + 1,
                    "Literal Spring mapping; class prefix is best-effort.", protected)
        elif lower.endswith(".cs"):
            controller = re.search(r"class\s+(\w+)Controller\b", text)
            controller_name = controller.group(1).lower() if controller else ""
            route_match = re.search(r"\[Route\s*\(\s*['\"]([^'\"]*)", text)
            prefix = route_match.group(1).replace("[controller]", controller_name) if route_match else ""
            protected = "[Authorize" in text
            for match in re.finditer(r"\[Http(Get|Post|Put|Patch|Delete)(?:\s*\(\s*['\"]([^'\"]*)['\"]\s*\))?\]", text, re.I):
                add("ASP.NET", match.group(1), _join(prefix, match.group(2) or ""), relative,
                    text.count("\n", 0, match.start()) + 1,
                    "Literal ASP.NET controller route; attribute scope is best-effort.", protected)
        elif lower.endswith(".rb"):
            for match in re.finditer(r"\b(get|post|put|patch|delete)\s+['\"](/?[^'\"\s]+)", text, re.I):
                add("Rails", match.group(1), _join(match.group(2)), relative,
                    text.count("\n", 0, match.start()) + 1,
                    "Literal Rails route declaration.")
        elif lower.endswith(".go"):
            for match in re.finditer(r"\.(GET|POST|PUT|PATCH|DELETE)\s*\(\s*['\"](/[^'\"]*)", text):
                add("Go", match.group(1), match.group(2), relative,
                    text.count("\n", 0, match.start()) + 1,
                    "Literal Go router route; group prefix may be outside this expression.", uncertain=True)
    return entries


def suggest_auth_urls(target, catalog):
    """Suggest stable login and post-login URLs from stored route metadata.

    Suggestions are *not* authentication conclusions. In particular, a route
    called ``/dashboard`` may be public in a particular application. The
    caller must still verify anonymous 401/403-or-redirect then authenticated
    200 before an authorized scan starts.
    """
    items = catalog.get("items", []) if isinstance(catalog, dict) else []
    if not isinstance(items, list):
        items = []
    static = []
    for route in items:
        if not isinstance(route, dict):
            continue
        path = route.get("path")
        if (not isinstance(path, str) or not path.startswith("/") or
                re.search(r"[{}<>:*]", path)):
            continue
        static.append(route)

    def unique_routes(routes):
        result, seen = [], set()
        for route in routes:
            path = route["path"]
            if path in seen or not _catalog_url(target, path):
                continue
            seen.add(path)
            result.append({"path": path, "url": _catalog_url(target, path),
                           "file": route.get("file"), "framework": route.get("framework")})
        return result[:5]

    login = unique_routes(sorted(
        (route for route in static if route.get("method") in {"GET", "POST", "PUT", "UNKNOWN"}
         and _LOGIN_PATH.search(route["path"])),
        key=lambda route: (0 if route.get("method") == "GET" else 1,
                           route["path"].count("/"), route["path"])))
    protected = [route for route in static if route.get("method") == "GET" and
                 route.get("auth_required") and not _AUTH_UNSAFE_PATH.search(route["path"])]
    named = [route for route in static if route.get("method") == "GET" and
             _verify_path_rank(route["path"]) is not None and
             not _AUTH_UNSAFE_PATH.search(route["path"])]
    # A route visibly protected in source is a stronger candidate than a public
    # route merely named /dashboard. Preflight still proves it at runtime.
    verify = unique_routes(sorted(protected + named,
                                  key=lambda route: (not route.get("auth_required"),
                                                     (_verify_path_rank(route["path"])
                                                      if _verify_path_rank(route["path"]) is not None else 99),
                                                     route["path"])))
    return {
        "login": login,
        "verify": verify,
        "default_login_url": login[0]["url"] if login else None,
        "default_verify_url": verify[0]["url"] if verify else None,
        "has_code_routes": bool(items),
        "notice": ("Gợi ý được suy ra từ route tĩnh trong mã nguồn đã quét; không dùng "
                   "request nội bộ, query tạm thời hay dữ liệu đăng nhập."),
    }


def collect_route_candidates(root, max_files=5000, max_routes=2000, max_bytes=16 * 1024 * 1024):
    sources, prefixes, seen, truncated = [], set(), 0, False
    bytes_read = 0
    for directory, names, files in os.walk(root, followlinks=False):
        names[:] = sorted(n for n in names if n not in _EXCLUDE and not os.path.islink(os.path.join(directory, n)))
        for name in sorted(files):
            if not name.endswith(_SOURCE_SUFFIXES) or name.endswith((".d.ts", ".min.js")):
                continue
            path = os.path.join(directory, name)
            if os.path.islink(path): continue
            seen += 1
            if seen > max_files:
                truncated = True
                break
            try:
                size = os.path.getsize(path)
                if size > 1024 * 1024: continue
                if bytes_read + size > max_bytes:
                    truncated = True
                    break
                with open(path, encoding="utf-8") as stream: text = stream.read()
                bytes_read += size
            except (OSError, UnicodeError):
                continue
            relative = os.path.relpath(path, root).replace("\\", "/")
            sources.append((relative, text))
            if name.endswith(_JS_SUFFIXES):
                prefixes.update(re.findall(r"\.setGlobalPrefix\(\s*['\"]([^'\"]+)['\"]\s*\)", text))
        if truncated: break
    prefix = next(iter(prefixes)) if len(prefixes) == 1 else None
    candidates = []
    def add(framework, method, path, file, line, note, mount_unknown=False, auth_required=False):
        if len(candidates) < max_routes:
            candidates.append({"framework": framework, "method": method.upper(), "path": path,
                               "file": file, "line": line, "note": note, "mount_unknown": mount_unknown,
                               "auth_required": auth_required})

    for file, text in sources:
        if file.endswith(_JS_SUFFIXES):
            for method, path, note in _next_route_entries(file, text):
                add("Next.js", method, path, file, 1, note)
            controllers = list(re.finditer(r"@Controller\(\s*(?:['\"]([^'\"]*)['\"]\s*)?\)", text))
            if len(controllers) == 1:
                controller = controllers[0].group(1) or ""
                for match in re.finditer(r"@(Get|Post|Put|Patch|Delete|Options|Head)\(\s*(?:['\"]([^'\"]*)['\"]\s*)?\)", text[controllers[0].end():]):
                    pos = controllers[0].end() + match.start()
                    add("NestJS", match.group(1), _join(prefix or "", controller, match.group(2) or ""), file,
                        text.count("\n", 0, pos) + 1,
                        "Prefix phát hiện từ code; cần đối chiếu cấu hình triển khai." if prefix is not None else "Chưa xác định prefix chung; đường dẫn có thể thiếu prefix.", prefix is None)
            # Do not guess router mounts or JS/TS expressions.
            for match in re.finditer(r"\b(app|router)\.(get|post|put|patch|delete|options|head)\(\s*['\"](/[^'\"]*)['\"]", text, re.I):
                add("Express", match.group(2), match.group(3), file, text.count("\n", 0, match.start()) + 1,
                    "Route tĩnh; prefix/router mount và framework cần xác minh.", True)
        elif file.endswith(".py"):
            try: tree = ast.parse(text)
            except (SyntaxError, ValueError): continue
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)): continue
                auth_required = any(
                    (isinstance(decorator, ast.Name) and decorator.id == "login_required") or
                    (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Name) and
                     decorator.func.id == "login_required")
                    for decorator in node.decorator_list
                )
                for decorator in node.decorator_list:
                    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute) or not decorator.args: continue
                    kind = decorator.func.attr.lower()
                    if kind not in METHODS | {"route"}: continue
                    value = decorator.args[0]
                    if not isinstance(value, ast.Constant) or not isinstance(value.value, str) or not value.value.startswith("/"): continue
                    methods = [kind.upper()] if kind != "route" else ["GET"]
                    for kw in decorator.keywords:
                        if kw.arg == "methods":
                            if isinstance(kw.value, (ast.List, ast.Tuple)) and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in kw.value.elts):
                                methods = [x.value.upper() for x in kw.value.elts if x.value.lower() in METHODS]
                            else: methods = []
                    for method in methods:
                        add("Flask (ứng viên)", method, value.value, file, decorator.lineno,
                            "Decorator tĩnh; blueprint prefix và framework cần xác minh.", True,
                            auth_required)
            # Django declarations provide only literal URL paths.
            if os.path.basename(file) == "urls.py":
                for node in ast.walk(tree):
                    value = None
                    if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "urlpatterns" for target in node.targets):
                        value = node.value
                    elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "urlpatterns":
                        value = node.value
                    if not isinstance(value, (ast.List, ast.Tuple)): continue
                    for item in value.elts:
                        if not isinstance(item, ast.Call) or len(item.args) < 2: continue
                        func = item.func
                        if not (isinstance(func, ast.Name) and func.id == "path"): continue
                        route, view = item.args[:2]
                        if not isinstance(route, ast.Constant) or not isinstance(route.value, str): continue
                        if isinstance(view, ast.Call) and isinstance(view.func, ast.Name) and view.func.id == "include": continue
                        add("Django (ứng viên)", "UNKNOWN", _join(route.value), file, item.lineno,
                            "path() không xác định method; prefix include và view cần xác minh.", True)
    # Resolve literal Django include() trees only after generic route discovery.
    # This improves route suggestions without importing or executing repository code.
    for item in _django_route_entries(sources):
        add(item["framework"], item["method"], item["path"], item["file"], item["line"],
            item["note"], item["mount_unknown"], item["auth_required"])
    for item in _common_framework_route_entries(sources):
        add(item["framework"], item["method"], item["path"], item["file"], item["line"],
            item["note"], item["mount_unknown"], item["auth_required"])
    return {"items": candidates, "files_examined": len(sources), "truncated": truncated or len(candidates) >= max_routes,
            "notice": "Ứng viên ước lượng, không đầy đủ; không thực thi code, không gửi request. Django include/re_path và route động chưa được ghép."}


def compare_routes(catalog, discovery):
    requests = discovery.get("requests") if isinstance(discovery, dict) else None
    if not isinstance(requests, dict) or requests.get("truncated") or not isinstance(requests.get("items"), list):
        return None
    observed = {(str(x.get("method", "")).upper(), urlsplit(x.get("url", "")).path.rstrip("/") or "/")
                for x in requests["items"] if isinstance(x, dict) and isinstance(x.get("url"), str)}
    out = []
    for route in catalog.get("items", []):
        path = route["path"].rstrip("/") or "/"
        # Dynamic parameters and missing prefixes cannot be compared reliably.
        uncertain = bool(re.search(r"[:{}<>*]", path)) or route["method"] == "UNKNOWN"
        prefix_unknown = route.get("mount_unknown", route.get("framework", "").startswith(("Express", "Flask", "Django")) or "Chưa xác định prefix" in route.get("note", ""))
        matched = (route["method"], path) in observed
        status = ("chưa thể đối chiếu" if uncertain else "có request cùng method/path" if matched
                  else "chưa thể đối chiếu (prefix chưa xác định)" if prefix_unknown else "chưa thấy request cùng method/path")
        out.append({**route, "comparison": status})
    return out


def rank_route_guidance(routes, finding_files):
    """Prioritize human review only; do not send or claim active testing."""
    paths = {path.replace("\\", "/") for path in finding_files if isinstance(path, str)}
    ranked = []
    for route in routes:
        item = dict(route)
        item["same_file_as_sast"] = item.get("file") in paths
        item["review_priority"] = (item["same_file_as_sast"] and
                                   item.get("comparison") == "chưa thấy request cùng method/path")
        ranked.append(item)
    return sorted(ranked, key=lambda item: not item["review_priority"])
