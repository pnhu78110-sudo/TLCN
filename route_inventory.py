"""Conservative route *candidates*, never execute project code or send requests."""
import ast
import os
import re
from urllib.parse import urlsplit, urlunsplit

METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_EXCLUDE = {"node_modules", ".git", ".venv", "venv", "dist", "build", "coverage"}
_JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx")
_SOURCE_SUFFIXES = _JS_SUFFIXES + (".py",)
_LOGIN_PATH = re.compile(r"(?:^|/)(?:login|log-in|signin|sign-in)(?:/|$)", re.I)
_VERIFY_PATH_RANK = {
    "/app": 0, "/dashboard": 1, "/account": 2, "/profile": 3,
    "/settings": 4, "/me": 5, "/home": 6, "/admin": 7,
}
_AUTH_UNSAFE_PATH = re.compile(r"(?:^|/)(?:login|log-in|signin|sign-in|logout|signout|"
                               r"register|signup|sign-up|reset|forgot|verify)(?:/|$)", re.I)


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

    # App Router: src/app/(group)/login/page.tsx -> /login; route.ts
    # exposes only the explicitly exported methods.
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

    # Pages Router: src/pages/login.tsx -> /login; src/pages/api/x.ts -> /api/x.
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
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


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
        (route for route in static if route.get("method") == "GET" and _LOGIN_PATH.search(route["path"])),
        key=lambda route: (route["path"].count("/"), route["path"])))
    verify = unique_routes(sorted(
        (route for route in static if route.get("method") == "GET" and
         route["path"].rstrip("/") in _VERIFY_PATH_RANK and not _AUTH_UNSAFE_PATH.search(route["path"])),
        key=lambda route: (_VERIFY_PATH_RANK[route["path"].rstrip("/")], route["path"])))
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
    def add(framework, method, path, file, line, note, mount_unknown=False):
        if len(candidates) < max_routes:
            candidates.append({"framework": framework, "method": method.upper(), "path": path,
                               "file": file, "line": line, "note": note, "mount_unknown": mount_unknown})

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
            # Router mounting and JS/TS expressions are deliberately not guessed.
            for match in re.finditer(r"\b(app|router)\.(get|post|put|patch|delete|options|head)\(\s*['\"](/[^'\"]*)['\"]", text, re.I):
                add("Express", match.group(2), match.group(3), file, text.count("\n", 0, match.start()) + 1,
                    "Route tĩnh; prefix/router mount và framework cần xác minh.", True)
        elif file.endswith(".py"):
            try: tree = ast.parse(text)
            except (SyntaxError, ValueError): continue
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)): continue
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
                            "Decorator tĩnh; blueprint prefix và framework cần xác minh.", True)
            # Django path() declarations describe a URL, not the accepted HTTP
            # method. Only inspect literal entries in urlpatterns; do not run
            # imports, expand include() or guess a parent URL prefix.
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
