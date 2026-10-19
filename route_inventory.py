"""Conservative route *candidates*, never execute project code or send requests."""
import ast
import os
import re
from urllib.parse import urlsplit

METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_EXCLUDE = {"node_modules", ".git", ".venv", "venv", "dist", "build", "coverage"}


def _join(*parts):
    return "/" + "/".join(p.strip("/") for p in parts if p and p.strip("/"))


def collect_route_candidates(root, max_files=5000, max_routes=2000, max_bytes=16 * 1024 * 1024):
    sources, prefixes, seen, truncated = [], set(), 0, False
    bytes_read = 0
    for directory, names, files in os.walk(root, followlinks=False):
        names[:] = sorted(n for n in names if n not in _EXCLUDE and not os.path.islink(os.path.join(directory, n)))
        for name in sorted(files):
            if not name.endswith((".ts", ".js", ".py")) or name.endswith((".d.ts", ".min.js")):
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
            if name.endswith((".ts", ".js")):
                prefixes.update(re.findall(r"\.setGlobalPrefix\(\s*['\"]([^'\"]+)['\"]\s*\)", text))
        if truncated: break
    prefix = next(iter(prefixes)) if len(prefixes) == 1 else None
    candidates = []
    def add(framework, method, path, file, line, note, mount_unknown=False):
        if len(candidates) < max_routes:
            candidates.append({"framework": framework, "method": method.upper(), "path": path,
                               "file": file, "line": line, "note": note, "mount_unknown": mount_unknown})

    for file, text in sources:
        if file.endswith((".ts", ".js")):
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
