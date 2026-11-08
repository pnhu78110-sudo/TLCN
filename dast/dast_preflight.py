"""Bounded, read-only HTTP checks from the same Docker network as ZAP."""
import json
import subprocess
from urllib.parse import urlsplit, urlunsplit

from .dast_config import zap_docker_image


_PROBE = r'''
import json, sys, re, urllib.request, urllib.error, urllib.parse
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
opener = urllib.request.build_opener(NoRedirect())
result = {}
urls = json.load(sys.stdin)
for label, url in urls.items():
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "SentriAI-DAST-preflight"})
        try:
            response = opener.open(request, timeout=8)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            content_type = response.headers.get("Content-Type", "").lower()
            data = response.read(65536)
            item = {"reachable": True, "http_status": response.status,
                    "redirect": 300 <= response.status < 400}
            if label == "auth_check" and item["redirect"] and urls.get("login"):
                dest = urllib.parse.urlsplit(urllib.parse.urljoin(url, response.headers.get("Location", "")))
                login = urllib.parse.urlsplit(urls["login"])
                item["redirect_to_login"] = (dest.scheme.lower(), dest.hostname, dest.port, dest.path.rstrip("/")) == (login.scheme.lower(), login.hostname, login.port, login.path.rstrip("/"))
            if label == "target" and "html" in content_type:
                body = data.decode("utf-8", "replace").lower()
                item["javascript_hint"] = "<script" in body
                item["client_spider_hint"] = (item["javascript_hint"] and
                    (bool(re.search(r"id\s*=\s*[\"'](?:root|app)[\"']", body)) or
                     len(re.findall(r"<a\s", body)) < 2))
                # Flag likely dev-server host restrictions without storing body.
                item["host_origin_restricted"] = (
                    response.status in (400, 403) and
                    (("host" in body and "not allowed" in body) or
                     "disallowedhost" in body or "allowedhosts" in body)
                )
            if label == "openapi":
                try:
                    doc = json.loads(data)
                    item["openapi_json_detected"] = isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc)
                except (ValueError, UnicodeError):
                    item["openapi_json_detected"] = None
            result[label] = item
    except Exception:
        result[label] = {"reachable": False}
print(json.dumps(result))
'''


def probe_docker_urls(urls, timeout=45):
    """Return only status/hints; never store response bodies or credentials."""
    image = zap_docker_image()
    completed = subprocess.run(
        ["docker", "run", "--rm", "-i", "--entrypoint", "python3", image, "-c", _PROBE],
        input=json.dumps(urls), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout,
    )
    if completed.returncode:
        raise RuntimeError("Không chạy được bước kiểm tra kết nối trong Docker/ZAP.")
    try:
        result = json.loads(completed.stdout)
        if not isinstance(result, dict) or set(result) != set(urls):
            raise ValueError("missing preflight results")
        return result
    except (ValueError, TypeError) as error:
        raise RuntimeError("Bước kiểm tra kết nối không trả kết quả hợp lệ.") from error


_OPENAPI_PROBE = r'''
import json, re, sys, urllib.request, urllib.error, urllib.parse
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None
opener = urllib.request.build_opener(NoRedirect())
diagnostic = {}
for url in json.load(sys.stdin):
    try:
        with opener.open(urllib.request.Request(url, headers={"User-Agent":"SentriAI-DAST-preflight"}), timeout=4) as r:
            if r.status != 200: continue
            raw = r.read(2097153)
            if len(raw) > 2097152: continue
            doc = json.loads(raw)
            if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict): continue
            version = doc.get("openapi") or ("2.0" if doc.get("swagger") == "2.0" else None)
            if not isinstance(version, str): continue
            if not (version == "2.0" or re.fullmatch(r"3\.(0|1)\.\d+", version)):
                diagnostic = {"status":"unsupported_version", "version":version[:30]}
                continue
            # Never hand potentially origin-escaping paths to the importer.
            def valid_path(path):
                if not isinstance(path, str): return False
                value = urllib.parse.unquote(path)
                return (value.startswith("/") and not value.startswith("//") and "\\" not in value
                        and "?" not in value and "#" not in value and ".." not in value.split("/"))
            if not all(valid_path(path) for path in doc["paths"]): continue
            doc["paths"] = {path: value for path, value in doc["paths"].items()
                            if not any(part.lower() in {"logout", "log-out", "signout", "sign-out"}
                                       for part in urllib.parse.unquote(path).split("/"))}
            def safe(value):
                if isinstance(value, dict):
                    return all((k != "$ref" or isinstance(v, str) and v.startswith("#/")) and safe(v) for k,v in value.items())
                return all(safe(v) for v in value) if isinstance(value, list) else True
            if not safe(doc): continue
            print(json.dumps({"url":url,"document":doc,"version":version,"status":"candidate"})); break
    except Exception: pass
else: print(json.dumps(diagnostic))
'''


def probe_openapi_spec(target, explicit_url=None):
    """Fetch bounded same-origin JSON only; reject remote/file $refs and redirects."""
    parts = urlsplit(target)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    candidates = [explicit_url] if explicit_url else [origin + path for path in
        ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs")]
    # Avoid probing above a configured path or any additional origin.
    # Import lazily because scan orchestration also uses this bounded probe.
    from scanning.pipeline import _is_dast_url_in_scope
    candidates = [url for url in candidates if url and _is_dast_url_in_scope(url, target)]
    if not candidates:
        return None
    image = zap_docker_image()
    try:
        result = subprocess.run(["docker", "run", "--rm", "-i", "--entrypoint", "python3", image,
                                 "-c", _OPENAPI_PROBE], input=json.dumps(candidates),
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=40)
        data = json.loads(result.stdout) if result.returncode == 0 else {}
        return data if isinstance(data, dict) and (data.get("document") or data.get("status") == "unsupported_version") else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
