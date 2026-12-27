"""Privacy-preserving receipts for ZAP's passive scanner callback."""

import hashlib
import hmac
import json
import os
import re
import secrets
from urllib.parse import urlsplit, urlunsplit


_OBSERVER_SOURCE = r'''
var URI = Java.type("java.net.URI");
var Files = Java.type("java.nio.file.Files");
var Paths = Java.type("java.nio.file.Paths");
var StandardOpenOption = Java.type("java.nio.file.StandardOpenOption");
var StandardCharsets = Java.type("java.nio.charset.StandardCharsets");
var Mac = Java.type("javax.crypto.Mac");
var SecretKeySpec = Java.type("javax.crypto.spec.SecretKeySpec");
var HexFormat = Java.type("java.util.HexFormat");
var JString = Java.type("java.lang.String");
var ConcurrentHashMap = Java.type("java.util.concurrent.ConcurrentHashMap");
var receiptPath = Paths.get("/zap/wrk/passive-receipt.txt");
var observerKey = "__OBSERVER_KEY__";
var exactKey = "__EXACT_KEY__";
var recorded = ConcurrentHashMap.newKeySet();

function scan(helper, msg, src) {
    try {
        var uri = new URI(String(msg.getRequestHeader().getURI()));
        var scheme = String(uri.getScheme() || "").toLowerCase();
        var authority = uri.getRawAuthority();
        if ((scheme !== "http" && scheme !== "https") || authority == null || uri.getRawUserInfo() != null) return;
        var path = String(uri.getRawPath() || "/");
        var canonical = scheme + "://" + String(authority).toLowerCase() + path;
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new JString(observerKey).getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        var digest = HexFormat.of().formatHex(mac.doFinal(new JString(canonical).getBytes(StandardCharsets.UTF_8)));
        if (exactKey) {
            try {
                var query = uri.getRawQuery();
                var value = String(msg.getRequestHeader().getMethod()).toUpperCase() + " " + canonical;
                if (query != null) value += "?" + String(query);
                mac.init(new SecretKeySpec(new JString(exactKey).getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
                var token = HexFormat.of().formatHex(mac.doFinal(new JString(value).getBytes(StandardCharsets.UTF_8)));
                var status = msg.getResponseHeader().getStatusCode();
                var outcome = status >= 200 && status < 300 ? "ok" : "bad";
                if (status == 404 || status == 500) outcome = String(status);
                var row = "v1:" + digest + ":" + token + ":" + outcome;
                if (recorded.add(row)) {
                    Files.write(receiptPath, new JString(row + "\n").getBytes(StandardCharsets.UTF_8),
                                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                }
            } catch (missingDetail) {
                Files.write(receiptPath, new JString("v1:invalid\n").getBytes(StandardCharsets.UTF_8),
                            StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        }
        if (!recorded.add(digest)) return;
        try {
            Files.write(receiptPath, new JString(digest + "\n").getBytes(StandardCharsets.UTF_8),
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (writeError) {
            recorded.remove(digest);
        }
    } catch (error) {
        // A missing receipt is treated as unknown by SentriAI.
    }
}
'''


def _exact_key(salt):
    secret = os.environ.get("SECRETS_ENCRYPTION_KEY") or os.environ.get("FLASK_SECRET_KEY")
    if not secret or not isinstance(salt, str) or not re.fullmatch("[0-9a-f]{64}", salt):
        return ""
    return hmac.new(secret.encode(), ("sentriai:passive:v1:" + salt).encode(), hashlib.sha256).hexdigest()


def _exact_digest(key, method, url):
    from urllib.parse import unquote
    if not key or not isinstance(method, str) or not isinstance(url, str):
        return None
    parts = urlsplit(url)
    if ("#" in url or "@" in parts.netloc or re.search(r"[\x00-\x20]", url)
            or re.search(r"\[redacted\]|[{}]", unquote(url), re.I)):
        return None
    canonical = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", ""))
    if "?" in url:
        canonical += "?" + parts.query
    value = method.upper() + " " + canonical
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()


def har_proof_collector(observer_key):
    salt = hashlib.sha256(observer_key.encode()).hexdigest()
    key = _exact_key(salt)
    successful, failed = set(), set()
    errors, conflicts, missing_csp = {}, set(), set()

    def collect(method, url, status, headers=None):
        digest = _exact_digest(key, method, url)
        if not digest:
            return
        (successful if type(status) is int and 200 <= status < 300 else failed).add(digest)
        # Keep only the presence of the enforcing header. Never retain nonces.
        if not isinstance(headers, list) or not any(
            isinstance(h, dict) and str(h.get("name")).lower() == "content-security-policy"
            and isinstance(h.get("value"), str) and h["value"].strip()
            for h in headers
        ):
            missing_csp.add(digest)
        if type(status) is not int or status not in (404, 500):
            conflicts.add(digest)
            return
        if errors.setdefault(digest, status) != status:
            conflicts.add(digest)

    def proofs():
        return (successful - failed,
                {k: (v, k not in missing_csp) for k, v in errors.items() if k not in conflicts},
                missing_csp)

    return collect, proofs


def exact_passive_matcher(receipt, *, field="ok"):
    """Resolve once per rescan. A missing key or invalid receipt cannot prove a fix."""
    exact = receipt.get("exact_v1") or {}
    key = _exact_key(exact.get("salt"))
    values = exact.get(field)
    accepted = set(values) if key and isinstance(values, list) else set()

    def matches(method, url):
        digest = _exact_digest(key, method, url)
        return digest is not None and digest in accepted

    return matches


def passive_error_matcher(receipt):
    exact = receipt.get("exact_v1") or {}
    key = _exact_key(exact.get("salt"))
    errors = exact.get("errors") or {}
    successful = set(exact.get("ok") or [])

    def match(method, url):
        digest = _exact_digest(key, method, url)
        if not digest or digest in successful:
            return None
        item = errors.get(digest)
        if (isinstance(item, list) and len(item) == 2 and type(item[0]) is int
                and item[0] in (404, 500) and type(item[1]) is bool):
            return tuple(item)
        return None

    return match


def add_passive_observer(plan_path, directory):
    """Add a passive callback which writes only keyed hashes in the temp directory."""
    key = secrets.token_hex(32)
    script_path = os.path.join(directory, "passive-observer.js")
    with open(script_path, "w", encoding="utf-8") as stream:
        salt = hashlib.sha256(key.encode()).hexdigest()
        stream.write(_OBSERVER_SOURCE.replace("__OBSERVER_KEY__", key).replace("__EXACT_KEY__", _exact_key(salt)))
    with open(plan_path, encoding="utf-8") as stream:
        plan = json.load(stream)
    plan["jobs"].insert(0, {"type": "script", "parameters": {
        "action": "add", "type": "passive", "engine": "ECMAScript : Graal.js",
        "name": "SentriAI passive receipt", "source": "/zap/wrk/passive-observer.js",
    }})
    with open(plan_path, "w", encoding="utf-8") as stream:
        json.dump(plan, stream, ensure_ascii=False, indent=2)
    return key


def read_passive_observer(directory, key, discovery, max_bytes=None, *, har_proofs=None):
    """Keep URL indexes and scoped opaque proofs. Never retain the key or raw query."""
    path = os.path.join(directory, "passive-receipt.txt")
    try:
        if not os.path.isfile(path) or (max_bytes is not None and os.path.getsize(path) > max_bytes):
            return None
        if not isinstance(discovery, dict) or not isinstance(discovery.get("urls"), list):
            return None
        wanted = {}
        for index, value in enumerate(discovery["urls"]):
            try:
                parts = urlsplit(value)
                if parts.scheme.lower() not in {"http", "https"} or not parts.netloc or parts.username or parts.password:
                    continue
                canonical = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", ""))
                digest = hmac.new(key.encode("ascii"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
                wanted.setdefault(digest, []).append(index)
            except (ValueError, TypeError):
                continue
        allowed = set(wanted)
        exact, rejected, errors = set(), set(), {}
        invalid = False
        indexes, saw_digest = [], False
        with open(path, encoding="ascii") as stream:
            for line in stream:
                if line.startswith("v1:"):
                    match = re.fullmatch(r"v1:([0-9a-f]{64}):([0-9a-f]{64}):(ok|bad|404|500)", line.strip())
                    if not match:
                        invalid = True
                    elif match[1] in allowed:
                        pair = (match[1], match[2])
                        if match[3] in ("404", "500"):
                            errors.setdefault(pair, set()).add(int(match[3]))
                        else:
                            (exact if match[3] == "ok" else rejected).add(pair)
                    continue
                if not re.fullmatch(r"[0-9a-f]{64}\n?", line):
                    continue
                saw_digest = True
                indexes.extend(wanted.pop(line.strip(), []))
    except (OSError, UnicodeError):
        return None
    if not saw_digest:
        return None
    receipt = {"source": "zap_passive_script_callback", "url_indexes": sorted(indexes)}
    if invalid or exact or rejected or errors or (har_proofs is not None and _exact_key(hashlib.sha256(key.encode()).hexdigest())):
        ok, har_errors, missing = har_proofs if har_proofs is not None and not invalid else (set(), {}, set())
        receipt["exact_v1"] = {
            "salt": hashlib.sha256(key.encode()).hexdigest(),
            "ok": sorted(token for digest, token in exact - rejected - errors.keys()
                         if digest not in wanted and token in ok),
            "errors": {token: list(har_errors[token]) for (digest, token), codes in errors.items()
                       if digest not in wanted and (digest, token) not in exact and (digest, token) not in rejected
                       and token in har_errors and codes == {har_errors[token][0]}},
        }
        receipt["exact_v1"]["csp_missing_2xx"] = sorted(missing.intersection(receipt["exact_v1"]["ok"]))
    return receipt
