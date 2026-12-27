"""Evidence-gated re-scan checks for human finding verification."""

import json
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from sqlalchemy import and_, or_
from models import Finding, ScanRun, ScanToolRun
from dast.finding_presentation import zap_rule_type
from scanning.severity_evidence import scanner_evidence_state
from scanning.code_scope import matching_exclusion, split_scan_paths, test_source_reason


def _repository_path(value):
    if not isinstance(value, str) or not value or '\x00' in value:
        return None
    path = value.replace('\\', '/')
    parts = PurePosixPath(path).parts
    if path.startswith('/') or ':' in path or any(part in {'.', '..'} for part in parts):
        return None
    return '/'.join(parts) if parts else None


def _code_location_evidence(finding, run):
    path = _repository_path(finding.file_path)
    if not path:
        return False
    try:
        coverage = json.loads(run.code_coverage_json or '{}')
    except (TypeError, ValueError):
        return False
    if not isinstance(coverage, dict):
        return False
    if finding.tool == 'osv-scanner':
        summaries = coverage.get('tool_summaries')
        summary = summaries.get('osv-scanner') if isinstance(summaries, dict) else None
        sources = summary.get('checked_sources') if isinstance(summary, dict) else None
        return isinstance(sources, list) and path in {_repository_path(item) for item in sources}
    if finding.tool not in {'bandit', 'semgrep'}:
        return False
    if run.code_scan_include_tests == 0 and test_source_reason(path):
        return False
    includes = split_scan_paths(run.code_scan_include_paths)
    normalized_includes = [_repository_path(item) for item in includes]
    if includes and not any(item.replace('\\', '/').strip('/') in {'.', ''}
                            or (normalized and (path == normalized or path.startswith(normalized + '/')))
                            for item, normalized in zip(includes, normalized_includes)):
        return False
    excludes = coverage.get('excludes')
    if not isinstance(excludes, list):
        excludes = split_scan_paths(run.code_scan_exclude_paths)
    if matching_exclusion(path, excludes):
        return False
    rows = coverage.get('files')
    if not isinstance(rows, list):
        return False
    return any(isinstance(row, dict) and _repository_path(row.get('path')) == path
               and row.get('sast_scope_group', 'eligible') == 'eligible'
               and isinstance(row.get('status'), dict)
               and row['status'].get(finding.tool) == 'tool ghi nhận file' for row in rows)


def _osv_identity(finding):
    try:
        raw = json.loads(finding.raw_output or '{}')
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, dict) or not isinstance(raw.get('package'), dict):
        return None
    package = raw['package']
    name, ecosystem = package.get('name'), package.get('ecosystem')
    if not isinstance(name, str) or not name or not isinstance(ecosystem, str) or not ecosystem:
        return None
    ids = {str(finding.rule_id).upper()} if finding.rule_id else set()
    for group in raw.get('groups') or []:
        if isinstance(group, dict):
            for field in ('ids', 'aliases'):
                values = group.get(field)
                if isinstance(values, list):
                    ids.update(str(value).upper() for value in values if isinstance(value, str) and value)
    for advisory in raw.get('vulnerabilities') or []:
        if isinstance(advisory, dict):
            if isinstance(advisory.get('id'), str):
                ids.add(advisory['id'].upper())
            aliases = advisory.get('aliases')
            if isinstance(aliases, list):
                ids.update(str(value).upper() for value in aliases if isinstance(value, str) and value)
    return (name.lower().replace('_', '-'), ecosystem.lower(), ids)


def same_code_finding(first, second):
    if first.tool != second.tool:
        return False
    if first.tool == 'osv-scanner':
        path = _repository_path(first.file_path)
        if not path or path != _repository_path(second.file_path):
            return False
        a, b = _osv_identity(first), _osv_identity(second)
        if a and b and a[2] and b[2]:
            return a[:2] == b[:2] and bool(a[2].intersection(b[2]))
        return bool(first.fingerprint and first.fingerprint == second.fingerprint)
    if first.fingerprint and first.fingerprint == second.fingerprint:
        return True
    if first.tool in {'bandit', 'semgrep'}:
        from scanning.fingerprints import stored_sast_fingerprint
        identity = stored_sast_fingerprint(first)
        return bool(identity and identity == stored_sast_fingerprint(second))
    return False


def _unambiguous_sast_fingerprint(first, second):
    if not first.fingerprint or not second.fingerprint:
        return False
    if first.fingerprint != second.fingerprint:
        if first.tool != "bandit" or second.tool != first.tool:
            return False
        from scanning.fingerprints import stored_sast_fingerprint

        base = stored_sast_fingerprint(first)
        if not base or base != stored_sast_fingerprint(second):
            return False
        for finding in (first, second):
            if finding.fingerprint not in {base, stored_sast_fingerprint(finding, legacy_bandit=True)}:
                return False
            run = getattr(finding, "scan_run", None)
            if run is None or sum(stored_sast_fingerprint(item) == base for item in run.findings) != 1:
                return False
        return True
    if first.tool not in {'bandit', 'semgrep'}:
        return True
    def has_collision(finding):
        run = getattr(finding, 'scan_run', None)
        if run is None:
            return False
        locations = {(item.file_path, item.line_number) for item in run.findings
                     if item.tool == finding.tool and item.fingerprint == finding.fingerprint}
        return len(locations) > 1
    if not has_collision(first) and not has_collision(second):
        return True
    source = getattr(first, 'scan_run', None)
    target = getattr(second, 'scan_run', None)
    return bool(source and target and source.commit_hash and source.commit_hash == target.commit_hash
                and first.file_path and first.line_number is not None
                and (first.file_path, first.line_number) == (second.file_path, second.line_number))


def _csp_error_status(run):
    """Index unambiguous HTTP errors. Legacy HAR summaries omit query values."""
    from dast.dast_coverage import _discovery_url_key, passive_receipts_by_url
    from dast.passive_receipt import passive_error_matcher
    from dast.saved_evidence_view import receipt_context_matches

    data = json.loads(run.dast_discovery_json or "{}")
    requests = data.get("requests") or {}
    receipt = data.get("passive_receipt") or {}
    context = {"auth_context_key": data.get("auth_context_key")}
    if any(part.get("truncated") or not receipt_context_matches(run, context, part)
           for part in (requests, receipt)):
        return lambda method, url: None
    exact = passive_error_matcher(receipt)
    legacy = "errors" not in (receipt.get("exact_v1") or {})
    urls = passive_receipts_by_url([run], include_active=True)
    statuses = {}
    for item in requests.get("items", []):
        if not isinstance(item, dict) or not receipt_context_matches(run, context, item):
            return lambda method, url: None
        loc = (item.get("method"), item.get("url"))
        codes = item.get("http_statuses")
        statuses[loc] = codes if loc not in statuses else None

    def status(method, url):
        from scanning.pipeline import _active_route_url_key
        if _discovery_url_key(url) not in urls:
            return None
        loc = _active_route_url_key(method, url)
        codes = statuses.get(loc)
        if not isinstance(codes, list) or len(codes) != 1 or type(codes[0]) is not int or codes[0] not in (404, 500):
            return None
        if legacy:
            # Never use a masked path or a query-less aggregate for a parameterized finding.
            return (codes[0], None) if loc == (method, url) else None
        result = exact(method, url)
        return result if result and result[0] == codes[0] else None

    return status


def _dast_location_evidence(finding, run):
    """Require an unambiguous recorded request at every saved finding location."""
    try:
        raw = json.loads(finding.raw_output or "{}")
        discovery = json.loads(run.dast_discovery_json or "{}")
        if not isinstance(raw, dict) or not isinstance(discovery, dict):
            return False
        instances = raw.get("related_instances", [raw.get("instance")])
        if not isinstance(instances, list) or not instances:
            return False
        count = raw.get("related_instance_count", len(instances))
        if raw.get("related_instances_truncated") or type(count) is not int or count != len(instances):
            return False
        auth = _auth_snapshot(run)
        authenticated = auth and auth[0] in {"form", "browser", "api_jwt", "oauth2_password"}
        if authenticated and auth[1] != "preflight_verified":
            return False
        auth_kind = discovery.get("auth_context_kind")
        if auth_kind in ("public", "authenticated") and bool(authenticated) != (auth_kind == "authenticated"):
            return False

        def key(method, url, *, exact=False):
            if (not isinstance(method, str) or method.upper() not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
                    or not isinstance(url, str)):
                return None
            parts = urlsplit(url)
            if (parts.scheme.lower() not in {"http", "https"} or not parts.netloc
                    or parts.username or parts.password or parts.query or parts.fragment
                    or "{" in parts.path or "}" in parts.path):
                return None
            # Stored observations normalize dynamic identifiers; accepting a
            # placeholder could incorrectly match a different resource.
            from scanning.pipeline import _active_route_url_key
            normalized = _active_route_url_key(method, url)
            return normalized if normalized and (exact or "{value}" not in normalized[1]) else None

        if run.scan_profile not in {"baseline", "active"} or finding.tool != "zap":
            return False
        # Unknown rules need explicit per-rule Active evidence. A passive
        # URL callback alone cannot establish their identity.
        active = zap_rule_type(finding) != "passive"
        if active and run.scan_profile != "active":
            return False
        progress_by_origin = {}
        if active:
            jobs = (discovery.get("scan_metadata") or {}).get("automation_jobs")
            if isinstance(jobs, list) and "activeScan" not in jobs:
                return False
            receipt = discovery.get("active_routes") or {}
            from dast.saved_evidence_view import receipt_context_matches
            if not receipt_context_matches(run, discovery):
                return False
            if receipt.get("receipt_available") is not True or receipt.get("receipt_truncated"):
                return False
            if receipt.get("evidence") != "zap_har_after_active_marker":
                return False
            progress = discovery.get("active_rule_evidence") or {}
            if progress.get("source") != "zap_active_scan_views":
                return False
            rule_id = int(finding.rule_id)
            policy = progress.get("policy")
            if isinstance(policy, dict) and policy and policy.get(str(rule_id)) is not True:
                return False
            diagnostics = discovery.get("active_diagnostics") or {}
            if diagnostics.get("jobs_terminated") or diagnostics.get("exit_code") not in (None, 0):
                return False
            if diagnostics.get("jobs_started") is not None and (
                    not diagnostics["jobs_started"] or diagnostics.get("jobs_finished") != diagnostics["jobs_started"]):
                return False
            from dast.active_rule_evidence import _host_key
            from dast.dast_coverage import displayed_active_requests
            for row in progress.get("progress", []):
                if not isinstance(row, dict) or type(row.get("rule_id")) is not int or row["rule_id"] != rule_id:
                    continue
                if not receipt_context_matches(run, discovery, row):
                    return False
                origin = _host_key(row.get("host"))
                resolved = _host_key(row.get("scope_origin"))
                if origin and resolved and resolved[1] == origin[1] and all(
                        part is None or part == "" or part == resolved[index]
                        for index, part in enumerate(origin)):
                    origin = resolved
                if origin:
                    progress_by_origin.setdefault(origin, []).append(row)
            observed_by_location = {}
            for item in displayed_active_requests(discovery):
                location = key(item.get("method"), item.get("url"))
                rule_ids = item.get("rule_ids")
                statuses_by_rule = item.get("rule_unparameterized_http_statuses")
                if location is None or not isinstance(rule_ids, list) or rule_id not in rule_ids:
                    continue
                statuses = statuses_by_rule.get(str(rule_id)) if isinstance(statuses_by_rule, dict) else None
                recorded = item.get("http_statuses")
                valid = bool(receipt_context_matches(run, discovery, item)
                             and any(type(value) is int and value == rule_id for value in rule_ids)
                             and isinstance(statuses, list) and statuses and isinstance(recorded, list)
                             and all(type(code) is int and 200 <= code < 300 and code in recorded for code in statuses))
                observed_by_location[location] = observed_by_location.get(location, True) and valid
            observed_keys = {location for location, valid in observed_by_location.items() if valid}
        else:
            from dast.dast_coverage import _discovery_url_key, passive_receipts_by_url

            requests = discovery.get("requests") or {}
            from dast.saved_evidence_view import receipt_context_matches
            receipt = discovery.get("passive_receipt") or {}
            context = {"auth_context_key": discovery.get("auth_context_key")}
            if (requests.get("truncated") or receipt.get("truncated")
                    or not receipt_context_matches(run, context, receipt)
                    or not receipt_context_matches(run, context, requests)):
                return False
            from dast.passive_receipt import exact_passive_matcher
            matches = exact_passive_matcher(receipt)
            if str(finding.rule_id) == "10038":
                missing = (receipt.get("exact_v1") or {}).get("csp_missing_2xx", [])
                if not isinstance(missing, list):
                    return False
                if missing:
                    absent = exact_passive_matcher(receipt, field="csp_missing_2xx")
                    if any(absent(i.get("method"), i.get("uri") or i.get("url")) for i in instances):
                        return False
            csp_errors = str(finding.rule_id) == "10038" and bool((receipt.get("exact_v1") or {}).get("errors"))
            if csp_errors:
                original_error = _csp_error_status(finding.scan_run)
                current_error = _csp_error_status(run)
            passive_urls = passive_receipts_by_url([run], include_active=True)
            observed = requests.get("items", [])
            if not passive_urls or not isinstance(observed, list):
                return False
            observed_by_location = {}
            har_keys = set()
            for item in observed:
                if not isinstance(item, dict):
                    continue
                if "exact_v1" in receipt:
                    if not receipt_context_matches(run, context, item):
                        return False
                    statuses = item.get("http_statuses")
                    if isinstance(statuses, list) and any(type(code) is int and 200 <= code < 300 for code in statuses):
                        from scanning.pipeline import _active_route_url_key
                        har_keys.add(_active_route_url_key(item.get("method"), item.get("url")))
                    continue
                if _discovery_url_key(item.get("url")) not in passive_urls:
                    continue
                location = key(item.get("method"), item.get("url"))
                if not location:
                    continue
                statuses = item.get("http_statuses")
                valid = (receipt_context_matches(run, context, item)
                         and isinstance(statuses, list) and bool(statuses)
                         and all(type(code) is int and 200 <= code < 300 for code in statuses))
                observed_by_location[location] = observed_by_location.get(location, True) and valid
            observed_keys = {loc for loc, valid in observed_by_location.items() if valid}
        for instance in instances:
            if not isinstance(instance, dict):
                return False
            url = instance.get("uri") or instance.get("url")
            if not active and isinstance(url, str) and "exact_v1" in receipt:
                method = instance.get("method")
                if not matches(method, url):
                    if not csp_errors or not key(method, url.partition("?")[0], exact=True):
                        return False
                    original_http = original_error(method, url)
                    if not original_http or current_error(method, url) != (original_http[0], True):
                        return False
                    continue
                url = url.partition("?")[0]
                location = key(instance.get("method"), url, exact=True)
                if _discovery_url_key(url) not in passive_urls or not location or location not in har_keys:
                    return False
                # The keyed receipt intersects a successful pre-Active HAR
                # response and the passive callback before URL redaction.
                continue
            location = key(instance.get("method"), url)
            if location is None or location not in observed_keys:
                return False
            if active:
                if instance.get("param"):
                    return False
                scheme, host, port = _host_key(location[1])
                rows = progress_by_origin.get((scheme, host, port), [])
                ambiguous_rows = progress_by_origin.get(("", host, port), []) + progress_by_origin.get(("", host, None), [])
                if not rows or any(
                        row.get("state") != "complete" or row.get("reason")
                        or type(row.get("requests")) is not int or row["requests"] <= 0
                        for row in rows + ambiguous_rows):
                    return False
        return True
    except (TypeError, ValueError, AttributeError):
        return False


def _auth_snapshot(run):
    """Return only the non-secret auth facts needed to compare DAST runs."""
    try:
        value = json.loads(run.dast_preflight_json or "{}")
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    return tuple(value.get(field) for field in ("auth_mode", "auth_status", "auth_verify_url"))


def _same_dast_auth_context(original, candidate) -> bool:
    original_auth, candidate_auth = _auth_snapshot(original), _auth_snapshot(candidate)
    if not original_auth or original_auth != candidate_auth or not original_auth[0]:
        return False
    def identity(run):
        try:
            value = json.loads(run.dast_discovery_json or "{}")
            return value if isinstance(value, dict) else {}
        except (TypeError, ValueError):
            return {}
    first, second = identity(original), identity(candidate)
    if original_auth[0] in {'none', 'public'}:
        # Without a recorded scope key there is no evidence that an extra
        # origin has stayed the same across runs.
        return bool(first.get('auth_identity_key') and
                    first['auth_identity_key'] == second.get('auth_identity_key'))
    if original_auth[0] in {'api_jwt', 'oauth2_password'} and original_auth[2]:
        def origin(value):
            try:
                parts = urlsplit(value)
                host = (parts.hostname or '').lower()
                if parts.scheme.lower() not in {'http', 'https'} or not host or parts.username or parts.password:
                    return None
                if host in {'localhost', '127.0.0.1', '::1', '0.0.0.0', 'host.docker.internal'}:
                    host = 'host.docker.internal'
                return (parts.scheme.lower(), host, parts.port or (443 if parts.scheme.lower() == 'https' else 80))
            except (ValueError, TypeError):
                return None
        if not origin(original_auth[2]) or origin(original_auth[2]) != origin(original.dast_target_snapshot):
            if (first.get('api_jwt_runtime_checks') != 'before_and_after_scan' or
                    second.get('api_jwt_runtime_checks') != 'before_and_after_scan'):
                return False
    if first.get("auth_identity_key") and second.get("auth_identity_key"):
        return first["auth_identity_key"] == second["auth_identity_key"]
    return bool(first.get("auth_context_key") and
                first.get("auth_context_key") == second.get("auth_context_key"))


def compatible_dast_verification(finding, candidate):
    """Only catalogued passive rules may cross profiles or Active budgets."""
    original = finding.scan_run
    if zap_rule_type(finding) != "passive":
        return _same_dast_configuration(original, candidate, allow_retired_preset=True)
    fields = ("project_id", "repository_generation", "dast_target_snapshot",
              "dast_target_type", "dast_web_discovery")
    return (original.scan_profile in {"baseline", "active"}
            and candidate.scan_profile in {"baseline", "active"}
            and bool(original.dast_target_snapshot)
            and all(getattr(original, field) == getattr(candidate, field) for field in fields)
            and _same_dast_auth_context(original, candidate))


def _same_dast_configuration(original, candidate, *, allow_retired_preset=False) -> bool:
    """Prevent a different target, profile or auth context from verifying a finding."""
    fields = ("scan_profile", "dast_target_snapshot", "dast_target_type", "dast_web_discovery")
    if any(getattr(original, field) != getattr(candidate, field) for field in fields):
        return False
    if not _same_dast_auth_context(original, candidate):
        return False
    if original.dast_scan_preset == candidate.dast_scan_preset:
        return True
    transition = (original.dast_scan_preset, candidate.dast_scan_preset)
    if not allow_retired_preset or transition not in {("fast", "balanced"), ("advanced", "deep")}:
        return False
    if original.scan_profile == "baseline":
        return True
    if original.scan_profile != "active":
        return False

    def active_metadata(run):
        try:
            data = json.loads(run.dast_discovery_json or "{}").get("scan_metadata")
        except (ValueError, TypeError, AttributeError):
            return {}
        return data if isinstance(data, dict) else {}

    source, current = active_metadata(original), active_metadata(candidate)
    minimum = 8 if transition == ("advanced", "deep") else 2
    old_budget, saved_budget = source.get("active_budget_minutes"), current.get("active_budget_minutes")
    if type(saved_budget) is not int or saved_budget < max(minimum, old_budget if type(old_budget) is int else minimum):
        return False
    if transition == ("advanced", "deep"):
        former, later = source.get("active_settings"), current.get("active_settings")
        return (isinstance(former, dict) and isinstance(later, dict)
                and all(former.get(key) is not None and former[key] == later.get(key)
                        for key in ("maxRuleDurationInMins", "defaultStrength", "defaultThreshold")))
    return True


CSP_REVIEW_PREFIX = "Owner đã xác minh cấu hình CSP chung [10038-1]"


def csp_locations(finding):
    """Only a complete location list for the missing enforcing-header alert."""
    if finding.tool != "zap" or str(finding.rule_id) != "10038":
        return set()
    try:
        raw = json.loads(finding.raw_output or "{}")
        rows = raw.get("related_instances") or [raw.get("instance")]
        count = raw.get("related_instance_count", len(rows))
        if (raw.get("alert", {}).get("alertRef") != "10038-1" or not isinstance(rows, list)
                or raw.get("related_instances_truncated") or type(count) is not int or count != len(rows)):
            return set()
        locations = set()
        for row in rows:
            url = row.get("uri") or row.get("url")
            method = row.get("method")
            parts = urlsplit(url)
            if (not isinstance(url, str) or method not in ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
                    or parts.scheme not in ("http", "https") or not parts.hostname
                    or "@" in parts.netloc or "#" in url or "{" in url or "[redacted]" in url.lower()):
                return set()
            locations.add((method, url))
        return locations
    except (TypeError, ValueError, AttributeError):
        return set()


def _shared_csp_review(finding, run):
    """Offer a configuration review only. Per-location proof is kept separate."""
    from dast.dast_coverage import _discovery_url_key, passive_receipts_by_url
    from dast.passive_receipt import exact_passive_matcher, passive_error_matcher
    from dast.saved_evidence_view import receipt_context_matches
    from scanning.pipeline import _active_route_url_key

    locations = csp_locations(finding)
    if len(locations) < 2:
        return None
    try:
        if len({(urlsplit(u).scheme, urlsplit(u).netloc.lower()) for _, u in locations}) != 1:
            return None
        data = json.loads(run.dast_discovery_json or "{}")
        auth = _auth_snapshot(run)
        if not auth or not data.get("auth_identity_key") or data.get("truncated"):
            return None
        if auth[0] in ("none", "public"):
            if data.get("auth_context_kind") != "public":
                return None
        elif auth[0] not in ("form", "browser", "api_jwt", "oauth2_password") or (
                auth[1] != "preflight_verified" or data.get("auth_context_kind") != "authenticated"):
            return None
        receipt = data["passive_receipt"]
        requests = data["requests"]
        context = {"auth_context_key": data.get("auth_context_key")}
        if (requests.get("source") != "zap_har_before_active" or any(
                part.get("truncated") or not receipt_context_matches(run, context, part)
                for part in (receipt, requests))):
            return None
        exact = receipt["exact_v1"]
        if not isinstance(exact.get("csp_missing_2xx", []), list):
            return None
        absent = exact_passive_matcher(receipt, field="csp_missing_2xx")
        if not isinstance(exact["errors"], dict) or not isinstance(exact["ok"], list):
            return None
        if any(not isinstance(v, list) or len(v) != 2 or v[0] not in (404, 500)
               or v[1] is not True for v in exact["errors"].values()):
            return None
        if set(exact["ok"]).intersection(exact["errors"]):
            return None
        seen = passive_receipts_by_url([run], include_active=True)
        success = exact_passive_matcher(receipt)
        error = passive_error_matcher(receipt)
        original_error = _csp_error_status(finding.scan_run)
        current_error = _csp_error_status(run)
        statuses = {}
        for item in requests["items"]:
            if not receipt_context_matches(run, context, item):
                return None
            key = _active_route_url_key(item["method"], item["url"])
            codes = item.get("http_statuses", [])
            if not isinstance(codes, list) or any(type(code) is not int for code in codes):
                return None
            statuses.setdefault(key, set()).update(codes)
        confirmed = successful = 0
        groups = set()
        for method, url in locations:
            if absent(method, url):
                return None
            if _discovery_url_key(url) not in seen:
                continue
            codes = statuses.get(_active_route_url_key(method, url), set())
            if success(method, url):
                if not any(200 <= code < 300 for code in codes):
                    return None
                successful += 1
                confirmed += 1
            else:
                result = error(method, url)
                if result:
                    if result[0] not in codes:
                        return None
                    groups.add(result[0])
                    before = original_error(method, url)
                    if before and current_error(method, url) == (before[0], True):
                        confirmed += 1
        if not successful or not groups or groups != {v[0] for v in exact["errors"].values()}:
            return None
        return {"total": len(locations), "unmatched": len(locations) - confirmed,
                "groups": ", ".join(map(str, sorted(groups)))}
    except (TypeError, KeyError, ValueError, AttributeError):
        return None


def recorded_csp_review(finding, run):
    return any(log.new_status == "fixed" and log.old_status == "pending_verification"
               and log.verification_run_id == run.id and log.changed_by is not None
               and (log.note or "").startswith(CSP_REVIEW_PREFIX)
               for log in finding.status_log)


def rescan_verification_state(session, finding, candidate_run_id=None, *, as_of=None) -> dict:
    """Return whether a newer completed compatible scan can support owner review.

    A scanner not observing a fingerprint is evidence for a human review, never
    an automatic proof that a production vulnerability has been fixed.
    """
    original = getattr(finding, "scan_run", None)
    base = {
        "state": "rescan_required", "can_verify": False, "run": None,
        "message": "Cần chạy lại đúng luồng scanner trước khi Owner xác minh đã sửa.",
    }
    if not original or not finding.fingerprint:
        base.update(state="source_unavailable", message="Finding thiếu định danh scanner để đối chiếu; hãy quét lại.")
        return base
    if not scanner_evidence_state(finding).get("severity_consistent"):
        base.update(state="source_evidence_invalid", message="Evidence của finding gốc chưa hợp lệ; không thể dùng để xác minh sửa.")
        return base

    query = (session.query(ScanRun)
                  .filter(
                      ScanRun.project_id == original.project_id,
                      ScanRun.repository_generation == original.repository_generation,
                      ScanRun.scan_scope == original.scan_scope,
                      ScanRun.status == "completed",
                      or_(ScanRun.created_at > original.created_at,
                          and_(ScanRun.created_at == original.created_at, ScanRun.id > original.id)),
                  ))
    if as_of is not None:
        query = query.filter(ScanRun.created_at <= as_of)
    candidates = query.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all()
    if original.scan_scope == "code":
        candidates = [run for run in candidates if run.scan_mode == "full"]
    else:
        candidates = [run for run in candidates if compatible_dast_verification(finding, run)]
    if candidate_run_id is not None:
        candidates = [run for run in candidates if run.id == candidate_run_id]
    if not candidates:
        if original.scan_scope == "dast" and zap_rule_type(finding) == "passive":
            base.update(state="no_compatible_rescan", message="Chưa có lượt quét lại hoàn tất cùng phạm vi và ngữ cảnh đăng nhập. Quy tắc Passive cần bằng chứng thụ động từ Baseline hoặc Active.")
            return base
        base.update(
            state="no_compatible_rescan",
            message=("Chưa có lượt quét hoàn tất mới với cùng phạm vi/cấu hình. "
                     "Code Scan cần là lượt toàn repo; DAST cần cùng target, profile và ngữ cảnh đăng nhập."),
        )
        return base

    candidate = candidates[0]
    base["run"] = candidate
    tool_run = (session.query(ScanToolRun)
                .filter_by(scan_run_id=candidate.id, tool=finding.tool)
                .order_by(ScanToolRun.id.desc()).first())
    if not tool_run or tool_run.status != "completed":
        base.update(
            state="tool_not_completed",
            message=(f"Lượt quét mới #{candidate.display_number} không có kết quả hoàn tất từ {finding.tool}; "
                     "không thể dùng lượt này để xác minh."),
        )
        return base

    if original.scan_scope == "code":
        newer = (session.query(ScanRun).filter(
            ScanRun.project_id == original.project_id,
            ScanRun.repository_generation == original.repository_generation,
            ScanRun.scan_scope == "code", ScanRun.scan_mode.in_(["full", "changed"]),
            ScanRun.status.in_(["completed", "partial", "stopped"]),
            or_(ScanRun.created_at > candidate.created_at,
                and_(ScanRun.created_at == candidate.created_at, ScanRun.id > candidate.id)),
        ))
        if as_of is not None:
            newer = newer.filter(ScanRun.created_at <= as_of)
        for later_run in newer.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all():
            matching_later = [item for item in later_run.findings if same_code_finding(finding, item)]
            exact = [item for item in matching_later if finding.tool == 'osv-scanner'
                     or _unambiguous_sast_fingerprint(finding, item)]
            if any(scanner_evidence_state(item).get('severity_consistent') for item in exact):
                base.update(state="still_present", run=later_run, message=(
                    f"Lượt quét #{later_run.display_number} mới hơn vẫn ghi nhận finding. "
                    "Hệ thống sẽ đưa finding về Đang xử lý, không cho xác minh đã sửa."))
                return base
            if exact:
                base.update(state="candidate_evidence_invalid", run=later_run, message=(
                    f"Evidence cùng định danh ở lượt #{later_run.display_number} chưa hợp lệ; hãy quét lại."))
                return base
            if matching_later:
                base.update(state="candidate_evidence_ambiguous", run=later_run, message=(
                    f"Lượt #{later_run.display_number} có finding tương tự ở vị trí chưa thể đối chiếu; hãy kiểm tra lại."))
                return base

    else:
        # Partial observations can contradict an older clean result. Absence
        # from a partial run cannot be used to prove a fix.
        newer = (session.query(ScanRun, Finding).join(Finding, Finding.scan_run_id == ScanRun.id).filter(
            ScanRun.project_id == original.project_id,
            ScanRun.repository_generation == original.repository_generation,
            ScanRun.scan_scope == "dast", ScanRun.dast_target_snapshot == original.dast_target_snapshot,
            ScanRun.status.in_(("completed", "partial", "stopped")),
            Finding.tool == finding.tool, Finding.fingerprint == finding.fingerprint,
            or_(ScanRun.created_at > candidate.created_at,
                and_(ScanRun.created_at == candidate.created_at, ScanRun.id > candidate.id)),
        ))
        if as_of is not None:
            newer = newer.filter(ScanRun.created_at <= as_of)
        for later_run, item in newer.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()):
            if not _same_dast_auth_context(original, later_run):
                continue
            if scanner_evidence_state(item).get("severity_consistent"):
                base.update(state="still_present", run=later_run,
                            message=f"Lượt #{later_run.display_number} mới hơn vẫn ghi nhận phát hiện này.")
            else:
                base.update(state="candidate_evidence_invalid", run=later_run,
                            message=f"Bằng chứng cùng định danh ở lượt #{later_run.display_number} chưa hợp lệ.")
            return base

    matching = ([item for item in candidate.findings if same_code_finding(finding, item)]
                if original.scan_scope == "code" else
                [item for item in candidate.findings if item.fingerprint == finding.fingerprint])
    exact = [item for item in matching if original.scan_scope != 'code' or finding.tool == 'osv-scanner'
             or _unambiguous_sast_fingerprint(finding, item)]
    if any(scanner_evidence_state(item).get("severity_consistent") for item in exact):
        base.update(
            state="still_present",
            message=(f"Lượt quét #{candidate.display_number} vẫn quan sát finding cùng fingerprint. "
                     "Hệ thống sẽ đưa finding về Đang xử lý, không cho xác minh đã sửa."),
        )
        return base
    if exact:
        base.update(
            state="candidate_evidence_invalid",
            message=(f"Lượt quét #{candidate.display_number} có finding cùng fingerprint nhưng evidence chưa hợp lệ; "
                     "hãy quét lại trước khi xác minh."),
        )
        return base
    if matching:
        base.update(state="candidate_evidence_ambiguous", message=(
            f"Lượt #{candidate.display_number} có finding tương tự ở vị trí chưa thể đối chiếu; hãy kiểm tra lại."))
        return base
    if original.scan_scope == "code" and finding.tool == "osv-scanner":
        identity = _osv_identity(finding)
        if not identity or not identity[2]:
            base.update(state="source_evidence_invalid", message=(
                "Finding thiếu định danh package hoặc advisory để đối chiếu lượt quét lại."))
            return base
        same_source = [item for item in candidate.findings if item.tool == 'osv-scanner'
                       and _repository_path(item.file_path) == _repository_path(finding.file_path)]
        if any(not _osv_identity(item) or not _osv_identity(item)[2] for item in same_source):
            base.update(state="candidate_evidence_invalid", message=(
                "Evidence dependency của lượt quét lại thiếu định danh để đối chiếu; hãy quét lại."))
            return base
    if original.scan_scope == "code" and not _code_location_evidence(finding, candidate):
        path = _repository_path(finding.file_path)
        if (finding.tool in {"bandit", "semgrep"} and candidate.code_scan_include_tests == 0
                and path and test_source_reason(path)):
            base.update(state="code_coverage_unavailable", message=(
                "Tệp của phát hiện thuộc mã kiểm thử. Hãy bật Bao gồm mã nguồn kiểm thử "
                "và chạy lại Full Code Scan để xác minh."))
            return base
        base.update(state="code_coverage_unavailable", message=(
            "Chưa có bằng chứng công cụ đã đọc file hoặc nguồn dependency liên quan ở lượt quét lại; "
            "hãy kiểm tra phạm vi và quét lại trước khi xác minh."))
        return base
    if (original.scan_scope == "dast" and str(finding.rule_id) == "10038"
            and any(f.tool == "zap" and str(f.rule_id) == "10038" for f in candidate.findings)):
        base.update(state="candidate_evidence_ambiguous",
                    message="Lượt quét lại còn cảnh báo CSP khác định danh. Cần đối chiếu lại phạm vi.")
        return base
    if original.scan_scope == "dast" and not _dast_location_evidence(finding, candidate):
        review = _shared_csp_review(finding, candidate)
        if review:
            recorded = candidate_run_id == candidate.id and recorded_csp_review(finding, candidate)
            base.update(state="csp_configuration_review", csp_review=review, can_verify=recorded,
                        message=(f"Lượt #{candidate.display_number} không còn cảnh báo thiếu CSP. "
                                 f"Đã ghi nhận CSP trên HTTP {review['groups']}. "
                                 f"Còn {review['unmatched']}/{review['total']} vị trí chưa đối chiếu đủ. "
                                 "Owner cần kiểm tra cấu hình chung và header CSP trên phản hồi 2xx."))
            return base
        if zap_rule_type(finding) == "passive":
            base.update(state="route_evidence_unavailable", message="Chưa đủ bằng chứng thụ động và phản hồi HTTP phù hợp cho từng vị trí.")
            return base
        base.update(
            state="route_evidence_unavailable",
            message=("Chưa đủ bằng chứng lượt quét lại đã kiểm tra các vị trí của finding. "
                     "Không thể xác minh đã sửa chỉ vì không thấy lại cảnh báo."),
        )
        return base
    base.update(
        state="not_observed", can_verify=True,
        message=(f"Lượt quét #{candidate.display_number} đã hoàn tất; {finding.tool} không còn quan sát "
                 "fingerprint này. Owner có thể review rồi xác minh đã sửa."),
    )
    return base
