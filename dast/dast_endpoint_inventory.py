"""Safe, project-local endpoint inventory for incremental DAST discovery.

The inventory is a navigation aid, not evidence that an endpoint was Active
Scanned.  It intentionally stores only normalized methods and paths; a prior
browser/ZAP session, its cookies, authorization header, query values and
request body never enter this module.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit, urlunsplit

from sqlalchemy import tuple_

from models import DastEndpointInventory, ScanRun


_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_DANGEROUS_PATH = re.compile(
    # Treat dangerous action paths, including PHP files, as non-seedable.
    r"(?:^|/)(?:logout|log-out|signout|sign-out|delete|remove|reset|disable)(?:[._-][^/]*|/|$)", re.I)
_STATIC_PATH = re.compile(
    r"(?:^|/)(?:_+next(?:js)?(?:[._/-]|$)|assets?(?:/|$)|static(?:/|$)|build(?:/|$)|dist(?:/|$))|"
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$", re.I)
_DYNAMIC_MARKERS = re.compile(r"[{}<>:*]")


def is_legacy_active_discovery(run, discovery):
    """Old Active exports can mix crawler URLs and prior requestor seeds."""
    if getattr(run, "scan_profile", None) != "active" or not isinstance(discovery, dict):
        return False
    receipt = discovery.get("active_routes")
    return not isinstance(receipt, dict) or receipt.get("discovery_isolated") is not True


def _now():
    return datetime.now(timezone.utc)


def scope_key(url: str | None) -> str:
    """Return a query-free normalized target identifier suitable for lookup."""
    if not isinstance(url, str) or not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return ""
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), "", ""))


def normalize_path(value: str | None) -> str | None:
    """Return a bounded path without query/fragment, or ``None`` if invalid."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    path = parts.path if (parts.scheme or parts.netloc) else value.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        return None
    # Normalize repeated slashes before storing crawler seeds.
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 500 or "\x00" in path:
        return None
    return path or "/"


def path_flags(path: str) -> tuple[int, int]:
    """Return (is_dynamic, seed_eligible) for a stored path."""
    decoded = unquote(path)
    dynamic = bool(_DYNAMIC_MARKERS.search(decoded))
    safe = (not dynamic and not _DANGEROUS_PATH.search(decoded)
            and not _STATIC_PATH.search(decoded))
    return int(dynamic), int(safe)


def refresh_endpoint_seed_safety(session, project_id: int, repository_generation: int = 1) -> int:
    """Downgrade obsolete seed flags after a safety rule becomes stricter.

    Inventory is a derived cache. Older versions may have marked a URL such
    as ``/logout.php`` as a safe GET because the former expression recognised
    only ``/logout``.  This migration-like pass never upgrades a record and
    never touches scan history; it only ensures the inventory cannot advertise
    or replay an unsafe route as a seed.
    """
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    changed = 0
    for record in records:
        dynamic, eligible = path_flags(record.path)
        next_dynamic = int(bool(record.dynamic_path or dynamic))
        next_eligible = int(bool(
            record.seed_eligible and record.method == "GET" and eligible
        ))
        if record.dynamic_path != next_dynamic or record.seed_eligible != next_eligible:
            record.dynamic_path = next_dynamic
            record.seed_eligible = next_eligible
            record.updated_at = _now()
            changed += 1
    return changed


def _same_scope(url: str, target: str | None) -> bool:
    if not target:
        return False
    from .dast_scope import is_dast_url_in_scope
    return is_dast_url_in_scope(url, target)


def _has_repeated_scope_base_path(url: str, target: str | None) -> bool:
    """Identify only the consecutive base-path repetition made by old seeds."""
    if not target:
        return False
    try:
        candidate, configured = urlsplit(url), urlsplit(target)
    except ValueError:
        return False
    base = configured.path.rstrip("/")
    return bool(base and (candidate.path == base + base or candidate.path.startswith(base + base + "/")))


def prune_repeated_scope_base_observations(session, project_id: int, target: str | None,
                                           extra_origin: str | None = None,
                                           repository_generation: int = 1) -> int:
    """Discard only known-bad historic observations created by a prior seed bug.

    A path immediately repeating the configured base (``/app/app/...``) was
    generated by SentriAI's old URL join, not a user-provided request. The
    scan history remains intact; this removes the derived inventory cache so
    counts and future seeds reflect real routes again.
    """
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    removed = 0
    for record in records:
        scope = None
        if record.origin_scope == "target" and record.target_key == scope_key(target):
            scope = target
        elif record.origin_scope == "extra" and record.target_key == scope_key(extra_origin):
            scope = extra_origin
        if not scope or not record.source_dast:
            continue
        try:
            probe = urlunsplit((urlsplit(scope).scheme, urlsplit(scope).netloc, record.path, "", ""))
        except ValueError:
            continue
        if not _has_repeated_scope_base_path(probe, scope):
            continue
        # Keep mixed provenance but never seed generated duplicates.
        if record.source_code or record.source_openapi:
            record.seed_eligible = 0
        else:
            session.delete(record)
        removed += 1
    return removed


def entries_from_routes(routes: object) -> list[dict]:
    """Turn the static route catalogue into non-executable inventory records."""
    route_items = routes.get("items", []) if isinstance(routes, dict) else []
    entries = []
    if not isinstance(route_items, list):
        return entries
    for route in route_items:
        if not isinstance(route, dict):
            continue
        method = str(route.get("method") or "UNKNOWN").upper()
        path = normalize_path(route.get("path"))
        if not path:
            continue
        dynamic, eligible = path_flags(path)
        sources = route.get("sources") if isinstance(route.get("sources"), list) else []
        source_kinds = {route.get("source_kind"), *sources}
        source_kinds.update(route.get("source_kinds", []) if isinstance(route.get("source_kinds"), list) else [])
        entry_sources = []
        if "repository_openapi" in source_kinds:
            entry_sources.append("openapi")
        if "source_code" in source_kinds or not source_kinds.intersection({"repository_openapi"}):
            entry_sources.append("code")
        for source in entry_sources:
            entries.append({
                "origin_scope": "auto", "target_key": "", "method": method,
                "path": path, "source": source, "dynamic_path": dynamic,
                "seed_eligible": eligible if method == "GET" else 0,
            })
    return entries


def openapi_route_metadata(document: object) -> list[dict]:
    """Extract only operation method/path pairs from a validated OpenAPI doc."""
    paths = document.get("paths") if isinstance(document, dict) else None
    if not isinstance(paths, dict):
        return []
    routes, seen = [], set()
    for raw_path, operations in paths.items():
        path = normalize_path(raw_path)
        if not path or not isinstance(operations, dict):
            continue
        for raw_method in operations:
            method = str(raw_method).upper()
            key = (method, path)
            if method in _METHODS and key not in seen:
                seen.add(key)
                routes.append({"method": method, "path": path})
    return routes


def entries_from_openapi_routes(routes: object, target: str) -> list[dict]:
    """Store only method/path metadata from a same-scope OpenAPI document.

    The caller has already validated the document before ZAP imports it.  This
    function deliberately does not retain schemas, example values, parameters
    or request bodies: OpenAPI is evidence of a candidate operation, not a
    licence to replay a write request with guessed data.
    """
    entries = []
    if not isinstance(routes, list):
        return entries
    target_identity = scope_key(target)
    for item in routes:
        if not isinstance(item, dict):
            continue
        method = str(item.get("method") or "").upper()
        path = normalize_path(item.get("path"))
        if method not in _METHODS or not path:
            continue
        dynamic, eligible = path_flags(path)
        entries.append({
            "origin_scope": "target", "target_key": target_identity,
            "method": method, "path": path, "source": "openapi",
            "dynamic_path": dynamic,
            "seed_eligible": eligible if method == "GET" else 0,
        })
    return entries


def entries_from_discovery(discovery: object, target: str, extra_origin: str | None = None) -> list[dict]:
    """Read safe route metadata from a sanitized ZAP discovery export."""
    if not isinstance(discovery, dict):
        return []
    raw = []
    request_observations = discovery.get("requests")
    if isinstance(request_observations, dict) and isinstance(request_observations.get("items"), list):
        raw.extend((str(item.get("method") or "").upper(), item.get("url"), "dast")
                   for item in request_observations["items"] if isinstance(item, dict))
    # Site-tree URLs are GET navigation hints.
    if isinstance(discovery.get("urls"), list):
        raw.extend(("GET", value, "dast_url") for value in discovery["urls"])
    # Retain only validated OpenAPI operation metadata.
    if isinstance(discovery.get("openapi_routes"), list):
        for item in discovery["openapi_routes"]:
            if not isinstance(item, dict):
                continue
            path = normalize_path(item.get("path"))
            origin = item.get("origin") or target
            if path and isinstance(origin, str) and (_same_scope(origin, target) or _same_scope(origin, extra_origin)):
                raw.append((str(item.get("method") or "").upper(), origin.rstrip("/") + path, "openapi"))

    entries, seen = [], set()
    for method, value, source in raw:
        if method not in _METHODS or not isinstance(value, str):
            continue
        if _same_scope(value, target):
            if _has_repeated_scope_base_path(value, target):
                continue
            origin_scope, target_identity = "target", scope_key(target)
        elif _same_scope(value, extra_origin):
            if _has_repeated_scope_base_path(value, extra_origin):
                continue
            origin_scope, target_identity = "extra", scope_key(extra_origin)
        else:
            continue
        path = normalize_path(value)
        if not path:
            continue
        dynamic, eligible = path_flags(path)
        # Merge OpenAPI and ZAP provenance on the same endpoint.
        key = (origin_scope, target_identity, method, path, source)
        if key in seen:
            continue
        seen.add(key)
        entries.append({
            "origin_scope": origin_scope, "target_key": target_identity, "method": method,
            "path": path, "source": source, "dynamic_path": dynamic,
            "seed_eligible": eligible if method == "GET" else 0,
        })
    return entries


def upsert_endpoint_entries(session, project_id: int, entries: list[dict], run_id: int | None = None,
                            repository_generation: int = 1, expired=None) -> int:
    """Merge normalized entries, returning the number of accepted records.

    Callers own the transaction. Every record must already have passed a local
    source/scope check; unknown fields are ignored to keep persisted metadata
    intentionally small and predictable.
    """
    accepted = 0
    now = _now()
    # Only the final DAST save uses this checkpoint. Its caller rolls back the
    # complete inventory savepoint on expiry, retaining the independent evidence.
    existing = None
    for index, entry in enumerate(entries):
        if expired is not None and index % 128 == 0:
            if expired():
                break
            if index:
                session.flush()
            keys = [(e["origin_scope"], e.get("target_key") or "", str(e.get("method") or "").upper(),
                     normalize_path(e.get("path"))) for e in entries[index:index + 128]
                    if isinstance(e, dict) and e.get("origin_scope") in {"target", "extra", "auto"}]
            table = DastEndpointInventory
            rows = session.query(table).filter(
                table.project_id == project_id, table.repository_generation == repository_generation,
                tuple_(table.origin_scope, table.target_key, table.method, table.path).in_(keys),
            ).all() if keys else []
            existing = {(r.origin_scope, r.target_key, r.method, r.path): r for r in rows}
        if not isinstance(entry, dict):
            continue
        origin_scope = entry.get("origin_scope")
        target_key = entry.get("target_key") or ""
        method = str(entry.get("method") or "").upper()
        path = normalize_path(entry.get("path"))
        source = entry.get("source")
        if origin_scope not in {"target", "extra", "auto"} or method not in _METHODS | {"UNKNOWN"} or not path:
            continue
        key = (origin_scope, target_key, method, path)
        record = existing.get(key) if existing is not None else (session.query(DastEndpointInventory)
                  .filter_by(project_id=project_id, repository_generation=repository_generation,
                             origin_scope=origin_scope,
                             target_key=target_key, method=method, path=path).one_or_none())
        dynamic, eligible = path_flags(path)
        if record is None:
            record = DastEndpointInventory(
                project_id=project_id, repository_generation=repository_generation,
                origin_scope=origin_scope, target_key=target_key,
                method=method, path=path, dynamic_path=int(entry.get("dynamic_path", dynamic)),
                seed_eligible=int(entry.get("seed_eligible", eligible if method == "GET" else 0)),
                first_seen_run_id=run_id, last_seen_run_id=run_id, created_at=now, updated_at=now,
            )
            session.add(record)
            if existing is not None:
                existing[key] = record
        else:
            record.dynamic_path = int(bool(record.dynamic_path or entry.get("dynamic_path", dynamic)))
            record.seed_eligible = int(bool(record.seed_eligible or entry.get("seed_eligible", eligible if method == "GET" else 0)))
            record.last_seen_run_id = run_id or record.last_seen_run_id
            record.updated_at = now
        if source == "code":
            record.source_code = 1
        elif source == "openapi":
            record.source_openapi = 1
        elif source in {"dast", "dast_url"}:
            record.source_dast = 1
            record.observed_by_zap = 1
            if source == "dast_url":
                record.source_site_tree = 1
        accepted += 1
    return accepted


def replace_code_route_entries(session, project_id: int, routes: object, run_id: int | None = None,
                               repository_generation: int = 1) -> int:
    """Replace only current static-code candidates; retain ZAP observations."""
    session.query(DastEndpointInventory).filter_by(
        project_id=project_id, repository_generation=repository_generation, origin_scope="auto").delete(
        synchronize_session=False)
    return upsert_endpoint_entries(session, project_id, entries_from_routes(routes), run_id,
                                   repository_generation)


def clear_dast_endpoint_observations(session, project_id: int, repository_generation: int = 1) -> int:
    """Remove derived DAST/OpenAPI observations while keeping Code Scan routes.

    Endpoint inventory is reusable crawl guidance, not immutable scan history.
    When the owner deletes *all* scan history, retaining URL observations from
    those removed DAST runs is surprising and can make a supposed fresh scan
    start with stale paths. Static Code Scan candidates remain because they
    can be reproduced from the current repository generation.
    """
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    cleared = 0
    for record in records:
        if not (record.source_dast or record.source_openapi or record.observed_by_zap):
            continue
        if record.source_code:
            record.source_dast = 0
            record.source_site_tree = 0
            record.source_openapi = 0
            record.observed_by_zap = 0
            record.first_seen_run_id = None
            record.last_seen_run_id = None
            cleared += 1
        else:
            session.delete(record)
            cleared += 1
    return cleared


def rebuild_endpoint_inventory_from_history(
        session, project_id: int, repository_generation: int = 1,
        *, target_snapshot: str | None = None, target: str | None = None,
        extra_origin: str | None = None, excluded_run_ids: object = None) -> dict:
    """Recreate the derived endpoint cache from scan runs that still exist.

    Endpoint inventory is intentionally convenient crawl guidance, not an
    independent source of truth.  A deleted run must therefore not leave its
    URLs behind as seeds for a later DAST run.  This function removes the
    cache for one repository generation and rebuilds it from the latest
    remaining full Code Scan plus compatible remaining DAST discovery data.

    ``target_snapshot`` is the raw project setting stored on a DAST run;
    ``target`` is its Docker-reachable normalized equivalent used to validate
    the sanitized discovery export.  Keeping both avoids mixing old targets
    while still supporting localhost -> host.docker.internal translation.
    Callers own the transaction.
    """
    excluded = {int(run_id) for run_id in (excluded_run_ids or []) if run_id is not None}
    statuses = ("completed", "partial", "stopped")

    query = session.query(ScanRun).filter(
        ScanRun.project_id == project_id,
        ScanRun.repository_generation == repository_generation,
        ScanRun.status.in_(statuses),
    )
    if excluded:
        query = query.filter(~ScanRun.id.in_(excluded))

    # Delete the cache first. Source flags and first/last run ids are derived
    # aggregates, so editing them in place cannot reliably remove provenance
    # after an arbitrary scan in the middle of history disappears.
    removed = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation)
               .delete(synchronize_session=False))

    code_run = (query.filter(
        ScanRun.scan_scope == "code",
        ScanRun.scan_mode == "full",
    ).order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).first())
    code_entries = 0
    if code_run:
        try:
            coverage = json.loads(code_run.code_coverage_json or "{}")
            code_entries = upsert_endpoint_entries(
                session, project_id, entries_from_routes(coverage.get("routes", {})), code_run.id,
                repository_generation,
            )
        except (TypeError, ValueError, AttributeError):
            code_entries = 0

    dast_runs_replayed = 0
    dast_entries = 0
    # No target means there is no safe way to decide whether historic URLs are
    # in the current scope. Code routes above can still be rebuilt.
    if target_snapshot and target:
        dast_runs = (query.filter(
            ScanRun.scan_scope == "dast",
            ScanRun.status == "completed",
            ScanRun.dast_target_snapshot == target_snapshot,
        ).order_by(ScanRun.created_at.asc(), ScanRun.id.asc()).all())
        for run in dast_runs:
            try:
                discovery = json.loads(run.dast_discovery_json or "{}")
                if is_legacy_active_discovery(run, discovery):
                    continue
                entries = entries_from_discovery(discovery, target, extra_origin)
            except (TypeError, ValueError, AttributeError):
                continue
            if not entries:
                continue
            dast_entries += upsert_endpoint_entries(
                session, project_id, entries, run.id, repository_generation,
            )
            dast_runs_replayed += 1

    refresh_endpoint_seed_safety(session, project_id, repository_generation)
    session.flush()
    return {
        "removed": removed,
        "code_run_id": code_run.id if code_run else None,
        "code_entries": code_entries,
        "dast_runs_replayed": dast_runs_replayed,
        "dast_entries": dast_entries,
        "total": endpoint_inventory_summary(session, project_id, repository_generation)["total"],
    }


def endpoint_inventory_summary(session, project_id: int, repository_generation: int = 1) -> dict:
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    states = [coverage_state(record)["key"] for record in records]
    return {
        "total": len(records),
        "seed_eligible": sum(bool(record.seed_eligible and record.method == "GET") for record in records),
        "observed_by_zap": sum(bool(record.observed_by_zap) for record in records),
        "from_code": sum(bool(record.source_code) for record in records),
        "dynamic": sum(bool(record.dynamic_path) for record in records),
        "not_observed": states.count("not_observed"),
        "needs_manual_input": states.count("needs_manual_input"),
    }


def coverage_state(record) -> dict:
    """Classify discovery coverage without claiming an Active Scan occurred.

    ``observed`` means ZAP recorded the operation in its request export or
    site tree. It is intentionally weaker than "actively tested". A route
    from source/OpenAPI that has not been observed is either a safe GET that
    a following crawl can visit, or needs a sample value/body/business state
    and therefore stays non-executable by default.
    """
    if bool(getattr(record, "observed_by_zap", False)):
        return {
            "key": "observed", "label": "ZAP đã ghi nhận",
            "reason": "ZAP đã ghi nhận request hoặc site tree; chưa chứng minh Active Scan đã thử mọi tham số.",
        }
    has_catalogue_source = bool(
        getattr(record, "source_code", False) or getattr(record, "source_openapi", False)
    )
    if not has_catalogue_source:
        return {
            "key": "needs_manual_input", "label": "Cần bổ sung dữ liệu",
            "reason": "Thiếu metadata nguồn để tự gửi request an toàn; cần request mẫu hoặc thao tác nghiệp vụ.",
        }
    method = str(getattr(record, "method", "")).upper()
    if method != "GET":
        return {
            "key": "needs_manual_input", "label": "Cần request mẫu/thao tác",
            "reason": f"{method} chưa được ZAP quan sát; không tự gửi request ghi vì có thể cần body hợp lệ hoặc trạng thái nghiệp vụ.",
        }
    if bool(getattr(record, "dynamic_path", False)):
        return {
            "key": "needs_manual_input", "label": "Cần giá trị mẫu",
            "reason": "Route có tham số động; cần một giá trị mẫu hợp lệ trước khi có thể quan sát an toàn.",
        }
    if not bool(getattr(record, "seed_eligible", False)):
        return {
            "key": "needs_manual_input", "label": "Không đủ điều kiện gửi tự động",
            "reason": "Đường dẫn bị loại khỏi seed tự động để tránh thao tác nhạy cảm hoặc tài nguyên không phải endpoint.",
        }
    return {
        "key": "not_observed", "label": "ZAP chưa ghi nhận",
        "reason": "Có trong Code Scan hoặc OpenAPI nhưng chưa thấy trong request/site tree của ZAP.",
    }
