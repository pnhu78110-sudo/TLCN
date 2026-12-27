"""Read-only DAST result comparison. No scan scheduling or verification decisions."""

import json

from sqlalchemy import case, func, or_, select

from dast.dast_config import dast_preset_label, matches_current_dast_target
from dast.finding_comparisons import _dast_comparison_key
from dast.dast_auth_context import _snapshot
from models import ScanRun, Finding
from services.finding_summary import evidence_backed_findings


AUTH = {"public": "Không đăng nhập", "form": "Biểu mẫu", "browser": "Trình duyệt",
        "api_jwt": "API JSON · JWT", "oauth2_password": "OAuth2 Password"}


def _earlier(session, run):
    cutoff = run.started_at or run.created_at
    return session.query(ScanRun).filter(
        ScanRun.project_id == run.project_id, ScanRun.scan_scope == "dast",
        ScanRun.repository_generation == run.repository_generation, ScanRun.status == "completed",
        ScanRun.scan_profile.in_(("baseline", "active")),
        or_(ScanRun.created_at < run.created_at,
            (ScanRun.created_at == run.created_at) & (ScanRun.id < run.id)),
        or_(ScanRun.finished_at.is_(None), ScanRun.finished_at <= cutoff),
    ).order_by(func.coalesce(ScanRun.finished_at, ScanRun.created_at).desc(), ScanRun.id.desc())


def valid_pair(session, current, other):
    return bool(current and other and current.scan_scope == "dast" and current.status == "completed"
                and current.dast_target_snapshot and matches_current_dast_target(other, current.dast_target_snapshot)
                and _earlier(session, current).filter(ScanRun.id == other.id).with_entities(ScanRun.id).first())


def _metadata(session, run):
    # Project only the small metadata fields on SQLite, not the full URL/receipt arrays.
    q = _earlier(session, run)
    fields = ("scan_metadata", "auth_identity_key", "auth_context_kind", "origins",
              "scan_guidance.code_commit_hash", "active_rule_evidence.policy")
    columns = (ScanRun.id, ScanRun.scan_profile, ScanRun.dast_scan_preset, ScanRun.dast_target_snapshot,
               ScanRun.dast_target_type, ScanRun.dast_web_discovery, ScanRun.dast_api_definition_url,
               ScanRun.commit_hash, ScanRun.dast_preflight_json)
    sqlite = session.get_bind().dialect.name == "sqlite"
    raw = ScanRun.dast_discovery_json
    projection = case((func.json_valid(raw), func.json_extract(raw, *("$." + f for f in fields)))) if sqlite else raw
    for row in q.with_entities(*columns, projection.label("data")).yield_per(32):
        if not matches_current_dast_target(row, run.dast_target_snapshot):
            continue
        if sqlite:
            meta, identity, kind, origins, commit, policy = json.loads(row.data) if row.data else [None] * 6
            snapshot = dict(scan_metadata=meta, auth_identity_key=identity, auth_context_kind=kind,
                            origins=origins, scan_guidance={"code_commit_hash": commit},
                            active_rule_evidence={"policy": policy})
        else:
            snapshot = _snapshot(row.data)
        yield row, _settings(row, snapshot)


def _settings(run, snapshot):
    def obj(name):
        value = snapshot.get(name)
        return value if isinstance(value, dict) else {}
    meta = obj("scan_metadata")
    mode = meta.get("auth_mode") or _snapshot(run.dast_preflight_json).get("auth_mode")
    kind = snapshot.get("auth_context_kind")
    if mode in ("none", "public") or (not mode and kind == "public"):
        mode = "public"
    if (kind == "authenticated" and mode == "public") or (kind == "public" and mode != "public"):
        mode = None
    identity = snapshot.get("auth_identity_key") if mode != "public" else "public"
    origins = snapshot.get("origins")
    scope = frozenset(i["origin"] for i in origins if isinstance(i, dict) and
                      isinstance(i.get("origin"), str)) if isinstance(origins, list) else frozenset()
    active = run.scan_profile == "active"
    settings = meta.get("active_settings")
    rules = {k: v for k, v in settings.items() if k != "maxScanDurationInMins"} if isinstance(settings, dict) else {}
    return dict(profile=run.scan_profile, preset=(run.dast_scan_preset or meta.get("preset")) if active else None,
                auth=(mode, identity) if mode in AUTH and identity else None, mode=mode,
                scope=(scope, run.dast_target_type, run.dast_web_discovery, run.dast_api_definition_url) if scope else None,
                rules=(rules, obj("active_rule_evidence").get("policy"), meta.get("zap_version")),
                revision=run.commit_hash or obj("scan_guidance").get("code_commit_hash"))


def _fingerprints(session, run_id):
    rows = select(Finding.fingerprint, Finding.tool, Finding.rule_id, Finding.severity,
                  Finding.evidence_sha256, Finding.raw_output).where(
        Finding.scan_run_id == run_id, Finding.tool == "zap")
    keys = set()
    for batch in session.execute(rows.execution_options(yield_per=128)).partitions(128):
        keys.update(_keys(evidence_backed_findings(batch)))
    return keys


def _keys(findings):
    return {key for row in findings if row.tool == "zap" and (key := _dast_comparison_key(row))}


def pair_results(session, other, current_findings):
    a, b = _keys(current_findings), _fingerprints(session, other.id)
    return {"only_current": a - b, "shared": a & b, "only_other": b - a}


def comparison_rows(session, findings, opposite, group):
    other = _fingerprints(session, opposite.id)
    unique = {}
    for finding in findings:
        key = _dast_comparison_key(finding)
        if finding.tool == "zap" and key and (key in other) == (group == "shared"):
            unique.setdefault(key, finding)
    return list(unique.values())


def compare_panel(session, run, numbers, selected):
    panel = dict(options=[], selected=None, differences=[], counts={})
    if run.status != "completed" or not run.dast_target_snapshot:
        return panel
    now = _settings(run, run.dast_discovery or {})
    best, chosen = -1, None
    for row, prev in _metadata(session, run):
        labels = [f"#{numbers[row.id]}", row.scan_profile.capitalize()]
        if prev["preset"]:
            labels.append(dast_preset_label(prev["preset"]).split(" · ")[0])
        labels.append(AUTH.get(prev["mode"], "Chưa rõ xác thực"))
        panel["options"].append((row.id, " · ".join(labels)))
        compatible = all(now[k] and now[k] == prev[k] for k in ("profile", "auth", "scope"))
        rank = 2 * (now["preset"] == prev["preset"]) + (any(now["rules"]) and now["rules"] == prev["rules"])
        if row.id == selected or (selected is None and compatible and rank > best):
            chosen, best = (row, prev), rank
    if chosen is None:
        return panel
    row, prev = chosen
    for field, label in (("profile", "Khác loại quét"), ("preset", "Khác chế độ quét"),
                         ("auth", "Khác xác thực"), ("scope", "Khác phạm vi"),
                         ("rules", "Khác cấu hình ZAP"), ("revision", "Khác phiên bản mã nguồn")):
        if now[field] and prev[field] and now[field] != prev[field]:
            if field != "rules" or (now["profile"] == prev["profile"] and
                                    any(a and b and a != b for a, b in zip(now[field], prev[field]))):
                panel["differences"].append(label)
    if not now["auth"] or not prev["auth"]:
        panel["differences"].append("Thiếu ngữ cảnh xác thực")
    if not now["scope"] or not prev["scope"]:
        panel["differences"].append("Thiếu phạm vi")
    panel.update(selected=row.id, number=numbers[row.id], counts={
        name: len(values) for name, values in pair_results(session, row, run.evidence_findings).items()})
    return panel
