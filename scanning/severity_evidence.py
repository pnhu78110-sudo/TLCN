"""Explain scanner grades and produce safe, traceable evidence receipts."""
import hashlib
import hmac
import json
import math


def raw_evidence_sha256(raw_output) -> str:
    """Return a stable digest for the persisted scanner record.

    It is not a signature of the scanner vendor.  It makes accidental or
    unaudited changes to the stored raw record detectable inside SentriAI.
    """
    text = raw_output if isinstance(raw_output, str) else ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def osv_score_groups(package):
    scores = []
    groups = package.get("groups") if isinstance(package, dict) else None
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        raw = group.get("max_severity")
        if isinstance(raw, bool):
            continue
        try:
            value = float(raw)
        except (TypeError, ValueError):
            continue
        if math.isfinite(value) and 0 <= value <= 10:
            ids = group.get("ids") if isinstance(group.get("ids"), list) else []
            scores.append((value, [x for x in ids if isinstance(x, str)]))
    return scores


def osv_severity(package):
    scores = osv_score_groups(package)
    if not scores:
        return "unknown"
    score = max(item[0] for item in scores)
    if score >= 9: return "critical"
    if score >= 7: return "high"
    if score >= 4: return "medium"
    if score > 0: return "low"
    return "unknown"  # CVSS 0 is None, not Low; project has no None category.


def normalized_scanner_severity(tool, raw):
    """Return SentriAI's canonical severity from one scanner result.

    ``None`` means the stored JSON does not have the minimum shape expected
    from that scanner. ``unknown`` is different: the scanner evidence exists,
    but its original severity cannot be mapped safely.
    """
    if not isinstance(raw, dict) or not raw:
        return None
    if tool == "bandit":
        value = raw.get("issue_severity")
        if not isinstance(value, str):
            return None
        return {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(value.upper(), "unknown")
    if tool == "semgrep":
        extra = raw.get("extra")
        value = extra.get("severity") if isinstance(extra, dict) else None
        if not isinstance(value, str):
            return None
        # Semgrep severity aliases are not CVSS.
        return {"CRITICAL": "critical", "HIGH": "high", "ERROR": "high",
                "MEDIUM": "medium", "WARNING": "medium", "LOW": "low",
                "INFO": "low"}.get(value.upper(), "unknown")
    if tool == "zap":
        alert = raw.get("alert")
        if not isinstance(alert, dict) or "riskcode" not in alert:
            return None
        return {"3": "high", "2": "medium", "1": "low", "0": "informational"}.get(
            str(alert.get("riskcode")), "unknown")
    if tool == "osv-scanner":
        if not isinstance(raw.get("groups"), list):
            return None
        return osv_severity(raw)
    return None


def is_scanner_diagnostic(finding):
    """Classify scanner-origin alerts by documented tool and rule identifier."""
    if (str(getattr(finding, "tool", "") or "").lower() != "zap"
            or str(getattr(finding, "rule_id", "") or "").strip() != "10116"):
        return False
    try:
        raw = json.loads(getattr(finding, "raw_output", None) or "{}")
    except (TypeError, ValueError):
        return False
    alert = raw.get("alert") if isinstance(raw, dict) else None
    if not isinstance(alert, dict):
        return False
    raw_id = alert.get("pluginid", alert.get("pluginId"))
    return raw_id is None or str(raw_id).strip() == "10116"


def unverified_target_finding_count(findings):
    return sum(1 for item in findings
               if not is_scanner_diagnostic(item)
               and not scanner_evidence_state(item)["severity_consistent"])


def scanner_evidence_state(finding, raw=None):
    """Check stored severity against its persisted scanner JSON evidence.

    This checks SentriAI's presentation pipeline, not a cryptographic
    attestation of the external scanner binary.
    """
    raw_text = getattr(finding, "raw_output", None) or ""
    if raw is None:
        try:
            raw = json.loads(raw_text or "{}")
        except (TypeError, ValueError):
            raw = {}
    expected = normalized_scanner_severity(getattr(finding, "tool", None), raw)
    stored = getattr(finding, "severity", None)
    recorded_digest = getattr(finding, "evidence_sha256", None)
    calculated_digest = raw_evidence_sha256(raw_text)
    digest_present = isinstance(recorded_digest, str) and len(recorded_digest) == 64
    digest_consistent = (not digest_present or hmac.compare_digest(recorded_digest, calculated_digest))
    return {
        "source_present": expected is not None,
        "expected": expected,
        "severity_consistent": expected is not None and stored == expected and digest_consistent,
        "raw_sha256": calculated_digest,
        "digest_recorded": digest_present,
        "digest_consistent": digest_consistent,
        "digest_status": (
            "verified" if digest_present and digest_consistent else
            "missing" if not digest_present else "mismatch"
        ),
    }


def scanner_evidence_receipt(finding):
    """Return a safe evidence receipt without request bodies or source text."""
    raw_text = getattr(finding, "raw_output", None) or ""
    try:
        raw = json.loads(raw_text)
    except (TypeError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    state = scanner_evidence_state(finding, raw)
    receipt = {
        "schema": "sentriai-evidence-receipt/v1",
        "tool": getattr(finding, "tool", None),
        "rule_id": getattr(finding, "rule_id", None),
        "stored_severity": getattr(finding, "severity", None),
        "recomputed_severity": state["expected"],
        "severity_consistent": state["severity_consistent"],
        "raw_output_sha256": state["raw_sha256"],
        "digest_status": state["digest_status"],
        "source_fields": {},
    }
    if finding.tool == "bandit":
        issue_cwe = raw.get("issue_cwe") if isinstance(raw.get("issue_cwe"), dict) else {}
        receipt["source_fields"] = {
            "issue_severity": raw.get("issue_severity"),
            "issue_confidence": raw.get("issue_confidence"),
            "test_id": raw.get("test_id"),
            "issue_cwe_id": issue_cwe.get("id"),
        }
    elif finding.tool == "semgrep":
        extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        receipt["source_fields"] = {
            "check_id": raw.get("check_id"),
            "rule_severity": extra.get("severity"),
            "cwe": metadata.get("cwe"),
        }
    elif finding.tool == "zap":
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        receipt["source_fields"] = {
            "plugin_id": alert.get("pluginId"),
            "alert_ref": alert.get("alertRef"),
            "riskcode": alert.get("riskcode"),
            "confidence": alert.get("confidence"),
            "cwe_id": alert.get("cweid"),
            "wasc_id": alert.get("wascid"),
        }
    elif finding.tool == "osv-scanner":
        receipt["source_fields"] = {
            "groups": [
                {"max_severity": group.get("max_severity"), "ids": group.get("ids")}
                for group in raw.get("groups", [])
                if isinstance(group, dict)
            ][:20],
        }
    return receipt


def finding_admission_evidence(finding, *, current_repository_generation=None,
                               current_dast_target=None):
    """Return the concrete checks used to admit one finding to a current view.

    The result is deliberately derived from the stored run and raw scanner
    record.  It gives the UI a compact audit trail without exposing the raw
    payload, code snippet, cookie, or request body.
    """
    raw_text = getattr(finding, "raw_output", None) or ""
    try:
        raw = json.loads(raw_text)
    except (TypeError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    state = scanner_evidence_state(finding, raw)
    tool = getattr(finding, "tool", "") or "scanner"
    rule_id = getattr(finding, "rule_id", None) or ""
    identifier = rule_id
    source_fields = []

    def _value(value, limit=180):
        if value is None:
            return "không có"
        text = str(value).replace("\n", " ").strip()
        return text if len(text) <= limit else f"{text[:limit - 1]}…"

    if tool == "bandit":
        identifier = raw.get("test_id") or rule_id
        source_fields = [
            ("test_id", _value(raw.get("test_id"))),
            ("issue_severity", _value(raw.get("issue_severity"))),
            ("issue_confidence", _value(raw.get("issue_confidence"))),
        ]
    elif tool == "semgrep":
        extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
        identifier = raw.get("check_id") or rule_id
        source_fields = [
            ("check_id", _value(raw.get("check_id"))),
            ("extra.severity", _value(extra.get("severity"))),
        ]
    elif tool == "zap":
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        identifier = alert.get("pluginid") or alert.get("pluginId") or alert.get("alertRef") or rule_id
        source_fields = [
            ("alert.pluginId", _value(alert.get("pluginid") or alert.get("pluginId"))),
            ("alert.riskcode", _value(alert.get("riskcode"))),
            ("alert.confidence", _value(alert.get("confidence"))),
        ]
    elif tool == "osv-scanner":
        scores = osv_score_groups(raw)
        if scores:
            score, ids = max(scores, key=lambda item: item[0])
        else:
            score, ids = None, []
        identifier = ", ".join(ids[:2]) or rule_id
        source_fields = [
            ("groups[].max_severity", _value(f"{score:g}" if score is not None else None)),
            ("groups[].ids", _value(", ".join(ids[:3]) if ids else None)),
        ]

    fingerprint = (getattr(finding, "fingerprint", None) or "").strip()
    identity_present = bool(fingerprint and identifier)
    run = getattr(finding, "scan_run", None)
    scan_scope = getattr(run, "scan_scope", None)
    display_number = getattr(run, "display_number", None)
    in_current_scope = False
    scope_text = "Không xác định lượt quét"
    if scan_scope == "code":
        current_generation = (
            current_repository_generation is not None
            and getattr(run, "repository_generation", None) == current_repository_generation
        )
        is_full = getattr(run, "scan_mode", "full") == "full"
        if current_generation and is_full:
            in_current_scope = True
            scope_text = f"Full Code Scan #{display_number} · repository hiện tại"
        elif current_generation:
            scope_text = f"Changed Code Scan #{display_number} · chỉ phạm vi file thay đổi"
        else:
            scope_text = f"Code Scan #{display_number} · repository generation cũ"
    elif scan_scope == "dast":
        target_snapshot = getattr(run, "dast_target_snapshot", None)
        if target_snapshot and current_dast_target and target_snapshot == current_dast_target:
            in_current_scope = True
            scope_text = f"DAST {(getattr(run, 'scan_profile', None) or 'legacy').capitalize()} #{display_number} · target hiện tại"
        elif target_snapshot:
            scope_text = f"DAST #{display_number} · target snapshot cũ"
        else:
            scope_text = f"DAST #{display_number} · chưa lưu target snapshot"

    severity_label = (
        f"{getattr(finding, 'severity', 'unknown').capitalize()} khớp mức tái tính từ raw output"
        if state["severity_consistent"] else
        "Mức lưu không khớp raw output"
    )
    return {
        "accepted": bool(state["severity_consistent"] and identity_present and in_current_scope
                         and not is_scanner_diagnostic(finding)),
        "raw": {
            "passed": state["source_present"],
            "storage": (
                f"JSON output từ {tool} → finding #{getattr(finding, 'id', '?')} · raw_output"
            ),
            "source_fields": source_fields,
        },
        "identity": {
            "passed": identity_present,
            "text": (
                f"{identifier} · fingerprint {fingerprint[:12]}…"
                if identity_present else "Thiếu rule/test ID hoặc fingerprint"
            ),
        },
        "scope": {"passed": in_current_scope, "text": scope_text},
        "severity": {"passed": state["severity_consistent"], "text": severity_label},
    }


def severity_evidence(finding):
    try:
        raw = json.loads(finding.raw_output or "{}")
    except (TypeError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    result = {"original": "Không có dữ liệu", "reason": "Chưa đủ dữ liệu để giải thích mức gốc.",
              "reference": None, "confidence": None, "cwe": None, "vectors": [],
              "verification": "Chưa tự động xác minh khai thác hoặc liên kết SAST–DAST.",
              "calculation": {
                  "source": "Không đọc được trường mức độ từ JSON scanner đã lưu.",
                  "rule": "Không có quy tắc quy đổi khi thiếu dữ liệu nguồn.",
                  "result": "Chưa xác định.",
              }}
    state = scanner_evidence_state(finding, raw)
    result.update(source_present=state["source_present"],
                  severity_consistent=state["severity_consistent"],
                  expected_severity=state["expected"])
    if finding.tool == "bandit":
        issue_cwe = raw.get("issue_cwe") if isinstance(raw.get("issue_cwe"), dict) else {}
        raw_severity = raw.get("issue_severity")
        result.update(original=raw.get("issue_severity") or "Không có dữ liệu",
                      confidence=raw.get("issue_confidence"),
                      cwe=f"CWE-{issue_cwe['id']}" if issue_cwe.get("id") else None,
                      reason="SentriAI quy đổi trực tiếp HIGH/MEDIUM/LOW từ Bandit; confidence không phải mức độ.",
                      reference="https://bandit.readthedocs.io/en/latest/formatters/json.html",
                      calculation={
                          "source": f"issue_severity = {raw_severity or 'không có'} trong JSON Bandit.",
                          "rule": "HIGH → High; MEDIUM → Medium; LOW → Low. issue_confidence chỉ nói độ tin cậy của phát hiện.",
                          "result": (
                              f"{raw_severity.upper()} → {normalized_scanner_severity('bandit', raw).capitalize()}"
                              if isinstance(raw_severity, str) and normalized_scanner_severity("bandit", raw)
                              else "Chưa xác định vì Bandit không trả issue_severity hợp lệ."
                          ),
                      })
    elif finding.tool == "semgrep":
        extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        raw_severity = extra.get("severity")
        result.update(original=extra.get("severity") or "Không có dữ liệu",
                      cwe=metadata.get("cwe"),
                      reason="Severity do rule Semgrep trả về: CRITICAL → Critical; HIGH hoặc ERROR → High; MEDIUM hoặc WARNING → Medium; LOW hoặc INFO → Low. ERROR/WARNING/INFO là nhãn tương thích cũ do Semgrep quy định; không phải điểm CVSS.",
                      reference="https://semgrep.dev/docs/writing-rules/rule-syntax",
                      calculation={
                          "source": f"extra.severity = {raw_severity or 'không có'} trong JSON của rule Semgrep.",
                          "rule": "CRITICAL → Critical; HIGH hoặc ERROR → High; MEDIUM hoặc WARNING → Medium; LOW hoặc INFO → Low.",
                          "result": (
                              f"{raw_severity.upper()} → {normalized_scanner_severity('semgrep', raw).capitalize()}"
                              if isinstance(raw_severity, str) and normalized_scanner_severity("semgrep", raw)
                              else "Chưa xác định vì Semgrep không trả extra.severity hợp lệ."
                          ),
                      })
    elif finding.tool == "zap":
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        riskcode = alert.get("riskcode")
        result.update(original=alert.get("riskdesc") or alert.get("riskcode") or "Không có dữ liệu",
                      confidence=alert.get("confidence"),
                      cwe=f"CWE-{alert['cweid']}" if alert.get("cweid") not in (None, "", "0", 0) else None,
                      reason="Dựa trên riskcode của ZAP: 3 High, 2 Medium, 1 Low, 0 Informational; ZAP không tự gán Critical.",
                      reference="https://www.zaproxy.org/docs/desktop/start/features/alerts/",
                      calculation={
                          "source": f"alert.riskcode = {riskcode if riskcode is not None else 'không có'} trong JSON alert của ZAP.",
                          "rule": "3 → High; 2 → Medium; 1 → Low; 0 → Informational. ZAP không có mức Critical.",
                          "result": (
                              f"{riskcode} → {normalized_scanner_severity('zap', raw).capitalize()}"
                              if normalized_scanner_severity("zap", raw)
                              else "Chưa xác định vì ZAP không trả riskcode hợp lệ."
                          ),
                      })
    elif finding.tool == "osv-scanner":
        scores = osv_score_groups(raw)
        if scores:
            score, ids = max(scores, key=lambda item: item[0])
            score_values = ", ".join(f"{value:g}" for value, _ids in scores)
            result.update(original=f"max_severity {score:g}",
                          reason=f"Điểm tối đa do OSV trả về: {score:g}; nhóm ID: {', '.join(ids) if ids else 'không được cung cấp'}. Theo thang CVSS v3.1 (Bảng 14): 9–10 Critical, 7–<9 High, 4–<7 Medium, >0–<4 Low; 0 hoặc thiếu điểm là chưa xác định. Cần đối chiếu phiên bản/vector CVSS trong nguồn; không suy ra điểm cho từng CVE.")
            result["calculation"] = {
                "source": (
                    "groups[].max_severity trong JSON OSV-Scanner: "
                    f"{score_values}. Giá trị này do dữ liệu advisory/OSV trả về, SentriAI không tự chấm CVSS."
                ),
                "rule": "Lấy điểm lớn nhất giữa các groups[].max_severity; 9–10 → Critical, 7–<9 → High, 4–<7 → Medium, >0–<4 → Low.",
                "result": (
                    f"max({score_values}) = {score:g} → "
                    f"{normalized_scanner_severity('osv-scanner', raw).capitalize()}"
                ),
            }
            vulnerabilities = raw.get("vulnerabilities") if isinstance(raw.get("vulnerabilities"), list) else []
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict) or vulnerability.get("id") not in ids:
                    continue
                severities = vulnerability.get("severity") if isinstance(vulnerability.get("severity"), list) else []
                for severity in severities:
                    if isinstance(severity, dict) and isinstance(severity.get("type"), str) and isinstance(severity.get("score"), str):
                        result["vectors"].append(f"{vulnerability['id']} · {severity['type']}: {severity['score'][:200]}")
                        if len(result["vectors"]) >= 5:
                            break
                if len(result["vectors"]) >= 5:
                    break
        else:
            result.update(reason="OSV không cung cấp max_severity hợp lệ; không thể suy ra Low hay CVSS. Lần quét cũ có thể đã lưu nhãn Low; cần quét lại để cập nhật.")
        result["reference"] = "https://google.github.io/osv-scanner/output/"
    expected = state["expected"]
    if not state["source_present"]:
        result["verification"] = "Thiếu hoặc sai cấu trúc raw output của scanner; bản ghi không được dùng cho số liệu tổng hợp."
    elif not state["severity_consistent"]:
        result["verification"] = "Mức lưu không khớp mức tái tính từ raw output; bản ghi không được dùng cho số liệu tổng hợp."
    else:
        result["verification"] = "Mức lưu được tái tính khớp raw output của scanner; chưa tự động xác minh khả năng khai thác."
    if expected and getattr(finding, "severity", None) and finding.severity != expected:
        result["reason"] += f" Mức đang lưu khác quy tắc hiện tại ({expected}); kết quả cũ chưa tự thay đổi."
    return result
