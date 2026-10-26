"""Explain scanner grades without inventing a CVSS score or exploit proof."""
import json
import math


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
        # Semgrep supports current severity names and the older compatible
        # ERROR/WARNING/INFO aliases. Preserve CRITICAL; none of these are CVSS.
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


def scanner_evidence_state(finding, raw=None):
    """Check stored severity against its persisted scanner JSON evidence.

    This checks SentriAI's presentation pipeline, not a cryptographic
    attestation of the external scanner binary.
    """
    if raw is None:
        try:
            raw = json.loads(finding.raw_output or "{}")
        except (TypeError, ValueError):
            raw = {}
    expected = normalized_scanner_severity(getattr(finding, "tool", None), raw)
    stored = getattr(finding, "severity", None)
    return {
        "source_present": expected is not None,
        "expected": expected,
        "severity_consistent": expected is not None and stored == expected,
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
              "verification": "Chưa tự động xác minh khai thác hoặc liên kết SAST–DAST."}
    state = scanner_evidence_state(finding, raw)
    result.update(source_present=state["source_present"],
                  severity_consistent=state["severity_consistent"],
                  expected_severity=state["expected"])
    if finding.tool == "bandit":
        issue_cwe = raw.get("issue_cwe") if isinstance(raw.get("issue_cwe"), dict) else {}
        result.update(original=raw.get("issue_severity") or "Không có dữ liệu",
                      confidence=raw.get("issue_confidence"),
                      cwe=f"CWE-{issue_cwe['id']}" if issue_cwe.get("id") else None,
                      reason="SentriAI quy đổi trực tiếp HIGH/MEDIUM/LOW từ Bandit; confidence không phải mức độ.",
                      reference="https://bandit.readthedocs.io/en/latest/formatters/json.html")
    elif finding.tool == "semgrep":
        extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        result.update(original=extra.get("severity") or "Không có dữ liệu",
                      cwe=metadata.get("cwe"),
                      reason="Severity do rule Semgrep trả về: CRITICAL → Critical; HIGH hoặc ERROR → High; MEDIUM hoặc WARNING → Medium; LOW hoặc INFO → Low. ERROR/WARNING/INFO là nhãn tương thích cũ do Semgrep quy định; không phải điểm CVSS.",
                      reference="https://semgrep.dev/docs/writing-rules/rule-syntax")
    elif finding.tool == "zap":
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        result.update(original=alert.get("riskdesc") or alert.get("riskcode") or "Không có dữ liệu",
                      confidence=alert.get("confidence"),
                      cwe=f"CWE-{alert['cweid']}" if alert.get("cweid") not in (None, "", "0", 0) else None,
                      reason="Dựa trên riskcode của ZAP: 3 High, 2 Medium, 1 Low, 0 Informational; ZAP không tự gán Critical.",
                      reference="https://www.zaproxy.org/docs/desktop/start/features/alerts/")
    elif finding.tool == "osv-scanner":
        scores = osv_score_groups(raw)
        if scores:
            score, ids = max(scores, key=lambda item: item[0])
            result.update(original=f"max_severity {score:g}",
                          reason=f"Điểm tối đa do OSV trả về: {score:g}; nhóm ID: {', '.join(ids) if ids else 'không được cung cấp'}. Theo thang CVSS v3.1 (Bảng 14): 9–10 Critical, 7–<9 High, 4–<7 Medium, >0–<4 Low; 0 hoặc thiếu điểm là chưa xác định. Cần đối chiếu phiên bản/vector CVSS trong nguồn; không suy ra điểm cho từng CVE.")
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
