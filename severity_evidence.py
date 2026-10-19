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
                      reason="Quy ước SentriAI: ERROR → High, WARNING → Medium, INFO → Low; không phải điểm CVSS.",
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
                          reason=f"Điểm tối đa do OSV trả về: {score:g}; nhóm ID: {', '.join(ids) if ids else 'không được cung cấp'}. Quy ước: 9–10 Critical, 7–<9 High, 4–<7 Medium, >0–<4 Low; 0 hoặc thiếu điểm là chưa xác định. Cần đối chiếu phiên bản/vector CVSS trong nguồn; không suy ra điểm cho từng CVE.")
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
    expected = None
    if finding.tool == "osv-scanner":
        expected = osv_severity(raw)
    elif finding.tool == "bandit":
        expected = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(raw.get("issue_severity"))
    elif finding.tool == "semgrep":
        expected = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get((raw.get("extra") or {}).get("severity")) if isinstance(raw.get("extra"), dict) else None
    elif finding.tool == "zap":
        expected = {"3": "high", "2": "medium", "1": "low", "0": "informational"}.get(str((raw.get("alert") or {}).get("riskcode"))) if isinstance(raw.get("alert"), dict) else None
    if expected and getattr(finding, "severity", None) and finding.severity != expected:
        result["reason"] += f" Mức đang lưu khác quy tắc hiện tại ({expected}); kết quả cũ chưa tự thay đổi."
    return result
