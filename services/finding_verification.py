"""Evidence-gated re-scan checks for human finding verification."""

import json

from models import ScanRun, ScanToolRun
from scanning.severity_evidence import scanner_evidence_state


def _auth_snapshot(run):
    """Return only the non-secret auth facts needed to compare DAST runs."""
    try:
        value = json.loads(run.dast_preflight_json or "{}")
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    return tuple(value.get(field) for field in ("auth_mode", "auth_status", "auth_verify_url"))


def _same_dast_configuration(original, candidate) -> bool:
    """Prevent a different target/profile/auth context from verifying a finding."""
    fields = (
        "scan_profile", "dast_target_snapshot", "dast_target_type",
        "dast_web_discovery", "dast_scan_preset",
    )
    if any(getattr(original, field) != getattr(candidate, field) for field in fields):
        return False
    original_auth, candidate_auth = _auth_snapshot(original), _auth_snapshot(candidate)
    return original_auth is not None and candidate_auth is not None and original_auth == candidate_auth


def rescan_verification_state(session, finding) -> dict:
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

    candidates = (session.query(ScanRun)
                  .filter(
                      ScanRun.project_id == original.project_id,
                      ScanRun.repository_generation == original.repository_generation,
                      ScanRun.scan_scope == original.scan_scope,
                      ScanRun.status == "completed",
                      ScanRun.created_at > original.created_at,
                  )
                  .order_by(ScanRun.created_at.desc()).all())
    if original.scan_scope == "code":
        candidates = [run for run in candidates if run.scan_mode == "full"]
    else:
        candidates = [run for run in candidates if _same_dast_configuration(original, run)]
    if not candidates:
        base.update(
            state="no_compatible_rescan",
            message=("Chưa có lượt quét hoàn tất mới với cùng phạm vi/cấu hình. "
                     "Code Scan cần là lượt toàn repo; DAST cần cùng target, profile và trạng thái đăng nhập."),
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

    matching = [item for item in candidate.findings if item.fingerprint == finding.fingerprint]
    if any(scanner_evidence_state(item).get("severity_consistent") for item in matching):
        base.update(
            state="still_present",
            message=(f"Lượt quét #{candidate.display_number} vẫn quan sát finding cùng fingerprint. "
                     "Hệ thống sẽ đưa finding về Đang xử lý, không cho xác minh đã sửa."),
        )
        return base
    if matching:
        base.update(
            state="candidate_evidence_invalid",
            message=(f"Lượt quét #{candidate.display_number} có finding cùng fingerprint nhưng evidence chưa hợp lệ; "
                     "hãy quét lại trước khi xác minh."),
        )
        return base
    base.update(
        state="not_observed", can_verify=True,
        message=(f"Lượt quét #{candidate.display_number} đã hoàn tất; {finding.tool} không còn quan sát "
                 "fingerprint này. Owner có thể review rồi xác minh đã sửa."),
    )
    return base
