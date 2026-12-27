"""Cooperative upper bounds for a background job, independent of tool settings."""
import json
import subprocess
import time
from contextvars import ContextVar
from datetime import datetime, timezone

from models import ScanRun
from scanning.scan_errors import ScanStopped

scan_stop_check = ContextVar("sentriai_scan_stop_check", default=None)
job_lifetime = ContextVar("sentriai_job_lifetime", default=None)


def bounded_job_wait(cap):
    lifetime = job_lifetime.get()
    if lifetime is None:
        return cap
    check = scan_stop_check.get()
    if check and check():
        raise ScanStopped()
    return lifetime.wait(cap)


LIMITS = (120, 300)
# A soft allowance for the existing five-second container stop grace period.
# Cleanup and storage must still finish safely even when they take longer.
CLOSE_ALLOWANCE = 5
END_LABELS = {
    "task_limit": "Đã đạt mốc dừng tác vụ",
    "closing_budget": "Dừng để dành thời gian kết thúc an toàn",
    "storage_error": "Không lưu được kết quả",
    "execution_error": "Lỗi thực thi",
    "tool_timeout": "Công cụ hết thời gian chờ",
    "unconfirmed": "Chưa xác nhận được công cụ đã dừng",
    "invalid_report": "Báo cáo không hợp lệ",
    "interrupted": "Tác vụ bị gián đoạn khi khởi động lại",
}


STATUS_LABELS = {
    "completed": "Hoàn tất", "partial": "Hoàn tất một phần", "stopped": "Đã dừng",
    "failed": "Thất bại", "queued": "Đang chờ quét", "running": "Đang quét",
    "stopping": "Đang dừng", "cancelling": "Đang hủy", "cancelled": "Đã hủy",
}


def task_note(run):
    limit = getattr(run, "task_limit_seconds", None)
    reason = END_LABELS.get(getattr(run, "task_end_reason", None))
    if limit in LIMITS:
        duration = f"{limit // 60} phút"
        if reason:
            return f"{reason} · Mục tiêu toàn tác vụ {duration}"
        return f"Mục tiêu toàn tác vụ · {duration}"
    return reason or ""


def is_timeout(exc):
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
            return True
        exc = exc.__cause__
    return False


class TaskLifetime:
    def __init__(self, seconds, *, clock=None):
        if seconds is not None and seconds not in LIMITS:
            raise ValueError("Mốc dừng tác vụ không hợp lệ.")
        self.reached = False
        self.clock = clock or time.monotonic
        self.limit = seconds
        self.start = self.clock()
        self.deadline = self.start + seconds if seconds is not None else None
        self.events = {}
        self.runner = None

    def mark(self, event):
        if event not in self.events:
            self.events[event] = round(max(0, self.clock() - self.start), 3)

    def remaining(self):
        return None if self.deadline is None else max(0, self.deadline - self.clock())

    def work_remaining(self):
        left = self.remaining()
        if left is not None and "tool_started" in self.events and "tool_finished" not in self.events:
            return max(0, left - CLOSE_ALLOWANCE)
        return left

    def expired(self):
        return self.deadline is not None and self.clock() >= self.deadline

    def wait(self, cap):
        """Shorten a bounded wait, but never turn a zero budget into an unlimited wait."""
        left = self.work_remaining()
        return cap if left is None else min(cap, max(0.01, left))

    def snapshot(self):
        # Timestamps remain available for legacy readers. Never invent a missing boundary.
        times = self.events
        intervals = {}
        for name, start, ends in (
            ("preparation", "preparation_started", ("preparation_finished",)),
            ("tool", "tool_started", ("stop_started", "tool_finished")),
            ("process", "process_started", ("stop_started", "process_returned")),
            ("shutdown", "stop_started", ("stop_confirmed", "stop_unconfirmed")),
            ("processing", "processing_started", ("processing_finished",)),
            ("storage", "saving_started", ("results_ready",)),
        ):
            end = next((key for key in ends if key in times), None)
            if start in times and end and times[end] >= times[start]:
                intervals[name] = round(times[end] - times[start], 3)
        return json.dumps({"version": 2, "limit_seconds": self.limit,
                           "elapsed_at": times, "durations": intervals}, separators=(",", ":"))

    def stop_due(self, session, project_id, run_id, *, closing=False):
        if self.reached:
            return True
        if self.work_remaining() != 0 and not (closing and self.remaining() is not None
                                               and self.remaining() <= CLOSE_ALLOWANCE):
            return False
        reason = "task_limit" if self.expired() else "closing_budget"
        # A manual stop, cancellation or terminal state takes precedence.
        with session.no_autoflush:
            changed = session.query(ScanRun).filter_by(
                id=run_id, project_id=project_id, status="running",
            ).update({ScanRun.status: "stopping", ScanRun.task_end_reason: reason},
                     synchronize_session=False)
        if changed:
            self.mark("stop_requested")
            session.commit()
            self.reached = True
        return True


def progress_snapshot(row, tools, now=None):
    def utc(value):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

    def elapsed(start, end):
        if start is None or end is None:
            return None
        return max(0, int((utc(end) - utc(start)).total_seconds()))

    now = now or datetime.now(timezone.utc)
    end = row.finished_at or (now if row.status in {"running", "stopping", "cancelling", "queued"} else None)
    # Legacy queue rows may have received an ORM timestamp before the claim.
    start = None if row.status == "queued" else row.started_at
    queue = elapsed(row.created_at, start or end)
    runtime = elapsed(start, end)
    limit = row.task_limit_seconds
    remaining = max(0, limit - runtime) if runtime is not None and limit in LIMITS else None
    phase = None
    try:
        timeline = json.loads(getattr(row, "task_timing_json", None) or "{}")
        events = timeline.get("elapsed_at") if isinstance(timeline, dict) else None
    except (ValueError, TypeError):
        events = None
    events = events if isinstance(events, dict) else {}
    if row.status == "queued":
        phase = "Đang chờ thực thi"
    elif row.status == "cancelling":
        phase = "Đang hủy lượt quét"
    elif row.status in {"running", "stopping"} and "saving_started" in events:
        phase = "Đang lưu kết quả"
        remaining = None
    elif row.status in {"running", "stopping"} and "processing_started" in events:
        phase = "Đang xử lý kết quả"
        remaining = None
    elif row.status == "stopping":
        phase = "Đang dừng và lưu kết quả"
    elif row.status == "running":
        if tools and all(tool.status != "running" for tool in tools) and row.scan_scope == "dast":
            phase = "Đang xử lý kết quả"
            remaining = None
        elif remaining == 0:
            phase = "Đã đến mốc dừng, đang chờ xác nhận"
        elif not tools:
            phase = "Đang chuẩn bị"
        elif row.scan_scope == "dast" and not row.has_preflight:
            phase = "Đang kiểm tra điều kiện quét"
        elif any(tool.status == "running" for tool in tools):
            phase = "Đang chạy công cụ"
        else:
            phase = "Đang xử lý tác vụ"
    result = {"status": row.status, "phase": phase, "queue_seconds": queue,
              "elapsed_seconds": runtime, "remaining_seconds": remaining,
              "limit_seconds": limit, "end_reason": row.task_end_reason,
              "total_seconds": elapsed(row.created_at, end)}
    if row.status != "running" and row.task_end_reason != "task_limit":
        result["remaining_seconds"] = None
    return result
