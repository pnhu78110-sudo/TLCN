"""Shared presentation of scan timestamps and durations."""

from datetime import timezone
from zoneinfo import ZoneInfo

VIETNAM_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def format_vietnam_time(value, format_string="%d/%m/%Y %H:%M"):
    """SQLite drops timezone metadata, so stored timestamps are treated as UTC."""
    if value is None:
        return "-"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(VIETNAM_TZ).strftime(format_string)


def format_scan_duration(scan_run):
    """Render elapsed wall time for one persisted scan without exposing logs."""
    if not scan_run or not scan_run.started_at or not scan_run.finished_at:
        return "Đang chờ" if scan_run and scan_run.status == "queued" else "-"
    started_at, finished_at = scan_run.started_at, scan_run.finished_at
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    if finished_at.tzinfo is None:
        finished_at = finished_at.replace(tzinfo=timezone.utc)
    total_seconds = max(0, int((finished_at - started_at).total_seconds()))
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    if hours:
        return f"{hours} giờ {minutes:02d} phút"
    if minutes:
        return f"{minutes} phút {seconds:02d} giây"
    return f"{seconds} giây"
