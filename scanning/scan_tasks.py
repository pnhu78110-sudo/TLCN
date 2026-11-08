"""Optional Celery entry point for production scan workers.

Run with: celery -A scanning.scan_tasks.celery worker --loglevel=info
"""

import os

from celery import Celery

celery = Celery(
    "secpipe",
    broker=os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0"),
    backend=os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/1"),
)


@celery.task(name="secpipe.run_scan")
def run_scan_task(project_id: int, scan_run_id: int):
    from app import _run_scan_in_background
    _run_scan_in_background(project_id, scan_run_id)
