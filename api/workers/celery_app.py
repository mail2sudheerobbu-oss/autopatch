"""Celery application setup."""
from celery import Celery
from api.config import settings

celery_app = Celery(
    "autopatch",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["api.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_routes={
        "api.workers.tasks.run_scan_pipeline": {"queue": "scans"},
        "api.workers.tasks.trigger_scheduled_scans": {"queue": "scheduler"},
    },
    beat_schedule={
        "scheduled-scans-every-hour": {
            "task": "api.workers.tasks.trigger_scheduled_scans",
            "schedule": 3600.0,
        },
    },
)
