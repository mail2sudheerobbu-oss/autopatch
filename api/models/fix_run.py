"""FixRun model — result of the Fix Engine for a scan job."""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, JSON, ForeignKey, Float, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from api.database import Base


class FixRun(Base):
    __tablename__ = "fix_runs"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    scan_job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scan_jobs.id"), nullable=False, unique=True)
    shadow_branch: Mapped[str] = mapped_column(String(512), nullable=False)
    base_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    pr_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    pr_number: Mapped[str | None] = mapped_column(String(50), nullable=True)
    pr_title: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    before_after_diff: Mapped[dict] = mapped_column(JSON, default=dict)    # {file: {before: str, after: str}}
    fixes_applied: Mapped[int] = mapped_column(default=0)
    fixes_skipped: Mapped[int] = mapped_column(default=0)
    fix_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)   # 0.0 - 1.0
    has_breaking_changes: Mapped[bool] = mapped_column(Boolean, default=False)
    breaking_change_details: Mapped[list] = mapped_column(JSON, default=list)
    commit_sha: Mapped[str | None] = mapped_column(String(100), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="pending")  # pending | pushed | pr_created | failed
    error_message: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    report_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)  # S3/GCS report link
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    scan_job: Mapped["ScanJob"] = relationship(back_populates="fix_run")

    def __repr__(self) -> str:
        return f"<FixRun {self.shadow_branch} [{self.status}]>"
