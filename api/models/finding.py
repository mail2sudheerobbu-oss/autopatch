"""Finding model — a single CVE/vulnerability found in a scan."""
import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, JSON, ForeignKey, Float
from sqlalchemy.orm import Mapped, mapped_column, relationship
from api.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    scan_job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scan_jobs.id"), nullable=False, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)  # CVE-2024-xxxxx
    ghsa_id: Mapped[str | None] = mapped_column(String(50), nullable=True)              # GHSA-xxxxx
    osv_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    package_name: Mapped[str] = mapped_column(String(512), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(50), nullable=False)                  # npm | pypi | maven | go
    current_version: Mapped[str] = mapped_column(String(100), nullable=False)
    affected_versions: Mapped[str | None] = mapped_column(String(500), nullable=True)   # semver range
    fixed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)                   # CRITICAL|HIGH|MEDIUM|LOW
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(100), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)              # Exploit prediction
    is_exploitable: Mapped[bool] = mapped_column(default=False)
    title: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    description: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    advisory_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False)                    # nvd | osv | snyk | custom
    is_direct: Mapped[bool] = mapped_column(default=True)                              # False = transitive dep
    status: Mapped[str] = mapped_column(String(30), default="open")                    # open | fixed | ignored | wont_fix
    fix_applied: Mapped[bool] = mapped_column(default=False)
    raw_data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    scan_job: Mapped["ScanJob"] = relationship(back_populates="findings")

    def __repr__(self) -> str:
        return f"<Finding {self.cve_id or self.ghsa_id} {self.package_name}@{self.current_version}>"
