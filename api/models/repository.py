"""Repository model — a watched repo within a tenant."""
import uuid
from datetime import datetime
from sqlalchemy import String, Boolean, DateTime, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from api.database import Base


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    scm_repo_id: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(512), nullable=False)   # owner/repo
    default_branch: Mapped[str] = mapped_column(String(255), default="main")
    clone_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    languages: Mapped[list] = mapped_column(JSON, default=list)          # ["python", "javascript"]
    policy_overrides: Mapped[dict] = mapped_column(JSON, default=dict)   # .autopatch.yml contents
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    tenant: Mapped["Tenant"] = relationship(back_populates="repositories")
    scan_jobs: Mapped[list["ScanJob"]] = relationship(back_populates="repository", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Repository {self.full_name}>"
