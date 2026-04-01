"""Tenant model — one per GitHub org or Bitbucket workspace."""
import uuid
from datetime import datetime
from sqlalchemy import String, Boolean, DateTime, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from api.database import Base


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    scm_type: Mapped[str] = mapped_column(String(50), nullable=False)   # github | bitbucket
    scm_org_id: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    scm_org_name: Mapped[str] = mapped_column(String(255), nullable=False)
    installation_id: Mapped[str] = mapped_column(String(255), nullable=True)   # GitHub App installation
    access_token_enc: Mapped[str] = mapped_column(String(2048), nullable=True)  # Encrypted
    policy_defaults: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    repositories: Mapped[list["Repository"]] = relationship(back_populates="tenant", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Tenant {self.scm_org_name} ({self.scm_type})>"
