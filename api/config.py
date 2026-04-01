"""
AutoPatch Platform — Central Configuration
Loads all settings from environment variables with sensible defaults.
"""
from pydantic_settings import BaseSettings
from typing import Optional, List


class Settings(BaseSettings):
    # ── App ──────────────────────────────────────────────────────────
    APP_NAME: str = "AutoPatch"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    ENVIRONMENT: str = "production"  # production | demo | development

    # ── Database ─────────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql+asyncpg://autopatch:autopatch@localhost:5432/autopatch"
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20

    # ── Redis / Queue ────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # ── GitHub Integration ────────────────────────────────────────────
    GITHUB_APP_ID: Optional[str] = None
    GITHUB_APP_PRIVATE_KEY: Optional[str] = None      # PEM key content
    GITHUB_WEBHOOK_SECRET: Optional[str] = None
    GITHUB_API_URL: str = "https://api.github.com"    # Override for GHE

    # ── Bitbucket Integration ─────────────────────────────────────────
    BITBUCKET_CLIENT_ID: Optional[str] = None
    BITBUCKET_CLIENT_SECRET: Optional[str] = None
    BITBUCKET_WEBHOOK_SECRET: Optional[str] = None
    BITBUCKET_API_URL: str = "https://api.bitbucket.org/2.0"

    # ── CVE Intelligence Sources ──────────────────────────────────────
    NVD_API_KEY: Optional[str] = None
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    OSV_API_URL: str = "https://api.osv.dev/v1"
    SNYK_API_TOKEN: Optional[str] = None
    SNYK_API_URL: str = "https://api.snyk.io/rest"
    SONATYPE_OSS_API_URL: str = "https://ossindex.sonatype.org/api/v3"
    CUSTOM_FEED_URL: Optional[str] = None
    CUSTOM_FEED_TOKEN: Optional[str] = None
    CVE_CACHE_TTL_SECONDS: int = 3600  # 1 hour

    # ── LLM / AI Agent ────────────────────────────────────────────────
    ANTHROPIC_API_KEY: Optional[str] = None
    LLM_MODEL: str = "claude-sonnet-4-6"
    LLM_MAX_TOKENS: int = 4096

    # ── Scanner Settings ──────────────────────────────────────────────
    SCANNER_TIMEOUT_SECONDS: int = 300
    SCANNER_SANDBOX_IMAGE: str = "autopatch/scanner-sandbox:latest"
    MAX_CONCURRENT_SCANS: int = 10

    # ── Fix Engine ────────────────────────────────────────────────────
    FIX_CONFIDENCE_THRESHOLD: float = 0.70   # Min confidence to auto-push
    MAX_FIX_ATTEMPTS: int = 3

    # ── Git / SCM ─────────────────────────────────────────────────────
    SHADOW_BRANCH_PREFIX: str = "autopatch/fix"
    BOT_COMMIT_NAME: str = "AutoPatch Bot"
    BOT_COMMIT_EMAIL: str = "autopatch-bot@noreply.autopatch.dev"

    # ── Object Storage ────────────────────────────────────────────────
    S3_BUCKET: Optional[str] = None
    S3_REGION: str = "us-east-1"
    AWS_ACCESS_KEY_ID: Optional[str] = None
    AWS_SECRET_ACCESS_KEY: Optional[str] = None

    # ── Security ──────────────────────────────────────────────────────
    SECRET_KEY: str = "change-me-in-production-use-256-bit-random"
    API_KEY_HEADER: str = "X-AutoPatch-Key"
    ALLOWED_HOSTS: List[str] = ["*"]

    # ── Demo Mode ─────────────────────────────────────────────────────
    DEMO_MODE: bool = False
    DEMO_MOCK_CVE_DATA: bool = True

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
