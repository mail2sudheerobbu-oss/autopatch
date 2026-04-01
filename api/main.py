"""
AutoPatch Platform — FastAPI Application Entry Point
"""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from api.config import settings
from api.database import init_db
from api.routers import webhooks

logging.basicConfig(
    level=logging.DEBUG if settings.DEBUG else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle."""
    logger.info(f"Starting {settings.APP_NAME} v{settings.APP_VERSION} [{settings.ENVIRONMENT}]")
    await init_db()
    yield
    logger.info("Shutting down AutoPatch")


app = FastAPI(
    title="AutoPatch",
    description="Agentic CVE & Dependency Remediation Platform",
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG or settings.DEMO_MODE else None,
    redoc_url="/redoc" if settings.DEBUG or settings.DEMO_MODE else None,
)

# Middleware
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_HOSTS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(webhooks.router)


@app.get("/", tags=["Health"])
async def root():
    return {
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "status": "operational",
    }


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok", "version": settings.APP_VERSION}


@app.get("/health/ready", tags=["Health"])
async def readiness():
    """Kubernetes readiness probe — checks DB and Redis."""
    checks = {}
    try:
        from api.database import engine
        async with engine.connect() as conn:
            await conn.execute("SELECT 1")
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {e}"

    try:
        import redis.asyncio as aioredis
        r = aioredis.from_url(settings.REDIS_URL)
        await r.ping()
        checks["redis"] = "ok"
        await r.aclose()
    except Exception as e:
        checks["redis"] = f"error: {e}"

    status = "ok" if all(v == "ok" for v in checks.values()) else "degraded"
    return {"status": status, "checks": checks}


# Demo endpoint — shows the full pipeline output for a mock repo
@app.post("/demo/scan", tags=["Demo"])
async def demo_scan(repo_url: str = "https://github.com/demo/vulnerable-app"):
    """Demo endpoint: runs a mock scan pipeline and returns the result."""
    if not settings.DEMO_MODE:
        return {"error": "Demo mode is disabled. Set DEMO_MODE=true to enable."}

    import uuid
    from api.workers.tasks import _run_pipeline
    import asyncio

    scan_job_id = str(uuid.uuid4())
    repo_data = {
        "full_name": "demo/vulnerable-app",
        "clone_url": repo_url,
        "default_branch": "main",
        "ref": "HEAD",
        "policy_overrides": {},
    }
    tenant_data = {
        "scm_type": "github",
        "installation_id": "demo",
        "scm_org_id": "demo-org",
        "scm_org_name": "demo-org",
        "policy_defaults": {},
    }

    result = await _run_pipeline(scan_job_id, repo_data, tenant_data)
    return {"scan_job_id": scan_job_id, **result}
