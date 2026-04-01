"""
Webhook Router
Receives and validates GitHub and Bitbucket webhook events.
"""
import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request

from api.config import settings
from api.services.scm.github_service import GitHubService

router = APIRouter(prefix="/webhooks", tags=["Webhooks"])
logger = logging.getLogger(__name__)
github_svc = GitHubService()


@router.post("/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: Annotated[str, Header()] = "",
    x_hub_signature_256: Annotated[str, Header()] = "",
):
    """Receive GitHub App webhook events."""
    payload_bytes = await request.body()

    # Validate signature
    if not github_svc.validate_webhook_signature(payload_bytes, x_hub_signature_256):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    payload = await request.json()
    event_type = x_github_event
    logger.info(f"GitHub webhook: {event_type} from {payload.get('repository', {}).get('full_name')}")

    # Handle supported events
    if event_type == "push":
        branch = payload.get("ref", "").replace("refs/heads/", "")
        # Skip autopatch branches to avoid infinite loops
        if branch.startswith("autopatch/") or branch.startswith(settings.SHADOW_BRANCH_PREFIX):
            return {"status": "skipped", "reason": "autopatch branch"}

        event_data = github_svc.parse_push_event(payload)
        background_tasks.add_task(_enqueue_scan, event_data, "push")

    elif event_type == "pull_request":
        action = payload.get("action")
        if action == "opened":
            event_data = github_svc.parse_push_event(payload)
            background_tasks.add_task(_enqueue_scan, event_data, "pr_opened")

    elif event_type == "installation":
        action = payload.get("action")
        if action == "created":
            background_tasks.add_task(_handle_new_installation, payload)

    return {"status": "accepted", "event": event_type}


@router.post("/bitbucket", status_code=202)
async def bitbucket_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_event_key: Annotated[str, Header()] = "",
):
    """Receive Bitbucket webhook events."""
    payload = await request.json()
    logger.info(f"Bitbucket webhook: {x_event_key}")

    if x_event_key in ("repo:push", "pullrequest:created"):
        event_data = _parse_bitbucket_event(payload, x_event_key)
        background_tasks.add_task(_enqueue_scan, event_data, x_event_key)

    return {"status": "accepted", "event": x_event_key}


async def _enqueue_scan(event_data: dict, trigger_type: str):
    """Enqueue a scan job on Celery."""
    from api.workers.tasks import run_scan_pipeline

    scan_job_id = str(uuid.uuid4())
    logger.info(f"Enqueuing scan job {scan_job_id} for {event_data.get('repo_full_name')}")

    # In production: look up tenant and repo from DB
    # For now, build from event data
    repo_data = {
        "full_name": event_data.get("repo_full_name"),
        "clone_url": event_data.get("repo_clone_url"),
        "default_branch": event_data.get("default_branch", "main"),
        "ref": event_data.get("commit_sha", "HEAD"),
        "policy_overrides": {},
    }
    tenant_data = {
        "scm_type": "github",
        "installation_id": event_data.get("installation_id"),
        "scm_org_id": event_data.get("scm_org_id"),
        "scm_org_name": event_data.get("scm_org_name"),
        "policy_defaults": {},
    }

    run_scan_pipeline.apply_async(
        args=[scan_job_id, repo_data, tenant_data],
        task_id=scan_job_id,
    )


async def _handle_new_installation(payload: dict):
    """Handle a new GitHub App installation."""
    installation = payload.get("installation", {})
    logger.info(f"New GitHub App installation: {installation.get('id')} "
                f"on {installation.get('account', {}).get('login')}")
    # In production: create Tenant record in DB


def _parse_bitbucket_event(payload: dict, event_key: str) -> dict:
    """Parse Bitbucket webhook payload."""
    repo = payload.get("repository", {})
    return {
        "repo_full_name": repo.get("full_name"),
        "repo_clone_url": repo.get("links", {}).get("clone", [{}])[0].get("href"),
        "branch": payload.get("push", {}).get("changes", [{}])[0].get("new", {}).get("name", "main"),
        "commit_sha": payload.get("push", {}).get("changes", [{}])[0].get("new", {}).get("target", {}).get("hash"),
        "default_branch": repo.get("mainbranch", {}).get("name", "main"),
        "scm_org_id": repo.get("workspace", {}).get("uuid", ""),
        "scm_org_name": repo.get("workspace", {}).get("slug", ""),
    }
