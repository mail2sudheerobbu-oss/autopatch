"""
GitHub Service
Handles GitHub App authentication, webhook validation, and API calls.
"""
import hashlib
import hmac
import logging
import time
from typing import Optional

import httpx
import jwt

from api.config import settings

logger = logging.getLogger(__name__)


class GitHubService:
    """GitHub App integration — installation token management and API access."""

    def __init__(self):
        self._http: Optional[httpx.AsyncClient] = None
        self._token_cache: dict[str, tuple[str, float]] = {}  # {installation_id: (token, expires_at)}

    async def _get_http(self, token: str = None) -> httpx.AsyncClient:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return httpx.AsyncClient(headers=headers, timeout=30.0, base_url=settings.GITHUB_API_URL)

    def validate_webhook_signature(self, payload: bytes, signature: str) -> bool:
        """Validate GitHub webhook HMAC-SHA256 signature."""
        if not settings.GITHUB_WEBHOOK_SECRET:
            logger.warning("No webhook secret configured — skipping validation")
            return True
        expected = "sha256=" + hmac.new(
            settings.GITHUB_WEBHOOK_SECRET.encode(),
            payload,
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, signature or "")

    def _generate_jwt(self) -> str:
        """Generate a JWT for GitHub App authentication."""
        if not settings.GITHUB_APP_ID or not settings.GITHUB_APP_PRIVATE_KEY:
            raise ValueError("GitHub App ID and private key are required")
        now = int(time.time())
        payload = {
            "iat": now - 60,
            "exp": now + (10 * 60),  # 10 minutes
            "iss": settings.GITHUB_APP_ID,
        }
        return jwt.encode(payload, settings.GITHUB_APP_PRIVATE_KEY, algorithm="RS256")

    async def get_installation_token(self, installation_id: str) -> str:
        """Get or refresh an installation access token."""
        cached = self._token_cache.get(installation_id)
        if cached:
            token, expires_at = cached
            if time.time() < expires_at - 300:  # Refresh 5 min before expiry
                return token

        app_jwt = self._generate_jwt()
        async with await self._get_http(app_jwt) as client:
            resp = await client.post(f"/app/installations/{installation_id}/access_tokens")
            resp.raise_for_status()
            data = resp.json()
            token = data["token"]
            # Parse expiry (format: 2024-01-01T00:00:00Z)
            from datetime import datetime
            expires_at = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00")).timestamp()
            self._token_cache[installation_id] = (token, expires_at)
            return token

    async def get_repo_info(self, repo_full_name: str, token: str) -> dict:
        """Fetch repository metadata."""
        async with await self._get_http(token) as client:
            resp = await client.get(f"/repos/{repo_full_name}")
            resp.raise_for_status()
            return resp.json()

    async def list_repo_files(self, repo_full_name: str, token: str, ref: str = "HEAD") -> list[str]:
        """List all files in a repository at a given ref using the Git Trees API."""
        async with await self._get_http(token) as client:
            # Get tree SHA
            resp = await client.get(f"/repos/{repo_full_name}/git/trees/{ref}?recursive=1")
            if resp.status_code != 200:
                return []
            data = resp.json()
            return [item["path"] for item in data.get("tree", []) if item.get("type") == "blob"]

    async def get_codeowners(self, repo_full_name: str, token: str) -> list[str]:
        """Fetch CODEOWNERS file and extract owners."""
        async with await self._get_http(token) as client:
            for path in ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"]:
                resp = await client.get(f"/repos/{repo_full_name}/contents/{path}")
                if resp.status_code == 200:
                    import base64
                    content = base64.b64decode(resp.json().get("content", "")).decode()
                    owners = []
                    for line in content.splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            parts = line.split()
                            if len(parts) >= 2:
                                owners.extend(p.lstrip("@") for p in parts[1:] if p.startswith("@"))
                    return list(set(owners))
        return []

    async def check_branch_exists(self, repo_full_name: str, branch: str, token: str) -> bool:
        async with await self._get_http(token) as client:
            resp = await client.get(f"/repos/{repo_full_name}/branches/{branch}")
            return resp.status_code == 200

    def parse_push_event(self, payload: dict) -> dict:
        """Extract relevant fields from a push webhook event."""
        return {
            "repo_full_name": payload.get("repository", {}).get("full_name"),
            "repo_clone_url": payload.get("repository", {}).get("clone_url"),
            "ref": payload.get("ref", ""),
            "branch": payload.get("ref", "").replace("refs/heads/", ""),
            "commit_sha": payload.get("after"),
            "default_branch": payload.get("repository", {}).get("default_branch", "main"),
            "installation_id": str(payload.get("installation", {}).get("id", "")),
            "scm_org_id": str(payload.get("organization", {}).get("id") or
                             payload.get("repository", {}).get("owner", {}).get("id", "")),
            "scm_org_name": (payload.get("organization", {}) or
                             payload.get("repository", {}).get("owner", {})).get("login", ""),
        }
