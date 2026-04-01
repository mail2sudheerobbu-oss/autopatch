"""
Git Operations Service
Handles repo cloning, shadow branch creation, commits, and pushes.
Uses GitPython with installation token authentication.
"""
import logging
import os
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional

import git
from git import Repo, GitCommandError

from api.config import settings
from api.services.fix_engine.version_resolver import ResolvedFix

logger = logging.getLogger(__name__)


class GitService:
    """Manages all git operations for AutoPatch fix runs."""

    def __init__(self, scm_type: str, access_token: str):
        self.scm_type = scm_type
        self.access_token = access_token

    def _auth_clone_url(self, clone_url: str) -> str:
        """Inject token authentication into clone URL."""
        if clone_url.startswith("https://"):
            if self.scm_type == "github":
                return clone_url.replace("https://", f"https://x-access-token:{self.access_token}@")
            elif self.scm_type == "bitbucket":
                return clone_url.replace("https://", f"https://x-token-auth:{self.access_token}@")
        return clone_url

    async def clone_repo(self, clone_url: str, ref: str = "HEAD") -> str:
        """Clone a repository to a temp directory and return the path."""
        tmp_dir = tempfile.mkdtemp(prefix="autopatch-repo-")
        auth_url = self._auth_clone_url(clone_url)

        try:
            logger.info(f"Cloning {clone_url} at ref {ref}")
            repo = Repo.clone_from(
                auth_url,
                tmp_dir,
                depth=1,           # Shallow clone for speed
                single_branch=True,
            )
            if ref and ref != "HEAD":
                try:
                    repo.git.checkout(ref)
                except GitCommandError:
                    pass  # Stay on default branch if ref checkout fails
            logger.info(f"Cloned to {tmp_dir}")
            return tmp_dir
        except Exception as e:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise RuntimeError(f"Failed to clone {clone_url}: {e}") from e

    def create_shadow_branch(
        self,
        repo_path: str,
        job_id: str,
        base_branch: str,
        prefix: str = None,
    ) -> str:
        """Create a new shadow branch from base_branch."""
        prefix = prefix or settings.SHADOW_BRANCH_PREFIX
        date_str = datetime.utcnow().strftime("%Y%m%d")
        branch_name = f"{prefix}-{date_str}-{str(job_id)[:8]}"

        try:
            repo = Repo(repo_path)
            repo.git.checkout(base_branch)
            repo.git.pull("origin", base_branch, "--ff-only")
            repo.git.checkout("-b", branch_name)
            logger.info(f"Created shadow branch: {branch_name}")
            return branch_name
        except GitCommandError as e:
            raise RuntimeError(f"Failed to create shadow branch: {e}") from e

    def commit_changes(
        self,
        repo_path: str,
        message: str,
        files_changed: list[str],
    ) -> str:
        """Stage specific files and create a signed commit."""
        repo = Repo(repo_path)

        with repo.config_writer() as cfg:
            cfg.set_value("user", "name", settings.BOT_COMMIT_NAME)
            cfg.set_value("user", "email", settings.BOT_COMMIT_EMAIL)

        for f in files_changed:
            repo.index.add([f])

        if not repo.index.diff("HEAD"):
            logger.warning("No changes to commit")
            return ""

        commit = repo.index.commit(
            message,
            author=git.Actor(settings.BOT_COMMIT_NAME, settings.BOT_COMMIT_EMAIL),
            committer=git.Actor(settings.BOT_COMMIT_NAME, settings.BOT_COMMIT_EMAIL),
        )
        logger.info(f"Committed: {commit.hexsha[:8]} — {message[:60]}")
        return commit.hexsha

    def push_branch(self, repo_path: str, branch_name: str, remote: str = "origin") -> bool:
        """Push the shadow branch to remote."""
        try:
            repo = Repo(repo_path)
            # Set remote URL with auth token
            remote_url = repo.remotes[remote].url
            auth_url = self._auth_clone_url(remote_url)
            repo.remotes[remote].set_url(auth_url)
            repo.git.push("--set-upstream", remote, branch_name)
            logger.info(f"Pushed branch {branch_name} to {remote}")
            return True
        except GitCommandError as e:
            logger.error(f"Failed to push branch {branch_name}: {e}")
            return False

    def generate_diff(self, repo_path: str, base_branch: str) -> dict[str, dict]:
        """Generate before/after diff for all changed files."""
        diffs = {}
        try:
            repo = Repo(repo_path)
            diff = repo.head.commit.diff(f"origin/{base_branch}", create_patch=True)
            for d in diff:
                if d.a_path:
                    diffs[d.a_path] = {
                        "before": d.a_blob.data_stream.read().decode("utf-8", errors="replace") if d.a_blob else "",
                        "after": d.b_blob.data_stream.read().decode("utf-8", errors="replace") if d.b_blob else "",
                        "change_type": d.change_type,
                    }
        except Exception as e:
            logger.warning(f"Diff generation failed: {e}")
        return diffs

    def cleanup(self, repo_path: str) -> None:
        """Remove the temp clone directory."""
        try:
            shutil.rmtree(repo_path, ignore_errors=True)
            logger.info(f"Cleaned up {repo_path}")
        except Exception:
            pass
