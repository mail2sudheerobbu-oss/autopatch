"""
Policy Engine
Loads and merges policy from: Platform defaults → Org overrides → Repo .autopatch.yml
"""
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

PLATFORM_DEFAULTS = {
    "enabled": True,
    "schedule": "0 2 * * *",  # Daily at 2am UTC
    "severity_threshold": {
        "auto_fix": "HIGH",      # Auto-fix CRITICAL + HIGH
        "report_only": "MEDIUM", # Report MEDIUM + LOW
    },
    "branch": {
        "prefix": "autopatch/fix",
        "base": "main",
    },
    "excluded_packages": [],
    "pinned_versions": {},
    "pr": {
        "draft": False,
        "labels": ["security", "autopatch", "dependencies"],
        "assignees": [],
        "add_reviewers_from_codeowners": True,
    },
    "notifications": {
        "pr_comment": True,
    },
    "max_prs_per_run": 5,
    "fix_confidence_threshold": 0.70,
}

SEVERITY_LEVELS = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}


class PolicyEngine:
    """
    Merges policy from multiple levels and evaluates fix decisions.
    Priority: repo .autopatch.yml > org defaults > platform defaults
    """

    def __init__(self, platform_defaults: dict = None):
        self.platform_defaults = platform_defaults or PLATFORM_DEFAULTS

    def resolve_policy(
        self,
        org_policy: dict,
        repo_policy: dict,
        repo_path: Optional[str] = None,
    ) -> dict:
        """
        Deep-merge policies: platform → org → repo.
        Also reads .autopatch.yml from the repo if repo_path is provided.
        """
        policy = dict(self.platform_defaults)
        policy = self._deep_merge(policy, org_policy or {})
        policy = self._deep_merge(policy, repo_policy or {})

        # Load .autopatch.yml from repo root if available
        if repo_path:
            file_policy = self._load_repo_config(repo_path)
            if file_policy:
                policy = self._deep_merge(policy, file_policy)
                logger.info(f"Loaded .autopatch.yml from {repo_path}")

        return policy

    def should_auto_fix(self, severity: str, policy: dict) -> bool:
        """Determine if a finding of given severity should be auto-fixed."""
        threshold = policy.get("severity_threshold", {}).get("auto_fix", "HIGH")
        return SEVERITY_LEVELS.get(severity, 0) >= SEVERITY_LEVELS.get(threshold, 3)

    def should_report(self, severity: str, policy: dict) -> bool:
        """Determine if a finding should be included in the report."""
        threshold = policy.get("severity_threshold", {}).get("report_only", "MEDIUM")
        return SEVERITY_LEVELS.get(severity, 0) >= SEVERITY_LEVELS.get(threshold, 2)

    def is_package_excluded(self, package_name: str, policy: dict) -> bool:
        excluded = policy.get("excluded_packages", [])
        return package_name in excluded or any(
            package_name.startswith(prefix) for prefix in excluded if prefix.endswith("*")
        )

    def get_pinned_version(self, package_name: str, policy: dict) -> Optional[str]:
        return policy.get("pinned_versions", {}).get(package_name)

    def get_shadow_branch_prefix(self, policy: dict) -> str:
        return policy.get("branch", {}).get("prefix", "autopatch/fix")

    def get_base_branch(self, policy: dict, repo_default_branch: str = "main") -> str:
        return policy.get("branch", {}).get("base", repo_default_branch)

    def _load_repo_config(self, repo_path: str) -> dict:
        """Load .autopatch.yml from repo root."""
        config_file = Path(repo_path) / ".autopatch.yml"
        if not config_file.exists():
            config_file = Path(repo_path) / ".autopatch.yaml"
        if not config_file.exists():
            return {}
        try:
            import yaml
            raw = yaml.safe_load(config_file.read_text())
            return raw.get("autopatch", {}) if raw else {}
        except ImportError:
            logger.warning("PyYAML not installed, cannot read .autopatch.yml")
            return {}
        except Exception as e:
            logger.warning(f"Failed to parse .autopatch.yml: {e}")
            return {}

    def _deep_merge(self, base: dict, override: dict) -> dict:
        """Recursively merge override into base."""
        result = dict(base)
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value
        return result
