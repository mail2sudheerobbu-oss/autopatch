"""
Pull Request Service
Creates PRs on GitHub and Bitbucket with the full AutoPatch report embedded.
"""
import logging
from datetime import datetime
from typing import Optional

import httpx

from api.config import settings
from api.services.fix_engine.version_resolver import ResolvedFix
from api.services.intelligence.aggregator import CVEFinding

logger = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "UNKNOWN": "⚪",
}


class PRService:
    """Creates and manages Pull Requests on GitHub and Bitbucket."""

    def __init__(self, scm_type: str, access_token: str, api_url: str = None):
        self.scm_type = scm_type
        self.access_token = access_token
        self.api_url = api_url or (
            settings.GITHUB_API_URL if scm_type == "github" else settings.BITBUCKET_API_URL
        )
        self._http: Optional[httpx.AsyncClient] = None

    async def _get_http(self) -> httpx.AsyncClient:
        if not self._http:
            headers = {}
            if self.scm_type == "github":
                headers = {
                    "Authorization": f"Bearer {self.access_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                }
            elif self.scm_type == "bitbucket":
                headers = {
                    "Authorization": f"Bearer {self.access_token}",
                    "Content-Type": "application/json",
                }
            self._http = httpx.AsyncClient(headers=headers, timeout=30.0)
        return self._http

    async def create_pr(
        self,
        repo_full_name: str,
        shadow_branch: str,
        base_branch: str,
        findings: list[CVEFinding],
        resolved_fixes: list[ResolvedFix],
        job_id: str,
        policy: dict,
    ) -> dict:
        """Create a PR with the full AutoPatch report as the description."""
        title = self._generate_title(findings, resolved_fixes)
        body = self._generate_pr_body(findings, resolved_fixes, job_id)

        if self.scm_type == "github":
            return await self._create_github_pr(
                repo_full_name, shadow_branch, base_branch, title, body, policy
            )
        elif self.scm_type == "bitbucket":
            return await self._create_bitbucket_pr(
                repo_full_name, shadow_branch, base_branch, title, body
            )
        return {}

    async def _create_github_pr(
        self,
        repo: str,
        head: str,
        base: str,
        title: str,
        body: str,
        policy: dict,
    ) -> dict:
        client = await self._get_http()
        payload = {
            "title": title,
            "body": body,
            "head": head,
            "base": base,
            "draft": policy.get("pr", {}).get("draft", False),
        }

        resp = await client.post(f"{self.api_url}/repos/{repo}/pulls", json=payload)

        if resp.status_code not in (200, 201):
            logger.error(f"GitHub PR creation failed: {resp.status_code} {resp.text}")
            return {}

        pr_data = resp.json()
        pr_number = pr_data.get("number")
        pr_url = pr_data.get("html_url")

        # Apply labels
        labels = policy.get("pr", {}).get("labels", ["security", "autopatch", "dependencies"])
        if labels:
            await client.post(
                f"{self.api_url}/repos/{repo}/issues/{pr_number}/labels",
                json={"labels": labels},
            )

        # Assign reviewers from policy
        assignees = policy.get("pr", {}).get("assignees", [])
        if assignees:
            clean_assignees = [a.lstrip("@") for a in assignees]
            await client.post(
                f"{self.api_url}/repos/{repo}/issues/{pr_number}/assignees",
                json={"assignees": clean_assignees},
            )

        logger.info(f"Created GitHub PR #{pr_number}: {pr_url}")
        return {"pr_url": pr_url, "pr_number": str(pr_number), "title": title}

    async def _create_bitbucket_pr(
        self,
        repo: str,
        source_branch: str,
        dest_branch: str,
        title: str,
        description: str,
    ) -> dict:
        client = await self._get_http()
        workspace, slug = repo.split("/", 1)
        payload = {
            "title": title,
            "description": description,
            "source": {"branch": {"name": source_branch}},
            "destination": {"branch": {"name": dest_branch}},
            "close_source_branch": True,
        }

        resp = await client.post(
            f"{self.api_url}/repositories/{workspace}/{slug}/pullrequests",
            json=payload,
        )

        if resp.status_code not in (200, 201):
            logger.error(f"Bitbucket PR creation failed: {resp.status_code} {resp.text}")
            return {}

        pr_data = resp.json()
        pr_url = pr_data.get("links", {}).get("html", {}).get("href", "")
        pr_id = str(pr_data.get("id", ""))
        logger.info(f"Created Bitbucket PR #{pr_id}: {pr_url}")
        return {"pr_url": pr_url, "pr_number": pr_id, "title": title}

    def _generate_title(self, findings: list[CVEFinding], fixes: list[ResolvedFix]) -> str:
        critical = sum(1 for f in findings if f.severity == "CRITICAL")
        high = sum(1 for f in findings if f.severity == "HIGH")
        pkgs = list({f.package_name for f in findings})[:3]
        pkg_str = ", ".join(pkgs)
        if len({f.package_name for f in findings}) > 3:
            pkg_str += f" +{len({f.package_name for f in findings}) - 3} more"
        severity_str = ""
        if critical:
            severity_str = f"CRITICAL/{high} HIGH" if high else "CRITICAL"
        elif high:
            severity_str = f"{high} HIGH"
        else:
            severity_str = f"{len(findings)} findings"
        return f"[AutoPatch] Fix {len(findings)} CVEs — {pkg_str} ({severity_str})"

    def _generate_pr_body(
        self,
        findings: list[CVEFinding],
        fixes: list[ResolvedFix],
        job_id: str,
    ) -> str:
        lines = [
            "## 🛡️ AutoPatch Security Fix Report",
            "",
            f"**AutoPatch** detected and automatically fixed **{len(findings)} vulnerabilities** "
            f"across **{len(fixes)} packages**.",
            "",
            "---",
            "",
            "## 📊 Vulnerability Summary",
            "",
            "| Package | CVE | Severity | Current Version | Fixed Version | CVSS |",
            "|---------|-----|----------|-----------------|---------------|------|",
        ]

        for f in sorted(findings, key=lambda x: x.cvss_score or 0, reverse=True):
            sev_emoji = SEVERITY_EMOJI.get(f.severity, "⚪")
            cve_link = f"[{f.cve_id}]({f.advisory_url})" if f.advisory_url and f.cve_id else (f.cve_id or "N/A")
            lines.append(
                f"| `{f.package_name}` | {cve_link} | {sev_emoji} {f.severity} "
                f"| `{f.current_version}` | `{f.fixed_version or 'N/A'}` | {f.cvss_score or 'N/A'} |"
            )

        lines.extend(["", "---", "", "## 🔧 Changes Applied", ""])

        for fix in fixes:
            bump_type = "🔴 MAJOR" if fix.is_major_bump else ("🟡 MINOR" if fix.is_minor_bump else "🟢 PATCH")
            lines.extend([
                f"### `{fix.package_name}`",
                f"- **Version**: `{fix.current_version}` → `{fix.fixed_version}` ({bump_type} bump)",
                f"- **Fixes**: {', '.join(f'`{c}`' for c in fix.cve_ids) or 'N/A'}",
                f"- **Confidence**: {int(fix.confidence * 100)}%",
            ])
            for note in fix.notes:
                lines.append(f"- {note}")
            lines.append("")

        # Breaking change section
        breaking = [f for f in fixes if f.is_major_bump]
        if breaking:
            lines.extend([
                "---",
                "",
                "## ⚠️ Breaking Change Analysis",
                "",
                "> These packages have **major version bumps** and may have breaking API changes.",
                "Please review carefully before merging.",
                "",
            ])
            for fix in breaking:
                for note in fix.notes:
                    lines.append(f"- **{fix.package_name}**: {note}")
            lines.append("")

        # Metadata footer
        lines.extend([
            "---",
            "",
            "## 🤖 AutoPatch Metadata",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| Job ID | `{job_id}` |",
            f"| Scan Time | {datetime.utcnow().strftime('%Y-%m-%d %Human:%M UTC')} |",
            f"| Sources | NVD, OSV, Snyk, GitHub Advisory |",
            f"| AutoPatch Version | 1.0.0 |",
            "",
            "_This PR was created automatically by [AutoPatch](https://github.com/sudheerobbu/autopatch). "
            "Review and merge when ready. **Production branches are never modified directly.**_",
        ])

        return "\n".join(lines)
