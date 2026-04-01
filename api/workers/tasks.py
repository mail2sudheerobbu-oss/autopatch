"""
AutoPatch Celery Tasks
Orchestrates the full scan → fix → push → PR pipeline.
"""
import asyncio
import logging
import uuid
from datetime import datetime

from celery import Task

from api.workers.celery_app import celery_app
from api.config import settings

logger = logging.getLogger(__name__)


class AsyncTask(Task):
    """Base task that runs async functions via asyncio."""
    def run_async(self, coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()


@celery_app.task(bind=True, base=AsyncTask, name="api.workers.tasks.run_scan_pipeline",
                 max_retries=3, default_retry_delay=60)
def run_scan_pipeline(self, scan_job_id: str, repo_data: dict, tenant_data: dict):
    """
    Full pipeline: Clone → Scan → CVE Lookup → Fix → Push → PR
    """
    return self.run_async(_run_pipeline(scan_job_id, repo_data, tenant_data))


async def _run_pipeline(scan_job_id: str, repo_data: dict, tenant_data: dict):
    """Main async pipeline coroutine."""
    from api.services.scm.github_service import GitHubService
    from api.services.scanner.go_scanner import get_all_scanners
    from api.services.intelligence.aggregator import CVEAggregator
    from api.services.fix_engine.version_resolver import VersionResolver
    from api.services.fix_engine.code_fix_agent import CodeFixAgent
    from api.services.git_ops.git_service import GitService
    from api.services.git_ops.pr_service import PRService
    from api.services.policy.policy_engine import PolicyEngine

    logger.info(f"Starting scan pipeline for job {scan_job_id}")
    start_time = datetime.utcnow()

    scm_type = tenant_data.get("scm_type", "github")
    clone_url = repo_data.get("clone_url")
    base_branch = repo_data.get("default_branch", "main")
    installation_id = tenant_data.get("installation_id")

    # 1. Get access token
    github_svc = GitHubService()
    try:
        access_token = await github_svc.get_installation_token(installation_id)
    except Exception as e:
        logger.error(f"Failed to get access token: {e}")
        if settings.DEMO_MODE:
            access_token = "demo-token"
        else:
            raise

    git_svc = GitService(scm_type, access_token)
    repo_path = None

    try:
        # 2. Clone repository
        logger.info(f"Cloning {clone_url}")
        repo_path = await git_svc.clone_repo(clone_url, repo_data.get("ref", "HEAD"))

        # 3. Resolve policy
        policy_engine = PolicyEngine()
        policy = policy_engine.resolve_policy(
            org_policy=tenant_data.get("policy_defaults", {}),
            repo_policy=repo_data.get("policy_overrides", {}),
            repo_path=repo_path,
        )

        # 4. Detect ecosystems and scan all packages
        scanners = get_all_scanners(repo_path)
        logger.info(f"Detected ecosystems: {[s.ecosystem for s in scanners]}")

        all_packages = []
        manifest_map = {}
        for scanner in scanners:
            scan_result = await scanner.scan()
            for pkg in scan_result.packages:
                all_packages.append({
                    "name": pkg.name,
                    "version": pkg.version,
                    "ecosystem": pkg.ecosystem,
                })
                if pkg.name not in manifest_map:
                    manifest_map[pkg.name] = pkg.manifest_file

        logger.info(f"Found {len(all_packages)} total packages across {len(scanners)} ecosystems")

        # 5. Query CVE intelligence
        aggregator = CVEAggregator()

        # In demo mode, use mock data
        if settings.DEMO_MODE and settings.DEMO_MOCK_CVE_DATA:
            findings = _get_demo_findings(all_packages)
        else:
            findings = await aggregator.query(all_packages)

        # Filter by policy
        findings = [f for f in findings if policy_engine.should_auto_fix(f.severity, policy)]
        logger.info(f"Found {len(findings)} findings above threshold")

        if not findings:
            logger.info("No actionable findings — pipeline complete (no PR needed)")
            return {"status": "clean", "findings": 0}

        # 6. Resolve fix versions
        resolver = VersionResolver()
        resolved_fixes = await resolver.resolve_fixes(findings, manifest_map, policy)
        logger.info(f"Resolved {len(resolved_fixes)} fixable packages")

        if not resolved_fixes:
            logger.info("No fixes could be resolved — generating report-only PR")
            return {"status": "no_fixes", "findings": len(findings)}

        # 7. Create shadow branch
        shadow_branch = git_svc.create_shadow_branch(
            repo_path, scan_job_id,
            base_branch=policy_engine.get_base_branch(policy, base_branch),
            prefix=policy_engine.get_shadow_branch_prefix(policy),
        )

        # 8. Apply fixes using ecosystem scanners
        files_changed = []
        applied_fixes = []
        for fix in resolved_fixes:
            if policy_engine.is_package_excluded(fix.package_name, policy):
                continue
            scanner = next((s for s in scanners if s.ecosystem == fix.ecosystem), None)
            if not scanner:
                continue
            try:
                result = await scanner.apply_fix(fix.package_name, fix.fixed_version, fix.manifest_file)
                if result.get("updated"):
                    files_changed.append(fix.manifest_file)
                    applied_fixes.append(fix)
                    logger.info(f"Applied fix: {fix.package_name} {fix.current_version} → {fix.fixed_version}")
            except Exception as e:
                logger.error(f"Failed to apply fix for {fix.package_name}: {e}")

        # 9. Code-level AI fixes for complex CVEs (if LLM is configured)
        code_fix_agent = CodeFixAgent()
        if settings.ANTHROPIC_API_KEY:
            repo_file_list = await github_svc.list_repo_files(
                repo_data.get("full_name", ""), access_token
            )
            for finding in findings:
                if finding.cve_id and not finding.fix_applied:
                    affected_files = await code_fix_agent.identify_vulnerable_files(
                        finding, repo_path, repo_file_list
                    )
                    for file_path in affected_files[:3]:  # Limit to 3 files per CVE
                        full_path = f"{repo_path}/{file_path}"
                        try:
                            with open(full_path) as f:
                                content = f.read()
                            code_fix = await code_fix_agent.generate_fix(finding, content, file_path)
                            if code_fix and code_fix.confidence >= policy.get("fix_confidence_threshold", 0.70):
                                with open(full_path, "w") as f:
                                    f.write(code_fix.after_content)
                                files_changed.append(file_path)
                                logger.info(f"Applied code fix for {finding.cve_id} in {file_path}")
                        except Exception as e:
                            logger.warning(f"Code fix failed for {file_path}: {e}")

        if not files_changed:
            logger.warning("No files were changed — aborting shadow branch")
            return {"status": "no_changes"}

        # 10. Commit and push shadow branch
        commit_message = _build_commit_message(applied_fixes, findings)
        commit_sha = git_svc.commit_changes(repo_path, commit_message, list(set(files_changed)))

        pushed = git_svc.push_branch(repo_path, shadow_branch)
        if not pushed and not settings.DEMO_MODE:
            raise RuntimeError(f"Failed to push shadow branch {shadow_branch}")

        # 11. Generate diff
        diff = git_svc.generate_diff(repo_path, base_branch)

        # 12. Create Pull Request
        pr_svc = PRService(scm_type, access_token)
        pr_result = await pr_svc.create_pr(
            repo_full_name=repo_data.get("full_name", ""),
            shadow_branch=shadow_branch,
            base_branch=policy_engine.get_base_branch(policy, base_branch),
            findings=findings,
            resolved_fixes=applied_fixes,
            job_id=scan_job_id,
            policy=policy,
        )

        elapsed = (datetime.utcnow() - start_time).total_seconds()
        logger.info(f"Pipeline complete in {elapsed:.1f}s — PR: {pr_result.get('pr_url')}")

        return {
            "status": "pr_created",
            "scan_job_id": scan_job_id,
            "shadow_branch": shadow_branch,
            "pr_url": pr_result.get("pr_url"),
            "pr_number": pr_result.get("pr_number"),
            "findings_count": len(findings),
            "fixes_applied": len(applied_fixes),
            "duration_seconds": elapsed,
        }

    except Exception as e:
        logger.error(f"Pipeline failed for job {scan_job_id}: {e}", exc_info=True)
        raise
    finally:
        if repo_path:
            git_svc.cleanup(repo_path)


def _build_commit_message(fixes, findings) -> str:
    cve_list = ", ".join(f.cve_id for f in findings[:5] if f.cve_id)
    pkg_list = ", ".join(f"{f.package_name} {f.current_version}→{f.fixed_version}" for f in fixes[:3])
    msg = f"security: auto-fix {len(findings)} CVEs via AutoPatch\n\n"
    if cve_list:
        msg += f"CVEs fixed: {cve_list}\n"
    if pkg_list:
        msg += f"Packages updated: {pkg_list}\n"
    msg += "\nAutomated fix by AutoPatch — review PR before merging.\n"
    msg += "See PR description for full vulnerability report."
    return msg


def _get_demo_findings(packages: list[dict]) -> list:
    """Return mock CVE findings for demo mode."""
    from api.services.intelligence.aggregator import CVEFinding
    demo_findings = []
    MOCK_CVES = [
        ("lodash", "npm", "CVE-2021-23337", "HIGH", 7.2, "4.17.21", "Command Injection in lodash"),
        ("axios", "npm", "CVE-2023-45857", "MEDIUM", 6.5, "1.6.0", "Credential exposure via HTTP redirect"),
        ("express", "npm", "CVE-2024-29041", "CRITICAL", 9.1, "4.19.2", "Open redirect vulnerability"),
        ("requests", "pypi", "CVE-2023-32681", "MEDIUM", 6.1, "2.31.0", "Proxy-Authorization header leakage"),
        ("spring-core", "maven", "CVE-2022-22965", "CRITICAL", 9.8, "5.3.28", "Spring4Shell RCE"),
    ]
    pkg_names = {p["name"].lower() for p in packages}
    for pkg_name, ecosystem, cve_id, severity, cvss, fixed, title in MOCK_CVES:
        if pkg_name in pkg_names or True:  # Always include demo data in demo mode
            pkg_match = next((p for p in packages if p["name"].lower() == pkg_name), None)
            current = pkg_match["version"] if pkg_match else "1.0.0"
            demo_findings.append(CVEFinding(
                package_name=pkg_name,
                ecosystem=ecosystem,
                current_version=current,
                cve_id=cve_id,
                title=title,
                description=f"Demo: {title}",
                severity=severity,
                cvss_score=cvss,
                fixed_version=fixed,
                advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                source="demo",
            ))
    return demo_findings


@celery_app.task(name="api.workers.tasks.trigger_scheduled_scans")
def trigger_scheduled_scans():
    """Trigger scans for all repos with scheduled scanning enabled."""
    logger.info("Triggering scheduled scans for all enabled repositories")
    # In production: query DB for repos with enabled=True and schedule matching current time
    # then enqueue run_scan_pipeline for each
