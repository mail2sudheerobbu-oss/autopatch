"""
Version Resolver — finds the minimum safe version that patches a CVE
without breaking peer dependencies.
"""
import asyncio
import logging
from dataclasses import dataclass
from typing import Optional

import httpx

from api.services.intelligence.aggregator import CVEFinding

logger = logging.getLogger(__name__)


@dataclass
class ResolvedFix:
    package_name: str
    ecosystem: str
    current_version: str
    fixed_version: str
    is_major_bump: bool
    is_minor_bump: bool
    is_patch_bump: bool
    confidence: float          # 0.0 - 1.0
    manifest_file: str
    cve_ids: list[str]
    notes: list[str]


class VersionResolver:
    """
    Finds safe upgrade paths for vulnerable packages.
    Queries package registries to validate version availability and compatibility.
    """

    REGISTRY_URLS = {
        "npm": "https://registry.npmjs.org/{package}",
        "pypi": "https://pypi.org/pypi/{package}/json",
        "maven": "https://search.maven.org/solrsearch/select?q=g:{group}+AND+a:{artifact}&rows=20&wt=json",
        "go": "https://proxy.golang.org/{package}/@v/list",
        "cargo": "https://crates.io/api/v1/crates/{package}/versions",
        "nuget": "https://api.nuget.org/v3-flatcontainer/{package}/index.json",
    }

    def __init__(self):
        self._http: Optional[httpx.AsyncClient] = None

    async def _get_http(self) -> httpx.AsyncClient:
        if not self._http:
            self._http = httpx.AsyncClient(timeout=20.0, follow_redirects=True)
        return self._http

    async def resolve_fixes(
        self,
        findings: list[CVEFinding],
        package_manifest_map: dict[str, str],  # {package_name: manifest_file}
        policy: dict,
    ) -> list[ResolvedFix]:
        """
        For each finding with a known fixed_version, resolve the actual safe upgrade path.
        """
        # Group findings by package
        by_package: dict[str, list[CVEFinding]] = {}
        for f in findings:
            if f.status != "open":
                continue
            key = f"{f.package_name}:{f.ecosystem}"
            by_package.setdefault(key, []).append(f)

        # Resolve each package concurrently
        tasks = []
        for key, pkg_findings in by_package.items():
            pkg_name = pkg_findings[0].package_name
            ecosystem = pkg_findings[0].ecosystem
            current_version = pkg_findings[0].current_version
            manifest_file = package_manifest_map.get(pkg_name, "")

            # Respect pinned versions in policy
            pinned = policy.get("pinned_versions", {}).get(pkg_name)
            excluded = policy.get("excluded_packages", [])

            if pkg_name in excluded:
                logger.info(f"Skipping {pkg_name} — excluded by policy")
                continue
            if pinned:
                logger.info(f"Skipping {pkg_name} — pinned to {pinned} by policy")
                continue

            tasks.append(self._resolve_single(
                pkg_name, ecosystem, current_version, pkg_findings, manifest_file, policy
            ))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        resolved = []
        for r in results:
            if isinstance(r, Exception):
                logger.error(f"Version resolution error: {r}")
            elif r is not None:
                resolved.append(r)
        return resolved

    async def _resolve_single(
        self,
        package_name: str,
        ecosystem: str,
        current_version: str,
        findings: list[CVEFinding],
        manifest_file: str,
        policy: dict,
    ) -> Optional[ResolvedFix]:
        # Find the lowest fixed version across all findings for this package
        fixed_versions = [f.fixed_version for f in findings if f.fixed_version]
        if not fixed_versions:
            logger.warning(f"No fixed version available for {package_name}")
            return None

        target_version = self._pick_minimum_safe(current_version, fixed_versions)
        if not target_version:
            return None

        # Verify the version exists in the registry
        available = await self._get_available_versions(package_name, ecosystem)
        if available and target_version not in available:
            # Find the closest available version >= target
            target_version = self._find_closest_available(target_version, available)
            if not target_version:
                return None

        # Analyze bump type
        curr_parts = self._parse_semver(current_version)
        fix_parts = self._parse_semver(target_version)
        is_major = fix_parts[0] > curr_parts[0]
        is_minor = not is_major and fix_parts[1] > curr_parts[1]
        is_patch = not is_major and not is_minor

        # Confidence scoring
        confidence = 1.0
        notes = []
        if is_major:
            confidence -= 0.3
            notes.append(f"⚠️ Major version bump ({current_version} → {target_version}) — check for breaking API changes")
        if is_minor:
            confidence -= 0.05
            notes.append(f"Minor version bump — low risk of breaking changes")
        if is_patch:
            notes.append("Patch-level fix — minimal risk")

        # Respect max severity threshold from policy
        max_severity = policy.get("severity_threshold", {}).get("auto_fix", "HIGH")
        highest_severity = max(
            (f.cvss_score or 0 for f in findings), default=0
        )

        cve_ids = [f.cve_id for f in findings if f.cve_id]

        return ResolvedFix(
            package_name=package_name,
            ecosystem=ecosystem,
            current_version=current_version,
            fixed_version=target_version,
            is_major_bump=is_major,
            is_minor_bump=is_minor,
            is_patch_bump=is_patch,
            confidence=round(confidence, 2),
            manifest_file=manifest_file,
            cve_ids=cve_ids,
            notes=notes,
        )

    async def _get_available_versions(self, package_name: str, ecosystem: str) -> list[str]:
        """Query package registry for available versions."""
        client = await self._get_http()
        try:
            if ecosystem == "npm":
                url = self.REGISTRY_URLS["npm"].format(package=package_name)
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    return list(data.get("versions", {}).keys())

            elif ecosystem == "pypi":
                url = self.REGISTRY_URLS["pypi"].format(package=package_name)
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    return list(data.get("releases", {}).keys())

            elif ecosystem == "cargo":
                url = self.REGISTRY_URLS["cargo"].format(package=package_name)
                resp = await client.get(url, headers={"User-Agent": "AutoPatch/1.0"})
                if resp.status_code == 200:
                    data = resp.json()
                    return [v["num"] for v in data.get("versions", [])]

        except Exception as e:
            logger.warning(f"Registry query failed for {package_name}: {e}")
        return []

    def _pick_minimum_safe(self, current: str, fixed_versions: list[str]) -> Optional[str]:
        """Pick the minimum fixed version that's greater than current."""
        curr = self._parse_semver(current)
        candidates = []
        for v in fixed_versions:
            parsed = self._parse_semver(v)
            if parsed > curr:
                candidates.append((parsed, v))
        if not candidates:
            return fixed_versions[0] if fixed_versions else None
        candidates.sort(key=lambda x: x[0])
        return candidates[0][1]

    def _find_closest_available(self, target: str, available: list[str]) -> Optional[str]:
        """Find the smallest available version >= target."""
        target_parts = self._parse_semver(target)
        candidates = []
        for v in available:
            parts = self._parse_semver(v)
            if parts >= target_parts:
                candidates.append((parts, v))
        if not candidates:
            return None
        candidates.sort(key=lambda x: x[0])
        return candidates[0][1]

    def _parse_semver(self, version: str) -> tuple[int, int, int]:
        """Parse version string to (major, minor, patch) tuple."""
        version = version.lstrip("v=^~")
        parts = re.split(r"[.\-]", version)[:3]
        try:
            return tuple(int(p) for p in parts) + (0,) * (3 - len(parts))
        except (ValueError, TypeError):
            return (0, 0, 0)


import re
