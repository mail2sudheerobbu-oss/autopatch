"""
CVE Intelligence Aggregator
Queries all configured CVE sources in parallel, deduplicates by CVE-ID,
normalizes CVSS scores, and returns enriched findings.
"""
import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

import httpx
import redis.asyncio as aioredis

from api.config import settings

logger = logging.getLogger(__name__)


@dataclass
class CVEFinding:
    package_name: str
    ecosystem: str
    current_version: str
    cve_id: Optional[str] = None
    ghsa_id: Optional[str] = None
    osv_id: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    epss_score: Optional[float] = None
    is_exploitable: bool = False
    affected_versions: Optional[str] = None
    fixed_version: Optional[str] = None
    advisory_url: Optional[str] = None
    source: str = "unknown"
    raw_data: dict = field(default_factory=dict)

    @property
    def dedup_key(self) -> str:
        """Unique key for deduplication across sources."""
        key = self.cve_id or self.ghsa_id or self.osv_id or f"{self.package_name}:{self.current_version}"
        return hashlib.md5(key.encode()).hexdigest()


class CVEAggregator:
    """Parallel multi-source CVE intelligence aggregator with Redis caching."""

    SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

    def __init__(self):
        self.redis: Optional[aioredis.Redis] = None
        self._http_client: Optional[httpx.AsyncClient] = None

    async def _get_redis(self) -> aioredis.Redis:
        if not self.redis:
            self.redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        return self.redis

    async def _get_http(self) -> httpx.AsyncClient:
        if not self._http_client:
            self._http_client = httpx.AsyncClient(timeout=30.0)
        return self._http_client

    async def query(
        self,
        packages: list[dict],  # [{"name": "lodash", "version": "4.17.19", "ecosystem": "npm"}]
    ) -> list[CVEFinding]:
        """
        Query all CVE sources in parallel for the given packages.
        Returns deduplicated, normalized findings sorted by severity.
        """
        if not packages:
            return []

        # Check cache first
        cache_key = self._make_cache_key(packages)
        cached = await self._get_cached(cache_key)
        if cached is not None:
            logger.info(f"CVE cache hit for {len(packages)} packages")
            return cached

        # Query all sources concurrently
        tasks = [
            self._query_nvd(packages),
            self._query_osv(packages),
        ]
        if settings.SNYK_API_TOKEN:
            tasks.append(self._query_snyk(packages))
        if settings.CUSTOM_FEED_URL:
            tasks.append(self._query_custom_feed(packages))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Merge and deduplicate
        all_findings: list[CVEFinding] = []
        for result in results:
            if isinstance(result, Exception):
                logger.error(f"CVE source error: {result}")
                continue
            all_findings.extend(result)

        deduplicated = self._deduplicate(all_findings)
        sorted_findings = sorted(
            deduplicated,
            key=lambda f: self.SEVERITY_ORDER.get(f.severity, 0),
            reverse=True
        )

        # Cache result
        await self._cache_results(cache_key, sorted_findings)
        return sorted_findings

    # ── NVD (NIST) ────────────────────────────────────────────────────────────

    async def _query_nvd(self, packages: list[dict]) -> list[CVEFinding]:
        """Query NIST NVD API v2.0."""
        findings = []
        client = await self._get_http()
        headers = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY

        for pkg in packages:
            try:
                params = {
                    "keywordSearch": pkg["name"],
                    "resultsPerPage": 20,
                }
                resp = await client.get(settings.NVD_API_URL, params=params, headers=headers)
                if resp.status_code != 200:
                    continue
                data = resp.json()
                for vuln in data.get("vulnerabilities", []):
                    cve = vuln.get("cve", {})
                    finding = self._parse_nvd_cve(cve, pkg)
                    if finding:
                        findings.append(finding)
            except Exception as e:
                logger.warning(f"NVD query failed for {pkg['name']}: {e}")
        return findings

    def _parse_nvd_cve(self, cve: dict, pkg: dict) -> Optional[CVEFinding]:
        cve_id = cve.get("id")
        if not cve_id:
            return None

        # Extract CVSS v3.1 score
        metrics = cve.get("metrics", {})
        cvss_score = None
        cvss_vector = None
        severity = "UNKNOWN"

        for cvss_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if cvss_key in metrics and metrics[cvss_key]:
                m = metrics[cvss_key][0]
                cvss_data = m.get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                cvss_vector = cvss_data.get("vectorString")
                severity = cvss_data.get("baseSeverity", m.get("baseSeverity", "UNKNOWN")).upper()
                break

        descriptions = cve.get("descriptions", [])
        description = next((d["value"] for d in descriptions if d.get("lang") == "en"), None)

        return CVEFinding(
            package_name=pkg["name"],
            ecosystem=pkg["ecosystem"],
            current_version=pkg["version"],
            cve_id=cve_id,
            title=f"{cve_id}: {description[:100] if description else 'Unknown'}...",
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            advisory_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            source="nvd",
            raw_data=cve,
        )

    # ── OSV (Open Source Vulnerabilities) ─────────────────────────────────────

    async def _query_osv(self, packages: list[dict]) -> list[CVEFinding]:
        """Query Google OSV API."""
        findings = []
        client = await self._get_http()

        # OSV supports batch queries
        queries = [
            {"package": {"name": pkg["name"], "ecosystem": self._osv_ecosystem(pkg["ecosystem"])},
             "version": pkg["version"]}
            for pkg in packages
        ]

        try:
            resp = await client.post(
                f"{settings.OSV_API_URL}/querybatch",
                json={"queries": queries},
                headers={"Content-Type": "application/json"}
            )
            if resp.status_code != 200:
                return findings

            batch_results = resp.json().get("results", [])
            for i, result in enumerate(batch_results):
                pkg = packages[i] if i < len(packages) else None
                if not pkg:
                    continue
                for vuln in result.get("vulns", []):
                    finding = self._parse_osv_vuln(vuln, pkg)
                    if finding:
                        findings.append(finding)
        except Exception as e:
            logger.warning(f"OSV batch query failed: {e}")

        return findings

    def _parse_osv_vuln(self, vuln: dict, pkg: dict) -> Optional[CVEFinding]:
        osv_id = vuln.get("id", "")
        aliases = vuln.get("aliases", [])
        cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
        ghsa_id = next((a for a in aliases if a.startswith("GHSA-")), None)

        # Find fixed version
        fixed_version = None
        for affected in vuln.get("affected", []):
            for r in affected.get("ranges", []):
                for event in r.get("events", []):
                    if "fixed" in event:
                        fixed_version = event["fixed"]
                        break

        # Severity from database_specific or severity field
        severity = "MEDIUM"
        cvss_score = None
        for sev in vuln.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                cvss_score = self._cvss_vector_to_score(sev.get("score", ""))
                severity = self._score_to_severity(cvss_score)

        summary = vuln.get("summary", "")
        return CVEFinding(
            package_name=pkg["name"],
            ecosystem=pkg["ecosystem"],
            current_version=pkg["version"],
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            osv_id=osv_id,
            title=summary[:200] if summary else osv_id,
            description=vuln.get("details", ""),
            severity=severity,
            cvss_score=cvss_score,
            fixed_version=fixed_version,
            advisory_url=f"https://osv.dev/vulnerability/{osv_id}",
            source="osv",
            raw_data=vuln,
        )

    # ── Snyk ──────────────────────────────────────────────────────────────────

    async def _query_snyk(self, packages: list[dict]) -> list[CVEFinding]:
        """Query Snyk REST API for vulnerability data."""
        findings = []
        if not settings.SNYK_API_TOKEN:
            return findings

        client = await self._get_http()
        headers = {
            "Authorization": f"token {settings.SNYK_API_TOKEN}",
            "Content-Type": "application/json",
        }

        for pkg in packages:
            try:
                resp = await client.get(
                    f"{settings.SNYK_API_URL}/orgs/me/packages/{self._snyk_ecosystem(pkg['ecosystem'])}:{pkg['name']}/issues",
                    headers=headers,
                    params={"version": "2023-11-27"},
                )
                if resp.status_code != 200:
                    continue
                for issue in resp.json().get("data", []):
                    finding = self._parse_snyk_issue(issue, pkg)
                    if finding:
                        findings.append(finding)
            except Exception as e:
                logger.warning(f"Snyk query failed for {pkg['name']}: {e}")

        return findings

    def _parse_snyk_issue(self, issue: dict, pkg: dict) -> Optional[CVEFinding]:
        attrs = issue.get("attributes", {})
        cve_ids = attrs.get("coordinates", [{}])[0].get("representations", [])
        cve_id = next((r.get("cve", {}).get("identifier") for r in cve_ids if "cve" in r), None)

        severity_map = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
        severity = severity_map.get(attrs.get("effective_severity_level", ""), "UNKNOWN")
        cvss_score = attrs.get("cvss_scores", [{}])[0].get("base_score") if attrs.get("cvss_scores") else None

        return CVEFinding(
            package_name=pkg["name"],
            ecosystem=pkg["ecosystem"],
            current_version=pkg["version"],
            cve_id=cve_id,
            title=attrs.get("title", ""),
            description=attrs.get("description", ""),
            severity=severity,
            cvss_score=cvss_score,
            is_exploitable=attrs.get("exploit_details", {}).get("maturity") in ["mature", "proof-of-concept"],
            advisory_url=f"https://security.snyk.io/vuln/{issue.get('id', '')}",
            source="snyk",
            raw_data=issue,
        )

    # ── Custom Enterprise Feed ─────────────────────────────────────────────────

    async def _query_custom_feed(self, packages: list[dict]) -> list[CVEFinding]:
        """Query a custom enterprise advisory feed (configurable endpoint)."""
        findings = []
        if not settings.CUSTOM_FEED_URL:
            return findings

        client = await self._get_http()
        headers = {}
        if settings.CUSTOM_FEED_TOKEN:
            headers["Authorization"] = f"Bearer {settings.CUSTOM_FEED_TOKEN}"

        try:
            resp = await client.post(
                f"{settings.CUSTOM_FEED_URL}/query",
                json={"packages": packages},
                headers=headers,
            )
            if resp.status_code == 200:
                for item in resp.json().get("findings", []):
                    findings.append(CVEFinding(**item, source="custom"))
        except Exception as e:
            logger.warning(f"Custom feed query failed: {e}")

        return findings

    # ── Deduplication & Helpers ───────────────────────────────────────────────

    def _deduplicate(self, findings: list[CVEFinding]) -> list[CVEFinding]:
        """Deduplicate findings by CVE-ID, keeping highest severity source."""
        seen: dict[str, CVEFinding] = {}
        for f in findings:
            key = f.dedup_key
            if key not in seen:
                seen[key] = f
            else:
                existing = seen[key]
                # Prefer higher severity or more complete data
                if self.SEVERITY_ORDER.get(f.severity, 0) > self.SEVERITY_ORDER.get(existing.severity, 0):
                    seen[key] = f
                elif f.fixed_version and not existing.fixed_version:
                    seen[key] = f
        return list(seen.values())

    def _osv_ecosystem(self, ecosystem: str) -> str:
        mapping = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "go": "Go",
                   "rust": "crates.io", "nuget": "NuGet", "ruby": "RubyGems", "php": "Packagist"}
        return mapping.get(ecosystem, ecosystem)

    def _snyk_ecosystem(self, ecosystem: str) -> str:
        mapping = {"npm": "npm", "pypi": "pip", "maven": "maven", "go": "golang",
                   "rust": "cargo", "nuget": "nuget", "ruby": "rubygems", "php": "composer"}
        return mapping.get(ecosystem, ecosystem)

    def _cvss_vector_to_score(self, vector: str) -> Optional[float]:
        """Rough CVSS score extraction from vector string."""
        try:
            parts = dict(p.split(":") for p in vector.split("/")[1:])
            # Simplified scoring (real implementation uses cvss library)
            return 7.0  # placeholder
        except Exception:
            return None

    def _score_to_severity(self, score: Optional[float]) -> str:
        if score is None:
            return "UNKNOWN"
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"

    # ── Cache ─────────────────────────────────────────────────────────────────

    def _make_cache_key(self, packages: list[dict]) -> str:
        payload = json.dumps(sorted(packages, key=lambda p: p["name"]), sort_keys=True)
        return f"cve:agg:{hashlib.md5(payload.encode()).hexdigest()}"

    async def _get_cached(self, key: str) -> Optional[list[CVEFinding]]:
        try:
            r = await self._get_redis()
            raw = await r.get(key)
            if raw:
                data = json.loads(raw)
                return [CVEFinding(**item) for item in data]
        except Exception:
            pass
        return None

    async def _cache_results(self, key: str, findings: list[CVEFinding]) -> None:
        try:
            r = await self._get_redis()
            serialized = json.dumps([vars(f) for f in findings])
            await r.setex(key, settings.CVE_CACHE_TTL_SECONDS, serialized)
        except Exception:
            pass
