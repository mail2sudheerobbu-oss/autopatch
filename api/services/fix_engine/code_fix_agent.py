"""
AI-Powered Code Fix Agent
Uses Claude to generate targeted code patches for CVEs that require
source-level changes beyond version bumps.
"""
import logging
from dataclasses import dataclass
from typing import Optional

from anthropic import AsyncAnthropic

from api.config import settings
from api.services.intelligence.aggregator import CVEFinding

logger = logging.getLogger(__name__)


@dataclass
class CodeFix:
    file_path: str
    before_content: str
    after_content: str
    description: str
    confidence: float
    cve_id: Optional[str] = None


class CodeFixAgent:
    """
    LLM-backed agent that generates code-level patches for complex CVEs.
    Used when the vulnerability requires more than a version bump
    (e.g., unsafe deserialization, injection patterns, insecure defaults).
    """

    SYSTEM_PROMPT = """You are AutoPatch, an expert security engineer AI agent.
Your task is to analyze source code files and generate precise, minimal patches
to fix specific CVE vulnerabilities.

Guidelines:
- Make the smallest possible change that fixes the vulnerability
- Preserve all existing functionality and coding style
- Do NOT refactor or improve code beyond the security fix
- Add a brief inline comment explaining what was fixed and why
- Return ONLY the complete fixed file content, no explanations outside the code
- If the fix requires breaking changes, note them with a comment: # AUTOPATCH-BREAKING-CHANGE: <reason>
- If you cannot safely fix the vulnerability, output CANNOT_FIX on the first line

Security focus areas:
- SQL injection → use parameterized queries
- XSS → proper output encoding
- Command injection → sanitize inputs, avoid shell=True
- Path traversal → validate and sanitize file paths
- Insecure deserialization → use safe deserializers
- Hardcoded credentials → use environment variables
- Insecure cryptography → use approved algorithms (AES-256, SHA-256+)
- SSRF → validate URLs against allowlist
- XXE → disable external entity processing"""

    def __init__(self):
        self.client = AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY) if settings.ANTHROPIC_API_KEY else None

    async def generate_fix(
        self,
        finding: CVEFinding,
        file_content: str,
        file_path: str,
    ) -> Optional[CodeFix]:
        """Generate a code-level fix for a specific CVE in a given file."""
        if not self.client:
            logger.warning("No Anthropic API key configured, skipping code fix")
            return None

        prompt = self._build_prompt(finding, file_content, file_path)

        try:
            response = await self.client.messages.create(
                model=settings.LLM_MODEL,
                max_tokens=settings.LLM_MAX_TOKENS,
                system=self.SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )

            fixed_content = response.content[0].text.strip()

            if fixed_content.startswith("CANNOT_FIX"):
                reason = fixed_content.replace("CANNOT_FIX", "").strip()
                logger.info(f"LLM declined to fix {finding.cve_id} in {file_path}: {reason}")
                return None

            # Detect breaking changes
            has_breaking = "# AUTOPATCH-BREAKING-CHANGE:" in fixed_content

            # Calculate confidence based on change size
            confidence = self._estimate_confidence(file_content, fixed_content, has_breaking)

            return CodeFix(
                file_path=file_path,
                before_content=file_content,
                after_content=fixed_content,
                description=self._generate_description(finding),
                confidence=confidence,
                cve_id=finding.cve_id,
            )

        except Exception as e:
            logger.error(f"Code fix agent failed for {finding.cve_id}: {e}")
            return None

    async def identify_vulnerable_files(
        self,
        finding: CVEFinding,
        repo_path: str,
        file_list: list[str],
    ) -> list[str]:
        """Use LLM to identify which source files might be affected by this CVE."""
        if not self.client:
            return []

        # Filter to relevant source files only
        source_extensions = {".py", ".js", ".ts", ".java", ".kt", ".go", ".rs", ".cs", ".rb", ".php"}
        source_files = [f for f in file_list if any(f.endswith(ext) for ext in source_extensions)]

        if not source_files or not finding.description:
            return []

        prompt = f"""CVE ID: {finding.cve_id}
Package: {finding.package_name}
Description: {finding.description[:500]}

From this list of source files, identify which ones likely USE the vulnerable package
and may need code-level changes (not just a version bump):

{chr(10).join(source_files[:50])}

Return ONLY the file paths that need code changes, one per line.
If only a version bump is needed (no source changes), return: NONE"""

        try:
            response = await self.client.messages.create(
                model=settings.LLM_MODEL,
                max_tokens=500,
                messages=[{"role": "user", "content": prompt}],
            )
            text = response.content[0].text.strip()
            if text == "NONE":
                return []
            return [line.strip() for line in text.splitlines() if line.strip() in file_list]
        except Exception as e:
            logger.error(f"File identification failed: {e}")
            return []

    def _build_prompt(self, finding: CVEFinding, content: str, file_path: str) -> str:
        return f"""Fix the following security vulnerability in this file:

CVE ID: {finding.cve_id or finding.ghsa_id or "Unknown"}
Package: {finding.package_name}
Severity: {finding.severity} (CVSS: {finding.cvss_score})
Description: {finding.description or "No description available"}
Advisory: {finding.advisory_url or "N/A"}

File: {file_path}
Current content:
```
{content[:8000]}
```

Generate the complete fixed file content:"""

    def _generate_description(self, finding: CVEFinding) -> str:
        cve = finding.cve_id or finding.ghsa_id or "Unknown CVE"
        return (
            f"Security fix for {cve} in {finding.package_name} "
            f"({finding.severity}, CVSS: {finding.cvss_score}). "
            f"{finding.title or ''}"
        )

    def _estimate_confidence(self, before: str, after: str, has_breaking: bool) -> float:
        """Estimate fix confidence based on change characteristics."""
        if before == after:
            return 0.0

        before_lines = set(before.splitlines())
        after_lines = set(after.splitlines())
        changed_lines = len(before_lines.symmetric_difference(after_lines))
        total_lines = max(len(before.splitlines()), 1)
        change_ratio = changed_lines / total_lines

        # Start with high confidence, penalize large changes
        confidence = 0.90
        if change_ratio > 0.3:
            confidence -= 0.20
        elif change_ratio > 0.1:
            confidence -= 0.10

        if has_breaking:
            confidence -= 0.15

        return max(0.0, round(confidence, 2))
