"""Base scanner interface — all ecosystem scanners implement this."""
import abc
import logging
import subprocess
import tempfile
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class PackageDependency:
    name: str
    version: str
    ecosystem: str
    is_direct: bool = True
    manifest_file: str = ""
    parent: Optional[str] = None      # for transitive deps


@dataclass
class ScanResult:
    ecosystem: str
    packages: list[PackageDependency] = field(default_factory=list)
    manifest_files: list[str] = field(default_factory=list)
    scan_errors: list[str] = field(default_factory=list)
    raw_output: str = ""


class BaseScanner(abc.ABC):
    """Abstract base class for all ecosystem scanners."""

    ecosystem: str = ""
    manifest_files: list[str] = []

    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)

    def is_applicable(self) -> bool:
        """Check if this scanner applies to the repo (manifest files present)."""
        for manifest in self.manifest_files:
            if list(self.repo_path.rglob(manifest)):
                return True
        return False

    @abc.abstractmethod
    async def scan(self) -> ScanResult:
        """Perform the scan and return all discovered packages."""
        ...

    def _run_command(self, cmd: list[str], cwd: str = None, env: dict = None) -> tuple[str, str, int]:
        """Run a subprocess command safely."""
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd or str(self.repo_path),
                capture_output=True,
                text=True,
                timeout=120,
                env={**os.environ, **(env or {})},
            )
            return proc.stdout, proc.stderr, proc.returncode
        except subprocess.TimeoutExpired:
            return "", "Command timed out", 1
        except FileNotFoundError as e:
            return "", f"Command not found: {e}", 1
        except Exception as e:
            return "", str(e), 1

    def _find_files(self, pattern: str) -> list[Path]:
        return list(self.repo_path.rglob(pattern))
