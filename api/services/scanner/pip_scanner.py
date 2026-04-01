"""
Python pip / poetry / conda Scanner
Parses requirements.txt, pyproject.toml, Pipfile, setup.py.
"""
import logging
import re
from pathlib import Path

from api.services.scanner.base import BaseScanner, PackageDependency, ScanResult

logger = logging.getLogger(__name__)


class PipScanner(BaseScanner):
    ecosystem = "pypi"
    manifest_files = ["requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"]

    async def scan(self) -> ScanResult:
        result = ScanResult(ecosystem=self.ecosystem)

        # requirements.txt variants
        req_patterns = ["requirements*.txt", "requirements/*.txt"]
        for pattern in req_patterns:
            for req_file in self._find_files(pattern):
                pkgs = self._parse_requirements_txt(req_file)
                result.packages.extend(pkgs)
                result.manifest_files.append(str(req_file.relative_to(self.repo_path)))

        # pyproject.toml (Poetry / PEP 517)
        for pyproject in self._find_files("pyproject.toml"):
            pkgs = self._parse_pyproject_toml(pyproject)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(pyproject.relative_to(self.repo_path)))

        # Pipfile
        for pipfile in self._find_files("Pipfile"):
            pkgs = self._parse_pipfile(pipfile)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(pipfile.relative_to(self.repo_path)))

        logger.info(f"Python scan: {len(result.packages)} packages in {len(result.manifest_files)} manifests")
        return result

    def _parse_requirements_txt(self, req_file: Path) -> list[PackageDependency]:
        packages = []
        try:
            for line in req_file.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                # Handle: package==1.2.3, package>=1.2.3, package~=1.2.3
                match = re.match(r"^([A-Za-z0-9_\-\.]+)\s*([><=!~]+)\s*([^\s;#]+)", line)
                if match:
                    name, _op, version = match.groups()
                    # Normalize to base version
                    clean_ver = re.sub(r"[^0-9.]", "", version.split(",")[0])
                    packages.append(PackageDependency(
                        name=name.lower().replace("_", "-"),
                        version=clean_ver or version,
                        ecosystem=self.ecosystem,
                        manifest_file=str(req_file.relative_to(self.repo_path)),
                    ))
                elif re.match(r"^[A-Za-z0-9_\-\.]+$", line):
                    packages.append(PackageDependency(
                        name=line.lower().replace("_", "-"),
                        version="latest",
                        ecosystem=self.ecosystem,
                        manifest_file=str(req_file.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"Failed to parse {req_file}: {e}")
        return packages

    def _parse_pyproject_toml(self, pyproject: Path) -> list[PackageDependency]:
        packages = []
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib
            except ImportError:
                logger.warning("tomllib not available, skipping pyproject.toml parsing")
                return packages

        try:
            data = tomllib.loads(pyproject.read_text())
            # Poetry dependencies
            poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            for name, version_spec in poetry_deps.items():
                if name.lower() == "python":
                    continue
                version = version_spec if isinstance(version_spec, str) else version_spec.get("version", "*")
                clean = re.sub(r"[^0-9.]", "", version.lstrip("^~>=< ").split(",")[0])
                packages.append(PackageDependency(
                    name=name.lower(),
                    version=clean or "latest",
                    ecosystem=self.ecosystem,
                    manifest_file=str(pyproject.relative_to(self.repo_path)),
                ))

            # PEP 517 / setuptools dependencies
            for dep in data.get("project", {}).get("dependencies", []):
                match = re.match(r"^([A-Za-z0-9_\-\.]+)\s*([><=!~]+)\s*([^\s;]+)?", dep)
                if match:
                    name, _op, version = match.groups()
                    clean = re.sub(r"[^0-9.]", "", (version or "").split(",")[0]) if version else "latest"
                    packages.append(PackageDependency(
                        name=name.lower().replace("_", "-"),
                        version=clean or "latest",
                        ecosystem=self.ecosystem,
                        manifest_file=str(pyproject.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"Failed to parse pyproject.toml at {pyproject}: {e}")
        return packages

    def _parse_pipfile(self, pipfile: Path) -> list[PackageDependency]:
        packages = []
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib
            except ImportError:
                return packages

        try:
            data = tomllib.loads(pipfile.read_text())
            for section in ["packages", "dev-packages"]:
                for name, version_spec in data.get(section, {}).items():
                    version = version_spec if isinstance(version_spec, str) else version_spec.get("version", "*")
                    clean = re.sub(r"[^0-9.]", "", version.lstrip("=<>~^").split(",")[0])
                    packages.append(PackageDependency(
                        name=name.lower(),
                        version=clean or "latest",
                        ecosystem=self.ecosystem,
                        manifest_file=str(pipfile.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"Failed to parse Pipfile at {pipfile}: {e}")
        return packages

    async def apply_fix(self, package_name: str, new_version: str, manifest_path: str) -> dict:
        """Update package version in requirements.txt or pyproject.toml."""
        file_path = self.repo_path / manifest_path
        try:
            content = file_path.read_text()
            before = content

            if manifest_path.endswith("requirements.txt") or "requirements" in manifest_path:
                # Replace version spec for the package
                pattern = re.compile(
                    rf"^({re.escape(package_name)}\s*[><=!~]+\s*)([^\s;#\n]+)",
                    re.IGNORECASE | re.MULTILINE
                )
                new_content = pattern.sub(rf"\g<1>{new_version}", content)
                if new_content != content:
                    file_path.write_text(new_content)
                    return {"file": manifest_path, "before": before, "after": new_content, "updated": True}

        except Exception as e:
            logger.error(f"Failed to apply pip fix for {package_name}: {e}")

        return {"file": manifest_path, "updated": False}
