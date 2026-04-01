"""
npm / yarn / pnpm Scanner
Parses package.json, package-lock.json, yarn.lock, pnpm-lock.yaml.
"""
import json
import logging
import re
from pathlib import Path

from api.services.scanner.base import BaseScanner, PackageDependency, ScanResult

logger = logging.getLogger(__name__)


class NpmScanner(BaseScanner):
    ecosystem = "npm"
    manifest_files = ["package.json"]

    async def scan(self) -> ScanResult:
        result = ScanResult(ecosystem=self.ecosystem)
        package_jsons = self._find_files("package.json")

        for pkg_file in package_jsons:
            # Skip node_modules
            if "node_modules" in str(pkg_file):
                continue
            try:
                data = json.loads(pkg_file.read_text())
                result.manifest_files.append(str(pkg_file.relative_to(self.repo_path)))

                # Direct dependencies
                for dep_section, is_direct in [
                    ("dependencies", True),
                    ("devDependencies", True),
                    ("peerDependencies", False),
                ]:
                    for name, version_spec in data.get(dep_section, {}).items():
                        clean_version = self._clean_version(version_spec)
                        result.packages.append(PackageDependency(
                            name=name,
                            version=clean_version,
                            ecosystem=self.ecosystem,
                            is_direct=is_direct,
                            manifest_file=str(pkg_file.relative_to(self.repo_path)),
                        ))
            except Exception as e:
                result.scan_errors.append(f"Failed to parse {pkg_file}: {e}")

        # Enrich with lock file versions for accuracy
        await self._enrich_from_lockfile(result)

        logger.info(f"npm scan: {len(result.packages)} packages in {len(result.manifest_files)} manifests")
        return result

    async def _enrich_from_lockfile(self, result: ScanResult) -> None:
        """Use lock file for exact resolved versions."""
        lock_files = {
            "package-lock.json": self._parse_npm_lock,
            "yarn.lock": self._parse_yarn_lock,
            "pnpm-lock.yaml": self._parse_pnpm_lock,
        }

        for lock_name, parser in lock_files.items():
            lock_files_found = self._find_files(lock_name)
            for lock_file in lock_files_found:
                if "node_modules" in str(lock_file):
                    continue
                try:
                    resolved = parser(lock_file)
                    # Update package versions with resolved versions
                    for pkg in result.packages:
                        if pkg.name in resolved:
                            pkg.version = resolved[pkg.name]
                except Exception as e:
                    result.scan_errors.append(f"Failed to parse {lock_file}: {e}")

    def _parse_npm_lock(self, lock_file: Path) -> dict[str, str]:
        data = json.loads(lock_file.read_text())
        resolved = {}
        # npm v2/v3 lockfile format
        for pkg_key, pkg_data in data.get("packages", {}).items():
            if pkg_key.startswith("node_modules/"):
                name = pkg_key[len("node_modules/"):]
                resolved[name] = pkg_data.get("version", "")
        return resolved

    def _parse_yarn_lock(self, lock_file: Path) -> dict[str, str]:
        """Parse yarn.lock v1 or v2 format."""
        resolved = {}
        content = lock_file.read_text()
        # Match: "package@version": { version "x.y.z" }
        pattern = re.compile(r'^"?([^@\s]+)@[^:]+:?\s*\n\s+version[:\s]+"([^"]+)"', re.MULTILINE)
        for match in pattern.finditer(content):
            resolved[match.group(1)] = match.group(2)
        return resolved

    def _parse_pnpm_lock(self, lock_file: Path) -> dict[str, str]:
        resolved = {}
        try:
            import yaml
            data = yaml.safe_load(lock_file.read_text())
            for key, val in (data.get("packages", {}) or {}).items():
                # key format: /name/version or /name@version
                parts = key.strip("/").rsplit("/", 1)
                if len(parts) == 2:
                    resolved[parts[0]] = parts[1]
        except ImportError:
            pass
        return resolved

    def _clean_version(self, version_spec: str) -> str:
        """Strip semver range specifiers to get a clean version."""
        if not version_spec or version_spec in ("*", "latest"):
            return "latest"
        # Remove ^, ~, >=, <=, >, <, =, spaces
        cleaned = re.sub(r"[^0-9.]", "", version_spec.split(" ")[0].strip("^~>=< "))
        return cleaned or version_spec

    async def apply_fix(self, package_name: str, new_version: str, manifest_path: str) -> dict:
        """Update package version in package.json."""
        file_path = self.repo_path / manifest_path
        try:
            data = json.loads(file_path.read_text())
            before_content = json.dumps(data, indent=2)
            updated = False

            for section in ["dependencies", "devDependencies", "peerDependencies"]:
                if package_name in data.get(section, {}):
                    old_spec = data[section][package_name]
                    # Preserve range specifier (^, ~)
                    prefix = ""
                    if old_spec.startswith("^"):
                        prefix = "^"
                    elif old_spec.startswith("~"):
                        prefix = "~"
                    data[section][package_name] = f"{prefix}{new_version}"
                    updated = True

            if updated:
                after_content = json.dumps(data, indent=2)
                file_path.write_text(after_content + "\n")
                return {"file": manifest_path, "before": before_content, "after": after_content, "updated": True}
        except Exception as e:
            logger.error(f"Failed to apply npm fix for {package_name}: {e}")

        return {"file": manifest_path, "updated": False}
