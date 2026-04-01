"""
Go / Rust / .NET / Ruby / PHP Scanner
Multi-ecosystem catch-all scanner for non-primary ecosystems.
"""
import json
import logging
import re
from pathlib import Path

from api.services.scanner.base import BaseScanner, PackageDependency, ScanResult

logger = logging.getLogger(__name__)


class GoScanner(BaseScanner):
    ecosystem = "go"
    manifest_files = ["go.mod"]

    async def scan(self) -> ScanResult:
        result = ScanResult(ecosystem=self.ecosystem)
        for go_mod in self._find_files("go.mod"):
            if "vendor" in str(go_mod):
                continue
            pkgs = self._parse_go_mod(go_mod)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(go_mod.relative_to(self.repo_path)))
        return result

    def _parse_go_mod(self, go_mod: Path) -> list[PackageDependency]:
        packages = []
        try:
            in_require = False
            for line in go_mod.read_text().splitlines():
                line = line.strip()
                if line.startswith("require ("):
                    in_require = True
                    continue
                if in_require and line == ")":
                    in_require = False
                    continue
                if in_require or line.startswith("require "):
                    dep_line = line.replace("require ", "").strip()
                    if "//" in dep_line:
                        dep_line = dep_line[:dep_line.index("//")].strip()
                    parts = dep_line.split()
                    if len(parts) >= 2:
                        packages.append(PackageDependency(
                            name=parts[0],
                            version=parts[1].lstrip("v"),
                            ecosystem=self.ecosystem,
                            manifest_file=str(go_mod.relative_to(self.repo_path)),
                        ))
        except Exception as e:
            logger.warning(f"Failed to parse go.mod: {e}")
        return packages

    async def apply_fix(self, package_name: str, new_version: str, manifest_path: str) -> dict:
        file_path = self.repo_path / manifest_path
        try:
            content = file_path.read_text()
            before = content
            pattern = re.compile(rf"({re.escape(package_name)}\s+)v[\d.]+(-\S+)?")
            new_content = pattern.sub(rf"\g<1>v{new_version}", content)
            if new_content != content:
                file_path.write_text(new_content)
                return {"file": manifest_path, "before": before, "after": new_content, "updated": True}
        except Exception as e:
            logger.error(f"Go fix failed: {e}")
        return {"file": manifest_path, "updated": False}


class RustScanner(BaseScanner):
    ecosystem = "cargo"
    manifest_files = ["Cargo.toml"]

    async def scan(self) -> ScanResult:
        result = ScanResult(ecosystem=self.ecosystem)
        for cargo_toml in self._find_files("Cargo.toml"):
            if "target" in str(cargo_toml):
                continue
            pkgs = self._parse_cargo_toml(cargo_toml)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(cargo_toml.relative_to(self.repo_path)))
        return result

    def _parse_cargo_toml(self, cargo_toml: Path) -> list[PackageDependency]:
        packages = []
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib
            except ImportError:
                return packages
        try:
            data = tomllib.loads(cargo_toml.read_text())
            for section in ["dependencies", "dev-dependencies", "build-dependencies"]:
                for name, spec in data.get(section, {}).items():
                    if isinstance(spec, str):
                        version = re.sub(r"[^0-9.]", "", spec)
                    elif isinstance(spec, dict):
                        version = spec.get("version", "").lstrip("^~=")
                    else:
                        continue
                    packages.append(PackageDependency(
                        name=name, version=version or "latest", ecosystem=self.ecosystem,
                        manifest_file=str(cargo_toml.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"Cargo.toml parse failed: {e}")
        return packages

    async def apply_fix(self, package_name: str, new_version: str, manifest_path: str) -> dict:
        file_path = self.repo_path / manifest_path
        try:
            content = file_path.read_text()
            before = content
            pattern = re.compile(rf'({re.escape(package_name)}\s*=\s*["\'])([^"\']+)(["\'])')
            new_content = pattern.sub(rf"\g<1>{new_version}\3", content)
            if new_content != content:
                file_path.write_text(new_content)
                return {"file": manifest_path, "before": before, "after": new_content, "updated": True}
        except Exception as e:
            logger.error(f"Rust fix failed: {e}")
        return {"file": manifest_path, "updated": False}


class DotNetScanner(BaseScanner):
    ecosystem = "nuget"
    manifest_files = ["*.csproj", "*.fsproj", "packages.config"]

    async def scan(self) -> ScanResult:
        result = ScanResult(ecosystem=self.ecosystem)
        for csproj in list(self._find_files("*.csproj")) + list(self._find_files("*.fsproj")):
            pkgs = self._parse_csproj(csproj)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(csproj.relative_to(self.repo_path)))
        return result

    def _parse_csproj(self, csproj: Path) -> list[PackageDependency]:
        import xml.etree.ElementTree as ET
        packages = []
        try:
            tree = ET.parse(csproj)
            for ref in tree.findall(".//PackageReference"):
                name = ref.get("Include", "")
                version = ref.get("Version", "") or (ref.find("Version").text if ref.find("Version") is not None else "")
                if name:
                    packages.append(PackageDependency(
                        name=name, version=version or "latest", ecosystem=self.ecosystem,
                        manifest_file=str(csproj.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"csproj parse failed: {e}")
        return packages

    async def apply_fix(self, package_name: str, new_version: str, manifest_path: str) -> dict:
        import xml.etree.ElementTree as ET
        file_path = self.repo_path / manifest_path
        try:
            content = file_path.read_text()
            before = content
            tree = ET.parse(file_path)
            updated = False
            for ref in tree.findall(".//PackageReference"):
                if ref.get("Include", "").lower() == package_name.lower():
                    ref.set("Version", new_version)
                    updated = True
            if updated:
                ET.indent(tree)
                tree.write(str(file_path))
                after = file_path.read_text()
                return {"file": manifest_path, "before": before, "after": after, "updated": True}
        except Exception as e:
            logger.error(f".NET fix failed: {e}")
        return {"file": manifest_path, "updated": False}


def get_all_scanners(repo_path: str) -> list[BaseScanner]:
    """Factory: returns all applicable scanners for a given repo."""
    scanners = [
        NpmScanner(repo_path),
        GoScanner(repo_path),
        RustScanner(repo_path),
        DotNetScanner(repo_path),
    ]
    # Import here to avoid circular imports
    from api.services.scanner.pip_scanner import PipScanner
    from api.services.scanner.maven_scanner import MavenScanner
    scanners.extend([PipScanner(repo_path), MavenScanner(repo_path)])
    return [s for s in scanners if s.is_applicable()]
