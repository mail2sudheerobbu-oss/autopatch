"""
Java / Kotlin Maven + Gradle Scanner
Parses pom.xml, build.gradle, build.gradle.kts.
"""
import logging
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from api.services.scanner.base import BaseScanner, PackageDependency, ScanResult

logger = logging.getLogger(__name__)
NS = {"maven": "http://maven.apache.org/POM/4.0.0"}


class MavenScanner(BaseScanner):
    ecosystem = "maven"
    manifest_files = ["pom.xml", "build.gradle", "build.gradle.kts"]

    async def scan(self) -> ScanResult:
        result = ScanResult(ecosystem=self.ecosystem)

        for pom in self._find_files("pom.xml"):
            if "target" in str(pom) or ".m2" in str(pom):
                continue
            pkgs = self._parse_pom_xml(pom)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(pom.relative_to(self.repo_path)))

        for gradle in list(self._find_files("build.gradle")) + list(self._find_files("build.gradle.kts")):
            if ".gradle" in str(gradle.parent):
                continue
            pkgs = self._parse_gradle(gradle)
            result.packages.extend(pkgs)
            result.manifest_files.append(str(gradle.relative_to(self.repo_path)))

        logger.info(f"Maven/Gradle scan: {len(result.packages)} packages")
        return result

    def _parse_pom_xml(self, pom_file: Path) -> list[PackageDependency]:
        packages = []
        try:
            tree = ET.parse(pom_file)
            root = tree.getroot()

            # Handle both namespaced and non-namespaced pom.xml
            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}")[0] + "}"

            # Extract properties for version variable resolution
            properties = {}
            props_el = root.find(f"{ns}properties")
            if props_el is not None:
                for prop in props_el:
                    tag = prop.tag.replace(f"{ns}", "")
                    properties[tag] = prop.text or ""

            # Parse dependencies
            for deps in root.findall(f".//{ns}dependencies"):
                for dep in deps.findall(f"{ns}dependency"):
                    group_id = self._get_text(dep, f"{ns}groupId", "")
                    artifact_id = self._get_text(dep, f"{ns}artifactId", "")
                    version = self._get_text(dep, f"{ns}version", "")
                    scope = self._get_text(dep, f"{ns}scope", "compile")

                    if not group_id or not artifact_id:
                        continue

                    # Resolve property references like ${spring.version}
                    if version.startswith("${") and version.endswith("}"):
                        prop_key = version[2:-1]
                        version = properties.get(prop_key, version)

                    packages.append(PackageDependency(
                        name=f"{group_id}:{artifact_id}",
                        version=version or "UNKNOWN",
                        ecosystem=self.ecosystem,
                        is_direct=scope != "test",
                        manifest_file=str(pom_file.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"Failed to parse pom.xml at {pom_file}: {e}")
        return packages

    def _parse_gradle(self, gradle_file: Path) -> list[PackageDependency]:
        packages = []
        try:
            content = gradle_file.read_text()
            # Match: implementation 'group:artifact:version' or implementation("group:artifact:version")
            patterns = [
                r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s+['"]([^'"]+):([^'"]+):([^'"]+)['"]""",
                r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s*\(\s*['"]([^'"]+):([^'"]+):([^'"]+)['"]\s*\)""",
            ]
            for pattern in patterns:
                for match in re.finditer(pattern, content):
                    group_id, artifact_id, version = match.groups()
                    packages.append(PackageDependency(
                        name=f"{group_id.strip()}:{artifact_id.strip()}",
                        version=version.strip(),
                        ecosystem=self.ecosystem,
                        manifest_file=str(gradle_file.relative_to(self.repo_path)),
                    ))
        except Exception as e:
            logger.warning(f"Failed to parse gradle file {gradle_file}: {e}")
        return packages

    def _get_text(self, element: ET.Element, tag: str, default: str = "") -> str:
        el = element.find(tag)
        return (el.text or default) if el is not None else default

    async def apply_fix(self, package_name: str, new_version: str, manifest_path: str) -> dict:
        """Update dependency version in pom.xml or build.gradle."""
        file_path = self.repo_path / manifest_path
        try:
            content = file_path.read_text()
            before = content

            if manifest_path.endswith("pom.xml"):
                # Parse and update XML
                tree = ET.parse(file_path)
                root = tree.getroot()
                ns = ""
                if root.tag.startswith("{"):
                    ns = root.tag.split("}")[0] + "}"

                group_id, artifact_id = package_name.split(":", 1) if ":" in package_name else ("", package_name)
                updated = False

                for dep in root.findall(f".//{ns}dependency"):
                    g = self._get_text(dep, f"{ns}groupId")
                    a = self._get_text(dep, f"{ns}artifactId")
                    if g == group_id and a == artifact_id:
                        ver_el = dep.find(f"{ns}version")
                        if ver_el is not None:
                            ver_el.text = new_version
                            updated = True

                if updated:
                    ET.indent(tree, space="    ")
                    tree.write(str(file_path), encoding="unicode", xml_declaration=False)
                    after = file_path.read_text()
                    return {"file": manifest_path, "before": before, "after": after, "updated": True}

            elif "build.gradle" in manifest_path:
                # Replace version in gradle string
                if ":" in package_name:
                    group_id, artifact_id = package_name.split(":", 1)
                    pattern = re.compile(
                        rf"""(['"]{re.escape(group_id)}:{re.escape(artifact_id)}:)[^'"]+(['"])""",
                        re.MULTILINE
                    )
                    new_content = pattern.sub(rf"\g<1>{new_version}\2", content)
                    if new_content != content:
                        file_path.write_text(new_content)
                        return {"file": manifest_path, "before": before, "after": new_content, "updated": True}

        except Exception as e:
            logger.error(f"Failed to apply maven fix for {package_name}: {e}")

        return {"file": manifest_path, "updated": False}
