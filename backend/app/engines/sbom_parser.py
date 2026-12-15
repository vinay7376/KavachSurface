"""Open-Source (OSS) Manifest & CycloneDX / SPDX SBOM Parser (Hardened with defusedxml)."""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from defusedxml import DefusedXmlException
import defusedxml.ElementTree as ET

from ..config import get_max_sbom_bytes


def parse_sbom_or_manifest(
    filename: str,
    content: str,
    max_bytes: Optional[int] = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse CycloneDX JSON, SPDX JSON, package.json, requirements.txt, or pom.xml safely."""
    limit = max_bytes if max_bytes is not None else get_max_sbom_bytes()
    if len(content.encode("utf-8", errors="ignore")) > limit:
        raise ValueError(f"SBOM payload exceeds maximum allowed size ({limit} bytes).")

    lower = filename.lower().strip()
    packages: List[Dict[str, Any]] = []

    if lower.endswith(".json"):
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError("JSON SBOM root must be an object.")
        # CycloneDX
        if data.get("bomFormat") == "CycloneDX" or "components" in data:
            for comp in data.get("components", []):
                name = comp.get("name")
                ver = comp.get("version") or "unknown"
                purl = str(comp.get("purl", ""))
                eco = "npm" if "pkg:npm" in purl else ("PyPI" if "pkg:pypi" in purl else ("Maven" if "pkg:maven" in purl else "OSS"))
                if name:
                    packages.append({"name": name, "version": ver, "ecosystem": eco})
            return "CycloneDX", packages

        # SPDX
        if "spdxVersion" in data or "packages" in data:
            for pkg in data.get("packages", []):
                name = pkg.get("name")
                ver = pkg.get("versionInfo") or "unknown"
                if name:
                    packages.append({"name": name, "version": ver, "ecosystem": "OSS"})
            return "SPDX", packages

        # package.json
        if "dependencies" in data or "devDependencies" in data:
            for section in ("dependencies", "devDependencies"):
                sec_dict = data.get(section, {})
                if isinstance(sec_dict, dict):
                    for name, ver in sec_dict.items():
                        clean_ver = str(ver).lstrip("^~>=< ")
                        packages.append({"name": name, "version": clean_ver, "ecosystem": "npm"})
            return "package.json", packages

    if lower.endswith("requirements.txt") or lower.endswith(".txt"):
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)?\s*([A-Za-z0-9_.\-]+)?", line)
            if m:
                packages.append(
                    {
                        "name": m.group(1),
                        "version": m.group(2) or "unspecified",
                        "ecosystem": "PyPI",
                    }
                )
        return "requirements.txt", packages

    if lower.endswith("pom.xml") or lower.endswith(".xml"):
        try:
            root = ET.fromstring(content)
        except DefusedXmlException as exc:
            raise ValueError(f"Unsafe XML construct blocked: {exc}") from exc
        except ET.ParseError as exc:
            raise ValueError(f"Malformed XML document: {exc}") from exc

        for dep in root.iter():
            if dep.tag.endswith("dependency"):
                art = next((c.text for c in dep if c.tag.endswith("artifactId") and c.text), None)
                ver = next((c.text for c in dep if c.tag.endswith("version") and c.text), "unspecified")
                if art:
                    packages.append({"name": art.strip(), "version": ver.strip(), "ecosystem": "Maven"})
        return "pom.xml", packages

    raise ValueError(f"Unsupported SBOM or manifest format: {filename}")
