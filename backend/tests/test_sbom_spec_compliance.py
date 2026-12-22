"""Spec compliance & round-trip validation tests for CycloneDX 1.5, SPDX 2.3, and empty-dependency scans."""

import json
import re
from pathlib import Path

from app.core.validation import detect_and_validate_sbom_format
from app.export.formats import export_snapshot
from app.scanner.parsers import parse_manifest
from app.scanner.pipeline import scan_tree


def _sample_snapshot() -> dict:
    return {
        "id": "11111111-2222-3333-4444-555555555555",
        "application_name": "WorkforceEdge",
        "module_name": "backend-api",
        "application_version": "1.2.0",
        "scanner_name": "S-BOM-Engine",
        "scanner_version": "1.5.0",
        "generated_at": "2026-12-21T10:00:00Z",
        "repository_url": "https://github.com/example/backend",
        "components": [
            {
                "id": "c1",
                "name": "express",
                "version": "4.18.2",
                "ecosystem": "npm",
                "purl": "pkg:npm/express@4.18.2",
                "license": "MIT",
                "scope": "runtime",
                "supplier": "OpenJS Foundation",
                "hash": "a" * 64,
            },
            {
                "id": "c2",
                "name": "lodash",
                "version": "4.17.21",
                "ecosystem": "npm",
                "purl": "pkg:npm/lodash@4.17.21",
                "license": "UNKNOWN",
                "scope": "dev",
            },
            {
                "id": "c3",
                "name": "custom-lib",
                "version": "0.9.0",
                "ecosystem": "npm",
                "purl": "pkg:npm/custom-lib@0.9.0",
                "license": "Custom Proprietary License",
                "scope": "invalid_scope",
            },
        ],
        "dependencies": [
            {"from_component_id": "c1", "to_component_id": "c2"},
        ],
        "raw_metadata": {
            "vulnerability_matches": [
                {
                    "component_id": "c2",
                    "vulnerability_id": "CVE-2021-23337",
                    "severity": "HIGH",
                    "cvss_score": 7.2,
                    "source": "OSV",
                    "description": "Command injection in lodash",
                }
            ]
        },
    }


def test_cyclonedx_15_spec_compliance_and_roundtrip(tmp_path: Path):
    raw_bytes, media_type = export_snapshot("cyclonedx-json", _sample_snapshot())
    assert media_type == "application/vnd.cyclonedx+json"
    doc = json.loads(raw_bytes.decode("utf-8"))

    # Required CycloneDX 1.5 top-level fields
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert doc["serialNumber"].startswith("urn:uuid:")
    assert doc["metadata"]["timestamp"].endswith("Z")
    assert doc["metadata"]["component"]["type"] == "application"
    assert doc["metadata"]["component"]["name"] == "backend-api"

    # Unique bom-refs, valid scopes, and proper SPDX license id vs name
    comps = doc["components"]
    refs = [c["bom-ref"] for c in comps] + [doc["metadata"]["component"]["bom-ref"]]
    assert len(refs) == len(set(refs))

    by_name = {c["name"]: c for c in comps}
    assert by_name["express"]["scope"] == "required"
    assert by_name["express"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert by_name["express"]["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]

    assert by_name["lodash"]["scope"] == "optional"
    assert "licenses" not in by_name["lodash"]  # UNKNOWN omitted cleanly
    assert "scope" not in by_name["custom-lib"]  # invalid scope omitted cleanly
    assert by_name["custom-lib"]["licenses"] == [{"license": {"name": "Custom Proprietary License"}}]

    # Vulnerabilities omit empty vector
    vuln = doc["vulnerabilities"][0]
    assert vuln["id"] == "CVE-2021-23337"
    assert "vector" not in vuln["ratings"][0]
    assert vuln["affects"] == [{"ref": "pkg:npm/lodash@4.17.21"}]

    # Round-trip validation & re-parse
    fmt, ver = detect_and_validate_sbom_format(raw_bytes)
    assert (fmt, ver) == ("CycloneDX", "1.5")

    cdx_path = tmp_path / "export.cdx.json"
    cdx_path.write_bytes(raw_bytes)
    reparsed = parse_manifest("JSON_MANIFEST", cdx_path, "export.cdx.json")
    assert len(reparsed["components"]) == 3


def test_spdx_23_spec_compliance_and_roundtrip(tmp_path: Path):
    raw_bytes, media_type = export_snapshot("spdx-json", _sample_snapshot())
    assert media_type == "application/spdx+json"
    doc = json.loads(raw_bytes.decode("utf-8"))

    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["dataLicense"] == "CC0-1.0"
    assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
    assert doc["documentNamespace"].startswith("https://spdx.org/spdxdocs/")
    assert doc["creationInfo"]["created"].endswith("Z")
    assert doc["creationInfo"]["licenseListVersion"] == "3.22"

    spdx_id_re = re.compile(r"^SPDXRef-[a-zA-Z0-9.-]+$")
    for pkg in doc["packages"]:
        assert spdx_id_re.match(pkg["SPDXID"]), f"Invalid SPDXID: {pkg['SPDXID']}"

    by_name = {p["name"]: p for p in doc["packages"]}
    assert by_name["express"]["licenseConcluded"] == "MIT"
    assert by_name["lodash"]["licenseConcluded"] == "NOASSERTION"
    assert by_name["lodash"]["licenseDeclared"] == "NOASSERTION"

    # Round-trip validation & re-parse
    fmt, ver = detect_and_validate_sbom_format(raw_bytes)
    assert (fmt, ver) == ("SPDX", "SPDX-2.3")

    spdx_path = tmp_path / "export.spdx.json"
    spdx_path.write_bytes(raw_bytes)
    reparsed = parse_manifest("JSON_MANIFEST", spdx_path, "export.spdx.json")
    assert len(reparsed["components"]) == 3


def test_opensource_tool_syft_trivy_cdxgen_ingestion(tmp_path: Path):
    # Syft-style CycloneDX 1.5 fixture
    syft_cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-01T00:00:00Z",
            "tools": {"components": [{"type": "application", "name": "syft", "version": "1.18.0"}]},
        },
        "components": [
            {
                "bom-ref": "pkg:pypi/fastapi@0.115.0?package-id=1",
                "type": "library",
                "name": "fastapi",
                "version": "0.115.0",
                "purl": "pkg:pypi/fastapi@0.115.0",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    raw_cdx = json.dumps(syft_cdx).encode("utf-8")
    assert detect_and_validate_sbom_format(raw_cdx) == ("CycloneDX", "1.5")
    p_cdx = tmp_path / "syft.cdx.json"
    p_cdx.write_bytes(raw_cdx)
    parsed_cdx = parse_manifest("JSON_MANIFEST", p_cdx, "syft.cdx.json")
    assert parsed_cdx["components"][0]["name"] == "fastapi"
    assert parsed_cdx["components"][0]["ecosystem"] == "pypi"

    # Trivy-style SPDX 2.3 fixture
    trivy_spdx = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "trivy-scan",
        "documentNamespace": "https://aquasecurity.github.io/trivy/spdx-123",
        "creationInfo": {"created": "2026-12-01T00:00:00Z", "creators": ["Tool: trivy-0.58.0"]},
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-gin",
                "name": "github.com/gin-gonic/gin",
                "versionInfo": "v1.10.0",
                "downloadLocation": "NOASSERTION",
                "licenseConcluded": "MIT",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:golang/github.com/gin-gonic/gin@v1.10.0",
                    }
                ],
            }
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": "SPDXRef-Package-gin",
                "relationshipType": "DESCRIBES",
            }
        ],
    }
    raw_spdx = json.dumps(trivy_spdx).encode("utf-8")
    assert detect_and_validate_sbom_format(raw_spdx) == ("SPDX", "SPDX-2.3")
    p_spdx = tmp_path / "trivy.spdx.json"
    p_spdx.write_bytes(raw_spdx)
    parsed_spdx = parse_manifest("JSON_MANIFEST", p_spdx, "trivy.spdx.json")
    assert parsed_spdx["components"][0]["name"] == "github.com/gin-gonic/gin"


def test_empty_manifest_folder_scan_reports_zero_manifests(tmp_path: Path):
    (tmp_path / "README.md").write_text("# Source only, no dependencies\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("print('hello')\n", encoding="utf-8")

    snap = scan_tree(str(tmp_path), "1.5.0")
    assert snap["components"] == []
    assert snap["raw_metadata"]["manifests_detected"] == 0
