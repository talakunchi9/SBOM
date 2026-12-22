"""Tests for unified SBOM upload (CycloneDX JSON/XML, SPDX JSON/Tag-Value) via POST /api/v1/scans/local."""

import base64
import json
import os
import psycopg
from fastapi.testclient import TestClient

TEST_DB = os.environ.get("TEST_DATABASE_URL", "postgresql://sbom:123456789@127.0.0.1:5432/sbom_test")
os.environ["CREDENTIAL_KEK"] = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
os.environ["DATABASE_URL"] = TEST_DB
os.environ["OBJECT_STORAGE_URL"] = "local://./data/test-objects"
os.environ["API_ALLOW_ORIGINS"] = "http://127.0.0.1:5173"
os.environ["VULN_PROVIDER"] = "osv"

from app.api import build  # noqa: E402
from app.scanner.detector import match_file  # noqa: E402
from app.scanner.parsers import parse_spdx_tag_value  # noqa: E402


def _fresh() -> None:
    conn = psycopg.connect(TEST_DB, autocommit=True)
    conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
    conn.execute("CREATE SCHEMA public")
    conn.execute("GRANT ALL ON SCHEMA public TO PUBLIC")
    conn.close()


def test_spdx_tag_value_detector_and_parser():
    spec = match_file("sample.spdx")
    assert spec == ("SPDX_TAG_VALUE", "spdx", 6)

    raw = (
        "SPDXVersion: SPDX-2.3\n"
        "SPDXID: SPDXRef-DOCUMENT\n"
        "PackageName: lodash\n"
        "SPDXID: SPDXRef-Pkg-lodash\n"
        "PackageVersion: 4.17.21\n"
        "PackageLicenseConcluded: MIT\n"
        "PackageSupplier: Organization: OpenJS\n"
        "ExternalRef: PACKAGE-MANAGER purl pkg:npm/lodash@4.17.21\n"
        "PackageName: express\n"
        "SPDXID: SPDXRef-Pkg-express\n"
        "PackageVersion: 4.18.2\n"
        "PackageLicenseDeclared: MIT\n"
        "ExternalRef: PACKAGE-MANAGER purl pkg:npm/express@4.18.2\n"
        "Relationship: SPDXRef-Pkg-express DEPENDS_ON SPDXRef-Pkg-lodash\n"
    ).encode("utf-8")

    parsed = parse_spdx_tag_value(raw, "sample.spdx")
    names = {c["name"]: c for c in parsed["components"]}
    assert "lodash" in names
    assert names["lodash"]["version"] == "4.17.21"
    assert names["lodash"]["ecosystem"] == "npm"
    assert names["lodash"]["license"] == "MIT"
    assert "express" in names
    assert len(parsed["dependencies"]) == 1


def test_local_scan_sbom_validation_and_acceptance():
    _fresh()
    app = build()
    with TestClient(app) as client:
        # 1. Invalid JSON
        r_bad_json = client.post(
            "/api/v1/scans/local",
            files={"file": ("broken.cdx.json", b"{not-valid-json", "application/json")},
            data={"application_name": "SbomApp", "module_name": "api", "version": "1.0.0"},
        )
        assert r_bad_json.status_code == 400
        assert r_bad_json.json()["error"]["code"] == "INVALID_SBOM"

        # 2. Invalid XML
        r_bad_xml = client.post(
            "/api/v1/scans/local",
            files={"file": ("bom.xml", b"<bom><unclosed>", "application/xml")},
            data={"application_name": "SbomApp", "module_name": "api", "version": "1.0.0"},
        )
        assert r_bad_xml.status_code == 400
        assert r_bad_xml.json()["error"]["code"] == "INVALID_SBOM"

        # 3. Invalid .spdx
        r_bad_spdx = client.post(
            "/api/v1/scans/local",
            files={"file": ("invalid.spdx", b"hello world", "text/plain")},
            data={"application_name": "SbomApp", "module_name": "api", "version": "1.0.0"},
        )
        assert r_bad_spdx.status_code == 400
        assert r_bad_spdx.json()["error"]["code"] == "INVALID_SBOM"

        # 4. Unsupported extension
        r_unsup = client.post(
            "/api/v1/scans/local",
            files={"file": ("notes.txt", b"just text", "text/plain")},
            data={"application_name": "SbomApp", "module_name": "api", "version": "1.0.0"},
        )
        assert r_unsup.status_code == 400
        assert r_unsup.json()["error"]["code"] == "UNSUPPORTED_FILE"

        # 5. Valid CycloneDX JSON accepted and queued
        cdx_payload = json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"type": "library", "name": "axios", "version": "1.6.0", "purl": "pkg:npm/axios@1.6.0"}
            ],
        }).encode("utf-8")
        r_cdx = client.post(
            "/api/v1/scans/local",
            files={"file": ("sbom.cdx.json", cdx_payload, "application/json")},
            data={"application_name": "SbomApp", "module_name": "api", "version": "1.0.0"},
        )
        assert r_cdx.status_code in (200, 202)
        assert r_cdx.json()["data"]["scan_id"]

        # 6. Valid SPDX Tag-Value accepted and queued
        spdx_payload = (
            "SPDXVersion: SPDX-2.3\n"
            "SPDXID: SPDXRef-DOCUMENT\n"
            "PackageName: requests\n"
            "SPDXID: SPDXRef-Pkg-requests\n"
            "PackageVersion: 2.31.0\n"
            "ExternalRef: PACKAGE-MANAGER purl pkg:pypi/requests@2.31.0\n"
        ).encode("utf-8")
        r_spdx = client.post(
            "/api/v1/scans/local",
            files={"file": ("app.spdx", spdx_payload, "text/plain")},
            data={"application_name": "SbomApp", "module_name": "worker", "version": "1.0.0"},
        )
        assert r_spdx.status_code in (200, 202)
        assert r_spdx.json()["data"]["scan_id"]
