"""Tests for 5 GB upload config defaults, streamed local upload, and 413 UPLOAD_TOO_LARGE."""

import base64
from dataclasses import replace
import io
import os
import zipfile
import psycopg
from fastapi.testclient import TestClient

TEST_DB = os.environ.get("TEST_DATABASE_URL", "postgresql://sbom:123456789@127.0.0.1:5432/sbom_test")
os.environ["CREDENTIAL_KEK"] = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
os.environ["DATABASE_URL"] = TEST_DB
os.environ["OBJECT_STORAGE_URL"] = "local://./data/test-objects"
os.environ["API_ALLOW_ORIGINS"] = "http://127.0.0.1:5173"
os.environ["VULN_PROVIDER"] = "osv"

from app.api import build  # noqa: E402
from app.core.config import load as load_config  # noqa: E402


def _fresh() -> None:
    conn = psycopg.connect(TEST_DB, autocommit=True)
    conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
    conn.execute("CREATE SCHEMA public")
    conn.execute("GRANT ALL ON SCHEMA public TO PUBLIC")
    conn.close()


def test_default_upload_and_archive_limits_are_5gb(monkeypatch):
    monkeypatch.delenv("MAX_UPLOAD_SIZE_BYTES", raising=False)
    monkeypatch.delenv("MAX_ARCHIVE_UNCOMPRESSED_BYTES", raising=False)
    monkeypatch.delenv("MAX_ARCHIVE_ENTRY_BYTES", raising=False)
    cfg = load_config()
    assert cfg.max_upload_bytes == 5 * 1024 * 1024 * 1024
    assert cfg.max_archive_uncompressed == 15 * 1024 * 1024 * 1024
    assert cfg.max_archive_entry_bytes == 5 * 1024 * 1024 * 1024


def test_streamed_upload_rejects_oversized_with_413_and_accepts_valid_archive(monkeypatch):
    _fresh()
    app = build()
    with TestClient(app) as client:
        # Temporarily lower max_upload_bytes on app state to verify 413 enforcement without sending 5 GB in unit tests
        original_cfg = app.state.cfg
        app.state.cfg = replace(original_cfg, max_upload_bytes=64)
        try:
            r_too_big = client.post(
                "/api/v1/scans/local",
                files={"file": ("big.zip", b"x" * 128, "application/zip")},
                data={"application_name": "LimitApp", "module_name": "api", "version": "1.0.0"},
            )
            assert r_too_big.status_code == 413
            body = r_too_big.json()
            assert body["error"]["code"] == "UPLOAD_TOO_LARGE"
        finally:
            app.state.cfg = original_cfg

        # Valid zip archive streams cleanly and queues scan
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("package.json", '{"name":"demo","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}')
        r_ok = client.post(
            "/api/v1/scans/local",
            files={"file": ("repo.zip", buf.getvalue(), "application/zip")},
            data={"application_name": "LimitApp", "module_name": "api", "version": "1.0.0"},
        )
        assert r_ok.status_code == 202
        assert r_ok.json()["data"]["scan_id"]
