"""Tests for two-way source dependency analysis and 6-tier version resolution."""

from __future__ import annotations

import json
from pathlib import Path

from app.scanner import pipeline, version_resolver
from app.scanner.source_analyzer import analyze_and_match_dependencies


def _write(base: Path, rel: str, text: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_scenario_a_10_declared_8_detected_and_not_detected(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    deps = {
        "react": "^18.2.0",
        "axios": "^1.6.0",
        "lodash": "^4.17.21",
        "moment": "^2.29.4",
        "express": "^4.18.0",
        "bcrypt": "^5.1.0",
        "jsonwebtoken": "^9.0.0",
        "cors": "^2.8.5",
        "uuid": "^9.0.0",
        "dotenv": "^16.0.0",
    }
    _write(tmp_path, "package.json", json.dumps({"name": "demo", "version": "1.0.0", "dependencies": deps}))
    _write(
        tmp_path,
        "src/app.js",
        """
        import React from 'react';
        import axios from 'axios';
        import lodash from 'lodash';
        const express = require('express');
        const bcrypt = require('bcrypt');
        import jwt from 'jsonwebtoken';
        import cors from 'cors';
        import 'dotenv';
        // import moment from 'moment';  (commented out - must NOT be detected)
        import helper from './utils/helper';
        import fs from 'node:fs';
        """,
    )
    snap = pipeline.scan_tree(str(tmp_path), "1.0.0")
    by_name = {c["name"]: c for c in snap["components"]}

    for pkg in ("react", "axios", "lodash", "express", "bcrypt", "jsonwebtoken", "cors", "dotenv"):
        assert by_name[pkg]["usage_status"] == "IN_USE"
    assert by_name["moment"]["usage_status"] == "NOT_DETECTED_IN_SOURCE"
    assert by_name["uuid"]["usage_status"] == "NOT_DETECTED_IN_SOURCE"
    # Local & node built-in excluded
    assert "./utils/helper" not in by_name
    assert "fs" not in by_name

    summary = snap["raw_metadata"]["dependency_usage_summary"]
    assert summary["total_declared"] == 10
    assert summary["total_detected_in_source"] == 8
    assert summary["in_use"] == 8
    assert summary["not_detected_in_source"] == 2


def test_scenario_b_8_declared_10_detected_source_only_unknown_version(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    deps = {
        "react": "^18.2.0",
        "axios": "^1.6.0",
        "lodash": "^4.17.21",
        "express": "^4.18.0",
        "bcrypt": "^5.1.0",
        "jsonwebtoken": "^9.0.0",
        "cors": "^2.8.5",
        "dotenv": "^16.0.0",
    }
    _write(tmp_path, "package.json", json.dumps({"name": "demo", "version": "1.0.0", "dependencies": deps}))
    _write(
        tmp_path,
        "src/index.ts",
        """
        import React from 'react';
        import axios from 'axios';
        import _ from 'lodash/debounce';
        import express from 'express';
        import bcrypt from 'bcrypt';
        import jwt from 'jsonwebtoken';
        import cors from 'cors';
        import 'dotenv';
        import dayjs from 'dayjs';
        const z = await import('zod');
        """,
    )
    snap = pipeline.scan_tree(str(tmp_path), "1.0.0")
    by_name = {c["name"]: c for c in snap["components"]}
    assert by_name["dayjs"]["usage_status"] == "USED_BUT_NOT_DECLARED"
    assert by_name["dayjs"]["version"] == ""
    assert by_name["dayjs"]["version_source"] == "UNKNOWN"
    assert by_name["zod"]["usage_status"] == "USED_BUT_NOT_DECLARED"

    summary = snap["raw_metadata"]["dependency_usage_summary"]
    assert summary["total_declared"] == 8
    assert summary["total_detected_in_source"] == 10
    assert summary["used_but_not_declared"] == 2


def test_source_only_project_without_manifest_and_python_ast(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    _write(
        tmp_path,
        "app/main.py",
        """
import os
import sys
import requests
from PIL import Image
from .local_mod import helper
""",
    )
    _write(tmp_path, "app/local_mod.py", "def helper(): pass\n")

    snap = pipeline.scan_tree(str(tmp_path), "1.0.0")
    names = {c["name"] for c in snap["components"]}
    assert "requests" in names
    assert "pillow" in names
    assert "os" not in names
    assert "sys" not in names
    assert "local_mod" not in names


def test_transitive_indirectly_required_and_incomplete_analysis_unknown(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    comps = [
        {"id": "c1", "name": "axios", "version": "1.6.0", "ecosystem": "npm"},
        {"id": "c2", "name": "follow-redirects", "version": "1.15.4", "ecosystem": "npm"},
        {"id": "c3", "name": "unused-pkg", "version": "1.0.0", "ecosystem": "npm"},
    ]
    deps = [{"from_component_id": "c1", "to_component_id": "c2"}]
    _write(tmp_path, "src/api.js", "import axios from 'axios';\n")
    from app.scanner.detector import detect_with_sources

    _, sources, notes = detect_with_sources(tmp_path)
    out, _ = analyze_and_match_dependencies(tmp_path, sources, comps, deps, notes=notes)
    by_name = {c["name"]: c for c in out}
    assert by_name["axios"]["usage_status"] == "IN_USE"
    assert by_name["follow-redirects"]["usage_status"] == "INDIRECTLY_REQUIRED"
    assert by_name["unused-pkg"]["usage_status"] == "NOT_DETECTED_IN_SOURCE"

    # When source analysis is truncated/incomplete, unreferenced must be UNKNOWN
    notes.source_truncated = True
    comps2 = [
        {"id": "c1", "name": "axios", "version": "1.6.0", "ecosystem": "npm"},
        {"id": "c3", "name": "unused-pkg", "version": "1.0.0", "ecosystem": "npm"},
    ]
    out2, _ = analyze_and_match_dependencies(tmp_path, sources, comps2, [], notes=notes)
    assert {c["name"]: c["usage_status"] for c in out2}["unused-pkg"] == "UNKNOWN"


def test_version_confidence_exact_manifest_is_declared_and_lockfile_is_verified(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    comps = [
        {"name": "axios", "version": "1.6.0", "ecosystem": "npm", "source_manifest": "package.json"},
        {"name": "lodash", "version": "4.17.21", "ecosystem": "npm", "source_manifest": "package-lock.json"},
        {"name": "dayjs", "version": "", "ecosystem": "npm", "source_manifest": "src/app.js"},
    ]
    version_resolver.resolve_versions(comps, tmp_path, enable_registry=False)
    assert comps[0]["version_source"] == "MANIFEST"
    assert comps[0]["version_confidence"] == "DECLARED"
    assert comps[1]["version_source"] == "LOCKFILE"
    assert comps[1]["version_confidence"] == "VERIFIED"
    assert comps[2]["version"] == ""
    assert comps[2]["version_source"] == "UNKNOWN"
    assert comps[2]["version_confidence"] == "UNKNOWN"


def test_registry_lookup_populates_latest_without_overwriting_installed_and_handles_failure(tmp_path: Path, monkeypatch):
    comps = [{"name": "dayjs", "version": "", "ecosystem": "npm", "source_manifest": "src/app.js"}]
    monkeypatch.setattr(version_resolver, "fetch_latest_registry_version", lambda name, eco, timeout=2.0: "1.11.13")
    version_resolver.resolve_versions(comps, tmp_path, enable_registry=True)
    assert comps[0]["version"] == ""  # Never overwrite installed version
    assert comps[0]["latest_version"] == "1.11.13"
    assert comps[0]["version_source"] == "REGISTRY"
    assert comps[0]["version_confidence"] == "SUGGESTED"

    # Failure fallback
    comps_fail = [{"name": "zod", "version": "", "ecosystem": "npm", "source_manifest": "src/app.js"}]
    monkeypatch.setattr(version_resolver, "fetch_latest_registry_version", lambda name, eco, timeout=2.0: "")
    version_resolver.resolve_versions(comps_fail, tmp_path, enable_registry=True)
    assert comps_fail[0]["version"] == ""
    assert comps_fail[0]["latest_version"] == ""
    assert comps_fail[0]["version_source"] == "UNKNOWN"
    assert comps_fail[0]["version_confidence"] == "UNKNOWN"


def test_manifest_only_without_source_files_classifies_as_declared(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    deps = {"axios": "^1.6.0", "lodash": "^4.17.21"}
    _write(tmp_path, "package.json", json.dumps({"name": "manifest-only", "version": "1.0.0", "dependencies": deps}))

    snap = pipeline.scan_tree(str(tmp_path), "1.0.0")
    by_name = {c["name"]: c for c in snap["components"]}
    assert by_name["axios"]["usage_status"] == "DECLARED"
    assert by_name["lodash"]["usage_status"] == "DECLARED"

    summary = snap["raw_metadata"]["dependency_usage_summary"]
    assert summary["declared"] == 2
    assert summary["total_declared"] == 2
    assert summary["not_detected_in_source"] == 0
    assert summary["unknown"] == 0
    assert summary["coverage_status"] == "NOT_ANALYZED"


def test_root_manifest_metadata_excluded_from_components_and_counts(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BOM_ENABLE_REGISTRY_LOOKUP", "0")
    _write(
        tmp_path,
        "package.json",
        json.dumps(
            {
                "name": "in-use-demo",
                "version": "1.0.0",
                "dependencies": {"axios": "^1.6.0", "express": "^4.18.0"},
            }
        ),
    )
    _write(tmp_path, "src/index.js", "import axios from 'axios';\nimport selfPkg from 'in-use-demo';\n")

    snap = pipeline.scan_tree(str(tmp_path), "1.0.0")
    names = [c["name"] for c in snap["components"]]
    assert "in-use-demo" not in names
    assert sorted(names) == ["axios", "express"]
    assert snap["raw_metadata"]["root_packages"][0]["name"] == "in-use-demo"
    summary = snap["raw_metadata"]["dependency_usage_summary"]
    assert summary["total_declared"] == 2
    assert summary["in_use"] == 1
    assert summary["not_detected_in_source"] == 1
    assert summary["used_but_not_declared"] == 0
