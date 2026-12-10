"""6-tier dependency version resolution with in-memory TTL registry cache."""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

LOCKFILE_BASENAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "pipfile.lock",
    "gradle.lockfile",
    "go.sum",
    "cargo.lock",
    "packages.lock.json",
    "composer.lock",
    "gemfile.lock",
    "pubspec.lock",
    "mix.lock",
    "package.resolved",
    "conan.lock",
}

_CACHE_LOCK = threading.Lock()
_REGISTRY_CACHE: dict[tuple[str, str], tuple[str, float]] = {}
_CACHE_TTL_SECONDS = 3600.0


def _is_lockfile(source_manifest: str) -> bool:
    if not source_manifest:
        return False
    base = Path(source_manifest.replace("\\", "/")).name.lower()
    return base in LOCKFILE_BASENAMES


def _check_installed_metadata(root: Path, name: str, ecosystem: str) -> str:
    if not name or not root.is_dir():
        return ""
    eco = (ecosystem or "").lower()
    if eco == "npm":
        pkg_json = root / "node_modules" / Path(*name.split("/")) / "package.json"
        if pkg_json.is_file():
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
                ver = str(data.get("version") or "").strip()
                if ver:
                    return ver
            except Exception:
                pass
    elif eco == "pypi":
        norm = name.lower().replace("-", "_").replace(".", "_")
        for base_dir in (root / ".venv", root / "venv"):
            if not base_dir.is_dir():
                continue
            for dist_info in base_dir.rglob(f"{norm}-*.dist-info"):
                meta = dist_info / "METADATA"
                if meta.is_file():
                    try:
                        for line in meta.read_text(encoding="utf-8", errors="replace").splitlines():
                            if line.startswith("Version:"):
                                return line.split(":", 1)[1].strip()
                    except Exception:
                        pass
    return ""


def fetch_latest_registry_version(name: str, ecosystem: str, timeout: float = 2.0) -> str:
    """Best-effort cached lookup of latest package version from public registries."""
    eco = (ecosystem or "").strip().lower()
    pkg = (name or "").strip()
    if not pkg or eco not in {"npm", "pypi", "cargo", "nuget", "rubygems"}:
        return ""

    cache_key = (eco, pkg.lower())
    now = time.time()
    with _CACHE_LOCK:
        cached = _REGISTRY_CACHE.get(cache_key)
        if cached and cached[1] > now:
            return cached[0]

    latest = ""
    try:
        with httpx.Client(timeout=timeout) as client:
            if eco == "npm":
                r = client.get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest")
                if r.status_code == 200:
                    latest = str((r.json() or {}).get("version") or "").strip()
            elif eco == "pypi":
                r = client.get(f"https://pypi.org/pypi/{quote(pkg, safe='')}/json")
                if r.status_code == 200:
                    latest = str(((r.json() or {}).get("info") or {}).get("version") or "").strip()
            elif eco == "cargo":
                r = client.get(f"https://crates.io/api/v1/crates/{quote(pkg, safe='')}")
                if r.status_code == 200:
                    latest = str(((r.json() or {}).get("crate") or {}).get("newest_version") or "").strip()
            elif eco == "nuget":
                r = client.get(f"https://api.nuget.org/v3-flatcontainer/{quote(pkg.lower(), safe='')}/index.json")
                if r.status_code == 200:
                    vers = (r.json() or {}).get("versions") or []
                    if vers:
                        latest = str(vers[-1]).strip()
            elif eco == "rubygems":
                r = client.get(f"https://rubygems.org/api/v1/gems/{quote(pkg, safe='')}.json")
                if r.status_code == 200:
                    latest = str((r.json() or {}).get("version") or "").strip()
    except Exception:
        latest = ""

    with _CACHE_LOCK:
        _REGISTRY_CACHE[cache_key] = (latest, now + _CACHE_TTL_SECONDS)
    return latest


def resolve_versions(
    components: list[dict[str, Any]],
    root: str | Path,
    *,
    enable_registry: bool | None = None,
) -> None:
    """Assign version_source, version_confidence, declared_version, and optional latest_version."""
    root_path = Path(root) if root else Path(".")
    if enable_registry is None:
        enable_registry = os.environ.get("BOM_ENABLE_REGISTRY_LOOKUP", "1").lower() not in {"0", "false", "no"}
    max_lookups = int(os.environ.get("BOM_MAX_REGISTRY_LOOKUPS") or 50)
    timeout = float(os.environ.get("BOM_REGISTRY_TIMEOUT_SECONDS") or 2.0)

    registry_targets: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for comp in components:
        ver = str(comp.get("version") or "").strip()
        src_manifest = str(comp.get("source_manifest") or "")
        eco = str(comp.get("ecosystem") or "").lower()
        name = str(comp.get("name") or "")

        if comp.get("version_source") == "LOCKFILE" or (ver and _is_lockfile(src_manifest)):
            comp.setdefault("declared_version", ver)
            comp["version_source"] = "LOCKFILE"
            comp["version_confidence"] = "VERIFIED"
            continue

        installed_ver = _check_installed_metadata(root_path, name, eco)
        if installed_ver:
            if ver and not comp.get("declared_version"):
                comp["declared_version"] = ver
            comp["version"] = installed_ver
            comp["version_source"] = "INSTALLED_METADATA"
            comp["version_confidence"] = "VERIFIED"
            continue

        if ver and ver.lower() not in {"unknown", "*", "latest"}:
            comp["declared_version"] = str(comp.get("declared_version") or ver)
            comp["version_source"] = "MANIFEST"
            comp["version_confidence"] = "DECLARED"
            continue

        comp["version"] = ""
        comp.setdefault("declared_version", "")
        comp.setdefault("latest_version", "")
        comp["version_source"] = "UNKNOWN"
        comp["version_confidence"] = "UNKNOWN"
        if enable_registry and name and eco in {"npm", "pypi", "cargo", "nuget", "rubygems"}:
            registry_targets.setdefault((eco, name), []).append(comp)

    if enable_registry and registry_targets:
        targets = list(registry_targets.keys())[:max_lookups]
        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            futures = {
                pool.submit(fetch_latest_registry_version, name, eco, timeout): (eco, name)
                for eco, name in targets
            }
            for fut in as_completed(futures):
                eco, name = futures[fut]
                try:
                    latest = fut.result()
                except Exception:
                    latest = ""
                if latest:
                    for comp in registry_targets[(eco, name)]:
                        comp["latest_version"] = latest
                        if comp.get("version_source") == "UNKNOWN":
                            comp["version_source"] = "REGISTRY"
                            comp["version_confidence"] = "SUGGESTED"
