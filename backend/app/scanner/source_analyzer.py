"""Language-aware source code dependency extraction and two-way usage classification."""

from __future__ import annotations

import ast
import json
import re
import sys
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .detector import Notes, SourceFile

NODE_BUILTINS = {
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
    "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http",
    "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
    "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
    "test", "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi",
    "worker_threads", "zlib",
}

PY_IMPORT_ALIASES = {
    "pil": "pillow",
    "yaml": "pyyaml",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
    "jose": "python-jose",
    "dateutil": "python-dateutil",
    "crypto": "pycryptodome",
    "cryptodome": "pycryptodome",
    "magic": "python-magic",
    "psycopg2": "psycopg2-binary",
    "git": "gitpython",
    "fitz": "pymupdf",
    "docx": "python-docx",
    "pptx": "python-pptx",
    "openpyxl": "openpyxl",
    "multipart": "python-multipart",
}

_JS_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
_JS_IMPORT_FROM_RE = re.compile(
    r"""^\s*(?:import|export)\s+(?:type\s+)?(?:[^\n;]*?\s+from\s+)?['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_JS_REQUIRE_RE = re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_DYNAMIC_IMPORT_RE = re.compile(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)""")

_GO_BLOCK_RE = re.compile(r"""import\s*\(([\s\S]*?)\)""", re.MULTILINE)
_GO_SINGLE_RE = re.compile(r"""^\s*import\s+(?:[A-Za-z_.\w]*\s+)?["']([^"']+)["']""", re.MULTILINE)
_GO_LINE_RE = re.compile(r"""["']([^"']+)["']""")

_JAVA_IMPORT_RE = re.compile(r"""^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;""", re.MULTILINE)
_JAVA_STD_PREFIXES = ("java.", "javax.", "jakarta.", "sun.", "com.sun.", "jdk.", "org.w3c.", "org.xml.")


def _normalize_npm_spec(spec: str, local_prefixes: set[str]) -> str:
    s = (spec or "").strip()
    if not s or s.startswith((".", "/", "node:", "data:", "http:", "https:")):
        return ""
    for pref in local_prefixes:
        if s == pref or s.startswith(pref + "/"):
            return ""
    if s.startswith("@"):
        parts = s.split("/")
        if len(parts) < 2 or not parts[1]:
            return ""
        pkg = f"{parts[0]}/{parts[1]}"
    else:
        pkg = s.split("/", 1)[0]
    if pkg.lower() in NODE_BUILTINS:
        return ""
    return pkg


def _extract_js_ts(text: str, local_prefixes: set[str]) -> tuple[list[str], str]:
    cleaned = _JS_COMMENT_RE.sub("", text)
    found: list[str] = []
    for regex in (_JS_IMPORT_FROM_RE, _JS_REQUIRE_RE, _JS_DYNAMIC_IMPORT_RE):
        for match in regex.finditer(cleaned):
            pkg = _normalize_npm_spec(match.group(1), local_prefixes)
            if pkg:
                found.append(pkg)
    return found, "js_ts_lexer"


def _local_py_modules(root: Path) -> set[str]:
    names: set[str] = set()
    try:
        for entry in root.iterdir():
            if entry.name.startswith("."):
                continue
            if entry.is_dir() and (entry / "__init__.py").exists():
                names.add(entry.name.lower())
            elif entry.is_file() and entry.suffix.lower() == ".py":
                names.add(entry.stem.lower())
    except OSError:
        pass
    return names


def _extract_python(text: str, local_py: set[str]) -> tuple[list[str], str]:
    tree = ast.parse(text)
    stdlib = getattr(sys, "stdlib_module_names", set())
    found: list[str] = []

    def _add_mod(mod_name: str) -> None:
        top = (mod_name or "").split(".", 1)[0].strip()
        if not top:
            return
        low = top.lower()
        if low in stdlib or low in local_py or top.startswith("_"):
            return
        found.append(PY_IMPORT_ALIASES.get(low, top))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _add_mod(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if getattr(node, "level", 0) and node.level > 0:
                continue
            if node.module:
                _add_mod(node.module)
        elif isinstance(node, ast.Call):
            fn = node.func
            is_importlib = (
                isinstance(fn, ast.Attribute)
                and fn.attr == "import_module"
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "importlib"
            )
            is_dunder = isinstance(fn, ast.Name) and fn.id == "__import__"
            if (is_importlib or is_dunder) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                _add_mod(node.args[0].value)
    return found, "python_ast"


def _go_local_module(root: Path) -> str:
    gomod = root / "go.mod"
    if not gomod.is_file():
        return ""
    try:
        for line in gomod.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.startswith("module "):
                return line.split(None, 1)[1].strip()
    except OSError:
        pass
    return ""


def _extract_go(text: str, local_mod: str) -> tuple[list[str], str]:
    found: list[str] = []
    candidates: list[str] = []
    for block in _GO_BLOCK_RE.finditer(text):
        for line_m in _GO_LINE_RE.finditer(block.group(1)):
            candidates.append(line_m.group(1))
    for single in _GO_SINGLE_RE.finditer(text):
        candidates.append(single.group(1))
    for pkg in candidates:
        first_seg = pkg.split("/", 1)[0]
        if "." not in first_seg:  # Go stdlib has no domain dot
            continue
        if local_mod and (pkg == local_mod or pkg.startswith(local_mod + "/")):
            continue
        parts = pkg.split("/")
        root_pkg = "/".join(parts[:3]) if parts[0] in {"github.com", "gitlab.com", "bitbucket.org"} and len(parts) >= 3 else pkg
        found.append(root_pkg)
    return found, "go_import_parser"


def _extract_java(text: str) -> tuple[list[str], str]:
    found: list[str] = []
    for match in _JAVA_IMPORT_RE.finditer(text):
        imp = match.group(1).strip()
        if imp.startswith(_JAVA_STD_PREFIXES):
            continue
        parts = imp.split(".")
        if len(parts) >= 2:
            found.append(".".join(parts[:3]) if len(parts) >= 3 else ".".join(parts[:2]))
    return found, "java_import_parser"


def _js_local_prefixes(root: Path) -> set[str]:
    prefixes = {"@", "~"}
    for fname in ("tsconfig.json", "jsconfig.json"):
        cfg_file = root / fname
        if not cfg_file.is_file():
            continue
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8", errors="replace"))
            paths = ((data.get("compilerOptions") or {}).get("paths") or {})
            for key in paths:
                clean = str(key).rstrip("*").rstrip("/")
                if clean:
                    prefixes.add(clean)
        except Exception:
            pass
    return prefixes


def _norm_pkg_identity(name: str, ecosystem: str) -> str:
    low = (name or "").strip().lower()
    eco = (ecosystem or "").strip().lower()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", low)
    return low


def _build_purl(name: str, version: str, ecosystem: str) -> str:
    eco = (ecosystem or "generic").lower()
    purl_eco = {"pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven"}.get(eco, eco)
    ver_part = f"@{version}" if version else ""
    return f"pkg:{purl_eco}/{name}{ver_part}"


def analyze_and_match_dependencies(
    root: str | Path,
    source_files: list[SourceFile],
    components: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
    notes: Notes | None = None,
    root_packages: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Analyze source files, classify declared dependencies, and emit USED_BUT_NOT_DECLARED records."""
    root_path = Path(root)
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    local_py = _local_py_modules(root_path)
    local_js_prefixes = _js_local_prefixes(root_path)
    local_go_mod = _go_local_module(root_path)

    coverage: dict[str, dict[str, Any]] = {}
    # (ecosystem, norm_pkg) -> metadata
    detected_refs: dict[tuple[str, str], dict[str, Any]] = {}

    for sf in source_files:
        eco = sf.ecosystem
        cov = coverage.setdefault(
            eco,
            {
                "analyzed_files": 0,
                "failed_files": 0,
                "truncated": bool(notes and notes.source_truncated),
                "complete": True,
            },
        )
        try:
            text = sf.path.read_text(encoding="utf-8", errors="replace")
            if eco == "pypi":
                pkgs, method = _extract_python(text, local_py)
            elif eco == "npm":
                pkgs, method = _extract_js_ts(text, local_js_prefixes)
            elif eco == "go":
                pkgs, method = _extract_go(text, local_go_mod)
            elif eco == "maven":
                pkgs, method = _extract_java(text)
            else:
                continue
            cov["analyzed_files"] += 1
        except Exception:
            cov["failed_files"] += 1
            cov["complete"] = False
            continue

        for raw_pkg in pkgs:
            norm = _norm_pkg_identity(raw_pkg, eco)
            if not norm:
                continue
            entry = detected_refs.setdefault(
                (eco, norm),
                {
                    "display_name": raw_pkg,
                    "ecosystem": eco,
                    "source_files": [],
                    "reference_count": 0,
                    "detection_method": method,
                },
            )
            entry["reference_count"] += 1
            if sf.rel not in entry["source_files"] and len(entry["source_files"]) < 25:
                entry["source_files"].append(sf.rel)

    for cov in coverage.values():
        if cov["truncated"] or cov["failed_files"] > 0:
            cov["complete"] = False

    # Map existing declared components by (ecosystem, norm_pkg)
    comp_by_id: dict[str, dict[str, Any]] = {str(c.get("id") or ""): c for c in components if c.get("id")}
    declared_keys: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for comp in components:
        if (comp.get("raw") or {}).get("is_root_manifest"):
            comp["usage_status"] = "IN_USE"
            continue
        eco = str(comp.get("ecosystem") or "").lower()
        norm = _norm_pkg_identity(str(comp.get("name") or ""), eco)
        if eco and norm:
            declared_keys.setdefault((eco, norm), []).append(comp)

    # First pass: direct source matches -> IN_USE
    in_use_ids: set[str] = set()
    matched_ref_keys: set[tuple[str, str]] = set()
    for (eco, norm), group in declared_keys.items():
        ref = detected_refs.get((eco, norm))
        if ref:
            matched_ref_keys.add((eco, norm))
            for comp in group:
                comp["usage_status"] = "IN_USE"
                comp["usage_metadata"] = {
                    "detection_method": ref["detection_method"],
                    "source_files": ref["source_files"],
                    "reference_count": ref["reference_count"],
                    "confidence": "HIGH",
                    "analyzed_at": now_iso,
                }
                if comp.get("id"):
                    in_use_ids.add(str(comp["id"]))

    # Second pass: BFS along dependency graph from IN_USE nodes -> INDIRECTLY_REQUIRED
    adj: dict[str, list[str]] = {}
    for dep in dependencies or []:
        frm = str(dep.get("from_component_id") or "")
        to = str(dep.get("to_component_id") or "")
        if frm and to:
            adj.setdefault(frm, []).append(to)

    reachable: set[str] = set()
    queue: deque[str] = deque(in_use_ids)
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in reachable and nxt not in in_use_ids:
                reachable.add(nxt)
                queue.append(nxt)

    # Third pass: classify remaining declared components
    for comp in components:
        if (comp.get("raw") or {}).get("is_root_manifest"):
            continue
        if comp.get("usage_status") == "IN_USE":
            continue
        cid = str(comp.get("id") or "")
        eco = str(comp.get("ecosystem") or "").lower()
        if cid and cid in reachable:
            comp["usage_status"] = "INDIRECTLY_REQUIRED"
            comp["usage_metadata"] = {
                "detection_method": "dependency_graph",
                "source_files": [],
                "reference_count": 0,
                "confidence": "HIGH",
                "analyzed_at": now_iso,
            }
            continue
        eco_cov = coverage.get(eco)
        if eco_cov and eco_cov["complete"] and eco_cov["analyzed_files"] > 0:
            comp["usage_status"] = "NOT_DETECTED_IN_SOURCE"
            comp["usage_metadata"] = {
                "detection_method": "source_analysis",
                "source_files": [],
                "reference_count": 0,
                "confidence": "MEDIUM",
                "analyzed_at": now_iso,
            }
        elif eco_cov and (eco_cov["truncated"] or eco_cov["failed_files"] > 0):
            comp["usage_status"] = "UNKNOWN"
            comp["usage_metadata"] = {
                "detection_method": "source_analysis_incomplete",
                "source_files": [],
                "reference_count": 0,
                "confidence": "UNKNOWN",
                "analyzed_at": now_iso,
            }
        else:
            comp["usage_status"] = "DECLARED"
            comp["usage_metadata"] = {
                "detection_method": "manifest_declaration",
                "source_files": [],
                "reference_count": 0,
                "confidence": "DECLARED",
                "analyzed_at": now_iso,
            }

    # Fourth pass: external packages detected in source but NOT declared -> USED_BUT_NOT_DECLARED
    self_keys: set[tuple[str, str]] = set()
    for rp in root_packages or []:
        r_eco = str(rp.get("ecosystem") or "").lower()
        r_name = str(rp.get("name") or "")
        r_norm = _norm_pkg_identity(r_name, r_eco)
        if r_eco and r_norm:
            self_keys.add((r_eco, r_norm))

    source_only_components: list[dict[str, Any]] = []
    for (eco, norm), ref in detected_refs.items():
        if (eco, norm) in matched_ref_keys or (eco, norm) in self_keys:
            continue
        # For Java imports, skip package prefixes if a Maven component already exists unless exact match
        if eco == "maven" and any(k[0] == "maven" and norm in k[1] for k in declared_keys):
            continue
        pkg_name = ref["display_name"]
        source_only_components.append(
            {
                "id": str(uuid.uuid4()),
                "name": pkg_name,
                "version": "",
                "declared_version": "",
                "latest_version": "",
                "version_source": "UNKNOWN",
                "version_confidence": "UNKNOWN",
                "ecosystem": eco,
                "package_manager": {"npm": "npm", "pypi": "pip", "go": "go", "maven": "maven"}.get(eco, eco),
                "purl": _build_purl(pkg_name, "", eco),
                "scope": "runtime",
                "direct": True,
                "source_manifest": ref["source_files"][0] if ref["source_files"] else "source-code",
                "detection_method": "source_analysis",
                "usage_status": "USED_BUT_NOT_DECLARED",
                "usage_metadata": {
                    "detection_method": ref["detection_method"],
                    "source_files": ref["source_files"],
                    "reference_count": ref["reference_count"],
                    "confidence": "MEDIUM",
                    "analyzed_at": now_iso,
                },
                "raw": {"source_only": True},
            }
        )

    all_components = list(components) + source_only_components

    # Mutually exclusive summary counts
    counts = {
        "declared": 0,
        "in_use": 0,
        "not_detected_in_source": 0,
        "used_but_not_declared": 0,
        "indirectly_required": 0,
        "unknown": 0,
    }
    seen_summary_keys: set[tuple[str, str]] = set()
    for comp in all_components:
        if (comp.get("raw") or {}).get("is_root_manifest"):
            continue
        eco = str(comp.get("ecosystem") or "").lower()
        norm = _norm_pkg_identity(str(comp.get("name") or ""), eco)
        key = (eco, norm)
        if key in seen_summary_keys:
            continue
        seen_summary_keys.add(key)
        st = str(comp.get("usage_status") or "UNKNOWN").upper()
        if st == "DECLARED":
            counts["declared"] += 1
        elif st == "IN_USE":
            counts["in_use"] += 1
        elif st == "NOT_DETECTED_IN_SOURCE":
            counts["not_detected_in_source"] += 1
        elif st == "USED_BUT_NOT_DECLARED":
            counts["used_but_not_declared"] += 1
        elif st == "INDIRECTLY_REQUIRED":
            counts["indirectly_required"] += 1
        else:
            counts["unknown"] += 1

    all_complete = bool(coverage) and all(c["complete"] for c in coverage.values())
    cov_status = "COMPLETE" if all_complete else ("PARTIAL" if coverage else "NOT_ANALYZED")

    summary = {
        **counts,
        "total_declared": (
            counts["declared"]
            + counts["in_use"]
            + counts["not_detected_in_source"]
            + counts["indirectly_required"]
            + counts["unknown"]
        ),
        "total_detected_in_source": counts["in_use"] + counts["used_but_not_declared"],
        "coverage_status": cov_status,
        "coverage": coverage,
    }
    return all_components, summary
