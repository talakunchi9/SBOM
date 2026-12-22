"""Ecosystem manifest parsers. Files are read as text. Nothing is executed."""

from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

from .detector import KIND_BY_NAME

REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]+\])?\s*((?:==|>=|<=|~=|!=|>|<)\s*[^;#\s]+)?"
)
PNPM_PKG = re.compile(r"^\s+/?((?:@[^/\s]+/)?[^@\s]+)@([^:\s]+):")
GRADLE_GAV = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|compile|testCompile)\s*\(?\s*['\"]([^'\"]+)['\"]""",
    re.IGNORECASE,
)
GRADLE_MAP = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|compile)\s*\(?\s*group\s*:\s*['\"]([^'\"]+)['\"]\s*,\s*name\s*:\s*['\"]([^'\"]+)['\"]\s*,\s*version\s*:\s*['\"]([^'\"]+)['\"]""",
    re.IGNORECASE,
)


def _id() -> str:
    return str(uuid.uuid4())


def purl_npm(name: str, version: str) -> str:
    if name.startswith("@") and "/" in name:
        scope, _, rest = name.partition("/")
        n = quote(scope, safe="") + "/" + quote(rest, safe="")
    else:
        n = quote(name, safe="")
    return "pkg:npm/" + n + "@" + quote(version, safe="")


def _comp(**kwargs) -> dict:
    base = {
        "id": _id(),
        "name": "",
        "version": "",
        "ecosystem": "",
        "package_manager": "",
        "purl": "",
        "scope": "runtime",
        "direct": False,
        "source_manifest": "",
        "license": "",
        "hash": "",
        "supplier": "",
        "cpe": "",
        "raw": {},
    }
    base.update(kwargs)
    return base


def parse_manifest(kind: str, path: Path, rel: str) -> dict:
    raw = path.read_bytes()
    if kind in ("NODE_PACKAGE_JSON",):
        return parse_package_json(raw, rel)
    if kind in ("NODE_NPM_LOCK", "NODE_NPM_SHRINKWRAP"):
        return parse_npm_lock(raw, rel)
    if kind == "NODE_YARN_LOCK":
        return parse_yarn_lock(raw, rel)
    if kind == "NODE_PNPM_LOCK":
        return parse_pnpm_lock(raw, rel)
    if kind == "NODE_BUN_LOCK":
        return parse_bun_lock(raw, rel)
    if kind == "PY_REQUIREMENTS":
        return parse_requirements(raw, rel)
    if kind == "PY_PYPROJECT":
        return parse_pyproject(raw, rel)
    if kind == "PY_POETRY_LOCK":
        return parse_poetry_lock(raw, rel)
    if kind in ("PY_UV_LOCK", "PY_PDM_LOCK"):
        return parse_uv_or_pdm_lock(raw, rel)
    if kind == "PY_PIPFILE":
        return parse_pipfile(raw, rel)
    if kind == "PY_PIPFILE_LOCK":
        return parse_pipfile_lock(raw, rel)
    if kind == "JAVA_MAVEN_POM":
        return parse_pom(raw, rel)
    if kind == "JAVA_GRADLE_LOCK":
        return parse_gradle_lock(raw, rel)
    if kind == "JAVA_GRADLE":
        return parse_gradle(raw, rel)
    if kind == "GO_MODULE":
        return parse_go_mod(raw, rel)
    if kind == "GO_SUM":
        return parse_go_sum(raw, rel)
    if kind == "RUST_CARGO_LOCK":
        return parse_cargo_lock(raw, rel)
    if kind == "RUST_CARGO":
        return parse_cargo_toml(raw, rel)
    if kind == "DOTNET_PACKAGES_LOCK":
        return parse_nuget_lock(raw, rel)
    if kind == "DOTNET_PACKAGES_CONFIG":
        return parse_packages_config(raw, rel)
    if kind == "DOTNET_CSPROJ":
        return parse_csproj(raw, rel)
    if kind == "DOTNET_CENTRAL_PACKAGES":
        return parse_directory_packages(raw, rel)
    if kind == "PHP_COMPOSER_LOCK":
        return parse_composer_lock(raw, rel)
    if kind == "PHP_COMPOSER_JSON":
        return parse_composer_json(raw, rel)
    if kind == "RUBY_GEMFILE_LOCK":
        return parse_gemfile_lock(raw, rel)
    if kind == "RUBY_GEMFILE":
        return parse_gemfile(raw, rel)
    if kind == "DART_PUBSPEC":
        return parse_pubspec(raw, rel)
    if kind == "DART_PUBSPEC_LOCK":
        return parse_pubspec_lock(raw, rel)
    if kind == "ELIXIR_MIX":
        return parse_mix_exs(raw, rel)
    if kind == "ELIXIR_MIX_LOCK":
        return parse_mix_lock(raw, rel)
    if kind == "SWIFT_PACKAGE":
        return parse_package_swift(raw, rel)
    if kind == "SWIFT_RESOLVED":
        return parse_package_resolved(raw, rel)
    if kind == "CONAN_FILE":
        return parse_conanfile(raw, rel)
    if kind == "CONAN_LOCK":
        return parse_conan_lock(raw, rel)
    if kind == "OCAML_OPAM":
        return parse_opam(raw, rel)
    if kind == "R_DESCRIPTION":
        return parse_r_description(raw, rel)
    if kind in ("HASKELL_CABAL", "HASKELL_CABAL_PROJECT"):
        return parse_cabal(raw, rel)
    if kind == "JSON_MANIFEST":
        return parse_json_manifest(raw, rel)
    if kind == "CYCLONEDX_XML":
        return parse_cyclonedx_xml(raw, rel)
    if kind == "SPDX_TAG_VALUE":
        return parse_spdx_tag_value(raw, rel)
    raise KeyError(kind)


def parse_package_json(raw: bytes, rel: str) -> dict:
    data = json.loads(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}

    def add(mapping, scope: str) -> None:
        if not isinstance(mapping, dict):
            return
        for name, ver in mapping.items():
            version = ver if isinstance(ver, str) else ""
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    package_manager="npm",
                    purl=purl_npm(name, version),
                    scope=scope,
                    direct=True,
                    source_manifest=rel,
                )
            )

    add(data.get("dependencies"), "runtime")
    add(data.get("devDependencies"), "dev")
    add(data.get("optionalDependencies"), "optional")
    add(data.get("peerDependencies"), "peer")
    root_name = data.get("name") if isinstance(data.get("name"), str) else ""
    root_version = data.get("version") if isinstance(data.get("version"), str) else ""
    if root_name:
        res["root_package"] = {"name": root_name, "version": root_version, "ecosystem": "npm"}
    return res


def _lock_name(path: str, pkg: dict) -> str:
    name = pkg.get("name") or ""
    if name:
        return name
    name = path.removeprefix("node_modules/")
    idx = name.rfind("/node_modules/")
    if idx != -1:
        name = name[idx + len("/node_modules/") :]
    return name


def parse_npm_lock(raw: bytes, rel: str) -> dict:
    data = json.loads(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    id_for: dict[str, str] = {}

    def add_comp(comp: dict) -> None:
        key = comp["name"] + "@" + comp["version"]
        if key in id_for:
            return
        comp["id"] = _id()
        comp["source_manifest"] = rel
        comp["ecosystem"] = "npm"
        comp["package_manager"] = "npm"
        if not comp.get("purl"):
            comp["purl"] = purl_npm(comp["name"], comp["version"])
        id_for[key] = comp["id"]
        res["components"].append(comp)

    packages = data.get("packages") or {}
    if isinstance(packages, dict):
        for path, pkg in packages.items():
            if path == "" or not isinstance(pkg, dict):
                continue
            name = _lock_name(path, pkg)
            scope = "runtime"
            if pkg.get("dev"):
                scope = "dev"
            elif pkg.get("optional"):
                scope = "optional"
            trimmed = path.removeprefix("node_modules/")
            direct = path.startswith("node_modules/") and "/node_modules/" not in trimmed
            add_comp(
                _comp(
                    name=name,
                    version=pkg.get("version") or "",
                    scope=scope,
                    license=_first_license(pkg.get("license")),
                    hash=pkg.get("integrity") or "",
                    direct=direct,
                    raw={"resolved": pkg.get("resolved") or "", "integrity": pkg.get("integrity") or ""},
                )
            )

    def walk_v1(deps, parent_name: str) -> None:
        if not isinstance(deps, dict):
            return
        for name, dep in deps.items():
            if not isinstance(dep, dict):
                continue
            scope = "runtime"
            if dep.get("dev"):
                scope = "dev"
            elif dep.get("optional"):
                scope = "optional"
            version = dep.get("version") or ""
            add_comp(
                _comp(
                    name=name,
                    version=version,
                    scope=scope,
                    hash=dep.get("integrity") or "",
                    direct=parent_name == "",
                    raw={"resolved": dep.get("resolved") or "", "integrity": dep.get("integrity") or ""},
                )
            )
            walk_v1(dep.get("dependencies"), name)

    walk_v1(data.get("dependencies"), "")
    _link_lock(packages if isinstance(packages, dict) else {}, res)
    return res


def _link_lock(packages: dict, res: dict) -> None:
    by_name: dict[str, list[int]] = {}
    id_by_key = {}
    for i, comp in enumerate(res["components"]):
        by_name.setdefault(comp["name"], []).append(i)
        id_by_key[comp["name"] + "@" + comp["version"]] = comp["id"]
    for path, pkg in packages.items():
        if path == "" or not isinstance(pkg, dict) or not pkg.get("dependencies"):
            continue
        name = _lock_name(path, pkg)
        from_id = id_by_key.get(name + "@" + (pkg.get("version") or ""))
        if not from_id:
            continue
        subs = list(pkg["dependencies"].keys())
        for dep in subs:
            idxs = by_name.get(dep) or []
            if len(idxs) != 1:
                continue
            to = res["components"][idxs[0]]
            res["dependencies"].append(
                {"id": _id(), "from_component_id": from_id, "to_component_id": to["id"], "kind": "runtime"}
            )
        for comp in res["components"]:
            if comp["id"] == from_id:
                comp.setdefault("raw", {})["declared_sub_dependencies"] = subs
                break


def _first_license(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("type") or ""
    if isinstance(value, list) and value and isinstance(value[0], str):
        return value[0]
    return ""


def parse_yarn_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    names: list[str] = []
    version = ""

    def flush() -> None:
        nonlocal names, version
        if not version:
            names = []
            return
        seen = set()
        for name in names:
            name = name.strip('"')
            if not name or name in seen:
                continue
            seen.add(name)
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    package_manager="yarn",
                    purl=purl_npm(name, version),
                    source_manifest=rel,
                )
            )
        names = []
        version = ""

    for line in raw.decode("utf-8", "replace").split("\n"):
        trim = line.strip()
        if not trim or trim.startswith("#"):
            continue
        if not line.startswith((" ", "\t")) and trim.endswith(":"):
            flush()
            header = trim[:-1]
            for part in header.split(","):
                part = part.strip().strip('"')
                name = part
                idx = part.rfind("@")
                if idx > 0:
                    name = part[:idx]
                names.append(name)
            continue
        if trim.startswith("version "):
            version = trim[len("version ") :].strip('"')
    flush()
    return res


def parse_pnpm_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    seen = set()
    in_packages = False
    for line in raw.decode("utf-8", "replace").split("\n"):
        trim = line.strip()
        if trim == "packages:":
            in_packages = True
            continue
        if not in_packages:
            continue
        if line and line[0] not in " \t" and trim:
            break
        match = PNPM_PKG.match(line)
        if not match:
            continue
        name, version = match.group(1), match.group(2)
        key = name + "@" + version
        if key in seen:
            continue
        seen.add(key)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="npm",
                package_manager="pnpm",
                purl=purl_npm(name, version),
                source_manifest=rel,
            )
        )
    return res


def parse_requirements(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = REQ_LINE.match(line)
        if not match or not match.group(1):
            continue
        name = match.group(1)
        version = (match.group(2) or "").strip()
        for prefix in ("==", ">=", "<=", "~=", "!="):
            if version.startswith(prefix):
                version = version[len(prefix) :]
                break
        version = version.strip()
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pypi",
                package_manager="pip",
                purl=f"pkg:pypi/{name.lower()}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def _split_py_dep(text: str) -> tuple[str, str]:
    text = text.strip()
    for sep in ("==", ">=", "<=", "~=", "!=", ">", "<"):
        idx = text.find(sep)
        if idx != -1:
            return text[:idx].strip(), text[idx + len(sep) :].strip()
    return text, ""


def _literal_version(value: str) -> bool:
    text = (value or "").strip()
    return bool(text) and "$" not in text and "{" not in text and not text.lower().startswith(("file:", "git+", "git:", "http:", "https:", "workspace:"))


def _poetry_version(value) -> str:
    if isinstance(value, str):
        return value.removeprefix("^").removeprefix("~")
    if isinstance(value, dict) and isinstance(value.get("version"), str):
        return value["version"].removeprefix("^").removeprefix("~")
    return ""


def parse_pyproject(raw: bytes, rel: str) -> dict:
    data = tomllib.loads(raw.decode("utf-8", "replace"))
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    project = data.get("project") or {}
    root_name = project.get("name") if isinstance(project.get("name"), str) else ""
    root_version = project.get("version") if isinstance(project.get("version"), str) else ""
    if root_name:
        res["root_package"] = {"name": root_name, "version": root_version, "ecosystem": "pypi"}
    for dep in project.get("dependencies") or []:
        if not isinstance(dep, str):
            continue
        name, version = _split_py_dep(dep)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pypi",
                package_manager="pip",
                purl=f"pkg:pypi/{name.lower()}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    poetry_name = poetry.get("name") if isinstance(poetry.get("name"), str) else ""
    poetry_version = poetry.get("version") if isinstance(poetry.get("version"), str) else ""
    if poetry_name and not root_name:
        res["root_package"] = {"name": poetry_name, "version": poetry_version, "ecosystem": "pypi"}
    for name, value in (poetry.get("dependencies") or {}).items():
        if name == "python":
            continue
        version = _poetry_version(value)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pypi",
                package_manager="poetry",
                purl=f"pkg:pypi/{name.lower()}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    for name, value in (poetry.get("dev-dependencies") or {}).items():
        version = _poetry_version(value)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pypi",
                package_manager="poetry",
                purl=f"pkg:pypi/{name.lower()}@{version}",
                direct=True,
                scope="dev",
                source_manifest=rel,
            )
        )
    return res


def parse_poetry_lock(raw: bytes, rel: str) -> dict:
    data = tomllib.loads(raw.decode("utf-8", "replace"))
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for pkg in data.get("package") or []:
        scope = "dev" if pkg.get("category") == "dev" else "runtime"
        name = pkg.get("name") or ""
        version = pkg.get("version") or ""
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pypi",
                package_manager="poetry",
                purl=f"pkg:pypi/{name.lower()}@{version}",
                scope=scope,
                source_manifest=rel,
            )
        )
    return res


def parse_pipfile(raw: bytes, rel: str) -> dict:
    data = tomllib.loads(raw.decode("utf-8", "replace"))
    res = {"components": [], "dependencies": [], "source_manifest": rel}

    def add(mapping, scope: str) -> None:
        for name, value in (mapping or {}).items():
            version = _poetry_version(value)
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="pypi",
                    package_manager="pipenv",
                    purl=f"pkg:pypi/{name.lower()}@{version}",
                    direct=True,
                    scope=scope,
                    source_manifest=rel,
                )
            )

    add(data.get("packages"), "runtime")
    add(data.get("dev-packages"), "dev")
    return res


def parse_pipfile_lock(raw: bytes, rel: str) -> dict:
    data = json.loads(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}

    def emit(mapping, scope: str) -> None:
        if not isinstance(mapping, dict):
            return
        for name, value in mapping.items():
            version = ""
            if isinstance(value, dict):
                version = str(value.get("version") or "").removeprefix("==")
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="pypi",
                    package_manager="pipenv",
                    purl=f"pkg:pypi/{name.lower()}@{version}",
                    scope=scope,
                    source_manifest=rel,
                )
            )

    emit(data.get("default"), "runtime")
    emit(data.get("develop"), "dev")
    return res


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(el: ET.Element, name: str) -> str:
    for child in list(el):
        if _local(child.tag) == name and child.text:
            return child.text.strip()
    return ""


def parse_pom(raw: bytes, rel: str) -> dict:
    root = ET.fromstring(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    seen = set()

    def add(dep: ET.Element) -> None:
        group = _child_text(dep, "groupId")
        artifact = _child_text(dep, "artifactId")
        version = _child_text(dep, "version")
        if not artifact:
            return
        name = group + ":" + artifact
        key = name + "@" + version
        if key in seen:
            return
        seen.add(key)
        scope = _child_text(dep, "scope") or "runtime"
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="maven",
                package_manager="maven",
                purl=f"pkg:maven/{group}/{artifact}@{version}",
                scope=scope,
                direct=True,
                source_manifest=rel,
            )
        )

    group = _child_text(root, "groupId")
    artifact = _child_text(root, "artifactId")
    version = _child_text(root, "version")
    if group and artifact and _literal_version(version):
        add_name = group + ":" + artifact
        res["components"].append(
            _comp(
                name=add_name,
                version=version,
                ecosystem="maven",
                package_manager="maven",
                purl=f"pkg:maven/{group}/{artifact}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
        seen.add(add_name + "@" + version)

    for child in list(root):
        tag = _local(child.tag)
        if tag == "dependencies":
            for dep in list(child):
                if _local(dep.tag) == "dependency":
                    add(dep)
        elif tag == "dependencyManagement":
            for sub in list(child):
                if _local(sub.tag) != "dependencies":
                    continue
                for dep in list(sub):
                    if _local(dep.tag) == "dependency":
                        add(dep)
    return res


def parse_gradle(raw: bytes, rel: str) -> dict:
    text = raw.decode("utf-8", "replace")
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    seen = set()

    def add(group: str, artifact: str, version: str, scope: str) -> None:
        if not group or not artifact or not _literal_version(version) or "+" in version:
            return
        name = group + ":" + artifact
        key = name + "@" + version
        if key in seen:
            return
        seen.add(key)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="maven",
                package_manager="gradle",
                purl=f"pkg:maven/{group}/{artifact}@{version}",
                scope=scope,
                direct=True,
                source_manifest=rel,
            )
        )

    for match in GRADLE_GAV.finditer(text):
        parts = match.group(1).split(":")
        if len(parts) != 3:
            continue
        scope = "dev" if match.group(0).lower().startswith("test") else "runtime"
        add(parts[0], parts[1], parts[2], scope)
    for match in GRADLE_MAP.finditer(text):
        scope = "dev" if match.group(0).lower().startswith("test") else "runtime"
        add(match.group(1), match.group(2), match.group(3), scope)
    return res


def parse_gradle_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    seen = set()
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        gav = line.split("=", 1)[0]
        parts = gav.split(":", 2)
        if len(parts) != 3:
            continue
        group, artifact, version = parts
        name = group + ":" + artifact
        key = name + "@" + version
        if key in seen:
            continue
        seen.add(key)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="maven",
                package_manager="gradle",
                purl=f"pkg:maven/{group}/{artifact}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_go_mod(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    in_block = False
    for original in raw.decode("utf-8", "replace").splitlines():
        line = original.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :]
        elif not in_block:
            continue
        if "//" in line:
            line = line[: line.index("//")].strip()
        parts = line.split()
        if len(parts) < 2:
            continue
        name, version = parts[0], parts[1]
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="go",
                package_manager="go",
                purl=f"pkg:golang/{name}@{version}",
                direct="// indirect" not in original,
                source_manifest=rel,
            )
        )
    return res


def parse_go_sum(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    seen = set()
    for line in raw.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name, version = parts[0], parts[1]
        if version.endswith("/go.mod"):
            version = version[: -len("/go.mod")]
        key = name + "@" + version
        if not name or not version or key in seen:
            continue
        seen.add(key)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="go",
                package_manager="go",
                purl=f"pkg:golang/{name}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_cargo_lock(raw: bytes, rel: str) -> dict:
    data = tomllib.loads(raw.decode("utf-8", "replace"))
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for pkg in data.get("package") or []:
        name = pkg.get("name") or ""
        version = pkg.get("version") or ""
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="cargo",
                package_manager="cargo",
                purl=f"pkg:cargo/{name}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_cargo_toml(raw: bytes, rel: str) -> dict:
    data = tomllib.loads(raw.decode("utf-8", "replace"))
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    pkg = data.get("package") or {}
    root_name = pkg.get("name") if isinstance(pkg.get("name"), str) else ""
    root_version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
    if root_name:
        res["root_package"] = {"name": root_name, "version": root_version, "ecosystem": "cargo"}

    def emit(deps, scope: str) -> None:
        for name, value in (deps or {}).items():
            version = _poetry_version(value)
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="cargo",
                    package_manager="cargo",
                    purl=f"pkg:cargo/{name}@{version}",
                    direct=True,
                    scope=scope,
                    source_manifest=rel,
                )
            )

    emit(data.get("dependencies"), "runtime")
    emit(data.get("dev-dependencies"), "dev")
    return res


def parse_nuget_lock(raw: bytes, rel: str) -> dict:
    data = json.loads(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    deps = data.get("dependencies") or {}
    if isinstance(deps, dict):
        for tfm in deps.values():
            if not isinstance(tfm, dict):
                continue
            for name, item in tfm.items():
                version = item.get("resolved") if isinstance(item, dict) else ""
                res["components"].append(
                    _comp(
                        name=name,
                        version=version or "",
                        ecosystem="nuget",
                        package_manager="nuget",
                        purl=f"pkg:nuget/{name}@{version or ''}",
                        source_manifest=rel,
                    )
                )
    return res


def parse_packages_config(raw: bytes, rel: str) -> dict:
    root = ET.fromstring(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for el in root.iter():
        if _local(el.tag) != "package":
            continue
        name = el.attrib.get("id") or ""
        version = el.attrib.get("version") or ""
        if not name:
            continue
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="nuget",
                package_manager="nuget",
                purl=f"pkg:nuget/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_csproj(raw: bytes, rel: str) -> dict:
    root = ET.fromstring(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for el in root.iter():
        if _local(el.tag) != "PackageReference":
            continue
        name = el.attrib.get("Include") or el.attrib.get("Update") or ""
        version = el.attrib.get("Version") or _child_text(el, "Version")
        if not name:
            continue
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="nuget",
                package_manager="nuget",
                purl=f"pkg:nuget/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_composer_lock(raw: bytes, rel: str) -> dict:
    data = json.loads(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}

    def emit(items, scope: str) -> None:
        if not isinstance(items, list):
            return
        for pkg in items:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name") or ""
            version = pkg.get("version") or ""
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="composer",
                    package_manager="composer",
                    purl=f"pkg:composer/{name}@{version}",
                    scope=scope,
                    source_manifest=rel,
                )
            )

    emit(data.get("packages"), "runtime")
    emit(data.get("packages-dev"), "dev")
    return res


def parse_composer_json(raw: bytes, rel: str) -> dict:
    data = json.loads(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}

    def emit(mapping, scope: str) -> None:
        if not isinstance(mapping, dict):
            return
        for name, version in mapping.items():
            if name.startswith("php") or name.startswith("ext-"):
                continue
            ver = version if isinstance(version, str) else ""
            res["components"].append(
                _comp(
                    name=name,
                    version=ver,
                    ecosystem="composer",
                    package_manager="composer",
                    purl=f"pkg:composer/{name}@{ver}",
                    direct=True,
                    scope=scope,
                    source_manifest=rel,
                )
            )

    emit(data.get("require"), "runtime")
    emit(data.get("require-dev"), "dev")
    root_name = data.get("name") if isinstance(data.get("name"), str) else ""
    root_version = data.get("version") if isinstance(data.get("version"), str) else ""
    if root_name and not root_name.startswith(("php", "ext-")):
        res["root_package"] = {"name": root_name, "version": root_version, "ecosystem": "composer"}
    return res


def parse_gemfile(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for line in raw.decode("utf-8", "replace").splitlines():
        text = line.strip()
        if not text.startswith("gem "):
            continue
        parts = text.split(",", 2)
        name = ""
        version = ""
        for i, part in enumerate(parts):
            part = part.strip().strip("'\"")
            if i == 0:
                name = part.removeprefix("gem ").strip("'\"")
            elif not version:
                version = part.lstrip("~>=< ")
        if not name:
            continue
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="rubygems",
                package_manager="bundler",
                purl=f"pkg:gem/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_gemfile_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    in_specs = False
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if not in_specs:
            continue
        if line.startswith("    ") and not line.startswith("      "):
            text = line.strip()
            open_i = text.find("(")
            close_i = text.find(")")
            if open_i == -1 or close_i == -1:
                continue
            name = text[:open_i].strip()
            version = text[open_i + 1 : close_i]
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="rubygems",
                    package_manager="bundler",
                    purl=f"pkg:gem/{name}@{version}",
                    source_manifest=rel,
                )
            )
        elif line and not line.startswith(" "):
            in_specs = False
    return res


def parse_bun_lock(raw: bytes, rel: str) -> dict:
    """Bun text lockfile (JSON) packages map."""
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return res
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return res
    for key, meta in packages.items():
        name = str(key).lstrip("/")
        version = ""
        if isinstance(meta, list) and meta:
            version = str(meta[0]).split("@")[-1] if "@" in str(meta[0]) else str(meta[0])
        elif isinstance(meta, dict):
            version = str(meta.get("version") or "")
        if not name or name.startswith("."):
            continue
        if "@" in name and not name.startswith("@"):
            name, _, version = name.partition("@")
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="npm",
                package_manager="bun",
                purl=purl_npm(name, version),
                source_manifest=rel,
            )
        )
    return res


def parse_uv_or_pdm_lock(raw: bytes, rel: str) -> dict:
    data = tomllib.loads(raw.decode("utf-8", "replace"))
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for pkg in data.get("package") or data.get("metadata", {}).get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name") or ""
        version = str(pkg.get("version") or "")
        if not name:
            continue
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pypi",
                package_manager="pip",
                purl=f"pkg:pypi/{name}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_directory_packages(raw: bytes, rel: str) -> dict:
    root = ET.fromstring(raw)
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for el in root.iter():
        if _local(el.tag) != "PackageVersion":
            continue
        name = el.attrib.get("Include") or el.attrib.get("Update") or ""
        version = el.attrib.get("Version") or _child_text(el, "Version")
        if not name:
            continue
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="nuget",
                package_manager="nuget",
                purl=f"pkg:nuget/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


_PUB_DEP = re.compile(r"^([A-Za-z0-9_]+):\s*(.+)?$")
_MIX_DEP = re.compile(r"\{\s*:([a-zA-Z0-9_]+)\s*,\s*[\"']([^\"']+)[\"']")
_MIX_LOCK = re.compile(r"[\"']([a-zA-Z0-9_]+)[\"']\s*:\s*\{:hex,\s*:([a-zA-Z0-9_]+),\s*[\"']([^\"']+)[\"']")
_SWIFT_PKG = re.compile(
    r"""\.package\s*\(\s*(?:url:\s*)?[\"']([^\"']+)[\"']\s*,\s*(?:from|exact):\s*[\"']([^\"']+)[\"']""",
    re.IGNORECASE,
)
_OPAM_DEP = re.compile(r"[\"']([A-Za-z0-9_./+-]+)[\"'](?:\s*\{[^}]*\})?")
_CONAN_REQ = re.compile(r"^([A-Za-z0-9_./+-]+)/([^\s#]+)")


def parse_pubspec(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    section = ""
    for line in raw.decode("utf-8", "replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            section = line.strip().rstrip(":")
            continue
        if section not in ("dependencies", "dev_dependencies"):
            continue
        match = _PUB_DEP.match(line.strip())
        if not match:
            continue
        name, rest = match.group(1), (match.group(2) or "").strip()
        if name in {"flutter", "sdk"} or rest.startswith("sdk:"):
            continue
        version = ""
        if rest and not rest.startswith(("{", "path:", "git:")):
            version = rest.strip("'\"")
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="pub",
                package_manager="pub",
                purl=f"pkg:pub/{name}@{version}",
                scope="dev" if section == "dev_dependencies" else "runtime",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_pubspec_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    text = raw.decode("utf-8", "replace")
    in_packages = False
    current = ""
    version = ""
    for line in text.splitlines():
        if line.startswith("packages:"):
            in_packages = True
            continue
        if not in_packages:
            continue
        if line and not line.startswith(" ") and not line.startswith("\t"):
            break
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 2 and stripped.endswith(":"):
            if current and version:
                res["components"].append(
                    _comp(
                        name=current,
                        version=version,
                        ecosystem="pub",
                        package_manager="pub",
                        purl=f"pkg:pub/{current}@{version}",
                        source_manifest=rel,
                    )
                )
            current = stripped.rstrip(":")
            version = ""
        elif indent >= 4 and stripped.startswith("version:"):
            version = stripped.split(":", 1)[1].strip().strip("'\"")
    if current and version:
        res["components"].append(
            _comp(
                name=current,
                version=version,
                ecosystem="pub",
                package_manager="pub",
                purl=f"pkg:pub/{current}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_mix_exs(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for match in _MIX_DEP.finditer(raw.decode("utf-8", "replace")):
        name, version = match.group(1), match.group(2)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="hex",
                package_manager="mix",
                purl=f"pkg:hex/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_mix_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for match in _MIX_LOCK.finditer(raw.decode("utf-8", "replace")):
        name, version = match.group(1), match.group(3)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="hex",
                package_manager="mix",
                purl=f"pkg:hex/{name}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_package_swift(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    for match in _SWIFT_PKG.finditer(raw.decode("utf-8", "replace")):
        url, version = match.group(1), match.group(2)
        name = url.rstrip("/").split("/")[-1]
        if name.endswith(".git"):
            name = name[:-4]
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="swift",
                package_manager="swift",
                purl=f"pkg:swift/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_package_resolved(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return res
    pins = []
    if isinstance(data.get("pins"), list):
        pins = data["pins"]
    elif isinstance((data.get("object") or {}).get("pins"), list):
        pins = data["object"]["pins"]
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        name = pin.get("identity") or pin.get("package") or ""
        state = pin.get("state") or {}
        version = str(state.get("version") or pin.get("version") or "")
        if not name:
            continue
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="swift",
                package_manager="swift",
                purl=f"pkg:swift/{name}@{version}",
                source_manifest=rel,
            )
        )
    return res


def parse_conanfile(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    in_requires = False
    for line in raw.decode("utf-8", "replace").splitlines():
        text = line.strip()
        if text.startswith("[") and text.endswith("]"):
            in_requires = text.lower() == "[requires]"
            continue
        if not in_requires or not text or text.startswith("#"):
            continue
        match = _CONAN_REQ.match(text)
        if not match:
            continue
        name, version = match.group(1), match.group(2).split("@", 1)[0]
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="conan",
                package_manager="conan",
                purl=f"pkg:conan/{name}@{version}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_conan_lock(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return res
    graph = data.get("graph_lock", {}).get("nodes") or data.get("requires") or {}
    if isinstance(graph, dict):
        items = graph.values() if all(isinstance(v, dict) for v in graph.values()) else []
        if not items and graph:
            for ref in graph:
                if not isinstance(ref, str) or "/" not in ref:
                    continue
                name, version = ref.split("/", 1)
                version = version.split("@", 1)[0]
                res["components"].append(
                    _comp(
                        name=name,
                        version=version,
                        ecosystem="conan",
                        package_manager="conan",
                        purl=f"pkg:conan/{name}@{version}",
                        source_manifest=rel,
                    )
                )
            return res
        for node in items:
            ref = str(node.get("ref") or "")
            if "/" not in ref:
                continue
            name, version = ref.split("/", 1)
            version = version.split("#", 1)[0].split("@", 1)[0]
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="conan",
                    package_manager="conan",
                    purl=f"pkg:conan/{name}@{version}",
                    source_manifest=rel,
                )
            )
    return res


def parse_opam(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    text = raw.decode("utf-8", "replace")
    block = ""
    collecting = False
    for line in text.splitlines():
        if line.startswith("depends:"):
            collecting = True
            block = line.split(":", 1)[1]
            continue
        if collecting:
            if line and not line[0].isspace() and not line.startswith("["):
                break
            block += " " + line
    for match in _OPAM_DEP.finditer(block):
        name = match.group(1)
        if name in {"ocaml", "dune", "ocamlfind"}:
            continue
        res["components"].append(
            _comp(
                name=name,
                version="",
                ecosystem="opam",
                package_manager="opam",
                purl=f"pkg:opam/{name}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_r_description(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    text = raw.decode("utf-8", "replace")
    if not re.search(r"(?m)^Package:\s*\S+", text):
        return res
    fields: dict[str, str] = {}
    key = ""
    for line in text.splitlines():
        if not line:
            continue
        if line[0].isspace() and key:
            fields[key] += " " + line.strip()
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            fields[key] = value.strip()
    for field in ("Depends", "Imports", "LinkingTo", "Suggests"):
        raw_deps = fields.get(field) or ""
        for part in raw_deps.split(","):
            part = part.strip()
            if not part:
                continue
            name = re.split(r"\s|\(", part, maxsplit=1)[0].strip()
            version = ""
            ver_match = re.search(r"\(([^)]+)\)", part)
            if ver_match:
                version = re.sub(r"^[>=<]+\s*", "", ver_match.group(1).strip())
            if not name or name == "R":
                continue
            res["components"].append(
                _comp(
                    name=name,
                    version=version,
                    ecosystem="cran",
                    package_manager="cran",
                    purl=f"pkg:cran/{name}@{version}" if version else f"pkg:cran/{name}",
                    scope="optional" if field == "Suggests" else "runtime",
                    direct=True,
                    source_manifest=rel,
                )
            )
    return res


def parse_cabal(raw: bytes, rel: str) -> dict:
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    text = raw.decode("utf-8", "replace")
    collecting = False
    block = ""
    for line in text.splitlines():
        lower = line.lower().lstrip()
        if lower.startswith("build-depends:") or lower.startswith("packages:"):
            collecting = True
            block = line.split(":", 1)[1] if ":" in line else ""
            continue
        if collecting:
            if line and not line[0].isspace():
                break
            block += " " + line
    for part in re.split(r",|\n", block):
        part = part.strip()
        if not part or part.startswith("--"):
            continue
        match = re.match(r"([A-Za-z0-9_-]+)", part)
        if not match:
            continue
        name = match.group(1)
        if name.lower() in {"base", "packages"}:
            continue
        version = ""
        ver_match = re.search(r"([0-9]+(?:\.[0-9]+)*)", part)
        if ver_match:
            version = ver_match.group(1)
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem="hackage",
                package_manager="cabal",
                purl=f"pkg:hackage/{name}@{version}" if version else f"pkg:hackage/{name}",
                direct=True,
                source_manifest=rel,
            )
        )
    return res


def parse_json_manifest(raw: bytes, rel: str) -> dict:
    """Parses CycloneDX JSON, SPDX JSON, or generic JSON dependency manifests."""
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return res

    # 1. CycloneDX JSON
    if isinstance(data, dict) and (data.get("bomFormat") == "CycloneDX" or (data.get("components") and (data.get("specVersion") or data.get("metadata")))):
        components_raw = data.get("components") or []
        for comp in components_raw:
            if not isinstance(comp, dict):
                continue
            name = comp.get("name") or ""
            if not name:
                continue
            version = str(comp.get("version") or "")
            purl = comp.get("purl") or ""
            eco = "generic"
            if "pkg:npm" in purl:
                eco = "npm"
            elif "pkg:pypi" in purl or "pkg:pip" in purl:
                eco = "pypi"
            elif "pkg:maven" in purl:
                eco = "maven"
            elif "pkg:golang" in purl or "pkg:go" in purl:
                eco = "go"
            elif "pkg:cargo" in purl:
                eco = "cargo"
            elif "pkg:nuget" in purl:
                eco = "nuget"
            elif "pkg:composer" in purl:
                eco = "composer"
            elif "pkg:gem" in purl:
                eco = "rubygems"
            elif comp.get("type") == "library":
                eco = "npm"
            
            license_val = ""
            licenses = comp.get("licenses")
            if isinstance(licenses, list) and licenses:
                first = licenses[0]
                if isinstance(first, dict):
                    lic = first.get("license") or first
                    license_val = str(lic.get("id") or lic.get("name") or "")
                elif isinstance(first, str):
                    license_val = first

            hashes = {}
            for h in comp.get("hashes") or []:
                if isinstance(h, dict) and h.get("alg") and h.get("content"):
                    alg = str(h["alg"]).upper().replace("-", "")
                    if "SHA256" in alg:
                        hashes["SHA-256"] = h["content"]
                    elif "SHA1" in alg:
                        hashes["SHA-1"] = h["content"]
                    elif "SHA512" in alg:
                        hashes["SHA-512"] = h["content"]

            c = _comp(
                name=name,
                version=version,
                ecosystem=eco,
                package_manager=eco,
                purl=purl or f"pkg:{eco}/{name}@{version}" if version else f"pkg:{eco}/{name}",
                direct=True,
                source_manifest=rel,
                license=license_val,
                cpe=str(comp.get("cpe") or ""),
                supplier=str((comp.get("supplier") or {}).get("name") or comp.get("author") or ""),
                hash=hashes.get("SHA-256", ""),
                raw={"hashes": hashes, "description": comp.get("description") or ""},
            )
            res["components"].append(c)
        return res

    # 2. SPDX JSON
    if isinstance(data, dict) and (data.get("spdxVersion") or data.get("SPDXID") or (data.get("packages") and data.get("documentNamespace"))):
        packages_raw = data.get("packages") or []
        for pkg in packages_raw:
            if not isinstance(pkg, dict):
                continue
            spdx_id = str(pkg.get("SPDXID") or "")
            if spdx_id in ("SPDXRef-DOCUMENT", "SPDXRef-Package-Root"):
                continue
            name = pkg.get("name") or ""
            if not name:
                continue
            version = str(pkg.get("versionInfo") or "")
            purl = ""
            for ref in pkg.get("externalRefs") or []:
                if isinstance(ref, dict) and str(ref.get("referenceType")).lower() == "purl":
                    purl = str(ref.get("referenceLocator") or "")
                    break
            eco = "generic"
            if "pkg:npm" in purl:
                eco = "npm"
            elif "pkg:pypi" in purl:
                eco = "pypi"
            elif "pkg:maven" in purl:
                eco = "maven"
            elif "pkg:golang" in purl or "pkg:go" in purl:
                eco = "go"
            elif "pkg:cargo" in purl:
                eco = "cargo"
            elif "pkg:nuget" in purl:
                eco = "nuget"
            elif "pkg:composer" in purl:
                eco = "composer"
            elif "pkg:gem" in purl:
                eco = "rubygems"
            else:
                eco = "npm"

            lic = str(pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or "")
            if lic in ("NOASSERTION", "NONE"):
                lic = ""

            c = _comp(
                name=name,
                version=version if version != "NOASSERTION" else "",
                ecosystem=eco,
                package_manager=eco,
                purl=purl or (f"pkg:{eco}/{name}@{version}" if version and version != "NOASSERTION" else f"pkg:{eco}/{name}"),
                direct=True,
                source_manifest=rel,
                license=lic,
                supplier=str(pkg.get("supplier") or "").replace("Organization: ", "").replace("Person: ", ""),
            )
            res["components"].append(c)
        return res

    # 3. Standard package.json layout
    if isinstance(data, dict) and ("dependencies" in data or "devDependencies" in data or "peerDependencies" in data):
        return parse_package_json(raw, rel)

    # 4. Standard lockfile layout
    if isinstance(data, dict) and ("packages" in data or "lockfileVersion" in data):
        return parse_npm_lock(raw, rel)

    # 5. Generic components list or dictionary
    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        if isinstance(data.get("components"), list):
            items = data["components"]
        elif isinstance(data.get("packages"), list):
            items = data["packages"]
        elif isinstance(data.get("dependencies"), dict):
            for k, v in data["dependencies"].items():
                items.append({"name": k, "version": str(v) if isinstance(v, (str, int, float)) else ""})
        elif isinstance(data.get("dependencies"), list):
            items = data["dependencies"]

    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("package") or ""
        if not name:
            continue
        version = str(item.get("version") or "")
        eco = str(item.get("ecosystem") or "npm").lower()
        purl = item.get("purl") or f"pkg:{eco}/{name}@{version}" if version else f"pkg:{eco}/{name}"
        res["components"].append(
            _comp(
                name=name,
                version=version,
                ecosystem=eco,
                package_manager=eco,
                purl=purl,
                direct=True,
                source_manifest=rel,
                license=str(item.get("license") or ""),
            )
        )

    return res


def parse_cyclonedx_xml(raw: bytes, rel: str) -> dict:
    """Parses CycloneDX XML (1.2 - 1.6) manifest/BOM files."""
    res = {"components": [], "dependencies": [], "source_manifest": rel}
    try:
        root = ET.fromstring(raw)
    except Exception:
        return res

    def local_tag(tag: str) -> str:
        return tag.split("}")[-1] if "}" in tag else tag

    for comp_el in root.iter():
        if local_tag(comp_el.tag) != "component":
            continue
        name = ""
        version = ""
        purl = ""
        license_val = ""
        supplier_val = ""
        scope_val = "runtime"
        is_direct = True

        for child in comp_el:
            tag = local_tag(child.tag)
            if tag == "name" and child.text:
                name = child.text.strip()
            elif tag == "version" and child.text:
                version = child.text.strip()
            elif tag == "purl" and child.text:
                purl = child.text.strip()
            elif tag == "scope" and child.text:
                scope_val = child.text.strip().lower()
                if scope_val in ("optional", "dev", "test"):
                    is_direct = False
            elif tag == "supplier":
                for sup_child in child:
                    if local_tag(sup_child.tag) == "name" and sup_child.text:
                        supplier_val = sup_child.text.strip()
            elif tag == "licenses":
                for lic_el in child.iter():
                    if local_tag(lic_el.tag) in ("id", "name") and lic_el.text:
                        license_val = lic_el.text.strip()
                        break

        if not name:
            continue

        eco = "generic"
        if "pkg:npm" in purl:
            eco = "npm"
        elif "pkg:pypi" in purl or "pkg:pip" in purl:
            eco = "pypi"
        elif "pkg:maven" in purl:
            eco = "maven"
        elif "pkg:golang" in purl or "pkg:go" in purl:
            eco = "go"
        elif "pkg:cargo" in purl:
            eco = "cargo"
        elif "pkg:nuget" in purl:
            eco = "nuget"
        elif "pkg:composer" in purl:
            eco = "composer"
        elif "pkg:gem" in purl:
            eco = "rubygems"

        c = _comp(
            name=name,
            version=version,
            ecosystem=eco,
            package_manager=eco,
            purl=purl or (f"pkg:{eco}/{name}@{version}" if version else f"pkg:{eco}/{name}"),
            direct=is_direct,
            scope=scope_val,
            source_manifest=rel,
            license=license_val,
            supplier=supplier_val,
        )
        res["components"].append(c)

    return res


def parse_spdx_tag_value(raw: bytes, rel: str) -> dict:
    """Parses SPDX Tag-Value (.spdx) documents."""
    res: dict = {"components": [], "dependencies": [], "source_manifest": rel}
    text = raw.decode("utf-8", errors="replace")
    packages: list[dict] = []
    current: dict | None = None
    relationships: list[tuple[str, str]] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip()
        val = val.strip()

        if key == "PackageName":
            if current and current.get("name"):
                packages.append(current)
            current = {
                "spdx_id": "",
                "name": val,
                "version": "",
                "license": "",
                "supplier": "",
                "purl": "",
                "cpe": "",
            }
        elif current is not None:
            if key == "SPDXID":
                current["spdx_id"] = val
            elif key == "PackageVersion" and val not in ("NOASSERTION", "NONE"):
                current["version"] = val
            elif key in ("PackageLicenseConcluded", "PackageLicenseDeclared"):
                if not current["license"] and val not in ("NOASSERTION", "NONE"):
                    current["license"] = val
            elif key == "PackageSupplier" and val not in ("NOASSERTION", "NONE"):
                current["supplier"] = re.sub(r"^(Organization|Person):\s*", "", val, flags=re.IGNORECASE)
            elif key == "ExternalRef":
                parts = val.split()
                if len(parts) >= 3 and parts[1].lower() == "purl":
                    current["purl"] = parts[2]
                elif len(parts) >= 3 and "cpe" in parts[1].lower():
                    current["cpe"] = parts[2]

        if key == "Relationship":
            # Format: SPDXRef-A DEPENDS_ON SPDXRef-B
            r_parts = val.split()
            if len(r_parts) >= 3 and r_parts[1] == "DEPENDS_ON":
                relationships.append((r_parts[0], r_parts[2]))

    if current and current.get("name"):
        packages.append(current)

    by_spdx_id: dict[str, str] = {}
    for pkg in packages:
        spdx_id = pkg.get("spdx_id") or ""
        if spdx_id in ("SPDXRef-DOCUMENT", "SPDXRef-Package-Root"):
            continue
        purl = pkg.get("purl") or ""
        eco = "generic"
        if "pkg:npm" in purl:
            eco = "npm"
        elif "pkg:pypi" in purl or "pkg:pip" in purl:
            eco = "pypi"
        elif "pkg:maven" in purl:
            eco = "maven"
        elif "pkg:golang" in purl or "pkg:go" in purl:
            eco = "go"
        elif "pkg:cargo" in purl:
            eco = "cargo"
        elif "pkg:nuget" in purl:
            eco = "nuget"
        elif "pkg:composer" in purl:
            eco = "composer"
        elif "pkg:gem" in purl:
            eco = "rubygems"

        comp = _comp(
            name=pkg["name"],
            version=pkg["version"],
            ecosystem=eco,
            package_manager=eco,
            purl=purl or (f"pkg:{eco}/{pkg['name']}@{pkg['version']}" if pkg["version"] else f"pkg:{eco}/{pkg['name']}"),
            direct=True,
            scope="runtime",
            source_manifest=rel,
            license=pkg["license"],
            supplier=pkg["supplier"],
            cpe=pkg["cpe"],
        )
        res["components"].append(comp)
        if spdx_id:
            by_spdx_id[spdx_id] = comp["id"]

    for src_id, dst_id in relationships:
        frm = by_spdx_id.get(src_id)
        to = by_spdx_id.get(dst_id)
        if frm and to:
            res["dependencies"].append({"from_component_id": frm, "to_component_id": to})

    return res


# Imported by detector registration checks.
_ = KIND_BY_NAME
