#!/usr/bin/env python3
"""Validate the generated playbook corpus under playbooks/.

The validator is independent of the generator's file-writing path: it parses
every YAML file with PyYAML, enforces the documented schema, re-derives the
contract from reports/cve-matrix.json, and finally compares each committed file
with a fresh in-memory generation (byte for byte) so manual edits or stale
outputs fail the check.

Exit code: 0 = all checks passed, 1 = at least one validation error.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

import yaml

sys.dont_write_bytecode = True  # keep the repository free of __pycache__ artifacts

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS_DIR = ROOT / "playbooks"
MATRIX_PATH = ROOT / "reports" / "cve-matrix.json"
VULNRICHMENT_PATH = ROOT / "research" / "cve" / "vulnrichment.json"
GENERATOR_PATH = ROOT / "scripts" / "generate-playbooks.py"
DOCS_PATH = ROOT / "docs" / "PLAYBOOKS.md"
README_PATH = PLAYBOOKS_DIR / "README.md"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
TOP_LEVEL_KEYS = {
    "schema_version",
    "cve",
    "title",
    "severity",
    "access",
    "reproducible",
    "version_basis",
    "docker",
    "requirements",
    "setup",
    "detection",
    "notes",
    "references",
}
DOCKER_KEYS = {"vulnerable", "patched", "compose_file"}
SERVICE_KEYS = {"image", "version", "port", "env"}
REQUIREMENT_KEYS = {"admin", "user", "self_registration", "notes"}
DETECTION_KEYS = {
    "modules",
    "command",
    "vulnerable_expect",
    "patched_expect",
    "safe",
    "notes",
    "lab_verified",
}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
ACCESS_VALUES = {"unauth", "user", "admin", "unknown"}
EXPECT_VALUES = {"finding", "no_finding", "manual"}
ALLOWED_IMAGES = {"quay.io/keycloak/keycloak", "jboss/keycloak"}


class Validation:
    def __init__(self) -> None:
        self.errors: "list[str]" = []
        self.checks = 0

    def check(self, condition: bool, message: str) -> bool:
        self.checks += 1
        if not condition:
            self.errors.append(message)
        return condition

    def require_keys(self, mapping, expected, label: str):
        self.checks += 1
        if not isinstance(mapping, dict):
            self.errors.append(label + ": expected a mapping")
            return False
        actual = set(mapping)
        missing = expected - actual
        extra = actual - expected
        if missing:
            self.errors.append(label + ": missing keys " + ", ".join(sorted(missing)))
        if extra:
            self.errors.append(label + ": unexpected keys " + ", ".join(sorted(extra)))
        return not missing and not extra

    def fail(self, message: str) -> None:
        self.errors.append(message)


def load_generator():
    spec = importlib.util.spec_from_file_location("generate_playbooks", GENERATOR_PATH)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load " + str(GENERATOR_PATH))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_matrix() -> "tuple[dict, dict]":
    data = json.loads(MATRIX_PATH.read_text())
    rows = data.get("rows") or []
    matrix = {}
    for row in rows:
        cve = str(row.get("cve") or "").strip().upper()
        if cve in matrix:
            raise SystemExit("matrix contains duplicate CVE " + cve)
        matrix[cve] = row
    vulnrichment = {}
    if VULNRICHMENT_PATH.exists():
        try:
            loaded = json.loads(VULNRICHMENT_PATH.read_text())
        except ValueError:
            loaded = {}
        if isinstance(loaded, dict):
            vulnrichment = loaded
    return matrix, vulnrichment


def derive_modules(row) -> "list[str]":
    """Derive the detection module list from the matrix module column."""
    raw = str(row.get("module") or "").strip()
    if raw in ("", "-", "\u2014", "\u2014"):
        return ["core-cve-database"]
    modules = []
    for piece in re.split(r"[+,]", raw):
        piece = re.sub(r"\s*\(version\)\s*$", "", piece.strip())
        if piece and piece not in modules:
            modules.append(piece)
    return modules or ["core-cve-database"]


def expected_admin_env(version: str) -> "dict[str, str]":
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", version or "")
    if not match:
        return {}
    key = tuple(int(part) for part in match.groups())
    if key >= (26, 0, 0):
        return {"KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": "admin"}
    if key >= (17, 0, 0):
        return {"KEYCLOAK_ADMIN": "admin", "KEYCLOAK_ADMIN_PASSWORD": "admin"}
    return {"KEYCLOAK_USER": "admin", "KEYCLOAK_PASSWORD": "admin"}


def validate_playbook(
    v: Validation, cve: str, data, row, vulnrichment_record, tag_set, version_key, generator
) -> None:
    label = "playbooks/" + cve + "/playbook.yaml"
    if not v.check(isinstance(data, dict), label + ": not a YAML mapping"):
        return
    v.require_keys(data, TOP_LEVEL_KEYS, label)

    v.check(data.get("schema_version") == 1, label + ": schema_version must be 1")
    v.check(data.get("cve") == cve, label + ": cve must match the folder name")
    v.check(isinstance(data.get("title"), str) and data["title"].strip() != "", label + ": title must be a non-empty string")
    v.check(data.get("severity") in SEVERITIES, label + ": severity must be one of " + ", ".join(sorted(SEVERITIES)))
    v.check(data.get("access") in ACCESS_VALUES, label + ": access must be one of " + ", ".join(sorted(ACCESS_VALUES)))
    v.check(isinstance(data.get("reproducible"), bool), label + ": reproducible must be a boolean")
    v.check(isinstance(data.get("version_basis"), str) and data["version_basis"].strip() != "", label + ": version_basis must be a non-empty string")
    v.check(isinstance(data.get("notes"), str), label + ": notes must be a string")

    # Matrix consistency -----------------------------------------------------
    matrix_title = " ".join(str(row.get("title") or "").split())
    v.check(data.get("title") == matrix_title, label + ": title does not match reports/cve-matrix.json")
    expected_severity = str(row.get("severity") or "info").lower()
    if expected_severity not in SEVERITIES:
        expected_severity = "info"
    v.check(data.get("severity") == expected_severity, label + ": severity does not match the matrix")
    v.check(data.get("access") == str(row.get("auth") or "unknown"), label + ": access does not match the matrix auth column")
    detection = data.get("detection") if isinstance(data.get("detection"), dict) else {}
    v.check(detection.get("lab_verified") == bool(row.get("lab_verified")), label + ": detection.lab_verified does not match the matrix")

    # Docker block -----------------------------------------------------------
    docker = data.get("docker")
    if v.require_keys(docker, DOCKER_KEYS, label + " docker"):
        v.check(docker.get("compose_file") == "docker-compose.yml", label + ": docker.compose_file must be docker-compose.yml")
        vulnerable = docker.get("vulnerable")
        patched = docker.get("patched")
        for name, expected_port in (("vulnerable", 8080), ("patched", 8081)):
            service = docker.get(name)
            if not v.require_keys(service, SERVICE_KEYS, label + " docker." + name):
                continue
            v.check(service.get("port") == expected_port, label + ": docker." + name + ".port must be " + str(expected_port))
            v.check(isinstance(service.get("image"), str), label + ": docker." + name + ".image must be a string")
            v.check(isinstance(service.get("version"), str), label + ": docker." + name + ".version must be a string")
            env = service.get("env")
            v.check(isinstance(env, dict), label + ": docker." + name + ".env must be a mapping")
            if isinstance(env, dict):
                v.check(all(isinstance(k, str) and isinstance(val, str) for k, val in env.items()), label + ": docker." + name + ".env must map strings to strings")

        reproducible = bool(data.get("reproducible"))
        if reproducible:
            for name, expected_port in (("vulnerable", 8080), ("patched", 8081)):
                service = docker.get(name) or {}
                image = service.get("image")
                version = service.get("version")
                v.check(image in ALLOWED_IMAGES, label + ": unexpected image repository for " + name)
                # lab-pinned rows (LAB_PINNED_TAGS in the generator) may pin a published
                # fix release that postdates the pinned registry snapshot.
                lab_pinned = (
                    bool(data.get("detection", {}).get("lab_verified"))
                    and "lab-pinned builds documented in" in str(data.get("version_basis") or "")
                )
                if not lab_pinned:
                    v.check(version in tag_set, label + ": " + name + " version " + repr(version) + " is not in the pinned registry snapshot")
                if service:
                    v.check(service.get("env") == expected_admin_env(version), label + ": " + name + " env does not match the bootstrap convention for " + str(version))
                    if image == "jboss/keycloak":
                        v.check(version_key(version) < (19, 0, 0), label + ": jboss/keycloak is only plausible for legacy versions")
            vulnerable_version = (docker.get("vulnerable") or {}).get("version")
            patched_version = (docker.get("patched") or {}).get("version")
            v.check(vulnerable_version != patched_version, label + ": vulnerable and patched versions must differ")
            v.check(version_key(patched_version) > version_key(vulnerable_version), label + ": patched version must be newer than the vulnerable version")
            branches = generator.server_branches(row) or []
            v.check(
                any(generator.branch_contains(candidate, vulnerable_version) for candidate in branches),
                label + ": vulnerable version must be inside an affected matrix range",
            )
            v.check(
                not any(generator.branch_contains(candidate, patched_version) for candidate in branches),
                label + ": patched negative-control version must be outside every affected matrix range",
            )
        else:
            for name in ("vulnerable", "patched"):
                service = docker.get(name) or {}
                v.check(service.get("image") == "n/a", label + ": non-reproducible docker." + name + ".image must be n/a")
                v.check(service.get("version") == "n/a", label + ": non-reproducible docker." + name + ".version must be n/a")
                v.check(service.get("env") == {}, label + ": non-reproducible docker." + name + ".env must be empty")
            v.check("not reproducible" in str(data.get("version_basis") or ""), label + ": non-reproducible version_basis must explain the reason")

    # Requirements -----------------------------------------------------------
    requirements = data.get("requirements")
    if v.require_keys(requirements, REQUIREMENT_KEYS, label + " requirements"):
        for name in ("admin", "user", "self_registration"):
            v.check(isinstance(requirements.get(name), bool), label + ": requirements." + name + " must be a boolean")
        v.check(requirements.get("admin") == (data.get("access") == "admin"), label + ": requirements.admin must match access=admin")
        v.check(requirements.get("user") == (data.get("access") == "user"), label + ": requirements.user must match access=user")
        v.check(isinstance(requirements.get("notes"), str) and requirements["notes"].strip() != "", label + ": requirements.notes must be a non-empty string")

    # Setup ------------------------------------------------------------------
    setup = data.get("setup")
    v.check(isinstance(setup, list) and len(setup) > 0, label + ": setup must be a non-empty list")
    if isinstance(setup, list):
        v.check(all(isinstance(step, str) and step.strip() for step in setup), label + ": every setup step must be a non-empty string")

    # Detection --------------------------------------------------------------
    if v.require_keys(detection, DETECTION_KEYS, label + " detection"):
        modules = detection.get("modules")
        v.check(isinstance(modules, list) and len(modules) > 0, label + ": detection.modules must be a non-empty list")
        v.check(modules == derive_modules(row), label + ": detection.modules do not match the matrix module column")
        command = detection.get("command")
        v.check(isinstance(command, str) and command.strip() != "", label + ": detection.command must be a non-empty string")
        v.check(detection.get("vulnerable_expect") in EXPECT_VALUES, label + ": invalid vulnerable_expect")
        v.check(detection.get("patched_expect") in EXPECT_VALUES, label + ": invalid patched_expect")
        v.check(detection.get("safe") is True, label + ": detection.safe must be true")
        v.check(isinstance(detection.get("notes"), str) and detection["notes"].strip() != "", label + ": detection.notes must be a non-empty string")
        v.check(isinstance(detection.get("lab_verified"), bool), label + ": detection.lab_verified must be a boolean")

        if isinstance(command, str):
            v.check("<target>" in command, label + ": detection.command must use the <target> placeholder")
            has_admin_user = "--admin-user" in command
            has_admin_pass = "--admin-password" in command
            if data.get("access") == "admin":
                v.check(has_admin_user and has_admin_pass, label + ": admin-access detection must pass the disposable lab admin credentials")
            elif has_admin_user or has_admin_pass:
                v.check(
                    "--admin-user admin" in command and "--admin-password admin" in command,
                    label + ": only the exact disposable-lab admin/admin credentials may be used for version fingerprinting",
                )
            for forbidden in ("--self", "--unsafe", "--brute", "--show-evidence"):
                v.check(forbidden not in command, label + ": detection.command must not use " + forbidden)
            if bool(row.get("in_db")):
                v.check(command.startswith("./bin/keyclohack cve " + cve + " "), label + ": in-db rows must use the single-CVE runner")
                v.check("-u <target> --json" in command, label + ": single-CVE command must pass -u <target> --json")
            else:
                v.check(command.startswith("./bin/keyclohack scan "), label + ": rows outside the advisory DB must use scan")
                v.check("--modules core-cve-database" in command, label + ": scan fallback must select core-cve-database")
            if data.get("access") == "user":
                v.check("--self" in str(detection.get("notes") or ""), label + ": user-access detection notes must explain the --self caveat")

        # Expectation contract (deterministic from the matrix).
        dedicated = [module for module in derive_modules(row) if module != "core-cve-database"]
        detection_available = bool(row.get("db_effective")) or bool(dedicated)
        if not data.get("reproducible"):
            v.check(detection.get("vulnerable_expect") == "manual", label + ": non-reproducible rows must expect a manual vulnerable result")
            v.check(detection.get("patched_expect") == "manual", label + ": non-reproducible rows must expect a manual patched result")
        else:
            expected_vulnerable = "finding" if detection_available else "manual"
            v.check(detection.get("vulnerable_expect") == expected_vulnerable, label + ": vulnerable_expect does not follow the detection contract")
            if detection.get("patched_expect") == "no_finding":
                patched_version = (docker.get("patched") or {}).get("version")
                explicit = False
                for expression in list(row.get("ranges") or ()) + [str(row.get("range_display") or "")]:
                    for match in re.finditer(r"<\s*(\d+\.\d+\.\d+)", expression):
                        if match.group(1) == patched_version:
                            explicit = True
                v.check(explicit, label + ": patched_expect=no_finding requires an explicit exclusive fix upper bound")
            else:
                v.check(detection.get("patched_expect") in ("manual", "finding"), label + ": invalid patched_expect")

        if vulnrichment_record and vulnrichment_record.get("present"):
            v.check("CISA Vulnrichment" in str(data.get("notes") or ""), label + ": notes must include the CISA Vulnrichment SSVC summary")

    # References -------------------------------------------------------------
    references = data.get("references")
    v.check(isinstance(references, list) and len(references) > 0, label + ": references must be a non-empty list")
    if isinstance(references, list):
        allowed = set()
        for url in list(row.get("source_urls") or ()) + [row.get("vulnrichment_url"), row.get("poc_url")]:
            url = str(url or "").strip()
            if url:
                allowed.add(url)
        v.check(all(isinstance(ref, str) for ref in references), label + ": every reference must be a string")
        unexpected = [ref for ref in references if ref not in allowed]
        v.check(not unexpected, label + ": references outside the matrix CVE/advisory URLs: " + ", ".join(unexpected[:3]))


def validate_compose(v: Validation, cve: str, data, compose_text: str, row) -> None:
    label = "playbooks/" + cve + "/docker-compose.yml"
    try:
        compose = yaml.safe_load(compose_text)
    except yaml.YAMLError as exc:
        v.fail(label + ": YAML parse error: " + str(exc))
        return
    if not v.check(isinstance(compose, dict), label + ": not a YAML mapping"):
        return
    reproducible = bool(data.get("reproducible"))
    docker = data.get("docker") or {}
    if not reproducible:
        v.check(compose.get("services") == {}, label + ": non-reproducible compose must define no services")
        v.check(compose.get("x-non-reproducible") is True, label + ": non-reproducible compose must set x-non-reproducible: true")
        v.check("NON-REPRODUCIBLE" in compose_text, label + ": non-reproducible compose must carry a clear marker comment")
        v.check("n/a" not in compose_text and "quay.io/keycloak/keycloak:" not in compose_text, label + ": non-reproducible compose must not claim an image tag")
        return
    services = compose.get("services")
    if not v.check(isinstance(services, dict) and set(services) == {"vulnerable", "patched"}, label + ": compose must define exactly vulnerable and patched services"):
        return
    expected = {}
    for name, host_port in (("vulnerable", 8080), ("patched", 8081)):
        playbook_service = docker.get(name) or {}
        repository = playbook_service.get("image")
        version = playbook_service.get("version")
        expected_image = str(repository) + ":" + str(version)
        expected[name] = (expected_image, host_port, playbook_service.get("env") or {})
        service = services.get(name) or {}
        v.check(isinstance(service, dict), label + ": " + name + " service must be a mapping")
        if not isinstance(service, dict):
            continue
        v.check(service.get("image") == expected_image, label + ": " + name + " image must equal playbook image:version (" + expected_image + ")")
        v.check(service.get("ports") == [str(host_port) + ":8080"], label + ": " + name + " ports must map host " + str(host_port) + " to container 8080")
        v.check(service.get("environment") == expected[name][2], label + ": " + name + " environment must match the playbook env map")
        version_match = re.match(r"^(\d+)\.(\d+)\.(\d+)$", str(version))
        if version_match:
            version_key = tuple(int(part) for part in version_match.groups())
            if version_key >= (17, 0, 0):
                v.check(service.get("command") == "start-dev", label + ": modern images must start with start-dev")
            else:
                v.check("command" not in service, label + ": legacy WildFly images must not use a start-dev command")
    v.check("services:" in compose_text, label + ": compose must define services")


def covered_checks(v: Validation) -> None:
    v.check(DOCS_PATH.exists(), "docs/PLAYBOOKS.md is missing")
    v.check(README_PATH.exists(), "playbooks/README.md is missing")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quiet", action="store_true", help="only print the summary")
    args = parser.parse_args(argv)

    v = Validation()
    generator = load_generator()
    matrix, vulnrichment = load_matrix()

    v.check(len(vulnrichment) == len(matrix), "research/cve/vulnrichment.json must cover every matrix CVE")

    # Corpus discovery -------------------------------------------------------
    folders = sorted(
        child for child in PLAYBOOKS_DIR.iterdir() if child.is_dir() and CVE_RE.match(child.name)
    ) if PLAYBOOKS_DIR.exists() else []
    folder_names = [folder.name for folder in folders]
    v.check(len(folder_names) == len(set(folder_names)), "duplicate CVE playbook folders")
    v.check(len(folders) == len(matrix), "playbook folder count " + str(len(folders)) + " != matrix CVE count " + str(len(matrix)))
    v.check(set(folder_names) == set(matrix), "playbook folders do not match the matrix CVE set")
    extras = [child.name for child in PLAYBOOKS_DIR.iterdir() if child.is_dir() and not CVE_RE.match(child.name)]
    v.check(not extras, "unexpected directories under playbooks/: " + ", ".join(sorted(extras)[:5]))

    tag_set = set(generator.TAG_SNAPSHOT)
    version_key = generator.version_key
    playbook_files = 0
    compose_files = 0
    reproducible = 0
    non_reproducible = 0
    dedicated = 0
    lab_verified = 0
    for folder in folders:
        cve = folder.name
        if cve not in matrix:
            v.fail("playbooks/" + cve + ": folder does not correspond to a matrix CVE")
            continue
        row = matrix[cve]
        playbook_path = folder / "playbook.yaml"
        compose_path = folder / "docker-compose.yml"
        names = sorted(child.name for child in folder.iterdir())
        v.check(names == ["docker-compose.yml", "playbook.yaml"], "playbooks/" + cve + ": unexpected files " + repr(names))
        if not v.check(playbook_path.exists(), "playbooks/" + cve + ": missing playbook.yaml"):
            continue
        if not v.check(compose_path.exists(), "playbooks/" + cve + ": missing docker-compose.yml"):
            continue
        playbook_files += 1
        compose_files += 1
        try:
            data = yaml.safe_load(playbook_path.read_text())
        except yaml.YAMLError as exc:
            v.fail("playbooks/" + cve + "/playbook.yaml: YAML parse error: " + str(exc))
            continue
        validate_playbook(v, cve, data, row, vulnrichment.get(cve), tag_set, version_key, generator)
        validate_compose(v, cve, data, compose_path.read_text(), row)
        if isinstance(data, dict):
            if data.get("reproducible"):
                reproducible += 1
            else:
                non_reproducible += 1
            if derive_modules(row) != ["core-cve-database"]:
                dedicated += 1
            if row.get("lab_verified"):
                lab_verified += 1

    # Determinism / up-to-date check ----------------------------------------
    corpus = generator.build_corpus(matrix, vulnrichment)
    drifted = 0
    for relative_path in sorted(corpus):
        target = ROOT / relative_path
        if not target.exists() or target.read_text() != corpus[relative_path]:
            drifted += 1
            v.fail("generated output drift (run scripts/generate-playbooks.py): " + relative_path)
    v.check(len(corpus) == 2 * len(matrix), "generator must emit exactly two files per matrix CVE")
    v.check(drifted == 0, "committed playbooks are stale/corrupted; regenerate with scripts/generate-playbooks.py")

    covered_checks(v)

    # Summary ---------------------------------------------------------------
    print("playbook corpus validation")
    print("  matrix CVEs:            " + str(len(matrix)))
    print("  playbook folders:       " + str(len(folders)))
    print("  playbook.yaml parsed:   " + str(playbook_files))
    print("  docker-compose parsed:  " + str(compose_files))
    print("  reproducible labs:      " + str(reproducible))
    print("  non-reproducible rows:  " + str(non_reproducible))
    print("  dedicated-check rows:   " + str(dedicated))
    print("  lab-verified rows:      " + str(lab_verified))
    print("  checks executed:        " + str(v.checks))
    if v.errors:
        print("")
        print("FAILED with " + str(len(v.errors)) + " error(s):", file=sys.stderr)
        for error in v.errors[:80]:
            print("  - " + error, file=sys.stderr)
        if len(v.errors) > 80:
            print("  ... " + str(len(v.errors) - 80) + " more", file=sys.stderr)
        return 1
    if not args.quiet:
        print("")
        print("RESULT: OK - corpus matches the schema, the matrix contract and the generator output.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
