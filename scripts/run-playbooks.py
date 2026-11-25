#!/usr/bin/env python3
"""Safe local Docker harness for the generated per-CVE playbooks.

The corpus under playbooks/<CVE>/ is a lab contract: playbook.yaml names the
pinned vulnerable/patched images, the detection command and the expected
results; docker-compose.yml starts the two disposable local Keycloak services.

This harness is the only script that may execute a lab.  It is deliberately
conservative and refuses to do anything unless every safety condition holds:

  * --run always requires --yes (explicit intent).
  * Managed runs start ONLY the generated playbooks/<CVE>/docker-compose.yml
    from this repository, with no build context, and always tear the compose
    project down in a finally block (including on failure and Ctrl-C).
  * Host ports 8080/8081 must be free before a managed run; the harness never
    remaps or touches a foreign container.  If the default ports are busy, run
    against an already-running local lab with --target/--patched-target.
  * Targets must be loopback or RFC1918 private/link-local addresses; arbitrary
    hostnames and public targets are refused.
  * The detection command comes from the generated playbook, is parsed with
    shlex (never a shell), is re-checked for safe flags, and only the <target>
    placeholder is substituted.  No exploit payloads and no state-changing
    flags (--self, --brute, --show-evidence) are ever sent.
  * Results are written under research/cve/playbook-runs/<CVE>.json with the
    exact observations, comparisons and the teardown outcome.

Modes:
  --list                 list playbooks and their lab coverage
  --validate             static schema/compose/command checks (no Docker)
  --run CVE[,CVE...]     run a lab; requires --yes
  --run ... --dry-run    print the execution plan without Docker or scans

Examples:
  python3 scripts/run-playbooks.py --list
  python3 scripts/run-playbooks.py --validate --json
  python3 scripts/run-playbooks.py --run CVE-2026-18963 --yes
  python3 scripts/run-playbooks.py --run CVE-2026-18963 --yes --dry-run
  python3 scripts/run-playbooks.py --run CVE-2026-18963 --target http://127.0.0.1:8080 \
      --patched-target http://127.0.0.1:18081 --yes --json

Exit codes: 0 = all automated comparisons passed (or manual-only), 1 = a
comparison failed or an execution error occurred, 2 = refused / usage error.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml

sys.dont_write_bytecode = True  # keep the repository free of __pycache__ artifacts

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS_DIR = ROOT / "playbooks"
MATRIX_PATH = ROOT / "reports" / "cve-matrix.json"
RUNS_DIR = ROOT / "research" / "cve" / "playbook-runs"
BIN_PATH = ROOT / "bin" / "keyclohack"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SEVERITIES = ("critical", "high", "medium", "low", "info")
ACCESS_VALUES = ("unauth", "user", "admin", "unknown")
EXPECT_VALUES = ("finding", "no_finding", "manual")
FORBIDDEN_FLAGS = ("--self", "--unsafe", "--brute", "--show-evidence")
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
COMPOSE_ALLOWED_TOP = {"services", "x-non-reproducible", "x-non-reproducible-reason"}
COMPOSE_ALLOWED_SERVICES = {"vulnerable", "patched"}
COMPOSE_ALLOWED_SERVICE_KEYS = {"image", "command", "ports", "environment"}
VULNERABLE_PORT = 8080
PATCHED_PORT = 8081
LOCAL_HOSTNAMES = {"localhost"}
SCHEMA_VERSION = 1
GENERATOR = "scripts/run-playbooks.py"


class HarnessError(Exception):
    """Base class for harness failures."""


class SafetyError(HarnessError):
    """A safety guard refused the operation."""


class ValidationError(HarnessError):
    """The playbook corpus is not runnable as-is."""


class ExecutionError(HarnessError):
    """A lab command failed to execute or timed out."""


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def truncate_tail(value: str, limit: int = 4000) -> str:
    text = value or ""
    if len(text) <= limit:
        return text
    return "...(truncated)...\n" + text[-limit:]


def utc_now() -> "tuple[str, str]":
    stamp = datetime.now(timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ"), stamp.strftime("%Y%m%dT%H%M%SZ")


def cve_sort_key(cve: str):
    parts = cve.split("-")
    try:
        return (int(parts[1]), int(parts[2]), cve)
    except (IndexError, ValueError):
        return (9999, 999999, cve)


def derive_modules(row: dict) -> "list[str]":
    raw = str(row.get("module") or "").strip()
    if raw in ("", "-", "\u2014"):
        return ["core-cve-database"]
    modules = []
    for piece in re.split(r"[+,]", raw):
        piece = re.sub(r"\s*\(version\)\s*$", "", piece.strip())
        if piece and piece not in modules:
            modules.append(piece)
    return modules or ["core-cve-database"]


def is_local_url(url: str) -> "tuple[bool, str]":
    """Return (allowed, reason). Only loopback/private targets are allowed."""
    try:
        parsed = urlparse(str(url))
    except ValueError as exc:
        return False, "invalid URL: " + str(exc)
    if parsed.scheme not in ("http", "https"):
        return False, "target must be an http(s) URL"
    host = parsed.hostname
    if not host:
        return False, "target URL has no host"
    if parsed.username or parsed.password:
        return False, "target URL must not contain credentials"
    host = host.strip().lower()
    if host in LOCAL_HOSTNAMES or host.endswith(".localhost"):
        return True, "localhost"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False, (
            "refusing non-local target host " + repr(host)
            + "; only localhost/127.0.0.1/::1, *.localhost or RFC1918/link-local IP literals are allowed"
        )
    if address.is_loopback or address.is_private or address.is_link_local:
        return True, "private/loopback address"
    return False, "refusing non-local target address " + str(address)


def assert_local_url(url: str, label: str) -> str:
    allowed, reason = is_local_url(url)
    if not allowed:
        raise SafetyError(label + ": " + reason)
    return url.rstrip("/")


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def parse_cve_json(stdout: str):
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except ValueError:
            return None
    return None


def version_key(version: str):
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(version or ""))
    if not match:
        return (0, 0, 0)
    return tuple(int(part) for part in match.groups())


# ---------------------------------------------------------------------------
# Corpus loading and static validation
# ---------------------------------------------------------------------------


class Entry:
    def __init__(self, cve: str, row: dict, folder: Path) -> None:
        self.cve = cve
        self.row = row
        self.folder = folder
        self.playbook_path = folder / "playbook.yaml"
        self.compose_path = folder / "docker-compose.yml"
        self.data = None
        self.compose = None
        self.errors: "list[str]" = []
        self.compose_error: "str | None" = None

    @property
    def reproducible(self) -> bool:
        return bool((self.data or {}).get("reproducible"))

    @property
    def access(self) -> str:
        return str((self.data or {}).get("access") or self.row.get("auth") or "unknown")

    @property
    def detection(self) -> dict:
        detection = (self.data or {}).get("detection")
        return detection if isinstance(detection, dict) else {}

    @property
    def docker(self) -> dict:
        docker = (self.data or {}).get("docker")
        return docker if isinstance(docker, dict) else {}

    @property
    def dedicated(self) -> bool:
        return any(module != "core-cve-database" for module in (self.detection.get("modules") or []))

    @property
    def lab_verified(self) -> bool:
        return bool(self.row.get("lab_verified"))

    def summary(self) -> dict:
        docker = self.docker
        vulnerable = docker.get("vulnerable") or {}
        patched = docker.get("patched") or {}
        return {
            "cve": self.cve,
            "title": " ".join(str(self.row.get("title") or "").split()),
            "severity": str((self.data or {}).get("severity") or "unknown"),
            "access": self.access,
            "reproducible": self.reproducible,
            "dedicated": self.dedicated,
            "lab_verified": self.lab_verified,
            "vulnerable_image": vulnerable.get("image"),
            "vulnerable_version": vulnerable.get("version"),
            "patched_image": patched.get("image"),
            "patched_version": patched.get("version"),
            "vulnerable_expect": self.detection.get("vulnerable_expect"),
            "patched_expect": self.detection.get("patched_expect"),
            "modules": list(self.detection.get("modules") or []),
            "command": self.detection.get("command"),
            "lab_ready": self.reproducible and not self.errors,
        }


def validate_entry(entry: Entry) -> None:
    errors = entry.errors
    data = entry.data
    cve = entry.cve
    if not isinstance(data, dict):
        errors.append("playbook.yaml is not a YAML mapping")
        return
    missing = TOP_LEVEL_KEYS - set(data)
    extra = set(data) - TOP_LEVEL_KEYS
    if missing:
        errors.append("playbook.yaml missing keys: " + ", ".join(sorted(missing)))
    if extra:
        errors.append("playbook.yaml unexpected keys: " + ", ".join(sorted(extra)))
    if data.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if data.get("cve") != cve:
        errors.append("cve does not match the folder name")
    if data.get("severity") not in SEVERITIES:
        errors.append("severity is invalid")
    if data.get("access") not in ACCESS_VALUES:
        errors.append("access is invalid")
    if not isinstance(data.get("reproducible"), bool):
        errors.append("reproducible must be a boolean")
    detection = entry.detection
    command = str(detection.get("command") or "")
    if not command:
        errors.append("detection.command is missing")
    else:
        if not command.startswith("./bin/keyclohack "):
            errors.append("detection.command must invoke ./bin/keyclohack")
        if "<target>" not in command:
            errors.append("detection.command must use the <target> placeholder")
        if "\n" in command or "\r" in command:
            errors.append("detection.command must be a single line")
        if any(flag in command for flag in FORBIDDEN_FLAGS):
            errors.append("detection.command uses a forbidden state-changing/exploit flag")
        if re.search(r"https?://", command):
            errors.append("detection.command embeds a URL; only <target> is allowed")
        has_admin_user = "--admin-user" in command
        has_admin_password = "--admin-password" in command
        if has_admin_user != has_admin_password:
            errors.append("--admin-user and --admin-password must be paired")
        if has_admin_user and " --admin-user admin --admin-password admin" not in command:
            errors.append("admin flags must use the disposable lab bootstrap pair admin/admin (lab-only)")
    if detection.get("vulnerable_expect") not in EXPECT_VALUES:
        errors.append("detection.vulnerable_expect is invalid")
    if detection.get("patched_expect") not in EXPECT_VALUES:
        errors.append("detection.patched_expect is invalid")
    if detection.get("safe") is not True:
        errors.append("detection.safe must be true")
    modules = detection.get("modules")
    if not isinstance(modules, list) or not modules:
        errors.append("detection.modules must be a non-empty list")
    elif modules != derive_modules(entry.row):
        errors.append("detection.modules do not match the matrix module column")

    docker = entry.docker
    vulnerable = docker.get("vulnerable") or {}
    patched = docker.get("patched") or {}
    if not isinstance(vulnerable, dict) or not isinstance(patched, dict):
        errors.append("docker.vulnerable/patched must be mappings")
        return
    if entry.reproducible:
        for name, service in (("vulnerable", vulnerable), ("patched", patched)):
            image = str(service.get("image") or "")
            version = str(service.get("version") or "")
            if not image.startswith("quay.io/keycloak/keycloak"):
                errors.append("docker." + name + ".image must be quay.io/keycloak/keycloak")
            if not version or version == "n/a":
                errors.append("docker." + name + ".version must be a pinned tag")
        if version_key(vulnerable.get("version")) >= version_key(patched.get("version")):
            errors.append("patched version must be newer than the vulnerable version")
    else:
        for name, service in (("vulnerable", vulnerable), ("patched", patched)):
            if service.get("image") != "n/a" or service.get("version") != "n/a":
                errors.append("non-reproducible docker." + name + " must be n/a")
    validate_compose(entry)


def validate_compose(entry: Entry) -> None:
    if entry.compose_error:
        entry.errors.append(entry.compose_error)
        return
    compose = entry.compose
    if not isinstance(compose, dict):
        entry.errors.append("docker-compose.yml is not a YAML mapping")
        return
    extra = set(compose) - COMPOSE_ALLOWED_TOP
    if extra:
        entry.errors.append("docker-compose.yml has unexpected top-level keys: " + ", ".join(sorted(extra)))
    if not entry.reproducible:
        if compose.get("services") != {}:
            entry.errors.append("non-reproducible compose must define no services")
        if compose.get("x-non-reproducible") is not True:
            entry.errors.append("non-reproducible compose must set x-non-reproducible: true")
        if not isinstance(compose.get("x-non-reproducible-reason"), str):
            entry.errors.append("non-reproducible compose must explain the reason in x-non-reproducible-reason")
        return
    reproducible_extra = set(compose) - {"services"}
    if reproducible_extra:
        entry.errors.append(
            "reproducible compose must contain only a services mapping; unexpected keys: "
            + ", ".join(sorted(reproducible_extra))
        )
    services = compose.get("services")
    if not isinstance(services, dict) or set(services) != COMPOSE_ALLOWED_SERVICES:
        entry.errors.append("compose must define exactly vulnerable and patched services")
        return
    docker = entry.docker
    for name, host_port in (("vulnerable", VULNERABLE_PORT), ("patched", PATCHED_PORT)):
        service = services.get(name) or {}
        if not isinstance(service, dict):
            entry.errors.append("compose service " + name + " must be a mapping")
            continue
        unexpected = set(service) - COMPOSE_ALLOWED_SERVICE_KEYS
        if unexpected:
            entry.errors.append(
                "compose service " + name + " has unexpected keys (" + ", ".join(sorted(unexpected))
                + "); only prebuilt image services are runnable"
            )
        playbook_service = docker.get(name) or {}
        expected_image = str(playbook_service.get("image")) + ":" + str(playbook_service.get("version"))
        if service.get("image") != expected_image:
            entry.errors.append("compose " + name + " image must equal playbook image:version (" + expected_image + ")")
        if service.get("ports") != [str(host_port) + ":8080"]:
            entry.errors.append("compose " + name + " ports must be " + str(host_port) + ":8080")
        if service.get("environment") != (playbook_service.get("env") or {}):
            entry.errors.append("compose " + name + " environment must match the playbook env map")


def load_corpus() -> "tuple[list[Entry], dict]":
    if not MATRIX_PATH.exists():
        raise ValidationError("missing reports/cve-matrix.json")
    matrix_data = json.loads(read_text(MATRIX_PATH))
    rows = matrix_data.get("rows") if isinstance(matrix_data, dict) else None
    if not isinstance(rows, list):
        raise ValidationError("reports/cve-matrix.json has no rows list")
    matrix = {}
    for row in rows:
        cve = str(row.get("cve") or "").strip().upper()
        if not CVE_RE.match(cve):
            raise ValidationError("matrix has an invalid CVE id: " + repr(row.get("cve")))
        if cve in matrix:
            raise ValidationError("matrix has duplicate CVE " + cve)
        matrix[cve] = row
    folders = {}
    if PLAYBOOKS_DIR.exists():
        for child in sorted(PLAYBOOKS_DIR.iterdir()):
            if child.is_dir() and CVE_RE.match(child.name):
                folders[child.name] = child
    entries = []
    for cve in sorted(matrix, key=cve_sort_key):
        entry = Entry(cve, matrix[cve], folders.get(cve, PLAYBOOKS_DIR / cve))
        if entry.playbook_path.exists():
            try:
                entry.data = yaml.safe_load(read_text(entry.playbook_path))
            except yaml.YAMLError as exc:
                entry.errors.append("playbook.yaml YAML parse error: " + str(exc))
        else:
            entry.errors.append("playbook.yaml is missing")
        if entry.compose_path.exists():
            try:
                entry.compose = yaml.safe_load(read_text(entry.compose_path))
            except yaml.YAMLError as exc:
                entry.compose_error = "docker-compose.yml YAML parse error: " + str(exc)
        else:
            entry.compose_error = "docker-compose.yml is missing"
        if isinstance(entry.data, dict):
            validate_entry(entry)
        entries.append(entry)
    return entries, matrix


def corpus_errors(entries: "list[Entry]", matrix: dict) -> "list[str]":
    errors = []
    folders = {entry.cve for entry in entries if entry.folder.is_dir()}
    missing = sorted(set(matrix) - folders, key=cve_sort_key)
    if missing:
        errors.append("missing playbook folders for " + str(len(missing)) + " matrix CVEs: " + ", ".join(missing[:5]))
    if PLAYBOOKS_DIR.exists():
        extras = sorted(
            child.name for child in PLAYBOOKS_DIR.iterdir() if child.is_dir() and not CVE_RE.match(child.name)
        )
        if extras:
            errors.append("unexpected directories under playbooks/: " + ", ".join(extras[:5]))
    for entry in entries:
        for error in entry.errors:
            errors.append(entry.cve + ": " + error)
    return errors


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


class Reporter:
    def __init__(self, json_mode: bool) -> None:
        self.json_mode = json_mode

    def log(self, message: str) -> None:
        if self.json_mode:
            print(message, file=sys.stderr)
        else:
            print(message, flush=True)

    def error(self, message: str) -> None:
        print(message, file=sys.stderr)


# ---------------------------------------------------------------------------
# Selection / listing
# ---------------------------------------------------------------------------


def parse_run_values(values: "list[str]") -> "list[str]":
    selected = []
    for value in values or []:
        for piece in str(value).split(","):
            cve = piece.strip().upper()
            if not cve:
                continue
            if not CVE_RE.match(cve):
                raise SafetyError("invalid CVE id in --run: " + repr(piece.strip()))
            if cve not in selected:
                selected.append(cve)
    return selected


def filter_entries(entries: "list[Entry]", args) -> "list[Entry]":
    selected = list(entries)
    wanted_access = []
    if getattr(args, "access", None):
        wanted_access = [value.strip().lower() for value in str(args.access).split(",") if value.strip()]
        unknown = [value for value in wanted_access if value not in ACCESS_VALUES]
        if unknown:
            raise SafetyError("invalid --access value(s): " + ", ".join(unknown))
        selected = [entry for entry in selected if entry.access in wanted_access]
    if getattr(args, "reproducible", False):
        selected = [entry for entry in selected if entry.reproducible]
    if getattr(args, "non_reproducible", False):
        selected = [entry for entry in selected if not entry.reproducible]
    if getattr(args, "dedicated", False):
        selected = [entry for entry in selected if entry.dedicated]
    if getattr(args, "lab_verified", False):
        selected = [entry for entry in selected if entry.lab_verified]
    if getattr(args, "grep", None):
        needle = str(args.grep).lower()
        selected = [
            entry
            for entry in selected
            if needle in entry.cve.lower()
            or needle in str(entry.row.get("title") or "").lower()
            or needle in " ".join(entry.detection.get("modules") or []).lower()
            or needle in str(entry.detection.get("command") or "").lower()
        ]
    if getattr(args, "limit", 0) and int(args.limit) > 0:
        selected = selected[: int(args.limit)]
    return selected


def render_list(entries: "list[Entry]", total: int, json_mode: bool, reporter: Reporter) -> int:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "total": total,
        "shown": len(entries),
        "playbooks": [entry.summary() for entry in entries],
    }
    if json_mode:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print("playbook lab corpus (--list)")
    print("")
    header = (
        "CVE".ljust(18) + "ACCESS".ljust(8) + "LAB".ljust(5) + "CHECK".ljust(7)
        + "LAB-VER".ljust(8) + "VULNERABLE".ljust(20) + "PATCHED".ljust(16)
        + "EXPECT (vuln/patched)"
    )
    print(header)
    print("-" * len(header))
    for entry in entries:
        summary = entry.summary()
        vulnerable = summary["vulnerable_version"] if entry.reproducible else "-"
        patched = summary["patched_version"] if entry.reproducible else "-"
        print(
            summary["cve"].ljust(18)
            + summary["access"].ljust(8)
            + ("yes" if entry.reproducible else "no").ljust(5)
            + ("yes" if entry.dedicated else "no").ljust(7)
            + ("yes" if entry.lab_verified else "-").ljust(8)
            + str(vulnerable).ljust(20)
            + str(patched).ljust(16)
            + str(summary["vulnerable_expect"]) + " / " + str(summary["patched_expect"])
        )
    return 0


def render_validate(entries: "list[Entry]", matrix: dict, errors: "list[str]", json_mode: bool) -> int:
    reproducible = sum(1 for entry in entries if entry.reproducible)
    dedicated = sum(1 for entry in entries if entry.dedicated)
    binary_ok = BIN_PATH.exists() and os.access(str(BIN_PATH), os.X_OK)
    summary = {
        "matrix_cves": len(matrix),
        "playbook_folders": sum(1 for entry in entries if entry.folder.is_dir()),
        "playbooks_parsed": sum(1 for entry in entries if isinstance(entry.data, dict)),
        "reproducible_labs": reproducible,
        "non_reproducible_labs": len(entries) - reproducible,
        "dedicated_checks": dedicated,
        "failed_checks": len(errors),
        "keyclohack_binary": str(BIN_PATH.relative_to(ROOT)),
        "keyclohack_binary_ready": binary_ok,
    }
    payload = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "ok": not errors,
        "errors": errors,
        "summary": summary,
    }
    if json_mode:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0 if not errors else 1
    print("playbook harness validation (" + GENERATOR + ")")
    print("  matrix CVEs:            " + str(summary["matrix_cves"]))
    print("  playbook folders:       " + str(summary["playbook_folders"]))
    print("  playbooks parsed:       " + str(summary["playbooks_parsed"]))
    print("  reproducible labs:      " + str(summary["reproducible_labs"]))
    print("  non-reproducible rows:  " + str(summary["non_reproducible_labs"]))
    print("  dedicated checks:       " + str(summary["dedicated_checks"]))
    print("  keyclohack binary:      " + str(BIN_PATH.relative_to(ROOT)) + (" (ready)" if binary_ok else " (missing; run make build before --run)"))
    if errors:
        print("")
        print("FAILED with " + str(len(errors)) + " error(s):", file=sys.stderr)
        for error in errors[:80]:
            print("  - " + error, file=sys.stderr)
        if len(errors) > 80:
            print("  ... " + str(len(errors) - 80) + " more", file=sys.stderr)
        return 1
    print("")
    print("RESULT: OK - every playbook is statically runnable and every detection command is safe.")
    return 0


# ---------------------------------------------------------------------------
# Managed compose execution
# ---------------------------------------------------------------------------


def docker_ready() -> "str | None":
    if not shutil.which("docker"):
        return "docker CLI is not installed or not on PATH"
    try:
        completed = subprocess.run(
            ["docker", "compose", "version"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "cannot run docker compose: " + str(exc)
    if completed.returncode != 0:
        return "docker compose is not available: " + truncate_tail(completed.stderr, 400)
    return None


def compose_command(project: str, compose_path: Path, args: "list[str]") -> "list[str]":
    return ["docker", "compose", "-p", project, "-f", str(compose_path)] + args


def run_compose(project: str, compose_path: Path, args: "list[str]", timeout: int) -> dict:
    command = compose_command(project, compose_path, args)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, cwd=str(compose_path.parent)
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "command": command,
            "exit_code": None,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout_tail": "",
            "stderr_tail": "docker compose failed to execute: " + str(exc),
            "ok": False,
        }
    return {
        "command": command,
        "exit_code": completed.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout_tail": truncate_tail(completed.stdout, 3000),
        "stderr_tail": truncate_tail(completed.stderr, 3000),
        "ok": completed.returncode == 0,
    }


def readiness_probe(base_url: str) -> "tuple[bool, str]":
    base = base_url.rstrip("/")
    last = "no response"
    for path in ("/realms/master", "/auth/realms/master", "/"):
        url = base + path
        try:
            with urllib.request.urlopen(url, timeout=4) as response:
                response.read(256)
                return True, url + " -> HTTP " + str(getattr(response, "status", 200))
        except urllib.error.HTTPError as exc:
            if exc.code < 500:
                return True, url + " -> HTTP " + str(exc.code)
            last = url + " -> HTTP " + str(exc.code)
        except (urllib.error.URLError, OSError) as exc:
            last = url + " -> " + str(getattr(exc, "reason", exc))
        time.sleep(0.5)
    return False, last


def wait_for_keycloak(base_url: str, timeout: int, reporter: Reporter) -> dict:
    started = time.monotonic()
    deadline = started + timeout
    attempts = 0
    last = ""
    while time.monotonic() < deadline:
        attempts += 1
        ready, detail = readiness_probe(base_url)
        if ready:
            return {
                "ok": True,
                "url": base_url,
                "attempts": attempts,
                "duration_seconds": round(time.monotonic() - started, 3),
                "detail": detail,
            }
        last = detail
        time.sleep(2)
        if attempts % 10 == 0:
            reporter.log("    waiting for " + base_url + " (" + str(attempts) + " probes): " + detail)
    return {
        "ok": False,
        "url": base_url,
        "attempts": attempts,
        "duration_seconds": round(time.monotonic() - started, 3),
        "detail": last,
    }


def compose_logs(project: str, compose_path: Path) -> str:
    result = run_compose(project, compose_path, ["logs", "--no-color", "--tail", "80"], timeout=60)
    return result.get("stdout_tail", "") + ("\n" + result["stderr_tail"] if result.get("stderr_tail") else "")


# ---------------------------------------------------------------------------
# Detection execution
# ---------------------------------------------------------------------------


def render_command(entry: Entry, target: str) -> "list[str]":
    command = str(entry.detection.get("command") or "")
    if not command:
        raise ValidationError(entry.cve + ": playbook has no detection command")
    if re.search(r"https?://", command):
        raise SafetyError(entry.cve + ": detection command must not embed a URL; only <target> is substituted")
    target = target.rstrip("/")
    rendered = command.replace("<target>", target)
    tokens = shlex.split(rendered)
    if not tokens:
        raise ValidationError(entry.cve + ": detection command is empty")
    if tokens[0] != "./bin/keyclohack":
        raise SafetyError(entry.cve + ": detection command must start with ./bin/keyclohack")
    metacharacters = re.compile(r"[;&|`$<>]")
    for token in tokens:
        if token in FORBIDDEN_FLAGS:
            raise SafetyError(entry.cve + ": detection command uses a forbidden flag " + token)
        if metacharacters.search(token):
            raise SafetyError(entry.cve + ": detection command token contains a shell metacharacter: " + repr(token))
        if token.startswith("http://") or token.startswith("https://"):
            if token != target:
                raise SafetyError(entry.cve + ": detection command may only use the validated local target URL")
    if not BIN_PATH.exists() or not os.access(str(BIN_PATH), os.X_OK):
        raise ExecutionError("scanner binary is missing; build it first with: make build")
    return tokens


def expected_match(expected, observed_status: str):
    if expected == "finding":
        return observed_status == "affected"
    if expected == "no_finding":
        return observed_status == "not_affected"
    return None


def status_from_exit(exit_code) -> str:
    if exit_code == 0:
        return "affected"
    if exit_code == 2:
        return "not_affected"
    if exit_code == 3:
        return "unknown"
    return "error"


def run_detection(entry: Entry, target: str, timeout: int) -> dict:
    tokens = render_command(entry, target)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            tokens, capture_output=True, text=True, timeout=timeout, cwd=str(ROOT)
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "target": target,
            "command": tokens,
            "exit_code": None,
            "duration_seconds": round(time.monotonic() - started, 3),
            "observed_status": "error",
            "findings_count": 0,
            "findings": [],
            "version": "",
            "expected": entry.detection.get("vulnerable_expect"),
            "match": False,
            "error": "detection command failed to execute: " + str(exc),
            "stdout_tail": "",
            "stderr_tail": "",
        }
    observation = {
        "target": target,
        "command": tokens,
        "exit_code": completed.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout_tail": truncate_tail(completed.stdout, 4000),
        "stderr_tail": truncate_tail(completed.stderr, 2000),
        "findings_count": 0,
        "findings": [],
        "version": "",
        "observed_status": status_from_exit(completed.returncode),
    }
    if " cve " in " " + " ".join(tokens) + " " and "--json" in tokens:
        parsed = parse_cve_json(completed.stdout)
        if isinstance(parsed, dict):
            observation["observed_status"] = str(parsed.get("status") or observation["observed_status"])
            observation["version"] = str(parsed.get("version") or "")
            findings = parsed.get("findings")
            if isinstance(findings, list):
                observation["findings_count"] = len(findings)
                observation["findings"] = [
                    {
                        "severity": item.get("severity"),
                        "name": item.get("name"),
                        "module": item.get("module"),
                    }
                    for item in findings
                    if isinstance(item, dict)
                ][:20]
            if parsed.get("title"):
                observation["title"] = str(parsed.get("title"))
        elif completed.returncode in (0, 2, 3):
            observation["error"] = "could not parse JSON output; status derived from exit code"
    else:
        observation["manual_output"] = True
    return observation


def compare_observation(observation: dict, expected, label: str) -> "tuple[dict, bool | None]":
    observation = dict(observation)
    observation["expected"] = expected
    match = expected_match(expected, observation.get("observed_status", "error"))
    observation["match"] = match
    if match is False:
        observation["comparison"] = (
            label + " result mismatch: expected " + str(expected)
            + ", observed " + str(observation.get("observed_status"))
        )
    elif match is True:
        observation["comparison"] = label + ": expected " + str(expected) + ", observed " + str(observation.get("observed_status"))
    else:
        observation["comparison"] = label + ": manual expectation, no automatic pass/fail assertion"
    return observation, match


# ---------------------------------------------------------------------------
# Run orchestration
# ---------------------------------------------------------------------------


def assert_compose_runnable(entry: Entry) -> None:
    if entry.errors:
        raise ValidationError(
            entry.cve + " is not statically runnable: " + "; ".join(entry.errors[:3])
        )
    if not entry.reproducible:
        raise SafetyError(
            entry.cve + " is non-reproducible (no Keycloak-server lab exists); use --target with an existing local lab "
            "or pick a reproducible CVE"
        )
    if not entry.compose_path.exists():
        raise ValidationError(entry.cve + ": docker-compose.yml is missing")
    expected = entry.folder.resolve()
    if entry.compose_path.resolve().parent != expected:
        raise SafetyError(entry.cve + ": compose path escapes playbooks/" + entry.cve + "/")


def preflight_managed(entry: Entry) -> "list[str]":
    problems = []
    error = docker_ready()
    if error:
        problems.append(error)
    for port in (VULNERABLE_PORT, PATCHED_PORT):
        if not port_is_free(port):
            problems.append(
                "host port " + str(port) + " is already in use; the harness never remaps or reuses another "
                "process. Stop it, or run against an existing local lab with --target/--patched-target"
            )
    if not BIN_PATH.exists():
        problems.append("scanner binary bin/keyclohack is missing; run: make build")
    elif not os.access(str(BIN_PATH), os.X_OK):
        problems.append("bin/keyclohack is not executable; run: make build")
    return problems


def plan_entry(entry: Entry, mode: str, vulnerable_target: str, patched_target: "str | None", project: str) -> dict:
    detection = entry.detection
    try:
        vulnerable_command = render_command(entry, vulnerable_target)
    except HarnessError as exc:
        vulnerable_command = ["<error: " + str(exc) + ">"]
    patched_command = None
    if patched_target:
        try:
            patched_command = render_command(entry, patched_target)
        except HarnessError as exc:
            patched_command = ["<error: " + str(exc) + ">"]
    plan = {
        "cve": entry.cve,
        "mode": mode,
        "project": project if mode == "managed-compose" else None,
        "compose_file": str(entry.compose_path.relative_to(ROOT)) if entry.reproducible else None,
        "compose_commands": [],
        "vulnerable": {
            "target": vulnerable_target,
            "expected": detection.get("vulnerable_expect"),
            "command": vulnerable_command,
        },
        "patched": {
            "target": patched_target,
            "expected": detection.get("patched_expect"),
            "command": patched_command,
        },
    }
    if mode == "managed-compose":
        plan["compose_commands"] = [
            compose_command(project, entry.compose_path, ["up", "-d", "--no-build"]),
            compose_command(project, entry.compose_path, ["down", "-v", "--remove-orphans"]),
        ]
    return plan


def run_single(entry: Entry, args, reporter: Reporter) -> "tuple[dict, bool]":
    run_id, stamp = utc_now()
    mode = "managed-compose" if args.target is None else "external-local"
    if mode == "managed-compose":
        assert_compose_runnable(entry)
        project = "keyclohack-" + entry.cve.lower() + "-" + uuid.uuid4().hex[:8]
        vulnerable_target = "http://127.0.0.1:" + str(VULNERABLE_PORT)
        patched_target = "http://127.0.0.1:" + str(PATCHED_PORT)
    else:
        vulnerable_target = assert_local_url(args.target, "--target")
        patched_target = assert_local_url(args.patched_target, "--patched-target") if args.patched_target else None
        project = None

    result = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "run_id": run_id + "-" + entry.cve,
        "generated_at": run_id,
        "dry_run": bool(args.dry_run),
        "mode": mode,
        "cve": entry.cve,
        "playbook": {
            "path": str(entry.playbook_path.relative_to(ROOT)),
            "compose_file": str(entry.compose_path.relative_to(ROOT)) if entry.reproducible else None,
            "reproducible": entry.reproducible,
            "access": entry.access,
            "severity": str((entry.data or {}).get("severity") or "unknown"),
            "detection_modules": list(entry.detection.get("modules") or []),
            "detection_command": entry.detection.get("command"),
            "vulnerable_expect": entry.detection.get("vulnerable_expect"),
            "patched_expect": entry.detection.get("patched_expect"),
            "safe": entry.detection.get("safe") is True,
        },
        "lab": {
            "vulnerable_url": vulnerable_target,
            "patched_url": patched_target,
            "vulnerable_version": (entry.docker.get("vulnerable") or {}).get("version"),
            "patched_version": (entry.docker.get("patched") or {}).get("version"),
            "project": project,
        },
        "steps": [],
        "observations": {},
        "teardown": {"attempted": False, "ok": None},
        "safety": {
            "exploit_payloads_sent": False,
            "self_registration_used": False,
            "targets_local_only": True,
            "compose_from_playbook_only": mode == "managed-compose",
            "forbidden_flags_rejected": True,
        },
    }

    if args.dry_run:
        result["plan"] = plan_entry(entry, mode, vulnerable_target, patched_target, project or "")
        result["verdict"] = "dry-run"
        result["verdict_reason"] = "plan only; no Docker command and no scan was executed"
        return result, True

    comparisons: "list[bool]" = []
    verdict = "manual"
    try:
        if mode == "managed-compose":
            problems = preflight_managed(entry)
            if problems:
                raise SafetyError("; ".join(problems))
            up = run_compose(project, entry.compose_path, ["up", "-d", "--no-build"], timeout=600)
            result["steps"].append({"step": "compose-up", **up})
            if not up["ok"]:
                raise ExecutionError(
                    "docker compose up failed; logs: " + truncate_tail(compose_logs(project, entry.compose_path), 1500)
                )
            ready = wait_for_keycloak(vulnerable_target, args.wait_timeout, reporter)
            result["steps"].append({"step": "wait-vulnerable", **ready})
            if not ready["ok"]:
                raise ExecutionError(
                    "vulnerable Keycloak did not become ready: " + ready["detail"]
                )
        observation = run_detection(entry, vulnerable_target, args.timeout)
        observation, match = compare_observation(
            observation, entry.detection.get("vulnerable_expect"), "vulnerable"
        )
        result["observations"]["vulnerable"] = observation
        if match is not None:
            comparisons.append(match)

        run_patched = bool(patched_target) and entry.detection.get("patched_expect") in ("finding", "no_finding")
        if mode == "managed-compose" and patched_target:
            ready = wait_for_keycloak(patched_target, args.wait_timeout, reporter)
            result["steps"].append({"step": "wait-patched", **ready})
            if not ready["ok"]:
                raise ExecutionError("patched Keycloak did not become ready: " + ready["detail"])
        if not patched_target:
            result["observations"]["patched"] = {
                "skipped": True,
                "reason": "no --patched-target supplied; the patched negative control cannot be compared",
                "expected": entry.detection.get("patched_expect"),
                "match": None,
            }
        elif entry.detection.get("patched_expect") == "manual":
            if mode == "managed-compose":
                observation = run_detection(entry, patched_target, args.timeout)
                observation, match = compare_observation(observation, "manual", "patched")
                result["observations"]["patched"] = observation
            else:
                result["observations"]["patched"] = {
                    "skipped": True,
                    "reason": "patched expectation is manual; an unasserted run was not executed",
                    "expected": "manual",
                    "match": None,
                }
        elif run_patched:
            observation = run_detection(entry, patched_target, args.timeout)
            observation, match = compare_observation(
                observation, entry.detection.get("patched_expect"), "patched"
            )
            result["observations"]["patched"] = observation
            if match is not None:
                comparisons.append(match)

        failed = [value for value in comparisons if value is False]
        if failed:
            verdict = "fail"
            result["verdict_reason"] = (
                str(len(failed)) + " of " + str(len(comparisons))
                + " automated comparison(s) did not match the playbook expectation"
            )
        elif comparisons:
            verdict = "pass"
            result["verdict_reason"] = (
                "all " + str(len(comparisons)) + " automated comparison(s) matched the playbook expectation"
            )
        else:
            verdict = "manual"
            result["verdict_reason"] = "both expectations are manual (or the lab is not reproducible); no pass/fail assertion"
    except HarnessError as exc:
        verdict = "error"
        result["verdict_reason"] = str(exc)
        result["error"] = {"kind": type(exc).__name__, "message": str(exc)}
        for observation in result["observations"].values():
            if isinstance(observation, dict) and observation.get("match") is False:
                verdict = "fail"
                result["verdict_reason"] = str(exc)
    except KeyboardInterrupt:
        verdict = "error"
        result["verdict_reason"] = "interrupted by user; teardown was still attempted"
        result["error"] = {"kind": "KeyboardInterrupt", "message": "interrupted"}
    finally:
        if mode == "managed-compose" and not args.dry_run:
            down = run_compose(project, entry.compose_path, ["down", "-v", "--remove-orphans"], timeout=180)
            result["teardown"] = {
                "attempted": True,
                "ok": down["ok"],
                "exit_code": down["exit_code"],
                "stdout_tail": down["stdout_tail"],
                "stderr_tail": down["stderr_tail"],
                "duration_seconds": down["duration_seconds"],
            }
    result["verdict"] = verdict
    result["comparisons"] = comparisons
    teardown_ok = result["teardown"].get("ok") is not False
    if not teardown_ok:
        result["verdict_reason"] = (
            str(result.get("verdict_reason") or "") + "; WARNING: compose teardown FAILED - inspect docker containers manually"
        ).strip("; ")
        reporter.error("WARNING: " + entry.cve + " compose teardown failed; inspect the docker containers manually")
    result["ok"] = (verdict in ("pass", "manual", "dry-run")) and teardown_ok
    return result, result["ok"]


def write_result(result: dict, output_dir: Path, reporter: Reporter) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / (result["cve"] + ".json")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def print_run_summary(results: "list[dict]", paths: "list[Path]", json_mode: bool) -> None:
    if json_mode:
        print(json.dumps({"schema_version": SCHEMA_VERSION, "generator": GENERATOR, "results": results}, indent=2, ensure_ascii=False))
        return
    print("")
    for result in results:
        verdict = str(result["verdict"]).upper()
        print(result["cve"] + "  verdict=" + verdict + "  mode=" + str(result["mode"]))
        if result.get("verdict_reason"):
            print("  " + str(result["verdict_reason"]))
        for label in ("vulnerable", "patched"):
            observation = result["observations"].get(label)
            if not isinstance(observation, dict):
                continue
            if observation.get("skipped"):
                print("  " + label + ": skipped (" + str(observation.get("reason")) + ")")
                continue
            print(
                "  " + label + ": " + str(observation.get("observed_status"))
                + "  expected=" + str(observation.get("expected"))
                + "  match=" + str(observation.get("match"))
                + "  target=" + str(observation.get("target"))
            )
        teardown = result.get("teardown") or {}
        if teardown.get("attempted"):
            print("  teardown: " + ("ok" if teardown.get("ok") else "FAILED - inspect containers manually"))
        if result.get("error"):
            print("  error: " + str(result["error"].get("message")))
    if paths:
        print("")
        print("results: " + ", ".join(str(path.relative_to(ROOT)) for path in paths))
    failed = [result for result in results if result["verdict"] in ("fail", "error")]
    print("")
    if failed:
        print("RESULT: FAILED - " + str(len(failed)) + " of " + str(len(results)) + " run(s) did not pass.")
    else:
        print("RESULT: OK - " + str(len(results)) + " run(s) completed; no automated comparison failed.")


def run_selected(entries: "list[Entry]", args, reporter: Reporter) -> int:
    requested = parse_run_values(args.run)
    if not requested:
        raise SafetyError("--run requires at least one CVE id")
    by_cve = {entry.cve: entry for entry in entries}
    missing = [cve for cve in requested if cve not in by_cve]
    if missing:
        raise ValidationError("unknown CVE id(s) for --run: " + ", ".join(missing))
    selected_cves = {entry.cve for entry in filter_entries(entries, args)}
    filtered_out = [cve for cve in requested if cve not in selected_cves]
    if filtered_out:
        raise SafetyError(
            "the following requested CVE(s) are excluded by the active filters: " + ", ".join(filtered_out)
        )
    entries_to_run = [by_cve[cve] for cve in requested if cve in selected_cves]
    if args.limit and int(args.limit) > 0:
        entries_to_run = entries_to_run[: int(args.limit)]
    if not entries_to_run:
        raise SafetyError("no playbook matched the --run selection")

    if args.patched_target and not args.target:
        raise SafetyError("--patched-target requires --target (both refer to an existing local lab)")
    if args.target:
        assert_local_url(args.target, "--target")
    if args.patched_target:
        assert_local_url(args.patched_target, "--patched-target")

    reporter.log("playbook harness run plan: " + str(len(entries_to_run)) + " CVE(s)")
    for entry in entries_to_run:
        reporter.log("  - " + entry.cve + " (access=" + entry.access + ", lab=" + ("reproducible" if entry.reproducible else "non-reproducible") + ")")
    if args.dry_run:
        reporter.log("dry-run: no Docker command and no scan will be executed")

    results = []
    paths = []
    failures = 0
    for entry in entries_to_run:
        reporter.log("")
        reporter.log("[" + entry.cve + "] starting " + (args.target or "managed compose lab"))
        result, ok = run_single(entry, args, reporter)
        results.append(result)
        if ok and not args.dry_run:
            path = write_result(result, args.output_dir, reporter)
            paths.append(path)
            reporter.log("[" + entry.cve + "] verdict=" + result["verdict"].upper() + " -> " + str(path.relative_to(ROOT)))
        elif args.dry_run:
            plan = result.get("plan") or {}
            for label in ("vulnerable", "patched"):
                command = " ".join((plan.get(label) or {}).get("command") or [])
                if command:
                    reporter.log("  " + label + " command: " + command)
            reporter.log("  " + entry.cve + " plan ready (no execution)")
        if not ok:
            failures += 1
    print_run_summary(results, paths, args.json)
    return 0 if failures == 0 else 1


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safe local Docker harness for the generated per-CVE playbooks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Modes: --list, --validate, --run CVE[,CVE...].  --run requires --yes and starts only the\n"
            "generated playbooks/<CVE>/docker-compose.yml.  Targets must be loopback or RFC1918 private\n"
            "addresses.  Results are written under research/cve/playbook-runs/<CVE>.json."
        ),
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="list playbooks and their lab coverage")
    mode.add_argument("--validate", action="store_true", help="run static schema/compose/command checks (no Docker)")
    mode.add_argument("--run", action="append", metavar="CVE", help="run the lab for one or more CVEs (comma separated or repeated); requires --yes")
    parser.add_argument("--target", metavar="URL", help="run against an already-running local lab instead of managing compose (loopback/private only)")
    parser.add_argument("--patched-target", metavar="URL", help="patched local lab URL for the negative control (requires --target)")
    parser.add_argument("--limit", type=int, default=0, metavar="N", help="limit the number of selected CVEs")
    parser.add_argument("--yes", action="store_true", help="required for --run: confirm the local lab may be started/queried")
    parser.add_argument("--dry-run", action="store_true", help="with --run: print the plan without Docker or scans")
    parser.add_argument("--json", action="store_true", help="machine-readable JSON output")
    parser.add_argument("--access", metavar="LIST", help="filter: comma-separated access levels (unauth,user,admin,unknown)")
    parser.add_argument("--reproducible", action="store_true", help="filter: reproducible playbooks only")
    parser.add_argument("--non-reproducible", action="store_true", help="filter: non-reproducible playbooks only")
    parser.add_argument("--dedicated", action="store_true", help="filter: playbooks with a dedicated active/config check")
    parser.add_argument("--lab-verified", action="store_true", help="filter: playbooks whose matrix row is lab-verified")
    parser.add_argument("--grep", metavar="TEXT", help="filter: case-insensitive match on CVE/title/module/command")
    parser.add_argument("--timeout", type=int, default=120, metavar="SECONDS", help="per-command timeout for the scanner (default 120)")
    parser.add_argument("--wait-timeout", type=int, default=300, metavar="SECONDS", help="Keycloak readiness timeout per service (default 300)")
    parser.add_argument(
        "--output-dir",
        default=str(RUNS_DIR),
        metavar="DIR",
        help="result directory (default research/cve/playbook-runs); relative paths resolve against the repository root",
    )
    return parser


def resolve_output_dir(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = ROOT / path
    return path


def load_entries(parser: argparse.ArgumentParser, args) -> "tuple[list[Entry], dict]":
    try:
        entries, matrix = load_corpus()
    except (ValidationError, OSError, ValueError) as exc:
        raise HarnessError(str(exc))
    return entries, matrix


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.output_dir = resolve_output_dir(args.output_dir)
    reporter = Reporter(bool(args.json))

    if args.run and not args.yes:
        message = (
            "--run refused: labs start Docker containers and scan a local target; re-run with --yes to confirm. "
            "Example: python3 scripts/run-playbooks.py --run CVE-2026-18963 --yes"
        )
        if args.json:
            print(json.dumps({"schema_version": SCHEMA_VERSION, "generator": GENERATOR, "ok": False, "error": message}))
        else:
            reporter.error(message)
        return 2
    if args.patched_target and not args.target:
        message = "--patched-target requires --target (both refer to an existing local lab)"
        if args.json:
            print(json.dumps({"schema_version": SCHEMA_VERSION, "generator": GENERATOR, "ok": False, "error": message}))
        else:
            reporter.error(message)
        return 2

    try:
        entries, matrix = load_entries(parser, args)
        if args.list:
            selected = filter_entries(entries, args)
            return render_list(selected, len(entries), bool(args.json), reporter)
        if args.validate:
            errors = corpus_errors(entries, matrix)
            return render_validate(entries, matrix, errors, bool(args.json))
        if args.run:
            return run_selected(entries, args, reporter)
    except SafetyError as exc:
        message = "REFUSED: " + str(exc)
        if args.json:
            print(json.dumps({"schema_version": SCHEMA_VERSION, "generator": GENERATOR, "ok": False, "error": message}))
        else:
            reporter.error(message)
        return 2
    except ValidationError as exc:
        message = "ERROR: " + str(exc)
        if args.json:
            print(json.dumps({"schema_version": SCHEMA_VERSION, "generator": GENERATOR, "ok": False, "error": message}))
        else:
            reporter.error(message)
        return 1
    except HarnessError as exc:
        message = "ERROR: " + str(exc)
        if args.json:
            print(json.dumps({"schema_version": SCHEMA_VERSION, "generator": GENERATOR, "ok": False, "error": message}))
        else:
            reporter.error(message)
        return 1
    except KeyboardInterrupt:
        reporter.error("interrupted")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
