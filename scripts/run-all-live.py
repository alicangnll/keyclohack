#!/usr/bin/env python3
"""Deterministic full live-lab validation harness for the reproducible keyclohack playbooks.

One reproducible playbook exists per CVE. Every reproducible playbook pins a
(vulnerable, patched) Keycloak image pair and a safe detection command. The 309
reproducible playbooks share only 74 unique image pairs, so this harness runs one
Docker Compose lab per unique pair and executes the playbook's own detection command
against both containers for every CVE in the group.

Safety and correctness invariants:
* Loopback only: every published port is bound to 127.0.0.1 and every scanner URL is
  asserted to be http://127.0.0.1:<port> before it runs. Image pulls from the pinned
  registry are the only outbound traffic.
* Independent isolation: each lab gets its own compose project name, its own Docker
  network and dynamically allocated free loopback ports, so concurrent labs and stale
  Keycloak/JGroups instances from earlier runs cannot interfere.
* Pull on demand + disk guard: images are pulled only for the pair being validated, a
  free-space floor is enforced, only images downloaded by this harness are ever
  deleted, and the reusable Docker build cache may be pruned once if space is short.
  Harness-owned containers/networks are torn down in a finally block and verified
  absent at the end of the run.
* Resume: results.json is rewritten atomically after every finished pair. A later
  invocation skips already-terminal pairs unless --retry-blocked is passed.
* No false PASS: a CVE is PASS only when both scans ran against a successfully started
  lab, both detected the pinned image version, and the vulnerable side reported the
  CVE while the patched side did not. Pull/startup/scan/version failures are BLOCKED.

Per-CVE status values:
  PASS     vulnerable lab reported the CVE, patched lab did not.
  FAIL     lab ran but contradicted a recorded playbook expectation.
  REVIEW   lab ran but contradicted a manual playbook expectation (never PASS).
  BLOCKED  pull/startup/scan/version failure; CVE not validated.
  NOT_RUN  not attempted in the recorded run(s).

Scanner contract (keyclohack cve ... --json): 0 affected, 2 not_affected, 3 unknown.

Usage:
    python3 scripts/run-all-live.py --plan
    python3 scripts/run-all-live.py
    python3 scripts/run-all-live.py --workers 3 --max-seconds 3000
    python3 scripts/run-all-live.py --pairs 26.7.1__26.7.2 --max-pairs 1
    python3 scripts/run-all-live.py --report-only

Outputs (inside the task write scope research/cve/live-full/):
    results.json, README.md, run.log, pairs/<id>.json, work/ (transient overrides)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import random
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: python3 -m pip install pyyaml")

SCHEMA_VERSION = 1
TASK_ID = "task-32"
REPO_ROOT = Path(__file__).resolve().parents[1]
PLAYBOOKS_DIR = REPO_ROOT / "playbooks"
SCANNER_BIN = REPO_ROOT / "bin" / "keyclohack"
DEFAULT_OUT_DIR = REPO_ROOT / "research" / "cve" / "live-full"

OUT_DIR = DEFAULT_OUT_DIR
WORK_DIR = OUT_DIR / "work"
PAIRS_DIR = OUT_DIR / "pairs"
RESULTS_PATH = OUT_DIR / "results.json"
REPORT_PATH = OUT_DIR / "README.md"
LOG_PATH = OUT_DIR / "run.log"

LEGACY_MAJOR = 17
READY_PATHS = (
    "/realms/master/.well-known/openid-configuration",
    "/auth/realms/master/.well-known/openid-configuration",
    "/auth",
    "/",
)
CVE_STATUSES = ("PASS", "FAIL", "REVIEW", "BLOCKED", "NOT_RUN")
MAX_TAIL = 4000


# --------------------------------------------------------------------------------------
# Logging and utilities
# --------------------------------------------------------------------------------------

class Logger:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fh: Any = None

    def configure(self, path: Path) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
            path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(path, "a", encoding="utf-8")

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None

    def _emit(self, level: str, message: str, args: tuple[Any, ...]) -> None:
        line = "[{}] {:<5s} {}".format(utc_iso(), level, message.format(*args) if args else message)
        with self._lock:
            print(line, flush=True)
            if self._fh is not None:
                self._fh.write(line + "\n")
                self._fh.flush()

    def info(self, message: str, *args: Any) -> None:
        self._emit("INFO", message, args)

    def warn(self, message: str, *args: Any) -> None:
        self._emit("WARN", message, args)

    def error(self, message: str, *args: Any) -> None:
        self._emit("ERROR", message, args)


LOG = Logger()


def utc_iso(when: float | None = None) -> str:
    moment = datetime.fromtimestamp(when, tz=timezone.utc) if when is not None else datetime.now(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def tail(text: str | None, limit: int = MAX_TAIL) -> str:
    if not text:
        return ""
    text = text.replace("\x00", "")
    return text if len(text) <= limit else "..." + text[-limit:]


def sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def run_command(argv: list[str], timeout: int, cwd: Path | None = None) -> dict[str, Any]:
    """Run a command with a hard timeout; never raises for non-zero exit or timeouts."""
    started = time.monotonic()
    try:
        completed = subprocess.run(argv, cwd=str(cwd or REPO_ROOT), capture_output=True,
                                   text=True, timeout=timeout)
        return {"argv": list(argv), "returncode": completed.returncode,
                "stdout": completed.stdout or "", "stderr": completed.stderr or "",
                "duration_s": round(time.monotonic() - started, 2), "timed_out": False}
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return {"argv": list(argv), "returncode": -9, "stdout": out,
                "stderr": "timeout after {}s; {}".format(timeout, err),
                "duration_s": round(time.monotonic() - started, 2), "timed_out": True}
    except OSError as exc:
        return {"argv": list(argv), "returncode": -1, "stdout": "",
                "stderr": "command failed: {}".format(exc),
                "duration_s": round(time.monotonic() - started, 2), "timed_out": False}


def command_record(result: dict[str, Any], limit: int = MAX_TAIL) -> dict[str, Any]:
    return {
        "argv": result.get("argv"),
        "returncode": result.get("returncode"),
        "duration_s": result.get("duration_s"),
        "timed_out": result.get("timed_out"),
        "stdout_tail": tail(result.get("stdout"), limit),
        "stderr_tail": tail(result.get("stderr"), limit),
    }


def is_loopback_url(url: str) -> bool:
    return bool(re.match(r"^http://(127\.0\.0\.1|localhost):(\d{1,5})$", url))


def free_gb(path: Path = REPO_ROOT) -> float:
    try:
        return shutil.disk_usage(path).free / (1024 ** 3)
    except OSError:
        return -1.0


def disk_snapshot(path: Path = REPO_ROOT) -> dict[str, Any]:
    try:
        usage = shutil.disk_usage(path)
        return {"free_gb": round(usage.free / (1024 ** 3), 2),
                "total_gb": round(usage.total / (1024 ** 3), 2),
                "used_percent": round(100.0 * usage.used / usage.total, 1) if usage.total else None}
    except OSError:
        return {"free_gb": None, "total_gb": None, "used_percent": None}


def version_major(version: str) -> int:
    match = re.match(r"^(\d+)", str(version or ""))
    return int(match.group(1)) if match else 0


def versions_match(observed: Any, expected: str) -> bool:
    if observed is None:
        return False
    observed_text = str(observed).strip()
    expected_text = str(expected).strip()
    if not observed_text:
        return False
    if observed_text == expected_text:
        return True
    return re.findall(r"\d+", observed_text)[:3] == re.findall(r"\d+", expected_text)[:3]


def extract_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(stripped[start:end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def cve_sort_key(cve: str) -> tuple[str, int, int]:
    match = re.match(r"^CVE-(\d{4})-(\d+)$", cve)
    if match:
        return ("", int(match.group(1)), int(match.group(2)))
    return (cve, 0, 0)


# --------------------------------------------------------------------------------------
# Docker helpers
# --------------------------------------------------------------------------------------

def docker_server_version() -> str | None:
    result = run_command(["docker", "version", "--format", "{{.Server.Version}}"], 30)
    return result["stdout"].strip() if result["returncode"] == 0 and result["stdout"].strip() else None


def compose_version() -> str | None:
    result = run_command(["docker", "compose", "version", "--short"], 30)
    if result["returncode"] == 0 and result["stdout"].strip():
        return result["stdout"].strip()
    result = run_command(["docker", "compose", "version"], 30)
    return result["stdout"].strip() if result["returncode"] == 0 else None


def docker_image_list() -> set[str]:
    result = run_command(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"], 60)
    if result["returncode"] != 0:
        return set()
    return {line.strip() for line in result["stdout"].splitlines()
            if line.strip() and "<none>" not in line}


def image_present(ref: str) -> bool:
    return run_command(["docker", "image", "inspect", ref], 30)["returncode"] == 0


def image_size_bytes(ref: str) -> int | None:
    result = run_command(["docker", "image", "inspect", "--format", "{{.Size}}", ref], 30)
    try:
        return int(result["stdout"].strip()) if result["returncode"] == 0 else None
    except ValueError:
        return None


def scanner_identity() -> dict[str, Any]:
    info: dict[str, Any] = {"path": "bin/keyclohack", "exists": SCANNER_BIN.is_file()}
    if SCANNER_BIN.is_file():
        info["sha256"] = sha256_file(SCANNER_BIN)
        result = run_command([str(SCANNER_BIN), "version"], 30)
        if result["returncode"] == 0:
            info["version"] = result["stdout"].strip().splitlines()[0] if result["stdout"].strip() else None
    return info


def git_identity() -> dict[str, Any]:
    info: dict[str, Any] = {}
    head = run_command(["git", "rev-parse", "HEAD"], 20)
    if head["returncode"] == 0:
        info["head"] = head["stdout"].strip()
        subject = run_command(["git", "log", "-1", "--format=%s"], 20)
        if subject["returncode"] == 0:
            info["head_subject"] = subject["stdout"].strip()
        status = run_command(["git", "status", "--porcelain"], 20)
        if status["returncode"] == 0:
            info["dirty_entries"] = len([line for line in status["stdout"].splitlines() if line.strip()])
    return info


# --------------------------------------------------------------------------------------
# Corpus model
# --------------------------------------------------------------------------------------

class HarnessError(RuntimeError):
    """Fatal corpus or configuration problem."""


class CveSpec:
    def __init__(self, **kwargs: Any) -> None:
        for key, value in kwargs.items():
            setattr(self, key, value)

    @property
    def vuln_ref(self) -> str:
        return "{}:{}".format(self.vuln_image, self.vuln_version)

    @property
    def patched_ref(self) -> str:
        return "{}:{}".format(self.patched_image, self.patched_version)


class PairSpec:
    def __init__(self, pair_id: str, vuln_image: str, patched_image: str, compose_file: Path,
                 cves: list[CveSpec], legacy: bool, compose_fingerprint: str) -> None:
        self.pair_id = pair_id
        self.vuln_image = vuln_image
        self.patched_image = patched_image
        self.compose_file = compose_file
        self.cves = cves
        self.legacy = legacy
        self.compose_fingerprint = compose_fingerprint
        self.vuln_container_port = 8080
        self.patched_container_port = 8080
        self.order = 0

    @property
    def cve_names(self) -> list[str]:
        return [cve.cve for cve in self.cves]

    def fingerprint(self) -> str:
        material = "\n".join([self.pair_id, self.vuln_image, self.patched_image,
                              self.compose_fingerprint, ",".join(sorted(self.cve_names))])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def parse_container_port(entries: Any) -> int | None:
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if isinstance(entry, dict):
            try:
                return int(entry.get("target"))
            except (TypeError, ValueError):
                continue
        if isinstance(entry, str):
            try:
                return int(entry.split(":")[-1].split("/")[0])
            except (ValueError, IndexError):
                continue
    return None


def sanitize_pair_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")
    return cleaned or "unknown"


def load_corpus() -> dict[str, Any]:
    playbook_paths = sorted(PLAYBOOKS_DIR.glob("*/playbook.yaml"))
    if not playbook_paths:
        raise HarnessError("no playbooks found under {}".format(PLAYBOOKS_DIR))
    errors: list[str] = []
    cves: dict[str, CveSpec] = {}
    non_reproducible: list[dict[str, str]] = []
    groups: dict[tuple[str, str, str], list[CveSpec]] = defaultdict(list)
    group_compose: dict[tuple[str, str, str], Path] = {}
    for path in playbook_paths:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            errors.append("{}: cannot parse YAML: {}".format(path, exc))
            continue
        if not isinstance(data, dict):
            errors.append("{}: playbook is not a mapping".format(path))
            continue
        cve_name = str(data.get("cve") or path.parent.name)
        if not data.get("reproducible"):
            basis = str(data.get("version_basis") or "")
            reason = "non-reproducible"
            if "no published Keycloak image tag" in basis:
                reason = "no published Keycloak image tag in the pinned registry snapshot"
            non_reproducible.append({"cve": cve_name, "reason": reason})
            continue
        docker = data.get("docker")
        detection = data.get("detection")
        if not isinstance(docker, dict) or not isinstance(detection, dict):
            errors.append("{}: missing docker/detection sections".format(path))
            continue
        vuln = docker.get("vulnerable")
        patched = docker.get("patched")
        if not isinstance(vuln, dict) or not isinstance(patched, dict):
            errors.append("{}: missing docker.vulnerable/patched".format(path))
            continue
        compose_file = path.parent / str(docker.get("compose_file") or "docker-compose.yml")
        if not compose_file.is_file():
            errors.append("{}: compose file missing: {}".format(path, compose_file))
            continue
        command = detection.get("command")
        if not isinstance(command, str) or "<target>" not in command:
            errors.append("{}: detection.command must contain <target>".format(path))
            continue
        if "cve {}".format(cve_name) not in command:
            errors.append("{}: detection.command does not reference {}".format(path, cve_name))
            continue
        try:
            compose_data = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            errors.append("{}: cannot parse compose: {}".format(compose_file, exc))
            continue
        services = (compose_data or {}).get("services") if isinstance(compose_data, dict) else None
        if not isinstance(services, dict):
            errors.append("{}: compose has no services".format(compose_file))
            continue
        valid = True
        for side, spec in (("vulnerable", vuln), ("patched", patched)):
            service = services.get(side)
            if not isinstance(service, dict):
                errors.append("{}: compose service {} missing".format(compose_file, side))
                valid = False
                break
            image = spec.get("image")
            version = spec.get("version")
            if not isinstance(image, str) or not isinstance(version, str):
                errors.append("{}: {} image/version not a string".format(path, side))
                valid = False
                break
            if str(service.get("image")) != "{}:{}".format(image, version):
                errors.append("{}: compose {} image {} != pinned {}:{}".format(
                    compose_file, side, service.get("image"), image, version))
                valid = False
                break
            if parse_container_port(service.get("ports")) is None:
                errors.append("{}: compose {} has no container port".format(compose_file, side))
                valid = False
                break
        if not valid:
            continue
        spec = CveSpec(cve=cve_name, playbook_dir=path.parent, title=str(data.get("title") or ""),
                       severity=str(data.get("severity") or ""), access=str(data.get("access") or ""),
                       vuln_image=str(vuln.get("image")), vuln_version=str(vuln.get("version")),
                       patched_image=str(patched.get("image")),
                       patched_version=str(patched.get("version")), compose_file=compose_file,
                       detection_command=command,
                       vuln_expect=str(detection.get("vulnerable_expect") or ""),
                       patched_expect=str(detection.get("patched_expect") or ""),
                       version_basis=str(data.get("version_basis") or ""))
        if cve_name in cves:
            errors.append("duplicate CVE in corpus: {}".format(cve_name))
            continue
        cves[cve_name] = spec
        fingerprint = hashlib.sha256(json.dumps(services, sort_keys=True).encode("utf-8")).hexdigest()[:12]
        key = (spec.vuln_ref, spec.patched_ref, fingerprint)
        groups[key].append(spec)
        group_compose[key] = compose_file
    if errors:
        raise HarnessError("corpus validation failed:\n  " + "\n  ".join(errors[:40]))

    pairs: list[PairSpec] = []
    used_ids: Counter[str] = Counter()
    for (vuln_ref, patched_ref, fingerprint), group_cves in groups.items():
        group_cves.sort(key=lambda item: cve_sort_key(item.cve))
        base_id = "{}__{}".format(sanitize_pair_id(vuln_ref.rsplit(":", 1)[-1]),
                                  sanitize_pair_id(patched_ref.rsplit(":", 1)[-1]))
        used_ids[base_id] += 1
        pair_id = base_id if used_ids[base_id] == 1 else "{}-{}".format(base_id, fingerprint[:6])
        legacy = (version_major(group_cves[0].vuln_version) < LEGACY_MAJOR or
                  version_major(group_cves[0].patched_version) < LEGACY_MAJOR)
        pairs.append(PairSpec(pair_id, vuln_ref, patched_ref,
                              group_compose[(vuln_ref, patched_ref, fingerprint)],
                              group_cves, legacy, fingerprint))
    for pair in pairs:
        services = yaml.safe_load(pair.compose_file.read_text(encoding="utf-8"))["services"]
        pair.vuln_container_port = parse_container_port(services["vulnerable"].get("ports")) or 8080
        pair.patched_container_port = parse_container_port(services["patched"].get("ports")) or 8080

    local_images = docker_image_list() if docker_server_version() else set()
    pairs.sort(key=lambda pair: (-len(pair.cves),
                                 sum(0 if ref in local_images else 1
                                     for ref in (pair.vuln_image, pair.patched_image)),
                                 pair.legacy, pair.pair_id))
    for index, pair in enumerate(pairs):
        pair.order = index
    unique_images = sorted({cve.vuln_ref for cve in cves.values()} |
                           {cve.patched_ref for cve in cves.values()})
    return {"playbooks_total": len(playbook_paths), "reproducible": len(cves), "cves": cves,
            "pairs": pairs, "unique_images": unique_images,
            "unique_image_pairs": len({(cve.vuln_ref, cve.patched_ref) for cve in cves.values()}),
            "lab_groups": len(pairs), "non_reproducible": non_reproducible,
            "local_images_at_load": sorted(local_images)}


def corpus_metadata(corpus: dict[str, Any]) -> dict[str, Any]:
    pair_of = {cve.cve: pair.pair_id for pair in corpus["pairs"] for cve in pair.cves}
    pairs_meta = {}
    for pair in corpus["pairs"]:
        pairs_meta[pair.pair_id] = {
            "order": pair.order, "vulnerable_image": pair.vuln_image,
            "patched_image": pair.patched_image,
            "compose_file": str(pair.compose_file.relative_to(REPO_ROOT)),
            "compose_fingerprint": pair.compose_fingerprint, "fingerprint": pair.fingerprint(),
            "legacy": pair.legacy, "cve_count": len(pair.cves), "cve_list": pair.cve_names}
    cves_meta = {}
    for name, spec in corpus["cves"].items():
        cves_meta[name] = {
            "pair_id": pair_of[name],
            "playbook": str((spec.playbook_dir / "playbook.yaml").relative_to(REPO_ROOT)),
            "title": spec.title, "severity": spec.severity, "access": spec.access,
            "vulnerable_image": spec.vuln_ref, "patched_image": spec.patched_ref,
            "expected_vulnerable_version": spec.vuln_version,
            "expected_patched_version": spec.patched_version,
            "vulnerable_expect": spec.vuln_expect, "patched_expect": spec.patched_expect,
            "detection_command": spec.detection_command}
    non_repro = Counter(item["reason"] for item in corpus["non_reproducible"])
    return {"playbooks_total": corpus["playbooks_total"], "reproducible": corpus["reproducible"],
            "non_reproducible_count": len(corpus["non_reproducible"]),
            "non_reproducible": corpus["non_reproducible"],
            "non_reproducible_by_reason": dict(sorted(non_repro.items())),
            "unique_image_pairs": corpus["unique_image_pairs"],
            "unique_images": len(corpus["unique_images"]),
            "lab_groups": corpus["lab_groups"],
            "local_images_at_load": corpus["local_images_at_load"],
            "pairs": pairs_meta, "cves": cves_meta}


# --------------------------------------------------------------------------------------
# Disk guard and image lifecycle
# --------------------------------------------------------------------------------------

class DiskGuard:
    def __init__(self, args: argparse.Namespace) -> None:
        self.min_free_gb = max(0.5, float(args.disk_min_free_gb))
        self.image_estimate_gb = max(0.1, float(args.image_estimate_gb))
        self.prune_build_cache = bool(args.prune_build_cache)
        self.wait_seconds = int(args.disk_wait_seconds)
        self.initial = disk_snapshot()
        self._lock = threading.Lock()
        self._builder_pruned = False
        self.records: list[dict[str, Any]] = []

    def free(self) -> float:
        return free_gb()

    def record(self, kind: str, detail: dict[str, Any]) -> None:
        entry = {"kind": kind, "at_utc": utc_iso(), "free_gb_after": round(self.free(), 2), **detail}
        with self._lock:
            self.records.append(entry)
        LOG.info("disk guard: {} {}", kind, json.dumps(detail, sort_keys=True))

    def ensure_space(self, required_gb: float, cleanup: Any) -> tuple[bool, str | None]:
        requirement = required_gb + self.min_free_gb
        started = time.monotonic()
        attempts = 0
        while True:
            available = self.free()
            if available >= requirement:
                return True, None
            attempts += 1
            if attempts <= 3:
                cleanup()
            available = self.free()
            if available >= requirement:
                return True, None
            if attempts <= 3 and self.prune_build_cache and not self._builder_pruned:
                self._builder_pruned = True
                before = self.free()
                result = run_command(["docker", "builder", "prune", "-f"], 300)
                self.record("prune_docker_build_cache",
                            {"reclaimed_gb": round(self.free() - before, 2),
                             "command": command_record(result, 1500)})
                available = self.free()
                if available >= requirement:
                    return True, None
            if time.monotonic() - started >= self.wait_seconds:
                reason = ("disk guard stopped the lab: {:.2f} GiB free, need {:.2f} GiB "
                          "({:.2f} image + {:.2f} floor)").format(
                    available, requirement, required_gb, self.min_free_gb)
                self.record("blocked", {"reason": reason})
                return False, reason
            time.sleep(5)

    def summary(self) -> dict[str, Any]:
        return {"min_free_gb": self.min_free_gb,
                "image_estimate_gb": self.image_estimate_gb,
                "prune_build_cache_enabled": self.prune_build_cache,
                "initial": self.initial, "final": disk_snapshot(),
                "records": list(self.records)}


class ImageManager:
    """Pull-on-demand image lifecycle with refcounts and disk-aware cleanup.

    Only images pulled by this harness (or harvested by an earlier run) are deleted;
    images that existed before the harness started are never touched.
    """

    def __init__(self, disk: DiskGuard, prior_harvested: dict[str, Any],
                 args: argparse.Namespace) -> None:
        self.disk = disk
        self.pull_timeout = int(args.pull_timeout)
        self.pull_semaphore = threading.Semaphore(max(1, int(args.pull_workers)))
        self._lock = threading.RLock()
        self._image_locks: dict[str, threading.Lock] = {}
        self._refs: Counter[str] = Counter()
        self.harvested: dict[str, dict[str, Any]] = {
            ref: dict(info) for ref, info in (prior_harvested or {}).items()}
        existing = docker_image_list()
        self.pre_existing: set[str] = existing - set(self.harvested)
        self.pull_records: list[dict[str, Any]] = []

    def register_plan(self, pairs: list[PairSpec]) -> None:
        for pair in pairs:
            for ref in (pair.vuln_image, pair.patched_image):
                self._refs[ref] += 1

    def ensure_pair(self, pair: PairSpec) -> tuple[bool, str | None]:
        for ref in (pair.vuln_image, pair.patched_image):
            ok, reason = self.ensure_image(ref, pair.pair_id)
            if not ok:
                return False, reason
        return True, None

    def _lock_for(self, ref: str) -> threading.Lock:
        with self._lock:
            lock = self._image_locks.get(ref)
            if lock is None:
                lock = threading.Lock()
                self._image_locks[ref] = lock
            return lock

    def ensure_image(self, ref: str, pair_id: str) -> tuple[bool, str | None]:
        if image_present(ref):
            self._mark_present(ref, pair_id)
            return True, None
        with self._lock_for(ref):
            if image_present(ref):
                self._mark_present(ref, pair_id)
                return True, None
            ok, reason = self.disk.ensure_space(self.disk.image_estimate_gb, self.cleanup_unused)
            if not ok:
                self._record_pull(ref, pair_id, "blocked", 0.0, reason)
                return False, reason
            LOG.info("pulling {} for pair {}", ref, pair_id)
            with self.pull_semaphore:
                result = run_command(["docker", "pull", ref], self.pull_timeout)
            if result["returncode"] != 0:
                reason = "docker pull failed for {}: {}".format(ref, tail(result["stderr"], 500))
                self._record_pull(ref, pair_id, "failed", result["duration_s"], reason)
                return False, reason
            with self._lock:
                self.harvested[ref] = {"image": ref, "pair_id": pair_id,
                                       "pulled_at_utc": utc_iso(),
                                       "size_bytes": image_size_bytes(ref)}
            self._record_pull(ref, pair_id, "pulled", result["duration_s"], None)
            return True, None

    def _mark_present(self, ref: str, pair_id: str) -> None:
        with self._lock:
            if ref not in self.pre_existing and ref not in self.harvested:
                self.harvested[ref] = {"image": ref, "pair_id": pair_id,
                                       "pulled_at_utc": utc_iso(),
                                       "size_bytes": image_size_bytes(ref)}

    def _record_pull(self, ref: str, pair_id: str, status: str, duration_s: float,
                     error: str | None) -> None:
        entry = {"image": ref, "pair_id": pair_id, "status": status, "at_utc": utc_iso(),
                 "duration_s": round(duration_s, 2), "free_gb": round(self.disk.free(), 2)}
        if error:
            entry["error"] = error
        with self._lock:
            self.pull_records.append(entry)
        if status == "pulled":
            LOG.info("pulled {} in {:.1f}s", ref, duration_s)
        else:
            LOG.warn("pull {} {}: {}", status, ref, error)

    def release_pair(self, pair: PairSpec) -> None:
        to_delete: list[str] = []
        with self._lock:
            for ref in (pair.vuln_image, pair.patched_image):
                if self._refs[ref] > 0:
                    self._refs[ref] -= 1
                if self._refs[ref] <= 0 and ref not in self.pre_existing and ref in self.harvested:
                    to_delete.append(ref)
        for ref in to_delete:
            self.delete_image(ref, "unreferenced after pair " + pair.pair_id)

    def cleanup_unused(self) -> None:
        with self._lock:
            candidates = [ref for ref in list(self.harvested)
                          if self._refs.get(ref, 0) <= 0 and ref not in self.pre_existing]
        for ref in candidates:
            self.delete_image(ref, "disk guard cleanup")

    def delete_image(self, ref: str, why: str, ignore_refcount: bool = False) -> bool:
        with self._lock:
            if ref in self.pre_existing or ref not in self.harvested:
                return False
            if not ignore_refcount and self._refs.get(ref, 0) > 0:
                return False
        before = self.disk.free()
        result = run_command(["docker", "image", "rm", ref], 120)
        with self._lock:
            if result["returncode"] == 0:
                self.harvested.pop(ref, None)
        self.disk.record("remove_harvested_image",
                         {"image": ref, "why": why, "ok": result["returncode"] == 0,
                          "reclaimed_gb_estimate": round(max(0.0, self.disk.free() - before), 2),
                          "stderr_tail": "" if result["returncode"] == 0 else tail(result["stderr"], 500)})
        return result["returncode"] == 0

    def delete_all_harvested(self) -> dict[str, Any]:
        with self._lock:
            refs = [ref for ref in list(self.harvested) if ref not in self.pre_existing]
        removed, failed = [], []
        for ref in refs:
            # At end of run the plan refcounts are meaningless for pairs that were never
            # claimed (interrupted/budget-limited runs); force-remove every harvested image
            # so no downloaded image is left behind. Pre-existing images are never touched.
            if self.delete_image(ref, "end-of-run cleanup", ignore_refcount=True):
                removed.append(ref)
            elif image_present(ref):
                failed.append(ref)
        return {"requested": len(refs), "removed": removed, "still_present": failed}

    def summary(self) -> dict[str, Any]:
        with self._lock:
            remaining = {ref: {**info, "refcount": self._refs.get(ref, 0)}
                         for ref, info in self.harvested.items()}
        return {"pre_existing_count": len(self.pre_existing),
                "pull_records": list(self.pull_records),
                "harvested_remaining": remaining}


# --------------------------------------------------------------------------------------
# Ports and readiness
# --------------------------------------------------------------------------------------

class PortAllocator:
    def __init__(self, start: int = 18100, end: int = 31900) -> None:
        self._lock = threading.Lock()
        self._used: set[int] = set()
        self._range = (start, end)

    @staticmethod
    def _port_free(port: int) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    def _acquire_one(self) -> int:
        for _ in range(2000):
            with self._lock:
                if len(self._used) >= (self._range[1] - self._range[0]) - 4:
                    raise HarnessError("no free loopback ports left in allocator range")
                candidate = random.randrange(self._range[0], self._range[1])
                if candidate in self._used:
                    continue
                self._used.add(candidate)
            if self._port_free(candidate):
                return candidate
            with self._lock:
                self._used.discard(candidate)
            time.sleep(0.01)
        raise HarnessError("could not find a free loopback port")

    def acquire(self, count: int = 2) -> list[int]:
        return [self._acquire_one() for _ in range(count)]

    def release(self, ports: list[int]) -> None:
        with self._lock:
            for port in ports:
                self._used.discard(port)


def probe_keycloak(base_url: str, timeout: int = 3) -> tuple[bool, str | None]:
    if not is_loopback_url(base_url):
        raise HarnessError("refusing to probe non-loopback URL: " + base_url)
    for path in READY_PATHS:
        status = None
        body = ""
        try:
            request = urllib.request.Request(base_url + path,
                                             headers={"User-Agent": "keyclohack-live-harness/1"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status
                body = response.read(600).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                body = exc.read(600).decode("utf-8", "replace")
            except Exception:
                body = ""
        except Exception:
            continue
        if "openid-configuration" in path:
            if status == 200 and '"issuer"' in body:
                return True, "{} HTTP {}".format(path, status)
        elif status in (200, 302, 303):
            return True, "{} HTTP {}".format(path, status)
    return False, None


# --------------------------------------------------------------------------------------
# Lab execution
# --------------------------------------------------------------------------------------

class LabRunner:
    def __init__(self, args: argparse.Namespace, images: ImageManager, ports: PortAllocator,
                 run_id: str) -> None:
        self.args = args
        self.images = images
        self.ports = ports
        self.run_id = run_id
        self.scan_workers = max(1, int(args.scan_workers))

    def _project_name(self, pair: PairSpec) -> str:
        return "kclive-" + hashlib.sha256(pair.pair_id.encode("utf-8")).hexdigest()[:12]

    def _network_name(self, pair: PairSpec) -> str:
        return "kclive_net_" + hashlib.sha256(pair.pair_id.encode("utf-8")).hexdigest()[:12]

    def _override_path(self, pair: PairSpec) -> Path:
        return WORK_DIR / "{}.override.yml".format(pair.pair_id)

    def _compose_argv(self, project: str, pair: PairSpec, override: Path,
                      tail_args: list[str]) -> list[str]:
        return ["docker", "compose", "-p", project, "-f", str(pair.compose_file),
                "-f", str(override)] + tail_args

    def _write_override(self, pair: PairSpec, ports: list[int]) -> Path:
        override = self._override_path(pair)
        lines = [
            "# Generated by scripts/run-all-live.py for pair {}. Transient; deleted after the lab.".format(pair.pair_id),
            "# The !override tag replaces the playbook's fixed 8080/8081 host mappings with",
            "# unique free loopback ports so concurrent labs and existing host services cannot collide.",
            "services:",
        ]
        combinations = (("vulnerable", ports[0], pair.vuln_container_port),
                        ("patched", ports[1], pair.patched_container_port))
        for side, host_port, container_port in combinations:
            lines.extend([
                "  {}:".format(side),
                "    ports: !override",
                '      - "127.0.0.1:{}:{}"'.format(host_port, container_port),
                "    pull_policy: never",
                "    labels:",
                '      com.keyclohack.live: "1"',
                '      com.keyclohack.live.pair: "{}"'.format(pair.pair_id),
            ])
        lines.extend(["networks:", "  default:", '    name: "{}"'.format(self._network_name(pair)),
                      "    labels:", '      com.keyclohack.live: "1"'])
        override.parent.mkdir(parents=True, exist_ok=True)
        override.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return override

    def _compose_ps(self, project: str, pair: PairSpec,
                    override: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        result = run_command(self._compose_argv(project, pair, override,
                                                ["ps", "--format", "json"]), 90)
        entries: list[dict[str, Any]] = []
        if result["returncode"] == 0:
            text = result["stdout"].strip()
            if text:
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, list):
                        entries = [item for item in parsed if isinstance(item, dict)]
                except json.JSONDecodeError:
                    for line in text.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            item = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(item, dict):
                            entries.append(item)
        return entries, result

    @staticmethod
    def _service_entry(entries: list[dict[str, Any]], service: str) -> dict[str, Any] | None:
        for entry in entries:
            if str(entry.get("Service") or "") == service:
                return entry
        return None

    @staticmethod
    def _published_ports(entry: dict[str, Any] | None) -> list[dict[str, Any]]:
        if not entry:
            return []
        publishers = entry.get("Publishers")
        if isinstance(publishers, list):
            return [item for item in publishers
                    if isinstance(item, dict) and int(item.get("PublishedPort") or 0) > 0]
        return []

    def _wait_ready(self, pair: PairSpec, project: str, override: Path,
                    targets: dict[str, str]) -> dict[str, Any]:
        timeout = int(self.args.legacy_timeout if pair.legacy else self.args.modern_timeout)
        started = time.monotonic()
        ready: dict[str, str] = {}
        last_states: dict[str, str] = {}
        while time.monotonic() - started < timeout:
            entries, _ = self._compose_ps(project, pair, override)
            states: dict[str, str] = {}
            for service in ("vulnerable", "patched"):
                entry = self._service_entry(entries, service)
                if entry is None:
                    states[service] = "missing"
                    continue
                state = str(entry.get("State") or "").lower()
                exit_code = str(entry.get("ExitCode"))
                states[service] = state if exit_code in ("", "0", "None") else "{} (exit {})".format(state, exit_code)
            last_states = states
            if any(state in ("exited", "dead") or state.startswith("exited") for state in states.values()):
                return {"ok": False, "reason": "lab container exited during startup: {}".format(states),
                        "timeout_s": timeout}
            for side, base_url in targets.items():
                if side in ready:
                    continue
                ok, detail = probe_keycloak(base_url)
                if ok:
                    ready[side] = detail or "ready"
                    LOG.info("[{}] {} ready after {:.1f}s ({})", pair.pair_id, side,
                             time.monotonic() - started, ready[side])
            if len(ready) == len(targets):
                return {"ok": True, "startup_s": round(time.monotonic() - started, 1),
                        "ready": ready, "timeout_s": timeout}
            time.sleep(1.5)
        return {"ok": False,
                "reason": "readiness timeout after {}s (containers: {}, ready: {})".format(
                    timeout, last_states, sorted(ready)),
                "timeout_s": timeout}

    def _scan_argv(self, cve: CveSpec, target: str) -> list[str]:
        if not is_loopback_url(target):
            raise HarnessError("refusing non-loopback scan target: " + target)
        argv = shlex.split(cve.detection_command.replace("<target>", target))
        if not argv:
            raise HarnessError("empty detection command for " + cve.cve)
        binary = argv[0].replace("\\", "/")
        if binary.endswith("bin/keyclohack") or Path(binary).name == "keyclohack":
            argv[0] = str(SCANNER_BIN)
        else:
            raise HarnessError("unexpected detection binary {!r} for {}".format(argv[0], cve.cve))
        if "-u" not in argv and "--url" not in argv:
            raise HarnessError("detection command for {} has no -u/--url".format(cve.cve))
        url_index = argv.index("-u") if "-u" in argv else argv.index("--url")
        if url_index + 1 >= len(argv) or argv[url_index + 1] != target:
            raise HarnessError("detection command for {} does not target {}".format(cve.cve, target))
        for token in argv:
            if token.startswith(("http://", "https://")) and not is_loopback_url(token):
                raise HarnessError("detection command for {} contains a non-loopback URL".format(cve.cve))
        return argv

    def _scan_one(self, cve: CveSpec, side: str, target: str,
                  expected_version: str) -> dict[str, Any]:
        record: dict[str, Any] = {
            "side": side, "cve": cve.cve, "target": target,
            "expected_version": expected_version, "argv": None, "returncode": None,
            "duration_s": None, "timed_out": False, "status": None, "affected": None,
            "detected_version": None, "findings_count": None, "findings": [], "raw": None,
            "error": None, "stdout_tail": "", "stderr_tail": "",
        }
        try:
            argv = self._scan_argv(cve, target)
        except HarnessError as exc:
            record["error"] = str(exc)
            return record
        record["argv"] = argv
        result = run_command(argv, int(self.args.scan_timeout))
        record.update({"returncode": result["returncode"], "duration_s": result["duration_s"],
                       "timed_out": result["timed_out"],
                       "stdout_tail": tail(result["stdout"], 1500),
                       "stderr_tail": tail(result["stderr"], 800)})
        parsed = extract_json_object(result["stdout"]) if result["stdout"].strip() else None
        parse_error = None
        if parsed is None:
            parse_error = ("scanner stdout was not valid JSON" if result["stdout"].strip()
                           else "scanner produced no JSON on stdout")
        if parsed is not None:
            findings = parsed.get("findings") if isinstance(parsed.get("findings"), list) else []
            compact = []
            for finding in findings[:10]:
                if isinstance(finding, dict):
                    compact.append({"name": finding.get("name"), "module": finding.get("module"),
                                    "severity": finding.get("severity"),
                                    "evidence": tail(str(finding.get("evidence") or ""), 600)})
            record.update({"status": parsed.get("status"), "affected": parsed.get("affected"),
                           "detected_version": parsed.get("version"),
                           "findings_count": len(findings), "findings": compact, "raw": parsed})
        error: str | None = None
        if result["timed_out"]:
            error = "scanner timed out after {}s".format(self.args.scan_timeout)
        elif result["returncode"] not in (0, 2, 3):
            error = "scanner exit {}: {}".format(result["returncode"],
                                                 tail(result["stderr"] or result["stdout"], 300))
        elif parse_error:
            error = parse_error
        elif result["returncode"] == 3 or str(record.get("status") or "").lower() == "unknown":
            error = "scanner could not determine the target version (exit {})".format(result["returncode"])
        elif result["returncode"] == 0 and str(record.get("status") or "").lower() != "affected":
            error = "scanner exit 0 but status {!r}".format(record.get("status"))
        elif result["returncode"] == 2 and str(record.get("status") or "").lower() != "not_affected":
            error = "scanner exit 2 but status {!r}".format(record.get("status"))
        record["error"] = error
        return record

    def _evaluate_cve(self, pair: PairSpec, cve: CveSpec,
                      scans: dict[str, dict[str, Any]]) -> dict[str, Any]:
        vulnerable = scans["vulnerable"]
        patched = scans["patched"]
        errors = []
        for side, scan in (("vulnerable", vulnerable), ("patched", patched)):
            if scan.get("error"):
                errors.append("{}: {}".format(side, scan["error"]))
        status = "BLOCKED"
        reason = "; ".join(errors) if errors else ""
        note = ""
        if not errors:
            observed_v = vulnerable.get("detected_version")
            observed_p = patched.get("detected_version")
            if not versions_match(observed_v, cve.vuln_version) or \
                    not versions_match(observed_p, cve.patched_version):
                status = "BLOCKED"
                reason = "lab version mismatch: expected {}/{} observed {}/{}".format(
                    cve.vuln_version, cve.patched_version, observed_v, observed_p)
            else:
                v_affected = vulnerable.get("returncode") == 0 and str(vulnerable.get("status")) == "affected"
                v_clear = vulnerable.get("returncode") == 2 and str(vulnerable.get("status")) == "not_affected"
                p_affected = patched.get("returncode") == 0 and str(patched.get("status")) == "affected"
                p_clear = patched.get("returncode") == 2 and str(patched.get("status")) == "not_affected"
                if v_affected and p_clear:
                    status = "PASS"
                    reason = "vulnerable lab reports affected; patched lab reports not_affected"
                elif v_affected and p_affected:
                    if cve.patched_expect == "manual":
                        status = "REVIEW"
                        reason = "patched expectation is manual and the patched lab reports affected"
                    else:
                        status = "FAIL"
                        reason = "negative control failed: patched lab still reports affected"
                elif v_clear and p_clear:
                    if cve.vuln_expect == "manual":
                        status = "REVIEW"
                        reason = "vulnerable expectation is manual and the vulnerable lab reports not_affected"
                    else:
                        status = "FAIL"
                        reason = "vulnerable lab reports not_affected: detection did not reproduce the CVE"
                else:
                    status = "FAIL"
                    reason = "inconsistent outcome: vulnerable={}/{}, patched={}/{}".format(
                        vulnerable.get("returncode"), vulnerable.get("status"),
                        patched.get("returncode"), patched.get("status"))
                if status == "PASS":
                    if cve.patched_expect == "manual":
                        note = ("patched expectation is manual (negative-control candidate); observed "
                                "not_affected is the expected safe outcome and is not a failure")
                    if cve.vuln_expect == "manual":
                        note = (note + "; " if note else "") + \
                            "vulnerable expectation is manual; observed affected matches the pinned lab version"
        return {"cve": cve.cve, "pair_id": pair.pair_id, "status": status, "reason": reason,
                "note": note,
                "expectations": {"vulnerable": cve.vuln_expect, "patched": cve.patched_expect},
                "lab": {"vulnerable_image": pair.vuln_image, "patched_image": pair.patched_image,
                        "expected_vulnerable_version": cve.vuln_version,
                        "expected_patched_version": cve.patched_version},
                "playbook": str((cve.playbook_dir / "playbook.yaml").relative_to(REPO_ROOT)),
                "title": cve.title, "severity": cve.severity, "access": cve.access,
                "detection_command": cve.detection_command,
                "scans": {"vulnerable": vulnerable, "patched": patched},
                "run_id": self.run_id, "validated_at_utc": utc_iso()}

    def _logs(self, project: str, pair: PairSpec, override: Path, limit: int = 120) -> str:
        result = run_command(self._compose_argv(project, pair, override,
                                                ["logs", "--no-color", "--tail", str(limit)]), 120)
        return tail(result["stdout"] if result["stdout"].strip() else result["stderr"], 8000)

    def _force_cleanup(self, project: str, pair: PairSpec) -> dict[str, Any]:
        report: dict[str, Any] = {}
        ps = run_command(["docker", "ps", "-aq", "--filter",
                          "label=com.docker.compose.project={}".format(project)], 90)
        ids = ps["stdout"].split() if ps["returncode"] == 0 else []
        if ids:
            removal = run_command(["docker", "rm", "-f", *ids], 120)
            report["force_removed_containers"] = len(ids)
            report["force_rm"] = command_record(removal, 1000)
        net_rm = run_command(["docker", "network", "rm", self._network_name(pair)], 60)
        report["network_removed"] = net_rm["returncode"] == 0
        if net_rm["returncode"] != 0:
            report["network_rm_stderr"] = tail(net_rm["stderr"], 300)
        return report

    def _teardown(self, project: str, pair: PairSpec, override: Path) -> dict[str, Any]:
        result = run_command(self._compose_argv(project, pair, override,
                                                ["down", "-v", "--remove-orphans",
                                                 "--timeout", "10"]), 180)
        forced = self._force_cleanup(project, pair)
        leftovers = run_command(["docker", "ps", "-aq", "--filter",
                                 "label=com.docker.compose.project={}".format(project)], 60)
        leftover_ids = leftovers["stdout"].split() if leftovers["returncode"] == 0 else []
        return {"ok": result["returncode"] == 0 and not leftover_ids,
                "compose_down": command_record(result, 1500), "forced": forced,
                "leftover_containers": len(leftover_ids)}

    def run_pair(self, pair: PairSpec) -> dict[str, Any]:
        project = self._project_name(pair)
        started_wall = time.time()
        record: dict[str, Any] = {
            "pair_id": pair.pair_id, "vulnerable_image": pair.vuln_image,
            "patched_image": pair.patched_image,
            "compose_file": str(pair.compose_file.relative_to(REPO_ROOT)),
            "cve_count": len(pair.cves), "cve_list": pair.cve_names,
            "legacy_emulated": pair.legacy, "spec_fingerprint": pair.fingerprint(),
            "status": "BLOCKED", "reason": None, "started_at_utc": utc_iso(started_wall),
            "finished_at_utc": None, "duration_s": None, "run_id": self.run_id,
            "lab": {"project": project, "network": self._network_name(pair)},
            "cves": {},
        }
        ports: list[int] = []
        override: Path | None = None
        try:
            ok, reason = self.images.ensure_pair(pair)
            if not ok:
                record["reason"] = reason or "image pull failed"
                record["lab"]["phase"] = "pull"
                LOG.warn("[{}] BLOCKED at pull: {}", pair.pair_id, record["reason"])
                return record
            ports = self.ports.acquire(2)
            override = self._write_override(pair, ports)
            record["lab"].update({
                "vulnerable_url": "http://127.0.0.1:{}".format(ports[0]),
                "patched_url": "http://127.0.0.1:{}".format(ports[1]),
                "vulnerable_host_port": ports[0], "patched_host_port": ports[1]})
            LOG.info("[{}] starting lab {} ({} -> {})", pair.pair_id, project,
                     pair.vuln_image, pair.patched_image)
            up = run_command(self._compose_argv(project, pair, override,
                                                ["up", "-d", "--quiet-pull"]),
                             int(self.args.compose_up_timeout))
            record["lab"]["compose_up"] = command_record(up, 3000)
            if up["returncode"] != 0:
                record["reason"] = "docker compose up failed (exit {}): {}".format(
                    up["returncode"], tail(up["stderr"] or up["stdout"], 800))
                record["lab"]["phase"] = "startup"
                record["lab"]["logs_tail"] = self._logs(project, pair, override, 60)
                return record
            entries, ps_result = self._compose_ps(project, pair, override)
            record["lab"]["compose_ps"] = command_record(ps_result, 1500)
            published: dict[str, Any] = {}
            for service, host_port, container_port in (
                    ("vulnerable", ports[0], pair.vuln_container_port),
                    ("patched", ports[1], pair.patched_container_port)):
                entry = self._service_entry(entries, service)
                expected = [(publisher.get("URL"), int(publisher.get("TargetPort") or 0),
                             int(publisher.get("PublishedPort") or 0))
                            for publisher in self._published_ports(entry)]
                published[service] = expected
                if not entry:
                    record["reason"] = "compose did not report service {}".format(service)
                    record["lab"]["phase"] = "startup"
                    return record
                if expected != [("127.0.0.1", container_port, host_port)]:
                    record["reason"] = (
                        "unexpected published ports for {}: {} (expected only 127.0.0.1:{}->{})".format(
                            service, expected, host_port, container_port))
                    record["lab"]["phase"] = "startup"
                    return record
            record["lab"]["published_ports"] = published
            targets = {"vulnerable": "http://127.0.0.1:{}".format(ports[0]),
                       "patched": "http://127.0.0.1:{}".format(ports[1])}
            readiness = self._wait_ready(pair, project, override, targets)
            record["lab"]["readiness"] = readiness
            if not readiness.get("ok"):
                record["reason"] = readiness.get("reason") or "lab did not become ready"
                record["lab"]["phase"] = "readiness"
                record["lab"]["logs_tail"] = self._logs(project, pair, override)
                return record
            scan_jobs = []
            for cve in pair.cves:
                scan_jobs.append((cve, "vulnerable", targets["vulnerable"], cve.vuln_version))
                scan_jobs.append((cve, "patched", targets["patched"], cve.patched_version))
            results: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
            harness_errors: list[str] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.scan_workers) as pool:
                futures = {pool.submit(self._scan_one, cve, side, target, expected): (cve, side)
                           for cve, side, target, expected in scan_jobs}
                for future in concurrent.futures.as_completed(futures):
                    cve, side = futures[future]
                    try:
                        results[cve.cve][side] = future.result()
                    except Exception as exc:
                        harness_errors.append("{} {}: harness exception {}".format(cve.cve, side, exc))
                        results[cve.cve][side] = {"side": side, "cve": cve.cve, "target": None,
                                                  "error": "harness exception: {}".format(exc)}
            if harness_errors:
                record["lab"]["scan_harness_errors"] = harness_errors
            for cve in pair.cves:
                scans = results.get(cve.cve) or {}
                if "vulnerable" not in scans or "patched" not in scans:
                    record["cves"][cve.cve] = {"cve": cve.cve, "pair_id": pair.pair_id,
                                               "status": "BLOCKED",
                                               "reason": "scan task missing for one side",
                                               "scans": scans, "run_id": self.run_id,
                                               "validated_at_utc": utc_iso()}
                    continue
                record["cves"][cve.cve] = self._evaluate_cve(pair, cve, scans)
            statuses = Counter(item["status"] for item in record["cves"].values())
            if statuses.get("BLOCKED"):
                record["status"] = "PARTIAL"
                blocked = [name for name, item in record["cves"].items() if item["status"] == "BLOCKED"]
                record["reason"] = "{} CVE scan(s) blocked in this lab: {}".format(
                    len(blocked), ", ".join(blocked[:12]))
            else:
                record["status"] = "DONE"
                record["reason"] = "lab ran; " + ", ".join(
                    "{} {}".format(count, status) for status, count in sorted(statuses.items()))
            return record
        except Exception as exc:
            record["status"] = "BLOCKED"
            record["reason"] = "harness exception: {}".format(exc)
            LOG.error("[{}] harness exception: {}", pair.pair_id, exc)
            return record
        finally:
            record["finished_at_utc"] = utc_iso()
            record["duration_s"] = round(time.time() - started_wall, 1)
            if override is not None:
                try:
                    record["lab"]["teardown"] = self._teardown(project, pair, override)
                except Exception as exc:
                    record["lab"]["teardown"] = {"ok": False, "error": str(exc)}
                try:
                    override.unlink(missing_ok=True)
                except OSError:
                    pass
            if ports:
                self.ports.release(ports)
            try:
                self.images.release_pair(pair)
            except Exception as exc:
                LOG.warn("[{}] image release failed: {}", pair.pair_id, exc)
            for cve in pair.cves:
                record["cves"].setdefault(cve.cve, {
                    "cve": cve.cve, "pair_id": pair.pair_id, "status": "BLOCKED",
                    "reason": record.get("reason") or "lab did not run",
                    "run_id": self.run_id, "validated_at_utc": utc_iso()})
            statuses = Counter(item["status"] for item in record["cves"].values())
            LOG.info("[{}] {} in {:.1f}s: {}", pair.pair_id, record["status"],
                     record.get("duration_s") or 0.0,
                     ", ".join("{} {}".format(count, status)
                               for status, count in sorted(statuses.items())))
            write_json_atomic(PAIRS_DIR / "{}.json".format(pair.pair_id), record)


# --------------------------------------------------------------------------------------
# Orchestration and state
# --------------------------------------------------------------------------------------

def _parse_pairs_filter(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [token.strip() for token in value.split(",") if token.strip()]


def pair_filter_matches(pair: PairSpec, filters: list[str] | None) -> bool:
    if not filters:
        return True
    haystack = [pair.pair_id, pair.vuln_image, pair.patched_image] + pair.cve_names
    for token in filters:
        for value in haystack:
            if token == value or token in value:
                return True
    return False


def public_args(args: argparse.Namespace) -> dict[str, Any]:
    return {key: value for key, value in vars(args).items() if key != "output_dir"}


def collect_environment() -> dict[str, Any]:
    return {
        "host": {"platform": platform.platform(), "machine": platform.machine(),
                 "python": platform.python_version(), "cpus": os.cpu_count()},
        "docker": {"server_version": docker_server_version(),
                   "compose_version": compose_version()},
        "scanner": scanner_identity(),
        "repo": git_identity(),
        "disk": disk_snapshot(),
        "network_scope": ("loopback only: every compose published port is bound to 127.0.0.1 "
                          "and every scanner URL is asserted to be http://127.0.0.1:<port>"),
    }


def cleanup_stale_labs() -> dict[str, Any]:
    report: dict[str, Any] = {"containers_removed": 0, "networks_removed": 0}
    ps = run_command(["docker", "ps", "-aq", "--filter", "label=com.keyclohack.live=1"], 60)
    ids = ps["stdout"].split() if ps["returncode"] == 0 else []
    if ids:
        removal = run_command(["docker", "rm", "-f", *ids], 180)
        report["containers_removed"] = len(ids)
        report["container_rm"] = command_record(removal, 1500)
    nets = run_command(["docker", "network", "ls", "-q", "--filter",
                        "label=com.keyclohack.live=1"], 60)
    net_ids = nets["stdout"].split() if nets["returncode"] == 0 else []
    if net_ids:
        removal = run_command(["docker", "network", "rm", *net_ids], 180)
        report["networks_removed"] = len(net_ids)
        report["network_rm"] = command_record(removal, 1500)
    LOG.info("stale lab cleanup: {} containers, {} networks removed",
             report["containers_removed"], report["networks_removed"])
    return report


def verify_no_leftovers() -> dict[str, Any]:
    ps = run_command(["docker", "ps", "-aq", "--filter", "label=com.keyclohack.live=1"], 60)
    containers = ps["stdout"].split() if ps["returncode"] == 0 else []
    nets = run_command(["docker", "network", "ls", "-q", "--filter",
                        "label=com.keyclohack.live=1"], 60)
    networks = nets["stdout"].split() if nets["returncode"] == 0 else []
    verified = not containers and not networks
    if not verified:
        LOG.warn("leftover harness resources: containers={} networks={}", containers, networks)
    return {"verified": verified, "leftover_containers": containers,
            "leftover_networks": networks}


def recount(state: dict[str, Any]) -> None:
    counts: Counter[str] = Counter()
    for cve_record in state.get("cves", {}).values():
        counts[str(cve_record.get("status") or "NOT_RUN")] += 1
    total = sum(counts.values())
    state["status_counts"] = {status: counts.get(status, 0) for status in CVE_STATUSES}
    state["status_counts"]["TOTAL"] = total
    pair_counts: Counter[str] = Counter()
    for pair_record in state.get("pairs", {}).values():
        pair_counts[str(pair_record.get("status") or "UNKNOWN")] += 1
    state["pair_status_counts"] = dict(sorted(pair_counts.items()))
    validated = counts.get("PASS", 0) + counts.get("FAIL", 0) + counts.get("REVIEW", 0)
    state["coverage"] = {
        "total_reproducible_cves": total, "validated": validated,
        "attempted": validated + counts.get("BLOCKED", 0), "pass": counts.get("PASS", 0),
        "fail": counts.get("FAIL", 0), "review": counts.get("REVIEW", 0),
        "blocked": counts.get("BLOCKED", 0), "not_run": counts.get("NOT_RUN", 0),
        "validated_percent": round(100.0 * validated / total, 1) if total else 0.0}


def collect_blockers(state: dict[str, Any]) -> list[dict[str, Any]]:
    blockers = []
    for pair_id, record in sorted((state.get("pairs") or {}).items()):
        if record.get("status") in ("BLOCKED", "PARTIAL", "NOT_ATTEMPTED"):
            blockers.append({"scope": "pair", "pair_id": pair_id,
                             "status": record.get("status"), "reason": record.get("reason"),
                             "cve_list": record.get("cve_list") or [],
                             "vulnerable_image": record.get("vulnerable_image"),
                             "patched_image": record.get("patched_image")})
    for name, record in sorted((state.get("cves") or {}).items()):
        if record.get("status") == "BLOCKED":
            blockers.append({"scope": "cve", "cve": name, "pair_id": record.get("pair_id"),
                             "status": "BLOCKED", "reason": record.get("reason")})
    return blockers


class Orchestrator:
    def __init__(self, args: argparse.Namespace, corpus: dict[str, Any], disk: DiskGuard,
                 images: ImageManager, ports: PortAllocator, run_id: str) -> None:
        self.args = args
        self.corpus = corpus
        self.disk = disk
        self.images = images
        self.ports = ports
        self.run_id = run_id
        self.runner = LabRunner(args, images, ports, run_id)
        self._state_lock = threading.RLock()
        self._claim_lock = threading.Lock()
        self._pending: list[PairSpec] = []
        self._claimed: set[str] = set()
        self._stop = threading.Event()
        self._claim_closed = False
        self._started_monotonic = time.monotonic()
        self._run_started_wall = time.time()
        self._max_seconds = int(args.max_seconds)
        self._reserve_seconds = 75
        self._max_pairs = int(args.max_pairs or 0)

    def _new_state(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION, "task": TASK_ID,
            "harness": "scripts/run-all-live.py",
            "generated_at_utc": utc_iso(), "updated_at_utc": utc_iso(),
            "status_definitions": {
                "PASS": "vulnerable lab reported the CVE and patched lab did not",
                "FAIL": "lab contradicted a recorded playbook expectation",
                "REVIEW": "lab contradicted a manual expectation; needs human review (never PASS)",
                "BLOCKED": "pull/startup/scan/version failure; CVE not validated",
                "NOT_RUN": "not attempted in the recorded runs"},
            "run": None, "runs": [], "corpus": corpus_metadata(self.corpus),
            "pairs": {}, "cves": {}, "harvested_images": {}, "status_counts": {},
            "coverage": {}, "blockers": []}

    def _load_previous(self) -> dict[str, Any] | None:
        if not self.args.resume or not RESULTS_PATH.is_file():
            return None
        try:
            previous = load_json(RESULTS_PATH)
        except (OSError, json.JSONDecodeError) as exc:
            LOG.warn("could not read previous results.json ({}); starting fresh", exc)
            return None
        if not isinstance(previous, dict) or previous.get("schema_version") != SCHEMA_VERSION:
            LOG.warn("previous results.json has an incompatible schema; starting fresh")
            return None
        return previous

    def _resume_state(self, state: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
        specs = {pair.pair_id: pair for pair in self.corpus["pairs"]}
        retry = bool(self.args.retry_blocked)
        skipped: list[str] = []
        retried: list[str] = []
        previous_pairs = previous.get("pairs") or {}
        previous_cves = previous.get("cves") or {}
        for pair_id, pair in specs.items():
            record = previous_pairs.get(pair_id)
            if not isinstance(record, dict):
                continue
            terminal = record.get("status") in ("DONE", "PARTIAL", "BLOCKED")
            same_spec = record.get("spec_fingerprint") == pair.fingerprint()
            needs_retry = retry and record.get("status") in ("BLOCKED", "PARTIAL")
            if terminal and same_spec and not needs_retry:
                state["pairs"][pair_id] = record
                for cve_name in pair.cve_names:
                    cve_record = previous_cves.get(cve_name)
                    if isinstance(cve_record, dict):
                        state["cves"][cve_name] = cve_record
                skipped.append(pair_id)
            else:
                retried.append(pair_id)
        for ref, info in (previous.get("harvested_images") or {}).items():
            state["harvested_images"][ref] = info
        state["resume"] = {"previous_run_id": (previous.get("run") or {}).get("run_id"),
                           "skipped_pairs": skipped, "retried_pairs": retried}
        state["runs"] = list(previous.get("runs") or [])
        LOG.info("resume: {} pairs already terminal (skipped), {} to (re)run",
                 len(skipped), len(retried))
        return state

    def _save(self, state: dict[str, Any]) -> None:
        with self._state_lock:
            state["updated_at_utc"] = utc_iso()
            state["harvested_images"] = dict(self.images.harvested)
            recount(state)
            write_json_atomic(RESULTS_PATH, state)

    def prepare(self) -> dict[str, Any]:
        state = self._new_state()
        previous = self._load_previous()
        if previous is not None:
            state = self._resume_state(state, previous)
        for cve_name, spec in self.corpus["cves"].items():
            state["cves"].setdefault(cve_name, {
                "cve": cve_name, "pair_id": state["corpus"]["cves"][cve_name]["pair_id"],
                "status": "NOT_RUN", "reason": "not attempted in this run",
                "lab": {"vulnerable_image": spec.vuln_ref,
                        "patched_image": spec.patched_ref,
                        "expected_vulnerable_version": spec.vuln_version,
                        "expected_patched_version": spec.patched_version}})
        filters = _parse_pairs_filter(self.args.pairs)
        pending = [pair for pair in self.corpus["pairs"]
                   if pair.pair_id not in state["pairs"] and pair_filter_matches(pair, filters)]
        pending.sort(key=lambda pair: pair.order)
        self._pending = pending
        LOG.info("plan: {} repro CVEs, {} unique image pairs, {} lab groups, {} pending pairs, "
                 "{} unique images ({} already local)",
                 self.corpus["reproducible"], self.corpus["unique_image_pairs"],
                 self.corpus["lab_groups"], len(pending), len(self.corpus["unique_images"]),
                 len(self.corpus["local_images_at_load"]))
        for pair in pending:
            LOG.info("  pending {:>3} CVEs  {} -> {}{}", len(pair.cves), pair.vuln_image,
                     pair.patched_image, "  [legacy/emulated]" if pair.legacy else "")
            write_json_atomic(PAIRS_DIR / "{}.plan.json".format(pair.pair_id), {
                "pair_id": pair.pair_id, "vulnerable_image": pair.vuln_image,
                "patched_image": pair.patched_image, "cve_list": pair.cve_names,
                "legacy_emulated": pair.legacy, "order": pair.order})
        return state

    def _claim_next(self) -> PairSpec | None:
        with self._claim_lock:
            if self._claim_closed or self._stop.is_set():
                return None
            elapsed = time.monotonic() - self._started_monotonic
            if elapsed >= self._max_seconds - self._reserve_seconds:
                LOG.warn("time budget reached ({:.0f}s of {}s); no new pairs started",
                         elapsed, self._max_seconds)
                self._claim_closed = True
                return None
            if self._max_pairs and len(self._claimed) >= self._max_pairs:
                LOG.info("max-pairs limit reached ({})", self._max_pairs)
                self._claim_closed = True
                return None
            while self._pending:
                pair = self._pending.pop(0)
                if pair.pair_id in self._claimed:
                    continue
                self._claimed.add(pair.pair_id)
                return pair
            self._claim_closed = True
            return None

    def _worker(self, state: dict[str, Any]) -> None:
        while not self._stop.is_set():
            pair = self._claim_next()
            if pair is None:
                return
            try:
                record = self.runner.run_pair(pair)
            except Exception as exc:
                LOG.error("[{}] unhandled pair exception: {}", pair.pair_id, exc)
                record = {"pair_id": pair.pair_id, "vulnerable_image": pair.vuln_image,
                          "patched_image": pair.patched_image, "status": "BLOCKED",
                          "reason": "unhandled harness exception: {}".format(exc),
                          "cve_list": pair.cve_names, "cves": {}, "run_id": self.run_id,
                          "finished_at_utc": utc_iso()}
                for cve in pair.cves:
                    record["cves"][cve.cve] = {"cve": cve.cve, "pair_id": pair.pair_id,
                                               "status": "BLOCKED",
                                               "reason": record["reason"],
                                               "run_id": self.run_id,
                                               "validated_at_utc": utc_iso()}
            with self._state_lock:
                state["pairs"][pair.pair_id] = record
                for cve_name, cve_record in (record.get("cves") or {}).items():
                    state["cves"][cve_name] = cve_record
            try:
                self._save(state)
            except Exception as exc:
                LOG.error("failed to write results.json: {}", exc)

    def run(self) -> int:
        cleanup_before = cleanup_stale_labs()
        state = self.prepare()
        self.images.register_plan(list(self._pending))
        if not self._pending:
            LOG.info("nothing to do: every pair is already terminal in results.json")
        threads = []
        try:
            for index in range(max(1, int(self.args.workers))):
                thread = threading.Thread(target=self._worker, args=(state,),
                                          name="lab-worker-{}".format(index), daemon=True)
                thread.start()
                threads.append(thread)
            for thread in threads:
                while thread.is_alive():
                    thread.join(timeout=2.0)
        except KeyboardInterrupt:
            self._stop.set()
            LOG.warn("interrupted; finishing in-flight pairs")
            for thread in threads:
                thread.join(timeout=600)
        interrupted = self._stop.is_set()
        for pair in self.corpus["pairs"]:
            if pair.pair_id in state["pairs"]:
                continue
            if interrupted:
                reason = "not attempted: run interrupted before this pair was claimed"
            elif self._max_pairs and len(self._claimed) >= self._max_pairs:
                reason = "not attempted: --max-pairs {} limit reached".format(self._max_pairs)
            elif _parse_pairs_filter(self.args.pairs):
                reason = "not attempted: --pairs filter excluded this pair"
            else:
                reason = ("not attempted: wall-clock budget of {}s exhausted before this pair "
                          "was claimed").format(self._max_seconds)
            state["pairs"][pair.pair_id] = {
                "pair_id": pair.pair_id, "vulnerable_image": pair.vuln_image,
                "patched_image": pair.patched_image,
                "compose_file": str(pair.compose_file.relative_to(REPO_ROOT)),
                "cve_count": len(pair.cves), "cve_list": pair.cve_names,
                "legacy_emulated": pair.legacy, "spec_fingerprint": pair.fingerprint(),
                "status": "NOT_ATTEMPTED", "reason": reason, "cves": {},
                "run_id": self.run_id}
            for cve in pair.cves:
                current = state["cves"].get(cve.cve)
                if current and current.get("status") not in (None, "NOT_RUN"):
                    continue
                state["cves"][cve.cve] = {
                    "cve": cve.cve, "pair_id": pair.pair_id, "status": "NOT_RUN",
                    "reason": reason,
                    "lab": {"vulnerable_image": pair.vuln_image,
                            "patched_image": pair.patched_image,
                            "expected_vulnerable_version": cve.vuln_version,
                            "expected_patched_version": cve.patched_version},
                    "run_id": self.run_id}
        delete_summary = {"requested": 0, "removed": [], "still_present": []}
        if not self.args.keep_images:
            delete_summary = self.images.delete_all_harvested()
        cleanup_after = cleanup_stale_labs()
        cleanup_verified = verify_no_leftovers()
        finished_wall = time.time()
        run_info = {
            "run_id": self.run_id, "started_at_utc": utc_iso(self._run_started_wall),
            "finished_at_utc": utc_iso(finished_wall),
            "duration_s": round(finished_wall - self._run_started_wall, 1),
            "interrupted": interrupted, "args": public_args(self.args),
            "environment": collect_environment(), "planned_pairs": len(self._pending),
            "claimed_pairs": sorted(self._claimed),
            "not_claimed_pairs": [pair.pair_id for pair in self._pending
                                  if pair.pair_id not in self._claimed],
            "disk": self.disk.summary(), "images": self.images.summary(),
            "image_cleanup": delete_summary, "stale_cleanup_before": cleanup_before,
            "stale_cleanup_after": cleanup_after, "cleanup_verified": cleanup_verified,
            "resume": state.get("resume")}
        state["runs"].append(run_info)
        state["run"] = run_info
        state["blockers"] = collect_blockers(state)
        self._save(state)
        render_and_write_report(state)
        LOG.info("run finished in {:.1f}s; status counts: {}", run_info["duration_s"],
                 json.dumps(state.get("status_counts"), sort_keys=True))
        LOG.info("results: {} ; report: {}", RESULTS_PATH, REPORT_PATH)
        return 130 if interrupted else 0


# --------------------------------------------------------------------------------------
# Report rendering (plain markdown, no external dependencies)
# --------------------------------------------------------------------------------------

def md_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def render_report(state: dict[str, Any], run_info: dict[str, Any]) -> str:
    counts = state.get("status_counts") or {}
    coverage = state.get("coverage") or {}
    corpus_meta = state.get("corpus") or {}
    environment = run_info.get("environment") or collect_environment()
    pair_records = state.get("pairs") or {}
    cve_records = state.get("cves") or {}
    pairs_meta = corpus_meta.get("pairs") or {}
    runs = state.get("runs") or []
    starts = [run.get("started_at_utc") for run in runs if run.get("started_at_utc")]
    lines: list[str] = []
    add = lines.append
    add("# Full live-lab validation: reproducible Keycloak CVE playbooks")
    add("")
    add("Generated by scripts/run-all-live.py for shared task task-32. Machine-readable")
    add("evidence (scanner JSON, exit codes, detected versions, pull/disk log, teardown")
    add("verification) is in results.json; this file is a rendered report regenerated with")
    add("python3 scripts/run-all-live.py --report-only.")
    add("")
    add("- Harness run id: " + str(run_info.get("run_id")))
    add("- Run window (this invocation): {} to {} ({}s)".format(
        run_info.get("started_at_utc"), run_info.get("finished_at_utc"), run_info.get("duration_s")))
    add("- Result-set history: {} harness invocation(s), first started {}".format(
        len(runs), min(starts) if starts else "n/a"))
    add("- Environment: {} {} | Docker server {} | compose {} | scanner {} | repo {}".format(
        environment.get("host", {}).get("platform"), environment.get("host", {}).get("machine"),
        (environment.get("docker") or {}).get("server_version"),
        (environment.get("docker") or {}).get("compose_version"),
        (environment.get("scanner") or {}).get("version"),
        str((environment.get("repo") or {}).get("head", "unknown"))[:12]))
    add("")
    add("## Coverage summary")
    add("")
    add("| Metric | Value |")
    add("| --- | --- |")
    add("| Playbooks enumerated | {} |".format(corpus_meta.get("playbooks_total")))
    add("| Reproducible playbooks (live-validation corpus) | {} |".format(corpus_meta.get("reproducible")))
    add("| Non-reproducible playbooks (no pinned image tag; excluded) | {} |".format(
        corpus_meta.get("non_reproducible_count")))
    add("| Unique image pairs / lab groups | {} / {} |".format(
        corpus_meta.get("unique_image_pairs"), corpus_meta.get("lab_groups")))
    add("| Unique pinned images | {} |".format(corpus_meta.get("unique_images")))
    add("| PASS (validated) | {} |".format(counts.get("PASS", 0)))
    add("| FAIL | {} |".format(counts.get("FAIL", 0)))
    add("| REVIEW | {} |".format(counts.get("REVIEW", 0)))
    add("| BLOCKED (not validated) | {} |".format(counts.get("BLOCKED", 0)))
    add("| NOT_RUN | {} |".format(counts.get("NOT_RUN", 0)))
    add("| Validated (PASS+FAIL+REVIEW) | {} / {} ({:.1f}%) |".format(
        coverage.get("validated", 0), coverage.get("total_reproducible_cves", 0),
        coverage.get("validated_percent") or 0.0))
    add("")
    add("{} of {} reproducible CVEs were actually validated against live vulnerable and".format(
        coverage.get("validated", 0), coverage.get("total_reproducible_cves", 0)))
    add("patched Keycloak containers in this environment ({}%); {} CVEs are BLOCKED and {} were".format(
        coverage.get("validated_percent") or 0.0, counts.get("BLOCKED", 0), counts.get("NOT_RUN", 0)))
    add("not attempted. A PASS is only recorded when both scans ran, both detected the pinned")
    add("image version, the vulnerable lab reported the CVE, and the patched lab did not.")
    add("")
    add("## Method")
    add("")
    add("1. Enumeration. Every playbooks/*/playbook.yaml with reproducible: true is loaded;")
    add("   the docker.{vulnerable,patched} pin is cross-checked against the generated")
    add("   docker-compose.yml service image, and CVEs are grouped by identical image pair")
    add("   and compose content. {} reproducible CVEs collapse to {} lab groups.".format(
        corpus_meta.get("reproducible"), corpus_meta.get("lab_groups")))
    add("2. Isolation. Each lab runs under its own compose project (kclive-<hash>), its own")
    add("   Docker network, and a generated override that replaces the playbook fixed")
    add("   8080/8081 host mappings with unique free loopback ports (!override, 127.0.0.1).")
    add("   Concurrent labs and stale Keycloak/JGroups instances cannot collide.")
    add("3. Pull on demand. Images are pulled only for the pair about to run; the disk guard")
    add("   keeps a free-space floor and can prune the reusable Docker build cache once.")
    add("   Only images downloaded by this harness are removed afterwards; pre-existing")
    add("   local images are never deleted.")
    add("4. Readiness. A lab is ready only when both containers answer a Keycloak well-known")
    add("   OIDC readiness probe on their allocated loopback port. Legacy WildFly images get")
    add("   a longer timeout because they are amd64 and emulated on this arm64 host.")
    add("5. Scan. For every CVE in the pair the playbook own safe detection command runs")
    add("   against the vulnerable and patched URLs, e.g. bin/keyclohack cve CVE-YYYY-NNNN")
    add("   -u <target> --json --admin-user admin --admin-password admin (disposable lab")
    add("   bootstrap credentials). No exploit payload is sent and no destructive account")
    add("   change is performed.")
    add("6. Verdict. PASS requires vulnerable=affected (exit 0) and patched=not_affected")
    add("   (exit 2) with both detected versions matching the pinned image tags. Lab or scan")
    add("   failures are BLOCKED; contradictions of a recorded expectation are FAIL;")
    add("   contradictions of a manual expectation are REVIEW (never PASS).")
    add("7. Teardown and resume. Containers, volumes and project networks are torn down after")
    add("   every pair and verified absent at the end. results.json is rewritten atomically")
    add("   after each pair, so --resume (default) continues a long corpus incrementally.")
    add("")
    add("## Safety and scope")
    add("")
    add("- Local Docker only, loopback only: every published port is 127.0.0.1:<port> and")
    add("  every scanner URL is asserted to be http://127.0.0.1:<port> before execution.")
    add("- Safe detection only: the playbook-declared keyclohack cve commands are read-only;")
    add("  the harness never passes exploit/PoC options and never changes lab account state")
    add("  beyond the disposable admin bootstrap.")
    add("- No product/report files outside scripts/run-all-live.py and")
    add("  research/cve/live-full/ are written; nothing is committed.")
    add("- Stale-resource cleanup: {} container(s) and {} network(s) from earlier interrupted".format(
        (run_info.get("stale_cleanup_before") or {}).get("containers_removed", 0),
        (run_info.get("stale_cleanup_before") or {}).get("networks_removed", 0)))
    add("  invocations were removed before this run; cleanup verified at end: {}.".format(
        "yes" if (run_info.get("cleanup_verified") or {}).get("verified") else "NO"))
    add("")
    add("## Per-pair live-lab results")
    add("")
    add("All {} lab groups are listed. CVEs is the number of reproducible playbooks sharing".format(
        len(pairs_meta)))
    add("the pair. Pair status: DONE = every CVE classified, PARTIAL = lab ran but some scans")
    add("failed, BLOCKED = lab produced no usable scans, NOT_ATTEMPTED = not reached here.")
    add("")
    add("| Pair | Vulnerable image | Patched image | CVEs | PASS | FAIL | REVIEW | BLOCKED | NOT_RUN | Pair status | Note |")
    add("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |")
    for pair_id in sorted(pairs_meta, key=lambda pid: (pairs_meta[pid].get("order", 999), pid)):
        meta = pairs_meta[pair_id]
        record = pair_records.get(pair_id) or {}
        statuses: Counter[str] = Counter()
        for cve in meta.get("cve_list") or []:
            statuses[str((cve_records.get(cve) or {}).get("status") or "NOT_RUN")] += 1
        pair_status = record.get("status") or "NOT_ATTEMPTED"
        reason = record.get("reason") or ("not attempted" if pair_status == "NOT_ATTEMPTED" else "")
        add("| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            md_cell(pair_id), md_cell(meta.get("vulnerable_image")),
            md_cell(meta.get("patched_image")), meta.get("cve_count"),
            statuses.get("PASS", 0), statuses.get("FAIL", 0), statuses.get("REVIEW", 0),
            statuses.get("BLOCKED", 0), statuses.get("NOT_RUN", 0),
            md_cell(pair_status), md_cell(tail(reason, 160))))
    add("")
    add("## Exact coverage")
    add("")
    passed = sorted(name for name, record in cve_records.items() if record.get("status") == "PASS")
    failed = sorted(name for name, record in cve_records.items() if record.get("status") == "FAIL")
    review = sorted(name for name, record in cve_records.items() if record.get("status") == "REVIEW")
    blocked = sorted(name for name, record in cve_records.items() if record.get("status") == "BLOCKED")
    not_run = sorted(name for name, record in cve_records.items() if record.get("status") == "NOT_RUN")
    add("### PASS ({} CVEs)".format(len(passed)))
    add("")
    add(", ".join(passed) if passed else "_none_")
    add("")
    if failed:
        add("### FAIL ({} CVEs) - contradict recorded expectation".format(len(failed)))
        add("")
        for cve in failed:
            record = cve_records[cve]
            add("- " + cve + " (pair " + str(record.get("pair_id")) + "): " + str(record.get("reason")))
        add("")
    if review:
        add("### REVIEW ({} CVEs) - contradict a manual expectation".format(len(review)))
        add("")
        for cve in review:
            record = cve_records[cve]
            add("- " + cve + " (pair " + str(record.get("pair_id")) + "): " + str(record.get("reason")))
        add("")
    if blocked:
        add("### BLOCKED ({} CVEs) - not validated".format(len(blocked)))
        add("")
        for cve in blocked:
            record = cve_records[cve]
            add("- " + cve + " (pair " + str(record.get("pair_id")) + "): " + str(record.get("reason")))
        add("")
    add("### NOT_RUN ({} CVEs) - not attempted in this environment".format(len(not_run)))
    add("")
    if not_run:
        by_pair: dict[str, list[str]] = defaultdict(list)
        for cve in not_run:
            by_pair[(cve_records[cve] or {}).get("pair_id") or "?"].append(cve)
        for pair_id in sorted(by_pair,
                              key=lambda pid: (pairs_meta.get(pid, {}).get("order", 999), pid)):
            record = pair_records.get(pair_id) or {}
            meta = pairs_meta.get(pair_id) or {}
            reason = record.get("reason") or (cve_records[by_pair[pair_id][0]] or {}).get("reason") or ""
            add("- " + str(pair_id) + " (" + str(meta.get("vulnerable_image")) + " -> " +
                str(meta.get("patched_image")) + ", " + str(len(by_pair[pair_id])) + " CVEs): " +
                str(reason) + " - " + ", ".join(sorted(by_pair[pair_id])))
    else:
        add("_none_ - every reproducible CVE was attempted.")
    add("")
    add("## Blocked labs and evidence")
    add("")
    blocked_pairs = {pid: record for pid, record in pair_records.items()
                     if record.get("status") in ("BLOCKED", "PARTIAL")}
    if not blocked_pairs:
        add("_No pair-level blockers in the recorded result set._")
    else:
        for pair_id in sorted(blocked_pairs,
                              key=lambda pid: (pairs_meta.get(pid, {}).get("order", 999), pid)):
            record = blocked_pairs[pair_id]
            meta = pairs_meta.get(pair_id) or {}
            add("### " + str(pair_id) + " - " + str(record.get("status")) + " (" +
                str(record.get("vulnerable_image")) + " -> " + str(record.get("patched_image")) + ")")
            add("")
            add("- Reason: " + str(record.get("reason")))
            add("- CVEs in pair: " + ", ".join(meta.get("cve_list") or []))
            lab = record.get("lab") or {}
            if lab.get("readiness"):
                add("- Readiness: " + md_cell(tail(json.dumps(lab["readiness"]), 500)))
            logs = lab.get("logs_tail")
            if logs:
                add("")
                add("    " + tail(logs, 1200).replace("\n", "\n    "))
            add("")
    add("## Non-reproducible playbooks ({} excluded from live validation)".format(
        corpus_meta.get("non_reproducible_count")))
    add("")
    add("These playbooks intentionally define no lab because the pinned registry snapshot has")
    add("no published Keycloak image tag inside the affected range; they are not counted as")
    add("lab failures. Reason breakdown:")
    add("")
    for reason, count in (corpus_meta.get("non_reproducible_by_reason") or {}).items():
        add("- " + str(reason) + ": " + str(count))
    add("")
    add("## Environment and reproducibility")
    add("")
    add("    " + json.dumps(environment, indent=2, sort_keys=True).replace("\n", "\n    "))
    add("")
    add("Re-run with:")
    add("")
    add("    make build                                    # produce ./bin/keyclohack")
    add("    python3 scripts/run-all-live.py --plan        # list unique image pairs")
    add("    python3 scripts/run-all-live.py               # run/resume every remaining pair")
    add("    python3 scripts/run-all-live.py --report-only")
    add("")
    add("Per-CVE evidence (scanner JSON, exit codes, detected versions, pair records,")
    add("disk-guard decisions and pull log) is in results.json; per-pair copies are under")
    add("pairs/.")
    add("")
    add("## Limitations")
    add("")
    add("- Most rows are validated by the scanner version-correlation path (plus a dedicated")
    add("  safe active/config check where the scanner integrates one); the playbooks do not")
    add("  claim an exploit PoC for every CVE. PASS means the playbook expectation was")
    add("  reproduced, not that an exploit chain was executed.")
    add("- Patched images marked manual in a playbook are negative-control candidates when no")
    add("  published fix image exists; PASS still requires the patched container to not report")
    add("  the CVE, and the per-CVE note is recorded in results.json.")
    add("- Legacy (pre-Keycloak-17) images are amd64-only and run emulated on this arm64 host;")
    add("  startup takes longer, hence the extended readiness timeout.")
    add("- The corpus is validated against the registry snapshot pinned in the playbooks; a")
    add("  corpus regeneration invalidates per-pair fingerprints and affected pairs are")
    add("  re-run automatically on the next resume.")
    add("")
    return "\n".join(lines) + "\n"


def render_and_write_report(state: dict[str, Any]) -> None:
    run_info = state.get("run") or ((state.get("runs") or [{}])[-1])
    REPORT_PATH.write_text(render_report(state, run_info), encoding="utf-8")


# --------------------------------------------------------------------------------------
# Plan output
# --------------------------------------------------------------------------------------

def print_plan(corpus: dict[str, Any], args: argparse.Namespace) -> None:
    local = set(corpus["local_images_at_load"])
    filters = _parse_pairs_filter(args.pairs)
    selected = [pair for pair in corpus["pairs"] if pair_filter_matches(pair, filters)]
    payload = {
        "playbooks_total": corpus["playbooks_total"],
        "reproducible": corpus["reproducible"],
        "non_reproducible": len(corpus["non_reproducible"]),
        "unique_image_pairs": corpus["unique_image_pairs"],
        "lab_groups": corpus["lab_groups"],
        "unique_images": len(corpus["unique_images"]),
        "local_images": sorted(local),
        "pair_plan": [{
            "order": pair.order, "pair_id": pair.pair_id,
            "vulnerable_image": pair.vuln_image, "patched_image": pair.patched_image,
            "cve_count": len(pair.cves), "legacy_emulated": pair.legacy,
            "image_present": {pair.vuln_image: pair.vuln_image in local,
                              pair.patched_image: pair.patched_image in local},
            "cve_list": pair.cve_names} for pair in selected]}
    if args.json:
        print(json.dumps(payload, indent=2))
        return
    print("corpus: {} playbooks | {} reproducible | {} non-reproducible | {} unique image pairs | "
          "{} unique images | {} local".format(
              payload["playbooks_total"], payload["reproducible"], payload["non_reproducible"],
              payload["unique_image_pairs"], payload["unique_images"], len(local)))
    print()
    print("{:>4}  {:<24} {:>4}  {:<46} {:<46} {}".format(
        "ord", "pair", "cves", "vulnerable image", "patched image", "missing pulls"))
    total_cves = 0
    missing_total = 0
    for item in payload["pair_plan"]:
        missing = [ref for ref, present in item["image_present"].items() if not present]
        missing_total += len(missing)
        total_cves += item["cve_count"]
        print("{:>4}  {:<24} {:>4}  {:<46} {:<46} {}".format(
            item["order"], item["pair_id"], item["cve_count"], item["vulnerable_image"],
            item["patched_image"], ",".join(missing) if missing else "-"))
    print()
    print("selected {} pairs covering {} CVEs; {} images must be pulled".format(
        len(selected), total_cves, missing_total))


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic live-lab validation harness for reproducible keyclohack playbooks.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--workers", type=int, default=3, help="concurrent lab (image-pair) workers")
    parser.add_argument("--scan-workers", type=int, default=6,
                        help="concurrent scanner processes inside one lab")
    parser.add_argument("--pull-workers", type=int, default=2, help="concurrent docker pulls")
    parser.add_argument("--max-seconds", type=int, default=3000,
                        help="wall-clock budget for claiming new pairs (in-flight pairs finish)")
    parser.add_argument("--max-pairs", type=int, default=0,
                        help="maximum pairs to claim in this invocation (0 = no limit)")
    parser.add_argument("--pairs", default=None,
                        help="comma-separated pair ids / image tags / CVE ids to restrict the run")
    parser.add_argument("--disk-min-free-gb", type=float, default=2.5,
                        help="free-disk floor that must remain after an image pull")
    parser.add_argument("--image-estimate-gb", type=float, default=0.9,
                        help="conservative disk estimate per Keycloak image pull")
    parser.add_argument("--disk-wait-seconds", type=int, default=180,
                        help="max wait for other labs to free disk before blocking a pull")
    parser.add_argument("--prune-build-cache", dest="prune_build_cache", action="store_true",
                        default=True, help="allow one docker builder cache prune if disk is short")
    parser.add_argument("--no-prune-build-cache", dest="prune_build_cache", action="store_false")
    parser.add_argument("--modern-timeout", type=int, default=180,
                        help="readiness timeout (s) for Keycloak 17+ images")
    parser.add_argument("--legacy-timeout", type=int, default=300,
                        help="readiness timeout (s) for emulated pre-17 WildFly images")
    parser.add_argument("--compose-up-timeout", type=int, default=240,
                        help="docker compose up timeout (s)")
    parser.add_argument("--scan-timeout", type=int, default=90,
                        help="timeout per scanner invocation (s)")
    parser.add_argument("--pull-timeout", type=int, default=900,
                        help="timeout per docker pull (s)")
    parser.add_argument("--resume", dest="resume", action="store_true", default=True,
                        help="reuse terminal pair results from an existing results.json")
    parser.add_argument("--no-resume", dest="resume", action="store_false",
                        help="ignore an existing results.json and re-run every pair")
    parser.add_argument("--retry-blocked", action="store_true",
                        help="re-attempt BLOCKED/PARTIAL pairs from the previous run")
    parser.add_argument("--keep-images", action="store_true",
                        help="keep harness-pulled images instead of cleaning them up")
    parser.add_argument("--plan", action="store_true",
                        help="enumerate the corpus and planned pairs; no Docker changes")
    parser.add_argument("--report-only", action="store_true",
                        help="rebuild README.md from the existing results.json")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUT_DIR),
                        help="output directory inside the task write scope")
    parser.add_argument("--json", action="store_true", help="machine-readable output for --plan")
    return parser


def configure_paths(output_dir: str) -> None:
    global OUT_DIR, WORK_DIR, PAIRS_DIR, RESULTS_PATH, REPORT_PATH, LOG_PATH
    OUT_DIR = Path(output_dir).resolve()
    WORK_DIR = OUT_DIR / "work"
    PAIRS_DIR = OUT_DIR / "pairs"
    RESULTS_PATH = OUT_DIR / "results.json"
    REPORT_PATH = OUT_DIR / "README.md"
    LOG_PATH = OUT_DIR / "run.log"


def preflight() -> list[str]:
    problems = []
    if not SCANNER_BIN.is_file():
        problems.append("scanner binary missing: {} (run make build)".format(SCANNER_BIN))
    elif not os.access(SCANNER_BIN, os.X_OK):
        problems.append("scanner binary is not executable: {}".format(SCANNER_BIN))
    if docker_server_version() is None:
        problems.append("docker daemon is not reachable")
    if compose_version() is None:
        problems.append("docker compose plugin is not available")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_paths(args.output_dir)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    PAIRS_DIR.mkdir(parents=True, exist_ok=True)
    LOG.configure(LOG_PATH)
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:6]
    LOG.info("keyclohack full live-lab validation harness ({}), run {}", TASK_ID, run_id)

    if args.report_only:
        if not RESULTS_PATH.is_file():
            LOG.error("no {} to report from; run the harness first", RESULTS_PATH)
            return 2
        try:
            state = load_json(RESULTS_PATH)
        except (OSError, json.JSONDecodeError) as exc:
            LOG.error("cannot read {}: {}", RESULTS_PATH, exc)
            return 2
        state.setdefault("run", (state.get("runs") or [{}])[-1])
        render_and_write_report(state)
        LOG.info("report written: {}", REPORT_PATH)
        return 0

    problems = preflight()
    if problems:
        for problem in problems:
            LOG.error("preflight: {}", problem)
        return 2
    corpus = load_corpus()
    LOG.info("loaded corpus: {} playbooks total, {} reproducible CVEs, {} unique image pairs, "
             "{} unique images", corpus["playbooks_total"], corpus["reproducible"],
             corpus["unique_image_pairs"], len(corpus["unique_images"]))
    if args.plan:
        print_plan(corpus, args)
        return 0

    previous = None
    if args.resume and RESULTS_PATH.is_file():
        try:
            previous = load_json(RESULTS_PATH)
        except (OSError, json.JSONDecodeError):
            previous = None
    prior_harvested = (previous or {}).get("harvested_images") or {}
    disk = DiskGuard(args)
    images = ImageManager(disk, prior_harvested, args)
    ports = PortAllocator()
    orchestrator = Orchestrator(args, corpus, disk, images, ports, run_id)

    def _signal_handler(signum: int, _frame: Any) -> None:
        LOG.warn("received signal {}; finishing in-flight pairs then writing results", signum)
        orchestrator._stop.set()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    try:
        return orchestrator.run()
    finally:
        LOG.info("final disk: {}", json.dumps(disk_snapshot(), sort_keys=True))
        LOG.close()


if __name__ == "__main__":
    raise SystemExit(main())
