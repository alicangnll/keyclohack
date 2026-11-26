#!/usr/bin/env python3
"""Check the embedded Keycloak advisory database against upstream advisories.

The script compares two public, unauthenticated upstream sources with the
repository's advisory data:

* published security advisories of the keycloak/keycloak GitHub repository
  (CVE discovery, severity, publication date and advisory links);
* OSV.dev package records for the Keycloak Maven components (authoritative
  introduced/fixed version ranges; OSV ingests GHSA and CVE data).

It reports upstream CVEs that are missing from internal/cvedb/cves.json +
internal/cvedb/extras.json, and version-range drift where the embedded database
does not cover an affected interval that upstream still reports. The checker is
read-only: it never modifies the database, the matrix or Go code.

Exit codes:
  0  no drift (also the report-only default without --check)
  1  --check mode and drift was found
  2  inconclusive: no upstream source could be refreshed and no usable cache,
     or an operational failure (unreadable repository file, unwritable report)

Usage:
  python3 scripts/check-advisory-freshness.py             # human report
  python3 scripts/check-advisory-freshness.py --check     # fail on drift (CI)
  python3 scripts/check-advisory-freshness.py --json      # machine-readable
  python3 scripts/check-advisory-freshness.py --offline   # fixture self-test
  python3 scripts/check-advisory-freshness.py --check \
      --json-out report.json --markdown-out report.md

Upstream content is treated strictly as data: only a fixed set of JSON fields is
extracted, values are length-capped, URLs are allowlisted and Markdown output is
escaped. Nothing from the network is executed, evaluated or passed to a shell.
"""
from __future__ import annotations

import argparse
import datetime as _datetime
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SCHEMA_VERSION = 1
SENTINEL_FIXED_VERSION = "9999.0.0"

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
DB_RELATIVE_FILES = ("internal/cvedb/cves.json", "internal/cvedb/extras.json")
MATRIX_RELATIVE_FILE = "reports/cve-matrix.json"

GITHUB_ADVISORIES_URL = "https://api.github.com/repos/keycloak/keycloak/security-advisories"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
GITHUB_API_VERSION = "2022-11-28"
USER_AGENT = "keyclohack-advisory-freshness/1.0"
GITHUB_PER_PAGE = 100
GITHUB_MAX_PAGES = 20
OSV_MAX_PAGES = 20
OSV_REQUEST_DELAY = 0.05
CACHE_DIR_NAME = "keyclohack-advisory-freshness"
CACHE_FILE_NAME = "upstream-snapshot.json"
DEFAULT_CACHE_MAX_AGE_HOURS = 168.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_HTTP_DELAY = 10.0
MAX_TEXT_LENGTH = 300

# Keep in sync with BASE_COMPONENTS in scripts/update-cve-db.py. The union of
# these and the components referenced by the embedded database is queried.
KEYCLOAK_COMPONENTS = (
    "org.keycloak:keycloak-core",
    "org.keycloak:keycloak-services",
    "org.keycloak:keycloak-quarkus-server",
    "org.keycloak:keycloak-quarkus-dist",
    "org.keycloak:keycloak-saml-core",
    "org.keycloak:keycloak-model-storage-service",
    "org.keycloak:keycloak-model-storage-services",
    "org.keycloak:keycloak-ldap-federation",
    "org.keycloak:keycloak-account-ui",
    "org.keycloak:keycloak-admin-ui",
    "org.keycloak:keycloak-server-spi",
    "org.keycloak:keycloak-server-spi-private",
    "org.keycloak:keycloak-authorization-services",
    "org.keycloak:keycloak-crypto-default",
    "org.keycloak:keycloak-js",
)

# Deliberate range overrides that scripts/update-cve-db.py applies after the
# upstream merge (keep in sync with CURATED_RANGES in that script). The checker
# compares against these instead of the raw upstream ranges so a known upstream
# typo or partial OSV interval does not fail the weekly workflow forever, while
# a stale database that no longer matches the curated value is still drift.
CURATED_RANGES = {
    "CVE-2021-20323": ["< 18.0.0"],
    "CVE-2026-16443": ["< 26.4.14", "< 26.6.5", "< 26.7.1"],
    "CVE-2025-14778": [">= 26.0.0, < 26.2.13", ">= 26.3.0, < 26.4.9", ">= 26.5.0, < 26.5.3"],
}

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
GHSA_RE = re.compile(r"^GHSA(-[0-9a-z]{4}){3}$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")
COMPONENT_RE = re.compile(r"^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
VERSION_VALUE_RE = re.compile(r"^\d+(?:\.\d+){0,3}(?:[-._a-zA-Z0-9+*]*)?$")
NUMERIC_VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$")
VERSION_ATOM_RE = re.compile(r"(>=|<=|>|<|=)?\s*(\d+(?:\.\d+){0,3})")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
URL_HOSTS = {"github.com", "www.github.com"}

SEVERITY_ALIASES = {"moderate": "medium", "important": "high"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical", "unknown"}


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_text(value: object, limit: int = MAX_TEXT_LENGTH) -> str:
    """Collapse untrusted text to one printable, length-capped line."""
    if not isinstance(value, str):
        return ""
    text = CONTROL_RE.sub(" ", value)
    text = " ".join(text.split())
    if limit > 3 and len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def _clean_identifier(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return text if IDENTIFIER_RE.fullmatch(text) else ""


def _safe_url(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or len(text) > 500:
        return ""
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return ""
    if parsed.scheme != "https" or parsed.hostname not in URL_HOSTS:
        return ""
    return text


def _normalize_severity(value: object) -> str:
    text = _clean_text(value, 20).lower()
    text = SEVERITY_ALIASES.get(text, text)
    return text if text in ALLOWED_SEVERITIES else ""


def _valid_timestamp(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return text if TIMESTAMP_RE.fullmatch(text) else ""


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _warning(code: str, message: str, cve: str = "") -> dict:
    return {"code": code, "message": _clean_text(message, 400), "cve": cve}


def _dedupe_warnings(warnings: list[dict]) -> list[dict]:
    unique: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for item in warnings:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("code") or ""), str(item.get("cve") or ""), str(item.get("message") or ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append({"code": key[0], "message": key[2], "cve": key[1]})
    unique.sort(key=lambda item: (item["code"], item["cve"], item["message"]))
    return unique


# ---------------------------------------------------------------------------
# version range handling
# ---------------------------------------------------------------------------


def _version_key(numeric: str) -> tuple[int, int, int, int] | None:
    match = NUMERIC_VERSION_RE.fullmatch(numeric.strip())
    if not match:
        return None
    parts = [int(part) if part is not None else 0 for part in match.groups()]
    return (parts[0], parts[1], parts[2], parts[3])


def _format_version(key: tuple[int, int, int, int]) -> str:
    major, minor, patch, build = key
    text = "%d.%d.%d" % (major, minor, patch)
    if build:
        text += ".%d" % build
    return text


def _strip_component_prefix(expression: str) -> str:
    """Mirror cvedb.stripComponentPrefix: drop a Maven package prefix."""
    text = expression.strip()
    index = -1
    for char in "<>=":
        found = text.find(char)
        if found >= 0 and (index < 0 or found < index):
            index = found
    if index > 0:
        text = text[index:]
    return text


def _parse_range_intervals(expression: object) -> list[tuple]:
    """Parse one advisory range expression into OR'd intervals of AND'd bounds.

    The grouping mirrors internal/cvedb.ParseRange: a second lower or upper
    bound flushes the current interval, so "< 22.0.10, < 24.0.3" is two
    intervals (both "from the beginning of time" upper bounds).
    """
    if not isinstance(expression, str):
        return []
    cleaned = _strip_component_prefix(expression)
    atoms = VERSION_ATOM_RE.findall(cleaned)
    intervals: list[tuple] = []
    current: list[tuple[str, tuple[int, int, int, int]]] = []
    has_lower = False
    has_upper = False

    def flush() -> None:
        nonlocal current, has_lower, has_upper
        if current:
            intervals.append(tuple(sorted(current)))
        current = []
        has_lower = False
        has_upper = False

    for raw_operator, raw_version in atoms:
        key = _version_key(raw_version)
        if key is None:
            continue
        operator = raw_operator or "="
        if operator == "=":
            flush()
            current.append(("=", key))
            flush()
            continue
        lower = operator in (">", ">=")
        upper = operator in ("<", "<=")
        if lower and (has_lower or has_upper):
            flush()
        if upper and has_upper:
            flush()
        current.append((operator, key))
        if lower:
            has_lower = True
        elif upper:
            has_upper = True
    flush()
    return intervals


def _interval_bounds(interval: tuple) -> tuple:
    lower_operator = None
    lower = None
    upper_operator = None
    upper = None
    for operator, key in interval:
        if operator == "=":
            return (None, key, None, key, True)
        if operator in (">", ">="):
            lower_operator, lower = operator, key
        elif operator in ("<", "<="):
            upper_operator, upper = operator, key
    return (lower_operator, lower, upper_operator, upper, False)


def _interval_contains_version(interval: tuple, key: tuple[int, int, int, int]) -> bool:
    lower_operator, lower, upper_operator, upper, is_point = _interval_bounds(interval)
    if is_point:
        return key == lower
    if lower is not None:
        if key < lower:
            return False
        if key == lower and lower_operator == ">":
            return False
    if upper is not None:
        if key > upper:
            return False
        if key == upper and upper_operator == "<":
            return False
    return True


def _interval_covers(candidate: tuple, target: tuple) -> bool:
    """Return True when every version in target is also in candidate."""
    candidate_lower_op, candidate_lower, candidate_upper_op, candidate_upper, candidate_point = _interval_bounds(candidate)
    target_lower_op, target_lower, target_upper_op, target_upper, target_point = _interval_bounds(target)
    if target_point:
        return _interval_contains_version(candidate, target_lower)
    if candidate_point:
        return False
    if target_lower is None:
        if candidate_lower is not None:
            return False
    elif candidate_lower is not None:
        if candidate_lower > target_lower:
            return False
        if candidate_lower == target_lower and target_lower_op == ">=" and candidate_lower_op == ">":
            return False
    if target_upper is None:
        if candidate_upper is not None:
            return False
    elif candidate_upper is not None:
        if candidate_upper < target_upper:
            return False
        if candidate_upper == target_upper and target_upper_op == "<=" and candidate_upper_op == "<":
            return False
    return True


def _union_intervals(expressions: list[str]) -> list[tuple]:
    intervals: list[tuple] = []
    for expression in expressions:
        intervals.extend(_parse_range_intervals(expression))
    return sorted(set(intervals))


def _format_interval(interval: tuple) -> str:
    lower_operator, lower, upper_operator, upper, is_point = _interval_bounds(interval)
    if is_point:
        return "= " + _format_version(lower)
    parts: list[str] = []
    if lower is not None:
        parts.append("%s %s" % (lower_operator, _format_version(lower)))
    if upper is not None:
        parts.append("%s %s" % (upper_operator, _format_version(upper)))
    return ", ".join(parts)


def _format_intervals(intervals: list[tuple]) -> str:
    return "; ".join(_format_interval(interval) for interval in intervals)


def _expression_has_sentinel(expression: str) -> bool:
    for interval in _parse_range_intervals(expression):
        _, _, _, upper, _ = _interval_bounds(interval)
        if upper == (9999, 0, 0, 0):
            return True
    return False


# ---------------------------------------------------------------------------
# upstream record transforms (mirror scripts/update-cve-db.py)
# ---------------------------------------------------------------------------


def _build_range(lower: str | None, upper: str | None, exclusive: bool) -> str:
    parts: list[str] = []
    if lower:
        parts.append(">= " + lower)
    if upper:
        parts.append(("< " if exclusive else "<= ") + upper)
    return ", ".join(parts)


def _events_to_range_exprs(events: list) -> list[str]:
    """Translate OSV introduced/fixed/last_affected events into range strings.

    Mirrors events_to_ranges() in scripts/update-cve-db.py so comparison uses
    the same representation the generator writes into cves.json.
    """
    ranges: list[str] = []
    lower: str | None = None
    for event in events:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            version = _clean_text(event.get("introduced"), 80)
            if version and not VERSION_VALUE_RE.fullmatch(version):
                continue
            lower = "" if version in ("", "0") else version
            continue
        if "fixed" in event:
            fixed = _clean_text(event.get("fixed"), 80)
            if fixed and VERSION_VALUE_RE.fullmatch(fixed):
                ranges.append(_build_range(lower, fixed, exclusive=True))
            lower = None
            continue
        if "last_affected" in event:
            last = _clean_text(event.get("last_affected"), 80)
            if last and VERSION_VALUE_RE.fullmatch(last):
                ranges.append(_build_range(lower, last, exclusive=False))
            lower = None
    if lower is not None:
        if lower:
            ranges.append(">= " + lower)
        else:
            ranges.append("< " + SENTINEL_FIXED_VERSION)
    return ranges


def _release_line_start(version: str) -> str:
    pieces = version.split(".")
    if len(pieces) >= 2:
        return pieces[0] + "." + pieces[1] + ".0"
    return version


def _expand_all_repo_ranges(raw_ranges: list[str]) -> list[str]:
    """Mirror expand_all_repo_ranges() in scripts/update-cve-db.py."""
    expanded: list[str] = []
    for raw in raw_ranges:
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if not parts:
            continue
        if any(part.startswith(">") for part in parts):
            expanded.append(", ".join(parts))
            continue
        first = True
        for part in parts:
            if not part.startswith("<"):
                expanded.append(part)
                continue
            version = part.lstrip("<").strip()
            if not VERSION_VALUE_RE.fullmatch(version):
                continue
            if first:
                expanded.append("< " + version)
                first = False
                continue
            expanded.append(">= " + _release_line_start(version) + ", " + part)
    return _dedupe(expanded)


def _expand_repo_ranges(raw_ranges: list[str]) -> list[str]:
    """Mirror expand_repo_ranges() in scripts/update-cve-db.py.

    Used for open-ended OSV ranges: only the first upper bound of each GitHub
    advisory range is a safe fallback because the later branches normally have
    lower bounds the advisory omits.
    """
    expanded: list[str] = []
    for raw in raw_ranges:
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if not parts:
            continue
        if any(part.startswith(">") for part in parts):
            expanded.append(", ".join(parts))
            continue
        for part in parts:
            if part.startswith("<"):
                version = part.lstrip("<").strip()
                if VERSION_VALUE_RE.fullmatch(version):
                    expanded.append(part)
                break
    return _dedupe(expanded)


# ---------------------------------------------------------------------------
# HTTP with timeout, retry and rate-limit awareness
# ---------------------------------------------------------------------------


class FetchError(Exception):
    def __init__(self, message: str, retryable: bool = False, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after


def _host_of(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or url
    except ValueError:
        return url


def _header_value(headers: object, name: str) -> str:
    if headers is None:
        return ""
    try:
        value = headers.get(name)
    except AttributeError:
        return ""
    return value if isinstance(value, str) else ""


def _is_rate_limited(headers: object) -> bool:
    return _header_value(headers, "X-RateLimit-Remaining").strip() == "0"


def _rate_limit_delay(headers: object) -> float | None:
    retry_after = _header_value(headers, "Retry-After").strip()
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            return None
    reset = _header_value(headers, "X-RateLimit-Reset").strip()
    if reset:
        try:
            return max(0.0, float(reset) - time.time())
        except ValueError:
            return None
    return None


class HttpClient:
    def __init__(self, timeout: float = 20.0, retries: int = 2, verbose: bool = False) -> None:
        self.timeout = max(1.0, timeout)
        self.retries = max(0, retries)
        self.verbose = verbose

    def _log(self, message: str) -> None:
        if self.verbose:
            print("[freshness] " + message, file=sys.stderr)

    def get_json(self, url: str, headers: dict[str, str] | None = None) -> object:
        return self._json_request("GET", url, None, headers)

    def post_json(self, url: str, payload: object, headers: dict[str, str] | None = None) -> object:
        return self._json_request("POST", url, payload, headers)

    def _json_request(self, method: str, url: str, payload: object, headers: dict[str, str] | None) -> object:
        last_error: FetchError | None = None
        for attempt in range(self.retries + 1):
            try:
                return self._request_once(method, url, payload, headers)
            except FetchError as error:
                last_error = error
                if not error.retryable or attempt >= self.retries:
                    raise
                if error.retry_after is not None:
                    delay = min(max(error.retry_after, 0.5), MAX_HTTP_DELAY)
                else:
                    delay = min(2.0 ** attempt, 8.0)
                self._log("retrying %s in %.1fs after: %s" % (_host_of(url), delay, error))
                time.sleep(delay)
        raise last_error or FetchError("request failed")

    def _request_once(self, method: str, url: str, payload: object, headers: dict[str, str] | None) -> object:
        request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if headers:
            request_headers.update(headers)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        host = _host_of(url)
        try:
            request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        except ValueError as error:
            raise FetchError("invalid URL for %s: %s" % (host, _clean_text(str(error), 160)))
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            retry_after = _rate_limit_delay(error.headers)
            rate_limited = error.code in (403, 429) and (_is_rate_limited(error.headers) or retry_after is not None)
            message = "HTTP %d from %s" % (error.code, host)
            try:
                error.close()
            except Exception:
                pass
            if rate_limited:
                if retry_after is not None and retry_after <= MAX_HTTP_DELAY:
                    raise FetchError(message + " (rate limited)", retryable=True, retry_after=retry_after)
                reset = ""
                if retry_after is not None:
                    reset = " (retry after about %d minutes)" % max(1, int(retry_after / 60))
                raise FetchError(message + " (rate limited; unauthenticated GitHub API limit)" + reset)
            if 500 <= error.code <= 599:
                raise FetchError(message, retryable=True)
            raise FetchError(message)
        except urllib.error.URLError as error:
            reason = error.reason
            if isinstance(reason, ssl.SSLError):
                raise FetchError("TLS failure for %s: %s" % (host, _clean_text(str(reason), 160)))
            raise FetchError("network failure for %s: %s" % (host, _clean_text(str(reason), 160)), retryable=True)
        except ssl.SSLError as error:
            raise FetchError("TLS failure for %s: %s" % (host, _clean_text(str(error), 160)))
        except (socket.timeout, TimeoutError):
            raise FetchError("timeout after %.0fs for %s" % (self.timeout, host), retryable=True)
        except OSError as error:
            raise FetchError("network failure for %s: %s" % (host, _clean_text(str(error), 160)), retryable=True)
        except ValueError as error:
            raise FetchError("invalid URL for %s: %s" % (host, _clean_text(str(error), 160)))
        if len(raw) > MAX_RESPONSE_BYTES:
            raise FetchError("response too large from %s" % host)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise FetchError("invalid JSON response from %s" % host, retryable=True)


# ---------------------------------------------------------------------------
# upstream parsing
# ---------------------------------------------------------------------------


def _parse_github_advisory(raw: object, ignored: list[dict]) -> dict | None:
    if not isinstance(raw, dict):
        ignored.append({"source": "github", "id": "", "reason": "advisory payload was not an object"})
        return None
    advisory_id = _clean_identifier(raw.get("ghsa_id"))
    cve = _clean_text(raw.get("cve_id"), 40).upper()
    if not CVE_RE.fullmatch(cve):
        ignored.append(
            {
                "source": "github",
                "id": advisory_id,
                "reason": "advisory has no parseable CVE id",
                "packages": [],
            }
        )
        return None
    ranges: list[str] = []
    packages: list[str] = []
    vulnerabilities = raw.get("vulnerabilities")
    if isinstance(vulnerabilities, list):
        for vulnerability in vulnerabilities[:50]:
            if not isinstance(vulnerability, dict):
                continue
            raw_range = _clean_text(vulnerability.get("vulnerable_version_range"), 200)
            if raw_range and VERSION_ATOM_RE.search(raw_range):
                ranges.append(raw_range)
            package = vulnerability.get("package")
            if isinstance(package, dict):
                name = _clean_text(package.get("name"), 120)
                if COMPONENT_RE.fullmatch(name) and name.lower().startswith("org.keycloak:"):
                    packages.append(name)
    return {
        "cve": cve,
        "ghsa": advisory_id if GHSA_RE.fullmatch(advisory_id) else "",
        "severity": _normalize_severity(raw.get("severity")),
        "published": _valid_timestamp(raw.get("published_at")),
        "summary": _clean_text(raw.get("summary"), 240),
        "url": _safe_url(raw.get("html_url")),
        "ranges": _dedupe(ranges),
        "packages": _dedupe(packages),
    }


def _parse_osv_record(raw: object, ignored: list[dict]) -> dict | None:
    if not isinstance(raw, dict):
        ignored.append({"source": "osv", "id": "", "reason": "OSV record was not an object"})
        return None
    record_id = _clean_identifier(raw.get("id"))
    if not record_id:
        ignored.append({"source": "osv", "id": "", "reason": "OSV record had no usable id"})
        return None
    cves: list[str] = []
    aliases = raw.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases[:20]:
            text = _clean_text(alias, 40).upper()
            if CVE_RE.fullmatch(text) and text not in cves:
                cves.append(text)
    ranges: list[str] = []
    packages: list[str] = []
    affected_items = raw.get("affected")
    if isinstance(affected_items, list):
        for affected in affected_items[:50]:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package")
            if isinstance(package, dict):
                name = _clean_text(package.get("name"), 120)
                if COMPONENT_RE.fullmatch(name) and name.lower().startswith("org.keycloak:"):
                    packages.append(name)
            affected_ranges = affected.get("ranges")
            if not isinstance(affected_ranges, list):
                continue
            for entry in affected_ranges[:20]:
                if not isinstance(entry, dict):
                    continue
                if entry.get("type") not in (None, "ECOSYSTEM", "SEMVER"):
                    continue
                events = entry.get("events")
                if isinstance(events, list):
                    ranges.extend(_events_to_range_exprs(events[:50]))
    if not cves:
        ignored.append(
            {
                "source": "osv",
                "id": record_id,
                "reason": "OSV advisory has no CVE alias",
                "packages": _dedupe(packages),
            }
        )
        return None
    return {
        "id": record_id,
        "cves": cves,
        "ranges": _dedupe(ranges),
        "packages": _dedupe(packages),
        "summary": _clean_text(raw.get("summary"), 240),
        "published": _valid_timestamp(raw.get("published")),
        "modified": _valid_timestamp(raw.get("modified")),
    }


def _api_endpoint(environment_name: str, default: str) -> str:
    override = os.environ.get(environment_name, "").strip()
    return override or default


def fetch_github_advisories(client: HttpClient, verbose: bool = False) -> tuple[list[dict], list[dict]]:
    endpoint = _api_endpoint("KEYCLOHACK_FRESHNESS_GITHUB_API", GITHUB_ADVISORIES_URL)
    advisories: list[dict] = []
    ignored: list[dict] = []
    seen: set[str] = set()
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
    # Optional local convenience: an exported GITHUB_TOKEN/GH_TOKEN raises the
    # unauthenticated GitHub API rate limit. The CI workflow intentionally does
    # not pass a token (no secrets are required).
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if token and re.fullmatch(r"[A-Za-z0-9_.-]{20,400}", token):
        headers["Authorization"] = "Bearer " + token
    page = 1
    while page <= GITHUB_MAX_PAGES:
        url = "%s?per_page=%d&page=%d" % (endpoint, GITHUB_PER_PAGE, page)
        batch = client.get_json(url, headers=headers)
        if not isinstance(batch, list):
            raise FetchError("GitHub advisories: unexpected payload (expected a JSON list)")
        for raw in batch:
            parsed = _parse_github_advisory(raw, ignored)
            if not parsed:
                continue
            if parsed["cve"] in seen:
                continue
            seen.add(parsed["cve"])
            advisories.append(parsed)
        if verbose:
            print("[freshness] github advisories page %d: %d entries" % (page, len(batch)), file=sys.stderr)
        if len(batch) < GITHUB_PER_PAGE:
            break
        page += 1
    else:
        raise FetchError("GitHub advisories: exceeded %d pages" % GITHUB_MAX_PAGES)
    if not advisories:
        raise FetchError("GitHub advisories: response contained no advisories with CVE ids")
    advisories.sort(key=lambda advisory: advisory["cve"])
    return advisories, ignored


def fetch_osv_component(client: HttpClient, component: str, verbose: bool = False) -> tuple[list[dict], list[dict]]:
    endpoint = _api_endpoint("KEYCLOHACK_FRESHNESS_OSV_API", OSV_QUERY_URL)
    records: dict[str, dict] = {}
    ignored: list[dict] = []
    page_token: str | None = None
    pages = 0
    while True:
        payload: dict[str, object] = {"package": {"name": component, "ecosystem": "Maven"}}
        if page_token:
            payload["page_token"] = page_token
        data = client.post_json(endpoint, payload)
        if not isinstance(data, dict):
            raise FetchError("OSV query for %s: unexpected payload (expected an object)" % component)
        vulns = data.get("vulns")
        if vulns is None:
            vulns = []
        if not isinstance(vulns, list):
            raise FetchError("OSV query for %s: unexpected vulns payload" % component)
        for raw in vulns:
            parsed = _parse_osv_record(raw, ignored)
            if not parsed:
                continue
            existing = records.get(parsed["id"])
            if existing is None:
                records[parsed["id"]] = parsed
            else:
                _merge_osv_records(existing, parsed)
        page_token = _clean_text(data.get("next_page_token"), 200) or None
        pages += 1
        if not page_token:
            break
        if pages >= OSV_MAX_PAGES:
            raise FetchError("OSV query for %s: exceeded %d pages" % (component, OSV_MAX_PAGES))
    if verbose:
        print("[freshness] osv %s: %d records" % (component, len(records)), file=sys.stderr)
    return sorted(records.values(), key=lambda record: record["id"]), ignored


# ---------------------------------------------------------------------------
# cache snapshot
# ---------------------------------------------------------------------------


def default_cache_path() -> Path:
    override = os.environ.get("KEYCLOHACK_FRESHNESS_CACHE", "").strip()
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME", "").strip()
    root = Path(base).expanduser() if base else Path.home() / ".cache"
    return root / CACHE_DIR_NAME / CACHE_FILE_NAME


def _sanitize_github_record(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    cve = _clean_text(raw.get("cve"), 40).upper()
    if not CVE_RE.fullmatch(cve):
        return None
    ranges: list[str] = []
    raw_ranges = raw.get("ranges")
    if isinstance(raw_ranges, list):
        for item in raw_ranges[:50]:
            text = _clean_text(item, 200)
            if text and VERSION_ATOM_RE.search(text):
                ranges.append(text)
    packages: list[str] = []
    raw_packages = raw.get("packages")
    if isinstance(raw_packages, list):
        for item in raw_packages[:100]:
            name = _clean_text(item, 120)
            if COMPONENT_RE.fullmatch(name) and name.lower().startswith("org.keycloak:"):
                packages.append(name)
    ghsa = _clean_text(raw.get("ghsa"), 40)
    return {
        "cve": cve,
        "ghsa": ghsa if GHSA_RE.fullmatch(ghsa) else "",
        "severity": _normalize_severity(raw.get("severity")),
        "published": _valid_timestamp(raw.get("published")),
        "summary": _clean_text(raw.get("summary"), 240),
        "url": _safe_url(raw.get("url")),
        "ranges": _dedupe(ranges),
        "packages": _dedupe(packages),
    }


def _sanitize_osv_record(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    record_id = _clean_identifier(raw.get("id"))
    if not record_id:
        return None
    cves: list[str] = []
    raw_cves = raw.get("cves")
    if isinstance(raw_cves, list):
        for item in raw_cves[:20]:
            text = _clean_text(item, 40).upper()
            if CVE_RE.fullmatch(text) and text not in cves:
                cves.append(text)
    ranges: list[str] = []
    raw_ranges = raw.get("ranges")
    if isinstance(raw_ranges, list):
        for item in raw_ranges[:50]:
            text = _clean_text(item, 200)
            if text and VERSION_ATOM_RE.search(text):
                ranges.append(text)
    packages: list[str] = []
    raw_packages = raw.get("packages")
    if isinstance(raw_packages, list):
        for item in raw_packages[:100]:
            name = _clean_text(item, 120)
            if COMPONENT_RE.fullmatch(name) and name.lower().startswith("org.keycloak:"):
                packages.append(name)
    return {
        "id": record_id,
        "cves": cves,
        "ranges": _dedupe(ranges),
        "packages": _dedupe(packages),
        "summary": _clean_text(raw.get("summary"), 240),
        "published": _valid_timestamp(raw.get("published")),
        "modified": _valid_timestamp(raw.get("modified")),
    }


def _sanitize_cached_github(raw: object) -> list[dict]:
    if not isinstance(raw, dict):
        return []
    entries = raw.get("advisories")
    if not isinstance(entries, list):
        return []
    records: list[dict] = []
    seen: set[str] = set()
    for entry in entries[: GITHUB_PER_PAGE * GITHUB_MAX_PAGES]:
        parsed = _sanitize_github_record(entry)
        if parsed and parsed["cve"] not in seen:
            seen.add(parsed["cve"])
            records.append(parsed)
    records.sort(key=lambda record: record["cve"])
    return records


def _sanitize_cached_osv_components(raw: object) -> dict[str, dict]:
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("components")
    if not isinstance(entries, dict):
        return {}
    result: dict[str, dict] = {}
    for component, value in list(entries.items())[:100]:
        name = _clean_text(component, 120)
        if not COMPONENT_RE.fullmatch(name) or not name.lower().startswith("org.keycloak:"):
            continue
        if not isinstance(value, dict):
            continue
        raw_records = value.get("records")
        records: dict[str, dict] = {}
        if isinstance(raw_records, list):
            for entry in raw_records[:500]:
                parsed = _sanitize_osv_record(entry)
                if parsed and parsed["id"] not in records:
                    records[parsed["id"]] = parsed
        result[name] = {
            "fetched_at": _valid_timestamp(value.get("fetched_at")),
            "records": sorted(records.values(), key=lambda record: record["id"]),
        }
    return result


def load_snapshot(path: Path | None, warnings: list[dict]) -> dict | None:
    if path is None:
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as error:
        warnings.append(_warning("cache_unreadable", "cannot read cache %s: %s" % (path, _clean_text(str(error), 160))))
        return None
    try:
        data = json.loads(text)
    except ValueError:
        warnings.append(_warning("cache_unreadable", "cache %s is not valid JSON" % path))
        return None
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        warnings.append(_warning("cache_unreadable", "cache %s has an unsupported schema" % path))
        return None
    return data


def save_snapshot(path: Path | None, github_section: dict | None, osv_section: dict | None, warnings: list[dict]) -> None:
    if path is None:
        return
    snapshot = {
        "schema_version": SCHEMA_VERSION,
        "fetched_at": _now_iso(),
        "github": github_section or {"fetched_at": "", "advisories": []},
        "osv": osv_section or {"fetched_at": "", "components": {}},
    }
    if not snapshot["github"].get("advisories") and not snapshot["osv"].get("components"):
        return
    temporary = path.with_name(path.name + ".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(json.dumps(snapshot, indent=1, sort_keys=False) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    except OSError as error:
        warnings.append(_warning("cache_unwritable", "cannot write cache %s: %s" % (path, _clean_text(str(error), 160))))
        try:
            temporary.unlink()
        except OSError:
            pass


def _cache_age_hours(value: object) -> float | None:
    text = _valid_timestamp(value)
    if not text:
        return None
    try:
        timestamp = _datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_datetime.timezone.utc)
    except ValueError:
        return None
    return max(0.0, (_datetime.datetime.now(_datetime.timezone.utc) - timestamp).total_seconds() / 3600.0)


# ---------------------------------------------------------------------------
# source resolution with cache fallback
# ---------------------------------------------------------------------------


def resolve_github(
    client: HttpClient,
    snapshot: dict | None,
    warnings: list[dict],
    verbose: bool = False,
    max_cache_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
) -> dict:
    try:
        advisories, ignored = fetch_github_advisories(client, verbose)
        fetched_at = _now_iso()
        return {
            "records": advisories,
            "ignored": ignored,
            "status": {"status": "fresh", "fetched_at": fetched_at, "records": len(advisories), "error": ""},
            "snapshot": {"fetched_at": fetched_at, "advisories": advisories},
        }
    except FetchError as error:
        message = _clean_text(str(error), 240)
    cached_github = snapshot.get("github") if isinstance(snapshot, dict) else None
    cached_records = _sanitize_cached_github(cached_github)
    cached_at = ""
    if isinstance(cached_github, dict):
        cached_at = _valid_timestamp(cached_github.get("fetched_at"))
    if cached_records:
        age = _cache_age_hours(cached_at)
        age_text = " from cached snapshot at %s" % (cached_at or "unknown time")
        if age is not None:
            age_text += " (%.1f hours old)" % age
        warnings.append(_warning("source_cached", "GitHub advisories unavailable (%s); using %d advisories%s" % (message, len(cached_records), age_text)))
        if age is not None and age > max_cache_age_hours:
            warnings.append(_warning("stale_cache", "GitHub advisory cache is %.1f hours old (limit %.0f)" % (age, max_cache_age_hours)))
        return {
            "records": cached_records,
            "ignored": [],
            "status": {"status": "cached", "fetched_at": cached_at, "records": len(cached_records), "error": message},
            "snapshot": {"fetched_at": cached_at, "advisories": cached_records},
        }
    warnings.append(_warning("source_unavailable", "GitHub advisories unavailable and no usable cache: %s" % message))
    return {
        "records": [],
        "ignored": [],
        "status": {"status": "unavailable", "fetched_at": "", "records": 0, "error": message},
        "snapshot": None,
    }


def resolve_osv(
    client: HttpClient,
    components: list[str],
    snapshot: dict | None,
    warnings: list[dict],
    verbose: bool = False,
    max_cache_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
) -> dict:
    cached_osv = snapshot.get("osv") if isinstance(snapshot, dict) else None
    cached_components = _sanitize_cached_osv_components(cached_osv)
    resolved_components: dict[str, dict] = {}
    ignored: list[dict] = []
    fresh_count = 0
    cached_count = 0
    failed: list[str] = []
    cached_notes: list[str] = []
    stale_notes: list[str] = []
    failed_notes: list[str] = []
    for component in components:
        try:
            records, component_ignored = fetch_osv_component(client, component, verbose)
            fetched_at = _now_iso()
            resolved_components[component] = {"fetched_at": fetched_at, "records": records, "fresh": True}
            ignored.extend(component_ignored)
            fresh_count += 1
        except FetchError as error:
            message = _clean_text(str(error), 240)
            cached = cached_components.get(component)
            if cached is not None:
                cached_at = _valid_timestamp(cached.get("fetched_at"))
                age = _cache_age_hours(cached_at)
                age_text = ""
                if age is not None:
                    age_text = " (%.1f hours old)" % age
                records = cached.get("records") or []
                resolved_components[component] = {"fetched_at": cached_at, "records": records, "fresh": False}
                cached_count += 1
                cached_notes.append("%s%s" % (component, age_text))
                if age is not None and age > max_cache_age_hours:
                    stale_notes.append("%s (%.1f hours)" % (component, age))
            else:
                failed.append(component)
                failed_notes.append("%s (%s)" % (component, message))
        if OSV_REQUEST_DELAY:
            time.sleep(OSV_REQUEST_DELAY)
    if cached_notes:
        warnings.append(_warning("source_cached", "OSV queries failed; using cached records for %d component(s): %s" % (len(cached_notes), ", ".join(cached_notes[:50]))))
    if stale_notes:
        warnings.append(_warning("stale_cache", "OSV cache is older than %.0f hours for: %s" % (max_cache_age_hours, ", ".join(stale_notes[:50]))))
    if failed_notes:
        warnings.append(_warning("source_partial", "OSV queries failed with no cached fallback for %d component(s): %s" % (len(failed_notes), "; ".join(failed_notes[:50]))))
    merged: dict[str, dict] = {}
    for data in resolved_components.values():
        for record in data.get("records") or []:
            existing = merged.get(record["id"])
            if existing is None:
                merged[record["id"]] = _copy_osv_record(record)
            else:
                _merge_osv_records(existing, record)
    records = sorted(merged.values(), key=lambda record: record["id"])
    if not records:
        message = "OSV: no records could be fetched"
        if failed:
            message += " (failed components: %s)" % ", ".join(failed[:5])
        warnings.append(_warning("source_unavailable", message))
        return {
            "records": [],
            "ignored": ignored,
            "status": {
                "status": "unavailable",
                "fetched_at": "",
                "records": 0,
                "cves": 0,
                "components": {"total": len(components), "fresh": fresh_count, "cached": cached_count, "failed": len(failed)},
                "error": message,
            },
            "snapshot": None,
        }
    cves = {cve for record in records for cve in record["cves"]}
    if cached_count and fresh_count == 0:
        fetched_at = ""
    else:
        fetched_at = _now_iso()
    status_name = "fresh" if cached_count == 0 and not failed else "degraded"
    return {
        "records": records,
        "ignored": ignored,
        "status": {
            "status": status_name,
            "fetched_at": fetched_at,
            "records": len(records),
            "cves": len(cves),
            "components": {"total": len(components), "fresh": fresh_count, "cached": cached_count, "failed": len(failed)},
            "error": "",
        },
        "snapshot": {
            "fetched_at": _now_iso(),
            "components": {
                component: {"fetched_at": data.get("fetched_at") or "", "records": data.get("records") or []}
                for component, data in sorted(resolved_components.items())
            },
        },
    }


def _copy_osv_record(record: dict) -> dict:
    return {
        "id": record["id"],
        "cves": list(record.get("cves") or []),
        "ranges": list(record.get("ranges") or []),
        "packages": list(record.get("packages") or []),
        "summary": record.get("summary") or "",
        "published": record.get("published") or "",
        "modified": record.get("modified") or "",
    }


def _merge_osv_records(target: dict, source: dict) -> None:
    target["cves"] = _dedupe(list(target.get("cves") or []) + list(source.get("cves") or []))
    target["ranges"] = _dedupe(list(target.get("ranges") or []) + list(source.get("ranges") or []))
    target["packages"] = _dedupe(list(target.get("packages") or []) + list(source.get("packages") or []))
    for field in ("summary", "published", "modified"):
        if not target.get(field):
            target[field] = source.get(field) or ""


# ---------------------------------------------------------------------------
# repository loading
# ---------------------------------------------------------------------------


class RepoError(Exception):
    pass


def _read_json_file(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise RepoError("cannot read %s: %s" % (path, _clean_text(str(error), 160)))
    except ValueError as error:
        raise RepoError("%s: invalid JSON: %s" % (path, _clean_text(str(error), 160)))


def load_repo(root: Path) -> dict:
    if not root.is_dir():
        raise RepoError("repository root not found: %s" % root)
    db: dict[str, dict] = {}
    db_count = 0
    warnings: list[dict] = []
    for relative in DB_RELATIVE_FILES:
        path = root / relative
        rows = _read_json_file(path)
        if not isinstance(rows, list):
            raise RepoError("%s: expected a JSON list of advisories" % path)
        for index, row in enumerate(rows):
            db_count += 1
            if not isinstance(row, dict):
                warnings.append(_warning("db_invalid_row", "%s[%d]: skipped non-object row" % (relative, index)))
                continue
            cve = _clean_text(row.get("cve"), 40).upper()
            if not CVE_RE.fullmatch(cve):
                warnings.append(_warning("db_invalid_row", "%s[%d]: skipped invalid CVE id" % (relative, index)))
                continue
            entry = db.setdefault(cve, {"cve": cve, "ranges": [], "ghsa": "", "files": [], "components": []})
            if relative not in entry["files"]:
                entry["files"].append(relative)
            ranges = row.get("ranges")
            if isinstance(ranges, list):
                for raw_range in ranges:
                    text = _clean_text(raw_range, 200)
                    if text and VERSION_ATOM_RE.search(text):
                        entry["ranges"].append(text)
            ghsa = _clean_text(row.get("ghsa"), 40)
            if not entry["ghsa"] and GHSA_RE.fullmatch(ghsa):
                entry["ghsa"] = ghsa
            components = row.get("components")
            if isinstance(components, list):
                for raw_component in components:
                    name = _clean_text(raw_component, 120)
                    if COMPONENT_RE.fullmatch(name) and name.lower().startswith("org.keycloak:"):
                        entry["components"].append(name)
    for entry in db.values():
        entry["ranges"] = _dedupe(entry["ranges"])
        entry["components"] = _dedupe(entry["components"])

    matrix_path = root / MATRIX_RELATIVE_FILE
    matrix_data = _read_json_file(matrix_path)
    if not isinstance(matrix_data, dict) or not isinstance(matrix_data.get("rows"), list):
        raise RepoError("%s: expected an object with a rows list" % matrix_path)
    matrix_rows = matrix_data["rows"]
    matrix: dict[str, dict] = {}
    for index, row in enumerate(matrix_rows):
        if not isinstance(row, dict):
            warnings.append(_warning("matrix_invalid_row", "matrix[%d]: skipped non-object row" % index))
            continue
        cve = _clean_text(row.get("cve"), 40).upper()
        if not CVE_RE.fullmatch(cve):
            warnings.append(_warning("matrix_invalid_row", "matrix[%d]: skipped invalid CVE id" % index))
            continue
        ranges: list[str] = []
        raw_ranges = row.get("ranges")
        if isinstance(raw_ranges, list):
            for raw_range in raw_ranges:
                text = _clean_text(raw_range, 200)
                if text and VERSION_ATOM_RE.search(text):
                    ranges.append(text)
        matrix.setdefault(cve, {"cve": cve, "ranges": _dedupe(ranges)})
    return {
        "root": str(root),
        "db_files": list(DB_RELATIVE_FILES),
        "matrix_file": MATRIX_RELATIVE_FILE,
        "db": db,
        "matrix": matrix,
        "db_count": db_count,
        "db_advisories": len(db),
        "matrix_count": len(matrix_rows),
        "warnings": warnings,
    }


def upstream_components(repo: dict) -> list[str]:
    components = set(KEYCLOAK_COMPONENTS)
    for entry in repo["db"].values():
        components.update(entry.get("components") or [])
    return sorted(components)


# ---------------------------------------------------------------------------
# drift report
# ---------------------------------------------------------------------------


def _new_cve_entry(cve: str, sources: list[str], aliases: list[str], in_matrix: bool) -> dict:
    return {
        "cve": cve,
        "aliases": sorted(set([cve] + list(aliases))),
        "sources": sorted(set(sources)),
        "ghsa": "",
        "severity": "",
        "published": "",
        "summary": "",
        "url": "",
        "ranges": [],
        "packages": [],
        "advisory_ids": [],
        "in_db": False,
        "in_matrix": in_matrix,
    }


def _apply_advisory(entry: dict, advisory: dict) -> None:
    if not entry["ghsa"]:
        entry["ghsa"] = advisory.get("ghsa") or ""
    if not entry["severity"]:
        entry["severity"] = advisory.get("severity") or ""
    if not entry["published"]:
        entry["published"] = advisory.get("published") or ""
    if not entry["summary"]:
        entry["summary"] = advisory.get("summary") or ""
    if not entry["url"]:
        entry["url"] = advisory.get("url") or ""
    entry["ranges"] = _dedupe(entry["ranges"] + list(advisory.get("ranges") or []))
    entry["packages"] = _dedupe(entry["packages"] + list(advisory.get("packages") or []))


def _apply_osv_record(entry: dict, record: dict) -> None:
    entry["ranges"] = _dedupe(entry["ranges"] + list(record.get("ranges") or []))
    entry["packages"] = _dedupe(entry["packages"] + list(record.get("packages") or []))
    if not entry["summary"]:
        entry["summary"] = record.get("summary") or ""
    if not entry["published"]:
        entry["published"] = record.get("published") or ""
    if record["id"] not in entry["advisory_ids"]:
        entry["advisory_ids"].append(record["id"])


def _find_new_cve_entry(entries: dict[str, dict], cve: str, aliases: list[str]) -> dict | None:
    if cve in entries:
        return entries[cve]
    aliases_set = set(aliases)
    for entry in entries.values():
        if cve in entry["aliases"] or aliases_set.intersection(entry["aliases"]):
            return entry
    return None


def build_report(
    repo: dict,
    github: dict,
    osv: dict,
    ignored: list[dict],
    generated_at: str,
    base_warnings: list[dict] | None = None,
) -> dict:
    warnings: list[dict] = list(base_warnings or [])
    warnings.extend(repo.get("warnings") or [])

    db = repo["db"]
    matrix = repo["matrix"]
    github_records = github.get("records") or []
    osv_records = osv.get("records") or []

    github_by_cve: dict[str, dict] = {}
    for advisory in github_records:
        if advisory["cve"] not in github_by_cve:
            github_by_cve[advisory["cve"]] = advisory
    osv_by_id: dict[str, dict] = {}
    for record in osv_records:
        existing = osv_by_id.get(record["id"])
        if existing is None:
            osv_by_id[record["id"]] = _copy_osv_record(record)
        else:
            _merge_osv_records(existing, record)
    osv_by_cve: dict[str, list[dict]] = {}
    for record in osv_by_id.values():
        for cve in record["cves"]:
            osv_by_cve.setdefault(cve, []).append(record)

    # 1. upstream CVEs that are missing from the embedded database.
    new_entries: dict[str, dict] = {}

    def add_new(cve: str, source: str, advisory: dict | None = None, record: dict | None = None) -> dict:
        aliases = list(record["cves"]) if record else [cve]
        entry = _find_new_cve_entry(new_entries, cve, aliases)
        if entry is None:
            entry = _new_cve_entry(cve, [source], aliases, any(alias in matrix for alias in aliases))
            new_entries[cve] = entry
        entry["sources"] = sorted(set(entry["sources"] + [source]))
        entry["aliases"] = sorted(set(entry["aliases"] + aliases + [cve]))
        entry["in_matrix"] = any(alias in matrix for alias in entry["aliases"])
        if advisory:
            _apply_advisory(entry, advisory)
        if record:
            _apply_osv_record(entry, record)
        return entry

    for cve in sorted(github_by_cve):
        if cve in db:
            continue
        add_new(cve, "github", advisory=github_by_cve[cve])
    for record in sorted(osv_by_id.values(), key=lambda item: item["id"]):
        cves = record["cves"]
        if not cves:
            continue
        tracked = [cve for cve in cves if cve in db]
        if tracked:
            missing_aliases = [cve for cve in cves if cve not in db]
            if missing_aliases:
                warnings.append(
                    _warning(
                        "alias_cve_missing",
                        "%s lists CVE aliases missing from the embedded database: %s" % (record["id"], ", ".join(missing_aliases)),
                        cve=tracked[0],
                    )
                )
            continue
        add_new(cves[0], "osv", record=record)

    new_cves = [new_entries[cve] for cve in sorted(new_entries)]
    for entry in new_cves:
        entry["severity"] = entry["severity"] or "unknown"

    # 2. range drift: the database must cover every affected interval upstream
    #    still reports. OSV is authoritative; GitHub ranges are the fallback for
    #    advisories OSV does not carry (same fallback the generator uses).
    range_drift: list[dict] = []
    compared_cves: set[str] = set()
    checked = 0
    skipped = 0

    curated_cves: list[str] = []

    def evaluate_ranges(cve: str, source: str, expected_expressions: list[str]) -> None:
        nonlocal checked
        if cve in CURATED_RANGES:
            expected_expressions = list(CURATED_RANGES[cve])
            if cve not in curated_cves:
                curated_cves.append(cve)
        expected = _union_intervals(expected_expressions)
        if not expected:
            return
        checked += 1
        compared_cves.add(cve)
        embedded_ranges = list(db[cve]["ranges"])
        embedded = _union_intervals(embedded_ranges)
        missing = [interval for interval in expected if not any(_interval_covers(candidate, interval) for candidate in embedded)]
        if missing:
            advisory = github_by_cve.get(cve) or {}
            osv_records_for_cve = osv_by_cve.get(cve) or []
            osv_record = osv_records_for_cve[0] if osv_records_for_cve else {}
            range_drift.append(
                {
                    "cve": cve,
                    "source": source,
                    "ghsa": advisory.get("ghsa") or "",
                    "severity": advisory.get("severity") or "",
                    "published": advisory.get("published") or osv_record.get("published") or "",
                    "summary": advisory.get("summary") or osv_record.get("summary") or "",
                    "upstream_ranges": _dedupe(expected_expressions),
                    "db_ranges": embedded_ranges,
                    "missing_intervals": [_format_interval(interval) for interval in missing],
                }
            )
            return
        extras = [interval for interval in embedded if not any(_interval_covers(upstream, interval) for upstream in expected)]
        if extras:
            warnings.append(
                _warning(
                    "range_superset",
                    "%s: embedded range covers versions upstream no longer reports (%s); could be a curated range or an upstream fix" % (cve, _format_intervals(extras)),
                    cve=cve,
                )
            )

    for cve in sorted(set(db).intersection(osv_by_cve)):
        expressions: list[str] = []
        for record in osv_by_cve[cve]:
            expressions.extend(record.get("ranges") or [])
        has_sentinel = any(_expression_has_sentinel(expression) for expression in expressions)
        if has_sentinel:
            expressions = [expression for expression in expressions if not _expression_has_sentinel(expression)]
            advisory = github_by_cve.get(cve)
            if advisory:
                expressions.extend(_expand_repo_ranges(advisory.get("ranges") or []))
            else:
                warnings.append(_warning("range_compare_skipped", "%s: upstream OSV range is open-ended and no GitHub fallback range is available" % cve, cve=cve))
                skipped += 1
                continue
        expressions = [expression for expression in expressions if _parse_range_intervals(expression)]
        if not expressions:
            advisory = github_by_cve.get(cve)
            if advisory:
                expressions = _expand_all_repo_ranges(advisory.get("ranges") or [])
        if not expressions:
            skipped += 1
            continue
        evaluate_ranges(cve, "osv", expressions)

    github_only_cves = sorted(set(db).intersection(github_by_cve).difference(osv_by_cve))
    for cve in github_only_cves:
        advisory = github_by_cve[cve]
        expressions = _expand_all_repo_ranges(advisory.get("ranges") or [])
        if not expressions:
            skipped += 1
            continue
        evaluate_ranges(cve, "github", expressions)

    # 3. keep the published matrix in sync with the database.
    upstream_cves = set(github_by_cve).union(osv_by_cve)
    for cve in sorted(upstream_cves.intersection(db).difference(matrix)):
        warnings.append(_warning("matrix_gap", "%s: present upstream and in the embedded database but missing from %s; regenerate the matrix" % (cve, MATRIX_RELATIVE_FILE), cve=cve))
    for cve in sorted(compared_cves):
        row = matrix.get(cve)
        if not row:
            continue
        embedded = _union_intervals(db[cve]["ranges"])
        matrix_ranges = _union_intervals(row.get("ranges") or [])
        if embedded and matrix_ranges and embedded != matrix_ranges:
            warnings.append(_warning("matrix_range_mismatch", "%s: %s ranges differ from the embedded database; regenerate the matrix" % (cve, MATRIX_RELATIVE_FILE), cve=cve))

    github_status = dict(github.get("status") or {})
    github_status.setdefault("status", "unavailable")
    github_status["records"] = len(github_records)
    osv_status = dict(osv.get("status") or {})
    osv_status.setdefault("status", "unavailable")
    osv_status["records"] = len(osv_records)
    osv_status["cves"] = len(osv_by_cve)

    unique_ignored: list[dict] = []
    seen_ignored: set[tuple[str, str]] = set()
    for item in list(ignored or []) + list(github.get("ignored") or []) + list(osv.get("ignored") or []):
        if not isinstance(item, dict):
            continue
        key = (str(item.get("source") or ""), str(item.get("id") or ""))
        if key in seen_ignored:
            continue
        seen_ignored.add(key)
        unique_ignored.append(
            {
                "source": key[0],
                "id": key[1],
                "reason": _clean_text(item.get("reason"), 160),
                "packages": [str(package) for package in (item.get("packages") or [])][:20],
            }
        )
    unique_ignored.sort(key=lambda item: (item["source"], item["id"]))

    unique_warnings = _dedupe_warnings(warnings)
    if len(unique_warnings) > 250:
        omitted = len(unique_warnings) - 250
        unique_warnings = unique_warnings[:250]
        unique_warnings.append(_warning("warnings_truncated", "%d additional warnings were omitted" % omitted))

    failures = len(new_cves) + len(range_drift)
    database_size = repo.get("db_advisories", len(db))
    inconclusive = not github_records and not osv_records and database_size > 0
    degraded = any(status.get("status") != "fresh" for status in (github_status, osv_status))
    if failures:
        status_name = "drift"
    elif inconclusive:
        status_name = "inconclusive"
    else:
        status_name = "clean"

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "repo": {
            "root": repo["root"],
            "db_files": repo["db_files"],
            "matrix_file": repo["matrix_file"],
            "db_advisories": repo.get("db_advisories", len(db)),
            "db_rows": repo.get("db_count", len(db)),
            "matrix_rows": repo["matrix_count"],
        },
        "sources": {"github": github_status, "osv": osv_status},
        "drift": {"new_cves": new_cves, "range_drift": range_drift},
        "warnings": unique_warnings,
        "ignored": {
            "advisories_without_cve": unique_ignored,
            "db_only_advisories": len(set(db).difference(upstream_cves)),
            "range_comparisons": checked,
            "range_comparisons_skipped": skipped,
            "curated_overrides": [
                {"cve": cve, "ranges": list(CURATED_RANGES[cve]), "note": "mirrors CURATED_RANGES in scripts/update-cve-db.py"}
                for cve in sorted(curated_cves)
            ],
        },
        "summary": {
            "status": status_name,
            "drift_detected": failures > 0,
            "inconclusive": inconclusive,
            "degraded": degraded,
            "new_cves": len(new_cves),
            "range_drift": len(range_drift),
            "warnings": len(unique_warnings),
        },
    }


def compute_exit_code(report: dict, check_mode: bool) -> int:
    summary = report.get("summary") or {}
    if summary.get("status") == "inconclusive":
        return 2
    if check_mode and summary.get("drift_detected"):
        return 1
    return 0


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------


def _md_text(value: object, limit: int = 300) -> str:
    text = _clean_text(value, limit)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("|", "\\|")
    return text.replace(chr(96), "'")


def _source_line(name: str, status: dict) -> str:
    state = status.get("status") or "unknown"
    details: list[str] = []
    if name == "github":
        details.append("%d advisories" % int(status.get("records") or 0))
    else:
        details.append("%d CVEs" % int(status.get("cves") or 0))
        components = status.get("components")
        if isinstance(components, dict):
            detail = "%d/%d components fresh" % (int(components.get("fresh") or 0), int(components.get("total") or 0))
            if int(components.get("cached") or 0):
                detail += ", %d cached" % int(components.get("cached") or 0)
            if int(components.get("failed") or 0):
                detail += ", %d failed" % int(components.get("failed") or 0)
            details.append(detail)
    if status.get("fetched_at"):
        details.append("fetched " + str(status.get("fetched_at")))
    if status.get("error"):
        details.append("error: " + _clean_text(status.get("error"), 160))
    return "%s: %s (%s)" % (name, state, ", ".join(details))


def render_text(report: dict) -> str:
    summary = report["summary"]
    repo = report["repo"]
    sources = report["sources"]
    lines: list[str] = []
    lines.append("Keycloak advisory freshness check - " + report["generated_at"])
    lines.append("repo: %d embedded advisories (%s; %d rows), %d matrix rows (%s)" % (repo["db_advisories"], ", ".join(repo["db_files"]), repo["db_rows"], repo["matrix_rows"], repo["matrix_file"]))
    lines.append("source " + _source_line("github", sources["github"]))
    lines.append("source " + _source_line("osv", sources["osv"]))
    lines.append("")
    new_cves = report["drift"]["new_cves"]
    if new_cves:
        lines.append("NEW UPSTREAM CVE (%d) - add to the embedded database" % len(new_cves))
        for entry in new_cves:
            details = ["sources: " + ",".join(entry["sources"])]
            if entry.get("ghsa"):
                details.append(entry["ghsa"])
            if entry.get("severity"):
                details.append("severity " + entry["severity"])
            if entry.get("published"):
                details.append("published " + entry["published"])
            if entry.get("ranges"):
                details.append("upstream ranges: " + "; ".join(entry["ranges"]))
            if entry.get("aliases") and entry["aliases"] != [entry["cve"]]:
                details.append("aliases: " + ", ".join(entry["aliases"]))
            if entry.get("in_matrix"):
                details.append("already in the matrix")
            lines.append("  NEW   %s (%s)" % (entry["cve"], "; ".join(details)))
            if entry.get("summary"):
                lines.append("        " + entry["summary"])
        lines.append("")
    range_drift = report["drift"]["range_drift"]
    if range_drift:
        lines.append("RANGE DRIFT (%d) - embedded coverage is narrower than upstream" % len(range_drift))
        for entry in range_drift:
            lines.append("  DRIFT %s (%s)" % (entry["cve"], entry["source"]))
            lines.append("        upstream: " + "; ".join(entry["upstream_ranges"]))
            lines.append("        embedded: " + ("; ".join(entry["db_ranges"]) or "<none>"))
            lines.append("        missing:  " + "; ".join(entry["missing_intervals"]))
            if entry.get("summary"):
                lines.append("        " + entry["summary"])
        lines.append("")
    warnings = report["warnings"]
    if warnings:
        lines.append("WARNINGS (%d)" % len(warnings))
        for warning in warnings[:40]:
            prefix = "  WARN  [%s]" % warning["code"]
            if warning.get("cve"):
                prefix += " " + warning["cve"]
            lines.append(prefix + ": " + warning["message"])
        if len(warnings) > 40:
            lines.append("  ... and %d more warnings (see JSON/Markdown report)" % (len(warnings) - 40))
        lines.append("")
    ignored = report["ignored"]
    if ignored.get("advisories_without_cve"):
        lines.append("ignored advisories without CVE ids: %d (cannot be tracked in a CVE database)" % len(ignored["advisories_without_cve"]))
    if ignored.get("db_only_advisories"):
        lines.append("database-only advisories (no upstream coverage): %d" % ignored["db_only_advisories"])
    if ignored.get("curated_overrides"):
        lines.append("curated range overrides honoured: " + ", ".join(item["cve"] for item in ignored["curated_overrides"]))
    lines.append("range comparisons: %d checked, %d skipped" % (ignored["range_comparisons"], ignored["range_comparisons_skipped"]))
    lines.append("")
    status = summary["status"]
    if status == "clean":
        lines.append("RESULT: CLEAN - embedded database matches the upstream advisories")
    elif status == "drift":
        lines.append("RESULT: DRIFT - refresh the embedded database (see above)")
        lines.append("next: python3 scripts/update-cve-db.py && python3 scripts/generate-cve-matrix.py")
        lines.append("then: python3 scripts/audit-cve-data.py --check")
    else:
        lines.append("RESULT: INCONCLUSIVE - no upstream source could be refreshed and no usable cache exists")
        lines.append("re-run later; check network access to api.github.com and api.osv.dev")
    lines.append("exit code: %d" % int(report.get("exit_code") or 0))
    return "\n".join(lines)


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    repo = report["repo"]
    sources = report["sources"]
    lines: list[str] = []
    lines.append("# Keycloak advisory freshness")
    lines.append("")
    lines.append("- Generated: %s" % report["generated_at"])
    lines.append("- Embedded database: %d advisories (%s; %d rows); matrix: %d rows" % (repo["db_advisories"], ", ".join(repo["db_files"]), repo["db_rows"], repo["matrix_rows"]))
    lines.append("- " + _source_line("github", sources["github"]))
    lines.append("- " + _source_line("osv", sources["osv"]))
    lines.append(
        "- Status: **%s** (%d new upstream CVEs, %d range drifts, %d warnings)"
        % (summary["status"].upper(), summary["new_cves"], summary["range_drift"], summary["warnings"])
    )
    lines.append("")
    lines.append("## New upstream CVEs")
    lines.append("")
    new_cves = report["drift"]["new_cves"]
    if new_cves:
        lines.append("| CVE | Sources | GHSA | Severity | Published | Affected ranges | Summary |")
        lines.append("|-----|---------|------|----------|-----------|-----------------|---------|")
        for entry in new_cves:
            lines.append(
                "| %s | %s | %s | %s | %s | %s | %s |"
                % (
                    _md_text(entry["cve"], 40),
                    _md_text(", ".join(entry["sources"]), 40),
                    _md_text(entry.get("ghsa"), 40),
                    _md_text(entry.get("severity"), 20),
                    _md_text(entry.get("published"), 40),
                    _md_text("; ".join(entry.get("ranges") or []), 240),
                    _md_text(entry.get("summary"), 200),
                )
            )
    else:
        lines.append("No new upstream CVEs: every upstream CVE is present in the embedded database.")
    lines.append("")
    lines.append("## Range drift")
    lines.append("")
    range_drift = report["drift"]["range_drift"]
    if not range_drift:
        lines.append("No range drift detected: embedded ranges cover every upstream affected interval.")
    for entry in range_drift:
        lines.append("### %s (%s)" % (_md_text(entry["cve"], 40), _md_text(entry["source"], 20)))
        lines.append("")
        lines.append("- Upstream ranges: %s" % _md_text("; ".join(entry["upstream_ranges"]), 240))
        lines.append("- Embedded ranges: %s" % _md_text("; ".join(entry["db_ranges"]) or "none", 240))
        lines.append("- Missing coverage: %s" % _md_text("; ".join(entry["missing_intervals"]), 240))
        if entry.get("summary"):
            lines.append("- Advisory: %s" % _md_text(entry["summary"], 240))
        lines.append("")
    lines.append("## Warnings")
    lines.append("")
    warnings = report["warnings"]
    if warnings:
        for warning in warnings[:120]:
            label = warning["code"]
            if warning.get("cve"):
                label += " " + warning["cve"]
            lines.append("- %s: %s" % (_md_text(label, 120), _md_text(warning["message"], 300)))
        if len(warnings) > 120:
            lines.append("- ... and %d more warnings" % (len(warnings) - 120))
    else:
        lines.append("No warnings.")
    lines.append("")
    ignored = report["ignored"]
    lines.append("## Ignored and informational")
    lines.append("")
    lines.append("- Advisories without a CVE id: %d (cannot be tracked in a CVE database)" % len(ignored.get("advisories_without_cve") or []))
    for item in (ignored.get("advisories_without_cve") or [])[:10]:
        lines.append("  - %s %s" % (_md_text(item.get("source"), 20), _md_text(item.get("id"), 60)))
    lines.append("- Database-only advisories without upstream coverage: %d" % int(ignored.get("db_only_advisories") or 0))
    curated_overrides = ignored.get("curated_overrides") or []
    if curated_overrides:
        lines.append(
            "- Curated range overrides honoured (keep in sync with scripts/update-cve-db.py): %s"
            % ", ".join("%s (%s)" % (item["cve"], "; ".join(item["ranges"])) for item in curated_overrides)
        )
    lines.append("- Range comparisons: %d checked, %d skipped" % (int(ignored.get("range_comparisons") or 0), int(ignored.get("range_comparisons_skipped") or 0)))
    lines.append("")
    lines.append("## Refresh procedure")
    lines.append("")
    if summary["status"] == "drift":
        lines.append("1. Run python3 scripts/update-cve-db.py to refresh internal/cvedb/cves.json from OSV/GHSA.")
        lines.append("2. Run python3 scripts/generate-cve-matrix.py and python3 scripts/render-cve-matrix-html.py to refresh reports/.")
        lines.append("3. Run python3 scripts/audit-cve-data.py --check and go test ./....")
        lines.append("4. Commit the refreshed database and reports; no Go changes are needed unless an active check should cover the CVE.")
    else:
        lines.append("No action required. Drift is checked weekly by the cve-freshness workflow; run this script manually with --check to verify.")
    lines.append("")
    lines.append("See docs/ADVISORY-FRESHNESS.md for sources, comparison rules, caching and exit codes.")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# offline fixture self-test
# ---------------------------------------------------------------------------


def _fixture_repo(db_entries: dict[str, list[str]], matrix_entries: list[str] | None = None) -> dict:
    db: dict[str, dict] = {}
    for cve, ranges in db_entries.items():
        db[cve] = {"cve": cve, "ranges": list(ranges), "ghsa": "", "files": ["cves.json"], "components": ["org.keycloak:keycloak-core"]}
    matrix: dict[str, dict] = {}
    for cve in (list(db_entries) if matrix_entries is None else matrix_entries):
        matrix[cve] = {"cve": cve, "ranges": list(db_entries.get(cve, []))}
    return {
        "root": "offline-fixture",
        "db_files": list(DB_RELATIVE_FILES),
        "matrix_file": MATRIX_RELATIVE_FILE,
        "db": db,
        "matrix": matrix,
        "db_count": len(db),
        "db_advisories": len(db),
        "matrix_count": len(matrix),
        "warnings": [],
    }


def _fixture_github(cve: str, ranges: list[str], **overrides: object) -> dict:
    advisory = {
        "cve": cve,
        "ghsa": "GHSA-aaaa-bbbb-cccc",
        "severity": "high",
        "published": "2026-01-01T00:00:00Z",
        "summary": "fixture advisory for " + cve,
        "url": "https://github.com/keycloak/keycloak/security/advisories/GHSA-aaaa-bbbb-cccc",
        "ranges": list(ranges),
        "packages": ["org.keycloak:keycloak-core"],
    }
    advisory.update(overrides)
    return advisory


def _fixture_osv(record_id: str, cves: list[str], ranges: list[str]) -> dict:
    return {
        "id": record_id,
        "cves": list(cves),
        "ranges": list(ranges),
        "packages": ["org.keycloak:keycloak-core"],
        "modified": "2026-01-01T00:00:00Z",
    }


def _fixture_source(records: list[dict], status: str = "fresh", ignored: list[dict] | None = None) -> dict:
    return {
        "records": records,
        "ignored": list(ignored or []),
        "status": {"status": status, "fetched_at": "2026-01-01T00:00:00Z", "records": len(records), "error": ""},
    }


class _FailingClient:
    def __init__(self, error: str = "fixture network failure") -> None:
        self.error = error

    def get_json(self, url: str, headers: dict[str, str] | None = None) -> object:
        raise FetchError(self.error)

    def post_json(self, url: str, payload: object, headers: dict[str, str] | None = None) -> object:
        raise FetchError(self.error)


def run_offline_self_test(json_output: bool = False) -> int:
    scenarios: list[dict] = []
    fixed_now = "2026-01-01T00:00:00Z"

    def check(name: str, condition: bool, detail: str = "") -> None:
        scenarios.append({"name": name, "passed": bool(condition), "detail": detail})

    clean_repo = _fixture_repo({"CVE-2099-1000": ["< 26.4.15", ">= 26.5.0, < 26.6.6"]})
    clean_report = build_report(
        clean_repo,
        _fixture_source([_fixture_github("CVE-2099-1000", [">= 26.0.0, < 26.4.15"])]),
        _fixture_source([_fixture_osv("GHSA-clean-0000-0000", ["CVE-2099-1000"], ["< 26.4.15", ">= 26.5.0, < 26.6.6"])]),
        [],
        fixed_now,
    )
    check("clean database reports no drift", clean_report["summary"]["status"] == "clean" and not clean_report["summary"]["drift_detected"])
    check("clean database exit code is 0", compute_exit_code(clean_report, True) == 0)

    new_cve_report = build_report(
        clean_repo,
        _fixture_source([_fixture_github("CVE-2099-1000", ["< 26.4.15"]), _fixture_github("CVE-2099-2000", [">= 26.0.0, < 26.4.16"])]),
        _fixture_source(
            [
                _fixture_osv("GHSA-clean-0000-0000", ["CVE-2099-1000"], ["< 26.4.15"]),
                _fixture_osv("GHSA-new0-0000-0000", ["CVE-2099-2000"], [">= 26.0.0, < 26.4.16"]),
            ]
        ),
        [],
        fixed_now,
    )
    new_entry = next((entry for entry in new_cve_report["drift"]["new_cves"] if entry["cve"] == "CVE-2099-2000"), None)
    check("new upstream CVE is detected", new_entry is not None and set(new_entry["sources"]) == {"github", "osv"})
    check("new upstream CVE fails --check", compute_exit_code(new_cve_report, True) == 1)
    check("new upstream CVE does not fail report-only mode", compute_exit_code(new_cve_report, False) == 0)

    drift_repo = _fixture_repo({"CVE-2099-3000": ["< 26.4.15"]})
    drift_report = build_report(
        drift_repo,
        _fixture_source([]),
        _fixture_source([_fixture_osv("GHSA-drift-0000-0000", ["CVE-2099-3000"], [">= 26.0.0, < 26.4.16"])]),
        [],
        fixed_now,
    )
    drift_entry = next((entry for entry in drift_report["drift"]["range_drift"] if entry["cve"] == "CVE-2099-3000"), None)
    check("range drift is detected", drift_entry is not None and "26.4.16" in "; ".join(drift_entry["missing_intervals"]))
    check("range drift fails --check", compute_exit_code(drift_report, True) == 1)

    github_only_report = build_report(
        _fixture_repo({"CVE-2099-4000": ["< 26.0.6"]}),
        _fixture_source([_fixture_github("CVE-2099-4000", ["< 26.0.7"])]),
        _fixture_source([]),
        [],
        fixed_now,
    )
    check("GitHub-only advisories are range-checked", bool(github_only_report["drift"]["range_drift"]))
    check(
        "GitHub-only drift payload names the missing bound",
        "26.0.7" in "; ".join(github_only_report["drift"]["range_drift"][0]["missing_intervals"]),
    )

    sentinel_report = build_report(
        _fixture_repo({"CVE-2099-5000": ["< 26.1.0"]}),
        _fixture_source([_fixture_github("CVE-2099-5000", ["< 26.1.0"])]),
        _fixture_source([_fixture_osv("GHSA-sent-0000-0000", ["CVE-2099-5000"], ["< 9999.0.0"])]),
        [],
        fixed_now,
    )
    check("open-ended OSV range uses GitHub fallback without false drift", sentinel_report["summary"]["status"] == "clean")

    matrix_report = build_report(
        _fixture_repo({"CVE-2099-6000": ["< 26.2.0"]}, matrix_entries=[]),
        _fixture_source([]),
        _fixture_source([_fixture_osv("GHSA-matx-0000-0000", ["CVE-2099-6000"], ["< 26.2.0"])]),
        [],
        fixed_now,
    )
    check(
        "matrix gap is reported as a warning",
        any(warning["code"] == "matrix_gap" for warning in matrix_report["warnings"]) and not matrix_report["summary"]["drift_detected"],
    )

    alias_report = build_report(
        _fixture_repo({"CVE-2099-7000": ["< 26.3.0"]}),
        _fixture_source([]),
        _fixture_source([_fixture_osv("GHSA-alia-0000-0000", ["CVE-2099-7000", "CVE-2099-7001"], ["< 26.3.0"])]),
        [],
        fixed_now,
    )
    check(
        "extra CVE aliases are warnings, not drift",
        any(warning["code"] == "alias_cve_missing" for warning in alias_report["warnings"]) and not alias_report["summary"]["drift_detected"],
    )

    superset_report = build_report(
        _fixture_repo({"CVE-2099-8000": ["< 18.0.0"]}),
        _fixture_source([]),
        _fixture_source([_fixture_osv("GHSA-sups-0000-0000", ["CVE-2099-8000"], [">= 15.0.0, < 17.0.0"])]),
        [],
        fixed_now,
    )
    check(
        "broader embedded range is a warning, not drift",
        any(warning["code"] == "range_superset" for warning in superset_report["warnings"]) and not superset_report["summary"]["drift_detected"],
    )

    curated_report = build_report(
        _fixture_repo({"CVE-2026-16443": ["< 26.4.14", "< 26.6.5", "< 26.7.1"]}),
        _fixture_source([_fixture_github("CVE-2026-16443", ["< 26.4.14, < 26.6.5, < 26.37.1"])]),
        _fixture_source([]),
        [],
        fixed_now,
    )
    check(
        "documented curated ranges suppress known upstream typos",
        curated_report["summary"]["status"] == "clean"
        and any(item["cve"] == "CVE-2026-16443" for item in curated_report["ignored"]["curated_overrides"]),
    )

    inconclusive_report = build_report(
        clean_repo,
        _fixture_source([], status="unavailable"),
        _fixture_source([], status="unavailable"),
        [],
        fixed_now,
    )
    check("missing sources are inconclusive", inconclusive_report["summary"]["status"] == "inconclusive" and compute_exit_code(inconclusive_report, True) == 2)

    ignored_report = build_report(
        clean_repo,
        _fixture_source([_fixture_github("CVE-2099-1000", ["< 26.4.15"])], ignored=[{"source": "github", "id": "GHSA-nocv-0000-0000", "reason": "no CVE", "packages": []}]),
        _fixture_source([]),
        [],
        fixed_now,
    )
    check(
        "advisories without CVE are informational",
        len(ignored_report["ignored"]["advisories_without_cve"]) == 1 and not ignored_report["summary"]["drift_detected"],
    )

    fallback_warnings: list[dict] = []
    snapshot = {
        "schema_version": SCHEMA_VERSION,
        "fetched_at": "2025-12-31T00:00:00Z",
        "github": {"fetched_at": "2025-12-31T00:00:00Z", "advisories": [_fixture_github("CVE-2099-1000", ["< 26.4.15"])]},
        "osv": {"components": {}},
    }
    fallback = resolve_github(_FailingClient(), snapshot, fallback_warnings, verbose=False)
    check(
        "failed source falls back to the cache",
        fallback["status"]["status"] == "cached" and len(fallback["records"]) == 1 and any(warning["code"] == "source_cached" for warning in fallback_warnings),
    )

    rendered_text = render_text({**drift_report, "exit_code": 1})
    rendered_markdown = render_markdown({**drift_report, "exit_code": 1})
    check("text and markdown renderers include the drift", "CVE-2099-3000" in rendered_text and "CVE-2099-3000" in rendered_markdown)
    serialized = json.dumps({**drift_report, "exit_code": 1}, ensure_ascii=False)
    check("report is JSON serializable", isinstance(json.loads(serialized), dict))

    passed = sum(1 for scenario in scenarios if scenario["passed"])
    if json_output:
        print(
            json.dumps(
                {"offline_self_test": {"schema_version": SCHEMA_VERSION, "passed": passed == len(scenarios), "checked_at": _now_iso(), "scenarios": scenarios}},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if passed == len(scenarios) else 1
    for scenario in scenarios:
        if scenario["passed"]:
            print("PASS  " + scenario["name"])
        else:
            print("FAIL  " + scenario["name"] + (": " + scenario["detail"] if scenario["detail"] else ""))
    print("offline self-test: %d/%d scenarios passed" % (passed, len(scenarios)))
    print("offline self-test: " + ("OK" if passed == len(scenarios) else "FAILED"))
    return 0 if passed == len(scenarios) else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compare the embedded Keycloak CVE database with upstream GitHub/OSV advisories.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "exit codes: 0 clean, 1 drift with --check, 2 inconclusive/operational failure\n"
            "cache: $XDG_CACHE_HOME/keyclohack-advisory-freshness/upstream-snapshot.json\n"
            "       (override with --cache or KEYCLOHACK_FRESHNESS_CACHE)\n"
            "external data is only parsed as JSON and never executed"
        ),
    )
    parser.add_argument("--check", action="store_true", help="exit 1 when drift is found (CI mode)")
    parser.add_argument("--json", action="store_true", help="print the machine-readable report on stdout")
    parser.add_argument("--offline", action="store_true", help="run the offline fixture self-test; no network, no repository access")
    parser.add_argument("--repo", default=str(DEFAULT_ROOT), help="repository root (default: %(default)s)")
    parser.add_argument("--cache", default=str(default_cache_path()), help="upstream snapshot cache path (default: %(default)s)")
    parser.add_argument("--no-cache", action="store_true", help="disable reading and writing the snapshot cache")
    parser.add_argument("--max-cache-age-hours", type=float, default=DEFAULT_CACHE_MAX_AGE_HOURS, help="warn when cached source data is older than this (default: %(default)s)")
    parser.add_argument("--timeout", type=float, default=20.0, help="per-request timeout in seconds (default: %(default)s)")
    parser.add_argument("--retries", type=int, default=2, help="retries for transient network errors (default: %(default)s)")
    parser.add_argument("--json-out", metavar="PATH", help="write the JSON report to PATH")
    parser.add_argument("--markdown-out", metavar="PATH", help="write the Markdown report to PATH")
    parser.add_argument("--verbose", action="store_true", help="log fetch progress to stderr")
    return parser


def _write_report_file(path_text: str, content: str) -> None:
    path = Path(path_text).expanduser()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as error:
        raise RepoError("cannot write %s: %s" % (path, _clean_text(str(error), 160)))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.offline:
        return run_offline_self_test(json_output=args.json)

    try:
        repo = load_repo(Path(args.repo).expanduser().resolve())
    except RepoError as error:
        print("error: " + str(error), file=sys.stderr)
        return 2
    warnings: list[dict] = []
    cache_path: Path | None = None if args.no_cache else Path(args.cache).expanduser()
    snapshot = load_snapshot(cache_path, warnings)
    client = HttpClient(timeout=args.timeout, retries=args.retries, verbose=args.verbose)
    components = upstream_components(repo)
    if args.verbose:
        print("[freshness] checking %d Keycloak components" % len(components), file=sys.stderr)
    github_result = resolve_github(client, snapshot, warnings, verbose=args.verbose, max_cache_age_hours=args.max_cache_age_hours)
    osv_result = resolve_osv(client, components, snapshot, warnings, verbose=args.verbose, max_cache_age_hours=args.max_cache_age_hours)
    if cache_path is not None:
        save_snapshot(cache_path, github_result.get("snapshot"), osv_result.get("snapshot"), warnings)
    report = build_report(repo, github_result, osv_result, [], _now_iso(), base_warnings=warnings)
    report["check_mode"] = bool(args.check)
    report["cache"] = {"enabled": cache_path is not None, "path": str(cache_path) if cache_path is not None else ""}
    report["exit_code"] = compute_exit_code(report, check_mode=args.check)

    try:
        if args.json_out:
            _write_report_file(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        if args.markdown_out:
            _write_report_file(args.markdown_out, render_markdown(report))
    except RepoError as error:
        print("error: " + str(error), file=sys.stderr)
        return 2

    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        print(render_text(report))
    return report["exit_code"]


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        raise SystemExit(0)
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as error:  # pragma: no cover - defensive CLI guard
        print("fatal: %s: %s" % (type(error).__name__, _clean_text(str(error), 300)), file=sys.stderr)
        raise SystemExit(2)
