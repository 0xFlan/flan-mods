# SPDX-License-Identifier: MIT
"""Remote mod source browsing for Flan Mods host tools.

This module runs on the computer only. It reads a source list, browses
public mod listings over HTTPS (Nexus Mods public v3, GitHub topic search and
GitHub releases, or another rs-modbrowser-catalog/2 feed), and turns verified
entries into the same catalog schema used by the console catalog loader.

It never downloads mod files, never executes mod code, never scrapes a site,
and never invents a download URL or a SHA-256 value.  Nexus entries stay
discovery-only because Nexus downloads use the site's own flow.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import modbrowser as mb

SOURCE_SCHEMA = "rs-modbrowser-sources/1"
TOOL_NAME = "rs-modbrowser-remote"
TOOL_VERSION = "1.0"
USER_AGENT = f"{TOOL_NAME}/{TOOL_VERSION}"

MAX_CONFIG_BYTES = 64 * 1024
MAX_SOURCES = 64
MAX_RESPONSE_BYTES = 512 * 1024
FETCH_TIMEOUT_SECONDS = 20
MAX_REDIRECTS = 3
MAX_TOPICS = 8
MAX_GITHUB_PER_PAGE = 30
MAX_GITHUB_REPOS = 64
MAX_FEED_RECORDS = 256
MAX_CATALOG_BYTES = 512 * 1024

SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
GAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
TOPIC_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,49}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GITHUB_DIGEST_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$")

SOURCE_TYPES = frozenset({"nexus", "github_topic", "catalog_feed"})
ALLOWED_KEYS = {
    "nexus": {"id", "type", "enabled", "game", "api_base"},
    "github_topic": {"id", "type", "enabled", "topics", "api_base", "per_page"},
    "catalog_feed": {"id", "type", "enabled", "url"},
}
NEXUS_REASON = (
    "Nexus download needs the Nexus site or a valid nxm link; "
    "not imported automatically"
)
RESERVED_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

# Tests replace this with a context that trusts the local test certificate.
# Production uses the system trust store.
_SSL_CONTEXT: ssl.SSLContext | None = None


class RemoteError(Exception):
    code = "REMOTE"

    def __init__(self, message: str):
        super().__init__(_redact(message))
        self.message = _redact(message)


class SourceConfigError(RemoteError):
    code = "CONFIG"


class RemoteSecurityError(RemoteError):
    code = "SECURITY"


class RemoteFetchError(RemoteError):
    code = "FETCH"


@dataclass(frozen=True)
class BrowseResult:
    records: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)


def _secret_values() -> list[str]:
    values: list[str] = []
    for name in ("NEXUS_API_KEY", "GITHUB_TOKEN"):
        value = os.environ.get(name, "")
        if value:
            values.append(value)
    return values


def _redact(text: str) -> str:
    out = text
    for value in _secret_values():
        out = out.replace(value, "[redacted]")
    return out


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _token(value: Any, where: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise SourceConfigError(f"{where}: invalid value")
    return value


def _parse_https_url(value: Any, where: str) -> str:
    if not isinstance(value, str) or not (1 <= len(value) <= mb.MAX_URL_LENGTH):
        raise RemoteSecurityError(f"{where}: invalid URL")
    if any(ch.isspace() for ch in value) or "\\" in value:
        raise RemoteSecurityError(f"{where}: whitespace or backslash in URL")
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise RemoteSecurityError(f"{where}: invalid URL") from exc
    if parts.scheme.lower() != "https":
        raise RemoteSecurityError(f"{where}: only https:// URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise RemoteSecurityError(f"{where}: userinfo in URL is not allowed")
    if not parts.hostname:
        raise RemoteSecurityError(f"{where}: host expected")
    if port is not None and not (1 <= port <= 65535):
        raise RemoteSecurityError(f"{where}: port out of range")
    if parts.fragment:
        raise RemoteSecurityError(f"{where}: URL fragment is not allowed")
    return value


def _origin_of(url: str, where: str = "URL") -> str:
    _parse_https_url(url, where)
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if parts.port is None or parts.port == 443:
        return f"https://{host}"
    return f"https://{host}:{parts.port}"


def _validate_api_base(value: Any, where: str) -> str:
    try:
        url = _parse_https_url(value, where)
    except RemoteError as exc:
        raise SourceConfigError(exc.message) from exc
    parts = urllib.parse.urlsplit(url)
    if parts.path not in ("", "/") or parts.query:
        raise SourceConfigError(f"{where}: origin without path or query expected")
    return _origin_of(url, where)


def _strict_json(data: bytes, where: str) -> Any:
    def pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise SourceConfigError(f"{where}: duplicate JSON key: {key}")
            out[key] = value
        return out

    def reject_constant(token: str) -> Any:
        raise SourceConfigError(f"{where}: invalid JSON constant: {token}")

    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise SourceConfigError(f"{where}: invalid UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=pairs_no_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise SourceConfigError(
            f"{where}: invalid JSON at line {exc.lineno}: {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise SourceConfigError(f"{where}: JSON nesting is too deep") from exc


def _validate_source(raw: Any, where: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise SourceConfigError(f"{where}: object expected")
    source_type = raw.get("type")
    if source_type not in SOURCE_TYPES:
        raise SourceConfigError(
            f"{where}.type: expected nexus, github_topic or catalog_feed"
        )
    extra = set(raw) - ALLOWED_KEYS[source_type]
    if extra:
        raise SourceConfigError(f"{where}: unknown field {sorted(extra)[0]}")
    source_id = _token(raw.get("id"), f"{where}.id", SOURCE_ID_RE)
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise SourceConfigError(f"{where}.enabled: boolean expected")
    out: dict[str, Any] = {
        "id": source_id,
        "type": source_type,
        "enabled": enabled,
    }
    if source_type == "nexus":
        out["game"] = _token(
            raw.get("game", "gta6"), f"{where}.game", GAME_RE
        )
        out["api_base"] = _validate_api_base(
            raw.get("api_base", "https://api.nexusmods.com"),
            f"{where}.api_base",
        )
    elif source_type == "github_topic":
        topics = raw.get("topics")
        if (
            not isinstance(topics, list)
            or not (1 <= len(topics) <= MAX_TOPICS)
        ):
            raise SourceConfigError(
                f"{where}.topics: array of 1..{MAX_TOPICS} topics expected"
            )
        clean_topics: list[str] = []
        for i, topic in enumerate(topics):
            token = _token(topic, f"{where}.topics[{i}]", TOPIC_RE)
            if token in clean_topics:
                raise SourceConfigError(f"{where}.topics[{i}]: duplicate topic")
            clean_topics.append(token)
        out["topics"] = clean_topics
        out["api_base"] = _validate_api_base(
            raw.get("api_base", "https://api.github.com"),
            f"{where}.api_base",
        )
        per_page = raw.get("per_page", MAX_GITHUB_PER_PAGE)
        if not _is_int(per_page) or not (1 <= per_page <= MAX_GITHUB_PER_PAGE):
            raise SourceConfigError(
                f"{where}.per_page: integer in 1..{MAX_GITHUB_PER_PAGE} expected"
            )
        out["per_page"] = per_page
    else:
        try:
            out["url"] = _parse_https_url(raw.get("url"), f"{where}.url")
        except RemoteError as exc:
            raise SourceConfigError(exc.message) from exc
    return out


def validate_source_config_doc(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise SourceConfigError("sources: object expected")
    if set(doc) != {"schema", "sources"}:
        missing = {"schema", "sources"} - set(doc)
        extra = set(doc) - {"schema", "sources"}
        if missing:
            raise SourceConfigError(f"sources: missing field {sorted(missing)[0]}")
        raise SourceConfigError(f"sources: unknown field {sorted(extra)[0]}")
    if doc["schema"] != SOURCE_SCHEMA:
        raise SourceConfigError(f"sources.schema: expected {SOURCE_SCHEMA}")
    raw_sources = doc["sources"]
    if not isinstance(raw_sources, list) or not (1 <= len(raw_sources) <= MAX_SOURCES):
        raise SourceConfigError(
            f"sources.sources: array of 1..{MAX_SOURCES} sources expected"
        )
    sources: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_sources):
        source = _validate_source(raw, f"sources.sources[{i}]")
        if source["id"] in seen:
            raise SourceConfigError(f"sources.sources[{i}].id: duplicate id")
        seen.add(source["id"])
        sources.append(source)
    return {"schema": SOURCE_SCHEMA, "sources": sources}


def default_source_config() -> dict[str, Any]:
    return validate_source_config_doc(
        {
            "schema": SOURCE_SCHEMA,
            "sources": [
                {
                    "id": "nexus",
                    "type": "nexus",
                    "game": "gta6",
                    "api_base": "https://api.nexusmods.com",
                    "enabled": True,
                },
                {
                    "id": "github-gtavi",
                    "type": "github_topic",
                    "topics": ["gtavi-mods", "viper-mods"],
                    "api_base": "https://api.github.com",
                    "per_page": MAX_GITHUB_PER_PAGE,
                    "enabled": True,
                },
            ],
        }
    )


def load_source_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path)
    try:
        if not config_path.is_file():
            raise SourceConfigError(f"source config not found: {config_path}")
        if config_path.stat().st_size > MAX_CONFIG_BYTES:
            raise SourceConfigError(
                f"source config is larger than {MAX_CONFIG_BYTES} bytes"
            )
        data = config_path.read_bytes()
    except SourceConfigError:
        raise
    except OSError as exc:
        raise SourceConfigError(f"cannot read source config: {exc}") from exc
    return validate_source_config_doc(_strict_json(data, str(config_path)))


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS
    max_repeats = 2

    def __init__(self, allowed_hosts: frozenset[str]):
        self.allowed_hosts = allowed_hosts

    def _reject(self, fp: Any, message: str, code: int) -> None:
        if fp is not None:
            try:
                fp.close()
            except OSError:
                pass
        raise RemoteSecurityError(f"{message} (HTTP {code})")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            target = urllib.parse.urljoin(req.full_url, newurl)
            target = _parse_https_url(target, "redirect")
            host = urllib.parse.urlsplit(target).hostname
        except (RemoteError, ValueError):
            self._reject(fp, "redirect to a non-HTTPS or invalid URL rejected", code)
        if not host or host.lower() not in self.allowed_hosts:
            self._reject(fp, "redirect to another host rejected", code)
        try:
            return super().redirect_request(
                req, fp, code, msg, headers, target
            )
        except urllib.error.HTTPError as exc:
            self._reject(fp, f"redirect rejected: {exc}", code)


def _ssl_context() -> ssl.SSLContext:
    if _SSL_CONTEXT is not None:
        return _SSL_CONTEXT
    return ssl.create_default_context()


def fetch_bytes(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
    timeout: int = FETCH_TIMEOUT_SECONDS,
) -> bytes:
    """GET one HTTPS URL with same-host HTTPS-only redirects and a byte cap."""
    url = _parse_https_url(url, "request URL")
    host = urllib.parse.urlsplit(url).hostname
    assert host is not None
    request_headers = {"User-Agent": USER_AGENT}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers, method="GET")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=_ssl_context()),
        _HttpsOnlyRedirectHandler(frozenset({host.lower()})),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            final = _parse_https_url(response.geturl(), "final URL")
            if _origin_of(final) != _origin_of(url):
                raise RemoteSecurityError("redirect left the source origin")
            length = response.headers.get("Content-Length")
            if length is not None:
                try:
                    declared = int(length)
                except ValueError:
                    declared = 0
                if declared > max_bytes:
                    raise RemoteFetchError(
                        f"response is larger than {max_bytes} bytes"
                    )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = response.read(min(64 * 1024, max_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RemoteFetchError(
                        f"response is larger than {max_bytes} bytes"
                    )
                chunks.append(chunk)
            return b"".join(chunks)
    except RemoteError:
        raise
    except urllib.error.HTTPError as exc:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        if exc.code == 429:
            detail = (
                f"rate limited (HTTP 429; Retry-After {retry_after})"
                if retry_after
                else "rate limited (HTTP 429)"
            )
            raise RemoteFetchError(_redact(detail)) from exc
        raise RemoteFetchError(f"HTTP {exc.code} from {host}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RemoteFetchError(_redact(f"request failed: {reason}")) from exc


def fetch_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
    timeout: int = FETCH_TIMEOUT_SECONDS,
) -> Any:
    data = fetch_bytes(url, headers=headers, max_bytes=max_bytes, timeout=timeout)
    return _strict_json(data, "response")


def _nexus_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "Application-Name": TOOL_NAME,
        "Application-Version": TOOL_VERSION,
    }
    key = os.environ.get("NEXUS_API_KEY", "")
    if key:
        headers["apikey"] = key
    return headers


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _clip(value: Any, limit: int, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    clean = "".join(ch for ch in value if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    clean = clean.strip()
    if not clean:
        return fallback
    if len(clean.encode("utf-8")) > limit:
        while clean and len(clean.encode("utf-8")) > limit:
            clean = clean[:-1]
        clean = clean.rstrip()
    return clean or fallback


def _discovery_record(
    *,
    source: str,
    record_id: str,
    name: str,
    version: str,
    author: str,
    summary: str,
    page_url: str,
    installable: bool,
    reason: str,
    kind: str = "",
    runtime: str = "",
    url: str | None = None,
    size: int = 0,
    sha256: str = "",
    entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "source": source,
        "id": record_id,
        "name": name,
        "version": version,
        "author": author,
        "summary": summary,
        "page_url": page_url,
        "kind": kind,
        "runtime": runtime,
        "url": url,
        "size": size,
        "sha256": sha256,
        "installable": installable,
        "reason": reason,
    }
    if entry is not None:
        record["_entry"] = copy.deepcopy(entry)
    return record


def _public_record(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if not key.startswith("_")}


def _browse_nexus(source: dict[str, Any]) -> list[dict[str, Any]]:
    game = source["game"]
    api_base = source["api_base"]
    url = f"{api_base}/v3/games/{game}/trending-mods"
    payload = fetch_json(url, headers=_nexus_headers())
    root: Any = payload
    if isinstance(root, dict) and "data" in root:
        root = root["data"]
    if isinstance(root, dict):
        raw_mods = root.get("mods", [])
    else:
        raw_mods = root
    if not isinstance(raw_mods, list):
        raise RemoteFetchError("Nexus response has no mods list")
    records: list[dict[str, Any]] = []
    for raw in raw_mods[:MAX_FEED_RECORDS]:
        if not isinstance(raw, dict):
            continue
        mod_id = raw.get("mod_id", raw.get("id"))
        if mod_id is None or isinstance(mod_id, bool):
            continue
        mod_id_text = str(mod_id)
        if not mod_id_text.isdigit():
            continue
        name = _clip(raw.get("name", raw.get("title")), mb.MAX_NAME, "Nexus mod")
        version = _clip(
            raw.get("version", raw.get("mod_version")), mb.MAX_VERSION, "unknown"
        )
        author_value = raw.get("author", raw.get("username", raw.get("uploaded_by")))
        if isinstance(author_value, dict):
            author_value = author_value.get("username", author_value.get("name"))
        author = _clip(author_value, mb.MAX_AUTHOR, "unknown")
        summary = _clip(
            raw.get("summary", raw.get("description")),
            mb.MAX_SUMMARY,
            "Nexus mod.",
        )
        page_url = f"https://www.nexusmods.com/{game}/mods/{mod_id_text}"
        supplied_page = raw.get("page_url")
        if isinstance(supplied_page, str) and supplied_page.startswith("https://"):
            try:
                supplied_page = _parse_https_url(supplied_page, "Nexus page URL")
                host = urllib.parse.urlsplit(supplied_page).hostname
                if host and host.lower().endswith("nexusmods.com"):
                    page_url = supplied_page
            except RemoteError:
                pass
        records.append(
            _discovery_record(
                source=source["id"],
                record_id=f"nexus:{game}:{mod_id_text}",
                name=name,
                version=version,
                author=author,
                summary=summary,
                page_url=page_url,
                installable=False,
                reason=NEXUS_REASON,
            )
        )
    return records


def _safe_sha_from_asset(asset: dict[str, Any]) -> tuple[int, str] | None:
    name = asset.get("name")
    url = asset.get("browser_download_url")
    size = asset.get("size")
    digest = asset.get("digest")
    if not isinstance(name, str) or not name.lower().endswith(".zip"):
        return None
    if not isinstance(url, str):
        return None
    if not _is_int(size) or not (1 <= size <= mb.MAX_DOWNLOAD_BYTES):
        return None
    if not isinstance(digest, str):
        return None
    match = GITHUB_DIGEST_RE.fullmatch(digest)
    if not match:
        return None
    try:
        _parse_https_url(url, "GitHub asset URL")
    except RemoteError:
        return None
    return size, match.group(1).lower()


def _github_release_entry(
    source_id: str,
    repo: dict[str, Any],
    release: dict[str, Any] | None,
    latest_error: str = "",
) -> dict[str, Any]:
    full_name = repo.get("full_name")
    owner = repo.get("owner") if isinstance(repo.get("owner"), dict) else {}
    html_url = repo.get("html_url")
    if not isinstance(full_name, str) or not isinstance(html_url, str):
        raise RemoteFetchError("GitHub repository record is malformed")
    try:
        _parse_https_url(html_url, "GitHub repository URL")
    except RemoteError as exc:
        raise RemoteFetchError(f"GitHub repository URL rejected: {exc}") from exc
    name = _clip(repo.get("name"), mb.MAX_NAME, "GitHub mod")
    author = _clip(
        repo.get("author") if isinstance(repo.get("author"), dict) else owner.get("login"),
        mb.MAX_AUTHOR,
        "unknown",
    )
    summary = _clip(
        repo.get("description"), mb.MAX_SUMMARY, "No description."
    )
    version = "latest"
    assets: list[Any] = []
    if isinstance(release, dict):
        version = _clip(release.get("tag_name"), mb.MAX_VERSION, "latest")
        raw_assets = release.get("assets", [])
        if isinstance(raw_assets, list):
            assets = raw_assets
    zip_assets = [
        asset
        for asset in assets
        if isinstance(asset, dict)
        and isinstance(asset.get("name"), str)
        and asset["name"].lower().endswith(".zip")
    ]
    chosen: tuple[dict[str, Any], int, str] | None = None
    for asset in zip_assets:
        parsed = _safe_sha_from_asset(asset)
        if parsed is not None:
            chosen = (asset, parsed[0], parsed[1])
            break

    record_id = f"{source_id}:{full_name}"
    if chosen is not None:
        asset, size, sha256 = chosen
        url = asset["browser_download_url"]
        try:
            _origin_of(url, "GitHub asset URL")
        except RemoteError:
            url = None
        if url is not None:
            return _discovery_record(
                source=source_id,
                record_id=record_id,
                name=name,
                version=version,
                author=author,
                summary=summary,
                page_url=html_url,
                installable=True,
                reason="",
                kind="vimod",
                runtime="vimodloader",
                url=url,
                size=size,
                sha256=sha256,
            )
    if latest_error:
        reason = "release lookup failed"
    elif release is None:
        reason = "no published release"
    elif not zip_assets:
        reason = "no zip release asset"
    elif all(
        isinstance(asset.get("digest"), str)
        and not GITHUB_DIGEST_RE.fullmatch(asset["digest"])
        for asset in zip_assets
    ):
        reason = "asset digest is not sha256"
    else:
        reason = "asset has no sha256 digest"
    return _discovery_record(
        source=source_id,
        record_id=record_id,
        name=name,
        version=version,
        author=author,
        summary=summary,
        page_url=html_url,
        installable=False,
        reason=reason,
    )


def _browse_github_topic(source: dict[str, Any]) -> list[dict[str, Any]]:
    api_base = source["api_base"]
    headers = _github_headers()
    seen_repos: set[str] = set()
    records: list[dict[str, Any]] = []
    for topic in source["topics"]:
        query = urllib.parse.urlencode(
            {
                "q": f"topic:{topic}",
                "per_page": str(source["per_page"]),
                "page": "1",
            }
        )
        payload = fetch_json(f"{api_base}/search/repositories?{query}", headers=headers)
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise RemoteFetchError("GitHub search response has no items list")
        for repo in payload["items"]:
            if len(records) >= MAX_GITHUB_REPOS:
                break
            if not isinstance(repo, dict):
                continue
            full_name = repo.get("full_name")
            if not isinstance(full_name, str) or full_name in seen_repos:
                continue
            seen_repos.add(full_name)
            release: dict[str, Any] | None = None
            latest_error = ""
            release_url = f"{api_base}/repos/{full_name}/releases/latest"
            try:
                raw_release = fetch_json(release_url, headers=headers)
                if isinstance(raw_release, dict):
                    release = raw_release
            except RemoteFetchError as exc:
                if "HTTP 404" not in exc.message:
                    latest_error = exc.message
            try:
                records.append(
                    _github_release_entry(source["id"], repo, release, latest_error)
                )
            except RemoteFetchError as exc:
                records.append(
                    _discovery_record(
                        source=source["id"],
                        record_id=f"{source['id']}:{full_name}",
                        name=_clip(repo.get("name"), mb.MAX_NAME, "GitHub mod"),
                        version="latest",
                        author="unknown",
                        summary="No description.",
                        page_url="https://github.com/",
                        installable=False,
                        reason=f"repository skipped: {exc.message}",
                    )
                )
    return records


def _fetch_catalog_feed_doc(url: str) -> tuple[dict[str, Any], mb.Catalog]:
    url = _parse_https_url(url, "catalog feed URL")
    data = fetch_bytes(url, max_bytes=MAX_CATALOG_BYTES)
    try:
        catalog = mb.parse_catalog_bytes(data)
    except mb.ModBrowserError as exc:
        raise RemoteFetchError(f"invalid catalog feed: {exc.message}") from exc
    doc = _strict_json(data, "catalog feed")
    if not isinstance(doc, dict):
        raise RemoteFetchError("catalog feed has no root object")
    return doc, catalog


def _browse_catalog_feed(source: dict[str, Any]) -> list[dict[str, Any]]:
    doc, catalog = _fetch_catalog_feed_doc(source["url"])
    raw_mods = doc["mods"]
    records: list[dict[str, Any]] = []
    for index, entry in enumerate(catalog.entries):
        raw_entry = raw_mods[index]
        if entry.total_size <= 0 or entry.total_size > mb.MAX_PACKAGE_BYTES:
            reason = "catalog entry has no usable size"
            installable = False
        else:
            reason = ""
            installable = True
        page_url = entry.source_page or entry.url
        if page_url is None and entry.files:
            page_url = entry.files[0].url
        if page_url is None or not page_url.startswith("https://"):
            page_url = source["url"]
        records.append(
            _discovery_record(
                source=source["id"],
                record_id=f"{source['id']}:{entry.id}",
                name=entry.name,
                version=entry.version,
                author=entry.author,
                summary=entry.summary,
                page_url=page_url,
                installable=installable,
                reason=reason,
                kind=entry.kind,
                runtime=entry.runtime or "rs-loader",
                url=entry.url,
                size=entry.total_size,
                sha256=entry.sha256 or "",
                entry=raw_entry if installable else None,
            )
        )
    return records


def browse_sources(
    config: dict[str, Any],
    source_ids: Iterable[str] | None = None,
) -> BrowseResult:
    """Browse the enabled sources. A failing source goes into result.errors."""
    normalized = validate_source_config_doc(config)
    wanted = set(source_ids) if source_ids is not None else None
    known = {source["id"] for source in normalized["sources"]}
    if wanted is not None:
        unknown = sorted(wanted - known)
        if unknown:
            raise SourceConfigError(f"unknown source id: {unknown[0]}")
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for source in normalized["sources"]:
        if not source["enabled"]:
            continue
        if wanted is not None and source["id"] not in wanted:
            continue
        try:
            if source["type"] == "nexus":
                found = _browse_nexus(source)
            elif source["type"] == "github_topic":
                found = _browse_github_topic(source)
            else:
                found = _browse_catalog_feed(source)
            records.extend(found)
        except (RemoteError, mb.ModBrowserError) as exc:
            message = exc.message if hasattr(exc, "message") else str(exc)
            errors.append(
                {
                    "source": source["id"],
                    "code": getattr(exc, "code", "REMOTE"),
                    "message": _redact(message),
                }
            )
        except Exception as exc:  # never let one source stop the others
            errors.append(
                {
                    "source": source["id"],
                    "code": "REMOTE",
                    "message": _redact(f"source failed: {type(exc).__name__}"),
                }
            )
    return BrowseResult(records=records, errors=errors)


def _local_id(raw: str, taken: set[str]) -> str:
    value = raw.split(":", 1)[1] if ":" in raw else raw
    value = value.lower()
    value = re.sub(r"[^a-z0-9._-]+", "-", value)
    value = re.sub(r"-{2,}", "-", value).strip("-._")
    value = value[:32]
    if len(value) < 2:
        value = f"mod-{value}" if value else "mod"
        value = value[:32]
    if not value[0].isalnum():
        value = f"m{value}"[:32]
    if value in RESERVED_NAMES:
        value = f"{value}-mod"[:32]
    base = value
    counter = 2
    while value in taken or value in RESERVED_NAMES or len(value) < 2:
        suffix = f"-{counter}"
        value = f"{base[: 32 - len(suffix)]}{suffix}"
        counter += 1
    return value


def _entry_for_record(
    record: dict[str, Any], mod_id: str
) -> dict[str, Any]:
    raw_entry = record.get("_entry")
    if isinstance(raw_entry, dict):
        entry = copy.deepcopy(raw_entry)
        entry["id"] = mod_id
        return entry
    entry: dict[str, Any] = {
        "id": mod_id,
        "name": _clip(record.get("name"), mb.MAX_NAME, "Remote mod"),
        "version": _clip(record.get("version"), mb.MAX_VERSION, "latest"),
        "author": _clip(record.get("author"), mb.MAX_AUTHOR, "unknown"),
        "summary": _clip(record.get("summary"), mb.MAX_SUMMARY, "No description."),
        "kind": record.get("kind"),
    }
    if isinstance(record.get("runtime"), str) and record["runtime"]:
        entry["runtime"] = record["runtime"]
    kind = entry["kind"]
    if kind == "vehicle_pack":
        raise RemoteError("vehicle_pack entries need a validated catalog feed")
    entry["url"] = record.get("url")
    entry["size"] = record.get("size")
    if not isinstance(record.get("sha256"), str) or not SHA256_RE.fullmatch(
        record["sha256"].lower()
    ):
        raise RemoteError(f"installable record {record.get('id')!r} has no SHA-256")
    entry["sha256"] = record["sha256"].lower()
    page_url = record.get("page_url")
    if isinstance(page_url, str) and page_url.startswith("https://"):
        try:
            _parse_https_url(page_url, "source_page")
            entry["source_page"] = page_url
        except RemoteError:
            pass
    return entry


def _urls_of_entry(entry: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    if isinstance(entry.get("url"), str):
        urls.append(entry["url"])
    files = entry.get("files")
    if isinstance(files, list):
        for item in files:
            if isinstance(item, dict) and isinstance(item.get("url"), str):
                urls.append(item["url"])
    return urls


def _origins_for_entries(
    entries: list[dict[str, Any]], extra_origins: Iterable[str] | None
) -> list[str]:
    origins: list[str] = []
    if extra_origins:
        for origin in extra_origins:
            if not isinstance(origin, str):
                raise RemoteError("origin must be a string")
            clean = origin.rstrip("/")
            if clean not in origins:
                origins.append(clean)
    for entry in entries:
        for url in _urls_of_entry(entry):
            if not isinstance(url, str):
                raise RemoteError(f"entry {entry.get('id')!r} has an invalid URL")
            try:
                origin = _origin_of(url, f"entry {entry.get('id')!r} URL")
            except RemoteError as exc:
                raise RemoteError(str(exc)) from exc
            if origin not in origins:
                origins.append(origin)
    if not origins:
        origins.append("https://github.com")
    if len(origins) > mb.MAX_ORIGINS:
        raise RemoteError(
            f"too many origins ({len(origins)}); catalog allows {mb.MAX_ORIGINS}"
        )
    return origins


def build_catalog_document(
    records: Iterable[dict[str, Any]],
    origins: Iterable[str] | None = None,
    limits: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and validate an rs-modbrowser-catalog/2 doc from installable records."""
    limit_doc: dict[str, Any] = {
        "max_download_bytes": mb.MAX_DOWNLOAD_BYTES,
        "max_package_bytes": mb.MAX_PACKAGE_BYTES,
        "timeout_seconds": mb.MAX_TIMEOUT_SECONDS,
        "max_entries": 64,
    }
    if limits:
        extra = set(limits) - set(limit_doc)
        if extra:
            raise RemoteError(f"unknown limit field {sorted(extra)[0]}")
        limit_doc.update(limits)
    taken: set[str] = set()
    entries: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict) or not record.get("installable"):
            continue
        raw_id = record.get("id")
        if not isinstance(raw_id, str) or not raw_id:
            raise RemoteError("installable record has no id")
        if record.get("_entry") is None:
            if not isinstance(record.get("url"), str):
                raise RemoteError(f"installable record {raw_id!r} has no URL")
            if not _is_int(record.get("size")) or not (
                1 <= record["size"] <= mb.MAX_DOWNLOAD_BYTES
            ):
                raise RemoteError(f"installable record {raw_id!r} has a bad size")
            if not isinstance(record.get("kind"), str) or record["kind"] not in (
                {"decl", "pcm", "rsmod", "vimod"}
            ):
                raise RemoteError(f"installable record {raw_id!r} has a bad kind")
        mod_id = _local_id(raw_id, taken)
        taken.add(mod_id)
        entries.append(_entry_for_record(record, mod_id))
    if len(entries) > limit_doc["max_entries"] and limit_doc["max_entries"] < mb.MAX_ENTRIES:
        limit_doc["max_entries"] = min(mb.MAX_ENTRIES, len(entries))
    doc = {
        "schema": mb.SCHEMA,
        "allowed_origins": _origins_for_entries(entries, origins),
        "limits": limit_doc,
        "mods": entries,
    }
    try:
        mb.validate_catalog_document(doc)
    except mb.ModBrowserError as exc:
        raise RemoteError(f"built catalog is invalid: {exc.message}") from exc
    return doc


def merge_catalog_documents(docs: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Merge validated catalogs, keeping the first entry for a duplicate id."""
    origins: list[str] = []
    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    limits = {
        "max_download_bytes": 1,
        "max_package_bytes": 1,
        "timeout_seconds": 1,
        "max_entries": 64,
    }
    for index, doc in enumerate(docs):
        try:
            catalog = mb.validate_catalog_document(doc)
        except mb.ModBrowserError as exc:
            raise RemoteError(f"catalog {index} is invalid: {exc.message}") from exc
        for origin in catalog.origins:
            if origin not in origins:
                origins.append(origin)
        limits["max_download_bytes"] = max(
            limits["max_download_bytes"], catalog.max_download_bytes
        )
        limits["max_package_bytes"] = max(
            limits["max_package_bytes"], catalog.max_package_bytes
        )
        limits["timeout_seconds"] = max(
            limits["timeout_seconds"], catalog.timeout_seconds
        )
        limits["max_entries"] = max(limits["max_entries"], catalog.max_entries)
        for raw in doc["mods"]:
            mod_id = raw["id"]
            if mod_id in seen_ids:
                continue
            seen_ids.add(mod_id)
            entries.append(copy.deepcopy(raw))
    if len(entries) > limits["max_entries"]:
        limits["max_entries"] = min(mb.MAX_ENTRIES, len(entries))
    if len(entries) > mb.MAX_ENTRIES:
        raise RemoteError(f"merged catalog has more than {mb.MAX_ENTRIES} entries")
    if not origins:
        origins.append("https://github.com")
    merged = {
        "schema": mb.SCHEMA,
        "allowed_origins": origins[: mb.MAX_ORIGINS],
        "limits": limits,
        "mods": entries,
    }
    try:
        mb.validate_catalog_document(merged)
    except mb.ModBrowserError as exc:
        raise RemoteError(f"merged catalog is invalid: {exc.message}") from exc
    return merged


def _atomic_write_json(path: Path, doc: dict[str, Any]) -> None:
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=".rs-modbrowser-remote-", dir=str(path.parent)
        )
        temp_path = Path(temp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                json.dump(doc, out, indent=2)
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, path)
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                if "temp_path" in locals() and temp_path.exists():
                    temp_path.unlink()
            except OSError:
                pass
    except OSError as exc:
        raise RemoteError(f"cannot write {path}: {exc}") from exc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Browse remote mod sources and import verified catalogs.",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    browse = sub.add_parser("browse", help="list mods from remote sources")
    browse.add_argument("--config", help="source config JSON (default: built-in)")
    browse.add_argument("--source", action="append", dest="sources", help="limit to source id")
    browse.add_argument("--json", action="store_true", help="emit JSON")

    import_feed = sub.add_parser("import-feed", help="fetch and save one catalog feed")
    import_feed.add_argument("url", help="HTTPS URL of an rs-modbrowser-catalog/2 feed")
    import_feed.add_argument("--out", required=True, help="output catalog path")
    import_feed.add_argument("--config", help="unused; accepted for CLI consistency")

    collect = sub.add_parser("collect", help="browse sources and write a merged catalog")
    collect.add_argument("--config", help="source config JSON (default: built-in)")
    collect.add_argument("--out", default="catalog/remote.json", help="output catalog path")
    collect.add_argument("--source", action="append", dest="sources", help="limit to source id")
    collect.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def _print_browse_table(records: list[dict[str, Any]], errors: list[dict[str, str]]) -> None:
    for record in records:
        state = "installable" if record["installable"] else "discovery"
        reason = f"\t{record['reason']}" if record["reason"] else ""
        print(
            f"{record['id']}\t{state}\t{record['name']}\t"
            f"{record['version']}\t{record['page_url']}{reason}"
        )
    for error in errors:
        print(f"error {error['source']}: {error['code']}: {error['message']}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "browse":
            config = (
                load_source_config(args.config)
                if args.config
                else default_source_config()
            )
            result = browse_sources(config, args.sources)
            if args.json:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "records": [_public_record(r) for r in result.records],
                            "errors": result.errors,
                        }
                    )
                )
            else:
                _print_browse_table(result.records, result.errors)
            return 0
        if args.command == "import-feed":
            doc, _catalog = _fetch_catalog_feed_doc(args.url)
            _atomic_write_json(Path(args.out), doc)
            print(f"wrote {args.out}")
            return 0
        if args.command == "collect":
            config = (
                load_source_config(args.config)
                if args.config
                else default_source_config()
            )
            result = browse_sources(config, args.sources)
            installable = [r for r in result.records if r["installable"]]
            doc = build_catalog_document(installable)
            _atomic_write_json(Path(args.out), doc)
            summary = {
                "ok": True,
                "sources": len(config["sources"]),
                "discovered": len(result.records),
                "installable": len(installable),
                "written": len(doc["mods"]),
                "out": str(args.out),
                "errors": result.errors,
            }
            if args.json:
                print(json.dumps(summary))
            else:
                print(
                    f"discovered {summary['discovered']} mod(s), "
                    f"{summary['installable']} installable, wrote {summary['out']}"
                )
                for error in result.errors:
                    print(
                        f"error {error['source']}: {error['code']}: {error['message']}",
                        file=sys.stderr,
                    )
            return 0
    except (RemoteError, mb.ModBrowserError) as exc:
        message = exc.message if hasattr(exc, "message") else str(exc)
        print(f"error {getattr(exc, 'code', 'REMOTE')}: {_redact(message)}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error IO: {_redact(str(exc))}", file=sys.stderr)
        return 4
    return 2


if __name__ == "__main__":
    sys.exit(main())
