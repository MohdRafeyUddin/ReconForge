"""Historical URL fallback provider.

Collects known/archived URLs when the primary archive tools (GAU / Waymore)
return nothing. Sources, in quality order:

  * urlscan.io search API (page URLs from real browser scans)
  * urlscan.io result documents when URLSCAN_API_KEY is set (every request
    URL of each scan: JS bundles, XHR/API endpoints, assets)
  * Wayback Machine CDX API directly (patient timeout; GAU's internal
    timeouts are too aggressive for large hosts)
  * Common Crawl index (best effort)

Emits ``url_event`` items in the same shape used by GAU/Waymore so the URL
Merge Engine, Uro, the Historical URLs tab and screenshot selection pick
them up. All URLs are host- and scope-filtered.
"""

import json
import logging
import os
import time
from typing import Any, AsyncGenerator, Dict, List, Optional, Set
from urllib.parse import unquote, urlparse

import httpx

from app.core.scope import is_in_scope
from app.providers.base import BaseProvider

logger = logging.getLogger("reconforge.providers.historical_fallback")

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconForge/1.0"
MAX_URLS = 1000
MAX_HOSTS = 3
TIME_BUDGET_SECONDS = 150.0
CDX_ROW_LIMIT = 5000
# Optional: with a urlscan.io API key the full request list of each scan can be
# pulled (JS files, API calls), which yields a much deeper attack surface.
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "").strip()
MAX_URLSCAN_RESULTS = 20


def _hostname(url: str) -> str:
    try:
        return (urlparse(str(url or "")).hostname or "").lower()
    except Exception:
        return ""


def normalize_candidate(url: str) -> str:
    """Returns a clean absolute http(s) URL without a fragment, or ""."""
    value = str(url or "").strip()
    if not value.lower().startswith(("http://", "https://")):
        return ""
    try:
        parsed = urlparse(value)
    except Exception:
        return ""
    if not parsed.hostname:
        return ""
    return value.split("#", 1)[0]


def is_noisy_candidate(url: str) -> bool:
    """Rejects malformed archived links (HTML fragments serialized into URLs,
    encoded quotes/backslashes, control characters)."""
    if len(url) > 3000:
        return True
    lowered = url.lower()
    if "%22" in lowered or "%5c" in lowered:
        return True
    try:
        decoded = unquote(url)
    except Exception:
        decoded = url
    return any(ch in decoded for ch in ('"', "\\", "\x00", "\r", "\n", "\t"))


def extract_urlscan_urls(payload: Dict[str, Any], hosts: Set[str]) -> List[str]:
    """Pulls page/task URLs from a urlscan.io search response, host-filtered."""
    found: List[str] = []
    for result in (payload or {}).get("results") or []:
        if not isinstance(result, dict):
            continue
        page = result.get("page") or {}
        task = result.get("task") or {}
        for candidate in (page.get("url"), task.get("url")):
            url = normalize_candidate(candidate)
            if url and _hostname(url) in hosts:
                found.append(url)
    return found


def extract_urlscan_result_urls(payload: Dict[str, Any], hosts: Set[str]) -> List[str]:
    """Extracts every request URL from a urlscan.io result document."""
    data = (payload or {}).get("data") or {}
    requests = data.get("requests") if isinstance(data, dict) else None
    if not isinstance(requests, list):
        return []
    found: List[str] = []
    for item in requests:
        if not isinstance(item, dict):
            continue
        request = item.get("request") or {}
        inner = request.get("request") if isinstance(request, dict) else {}
        candidates = [
            (inner or {}).get("url") if isinstance(inner, dict) else None,
            request.get("url") if isinstance(request, dict) else None,
            item.get("url"),
        ]
        for candidate in candidates:
            url = normalize_candidate(candidate)
            if url and _hostname(url) in hosts:
                found.append(url)
    return found


def extract_commoncrawl_urls(body: str, hosts: Set[str]) -> List[str]:
    """Parses newline-delimited Common Crawl index JSON, host-filtered."""
    found: List[str] = []
    for line in str(body or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except Exception:
            continue
        url = normalize_candidate(record.get("url"))
        if url and _hostname(url) in hosts:
            found.append(url)
    return found


def extract_cdx_urls(body: str, hosts: Set[str]) -> List[str]:
    """Parses a Wayback CDX JSON response (array of [original, ...] rows)."""
    body = str(body or "").strip()
    if not body:
        return []
    try:
        rows = json.loads(body)
    except Exception:
        return []
    if not isinstance(rows, list):
        return []
    found: List[str] = []
    for row in rows:
        if not isinstance(row, list) or not row:
            continue
        candidate = row[0]
        if not isinstance(candidate, str):
            continue
        url = normalize_candidate(candidate)
        if url and _hostname(url) in hosts:
            found.append(url)
    return found


class HistoricalFallbackProvider(BaseProvider):
    @property
    def name(self) -> str:
        return "historical_fallback"

    @property
    def description(self) -> str:
        return (
            "Fallback historical URL collection from urlscan.io, Wayback CDX "
            "and Common Crawl when GAU/Waymore return no URLs."
        )

    async def discover(
        self,
        seed_domains: List[str],
        scope: Optional[Dict[str, List[str]]] = None,
        **kwargs: Any,
    ) -> AsyncGenerator[Dict[str, Any], None]:
        hosts: List[str] = []
        for seed in seed_domains or []:
            raw = str(seed or "").strip().lower()
            if not raw:
                continue
            host = _hostname(raw if "://" in raw else f"https://{raw}")
            if host and host not in hosts:
                hosts.append(host)
        hosts = hosts[:MAX_HOSTS]

        yield {
            "type": "log",
            "message": "\n========== Historical URL Fallback (urlscan.io + Wayback CDX + Common Crawl) ==========",
        }
        if not hosts:
            yield {"type": "log", "message": "[!] Historical fallback skipped: no host targets."}
            yield {"type": "scan_summary", "provider": self.name, "status": "SKIPPED", "count": 0}
            return

        yield {
            "type": "log",
            "message": (
                "[*] GAU/Waymore returned no URLs; querying urlscan.io, "
                f"Wayback CDX and Common Crawl for {len(hosts)} host(s)..."
            ),
        }

        host_set = set(hosts)
        base_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        urlscan_headers = dict(base_headers)
        if URLSCAN_API_KEY:
            urlscan_headers["API-Key"] = URLSCAN_API_KEY
        seen: Set[str] = set()
        wayback_found = 0
        urlscan_found = 0
        commoncrawl_found = 0
        deadline = time.monotonic() + TIME_BUDGET_SECONDS

        def emit(url: str, source: str) -> Dict[str, Any]:
            parsed = urlparse(url)
            return {
                "type": "url_event",
                "data": {
                    "url": url,
                    "original_url": url,
                    "source": source,
                    "has_params": bool(parsed.query),
                    "extension": os.path.splitext(parsed.path)[1].lstrip(".").lower(),
                    "discovered_at": int(time.time()),
                },
            }

        def accept(url: str) -> bool:
            if not url or url in seen or len(seen) >= MAX_URLS:
                return False
            if is_noisy_candidate(url):
                return False
            if scope and not is_in_scope(url, scope):
                return False
            return True

        async with httpx.AsyncClient(
            timeout=12.0, headers=base_headers, follow_redirects=True
        ) as client:
            # Common Crawl: resolve the latest index API once (best effort).
            cc_api: str = ""
            try:
                coll = await client.get(
                    "https://index.commoncrawl.org/collinfo.json", timeout=8.0
                )
                if coll.status_code == 200:
                    data = coll.json()
                    if isinstance(data, list) and data and isinstance(data[0], dict):
                        cc_api = str(
                            data[0].get("cdx-api") or data[0].get("api") or ""
                        )
            except Exception as exc:
                logger.debug("Common Crawl collinfo unavailable: %s", exc)

            for host in hosts:
                if len(seen) >= MAX_URLS:
                    break

                # 1) urlscan.io search API (no key required). High-quality
                #    page URLs collected by real browsers.
                scan_ids: List[str] = []
                try:
                    resp = await client.get(
                        "https://urlscan.io/api/v1/search/",
                        params={"q": f"domain:{host}", "size": 100},
                        headers=urlscan_headers,
                        timeout=12.0,
                    )
                    if resp.status_code == 200:
                        payload = resp.json()
                        for url in extract_urlscan_urls(payload, host_set):
                            if not accept(url):
                                if len(seen) >= MAX_URLS:
                                    break
                                continue
                            seen.add(url)
                            urlscan_found += 1
                            yield emit(url, "urlscan")
                        for result in (payload.get("results") or [])[:MAX_URLSCAN_RESULTS]:
                            sid = str(
                                result.get("_id")
                                or (result.get("task") or {}).get("uuid")
                                or ""
                            ).strip()
                            if sid and sid not in scan_ids:
                                scan_ids.append(sid)
                        yield {
                            "type": "log",
                            "message": (
                                f"[+] urlscan.io: {urlscan_found} URL(s) so far "
                                f"for {host} ({len(scan_ids)} scan(s) indexed)"
                            ),
                        }
                    else:
                        yield {
                            "type": "log",
                            "message": (
                                f"[!] urlscan.io returned HTTP {resp.status_code} "
                                f"for {host}"
                            ),
                        }
                except Exception as exc:
                    yield {
                        "type": "log",
                        "message": f"[!] urlscan.io query failed for {host}: {exc}",
                    }

                # 2) urlscan.io full request lists (API key required): brings
                #    in JS bundles, XHR/API endpoints and assets seen by real
                #    browsers — the deepest passive signal available.
                if scan_ids:
                    if not URLSCAN_API_KEY:
                        yield {
                            "type": "log",
                            "message": (
                                "[*] Set URLSCAN_API_KEY to also extract every "
                                "request URL from these scans (JS/API endpoints)."
                            ),
                        }
                    else:
                        deep_before = urlscan_found
                        for sid in scan_ids:
                            if len(seen) >= MAX_URLS:
                                break
                            try:
                                result = await client.get(
                                    f"https://urlscan.io/api/v1/result/{sid}/",
                                    headers=urlscan_headers,
                                    timeout=15.0,
                                )
                                if result.status_code == 200:
                                    for url in extract_urlscan_result_urls(
                                        result.json(), host_set
                                    ):
                                        if not accept(url):
                                            if len(seen) >= MAX_URLS:
                                                break
                                            continue
                                        seen.add(url)
                                        urlscan_found += 1
                                        yield emit(url, "urlscan")
                            except Exception as exc:
                                logger.debug(
                                    "urlscan.io result fetch failed for %s: %s",
                                    sid,
                                    exc,
                                )
                        yield {
                            "type": "log",
                            "message": (
                                f"[+] urlscan.io request lists: "
                                f"{urlscan_found - deep_before} extra URL(s) "
                                f"from {len(scan_ids)} scan(s)"
                            ),
                        }

                # 3) Wayback Machine CDX directly. A patient request succeeds
                #    where GAU's internal timeouts give up on large hosts.
                remaining = deadline - time.monotonic()
                if remaining >= 15 and len(seen) < MAX_URLS:
                    try:
                        cdx = await client.get(
                            "https://web.archive.org/cdx/search/cdx",
                            params={
                                "url": f"{host}/*",
                                "output": "json",
                                "fl": "original",
                                "collapse": "urlkey",
                                "limit": CDX_ROW_LIMIT,
                            },
                            timeout=min(75.0, remaining),
                        )
                        if cdx.status_code == 200:
                            for url in extract_cdx_urls(cdx.text, {host}):
                                if not accept(url):
                                    if len(seen) >= MAX_URLS:
                                        break
                                    continue
                                seen.add(url)
                                wayback_found += 1
                                yield emit(url, "wayback")
                            yield {
                                "type": "log",
                                "message": (
                                    f"[+] Wayback CDX: {wayback_found} URL(s) so far "
                                    f"for {host}"
                                ),
                            }
                        else:
                            yield {
                                "type": "log",
                                "message": (
                                    f"[!] Wayback CDX returned HTTP "
                                    f"{cdx.status_code} for {host}"
                                ),
                            }
                    except Exception as exc:
                        yield {
                            "type": "log",
                            "message": f"[!] Wayback CDX query failed for {host}: {exc}",
                        }

                # 4) Common Crawl index (only while results are still thin —
                #    its index queries are often slow or unavailable).
                if cc_api and len(seen) < 25 and len(seen) < MAX_URLS:
                    try:
                        idx = await client.get(
                            cc_api,
                            params={
                                "url": f"{host}/*",
                                "output": "json",
                                "limit": 100,
                            },
                            timeout=15.0,
                        )
                        if idx.status_code == 200:
                            for url in extract_commoncrawl_urls(idx.text, {host}):
                                if not accept(url):
                                    if len(seen) >= MAX_URLS:
                                        break
                                    continue
                                seen.add(url)
                                commoncrawl_found += 1
                                yield emit(url, "commoncrawl")
                            yield {
                                "type": "log",
                                "message": (
                                    f"[+] Common Crawl: {commoncrawl_found} URL(s) "
                                    f"so far for {host}"
                                ),
                            }
                        else:
                            yield {
                                "type": "log",
                                "message": (
                                    f"[!] Common Crawl returned HTTP "
                                    f"{idx.status_code} for {host}"
                                ),
                            }
                    except Exception as exc:
                        yield {
                            "type": "log",
                            "message": f"[!] Common Crawl query failed for {host}: {exc}",
                        }
                elif not cc_api:
                    yield {
                        "type": "log",
                        "message": "[!] Common Crawl index unavailable; skipped.",
                    }

        total = len(seen)
        yield {
            "type": "log",
            "message": (
                f"[√] Historical fallback completed: {total} URL(s) "
                f"(urlscan.io: {urlscan_found}, wayback: {wayback_found}, "
                f"Common Crawl: {commoncrawl_found})"
            ),
        }
        yield {
            "type": "scan_summary",
            "provider": self.name,
            "status": "completed",
            "count": total,
        }
