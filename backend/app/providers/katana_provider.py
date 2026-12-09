"""Internal Katana provider for web crawling and endpoint discovery.

Katana is executed internally as part of the Unified Discovery pipeline
after HTTPX. It crawls only LIVE hosts (using their probed HTTP/HTTPS URLs).
"""

import asyncio
import json
import logging
import os
import platform
import subprocess
import tempfile
import time
from collections import defaultdict
from typing import AsyncGenerator, Dict, Any, List, Optional
import re
from urllib.parse import urlparse, urljoin, unquote

from app.providers.base import BaseProvider
from app.core.scope import build_scope_regex, is_in_scope

logger = logging.getLogger("reconforge.providers.katana")

IGNORED_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css",
    "woff", "woff2", "ttf", "eot", "otf", "mp3", "mp4", "avi",
    "mov", "webm", "zip", "rar", "7z"
}

def is_ignored_resource(url_str: str) -> bool:
    try:
        parsed = urlparse(url_str)
        path = parsed.path.lower()
        if "." in path:
            ext = path.rsplit(".", 1)[-1]
            if ext in IGNORED_EXTENSIONS:
                return True
    except Exception:
        pass
    return False

def normalize_url(url_str: str) -> Optional[str]:
    if not url_str or not isinstance(url_str, str):
        return None
    try:
        # Decode malformed escaped paths/parameters
        decoded = unquote(url_str.strip())
        
        # Replace backslashes in paths with forward slashes (e.g., %5C)
        decoded = decoded.replace("\\", "/")
        
        parsed = urlparse(decoded)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        
        if not scheme or not netloc:
            return None # Reject malformed
            
        path = parsed.path
        # Collapse duplicate slashes
        while "//" in path:
            path = path.replace("//", "/")
            
        # Remove trailing slash except for root path "/"
        if path.endswith("/") and len(path) > 1:
            path = path.rstrip("/")
            
        # Reconstruct normalized URL
        normalized = f"{scheme}://{netloc}{path}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        return normalized
    except Exception:
        return None

KATANA_EXCLUDED_EXTENSIONS = (
    "png,jpg,jpeg,gif,svg,webp,ico,css,woff,woff2,ttf,eot,otf,"
    "mp3,mp4,avi,mov,webm,zip,rar,7z"
)

KATANA_OPTION_LIMITS = {
    "depth": (2, 1, 5),
    "concurrency": (10, 1, 50),
    "timeout": (10, 1, 60),
    "max_duration_seconds": (0, 0, 7200),
    "max_hosts": (50, 1, 1000),
}

KATANA_CRAWL_SCOPES = ("all", "representatives", "top_n")


def normalize_katana_options(options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Clamps project-supplied Katana crawl options to safe ranges."""
    raw = options or {}

    def _int(name: str) -> int:
        default, lo, hi = KATANA_OPTION_LIMITS[name]
        try:
            value = int(raw.get(name, default))
        except (TypeError, ValueError):
            return default
        return max(lo, min(value, hi))

    crawl_scope = str(raw.get("crawl_scope") or "all").strip().lower()
    if crawl_scope not in KATANA_CRAWL_SCOPES:
        crawl_scope = "all"

    return {
        "depth": _int("depth"),
        "concurrency": _int("concurrency"),
        "timeout": _int("timeout"),
        "max_duration_seconds": _int("max_duration_seconds"),
        "crawl_scope": crawl_scope,
        "max_hosts": _int("max_hosts"),
    }


def select_katana_targets(
    live_urls: List[str],
    representative_domains: Optional[Any] = None,
    options: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Selects which live URLs Katana should crawl for a full scan.

    ``all`` keeps every live host; ``representatives`` limits to clustering
    representatives; ``top_n`` keeps the first N sorted live URLs.
    """
    targets = list(dict.fromkeys(u for u in (live_urls or []) if u))
    opts = normalize_katana_options(options)
    scope = opts["crawl_scope"]

    if scope == "representatives" and representative_domains:
        reps = {
            str(domain).strip().lower()
            for domain in representative_domains
            if domain
        }
        selected: List[str] = []
        for url in targets:
            host = (urlparse(url).hostname or "").lower()
            if not host:
                continue
            if host in reps or any(host.endswith("." + rep) for rep in reps):
                selected.append(url)
        if selected:
            targets = selected

    elif scope == "top_n":
        targets = targets[: opts["max_hosts"]]

    return targets


def build_katana_flags(
    input_path: str,
    rate_limit: Optional[int],
    options: Dict[str, Any],
    custom_headers: Optional[Dict[str, str]] = None,
    scope: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Builds the Katana flag list for a single batch crawl."""
    flags = [
        "-list", input_path,    # One process for all live URLs
        "-jc",                  # Enable JavaScript crawling
        "-fx",                  # Enable automatic form extraction
        "-j",                   # Output JSONL format
        "-silent",
        "-duc",                 # Disable update check
        "-d", str(options["depth"]),
        "-c", str(options["concurrency"]),
        "-rl", str(rate_limit or 100),
        "-timeout", str(options["timeout"]),
        "-ef", KATANA_EXCLUDED_EXTENSIONS,
    ]
    if custom_headers:
        for hk, hv in custom_headers.items():
            if hk and hv:
                flags.extend(["-H", f"{hk}: {hv}"])
    if scope:
        in_rules = [r for r in (scope.get("in_scope") or []) if r and r.strip()]
        out_rules = [r for r in (scope.get("out_of_scope") or []) if r and r.strip()]
        cs_regex = build_scope_regex(in_rules)
        if cs_regex:
            flags.extend(["-cs", cs_regex])
        cos_regex = build_scope_regex(out_rules)
        if cos_regex:
            flags.extend(["-cos", cos_regex])
        flags.extend(["-fs", "dn"])
    return flags


def classify_endpoint(url_str: str) -> str:
    try:
        parsed = urlparse(url_str)
        path = parsed.path.lower()
        query = parsed.query.lower()
        combined = f"{path}?{query}" if query else path
        
        if any(kw in combined for kw in ["login", "signin", "auth", "oauth", "session"]):
            return "Login"
        if any(kw in combined for kw in ["register", "signup", "join", "create-account"]):
            return "Register"
        if any(kw in combined for kw in ["graphql", "gql"]):
            return "GraphQL"
        if any(kw in combined for kw in ["api", "v1", "v2", "v3", "rest", "endpoint", "json"]):
            return "API"
        if any(kw in combined for kw in ["admin", "dashboard", "portal", "console", "manager", "root"]):
            return "Admin"
        if any(kw in combined for kw in ["doc", "docs", "help", "guide", "manual", "faq"]):
            return "Documentation"
        if path.endswith((".js", ".mjs")):
            return "Static JS"
        if any(kw in combined for kw in ["form", "contact", "submit", "feedback"]):
            return "Forms"
        return "Other"
    except Exception:
        return "Other"


class KatanaProvider(BaseProvider):
    @property
    def name(self) -> str:
        return "Katana"

    @property
    def description(self) -> str:
        return "Internal web crawler and endpoint discovery tool for LIVE HTTP/HTTPS hosts."

    @staticmethod
    def _windows_path_to_wsl(path: str) -> str:
        drive, rest = os.path.splitdrive(os.path.abspath(path))
        drive_letter = drive.rstrip(":").lower()
        rest = rest.replace("\\", "/")
        return f"/mnt/{drive_letter}{rest}"

    async def discover(
        self,
        seed_domains: List[str],
        rate_limit: Optional[int] = None,
        custom_headers: Optional[Dict[str, str]] = None,
        scope: Optional[Dict[str, Any]] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> AsyncGenerator[Dict[str, Any], None]:
        # seed_domains here represents target URLs (e.g. http://host or https://host)
        targets = list(dict.fromkeys(t.strip() for t in seed_domains if t and t.strip()))
        crawl_options = normalize_katana_options(options)

        yield {"type": "log", "message": "\n========== Katana =========="}
        yield {"type": "log", "message": "Launching Katana..."}
        yield {"type": "log", "message": f"Crawling {len(targets)} LIVE targets..."}

        if not targets:
            msg = "Katana completed. No LIVE targets to crawl."
            logger.info(msg)
            yield {"type": "log", "message": msg}
            yield {
                "type": "scan_summary",
                "provider": self.name,
                "targets_scanned": 0,
                "urls_found": 0,
                "skipped_reason": "no_live_hosts_upstream"
            }
            return

        is_windows = platform.system().lower() == "windows"
        try:
            tool_path = self.detect_tool("katana")
        except Exception:
            tool_path = None

        if not tool_path:
            # Fall back to ~/go/bin/katana, then command -v katana via wsl
            wsl_user = os.getenv("WSL_USER", "kali")
            cand = f"/home/{wsl_user}/go/bin/katana" if is_windows else os.path.expanduser("~/go/bin/katana")
            try:
                chk = subprocess.run(
                    ["wsl", "-e", "test", "-x", cand] if is_windows else ["test", "-x", cand],
                    capture_output=True,
                    timeout=2,
                )
                if chk.returncode == 0:
                    tool_path = cand
            except Exception:
                pass

            if not tool_path:
                try:
                    chk_cmd = subprocess.run(
                        ["wsl", "-e", "command", "-v", "katana"] if is_windows else ["command", "-v", "katana"],
                        capture_output=True,
                        text=True,
                        timeout=2,
                    )
                    if chk_cmd.returncode == 0 and chk_cmd.stdout.strip():
                        tool_path = chk_cmd.stdout.strip()
                except Exception:
                    pass

        if not tool_path:
            err_msg = "Katana binary not found"
            logger.error(err_msg)
            yield {
                "type": "stage_error",
                "stage": "katana",
                "tool": "katana",
                "message": err_msg,
            }
            yield {
                "type": "stage_skipped",
                "stage": "Crawling (katana)",
                "tool": "katana",
                "reason": "tool_missing: katana",
            }
            yield {
                "type": "scan_summary",
                "provider": self.name,
                "status": "SKIPPED",
                "reason": "tool_missing: katana",
                "urls_found": 0,
            }
            return

        executable = "wsl" if is_windows else tool_path

        # One Katana process handles every live URL via -list. This avoids the
        # previous one-process-per-host sequential crawl and lets Katana share
        # its concurrency/rate budget across targets.
        target_list_path: Optional[str] = None
        input_path = ""
        try:
            fd, target_list_path = tempfile.mkstemp(
                prefix="reconforge_katana_", suffix=".txt"
            )
            with os.fdopen(fd, "w", encoding="utf-8") as list_file:
                list_file.write("\n".join(targets) + "\n")
            input_path = (
                self._windows_path_to_wsl(target_list_path)
                if is_windows else target_list_path
            )
        except Exception as list_exc:
            err_msg = f"[-] Could not prepare Katana target list: {list_exc}"
            logger.error(err_msg)
            yield {"type": "log", "message": err_msg}
            yield {"type": "stage_error", "stage": "katana", "tool": "katana", "message": str(list_exc)}
            yield {
                "type": "scan_summary",
                "provider": self.name,
                "status": "SKIPPED",
                "reason": "target_list_error",
                "urls_found": 0,
            }
            if target_list_path:
                try:
                    os.unlink(target_list_path)
                except OSError:
                    pass
            return

        # Structure to collect results aggregated by target hostname
        # hostname -> {urls, js_files, endpoints, forms, third_party_urls, classified_endpoints}
        crawled_data: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {
                "urls": set(),
                "js_files": set(),
                "endpoints": set(),
                "forms": [],
                "third_party_urls": set(),
                "classified_endpoints": defaultdict(list)
            }
        )

        # Build map of hostname -> list of scanned domains to associate results properly
        target_hosts = set()
        for t in targets:
            parsed = urlparse(t)
            h = parsed.hostname or parsed.path
            if ":" in h:
                h = h.split(":", 1)[0]
            if h:
                target_hosts.add(h.lower().strip())

        start_ts = time.time()
        total_urls_discovered = 0
        total_duplicates_skipped = 0
        total_resources_ignored = 0
        total_third_party_ignored = 0
        hosts_crawled = 0

        visited_urls = set()

        crawl_started = time.time()
        timed_out = False
        max_duration = crawl_options["max_duration_seconds"]
        batch_label = f"{len(targets)} target(s)"
        last_status_check = time.time()
        stored_urls_since_log = 0
        k_progress_every = 25

        # Single batch session: Katana reads every live URL from -list.
        for _batch in (targets,):
            try:
                cap_note = f", cap {max_duration}s" if max_duration else ""
                yield {
                    "type": "log",
                    "message": (
                        f"\n[*] Starting Crawl Session: {batch_label} "
                        f"(depth {crawl_options['depth']}, "
                        f"concurrency {crawl_options['concurrency']}, "
                        f"rate {rate_limit or 100}{cap_note})"
                    ),
                }
                hosts_crawled += len(targets)

                args = ["-e", tool_path] if is_windows else []
                katana_flags = build_katana_flags(
                    input_path,
                    rate_limit,
                    crawl_options,
                    custom_headers=custom_headers,
                    scope=scope,
                )

                cmd = [executable, *args, *katana_flags]

                exec_msg = self.format_cmd_log(cmd)
                logger.info(exec_msg)
                yield {"type": "log", "message": exec_msg}

                from app.job_control import register_process, unregister_process, check_job_status
                await check_job_status()

                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                register_process(process)

                try:
                    assert process.stdout is not None

                    for raw_line in process.stdout:
                        now = time.time()
                        if max_duration and (now - crawl_started) > max_duration:
                            timed_out = True
                            cap_msg = (
                                f"[!] Katana time cap reached ({max_duration}s); "
                                "terminating the crawl and keeping partial results."
                            )
                            logger.warning(cap_msg)
                            yield {"type": "log", "message": cap_msg}
                            yield {
                                "type": "stage_timeout",
                                "stage": "Crawling (katana)",
                                "tool": "katana",
                                "reason": f"time_cap: {max_duration}s",
                            }
                            break
                        # Checking the job on every stdout line used to do one DB
                        # read per crawled URL and throttled the crawl. The runner
                        # cancels us on stop, so once per second is plenty.
                        if now - last_status_check >= 1.0:
                            await check_job_status()
                            last_status_check = now
                        line = (raw_line or "").strip()
                        if not line:
                            continue

                        try:
                            record = json.loads(line)
                        except Exception:
                            continue

                        # Extract discovered URL from record["request"]["endpoint"]
                        url = (record.get("request") or {}).get("endpoint")
                        if not url:
                            continue

                        total_urls_discovered += 1

                        # 1. Global URL Deduplication
                        norm_url = normalize_url(url)
                        if not norm_url:
                            continue # Reject malformed
                            
                        if norm_url in visited_urls:
                            total_duplicates_skipped += 1
                            continue
                        visited_urls.add(norm_url)

                        if scope and not is_in_scope(norm_url, scope):
                            total_third_party_ignored += 1
                            continue

                        # Extract host to verify if first-party
                        try:
                            parsed_url = urlparse(norm_url)
                            host = parsed_url.hostname or ""
                            host = host.lower().strip()
                        except Exception:
                            continue

                        if not host:
                            continue

                        # Check first-party vs third-party
                        is_first_party = False
                        matched_host = None
                        if host in target_hosts:
                            is_first_party = True
                            matched_host = host
                        else:
                            for th in target_hosts:
                                if host.endswith("." + th) or th.endswith("." + host):
                                    is_first_party = True
                                    matched_host = th
                                    break

                        # Attribute third-party findings to the page that
                        # referenced them (per-record, since one batch session
                        # now covers every target host).
                        session_host = matched_host or host

                        if is_first_party:
                            # 4. Ignore Static Resources
                            if is_ignored_resource(norm_url):
                                total_resources_ignored += 1
                                continue

                            # Store first-party URL
                            crawled_data[matched_host]["urls"].add(norm_url)

                            # JavaScript files detection
                            is_js = parsed_url.path.lower().endswith((".js", ".mjs"))
                            if is_js:
                                crawled_data[matched_host]["js_files"].add(norm_url)

                            # Classify Endpoint
                            category = classify_endpoint(norm_url)
                            if norm_url not in crawled_data[matched_host]["classified_endpoints"][category]:
                                crawled_data[matched_host]["classified_endpoints"][category].append(norm_url)

                            # Endpoint detection (HTTP Method + Path)
                            method = (record.get("request") or {}).get("method") or "GET"
                            path = parsed_url.path or "/"
                            if parsed_url.query:
                                path += f"?{parsed_url.query}"
                            endpoint_str = f"{method} {path}"

                            if is_ignored_resource(path):
                                total_resources_ignored += 1
                            else:
                                crawled_data[matched_host]["endpoints"].add(endpoint_str)
                        else:
                            # Third-party URL handling
                            if is_ignored_resource(norm_url):
                                total_resources_ignored += 1
                                continue
                            
                            total_third_party_ignored += 1
                            crawled_data[session_host]["third_party_urls"].add(norm_url)
                            continue

                        # Parse HTML response body from record["response"]["body"]
                        body = (record.get("response") or {}).get("body") or ""
                        if body:
                            # Extract JavaScript files
                            js_matches = re.findall(r'<script\s+[^>]*src=["\']([^"\']+)["\']', body, re.IGNORECASE)
                            for js_src in js_matches:
                                absolute_js = urljoin(url, js_src)
                                norm_js = normalize_url(absolute_js)
                                if not norm_js:
                                    continue
                                
                                total_urls_discovered += 1
                                if norm_js in visited_urls:
                                    total_duplicates_skipped += 1
                                    continue
                                visited_urls.add(norm_js)

                                if scope and not is_in_scope(norm_js, scope):
                                    total_third_party_ignored += 1
                                    continue

                                try:
                                    js_parsed = urlparse(norm_js)
                                    js_host = (js_parsed.hostname or "").lower().strip()
                                except Exception:
                                    continue

                                # First vs Third party check for JS
                                is_js_first = False
                                js_matched_host = None
                                if js_host in target_hosts:
                                    is_js_first = True
                                    js_matched_host = js_host
                                else:
                                    for th in target_hosts:
                                        if js_host.endswith("." + th) or th.endswith("." + js_host):
                                            is_js_first = True
                                            js_matched_host = th
                                            break

                                if is_js_first:
                                    if is_ignored_resource(norm_js):
                                        total_resources_ignored += 1
                                        continue
                                    crawled_data[js_matched_host]["js_files"].add(norm_js)
                                    crawled_data[js_matched_host]["urls"].add(norm_js)
                                    # Classify JS
                                    category = classify_endpoint(norm_js)
                                    if norm_js not in crawled_data[js_matched_host]["classified_endpoints"][category]:
                                        crawled_data[js_matched_host]["classified_endpoints"][category].append(norm_js)
                                else:
                                    if is_ignored_resource(norm_js):
                                        total_resources_ignored += 1
                                        continue
                                    total_third_party_ignored += 1
                                    crawled_data[session_host]["third_party_urls"].add(norm_js)

                            # Extract links/endpoints
                            href_matches = re.findall(r'<a\s+[^>]*href=["\']([^"\']+)["\']', body, re.IGNORECASE)
                            for href in href_matches:
                                if href.startswith("#") or href.lower().startswith("javascript:"):
                                    continue
                                absolute_href = urljoin(url, href)
                                norm_href = normalize_url(absolute_href)
                                if not norm_href:
                                    continue
                                
                                total_urls_discovered += 1
                                if norm_href in visited_urls:
                                    total_duplicates_skipped += 1
                                    continue
                                visited_urls.add(norm_href)

                                if scope and not is_in_scope(norm_href, scope):
                                    total_third_party_ignored += 1
                                    continue

                                try:
                                    href_parsed = urlparse(norm_href)
                                    href_host = (href_parsed.hostname or "").lower().strip()
                                except Exception:
                                    continue

                                # First vs Third party check for href
                                is_href_first = False
                                href_matched_host = None
                                if href_host in target_hosts:
                                    is_href_first = True
                                    href_matched_host = href_host
                                else:
                                    for th in target_hosts:
                                        if href_host.endswith("." + th) or th.endswith("." + href_host):
                                            is_href_first = True
                                            href_matched_host = th
                                            break

                                if is_href_first:
                                    if is_ignored_resource(norm_href):
                                        total_resources_ignored += 1
                                        continue

                                    href_path = href_parsed.path or "/"
                                    if href_parsed.query:
                                        href_path += f"?{href_parsed.query}"
                                    
                                    crawled_data[href_matched_host]["endpoints"].add(f"GET {href_path}")
                                    crawled_data[href_matched_host]["urls"].add(norm_href)
                                    # Classify endpoint
                                    category = classify_endpoint(norm_href)
                                    if norm_href not in crawled_data[href_matched_host]["classified_endpoints"][category]:
                                        crawled_data[href_matched_host]["classified_endpoints"][category].append(norm_href)
                                else:
                                    if is_ignored_resource(norm_href):
                                        total_resources_ignored += 1
                                        continue
                                    total_third_party_ignored += 1
                                    crawled_data[session_host]["third_party_urls"].add(norm_href)

                            # Extract forms
                            form_matches = re.finditer(r'<form\s+([^>]*?)>(.*?)</form>', body, re.IGNORECASE | re.DOTALL)
                            for form_match in form_matches:
                                form_attrs = form_match.group(1)
                                form_inner = form_match.group(2)

                                action_m = re.search(r'action=["\']([^"\']+)["\']', form_attrs, re.IGNORECASE)
                                method_m = re.search(r'method=["\']([^"\']+)["\']', form_attrs, re.IGNORECASE)

                                action = action_m.group(1) if action_m else ""
                                method_method = method_m.group(1).upper() if method_m else "GET"

                                absolute_action = urljoin(url, action)
                                norm_action = normalize_url(absolute_action)
                                if not norm_action:
                                    continue

                                if scope and not is_in_scope(norm_action, scope):
                                    total_third_party_ignored += 1
                                    continue

                                # Check ignored resource on action
                                if is_ignored_resource(norm_action):
                                    total_resources_ignored += 1
                                    continue

                                try:
                                    action_parsed = urlparse(norm_action)
                                    action_host = (action_parsed.hostname or "").lower().strip()
                                except Exception:
                                    continue

                                # First vs Third party check for action
                                is_action_first = False
                                action_matched_host = None
                                if action_host in target_hosts:
                                    is_action_first = True
                                    action_matched_host = action_host
                                else:
                                    for th in target_hosts:
                                        if action_host.endswith("." + th) or th.endswith("." + action_host):
                                            is_action_first = True
                                            action_matched_host = th
                                            break

                                if is_action_first:
                                    fields = []
                                    input_matches = re.finditer(r'<input\s+([^>]*?)>', form_inner, re.IGNORECASE)
                                    for input_match in input_matches:
                                        input_attrs = input_match.group(1)
                                        name_m = re.search(r'name=["\']([^"\']+)["\']', input_attrs, re.IGNORECASE)
                                        type_m = re.search(r'type=["\']([^"\']+)["\']', input_attrs, re.IGNORECASE)
                                        if name_m:
                                            fields.append({
                                                "name": name_m.group(1),
                                                "type": type_m.group(1) if type_m else "text"
                                            })

                                    form_obj = {
                                        "action": norm_action,
                                        "method": method_method,
                                        "fields": fields
                                    }

                                    if form_obj not in crawled_data[action_matched_host]["forms"]:
                                        crawled_data[action_matched_host]["forms"].append(form_obj)
                                else:
                                    total_third_party_ignored += 1
                                    crawled_data[session_host]["third_party_urls"].add(norm_action)

                        # Batch progress logs: one log per URL meant one Mongo
                        # write + WS broadcast per discovered URL. Log every N
                        # instead; the final per-host asset carries the full set.
                        stored_urls_since_log += 1
                        if stored_urls_since_log >= k_progress_every:
                            stored_urls_since_log = 0
                            stored_total = sum(len(d["urls"]) for d in crawled_data.values())
                            yield {
                                "type": "log",
                                "message": (
                                    f"[+] Discovered URL on {matched_host}: {norm_url} "
                                    f"(Katana progress: {stored_total} URL(s) across "
                                    f"{len(crawled_data)} host(s))"
                                ),
                            }

                        await asyncio.sleep(0)
                finally:
                    unregister_process(process)
                    if process.poll() is None:
                        process.terminate()
                        process.wait()

                stderr_out = ""
                try:
                    if process.stderr is not None:
                        stderr_out = process.stderr.read() or ""
                except Exception:
                    pass

                if stderr_out.strip():
                    logger.warning(f"[katana stderr] {stderr_out.strip()}")
                    yield {"type": "log", "message": f"[katana stderr] {stderr_out.strip()}"}

                exit_code = process.wait()
                if exit_code != 0 and not timed_out:
                    if exit_code == 127 or "not found" in stderr_out.lower():
                        from app.core.tools import invalidate_tool_cache
                        invalidate_tool_cache("katana")
                    msg = f"[-] Katana exited with code: {exit_code} during batch crawl ({batch_label})"
                    logger.error(msg)
                    yield {"type": "log", "message": msg}

            except Exception as target_exc:
                logger.warning(f"[-] Crawl session failed ({batch_label}): {target_exc}")
                yield {"type": "log", "message": f"[-] Crawl session failed ({batch_label}): {str(target_exc)}"}

        if target_list_path:
            try:
                os.unlink(target_list_path)
            except OSError:
                pass

        # Yield asset enrichment events
        for host, data in crawled_data.items():
            yield {
                "type": "asset",
                "data": {
                    "domain": host,
                    "type": "subdomain",
                    "status": "live",
                    "metadata": {
                        "source": "katana",
                        "katana": {
                            "urls": sorted(list(data["urls"])),
                            "js_files": sorted(list(data["js_files"])),
                            "endpoints": sorted(list(data["endpoints"])),
                            "forms": data["forms"],
                            "third_party_urls": sorted(list(data["third_party_urls"])),
                            "classified_endpoints": {
                                cat: sorted(list(urls))
                                for cat, urls in data["classified_endpoints"].items()
                            },
                            "scanned_at": int(time.time()),
                        },
                    },
                    "discovered_by": "katana",
                    "sources": ["katana"],
                },
            }

        duration_s = int(time.time() - start_ts)
        
        # Calculate statistics
        total_urls_stored = sum(len(data["urls"]) for data in crawled_data.values())
        total_js_stored = sum(len(data["js_files"]) for data in crawled_data.values())
        total_forms_discovered = sum(len(data["forms"]) for data in crawled_data.values())
        
        total_api_endpoints = 0
        for data in crawled_data.values():
            total_api_endpoints += len(data["classified_endpoints"].get("API", []))
            total_api_endpoints += len(data["classified_endpoints"].get("GraphQL", []))

        # Yield debug logging & completion metrics
        debug_msg = (
            f"Total URLs discovered: {total_urls_discovered}\n"
            f"Unique URLs stored: {total_urls_stored}\n"
            f"Duplicate URLs skipped: {total_duplicates_skipped}\n"
            f"Static resources ignored: {total_resources_ignored}\n"
            f"Third-party URLs ignored: {total_third_party_ignored}\n"
            f"JavaScript files stored: {total_js_stored}\n"
            f"Forms discovered: {total_forms_discovered}\n"
            f"API endpoints discovered: {total_api_endpoints}\n"
            f"Crawl duration: {duration_s}s"
        )
        logger.info(debug_msg)
        yield {"type": "log", "message": debug_msg}

        complete_msg = "Katana crawling completed."
        logger.info(complete_msg)
        yield {"type": "log", "message": complete_msg}
        yield {
            "type": "scan_summary",
            "provider": self.name,
            "hosts_scanned": len(targets),
            "hosts_with_urls": len(crawled_data),
            "urls_discovered": total_urls_stored,
            "duration_seconds": duration_s,
        }
