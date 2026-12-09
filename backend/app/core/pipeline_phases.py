"""Canonical pipeline phase registry used by checkpoint/resume.

The provider emits one ``resume_checkpoint`` event per phase in this order.
The runner persists the latest checkpoint and derives the resume point as the
first phase that has not been completed or skipped.
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# Execution order of the Unified Discovery pipeline. Keep this in sync with
# backend/app/providers/unified_discovery_provider.py (code order, not numeric
# phase labels) and frontend/src/constants/pipelinePhases.ts.
PHASE_ORDER: Tuple[str, ...] = (
    "passive_discovery",
    "dns_bruteforce",
    "dns_resolution",
    "takeover_crosscheck",
    "http_probing",
    "host_clustering",
    "content_discovery",
    "crawlers",
    "js_analysis",
    "url_merge",
    "screenshots",
    "secret_scan",
    "param_discovery",
    "gf",
    "vulnerability_scan",
    "tech_routing",
)

PHASE_INDEX: Dict[str, int] = {phase: idx for idx, phase in enumerate(PHASE_ORDER)}

PHASE_LABELS: Dict[str, str] = {
    "passive_discovery": "Passive Discovery",
    "dns_bruteforce": "DNS Brute Force & Permutations",
    "dns_resolution": "DNS Resolution (DNSx)",
    "takeover_crosscheck": "Subdomain Takeover Cross-Check",
    "http_probing": "HTTP Probing (HTTPX)",
    "host_clustering": "Host Clustering & WAF",
    "content_discovery": "Content & API Discovery",
    "crawlers": "Crawling (Katana, GAU, Waymore, SubJS)",
    "js_analysis": "JavaScript Analysis",
    "url_merge": "URL Merge, Uro & Classification",
    "screenshots": "Screenshots (GoWitness)",
    "secret_scan": "Secret Scanning",
    "param_discovery": "Parameter Discovery (Arjun/x8)",
    "gf": "URL Classification (GF)",
    "vulnerability_scan": "Vulnerability Scans (Nuclei, Dalfox, OpenRedirex)",
    "tech_routing": "Tech-Aware Routing (Nuclei tags, WPScan)",
}

FINISHED_STATUSES = {"completed", "skipped"}

# Canonical phase -> legacy executed_phases name used by run history and the
# diff engine. Keeping legacy names avoids breaking existing comparisons.
PHASE_TO_EXECUTED: Dict[str, str] = {
    "passive_discovery": "subdomain_discovery",
    "dns_bruteforce": "dns_bruteforce",
    "dns_resolution": "dns_resolution",
    "takeover_crosscheck": "takeover_crosscheck",
    "http_probing": "web_probing",
    "host_clustering": "web_probing",
    "content_discovery": "content_discovery",
    "crawlers": "crawling",
    "js_analysis": "js_analysis",
    "url_merge": "url_merge",
    "screenshots": "screenshots",
    "secret_scan": "secret_scan",
    "param_discovery": "param_discovery",
    "gf": "gf",
    "vulnerability_scan": "vulnerability_scan",
    "tech_routing": "tech_routing",
}


def normalize_phase_states(raw: Any) -> Dict[str, Dict[str, Any]]:
    """Normalizes stored phase states to ``{phase_id: {status, duration_seconds}}``.

    Accepts either a mapping keyed by phase id or a list of phase records.
    Unknown phase ids are dropped.
    """
    normalized: Dict[str, Dict[str, Any]] = {}
    items: Iterable[Tuple[Any, Any]]
    if isinstance(raw, dict):
        items = raw.items()
    elif isinstance(raw, (list, tuple)):
        pairs: List[Tuple[Any, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            phase = item.get("phase") or item.get("id") or item.get("name")
            if phase:
                pairs.append((phase, item))
        items = pairs
    else:
        items = []

    for phase, entry in items:
        phase_id = str(phase or "").strip().lower()
        if phase_id not in PHASE_INDEX:
            continue
        if isinstance(entry, dict):
            status = str(entry.get("status") or "completed").strip().lower()
            duration = entry.get("duration_seconds")
        else:
            status = str(entry or "completed").strip().lower()
            duration = None
        try:
            duration_value = round(float(duration), 2) if duration is not None else None
        except (TypeError, ValueError):
            duration_value = None
        normalized[phase_id] = {
            "status": status,
            "duration_seconds": duration_value,
        }
    return normalized


def phase_status(raw: Any, phase_id: str) -> Optional[str]:
    states = normalize_phase_states(raw)
    entry = states.get(phase_id)
    return str(entry.get("status")) if entry else None


def is_finished(raw: Any, phase_id: str) -> bool:
    return phase_status(raw, phase_id) in FINISHED_STATUSES


def compute_resume_phase(raw: Any) -> Optional[str]:
    """Returns the first phase that is not completed/skipped.

    ``None`` means every phase has finished (nothing left to resume).
    """
    states = normalize_phase_states(raw)
    for phase in PHASE_ORDER:
        entry = states.get(phase)
        if not entry or entry.get("status") not in FINISHED_STATUSES:
            return phase
    return None


def completed_phase_ids(raw: Any) -> List[str]:
    """Returns canonical phases marked ``completed`` in pipeline order."""
    states = normalize_phase_states(raw)
    return [phase for phase in PHASE_ORDER if (states.get(phase) or {}).get("status") == "completed"]


def finished_phase_ids(raw: Any) -> List[str]:
    """Returns canonical phases marked completed or skipped in pipeline order."""
    states = normalize_phase_states(raw)
    return [
        phase for phase in PHASE_ORDER
        if (states.get(phase) or {}).get("status") in FINISHED_STATUSES
    ]


def executed_phase_names(raw: Any) -> List[str]:
    """Maps completed canonical phases to legacy ``executed_phases`` names."""
    names: List[str] = []
    for phase in completed_phase_ids(raw):
        legacy = PHASE_TO_EXECUTED.get(phase)
        if legacy and legacy not in names:
            names.append(legacy)
    return names


def phase_states_to_list(raw: Any) -> List[Dict[str, Any]]:
    """Serializes phase states into a canonical-order list for API/UI use."""
    states = normalize_phase_states(raw)
    output: List[Dict[str, Any]] = []
    for phase in PHASE_ORDER:
        entry = states.get(phase)
        if not entry:
            continue
        output.append({
            "phase": phase,
            "label": PHASE_LABELS.get(phase, phase),
            "status": entry.get("status"),
            "duration_seconds": entry.get("duration_seconds"),
        })
    return output


def phase_state_map(raw: Any) -> Dict[str, str]:
    """Returns ``{phase_id: status}`` for compact UI/WS payloads."""
    return {
        phase: str(entry.get("status"))
        for phase, entry in normalize_phase_states(raw).items()
    }


def merge_phase_state(
    raw: Any,
    phase_id: str,
    status: str,
    duration_seconds: Optional[float] = None,
) -> Dict[str, Dict[str, Any]]:
    """Returns a normalized state map with ``phase_id`` set to ``status``."""
    states = normalize_phase_states(raw)
    entry = states.setdefault(phase_id, {})
    entry["status"] = str(status or "completed").strip().lower()
    if duration_seconds is not None:
        try:
            entry["duration_seconds"] = round(float(duration_seconds), 2)
        except (TypeError, ValueError):
            pass
    return states
