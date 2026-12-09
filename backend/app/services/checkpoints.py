"""Per-phase scan checkpoint persistence.

The Unified Discovery provider emits ``resume_checkpoint`` events carrying a
snapshot of its intermediate state. The runner stores the latest snapshot in a
``scan_checkpoints`` document (one per job) so a failed/stopped scan can resume
from the first phase that did not finish.
"""

import gzip
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.core.pipeline_phases import (
    PHASE_LABELS,
    PHASE_ORDER,
    compute_resume_phase,
    normalize_phase_states,
    phase_states_to_list,
)

logger = logging.getLogger("reconforge.checkpoints")

CHECKPOINT_SCHEMA = 1
MAX_STATE_BYTES = 12 * 1024 * 1024  # stay well below MongoDB's 16 MB doc limit


def normalize_state(value: Any, _depth: int = 0) -> Any:
    """Converts arbitrary provider state into a JSON-safe structure."""
    if _depth > 12:
        return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {
            str(key): normalize_state(item, _depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, (set, frozenset)):
        normalized = [normalize_state(item, _depth + 1) for item in value]
        return sorted(normalized, key=lambda item: str(item))
    if isinstance(value, (list, tuple)):
        return [normalize_state(item, _depth + 1) for item in value]
    return str(value)


def encode_state(state: Dict[str, Any]) -> bytes:
    payload = json.dumps(
        normalize_state(state),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return gzip.compress(payload)


def decode_state(blob: Any) -> Dict[str, Any]:
    """Decodes a checkpoint state blob; returns ``{}`` on any failure."""
    if not blob:
        return {}
    try:
        if isinstance(blob, (bytes, bytearray, memoryview)):
            raw = bytes(blob)
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass
            decoded = json.loads(raw.decode("utf-8"))
        elif isinstance(blob, str):
            decoded = json.loads(blob)
        else:
            decoded = json.loads(str(blob))
        return decoded if isinstance(decoded, dict) else {}
    except Exception as exc:
        logger.warning("Could not decode checkpoint state: %s", exc)
        return {}


def build_state_counts(state: Dict[str, Any]) -> Dict[str, int]:
    """Small, UI-friendly counters derived from a checkpoint snapshot."""
    def _count(key: str) -> int:
        value = state.get(key)
        return len(value) if isinstance(value, (list, dict, set, tuple)) else 0

    return {
        "subdomains": _count("unique_subdomains"),
        "resolved": _count("unique_resolved"),
        "live_hosts": _count("live_host_targets"),
        "urls": _count("uro_normalised_urls"),
        "js_files": _count("all_js_files"),
        "params": _count("all_param_urls"),
        "screenshots": int(state.get("gowitness_screenshots") or 0),
        "secrets": int(state.get("secrets_found") or 0),
        "findings": (
            int(state.get("nuclei_host_findings") or 0)
            + int(state.get("nuclei_endpoint_findings") or 0)
            + int(state.get("dalfox_findings") or 0)
            + int(state.get("openredirex_findings") or 0)
            + int(state.get("tech_routing_findings") or 0)
            + int(state.get("wpscan_findings") or 0)
        ),
    }


def _summary_from_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "phase_states": doc.get("phase_states") or [],
        "resume_phase": doc.get("resume_phase"),
        "resumable": bool(doc.get("resumable")),
        "state_counts": doc.get("state_counts") or {},
        "is_new_path": bool(doc.get("is_new_path")),
        "target_type": doc.get("target_type") or "DOMAIN",
        "updated_at": doc.get("updated_at") or datetime.utcnow(),
    }


async def save_checkpoint(
    db: Any,
    *,
    job_id: str,
    project_id: str,
    phase_states: Any,
    state: Dict[str, Any],
    seed_domains: List[str],
    is_new_path: bool,
    target_type: str,
) -> Optional[Dict[str, Any]]:
    """Persists the latest checkpoint for ``job_id``.

    Returns the lightweight summary stored on the job document, or ``None`` if
    the snapshot is too large to persist safely.
    """
    normalized_states = normalize_phase_states(phase_states)
    states_list = phase_states_to_list(normalized_states)
    resume_phase = compute_resume_phase(normalized_states)

    blob = encode_state(state or {})
    if len(blob) > MAX_STATE_BYTES:
        logger.warning(
            "Checkpoint state for job %s is too large (%s bytes); "
            "skipping checkpoint persistence.",
            job_id,
            len(blob),
        )
        return None

    now = datetime.utcnow()
    doc = {
        "job_id": str(job_id),
        "project_id": str(project_id),
        "schema": CHECKPOINT_SCHEMA,
        "seed_domains": list(seed_domains or []),
        "is_new_path": bool(is_new_path),
        "target_type": str(target_type or "DOMAIN"),
        "phase_states": states_list,
        "resume_phase": resume_phase,
        "state_blob": blob,
        "state_counts": build_state_counts(state or {}),
        "resumable": bool(resume_phase),
        "updated_at": now,
    }
    try:
        await db.scan_checkpoints.update_one(
            {"job_id": str(job_id)},
            {"$set": doc},
            upsert=True,
        )
    except Exception as exc:
        logger.warning("Failed to persist checkpoint for job %s: %s", job_id, exc)
        return None
    return _summary_from_doc(doc)


async def load_checkpoint(db: Any, job_id: str) -> Optional[Dict[str, Any]]:
    try:
        return await db.scan_checkpoints.find_one({"job_id": str(job_id)})
    except Exception as exc:
        logger.warning("Failed to load checkpoint for job %s: %s", job_id, exc)
        return None


async def mark_checkpoint_not_resumable(db: Any, job_id: str) -> None:
    """Flags the stored checkpoint as no longer resumable (job completed)."""
    try:
        await db.scan_checkpoints.update_one(
            {"job_id": str(job_id)},
            {"$set": {
                "resumable": False,
                "resume_phase": None,
                "updated_at": datetime.utcnow(),
            }},
        )
    except Exception as exc:
        logger.warning("Failed to mark checkpoint complete for job %s: %s", job_id, exc)


def decode_checkpoint_state(doc: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not doc:
        return {}
    return decode_state(doc.get("state_blob"))


def ordered_phase_labels() -> List[Dict[str, str]]:
    """Canonical phase list for UI consumers that need ids + labels."""
    return [{"id": phase, "label": PHASE_LABELS.get(phase, phase)} for phase in PHASE_ORDER]
