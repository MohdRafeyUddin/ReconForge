"""Phase checkpointing and resume-from-phase tests."""

import asyncio
import os
import uuid
from collections import defaultdict

import httpx
import pytest
from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient

import app.database as database_module
import app.routers.jobs as jobs_module
from app.core.pipeline_phases import (
    PHASE_ORDER,
    compute_resume_phase,
    executed_phase_names,
    normalize_phase_states,
)
from app.main import app
from app.services.checkpoints import decode_state, encode_state, normalize_state


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def test_phase_resume_computation_uses_canonical_order():
    states = {
        "passive_discovery": {"status": "completed"},
        "dns_bruteforce": {"status": "skipped"},
    }
    assert compute_resume_phase(states) == "dns_resolution"

    all_done = {phase: {"status": "completed"} for phase in PHASE_ORDER}
    assert compute_resume_phase(all_done) is None

    as_list = [{"phase": "passive_discovery", "status": "completed"}]
    assert compute_resume_phase(as_list) == "dns_bruteforce"

    assert normalize_phase_states({"unknown_phase": {"status": "completed"}}) == {}
    assert executed_phase_names(states) == ["subdomain_discovery"]


def test_checkpoint_state_normalization_and_roundtrip():
    state = {
        "unique_subdomains": {"b.example.test", "a.example.test"},
        "dns_cnames": defaultdict(list, {"a.example.test": ["cdn.example.test"]}),
        "nested": {"pair": (1, 2)},
        "count": 3,
    }
    normalized = normalize_state(state)
    assert normalized["unique_subdomains"] == ["a.example.test", "b.example.test"]
    assert isinstance(normalized["dns_cnames"], dict)
    assert normalized["nested"]["pair"] == [1, 2]

    decoded = decode_state(encode_state(state))
    assert decoded["unique_subdomains"] == ["a.example.test", "b.example.test"]
    assert decoded["dns_cnames"] == {"a.example.test": ["cdn.example.test"]}
    assert decoded["nested"]["pair"] == [1, 2]
    assert decoded["count"] == 3


# ---------------------------------------------------------------------------
# Real-Mongo harness (same pattern as test_job_cancellation.py)
# ---------------------------------------------------------------------------

async def setup_real_test_db():
    mongo_uri = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    client = AsyncIOMotorClient(mongo_uri, serverSelectionTimeoutMS=2000)
    try:
        await client.admin.command("ping")
    except Exception as exc:
        pytest.skip(f"Real MongoDB is not running at {mongo_uri}: {exc}")
    test_db_name = f"reconforge_resume_{uuid.uuid4().hex[:8]}"
    db = client[test_db_name]
    old_db = database_module.db_helper.db
    old_is_mock = database_module.db_helper.is_mock
    database_module.db_helper.db = db
    database_module.db_helper.is_mock = False
    return client, db, old_db, old_is_mock


async def teardown_real_test_db(client, db, old_db, old_is_mock):
    try:
        await client.drop_database(db.name)
        client.close()
    finally:
        database_module.db_helper.db = old_db
        database_module.db_helper.is_mock = old_is_mock


@pytest.mark.asyncio
async def test_runner_persists_checkpoints_and_marks_complete(monkeypatch):
    class CheckpointProvider:
        async def discover(self, seed_domains, **kwargs):
            yield {
                "type": "resume_checkpoint",
                "phase": "passive_discovery",
                "status": "completed",
                "duration_seconds": 1.5,
                "state": {
                    "unique_subdomains": ["a.example.test"],
                    "unique_resolved": ["a.example.test"],
                },
                "is_new_path": False,
                "target_type": "DOMAIN",
            }
            yield {
                "type": "resume_checkpoint",
                "phase": "dns_bruteforce",
                "status": "skipped",
                "duration_seconds": None,
                "state": {},
                "is_new_path": False,
                "target_type": "DOMAIN",
            }
            yield {"type": "log", "message": "fake provider finished"}

    monkeypatch.setitem(jobs_module.PROVIDERS, "Unified Discovery", CheckpointProvider())

    client, db, old_db, old_is_mock = await setup_real_test_db()
    project_id = ObjectId()
    job_id = ObjectId()
    pid, jid = str(project_id), str(job_id)
    try:
        await db.projects.insert_one({
            "_id": project_id,
            "name": "Resume Runner",
            "seed_domains": ["example.test"],
            "scope": {"in_scope": ["*.example.test"], "out_of_scope": []},
        })
        await db.jobs.insert_one({
            "_id": job_id,
            "project_id": pid,
            "provider_name": "Unified Discovery",
            "scan_mode": "full",
            "status": "pending",
            "logs": [],
        })

        await jobs_module.run_discovery_job(
            jid, pid, "Unified Discovery", ["example.test"]
        )

        job_doc = await db.jobs.find_one({"_id": job_id})
        assert job_doc["status"] == "completed"
        assert job_doc["checkpoint"]["resumable"] is False
        statuses = {
            entry["phase"]: entry["status"]
            for entry in job_doc["checkpoint"]["phase_states"]
        }
        assert statuses["passive_discovery"] == "completed"
        assert statuses["dns_bruteforce"] == "skipped"
        assert "subdomain_discovery" in (job_doc.get("executed_phases") or [])

        checkpoint_doc = await db.scan_checkpoints.find_one({"job_id": jid})
        assert checkpoint_doc is not None
        decoded = decode_state(checkpoint_doc["state_blob"])
        assert decoded["unique_subdomains"] == ["a.example.test"]
        assert checkpoint_doc["resumable"] is False
    finally:
        await teardown_real_test_db(client, db, old_db, old_is_mock)


@pytest.mark.asyncio
async def test_resume_from_phase_endpoint_reuses_job_and_clears_stop(monkeypatch):
    client, db, old_db, old_is_mock = await setup_real_test_db()
    project_id = ObjectId()
    job_id = ObjectId()
    pid, jid = str(project_id), str(job_id)
    calls = {}

    async def fake_runner(*args, **kwargs):
        calls["args"] = args
        calls["kwargs"] = kwargs

    monkeypatch.setattr(jobs_module, "run_discovery_job", fake_runner)

    try:
        await db.projects.insert_one({
            "_id": project_id,
            "name": "Resume API",
            "seed_domains": ["example.test"],
            "scope": {"in_scope": ["*.example.test"], "out_of_scope": []},
        })
        await db.jobs.insert_one({
            "_id": job_id,
            "project_id": pid,
            "provider_name": "Unified Discovery",
            "scan_mode": "full",
            "status": "failed",
            "started_at": database_module.datetime.utcnow(),
            "logs": ["original failure log"],
            "executed_phases": ["subdomain_discovery"],
        })
        await db.scan_checkpoints.insert_one({
            "job_id": jid,
            "project_id": pid,
            "schema": 1,
            "seed_domains": ["example.test"],
            "is_new_path": False,
            "target_type": "DOMAIN",
            "phase_states": [
                {"phase": "passive_discovery", "status": "completed", "duration_seconds": 2.0},
                {"phase": "dns_bruteforce", "status": "skipped", "duration_seconds": None},
            ],
            "resume_phase": "dns_resolution",
            "state_blob": encode_state({"unique_subdomains": ["a.example.test"]}),
            "state_counts": {},
            "resumable": True,
        })

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as ac:
            response = await ac.post(f"/api/v1/jobs/{jid}/resume-from-phase")

        assert response.status_code == 200, response.text
        body = response.json()
        assert body["job_id"] == jid
        assert body["resume_phase"] == "dns_resolution"
        assert calls.get("kwargs", {}).get("resume") is True

        job_doc = await db.jobs.find_one({"_id": job_id})
        assert str(job_doc["_id"]) == jid
        assert job_doc["status"] == "running"
        assert job_doc["resumed_from_phase"] == "dns_resolution"
        assert job_doc["resume_count"] == 1
        assert "original failure log" in (job_doc.get("logs") or [])
        assert any("Resuming job" in log for log in (job_doc.get("logs") or []))

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as ac:
            # A running job cannot be resumed again from a phase.
            again = await ac.post(f"/api/v1/jobs/{jid}/resume-from-phase")
            assert again.status_code == 409
    finally:
        await teardown_real_test_db(client, db, old_db, old_is_mock)


@pytest.mark.asyncio
async def test_resume_from_phase_validation_errors():
    client, db, old_db, old_is_mock = await setup_real_test_db()
    project_id = ObjectId()
    pid = str(project_id)

    async def insert_job(job_id, status="failed", provider="Unified Discovery"):
        await db.jobs.insert_one({
            "_id": job_id,
            "project_id": pid,
            "provider_name": provider,
            "scan_mode": "full",
            "status": status,
            "logs": [],
        })

    try:
        await db.projects.insert_one({"_id": project_id, "name": "Validation"})

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as ac:
            completed_job = ObjectId()
            await insert_job(completed_job, status="completed")
            res = await ac.post(f"/api/v1/jobs/{completed_job}/resume-from-phase")
            assert res.status_code == 409

            no_checkpoint_job = ObjectId()
            await insert_job(no_checkpoint_job, status="failed")
            res = await ac.post(f"/api/v1/jobs/{no_checkpoint_job}/resume-from-phase")
            assert res.status_code == 409

            other_provider_job = ObjectId()
            await insert_job(other_provider_job, status="failed", provider="Other Provider")
            res = await ac.post(f"/api/v1/jobs/{other_provider_job}/resume-from-phase")
            assert res.status_code == 400

            all_done_job = ObjectId()
            jid = str(all_done_job)
            await insert_job(all_done_job, status="interrupted")
            await db.scan_checkpoints.insert_one({
                "job_id": jid,
                "project_id": pid,
                "seed_domains": ["example.test"],
                "is_new_path": False,
                "target_type": "DOMAIN",
                "phase_states": [
                    {"phase": phase, "status": "completed"} for phase in PHASE_ORDER
                ],
                "resume_phase": None,
                "state_blob": encode_state({"unique_subdomains": []}),
                "resumable": True,
            })
            res = await ac.post(f"/api/v1/jobs/{jid}/resume-from-phase")
            assert res.status_code == 409
    finally:
        await teardown_real_test_db(client, db, old_db, old_is_mock)


@pytest.mark.asyncio
async def test_provider_resume_new_path_skips_completed_phases(monkeypatch):
    from app.providers import unified_discovery_provider as udp

    httpx_calls = []

    async def fake_httpx(self, targets, **kwargs):
        httpx_calls.append(list(targets))
        yield {
            "type": "asset",
            "data": {
                "domain": "example.test",
                "type": "subdomain",
                "status": "live",
                "metadata": {
                    "url": "https://example.test",
                    "status_code": 200,
                    "title": "Example",
                },
                "open_ports": [443],
            },
        }
        yield {"type": "scan_summary", "provider": "httpx", "status": "completed", "count": 1}

    async def fail_if_called(*args, **kwargs):
        raise AssertionError("a completed phase provider should not be called")
        yield  # pragma: no cover

    async def empty_async(*args, **kwargs):
        if False:
            yield {}  # pragma: no cover

    monkeypatch.setattr(udp.HttpxProvider, "discover", fake_httpx)
    monkeypatch.setattr(udp.SubfinderProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.AssetfinderProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.ChaosProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.AmassProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.DnsxProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.TakeoverCrossCheckProvider, "check_takeovers", fail_if_called)
    monkeypatch.setattr(udp.ApiSurfaceProvider, "discover", empty_async)
    monkeypatch.setattr(udp.SecretsProvider, "scan", empty_async)
    monkeypatch.setattr(udp, "is_tool_available", lambda name: name == "httpx")

    resume_config = {
        "is_new_path": True,
        "phase_states": {
            "passive_discovery": {"status": "skipped"},
            "dns_bruteforce": {"status": "skipped"},
            "dns_resolution": {"status": "skipped"},
            "takeover_crosscheck": {"status": "skipped"},
        },
        "state": {"unique_resolved": ["https://example.test"]},
        "resume_phase": "http_probing",
    }
    project_config = {
        "scope": {"in_scope": ["example.test"], "out_of_scope": []},
        "assume_tools_installed": False,
        "rate_limits": {},
        "scan_profile": "recon",
        "project_id": "",
    }

    provider = udp.UnifiedDiscoveryProvider()
    events = []
    async for event in provider.discover(
        ["https://example.test"],
        project_config=project_config,
        resume_config=resume_config,
    ):
        events.append(event)

    assert len(httpx_calls) == 1
    assert httpx_calls[0] == ["https://example.test"]

    checkpoint_phases = [
        event["phase"] for event in events if event.get("type") == "resume_checkpoint"
    ]
    assert checkpoint_phases[0] == "http_probing"
    assert "host_clustering" in checkpoint_phases
    assert any(
        "new-path target" in str(event.get("message") or "")
        for event in events
        if event.get("type") == "log"
    )


@pytest.mark.asyncio
async def test_provider_resume_full_scan_restores_completed_phases(monkeypatch):
    from app.providers import unified_discovery_provider as udp

    async def fail_if_called(*args, **kwargs):
        raise AssertionError("a completed phase provider should not be called")
        yield  # pragma: no cover

    async def empty_async(*args, **kwargs):
        if False:
            yield {}  # pragma: no cover

    monkeypatch.setattr(udp.SubfinderProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.AssetfinderProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.ChaosProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.AmassProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.DnsxProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.HttpxProvider, "discover", fail_if_called)
    monkeypatch.setattr(udp.TakeoverCrossCheckProvider, "check_takeovers", fail_if_called)
    monkeypatch.setattr(udp.ApiSurfaceProvider, "discover", empty_async)
    monkeypatch.setattr(udp.SecretsProvider, "scan", empty_async)
    monkeypatch.setattr(udp, "is_tool_available", lambda name: False)

    live_asset = {
        "domain": "a.example.test",
        "type": "subdomain",
        "status": "live",
        "metadata": {"url": "https://a.example.test", "status_code": 200, "title": "A"},
        "open_ports": [443],
    }
    resume_config = {
        "is_new_path": False,
        "phase_states": {
            "passive_discovery": {"status": "completed"},
            "dns_bruteforce": {"status": "skipped"},
            "dns_resolution": {"status": "completed"},
            "takeover_crosscheck": {"status": "completed"},
            "http_probing": {"status": "completed"},
        },
        "state": {
            "unique_subdomains": ["a.example.test"],
            "unique_resolved": ["a.example.test"],
            "live_hosts": 1,
            "live_host_targets": ["a.example.test"],
            "live_host_urls": ["https://a.example.test"],
            "host_to_live_url": {"a.example.test": "https://a.example.test"},
            "all_live_assets": [live_asset],
            "waf_detected_hosts": [],
        },
        "resume_phase": "host_clustering",
    }
    project_config = {
        "scope": {
            "in_scope": ["*.example.test", "a.example.test", "https://a.example.test"],
            "out_of_scope": [],
        },
        "assume_tools_installed": False,
        "rate_limits": {},
        "scan_profile": "recon",
        "project_id": "",
    }

    provider = udp.UnifiedDiscoveryProvider()
    events = []
    async for event in provider.discover(
        ["example.test"],
        project_config=project_config,
        resume_config=resume_config,
    ):
        events.append(event)

    phases = [
        event["phase"] for event in events if event.get("type") == "resume_checkpoint"
    ]
    # Early phases are re-emitted as already-finished checkpoints without
    # invoking their providers, and the pipeline continues from clustering.
    assert "passive_discovery" in phases
    assert "http_probing" in phases
    assert "host_clustering" in phases
    assert phases.index("passive_discovery") < phases.index("http_probing")
    assert phases.index("http_probing") < phases.index("host_clustering")
    assert any(
        "passive discovery already completed" in str(event.get("message") or "")
        for event in events
        if event.get("type") == "log"
    )
    assert any(
        "HTTP probing already completed" in str(event.get("message") or "")
        for event in events
        if event.get("type") == "log"
    )
