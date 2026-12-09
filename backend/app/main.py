import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import connect_to_mongo, close_mongo_connection, get_database
from app.routers import auth, projects, assets, jobs, reports, iot, system, diffs, runs
from app.services.scheduler import scheduler, recover_stuck_jobs
from app.services.migration import (
    configure_incremental_secret_scanning,
    disable_automatic_param_discovery,
    enable_previously_ignored_phase_switches,
    run_asset_backfill_migration,
)

# Setup Logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("reconforge.main")


def check_startup_dependencies() -> None:
    """Verifies that all core external dependencies are available and importable."""
    required = [
        ("fastapi", "fastapi"),
        ("uvicorn", "uvicorn"),
        ("motor", "motor"),
        ("pymongo", "pymongo"),
        ("passlib", "passlib"),
        ("jose", "python-jose"),
        ("pydantic", "pydantic"),
        ("dotenv", "python-dotenv"),
        ("aiohttp", "aiohttp"),
        ("httpx", "httpx"),
        ("websockets", "websockets"),
    ]
    missing = []
    for mod, pkg in required:
        try:
            __import__(mod)
        except ImportError as err:
            missing.append(f"{pkg} (module: {mod}, error: {err})")
    if missing:
        msg = f"[FATAL] Missing required packages from requirements.txt: {', '.join(missing)}"
        logger.critical(msg)
        raise RuntimeError(msg)


# Enforce startup import check
check_startup_dependencies()


def _warn_local_only_security() -> None:
    """Warns if the local-mode API is configured for non-loopback exposure."""
    local_hosts = {"localhost", "127.0.0.1", "::1", "[::1]", "testserver", "test"}
    local_prefixes = (
        "http://localhost", "https://localhost",
        "http://127.0.0.1", "https://127.0.0.1",
    )
    nonlocal_hosts = sorted(
        host for host in settings.ALLOWED_HOSTS if host not in local_hosts
    )
    nonlocal_origins = sorted(
        origin for origin in settings.ALLOWED_ORIGINS
        if not origin.startswith(local_prefixes)
    )
    if nonlocal_hosts or nonlocal_origins:
        logger.warning(
            "[security] Non-local exposure detected (hosts=%s, origins=%s). "
            "ReconForge currently uses local-mode auth only — do not expose "
            "this API publicly.",
            nonlocal_hosts or "-",
            nonlocal_origins or "-",
        )
    else:
        logger.info(
            "[security] Local-only mode: auth is a local stub and the API "
            "should remain bound to 127.0.0.1."
        )


def _install_quiet_connection_reset_handler() -> None:
    """Silences the known-benign Proactor "connection_lost" ERROR on Windows.

    Browsers frequently reset keep-alive/WebSocket TCP connections. The
    ProactorEventLoop then tries to shut down an already-reset socket and logs
    a full asyncio traceback (WinError 10053/10054) that is not actionable.
    Keep it at debug level while leaving every other loop error untouched.
    """
    if sys.platform != "win32":
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    def _handler(loop_: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        message = str(context.get("message") or "")
        winerror = getattr(exc, "winerror", None)
        if (
            isinstance(exc, (ConnectionResetError, ConnectionAbortedError))
            and winerror in (10053, 10054)
            and "_call_connection_lost" in message
        ):
            logger.debug("Ignoring benign Windows connection teardown: %s", exc)
            return
        loop_.default_exception_handler(context)

    loop.set_exception_handler(_handler)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _install_quiet_connection_reset_handler()
    _warn_local_only_security()
    # Connect to database on startup
    await connect_to_mongo()
    db = get_database()
    if db is not None:
        try:
            # 1. Backfill migration (idempotent, runnable on startup or via script)
            await run_asset_backfill_migration(db)
        except Exception as mig_err:
            logger.error(f"[main] Asset backfill migration failed on startup: {mig_err}")

        try:
            # 1b. One-time: enable switches that were previously hard-coded ON
            await enable_previously_ignored_phase_switches(db)
        except Exception as sw_err:
            logger.error(f"[main] Phase-switch migration failed on startup: {sw_err}")

        try:
            # 1c. One-time: Arjun/x8 parameter discovery is on-demand only now
            await disable_automatic_param_discovery(db)
        except Exception as pd_err:
            logger.error(f"[main] Param-discovery migration failed on startup: {pd_err}")

        try:
            # 1d. One-time: scan all discovered JS/bodies for secrets
            await configure_incremental_secret_scanning(db)
        except Exception as ss_err:
            logger.error(f"[main] Secret-scan migration failed on startup: {ss_err}")

        try:
            # 2. Startup recovery: mark jobs stuck in running with no live process as interrupted
            await recover_stuck_jobs(db)
        except Exception as rec_err:
            logger.error(f"[main] Startup job recovery failed: {rec_err}")

    # Start in-process scan scheduler
    scheduler.start()
    yield
    # Stop scheduler and close connection on shutdown
    await scheduler.stop()
    await close_mongo_connection()

app = FastAPI(
    title=settings.PROJECT_NAME,
    version="1.0.0",
    description="Attack Surface Discovery & Asset Management Platform",
    lifespan=lifespan
)

class SecurityGuardMiddleware:
    """
    DNS-rebinding protection and Origin enforcement for single-user local mode.
    - Validates Host header against settings.ALLOWED_HOSTS.
    - Enforces Origin header on state-changing HTTP requests and WebSocket connections.
    """
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            headers = dict(scope.get("headers", []))

            # 1. Host header validation (DNS-rebinding prevention)
            host_raw = headers.get(b"host", b"").decode("latin1").strip()
            if host_raw:
                if ":" in host_raw and not host_raw.startswith("["):
                    clean_host = host_raw.split(":")[0].lower()
                elif host_raw.startswith("[") and "]" in host_raw:
                    clean_host = host_raw.split("]")[0].lower() + "]"
                else:
                    clean_host = host_raw.lower()

                if clean_host not in settings.ALLOWED_HOSTS:
                    if scope["type"] == "http":
                        response = Response("Invalid Host header (DNS-rebinding protection)", status_code=400)
                        await response(scope, receive, send)
                        return
                    else:
                        await send({"type": "websocket.close", "code": 4403})
                        return

            # 2. Origin validation for state-changing HTTP requests
            if scope["type"] == "http":
                method = scope.get("method", "").upper()
                if method in ("POST", "PUT", "DELETE", "PATCH"):
                    origin_raw = headers.get(b"origin", b"").decode("latin1").strip()
                    if origin_raw and origin_raw not in settings.ALLOWED_ORIGINS:
                        response = Response("Forbidden Origin", status_code=403)
                        await response(scope, receive, send)
                        return

            # 3. Origin validation for WebSocket connections
            if scope["type"] == "websocket":
                origin_raw = headers.get(b"origin", b"").decode("latin1").strip()
                if origin_raw and origin_raw not in settings.ALLOWED_ORIGINS:
                    await send({"type": "websocket.close", "code": 4403})
                    return

        await self.app(scope, receive, send)


app.add_middleware(SecurityGuardMiddleware)

# Enable CORS for React frontend (strictly restricted in single-user local mode)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount screenshots statically
os.makedirs("screenshots", exist_ok=True)
app.mount("/screenshots", StaticFiles(directory="screenshots"), name="screenshots")

# Mount API Routers
app.include_router(auth.router, prefix=settings.API_V1_STR)
app.include_router(projects.router, prefix=settings.API_V1_STR)
app.include_router(assets.router, prefix=settings.API_V1_STR)
app.include_router(jobs.router, prefix=settings.API_V1_STR)
app.include_router(reports.router, prefix=settings.API_V1_STR)
app.include_router(iot.router, prefix=settings.API_V1_STR)
app.include_router(system.router, prefix=settings.API_V1_STR)
app.include_router(diffs.router, prefix=settings.API_V1_STR)
app.include_router(runs.router, prefix=settings.API_V1_STR)

@app.get("/")
def read_root():
    from app.database import db_helper
    is_mock = getattr(db_helper, "is_mock", False)
    return {
        "status": "online",
        "service": settings.PROJECT_NAME,
        "message": "ReconForge ASM platform API is running.",
        "in_memory_db": is_mock,
        "db_type": "in_memory" if is_mock else "mongodb",
        "warning": "Running on in-memory DB, data will be lost" if is_mock else None,
    }
