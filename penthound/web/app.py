import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from lymer.api import router as threatmodel_router
from penthound.config import Config, apply_saved_config, save_current_config
from penthound.integrations.defectdojo import validate_connection
from penthound.integrations.defectdojo.flags import is_defectdojo_configured, is_defectdojo_enabled
from penthound.llm import model_registry
from penthound.web.api.connectors import router as connectors_router
from penthound.web.api.scans import router as scans_router
from penthound.web.auth import audit, auth_router, enforce
from penthound.web.auth.oidc import reset_caches as reset_oidc_caches
from penthound.web.schemas import (
    ConfigUpdateRequest,
    ModelEntry,
    ModelLookupRequest,
    ModelRegisterRequest,
)
from penthound.web.services.events import event_bus
from penthound.web.services.scan_manager import scan_manager
from venery.api import router as platform_router


apply_saved_config()

STATIC_DIR = Path(__file__).resolve().parent / "static"


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Bind the serving loop so the scan event bus can safely marshal events
    # published from scan worker threads onto this loop (asyncio.Queue is not
    # thread-safe; see ScanEventBus.publish).
    event_bus.set_loop(asyncio.get_running_loop())

    # A crash/restart leaves scans marked "running" on disk with no live worker
    # thread. Without reconciliation the live-stream WebSocket would treat them
    # as active and block forever, and they could never be stopped.
    try:
        scan_manager.reconcile_orphaned_scans()
    except Exception:  # noqa: BLE001
        logging.getLogger(__name__).warning("Scan reconciliation failed", exc_info=True)

    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Venery Security",
        description="Threat modeling and AI penetration testing platform",
        version="0.1.0",
        lifespan=_lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Security audit trail: log state-changing requests + authz denials, attributed to
    # the resolved Principal. Never breaks a request (best-effort), never logs bodies.
    @app.middleware("http")
    async def _audit(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        try:
            audit.record(request, response.status_code)
        except Exception:  # noqa: BLE001 - auditing must never fail the request
            logging.getLogger("penthound.audit").debug("audit record failed", exc_info=True)
        return response

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/health/ready")
    async def readiness() -> dict[str, str]:
        backend = Config.get("penthound_runtime_backend") or "docker"
        if backend == "kubernetes":
            try:
                from penthound.runtime.kubernetes_runtime import KubernetesRuntime

                KubernetesRuntime.verify_available()
            except Exception as e:
                raise HTTPException(
                    status_code=503,
                    detail=f"Kubernetes runtime not ready: {e}",
                ) from e
        elif backend == "docker":
            try:
                from penthound.runtime.docker_runtime import DockerRuntime

                DockerRuntime.verify_available()
            except Exception as e:
                raise HTTPException(
                    status_code=503,
                    detail=f"Docker runtime not ready: {e}",
                ) from e
        if not Config.get("penthound_llm"):
            raise HTTPException(
                status_code=503,
                detail="LLM not configured: set PENTHOUND_LLM",
            )
        return {"status": "ready", "runtime_backend": backend}

    # RBAC: the auth router self-gates (login/me stay reachable); scans is guarded
    # per-route so its WebSocket can auth via a stream ticket instead; every other
    # module router is guarded wholesale by the capability table in enforcement.py.
    _guard = [Depends(enforce)]
    app.include_router(auth_router)
    app.include_router(scans_router)
    app.include_router(connectors_router, dependencies=_guard)
    app.include_router(threatmodel_router, dependencies=_guard)
    app.include_router(platform_router, dependencies=_guard)

    @app.get("/api/defectdojo/validate", dependencies=[Depends(enforce)])
    async def validate_defectdojo() -> dict[str, object]:
        return validate_connection()

    @app.get("/api/config", dependencies=[Depends(enforce)])
    async def get_config() -> dict[str, str | bool | None]:
        return {
            "penthound_llm": Config.get("penthound_llm"),
            "llm_api_base": Config.get("llm_api_base"),
            "has_api_key": bool(Config.get("llm_api_key")),
            "penthound_llm_input_cost": Config.get("penthound_llm_input_cost"),
            "penthound_llm_output_cost": Config.get("penthound_llm_output_cost"),
            "has_git_pat": bool(Config.get("penthound_git_pat")),
            "penthound_image": Config.get("penthound_image"),
            "penthound_runtime_backend": Config.get("penthound_runtime_backend"),
            "penthound_defectdojo_enabled": Config.get("penthound_defectdojo_enabled"),
            "penthound_defectdojo_url": Config.get("penthound_defectdojo_url"),
            "has_defectdojo_api_key": bool(Config.get("penthound_defectdojo_api_key")),
            "penthound_defectdojo_product_id": Config.get("penthound_defectdojo_product_id"),
            "penthound_defectdojo_engagement_id": Config.get("penthound_defectdojo_engagement_id"),
            "penthound_defectdojo_test_id": Config.get("penthound_defectdojo_test_id"),
            "penthound_defectdojo_close_old_findings": Config.get(
                "penthound_defectdojo_close_old_findings"
            ),
            "penthound_defectdojo_minimum_severity": Config.get(
                "penthound_defectdojo_minimum_severity"
            ),
            "penthound_defectdojo_redact_poc": Config.get("penthound_defectdojo_redact_poc"),
            "penthound_defectdojo_push_mode": Config.get("penthound_defectdojo_push_mode"),
            "defectdojo_configured": is_defectdojo_configured(),
            "defectdojo_enabled": is_defectdojo_enabled(),
            "lymer_defectdojo_enabled": Config.get("lymer_defectdojo_enabled"),
            "lymer_defectdojo_product_name": Config.get("lymer_defectdojo_product_name"),
            "lymer_defectdojo_engagement_prefix": Config.get("lymer_defectdojo_engagement_prefix"),
            "lymer_defectdojo_minimum_severity": Config.get("lymer_defectdojo_minimum_severity"),
            "lymer_defectdojo_sync_severity": Config.get("lymer_defectdojo_sync_severity"),
            "lymer_defectdojo_verified_on_confirm": Config.get(
                "lymer_defectdojo_verified_on_confirm"
            ),
            "lymer_defectdojo_configured": is_defectdojo_configured(),
            # SSO / OIDC (non-secret config, safe to return verbatim).
            "penthound_oidc_issuer": Config.get("penthound_oidc_issuer"),
            "penthound_oidc_client_id": Config.get("penthound_oidc_client_id"),
            "penthound_oidc_audience": Config.get("penthound_oidc_audience"),
            "penthound_oidc_jwks_url": Config.get("penthound_oidc_jwks_url"),
            "penthound_oidc_roles_claim": Config.get("penthound_oidc_roles_claim"),
            "penthound_oidc_algorithms": Config.get("penthound_oidc_algorithms"),
            "penthound_oidc_group_roles": Config.get("penthound_oidc_group_roles"),
            "penthound_oidc_default_role": Config.get("penthound_oidc_default_role"),
            "oidc_configured": bool(
                Config.get("penthound_oidc_issuer") and Config.get("penthound_oidc_client_id")
            ),
        }

    @app.put("/api/config", dependencies=[Depends(enforce)])
    async def update_config(body: ConfigUpdateRequest) -> dict[str, str]:
        import os

        def _set_or_clear(env_name: str, value: str | None) -> None:
            if value is None:
                return
            if value == "":
                # Mark as cleared with an empty value rather than deleting it: an
                # ABSENT env var makes save_current_config keep the prior file value
                # (its "skip when unset" branch), so a redeploy would resurrect the
                # old setting. An empty value makes save drop the key from the file.
                os.environ[env_name] = ""
            else:
                os.environ[env_name] = value

        # penthound_llm (required model) and llm_api_key (a secret the UI never echoes, so a
        # blank field means "keep", not "clear") only take a non-empty value. llm_api_base
        # is an optional, echoed override: a blank field means the user cleared it, so route
        # it through _set_or_clear ("" → drop the key) instead of silently ignoring blanks.
        if body.penthound_llm:
            os.environ["PENTHOUND_LLM"] = body.penthound_llm
        if body.llm_api_key:
            os.environ["LLM_API_KEY"] = body.llm_api_key
        _set_or_clear("LLM_API_BASE", body.llm_api_base)
        _set_or_clear("PENTHOUND_LLM_INPUT_COST", body.penthound_llm_input_cost)
        _set_or_clear("PENTHOUND_LLM_OUTPUT_COST", body.penthound_llm_output_cost)
        _set_or_clear("PENTHOUND_GIT_PAT", body.penthound_git_pat)

        _set_or_clear("PENTHOUND_DEFECTDOJO_ENABLED", body.penthound_defectdojo_enabled)
        _set_or_clear("PENTHOUND_DEFECTDOJO_URL", body.penthound_defectdojo_url)
        _set_or_clear("PENTHOUND_DEFECTDOJO_API_KEY", body.penthound_defectdojo_api_key)
        _set_or_clear("PENTHOUND_DEFECTDOJO_PRODUCT_ID", body.penthound_defectdojo_product_id)
        _set_or_clear("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", body.penthound_defectdojo_engagement_id)
        _set_or_clear("PENTHOUND_DEFECTDOJO_TEST_ID", body.penthound_defectdojo_test_id)
        _set_or_clear(
            "PENTHOUND_DEFECTDOJO_CLOSE_OLD_FINDINGS",
            body.penthound_defectdojo_close_old_findings,
        )
        _set_or_clear(
            "PENTHOUND_DEFECTDOJO_MINIMUM_SEVERITY",
            body.penthound_defectdojo_minimum_severity,
        )
        _set_or_clear("PENTHOUND_DEFECTDOJO_REDACT_POC", body.penthound_defectdojo_redact_poc)
        _set_or_clear("PENTHOUND_DEFECTDOJO_PUSH_MODE", body.penthound_defectdojo_push_mode)
        for _lymer_field in (
            "lymer_defectdojo_enabled",
            "lymer_defectdojo_product_name",
            "lymer_defectdojo_engagement_prefix",
            "lymer_defectdojo_minimum_severity",
            "lymer_defectdojo_sync_severity",
            "lymer_defectdojo_verified_on_confirm",
        ):
            _set_or_clear(_lymer_field.upper(), getattr(body, _lymer_field))
        _set_or_clear("PENTHOUND_OIDC_ISSUER", body.penthound_oidc_issuer)
        _set_or_clear("PENTHOUND_OIDC_CLIENT_ID", body.penthound_oidc_client_id)
        _set_or_clear("PENTHOUND_OIDC_AUDIENCE", body.penthound_oidc_audience)
        _set_or_clear("PENTHOUND_OIDC_JWKS_URL", body.penthound_oidc_jwks_url)
        _set_or_clear("PENTHOUND_OIDC_ROLES_CLAIM", body.penthound_oidc_roles_claim)
        _set_or_clear("PENTHOUND_OIDC_ALGORITHMS", body.penthound_oidc_algorithms)
        _set_or_clear("PENTHOUND_OIDC_GROUP_ROLES", body.penthound_oidc_group_roles)
        _set_or_clear("PENTHOUND_OIDC_DEFAULT_ROLE", body.penthound_oidc_default_role)
        # Issuer / JWKS may have changed — drop cached discovery + JWKS clients so
        # the next verify re-fetches (cheap; a no-op when OIDC is unused).
        reset_oidc_caches()
        try:
            from penthound.integrations.defectdojo import reset_client_cache

            reset_client_cache()
        except ImportError:
            pass

        save_current_config()
        return {"status": "ok"}

    # ── Custom LLM model registry ─────────────────────────────────────────
    @app.get("/api/models", dependencies=[Depends(enforce)])
    async def list_models() -> list[ModelEntry]:
        return [ModelEntry(**row) for row in model_registry.list_models()]

    @app.post("/api/models/lookup", dependencies=[Depends(enforce)])
    async def lookup_model(body: ModelLookupRequest) -> dict[str, Any]:
        # OpenRouter catalog fetch is blocking network I/O — keep it off the loop.
        return await asyncio.to_thread(model_registry.lookup_model_info, body.model_id)

    @app.post("/api/models", dependencies=[Depends(enforce)])
    async def register_model(body: ModelRegisterRequest) -> ModelEntry:
        info = body.model_info.model_dump(exclude_none=True)
        stored = await asyncio.to_thread(model_registry.register_and_persist, body.model_id, info)
        return ModelEntry(model_id=body.model_id, source="custom", model_info=stored)

    @app.delete("/api/models/{model_id:path}", dependencies=[Depends(enforce)])
    async def delete_model(model_id: str) -> dict[str, str]:
        if not model_registry.delete_model(model_id):
            raise HTTPException(
                status_code=404,
                detail=f"No custom model registered with id {model_id!r}",
            )
        return {"status": "ok"}

    if STATIC_DIR.is_dir():
        app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")

        # index.html must never be cached, or the browser keeps pointing at a
        # stale (content-hashed) JS bundle after a rebuild. The hashed assets
        # under /assets are safe to cache forever.
        no_cache = {"Cache-Control": "no-cache, no-store, must-revalidate"}
        static_root = STATIC_DIR.resolve()

        @app.get("/{full_path:path}")
        async def spa_fallback(full_path: str) -> FileResponse:
            # This route is unauthenticated and full_path arrives percent-decoded, so
            # it can hold "../" or an absolute path. Serve only what resolves inside
            # the static root.
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found")
            try:
                file_path = (static_root / full_path).resolve()
            except ValueError as e:  # embedded NUL byte
                raise HTTPException(status_code=404, detail="Not found") from e
            if not file_path.is_relative_to(static_root):
                raise HTTPException(status_code=404, detail="Not found")
            if file_path.is_file() and file_path.name != "index.html":
                return FileResponse(file_path)
            return FileResponse(static_root / "index.html", headers=no_cache)

    return app


app = create_app()
