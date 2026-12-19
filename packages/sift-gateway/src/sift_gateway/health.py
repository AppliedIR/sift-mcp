"""Health check endpoint."""

import asyncio
import logging
import sys

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

if sys.version_info < (3, 11):
    from exceptiongroup import BaseExceptionGroup

logger = logging.getLogger(__name__)

# Timeout (seconds) for individual backend health checks
_HEALTH_CHECK_TIMEOUT = 10


async def health_endpoint(request: Request) -> JSONResponse:
    """GET /health — returns gateway status and backend health.

    Response:
        {
            "status": "ok",
            "backends": {
                "forensic-mcp": {"status": "ok", "type": "stdio", "tools": 5},
                ...
            },
            "tools_count": 42
        }

    The top-level status is "starting" while any backend is in the boot
    start, else "ok" when every backend is, else "degraded". A backend's is
    "ok", "degraded" (it runs and answers calls, but not everything works:
    "error" says what), "starting", "stopped" or "error".
    """
    gateway = request.app.state.gateway

    async def _check_one(name: str, backend) -> tuple[str, dict]:
        try:
            result = await asyncio.wait_for(
                backend.health_check(), timeout=_HEALTH_CHECK_TIMEOUT
            )
            return name, gateway.health_shown(name, result)
        except asyncio.TimeoutError:
            logger.warning(
                "Health check timed out for backend %s after %ds",
                name,
                _HEALTH_CHECK_TIMEOUT,
            )
            return name, {"status": "error", "error": "health check timed out"}
        except (Exception, asyncio.CancelledError, BaseExceptionGroup) as exc:
            logger.warning(
                "Health check failed for backend %s: %s: %s",
                name,
                type(exc).__name__,
                exc,
            )
            return name, {"status": "error", "error": "backend unavailable"}

    results = await asyncio.gather(
        *(_check_one(n, b) for n, b in gateway.backends.items())
    )
    backend_health = dict(results)
    # A joined backend that isn't loaded is an error, not missing
    for name in list(getattr(gateway, "_unloaded", {})):
        entry = {"status": "error", "error": gateway.not_loaded_text(name)}
        current = gateway.backends.get(name)
        if current is not None and current.started:
            entry["serving_previous"] = True
        backend_health[name] = entry

    tools_count = len(gateway._tool_map)
    statuses = [h.get("status") for h in backend_health.values()]
    if "starting" in statuses:
        status = "starting"
    else:
        status = "ok" if all(s == "ok" for s in statuses) else "degraded"

    return JSONResponse(
        {
            "status": status,
            "backends": backend_health,
            "tools_count": tools_count,
        }
    )


def health_routes() -> list[Route]:
    """Return the health check route."""
    return [Route("/health", health_endpoint, methods=["GET"])]
