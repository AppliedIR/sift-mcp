"""While the boot start runs, a backend it hasn't started yet is "starting".

The gateway listens before its backends are up, so /health and the backend
and service lists answer during the boot start. A backend still in that start
reads "starting", and so does the top level of /health; once the start ends,
a backend that didn't start reads "stopped" again (the late-start checker
retries it).
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest
from sift_gateway.health import health_endpoint
from sift_gateway.rest import list_backends, list_services

from .test_one_start_path import LOGGER, SHORT, Gated, Rig, _Row, settles, until

pytestmark = pytest.mark.timeout(60)


@pytest.fixture
async def rig(caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger=LOGGER)
    r = Rig(caplog, monkeypatch)
    yield r
    await r.close()


def _request(gw):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(gateway=gw)))


async def health(gw) -> dict:
    return json.loads((await health_endpoint(_request(gw))).body)


async def listed(route, gw, key) -> dict:
    body = json.loads((await route(_request(gw))).body)
    return {entry["name"]: entry for entry in body[key]}


async def test_a_backend_in_the_boot_start_reads_starting(rig):
    row = _Row()
    slow, fast = Gated("slow", ["block"]), Gated("fast")
    gw = rig.gateway(slow, fast)
    boot = rig.spawn("boot", gw.start)
    await until(slow.entered.is_set, "the boot start entered slow")
    await until(lambda: fast.started, "fast started")
    h = await health(gw)
    row.check("top: starting", h["status"] == "starting", h["status"])
    row.check("slow: starting", h["backends"]["slow"]["status"] == "starting", h)
    row.check("fast: ok", h["backends"]["fast"]["status"] == "ok", h)
    services = await listed(list_services, gw, "services")
    row.check(
        "services: slow starting",
        services["slow"]["health"]["status"] == "starting",
        services["slow"],
    )
    row.check("services: slow not started", not services["slow"]["started"], 0)
    backends = await listed(list_backends, gw, "backends")
    row.check(
        "backends: slow starting",
        backends["slow"]["health"]["status"] == "starting",
        backends["slow"],
    )
    slow.release()
    row.check("boot start ends", await settles(boot.done), boot)
    h = await health(gw)
    row.check("top: ok after", h["status"] == "ok", h["status"])
    row.check("slow: ok after", h["backends"]["slow"]["status"] == "ok", h)
    row.done()


async def test_a_backend_the_boot_start_failed_reads_stopped(rig):
    row = _Row()
    bad, good = Gated("bad", ["block-raise"]), Gated("good")
    gw = rig.gateway(bad, good)
    boot = rig.spawn("boot", gw.start)
    await until(bad.entered.is_set, "the boot start entered bad")
    h = await health(gw)
    row.check("during: bad starting", h["backends"]["bad"]["status"] == "starting", h)
    bad.release()
    row.check("boot start ends", await settles(boot.done), boot)
    h = await health(gw)
    row.check("after: bad stopped", h["backends"]["bad"]["status"] == "stopped", h)
    row.check("after: top degraded", h["status"] == "degraded", h["status"])
    services = await listed(list_services, gw, "services")
    row.check(
        "after: services bad stopped",
        services["bad"]["health"]["status"] == "stopped",
        services["bad"],
    )
    row.done()


async def test_without_a_boot_start_a_stopped_backend_reads_stopped(rig):
    """Lazy start, or before the boot start: nothing is "starting"."""
    row = _Row()
    idle = Gated("idle")
    gw = rig.gateway(idle)
    h = await health(gw)
    row.check("idle: stopped", h["backends"]["idle"]["status"] == "stopped", h)
    row.check("top: degraded", h["status"] == "degraded", h["status"])
    row.done()


async def test_one_starting_backend_beside_a_failed_one_keeps_the_top_starting(rig):
    """The top level is "starting" while any backend is, even beside an error."""
    row = _Row()
    slow, gone = Gated("slow", ["block"]), Gated("gone", ["raise"])
    gw = rig.gateway(slow, gone)
    boot = rig.spawn("boot", gw.start)
    await until(slow.entered.is_set, "the boot start entered slow")
    await until(lambda: gone.starts == 1 and not gone.inside, "gone's start failed")
    h = await health(gw)
    row.check("gone: stopped", h["backends"]["gone"]["status"] == "stopped", h)
    row.check("slow: starting", h["backends"]["slow"]["status"] == "starting", h)
    row.check("top: starting", h["status"] == "starting", h["status"])
    slow.release()
    row.check("boot start ends", await settles(boot.done), boot)
    h = await health(gw)
    row.check("top: degraded after", h["status"] == "degraded", h["status"])
    row.done()


async def test_under_lazy_start_nothing_waits_and_a_backend_reads_stopped(rig):
    """lazy_start: the boot start starts nothing, so tools/list doesn't wait
    for it and no backend reads "starting"."""
    row = _Row()
    a = Gated("a")
    gw = rig.gateway(a)
    gw.config["gateway"] = {"lazy_start": True}
    await gw.start()
    row.check("no start", a.starts == 0, a.who)
    listing = rig.spawn("list", gw.get_tools_list)
    row.check("tools/list answers at once", await settles(listing.done, SHORT), 0)
    h = await health(gw)
    row.check("a: stopped", h["backends"]["a"]["status"] == "stopped", h)
    row.check("top: degraded", h["status"] == "degraded", h["status"])
    row.done()
