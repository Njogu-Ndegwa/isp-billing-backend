"""A router that serves customers is not "Down" because its management tunnel is.

2026-12-13, router 734 (KENJOE NETWORKS #3): the home screen said "Down 7 d" and
"2 paying customers cut off" while the router delivered 105 payments in 14 days
over the HTTPS check-in. Only its WireGuard management tunnel was dead, so the
reachability probe (TCP 8728 over the tunnel) said offline.

Rule pinned here: a router the probe calls offline that called us over the
internet within SERVING_CONTACT_FRESH (a check-in, or its expiry reaper) is
``working``: not counted offline, not in ``down``, with the date remote
management was last reached. Check-ins over public HTTPS are now kept as
RouterPublicContact rows so uptime stops counting those tunnel-only outages.
"""
from datetime import datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.db.models import RouterPublicContact
from app.services import checkin_delivery, router_checkin_actions
from app.services.assistant import briefing as briefing_mod
from app.services.router_availability import SERVING_CONTACT_FRESH, recent_internet_contacts
from tests.factories import make_reseller, make_router
from tests.test_assistant import auth, client, owner  # noqa: F401
from tests.test_router_checkin import IDENT, _checkin, pilot  # noqa: F401


@pytest.fixture(autouse=True)
def _clean_memory():
    checkin_delivery.reset_state()
    router_checkin_actions.reset_state()
    briefing_mod.reset_cache()
    yield
    checkin_delivery.reset_state()
    router_checkin_actions.reset_state()
    briefing_mod.reset_cache()


@pytest_asyncio.fixture
async def checkin_client(pilot, monkeypatch):  # noqa: F811
    """The check-in endpoint alone (same setup as tests/test_router_checkin.py)."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    import app.api.router_checkin_routes as routes
    from app.config import settings

    monkeypatch.setattr(routes, "_pool_under_pressure", lambda: False)
    routes.reset_state()
    monkeypatch.setattr(settings, "CHECKIN_ENABLED", True)
    monkeypatch.setattr(settings, "CHECKIN_KILL_SWITCH", False)
    monkeypatch.setattr(settings, "CHECKIN_MODE", "add")
    monkeypatch.setattr(settings, "CHECKIN_ROUTER_IDS", str(pilot["router"].id))
    application = FastAPI()
    application.include_router(routes.router)
    async with AsyncClient(transport=ASGITransport(app=application), base_url="http://test") as c:
        yield c


async def _offline(db, reseller, name, now):
    return await make_router(db, reseller, name=name, last_status=False, last_checked_at=now,
                             last_online_at=now - timedelta(days=7))


@pytest.mark.asyncio
async def test_recent_internet_contacts_is_one_batch_with_memory_merged(db):
    reseller = await make_reseller(db)
    now = datetime.utcnow()
    a = await _offline(db, reseller, "A", now)
    b = await _offline(db, reseller, "B", now)
    c = await _offline(db, reseller, "C", now)
    db.add(RouterPublicContact(router_id=a.id, contacted_at=now - timedelta(minutes=5), source="expiry_check"))
    db.add(RouterPublicContact(router_id=b.id, contacted_at=now - SERVING_CONTACT_FRESH - timedelta(minutes=1),
                               source="expiry_check"))
    await db.commit()
    # c only checked in (this process saw it); nothing in the table yet
    checkin_delivery._stats[c.id] = checkin_delivery.RouterCheckinStats(checkins=1,
                                                                        last_checkin_at=now - timedelta(minutes=1))

    out = await recent_internet_contacts(db, [a.id, b.id, c.id], now=now)
    assert set(out) == {a.id, c.id}            # b's last call is too old
    assert out[c.id] == now - timedelta(minutes=1)
    assert await recent_internet_contacts(db, [], now=now) == {}


@pytest.mark.asyncio
async def test_briefing_says_working_not_down_when_the_router_still_calls_in(client, owner, db):  # noqa: F811
    from app.db.models import CustomerStatus
    from tests.factories import make_customer, make_plan

    reseller, token = owner
    now = datetime.utcnow()
    plan = await make_plan(db, reseller, name="Daily 50", price=50, duration_value=1)
    serving = await _offline(db, reseller, "KENJOE #3", now)
    dead = await _offline(db, reseller, "Dead", now)
    silent_since = await _offline(db, reseller, "Quiet an hour", now)
    online = await make_router(db, reseller, name="Shop", last_status=True, last_checked_at=now)
    ids = (serving.id, dead.id, silent_since.id, online.id)
    for i, rid in enumerate((serving.id, serving.id, dead.id)):
        await make_customer(db, reseller, plan, status=CustomerStatus.ACTIVE, expiry=now + timedelta(days=1),
                            name=f"C{i}", phone=f"25470000020{i}", router_id=rid)
    db.add(RouterPublicContact(router_id=serving.id, contacted_at=now - timedelta(minutes=3), source="checkin"))
    db.add(RouterPublicContact(router_id=silent_since.id, contacted_at=now - timedelta(hours=1), source="checkin"))
    await db.commit()

    b = (await client.get("/api/assistant/briefing", headers=auth(token))).json()
    routers = b["routers"]
    assert (routers["total"], routers["online"], routers["offline"], routers["working"]) == (4, 1, 2, 1)
    assert sorted(d["id"] for d in routers["down"]) == sorted([dead.id, silent_since.id])

    by_id = {r["id"]: r for r in routers["list"]}
    assert set(by_id) == set(ids)
    w = by_id[serving.id]
    assert w["status"] == "working" and w["active_customers"] == 2
    assert w["management_offline_since"] == (now - timedelta(days=7)).isoformat() + "Z"
    assert w["last_contact_at"].endswith("Z")
    assert by_id[dead.id]["status"] == "offline" and "management_offline_since" not in by_id[dead.id]
    assert by_id[silent_since.id]["status"] == "offline"   # an hour of silence is down again
    # trouble first: down, then working, then the rest
    order = [r["id"] for r in routers["list"]]
    assert order.index(serving.id) > max(order.index(dead.id), order.index(silent_since.id))
    assert order.index(serving.id) < order.index(online.id)


@pytest.mark.asyncio
async def test_a_public_checkin_is_kept_as_a_public_contact_at_most_every_ten_minutes(
        checkin_client, pilot, session_factory):  # noqa: F811
    import app.api.router_checkin_routes as routes

    for _ in range(3):
        assert (await _checkin(checkin_client)).status_code == 200
    async with session_factory() as s:
        rows = (await s.execute(select(RouterPublicContact))).scalars().all()
    assert [(r.router_id, r.source) for r in rows] == [(pilot["router"].id, "checkin")]

    # ten minutes on, the next check-in is kept again
    routes._last_public_contact[pilot["router"].id] -= routes.PUBLIC_CONTACT_EVERY
    assert (await _checkin(checkin_client)).status_code == 200
    async with session_factory() as s:
        assert len((await s.execute(select(RouterPublicContact))).scalars().all()) == 2


@pytest.mark.asyncio
async def test_a_checkin_through_the_tunnel_is_not_a_public_contact(
        checkin_client, pilot, session_factory):  # noqa: F811
    from app.services.usage_push_auth import derive_checkin_token

    checkin_delivery._last_checkin.clear()
    r = await checkin_client.post(
        "/api/router/checkin", content=f"v=1&id={IDENT}&n=0&macs=",
        headers={"Authorization": f"Bearer {derive_checkin_token(IDENT)}", "Content-Type": "text/plain",
                 "X-Bitwave-Push-Channel": "tunnel"},
    )
    assert r.status_code == 200
    async with session_factory() as s:
        assert (await s.execute(select(RouterPublicContact))).scalars().all() == []
