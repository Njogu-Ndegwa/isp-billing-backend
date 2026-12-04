"""Online-time hotspot plans: app/services/online_time_credit.py.

The properties that matter:
- off by default: nobody's expiry moves unless the reseller opted in;
- an online customer never gets free time (absence must span two reads);
- credit is capped per purchase and a payment resets it;
- no DB session is held across the router read.
"""
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from app.db import database
from app.db.models import Customer, CustomerStatus, PortalSettings
from app.services import online_time_credit as otc
from app.services.online_time_credit import _Seen, away_macs, credit_for
from tests.factories import make_customer, make_plan, make_reseller, make_router

MAC = "AA:BB:CC:00:10:01"
MAC2 = "AA:BB:CC:00:10:02"
IP = "10.0.77.1"


# --- pure rules ---------------------------------------------------------------

def test_absent_or_long_idle_hosts_are_away_and_active_ones_are_not():
    hosts = [
        {"mac-address": MAC, "idle-time": "12s"},
        {"mac-address": MAC2, "idle-time": "9m3s"},
    ]
    assert away_macs(hosts, {MAC, MAC2}) == {MAC2}
    assert away_macs([], {MAC}) == {MAC}


def test_credit_needs_away_at_both_reads_and_a_sane_gap():
    now = datetime(2026, 12, 3, 12, 0, 0)
    prev = _Seen(now - timedelta(seconds=300), {MAC, MAC2})
    secs, earning = credit_for(prev, now, {MAC})
    assert secs == 300 and earning == {MAC}            # MAC2 came back: nothing
    assert credit_for(None, now, {MAC}) == (0, set())   # first read is a baseline
    stale = _Seen(now - timedelta(hours=2), {MAC})
    assert credit_for(stale, now, {MAC}) == (0, set())  # stalled job hands out nothing


# --- fakes ------------------------------------------------------------------

OPEN = {"n": 0}


def counting(session_factory):
    @asynccontextmanager
    async def factory():
        OPEN["n"] += 1
        try:
            async with session_factory() as s:
                yield s
        finally:
            OPEN["n"] -= 1
    return factory


class FakeRouterOS:
    def __init__(self, hosts, reachable=True):
        self.hosts = hosts
        self.reachable = reachable

    def connect(self):
        assert OPEN["n"] == 0, "DB session held across RouterOS I/O"
        return self.reachable

    def disconnect(self):
        pass

    def send_command(self, cmd, args=None):
        assert cmd == "/ip/hotspot/host/print"
        return {"data": [dict(h) for h in self.hosts]}


@pytest.fixture
def wired(session_factory, monkeypatch):
    OPEN["n"] = 0
    otc.reset_state()
    monkeypatch.setattr(database, "async_session", counting(session_factory))
    monkeypatch.setattr(otc, "_running", False)
    from app.services import mikrotik_background
    monkeypatch.setattr(mikrotik_background, "_background_db_pool_is_busy", lambda _n: False)
    routers: dict[str, FakeRouterOS] = {}
    monkeypatch.setattr(otc, "MikroTikAPI", lambda ip, *a, **k: routers[ip])
    yield routers
    otc.reset_state()


async def _setup(db, opted_in=True, expiry_hours=2, plan_ids="all", **cust_kw):
    reseller = await make_reseller(db)
    plan = await make_plan(db, reseller)
    chosen = None if plan_ids == "all" else (plan_ids if plan_ids is not None else [plan.id])
    db.add(PortalSettings(user_id=reseller.id, count_online_time_only=opted_in,
                          online_time_plan_ids=chosen))
    router = await make_router(db, reseller, ip_address=IP)
    expiry = (datetime.utcnow() + timedelta(hours=expiry_hours)).replace(microsecond=0)
    c = await make_customer(db, reseller, plan, router, status=CustomerStatus.ACTIVE,
                            expiry=expiry, mac_address=MAC, **cust_kw)
    await db.commit()
    return router, c, expiry


def _prime(router_id, away, seconds_ago=300):
    otc._last[router_id] = _Seen(datetime.utcnow() - timedelta(seconds=seconds_ago), set(away))


async def _expiry(session_factory, cid):
    async with session_factory() as s:
        c = await s.get(Customer, cid)
        return c.expiry, c.online_time_credit_seconds


# --- behaviour ----------------------------------------------------------------

@pytest.mark.asyncio
async def test_away_customer_gets_the_gap_added_to_expiry(db, wired, session_factory):
    router, c, expiry = await _setup(db)
    wired[IP] = FakeRouterOS([])          # device not on the network
    _prime(router.id, {MAC})

    assert await otc.online_time_credit_background() == 1

    new_expiry, credit = await _expiry(session_factory, c.id)
    gained = (new_expiry - expiry).total_seconds()
    assert 299 <= gained <= 310 and credit == int(gained)


@pytest.mark.asyncio
async def test_online_customer_time_keeps_running(db, wired, session_factory):
    router, c, expiry = await _setup(db)
    wired[IP] = FakeRouterOS([{"mac-address": MAC, "idle-time": "3s"}])
    _prime(router.id, {MAC})              # was away, is back now: no credit

    assert await otc.online_time_credit_background() == 0
    assert (await _expiry(session_factory, c.id)) == (expiry, 0)


@pytest.mark.asyncio
async def test_off_by_default_nothing_moves(db, wired, session_factory):
    router, c, expiry = await _setup(db, opted_in=False)
    wired[IP] = FakeRouterOS([])
    _prime(router.id, {MAC})

    assert await otc.online_time_credit_background() == 0
    assert (await _expiry(session_factory, c.id)) == (expiry, 0)


@pytest.mark.asyncio
async def test_first_read_is_only_a_baseline(db, wired, session_factory):
    router, c, expiry = await _setup(db)
    wired[IP] = FakeRouterOS([])

    assert await otc.online_time_credit_background() == 0
    assert (await _expiry(session_factory, c.id)) == (expiry, 0)
    assert otc._last[router.id].away == {MAC}


@pytest.mark.asyncio
async def test_unreachable_router_earns_nothing_and_resets_the_baseline(db, wired, session_factory):
    router, c, expiry = await _setup(db)
    wired[IP] = FakeRouterOS([], reachable=False)
    _prime(router.id, {MAC})

    assert await otc.online_time_credit_background() == 0
    assert (await _expiry(session_factory, c.id)) == (expiry, 0)
    assert router.id not in otc._last


@pytest.mark.asyncio
async def test_credit_is_capped_per_purchase(db, wired, session_factory, monkeypatch):
    router, c, expiry = await _setup(db)
    async with session_factory() as s:
        row = await s.get(Customer, c.id)
        row.online_time_credit_seconds = otc.MAX_CREDIT_SECONDS - 100
        await s.commit()
    wired[IP] = FakeRouterOS([])
    _prime(router.id, {MAC})

    await otc.online_time_credit_background()
    new_expiry, credit = await _expiry(session_factory, c.id)
    assert (new_expiry - expiry).total_seconds() == 100
    assert credit == otc.MAX_CREDIT_SECONDS


@pytest.mark.asyncio
async def test_expired_customer_is_not_revived(db, wired, session_factory):
    router, c, expiry = await _setup(db, expiry_hours=-3)
    wired[IP] = FakeRouterOS([])
    _prime(router.id, {MAC})

    assert await otc.online_time_credit_background() == 0
    assert (await _expiry(session_factory, c.id)) == (expiry, 0)


@pytest.mark.asyncio
async def test_payment_resets_the_credit(db, session_factory):
    from app.services.reseller_payments import record_customer_payment

    reseller = await make_reseller(db)
    plan = await make_plan(db, reseller)
    router = await make_router(db, reseller, ip_address=IP)
    c = await make_customer(db, reseller, plan, router, status=CustomerStatus.ACTIVE,
                            expiry=datetime.utcnow() + timedelta(hours=1), mac_address=MAC)
    c.online_time_credit_seconds = 5000
    await db.commit()

    await record_customer_payment(db, c.id, reseller.id, float(plan.price or 10), "cash",
                                  days_paid_for=1)
    await db.commit()
    row = (await db.execute(select(Customer).where(Customer.id == c.id))).scalars().one()
    await db.refresh(row)
    assert row.online_time_credit_seconds == 0


# --- plan choice ----------------------------------------------------------------

def test_plan_choice_none_means_every_plan():
    assert otc.plan_allowed(None, 5)
    assert otc.plan_allowed({5, 6}, 5)
    assert not otc.plan_allowed({6}, 5)
    assert not otc.plan_allowed(set(), 5)
    assert not otc.plan_allowed({5}, None)


@pytest.mark.asyncio
async def test_customer_on_a_chosen_plan_gets_credit(db, wired, session_factory):
    router, c, expiry = await _setup(db, plan_ids=None)   # None here = [this plan]
    wired[IP] = FakeRouterOS([])
    _prime(router.id, {MAC})

    assert await otc.online_time_credit_background() == 1
    new_expiry, _ = await _expiry(session_factory, c.id)
    assert new_expiry > expiry


@pytest.mark.asyncio
async def test_customer_on_a_plan_left_out_keeps_clock_time(db, wired, session_factory):
    router, c, expiry = await _setup(db, plan_ids=[999999])
    wired[IP] = FakeRouterOS([])
    _prime(router.id, {MAC})

    assert await otc.online_time_credit_background() == 0
    assert (await _expiry(session_factory, c.id)) == (expiry, 0)
