"""Online-time hotspot plans: only time on the network counts.

A reseller turns on ``portal_settings.count_online_time_only`` (default off).
For their paid hotspot customers, a 12-hour plan then means 12 hours of being
connected: a customer who uses 2 hours, leaves, and comes back the next day
still has 10 hours.

How: every few minutes this job reads each such router's hotspot host list.
A customer whose device was away (not in the list, or idle longer than
``AWAY_IDLE_SECONDS``) at BOTH the previous read and this one gets the time
between the reads added to ``customers.expiry``. Everything that enforces
access (server cleanup, router reaper, tag sync, MAC-login reconcile, portal
"time left") keeps reading ``expiry`` exactly as before; this job only moves it
later. EXP tags on the router follow via the expiry-tag reconcile.

Why not RouterOS ``limit-uptime``: on bypass routers access is an ip-binding,
so the user's uptime never accrues; on MAC-login routers the code forces
``limit-uptime=0s``; and repairs/reconnects/moves recreate users, resetting the
counter. The server-side credit survives all of that.

Deliberate limits (v1):
- Conservative: an absence must span two reads to earn credit, so a short
  absence (< one interval) earns nothing and an online customer never gets
  free time. A router we cannot read earns nothing (time runs, as today).
- Credit per purchase is capped (``MAX_CREDIT_SECONDS``); every payment resets
  it (``record_customer_payment``).
- Shared/companion devices (``subscription_owner_id`` set) mirror their owner's
  expiry elsewhere, so they are skipped. PPPoE and RADIUS routers are skipped.
- A customer whose expiry falls inside one interval while away can be cut
  before the next read credits it (worst case: under one interval lost).

DB session discipline: targets load in one short session, the router reads
happen with no session held, and credits commit in one short session per
router, re-reading each row first.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import select

from app.db import database
from app.db.models import (
    Customer,
    CustomerStatus,
    PortalSettings,
    Router,
    RouterAuthMethod,
)
from app.services.customer_grace import access_floor, effective_expiry_of
from app.services.mikrotik_api import LANE_BACKGROUND, MikroTikAPI
from app.services.router_diagnosis import parse_ros_duration
from app.services.router_expiry import normalize_mac

logger = logging.getLogger(__name__)

INTERVAL_SECONDS = 300
# A device idle this long counts as away (phones on Wi-Fi chatter constantly).
AWAY_IDLE_SECONDS = 300
# Never credit more than this for one gap: a stalled job must not hand out hours.
MAX_GAP_SECONDS = 2 * INTERVAL_SECONDS + 60
MAX_CREDIT_SECONDS = 30 * 24 * 3600
CONCURRENCY = 3
BUDGET_SECONDS = 240
OFFLINE_SKIP = timedelta(minutes=10)
HOST_PATH = "/ip/hotspot/host"


@dataclass
class Target:
    id: int
    name: str
    ip: str
    username: str
    password: str
    port: int
    # MAC -> customer id
    macs: dict[str, int] = field(default_factory=dict)


@dataclass
class _Seen:
    at: datetime
    away: set[str]


# router id -> the previous read. In memory: a restart just costs one interval.
_last: dict[int, _Seen] = {}
_running = False


def reset_state() -> None:
    """Test hook."""
    _last.clear()


# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------

def away_macs(hosts: list[dict], macs: set[str]) -> set[str]:
    """Which of ``macs`` are away: absent from the host list or idle too long."""
    present: set[str] = set()
    for h in hosts:
        mac = normalize_mac(h.get("mac-address", ""))
        if not mac or mac not in macs:
            continue
        idle = parse_ros_duration(h.get("idle-time"))
        if idle is None or idle < AWAY_IDLE_SECONDS:
            present.add(mac)
    return macs - present


def credit_for(prev: Optional[_Seen], now: datetime, away_now: set[str]) -> tuple[int, set[str]]:
    """Seconds to credit and the MACs earning them (away at both reads)."""
    if prev is None:
        return 0, set()
    gap = (now - prev.at).total_seconds()
    if gap <= 0 or gap > MAX_GAP_SECONDS:
        return 0, set()
    return int(gap), away_now & prev.away


def plan_allowed(plan_ids: Optional[set[int]], plan_id: Optional[int]) -> bool:
    """The reseller's plan choice: None = every hotspot plan, else only those."""
    return plan_ids is None or (plan_id is not None and plan_id in plan_ids)


# ---------------------------------------------------------------------------
# Database (short sessions only)
# ---------------------------------------------------------------------------

async def _opted_in(db) -> dict[int, Optional[set[int]]]:
    """Reseller id -> plan ids online time covers (None = all hotspot plans)."""
    rows = (await db.execute(
        select(PortalSettings.user_id, PortalSettings.online_time_plan_ids)
        .where(PortalSettings.count_online_time_only.is_(True))
    )).all()
    out: dict[int, Optional[set[int]]] = {}
    for uid, ids in rows:
        out[uid] = None if ids is None else {int(i) for i in ids if str(i).lstrip("-").isdigit()}
    return out


async def load_targets(now: datetime) -> list[Target]:
    async with database.async_session() as db:
        opted = await _opted_in(db)
        reseller_ids = list(opted)
        if not reseller_ids:
            await db.commit()
            return []
        routers = (await db.execute(
            select(Router).where(Router.user_id.in_(reseller_ids), Router.ip_address.isnot(None))
        )).scalars().all()
        targets: dict[int, Target] = {}
        for r in routers:
            if getattr(r, "auth_method", None) == RouterAuthMethod.RADIUS:
                continue
            if r.last_status is False and r.last_checked_at and now - r.last_checked_at < OFFLINE_SKIP:
                continue
            targets[r.id] = Target(r.id, r.name or f"router {r.id}", r.ip_address,
                                   r.username, r.password, r.port or 8728)
        if targets:
            rows = (await db.execute(
                select(Customer.id, Customer.router_id, Customer.mac_address,
                       Customer.expiry, Customer.grace_period_minutes,
                       Customer.user_id, Customer.plan_id)
                .where(Customer.router_id.in_(list(targets)),
                       Customer.user_id.in_(reseller_ids),
                       Customer.status == CustomerStatus.ACTIVE,
                       Customer.pppoe_username.is_(None),
                       Customer.subscription_owner_id.is_(None),
                       Customer.mac_address.isnot(None),
                       Customer.expiry > access_floor(now))
            )).all()
            for cid, rid, raw_mac, expiry, grace, uid, plan_id in rows:
                if not plan_allowed(opted.get(uid), plan_id):
                    continue
                eff = effective_expiry_of(expiry, grace)
                mac = normalize_mac(raw_mac)
                if mac and eff and eff > now:
                    targets[rid].macs[mac] = cid
        await db.commit()
    return [t for t in targets.values() if t.macs]


async def apply_credit(router_id: int, customer_ids: list[int], seconds: int, now: datetime) -> list[tuple[int, int]]:
    """Add ``seconds`` to each still-eligible customer's expiry. Returns (id, credited)."""
    done: list[tuple[int, int]] = []
    if not customer_ids or seconds <= 0:
        return done
    async with database.async_session() as db:
        opted_in = await _opted_in(db)
        rows = (await db.execute(
            select(Customer).where(Customer.id.in_(customer_ids)).with_for_update(skip_locked=True)
        )).scalars().all()
        for c in rows:
            if (c.router_id != router_id or c.user_id not in opted_in
                    or c.status != CustomerStatus.ACTIVE or c.pppoe_username
                    or c.subscription_owner_id is not None or not c.expiry
                    or not plan_allowed(opted_in[c.user_id], c.plan_id)):
                continue
            eff = effective_expiry_of(c.expiry, c.grace_period_minutes)
            if not eff or eff <= now:
                continue
            used = int(c.online_time_credit_seconds or 0)
            add = min(seconds, MAX_CREDIT_SECONDS - used)
            if add <= 0:
                continue
            c.expiry = c.expiry + timedelta(seconds=add)
            c.online_time_credit_seconds = used + add
            done.append((c.id, add))
        await db.commit()
    return done


# ---------------------------------------------------------------------------
# Router I/O (no DB session held)
# ---------------------------------------------------------------------------

def read_hosts_sync(t: Target) -> Optional[list[dict]]:
    api = MikroTikAPI(t.ip, t.username, t.password, t.port,
                      timeout=15, connect_timeout=5, lane=LANE_BACKGROUND)
    if not api.connect():
        return None
    try:
        res = api.send_command(f"{HOST_PATH}/print")
        if not isinstance(res, dict) or res.get("error"):
            return None
        return list(res.get("data") or [])
    finally:
        api.disconnect()


async def process_router(t: Target) -> int:
    from app.services.mikrotik_background import router_locks

    async with router_locks.acquire_router_only(f"{t.ip}:{t.port}", holder="online time"):
        hosts = await asyncio.to_thread(read_hosts_sync, t)
    now = datetime.utcnow()
    if hosts is None:
        # Unknown -> no credit, and the next read starts a fresh baseline.
        _last.pop(t.id, None)
        return 0
    away = away_macs(hosts, set(t.macs))
    seconds, earning = credit_for(_last.get(t.id), now, away)
    _last[t.id] = _Seen(now, away)
    if not earning:
        return 0
    done = await apply_credit(t.id, sorted({t.macs[m] for m in earning}), seconds, now)
    if done:
        logger.info("[ONLINE-TIME] router %s (%s): +%ss for %d away customer(s): %s",
                    t.id, t.name, seconds, len(done),
                    ", ".join(str(cid) for cid, _ in done[:20]))
    return len(done)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def online_time_credit_background() -> int:
    """Scheduler entry: never raises."""
    global _running
    if _running:
        return 0
    from app.services.mikrotik_background import _background_db_pool_is_busy

    if _background_db_pool_is_busy("ONLINE-TIME"):
        return 0
    _running = True
    started = time.monotonic()
    try:
        targets = await load_targets(datetime.utcnow())
        if not targets:
            _last.clear()
            return 0
        live = {t.id for t in targets}
        for rid in list(_last):
            if rid not in live:
                _last.pop(rid, None)
        sem = asyncio.Semaphore(CONCURRENCY)

        async def one(t: Target) -> int:
            async with sem:
                if time.monotonic() - started > BUDGET_SECONDS:
                    _last.pop(t.id, None)
                    return 0
                return await process_router(t)

        results = await asyncio.gather(*[one(t) for t in targets], return_exceptions=True)
        for t, r in zip(targets, results):
            if isinstance(r, Exception):
                _last.pop(t.id, None)
                logger.warning("[ONLINE-TIME] router %s failed: %s", t.id, r)
        credited = sum(r for r in results if isinstance(r, int))
        logger.info("[ONLINE-TIME] %d router(s), %d customer(s) credited, %.0fs",
                    len(targets), credited, time.monotonic() - started)
        return credited
    except Exception:  # noqa: BLE001 - background job: log, never raise
        logger.exception("[ONLINE-TIME] run failed")
        return 0
    finally:
        _running = False
