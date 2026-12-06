"""Router-push usage channel: routers report their own usage instead of us polling.

Why this exists
---------------
Usage has always been derived by polling every router for its simple-queue byte
counters and diffing consecutive samples.  That is a treadmill: the poller walks
the fleet in chunks, so each router is revisited only every ``fleet_size / chunk``
ticks — ~49 minutes at 187 routers, and worse with every router added.  Any
session shorter than that window opens and closes between two samples and is
never counted at all.  Measured on router 277 (SkyNet Connect, who sell 15/30/80
minute plans): 11.28 GB actually crossed the WAN in 24h, 0.37 GB was attributed
to customers — 3.3%.

Pushing inverts the cost.  The router reads counters it already holds in memory,
and reports them on its own outbound check-in — the same direction the
pull-provisioning channel already uses to survive flaky/Starlink uplinks.  Server
cost per router is zero polling, so it does not degrade as the fleet grows.

Two kinds of report arrive on this path:

* **periodic** — "here is where everyone stands right now", every couple of
  minutes.  Feeds the dashboard and cap watching.
* **final** (``final=True``) — sent from the hotspot profile's ``on-logout``
  hook (or PPP ``on-down``) when a session ends, carrying its exact total.  This
  is what makes short sessions exact rather than sampled.

Design constraints
------------------
* Usage is written through :func:`record_queue_usage_sample`, the same helper the
  poller uses, so both paths produce identical rows and the reseller dashboard
  keeps reading one source of truth.
* Ingest is **DB-only**.  Customers that cross their cap are returned to the
  caller for enforcement in a separate step, so no DB session is ever held across
  RouterOS I/O (AGENTS.md, Database Session Discipline).
* This endpoint is reachable from the field, so a report is only ever applied to
  a customer that belongs to the reporting router.  Anything else is rejected and
  counted, never silently dropped.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.db.database import async_session
from app.db.models import (
    BandwidthSnapshot,
    ConnectionType,
    Customer,
    CustomerStatus,
    CustomerUsagePeriod,
    Plan,
    SubscriptionStatus,
    User,
)
from app.services.mikrotik_api import normalize_mac_address
from app.services.pppoe_sessions import resolve_extra_session_customer
from app.services.static_ip import STATIC_KEY_PREFIX, normalize_static_ip
from app.services.router_availability import record_router_availability
from app.services.usage_counters import record_queue_usage_sample
from app.services.usage_tracking import fup_cap_mb, fup_usage_bytes
from app.services.customer_grace import has_access_time

logger = logging.getLogger(__name__)

# One router's batch is bounded by how many queues it has (fleet peak is ~53), but
# the commit is chunked anyway so a misbehaving or unusually large router can
# never hold a pooled connection open across hundreds of row writes.
PUSH_COMMIT_CHUNK = 100

# A single batch is capped so a malformed or hostile payload cannot make the
# server do unbounded work in one request.
MAX_REPORTS_PER_BATCH = 500

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$|^[0-9A-Fa-f]{12}$")
# RouterOS accepts almost any text as a PPP secret name, and resellers use it:
# "house 24", "TELV!AN", "Mama mishel" are live usernames. Rejecting them here
# drops the customer's usage and live queue. Only control characters and the
# JSON-breaking quote/backslash are refused; the key must still match a
# customer on the router before anything is banked.
_PPPOE_USERNAME_RE = re.compile(r'^[^\x00-\x1f\x7f"\\]{1,64}$')

# No real queue counter reaches 9 PB. A value above this is a corrupt read or a
# hostile router, and banking it would instantly trip FUP and cut off a paying
# customer — the mirror of the pull channel's free-internet bug. Also keeps every
# value JSON-safe and inside BIGINT.
MAX_PLAUSIBLE_COUNTER_BYTES = 2 ** 53

# Reseller subscription states whose routers we still do work for.
_PAYING_STATUSES = (SubscriptionStatus.ACTIVE, SubscriptionStatus.TRIAL)


@dataclass
class UsageReport:
    """One queue's cumulative counters as the router sees them.

    ``queue_key`` is the canonical key: a MAC for hotspot queues (any separator
    style — it is normalized here) or ``pppoe:<username>`` for PPPoE.
    """

    queue_key: str
    upload_bytes: int
    download_bytes: int
    final: bool = False
    queue_name: str = ""
    target_ip: str = ""
    max_limit: str = ""
    # "queue": a simple-queue counter (default). "host": a /ip hotspot host
    # counter for one device — real-time pilot routers are metered from these.
    source: str = "queue"
    # Native subscriptions can arrive before their HTTP batch is sent. Preserve
    # the actual observation time so another writer's newer sample wins.
    sampled_at: Optional[datetime] = None


# Device-metered usage rows live under their own key so a queue counter and a
# host counter for the same MAC can never be diffed against each other.
HOST_KEY_PREFIX = "host:"


def host_usage_key(mac: str, address: str) -> str:
    """Usage-row key for ONE /ip hotspot host entry: ``host:<MAC>@<address>``.

    A device can hold several host entries at once — a phone on mobile data or
    a VPN gets a second entry for its stray source address next to its real
    LAN one (72:7B:64:EB:A4:72 on router 118: 671 MB on .233, 28 KB on
    10.47.135.116). Keyed by MAC alone, the two counters were diffed against
    each other every push; each drop looked like a counter reset and the
    device's whole running total was re-banked once a minute (731 GB booked
    for a 10 Mbps plan in six hours, 2026-09-29). Each entry is its own
    monotonic counter, so each gets its own row.
    """
    address = str(address or "").strip().split("/", 1)[0]
    key = f"{HOST_KEY_PREFIX}{mac}@{address}" if address else f"{HOST_KEY_PREFIX}{mac}"
    return key[:50]  # user_bandwidth_usage.mac_address is String(50)


@dataclass
class RouterMetrics:
    """Router-level numbers a reporter may include alongside its usage batch.

    All values are read-only facts the router already holds; nothing here can
    instruct the server to change anything.
    """

    iface_rx_bytes: int
    iface_tx_bytes: int
    hotspot_active: int = 0
    pppoe_active: int = 0
    queue_count: int = 0
    # Addresses of the bypassed hotspot hosts, when the report lists hosts.
    # Static-IP customers reach the internet as bypassed hosts, so
    # ``hotspot_active`` includes them; these let the snapshot count them apart.
    bypassed_host_ips: Optional[frozenset] = None


def online_static_count(bypassed_host_ips, static_ips) -> Optional[int]:
    """Static-IP customers online = bypassed hosts sitting on a static customer's IP.

    None when the router did not list its hosts (the count is then unknown and
    the hotspot figure is left as reported).
    """
    if bypassed_host_ips is None:
        return None
    if not static_ips:
        return 0
    return len(set(bypassed_host_ips) & set(static_ips))


@dataclass
class IngestResult:
    accepted: int = 0
    rejected: int = 0
    over_cap_customer_ids: list[int] = field(default_factory=list)
    # Throttled or blocked, but no longer over the cap.
    release_fup_customer_ids: list[int] = field(default_factory=list)
    # canonical hotspot MAC -> customer id, for customers live on this router.
    live_hotspot_customers: dict[str, int] = field(default_factory=dict)
    # "pppoe:<username>" -> customer id, for PPPoE customers live on this router.
    live_pppoe_customers: dict[str, int] = field(default_factory=dict)
    # "pppoe:<username>" -> customer id for EVERY PPPoE customer on the router,
    # live or not: the audit log must see the session that expiry cuts.
    known_pppoe_customers: dict[str, int] = field(default_factory=dict)
    # "static:<ip>" -> customer id, for static-IP customers live on this router.
    live_static_customers: dict[str, int] = field(default_factory=dict)
    # True once the maps above were built from this router's customers.
    # Empty maps on an early return mean "not looked at", not "nobody live".
    customers_resolved: bool = False
    errors: list[str] = field(default_factory=list)
    snapshot_written: bool = False


# A push-written snapshot at most this often per router. The fleet pushes every
# ~120s; unthrottled that multiplies bandwidth_snapshots growth ~15x over the
# poller. 300s keeps the dashboard ~2.5-5 min fresh at ~2x today's row rate.
PUSH_SNAPSHOT_MIN_INTERVAL_SECONDS = 300

_MAX_ACTIVE_COUNT = 100_000

# NOTE: dashboard usage bars are NOT written here. Every accepted delta reaches
# the per-router ledger (router_usage_buckets) inside record_usage — the same
# transaction that credits the customer's period — so the bars equal the sum of
# the per-customer numbers by construction. The earlier in-memory delta bank
# lost bytes on every restart and raced the poller (2.9%-182% capture,
# 2026-07-30); do not reintroduce process-state bookkeeping for usage.


def _canonical_key(raw: str) -> Optional[str]:
    """Normalize a reported key, or return None if it is not a shape we accept.

    ``normalize_mac_address`` reshapes whatever it is given without validating,
    so the MAC form is checked here — otherwise a junk key would be silently
    turned into a plausible-looking one.
    """
    key = str(raw or "").strip()
    if not key:
        return None
    if key.lower().startswith("pppoe:"):
        username = key.split(":", 1)[1].strip()
        if not username or not _PPPOE_USERNAME_RE.match(username):
            return None
        return f"pppoe:{username}"
    if key.lower().startswith(STATIC_KEY_PREFIX):
        # plan_static:<ip> queues, reported by the stock push script.
        ip = normalize_static_ip(key.split(":", 1)[1])
        return f"{STATIC_KEY_PREFIX}{ip}" if ip else None
    if not _MAC_RE.match(key):
        return None
    return normalize_mac_address(key).upper()


def _index_customers(customers: Iterable[Customer], now: Optional[datetime] = None) -> dict[str, Customer]:
    """Map every canonical key a router may legitimately report to its customer.

    One device can own several customer rows on a router (an expired one and
    the one paid today). The live row must win, whatever order the query
    returned them in — otherwise the paying customer's usage is refused as
    ``customer_not_live``.
    """
    now = now or datetime.utcnow()
    index: dict[str, Customer] = {}

    def _put(key: str, customer: Customer) -> None:
        current = index.get(key)
        if current is None or not _customer_is_live(current, now) or _customer_is_live(customer, now):
            index[key] = customer

    for customer in customers:
        if customer.pppoe_username:
            _put(f"pppoe:{customer.pppoe_username}", customer)
        if customer.mac_address:
            normalized = normalize_mac_address(customer.mac_address)
            if normalized:
                _put(normalized.upper(), customer)
        # Only static-IP plans: PPPoE customers also use static_ip (as their
        # remote address) and are metered by their session queue instead.
        if (
            getattr(customer, "static_ip", None)
            and customer.plan is not None
            and customer.plan.connection_type == ConnectionType.STATIC_IP
        ):
            ip = normalize_static_ip(customer.static_ip)
            if ip:
                _put(f"{STATIC_KEY_PREFIX}{ip}", customer)
    return index


def resolve_pppoe_queue_owner(
    key: str,
    target_ip: str,
    index: dict[str, "Customer"],
    session_users: Optional[dict[str, str]] = None,
) -> Optional[str]:
    """The ``pppoe:<username>`` that owns a PPPoE queue the index does not know.

    Extra sessions of a multi-device login (``<pppoe-alice-1>``); the rules
    live in ``pppoe_sessions.resolve_extra_session_customer``.
    """
    if not key.startswith("pppoe:") or key in index:
        return None
    customer = resolve_extra_session_customer(
        key[len("pppoe:"):],
        target_ip,
        lambda username: index.get(f"pppoe:{username}"),
        session_users,
    )
    if customer is None or not customer.pppoe_username:
        return None
    return f"pppoe:{customer.pppoe_username}"


def _customer_is_live(customer: Customer, now: datetime) -> bool:
    """Whether this customer should still have usage banked against them.

    Both halves matter: the status flag goes stale (357 customers fleet-wide are
    flagged ACTIVE with an expiry in the past), and expiry alone would count
    someone an operator has explicitly deactivated.
    """
    if customer.status != CustomerStatus.ACTIVE:
        return False
    return has_access_time(customer, now)


async def _latest_period_is_closed(db, customer_id: int) -> bool:
    """True when this customer's most recent period has been closed.

    A fresh customer with no periods at all is fine — the first report opens one.
    What must not happen is a late report clearing ``closed_at`` on a period that
    is already settled.

    An OPEN period always wins: samples land in it (``get_open_period``), so a
    closed period with a LATER ``period_start`` must not shadow it. That happens
    when an activation is backdated (a migrated "paid until" customer: window =
    expiry - plan duration, which can start before a short plan they bought
    earlier) — every report was rejected as ``period_closed`` and the
    customer's usage froze at zero (5 customers, Nov 2026).
    """
    has_open = (
        await db.execute(
            select(CustomerUsagePeriod.id)
            .where(
                CustomerUsagePeriod.customer_id == customer_id,
                CustomerUsagePeriod.closed_at.is_(None),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if has_open is not None:
        return False

    latest = (
        await db.execute(
            select(CustomerUsagePeriod.closed_at)
            .where(CustomerUsagePeriod.customer_id == customer_id)
            .order_by(CustomerUsagePeriod.period_start.desc(), CustomerUsagePeriod.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return latest is not None


def _cap_bytes_for(period: Optional[CustomerUsagePeriod], plan: Optional[Plan]) -> int:
    """Cap in bytes: the period's snapshot for a plan window, the plan's current
    cap for a daily one (same rule as FUP enforcement and the sampler)."""
    cap_mb = fup_cap_mb(period, plan)
    return int(cap_mb) * 1024 * 1024 if cap_mb and int(cap_mb) > 0 else 0


async def _persist_router_metrics(
    db,
    router_id: int,
    metrics: RouterMetrics,
    now: datetime,
    result: IngestResult,
    static_ips: frozenset = frozenset(),
) -> None:
    """Write a bandwidth snapshot from pushed router metrics, throttled.

    This is router HEALTH only — interface counters, throughput, session
    counts. The per-queue byte-delta fields stay zero: usage bars come from
    the router_usage_buckets ledger written by record_usage.
    """
    rx = int(metrics.iface_rx_bytes or 0)
    tx = int(metrics.iface_tx_bytes or 0)
    hotspot = int(metrics.hotspot_active or 0)
    pppoe = int(metrics.pppoe_active or 0)
    queues = int(metrics.queue_count or 0)
    static_online = online_static_count(metrics.bypassed_host_ips, static_ips)
    if (
        rx < 0 or tx < 0
        or rx > MAX_PLAUSIBLE_COUNTER_BYTES or tx > MAX_PLAUSIBLE_COUNTER_BYTES
        or not (0 <= hotspot <= _MAX_ACTIVE_COUNT)
        or not (0 <= pppoe <= _MAX_ACTIVE_COUNT)
        or not (0 <= queues <= _MAX_ACTIVE_COUNT)
    ):
        result.errors.append("implausible_router_metrics")
        return

    prev = (
        await db.execute(
            select(BandwidthSnapshot)
            .where(BandwidthSnapshot.router_id == router_id)
            .order_by(BandwidthSnapshot.recorded_at.desc())
            .limit(1)
        )
    ).scalars().first()

    if prev is not None:
        elapsed = (now - prev.recorded_at).total_seconds()
        if elapsed < PUSH_SNAPSHOT_MIN_INTERVAL_SECONDS:
            return  # throttled — not an error, the next push carries the same counters

    avg_download_bps = 0.0
    avg_upload_bps = 0.0
    if prev is not None:
        elapsed = (now - prev.recorded_at).total_seconds()
        rx_delta = rx - int(prev.interface_rx_bytes or 0)
        tx_delta = tx - int(prev.interface_tx_bytes or 0)
        # Negative delta = the router rebooted and its counters reset. Zero
        # rate, never a negative or a spike.
        if elapsed > 0 and rx_delta >= 0 and tx_delta >= 0:
            avg_download_bps = rx_delta * 8 / elapsed
            avg_upload_bps = tx_delta * 8 / elapsed

    db.add(BandwidthSnapshot(
        router_id=router_id,
        interface_rx_bytes=rx,
        interface_tx_bytes=tx,
        active_hotspot_users=max(0, hotspot - (static_online or 0)),
        active_static_users=static_online,
        active_sessions=pppoe,
        # ``active_queues`` is a legacy name. Dashboard consumers treat it as
        # the combined number of active Hotspot and PPPoE users, matching the
        # background poller. A router's simple-queue count is configuration,
        # not activity, and must never be presented as active PPPoE users.
        active_queues=hotspot + pppoe,
        total_download_bps=int(avg_download_bps),
        total_upload_bps=int(avg_upload_bps),
        avg_download_bps=avg_download_bps,
        avg_upload_bps=avg_upload_bps,
        recorded_at=now,
    ))
    result.snapshot_written = True


async def ingest_usage_reports(
    router_id: int,
    reports: list[UsageReport],
    *,
    now: Optional[datetime] = None,
    session_factory=None,
    router_metrics: Optional[RouterMetrics] = None,
    meter_hotspot_by_host: bool = False,
    pppoe_session_users: Optional[dict[str, str]] = None,
) -> IngestResult:
    """Apply one router's batch of usage reports.

    Returns the counts plus the ids of customers whose period crossed its cap in
    this batch.  Enforcement is deliberately *not* done here — the caller runs it
    with no DB session held.

    ``meter_hotspot_by_host`` (real-time pilot): hotspot usage is credited from
    ``source="host"`` reports — the device's own counters, which no stale or
    duplicate queue can steal — and hotspot queue reports are not credited.
    PPPoE is always metered from its queue.

    ``pppoe_session_users`` maps a session IP to its PPPoE username (from the
    router's ``/ppp active`` list), so the queue of a second session on the
    same username is credited to that customer. Each session queue keeps its
    own usage row and counter baseline; they are summed through the customer.
    """
    now = now or datetime.utcnow()
    factory = session_factory or async_session
    result = IngestResult()

    if not reports and router_metrics is None:
        return result

    if len(reports) > MAX_REPORTS_PER_BATCH:
        logger.warning(
            "[USAGE-PUSH] Router %s sent %d reports; truncating to %d",
            router_id, len(reports), MAX_REPORTS_PER_BATCH,
        )
        result.errors.append("batch_truncated")
        reports = reports[:MAX_REPORTS_PER_BATCH]

    async with factory() as db:
        # A reseller who stopped paying still has powered-on routers in the field
        # pushing at us. Do no work for them — this was the single biggest source
        # of junk in the poll path (one dead reseller's router carried 233 expired
        # customers).
        owner_ok = (
            await db.execute(
                select(User.subscription_status)
                .join(Customer, Customer.user_id == User.id)
                .where(Customer.router_id == router_id)
                .limit(1)
            )
        ).scalar_one_or_none()
        if owner_ok is not None and owner_ok not in _PAYING_STATUSES:
            result.rejected = len(reports)
            result.errors.append("owner_not_paying")
            return result

        # Only customers on THIS router are addressable. A report naming anyone
        # else is rejected rather than attributed, because this endpoint is
        # reachable from the field.
        owned = (
            await db.execute(
                select(Customer)
                .options(selectinload(Customer.plan))
                .where(Customer.router_id == router_id)
            )
        ).scalars().all()
        index = _index_customers(owned, now)
        for key, customer in index.items():
            if key.startswith("pppoe:"):
                result.known_pppoe_customers[key] = customer.id
            if (
                not key.startswith("pppoe:")
                and customer.plan is not None
                and customer.plan.connection_type == ConnectionType.HOTSPOT
                and _customer_is_live(customer, now)
            ):
                result.live_hotspot_customers[key] = customer.id
            elif (
                key.startswith("pppoe:")
                and customer.plan is not None
                and customer.plan.connection_type == ConnectionType.PPPOE
                and _customer_is_live(customer, now)
            ):
                result.live_pppoe_customers[key] = customer.id
            if key.startswith(STATIC_KEY_PREFIX) and _customer_is_live(customer, now):
                result.live_static_customers[key] = customer.id
        result.customers_resolved = True

        # RouterOS can list one host entry twice (its script walks the bypassed
        # and the authorized lists); crediting both would double-count it.
        seen_hosts: set[tuple[str, str]] = set()
        pending = 0
        for report in reports:
            observed = report.sampled_at
            if observed is not None:
                if observed.tzinfo is not None:
                    observed = observed.astimezone(timezone.utc).replace(tzinfo=None)
                if observed > now or observed < now - timedelta(seconds=360):
                    result.rejected += 1
                    result.errors.append("implausible_sample_time")
                    continue
            key = _canonical_key(report.queue_key)
            is_host = report.source == "host"
            if is_host and key:
                host_id = (key, str(report.target_ip or ""))
                if host_id in seen_hosts:
                    continue
                seen_hosts.add(host_id)
            if not key or (is_host and (key.startswith("pppoe:") or key.startswith(STATIC_KEY_PREFIX))):
                result.rejected += 1
                result.errors.append("bad_queue_key")
                continue

            customer = index.get(key)
            if customer is None and not is_host:
                owner_key = resolve_pppoe_queue_owner(key, report.target_ip, index, pppoe_session_users)
                if owner_key:
                    customer = index[owner_key]
            if customer is None:
                if is_host:
                    continue  # any device on the LAN appears here; only customers count
                result.rejected += 1
                result.errors.append(f"unknown_queue_key:{key}")
                continue

            is_hotspot = (
                customer.plan is not None
                and customer.plan.connection_type == ConnectionType.HOTSPOT
            )
            if is_host and not (meter_hotspot_by_host and is_hotspot):
                continue
            if meter_hotspot_by_host and is_hotspot and not is_host and not key.startswith("pppoe:"):
                continue  # queue gauges only; the host report carries the usage

            upload = int(report.upload_bytes or 0)
            download = int(report.download_bytes or 0)
            if (
                upload < 0 or download < 0
                or upload > MAX_PLAUSIBLE_COUNTER_BYTES
                or download > MAX_PLAUSIBLE_COUNTER_BYTES
            ):
                result.rejected += 1
                result.errors.append(f"implausible_counter:{key}")
                continue

            plan = customer.plan
            # Usage cannot be sized without a plan, and silently accepting means
            # the reseller sees zero with no explanation.
            if plan is None:
                result.rejected += 1
                result.errors.append(f"customer_has_no_plan:{key}")
                continue
            if plan.connection_type not in (
                ConnectionType.HOTSPOT,
                ConnectionType.PPPOE,
                ConnectionType.STATIC_IP,
            ):
                result.rejected += 1
                result.errors.append(f"unsupported_connection_type:{key}")
                continue

            # LIFECYCLE BOUND. The pull channel had none, kept serving a command
            # after the plan ended, and gave away free internet (incident
            # 2026-07-15). Our version of that mistake is worse in one direction:
            # a router keeps its queues until cleanup reaches it — which is
            # exactly what fails during the outages this channel exists to
            # survive — so it WILL report for customers whose plan ended. Banking
            # that bills them for traffic after expiry and can trip FUP on
            # someone who no longer has a subscription at all.
            if not _customer_is_live(customer, now):
                result.rejected += 1
                result.errors.append(f"customer_not_live:{key}")
                continue

            # Never resurrect a period that has already been closed and reported
            # on. A late report — a retry over a bad link, or a queue the router
            # only just flushed — must not reopen last month's books.
            if await _latest_period_is_closed(db, customer.id):
                result.rejected += 1
                result.errors.append(f"period_closed:{key}")
                continue

            try:
                update = await record_queue_usage_sample(
                    db,
                    customer=customer,
                    plan=plan,
                    queue_key=host_usage_key(key, report.target_ip) if is_host else key,
                    upload_bytes=upload,
                    download_bytes=download,
                    queue_name=report.queue_name or "",
                    target_ip=report.target_ip or "",
                    max_limit=report.max_limit or "",
                    now=now,
                    sampled_at=observed,
                    first_sample_is_total=bool(report.final),
                )
            except Exception as exc:  # one bad row must not lose the whole batch
                result.rejected += 1
                result.errors.append(f"record_failed:{key}")
                logger.error(
                    "[USAGE-PUSH] Failed to record %s on router %s: %s", key, router_id, exc
                )
                continue

            result.accepted += 1
            pending += 1

            period = update.period
            cap_bytes = _cap_bytes_for(period, plan)
            if (
                period is not None
                and cap_bytes > 0
                and period.fup_triggered_at is None
                and customer.id not in result.over_cap_customer_ids
            ):
                # The plan's FUP window (period or today), pooled across a
                # shared plan's devices.
                used_bytes = await fup_usage_bytes(
                    db, customer, period, plan=plan, now=now, cap_bytes=cap_bytes
                )
                if used_bytes >= cap_bytes:
                    result.over_cap_customer_ids.append(customer.id)
            elif (
                period is not None
                and period.fup_triggered_at is not None
                and period.fup_reverted_at is None
                and customer.id not in result.release_fup_customer_ids
            ):
                # Cap removed or raised above usage. Real-time routers are not
                # watched by the cap sampler, so nothing else lifts the throttle
                # before the next renewal.
                still_over = cap_bytes > 0 and await fup_usage_bytes(
                    db, customer, period, plan=plan, now=now, cap_bytes=cap_bytes
                ) >= cap_bytes
                if not still_over:
                    result.release_fup_customer_ids.append(customer.id)

            if pending >= PUSH_COMMIT_CHUNK:
                await db.commit()
                pending = 0

        if router_metrics is not None:
            static_ips = frozenset(
                key[len(STATIC_KEY_PREFIX):] for key in index if key.startswith(STATIC_KEY_PREFIX)
            )
            await _persist_router_metrics(db, router_id, router_metrics, now, result, static_ips)

        await db.commit()

    # A push that produced a snapshot is also proof of liveness. The stamp rides
    # the same throttle so the hot routers row is touched every ~5 min per
    # router, not every 2. record_router_availability commits in its OWN short
    # session (lock-convoy discipline; its db parameter is documented unused) —
    # called here with no transaction held.
    if result.snapshot_written:
        try:
            await record_router_availability(
                None, router_id, True, "usage_push", checked_at=now
            )
        except Exception as exc:
            logger.warning("[USAGE-PUSH] availability stamp failed for %s: %s", router_id, exc)

    return result
