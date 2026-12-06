"""
MikroTik Background Operations
===============================

All background job functions for MikroTik router management:
- Expired user cleanup (runs every ~45s, in its own router lane)
- Safety-net bypass scan + idle credential reaper (own job, ~10 / 5 min)
- Queue sync for active users (rotating bounded router batch)
- Bandwidth snapshot collection (runs every ~157s)

Also contains shared MikroTik async wrappers and the
remove_user_from_mikrotik function used by multiple router files.
"""

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import and_, case, select, delete, func, or_, update
from sqlalchemy.orm import selectinload
from datetime import datetime, timedelta
from app.db.database import async_session, db_pool_snapshot
from app.services.static_ip import normalize_static_ip
from app.services.usage_push import online_static_count
from app.db.models import (
    Router,
    Customer,
    CustomerStatus,
    BandwidthSnapshot,
    RouterUsageBucket,
    UserBandwidthUsage,
    CustomerUsagePeriod,
    Plan,
    ConnectionType,
    FupAction,
    RouterAuthMethod,
    AccessCredential,
    AccessCredStatus,
    CustomerPayment,
    PaymentStatus,
    ProvisioningLog,
    RouterAvailabilityCheck,
)
from app.services.mikrotik_api import (
    LANE_BACKGROUND,
    QUEUE_FASTTRACK_BYPASS_LIST,
    MikroTikAPI,
    customer_queue_mac,
    find_conflicting_customer_queues,
    is_hotspot_parent_queue_name,
    normalize_mac_address,
)
from app.services.router_availability import (
    ROUTER_OFFLINE_SKIP_PERIOD,
    record_router_availability,
    prune_router_availability_history,
)
from app.services.usage_tracking import record_usage
from app.services.pppoe_sessions import resolve_extra_session_customer
from app.services.pppoe_device_lock import desired_caller_id
from app.services.usage_counters import clamp_to_line_rate, record_queue_usage_sample
from app.services.fup import hotspot_throttle_speed_for_plan
from app.services import customer_expiry_notifications
from app.services.customer_grace import (
    access_floor,
    effective_expiry,
    effective_expiry_of,
    has_access_time,
)
from app.core.protected_devices import is_protected_device
from app.services.hotspot_block import is_reseller_block
from app.config import settings
from app.services.realtime_state import host_metering_active, is_pilot_router, pushed_bindings, reports_metrics
from app.services.hotspot_mac_login import (
    hotspot_user_is_for_mac,
    is_mac_login_user,
    mac_login_enabled,
    reconcile_router as reconcile_mac_login_router,
)
import asyncio
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import functools
import logging
import re
import time

logger = logging.getLogger(__name__)

SAFETY_NET_BYPASS_GRACE_PERIOD = timedelta(minutes=5)
BACKGROUND_DB_BUSY_THRESHOLD_PERCENT = 60
ROUTER_OFFLINE_CLEANUP_SKIP_PERIOD = ROUTER_OFFLINE_SKIP_PERIOD  # single source: see router_availability
ROUTER_LONG_OFFLINE_CLEANUP_QUARANTINE = timedelta(days=3)
# A router's tables are read once per run however many of its customers are
# removed (see _cleanup_single_router_hotspot_sync), so a customer costs only
# its own removes and these caps can sit well above the old 60/15.
EXPIRED_ROUTER_CLEANUP_MAX_CUSTOMERS_PER_RUN = 150
EXPIRED_ROUTER_CLEANUP_MAX_CUSTOMERS_PER_ROUTER = 30
# Expiry removal runs in its own lane: its own fleet slots and its own worker
# threads. On the shared 3 slots it queued behind the safety-net scan, queue
# sync and bandwidth jobs; on the default executor (6 threads on the 2-vCPU
# box) behind every other asyncio.to_thread caller.
EXPIRY_CLEANUP_CONCURRENCY = 4
# The outbound agent polls every 2 minutes. One that has not checked in for
# 15 is not going to execute a queued removal (on RouterOS 7.19+ the script
# fails on every run), so cleanup does not queue work for it.
ROUTER_AGENT_ALIVE_WINDOW = timedelta(minutes=15)
# An expiry SMS is only meaningful while the expiry is fresh. When cleanup has
# been stalled, rows get deactivated days or weeks late, and a "your plan
# expired" text long after the fact only confuses the customer and burns SMS
# credits. Enforcement still happens; only the notification is suppressed.
EXPIRY_NOTIFICATION_MAX_OVERDUE = timedelta(days=7)
# Routers with the expiry reaper remove their own expired hotspot customers
# within about a minute. The server waits this long past expiry before acting
# on them, so it is the backstop (and the pilot measures the router, not us).
EXPIRY_REAPER_GRACE = timedelta(minutes=3)
SAFETY_NET_CLEANUP_MIN_INTERVAL = timedelta(minutes=10)
ACCESS_CREDENTIAL_REAPER_MIN_INTERVAL = timedelta(minutes=5)
DELETED_CUSTOMER_CLEANUP_MIN_INTERVAL = timedelta(minutes=10)
BANDWIDTH_MAX_ROUTERS_PER_RUN = 8
BANDWIDTH_RUN_TIME_BUDGET_SECONDS = 90
BANDWIDTH_HISTORY_RETENTION_DAYS = 30
# How far back the rotation looks for each router's last snapshot. Only the
# recorded_at index exists, so the grouped read is a range scan of this window;
# a router with nothing inside it counts as never snapshotted (first in line).
BANDWIDTH_FAIRNESS_LOOKBACK = timedelta(days=2)
INACTIVE_PPPOE_RECONCILE_BATCH_SIZE = 20
INACTIVE_PPPOE_RECONCILE_MAX_PER_ROUTER = 5


BACKGROUND_HOLDER = "background maintenance"


class _RouterLockState:
    """One router's lock plus who holds it and whether a user is waiting."""

    __slots__ = ("lock", "interactive_waiting", "no_interactive", "holder", "held_since")

    def __init__(self):
        self.lock = asyncio.Lock()
        self.interactive_waiting = 0
        self.no_interactive = asyncio.Event()
        self.no_interactive.set()
        self.holder: str | None = None
        self.held_since: float | None = None


class RouterLockManager:
    """Per-router async locks with a global concurrency semaphore.

    Operations on the same router serialize; different routers run concurrently
    up to *max_concurrent* at a time (to avoid exhausting the thread pool).

    Dashboard actions use ``acquire_interactive``: no fleet slot at all, and
    priority on the router. While a user is waiting for a router, background
    work does not take that router's lock (it queues behind the user), so the
    user waits only for the step already running there. The holder of each
    lock is recorded so a busy answer can say what is running on THIS router.
    """

    def __init__(self, max_concurrent: int = 3):
        self._states: dict[str, _RouterLockState] = {}
        self._semaphore = asyncio.Semaphore(max_concurrent)

    def _state(self, router_key: str) -> _RouterLockState:
        state = self._states.get(router_key)
        if state is None:
            state = self._states[router_key] = _RouterLockState()
        return state

    @asynccontextmanager
    async def _hold(self, router_key: str, holder: str | None, interactive: bool):
        state = self._state(router_key)
        if interactive:
            state.interactive_waiting += 1
            state.no_interactive.clear()
            try:
                await state.lock.acquire()
            finally:
                state.interactive_waiting -= 1
                if state.interactive_waiting == 0:
                    state.no_interactive.set()
        else:
            while True:
                while state.interactive_waiting:
                    await state.no_interactive.wait()
                await state.lock.acquire()
                if not state.interactive_waiting:
                    break
                # A user started waiting while we queued: let them go first.
                state.lock.release()
        state.holder = holder or BACKGROUND_HOLDER
        state.held_since = time.monotonic()
        try:
            yield
        finally:
            state.holder = None
            state.held_since = None
            state.lock.release()

    @asynccontextmanager
    async def acquire(self, router_key: str, holder: str | None = None):
        async with self._semaphore:
            async with self._hold(router_key, holder, interactive=False):
                yield

    @asynccontextmanager
    async def acquire_in_lane(self, router_key: str, lane: asyncio.Semaphore,
                              holder: str | None = None):
        """Serialize with other work on THIS router, taking a slot from *lane*
        instead of the shared fleet semaphore."""
        async with lane:
            async with self._hold(router_key, holder, interactive=False):
                yield

    @asynccontextmanager
    async def acquire_router_only(self, router_key: str, holder: str | None = None):
        """Serialize with other work on THIS router, without a fleet slot.

        For single-router work that is already rate-limited by its caller (the
        real-time pilot's on-demand repair). Waiting for one of the shared
        slots put it behind fleet jobs retrying unreachable routers: on the
        first pilot run it sat queued for 6+ minutes. Still yields to a user
        waiting on the same router.
        """
        async with self._hold(router_key, holder, interactive=False):
            yield

    @asynccontextmanager
    async def acquire_interactive(self, router_key: str, holder: str | None = None):
        """A dashboard action: no fleet slot, ahead of background work.

        Mutual exclusion is unchanged: it still waits for whatever holds this
        router's lock right now (at most the step in progress), never runs
        alongside it.
        """
        async with self._hold(router_key, holder or "another dashboard action",
                              interactive=True):
            yield

    def interactive_pending(self, router_key: str) -> bool:
        """True while a user waits for this router (for cooperative yielding)."""
        state = self._states.get(router_key)
        return bool(state and state.interactive_waiting)

    def busy_reason(self, router_key: str) -> str | None:
        """What holds this router's lock right now, or None when nothing does."""
        state = self._states.get(router_key)
        if not state or not state.holder:
            return None
        seconds = int(time.monotonic() - (state.held_since or time.monotonic()))
        return f"{state.holder} has been running on this router for {seconds}s"


router_locks = RouterLockManager()
expiry_cleanup_lane = asyncio.Semaphore(EXPIRY_CLEANUP_CONCURRENCY)
_expiry_cleanup_pool = ThreadPoolExecutor(
    max_workers=EXPIRY_CLEANUP_CONCURRENCY, thread_name_prefix="expiry-cleanup",
)


async def _run_expiry_router_cleanup(router_key: str, sync_func, *args):
    """One router's expiry removal, in the expiry lane."""
    async with router_locks.acquire_in_lane(
        router_key, expiry_cleanup_lane, holder="expired-user cleanup",
    ):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            _expiry_cleanup_pool, functools.partial(sync_func, *args),
        )

# Shared state for background jobs
cleanup_running = False
housekeeping_running = False
queue_sync_running = False
inactive_pppoe_reconcile_running = False
_last_safety_net_cleanup_at: datetime | None = None
_last_access_credential_reaper_at: datetime | None = None
_last_deleted_customer_cleanup_at: datetime | None = None
_bandwidth_router_cursor = 0
# router id -> when this process last tried to poll it (success or not), so a
# router that fails to answer does not stay "oldest" and hog every run.
_bandwidth_last_attempt: dict[int, datetime] = {}
_queue_sync_router_cursor = 0
_mac_login_reconcile_cursor = 0
_inactive_pppoe_reconcile_cursor = 0

# Rate limiting constants for queue sync
SYNC_DELAY_BETWEEN_COMMANDS = 0.1
SYNC_DELAY_BETWEEN_CUSTOMERS = 0.05
SYNC_MAX_QUEUE_OPERATIONS_PER_RUN = 50
QUEUE_SYNC_MAX_ROUTERS_PER_RUN = 4


def _router_recently_offline(
    router,
    now: datetime,
    threshold: timedelta = ROUTER_OFFLINE_CLEANUP_SKIP_PERIOD,
) -> bool:
    last_checked = getattr(router, "last_checked_at", None)
    return (
        getattr(router, "last_status", None) is False
        and last_checked is not None
        and (now - last_checked) < threshold
    )


def _router_long_offline(
    router,
    now: datetime,
    threshold: timedelta = ROUTER_LONG_OFFLINE_CLEANUP_QUARANTINE,
) -> bool:
    """Return whether a persistently offline router should leave the hot queue.

    ``last_checked_at`` advances on every health check and therefore cannot tell
    us how long an outage has lasted. ``last_online_at`` is the durable last
    successful signal; routers that have never been online use ``created_at`` as
    the start of the observation window. A recovered router has ``last_status``
    set to true and automatically becomes eligible again on the next run.

    Silence counts too. The shared summary needs two failures within five
    minutes to flip to offline, and the only jobs that still probe a dead
    router do so far less often than that, so a router that just stops
    answering keeps ``last_status = true`` forever and used to be retried every
    30 minutes indefinitely. Such a router is quarantined once this job has
    itself failed to reach it since its last online signal: cleanup's own
    evidence, so a stalled telemetry job can never quarantine a router cleanup
    can still reach. Any later online signal moves ``last_online_at`` past the
    failure and releases it.

    Mirrored for the dashboard by ``ops_health.is_router_quarantined``.
    """
    offline_reference = (
        getattr(router, "last_online_at", None)
        or getattr(router, "created_at", None)
    )
    if offline_reference is None or (now - offline_reference) < threshold:
        return False
    if getattr(router, "last_status", None) is False:
        return True
    failed_at = _expiry_cleanup_unreachable_routers.get(getattr(router, "id", None))
    return failed_at is not None and failed_at > offline_reference


# Routers whose RouterOS connection failed during expired-user cleanup.
#
# "expired_cleanup" is an ADVISORY availability source (see router_availability):
# its failures deliberately no longer move the shared router summary, so this
# failure-only job cannot declare a false outage and block paid access. Correct --
# but that summary was also the ONLY signal this job used to skip unreachable
# routers. Without it last_checked_at freezes, goes stale past the 30-minute
# window, and every dead router is retried on every 67s run: it refills the
# 60-slot batch, every attempt fails, the rows stay ACTIVE for retry, and no
# customer anywhere ever expires (head-of-line block, incident 2026-09-01).
#
# Keep the skip signal here instead -- job-local, so it can never suppress
# customer-facing provisioning the way the shared summary could.
_expiry_cleanup_unreachable_routers: dict[int, datetime] = {}
_expiry_cleanup_backoff_hydrated = False


async def _hydrate_expiry_cleanup_unreachable_routers(db, now: datetime) -> None:
    """Restore the cleanup-only router backoff after an app restart.

    ``expired_cleanup`` failures intentionally do not update the shared router
    status, because this failure-only job would otherwise suppress paid access.
    The worker therefore keeps its own backoff map.  Rebuilding that map from
    recent availability samples prevents every deploy from immediately
    retrying the entire known-dead fleet.  A newer positive sample from any
    source wins, so a router that recovered before the restart is not skipped.
    """
    global _expiry_cleanup_backoff_hydrated
    if _expiry_cleanup_backoff_hydrated:
        return

    cutoff = now - ROUTER_OFFLINE_CLEANUP_SKIP_PERIOD
    last_failed = func.max(
        case(
            (
                and_(
                    RouterAvailabilityCheck.source == "expired_cleanup",
                    RouterAvailabilityCheck.is_online.is_(False),
                ),
                RouterAvailabilityCheck.checked_at,
            ),
            else_=None,
        )
    ).label("last_failed")
    last_online = func.max(
        case(
            (RouterAvailabilityCheck.is_online.is_(True), RouterAvailabilityCheck.checked_at),
            else_=None,
        )
    ).label("last_online")

    rows = (
        await db.execute(
            select(
                RouterAvailabilityCheck.router_id,
                last_failed,
                last_online,
            )
            .where(RouterAvailabilityCheck.checked_at >= cutoff)
            .group_by(RouterAvailabilityCheck.router_id)
        )
    ).all()
    restored = 0
    for router_id, failed_at, online_at in rows:
        if failed_at is None or (online_at is not None and online_at >= failed_at):
            continue
        previous = _expiry_cleanup_unreachable_routers.get(router_id)
        if previous is None or failed_at > previous:
            _expiry_cleanup_unreachable_routers[router_id] = failed_at
            restored += 1

    _expiry_cleanup_backoff_hydrated = True
    if restored:
        logger.info(
            "[CRON] Restored cleanup backoff for %d recently-unreachable router(s)",
            restored,
        )


def _cleanup_router_unreachable(
    router,
    now: datetime,
    threshold: timedelta = ROUTER_OFFLINE_CLEANUP_SKIP_PERIOD,
) -> bool:
    """True while this job's own back-off for the router is still running.

    Any online signal newer than the failure (a payment provisioned, a usage
    push, a bandwidth sample) ends the back-off at once. Otherwise a dark site
    that comes back keeps serving its expired customers for up to 30 minutes
    while cleanup waits out a failure the router has already recovered from.
    """
    router_id = getattr(router, "id", None)
    failed_at = _expiry_cleanup_unreachable_routers.get(router_id)
    if failed_at is None:
        return False
    last_online_at = getattr(router, "last_online_at", None)
    if last_online_at is not None and last_online_at > failed_at:
        _expiry_cleanup_unreachable_routers.pop(router_id, None)
        return False
    return (now - failed_at) < threshold


def _reaper_sees_customer(router) -> bool:
    """Whether the router's expiry reaper can enforce this router's hotspot
    customers, so cleanup may leave them to it for EXPIRY_REAPER_GRACE.

    On a MAC-login router a paid device is a hotspot user, not an ip-binding;
    reaper scripts before v2 only read ip-bindings and never see them, so the
    server must not wait (2026-09-29: median removal went 30 s -> 3.3 min when
    MAC login went fleet-wide)."""
    from app.services.hotspot_mac_login import mac_login_enabled
    from app.services.router_expiry import MAC_LOGIN_AWARE_VERSION, reaper_version

    try:
        if not mac_login_enabled(getattr(router, "id", None)):
            return True
    except Exception:
        return True
    return reaper_version(getattr(router, "identity", None)) >= MAC_LOGIN_AWARE_VERSION


def _router_agent_alive(router, now: datetime) -> bool:
    """True when the router's outbound agent has checked in recently enough to
    execute a queued removal."""
    last_seen = getattr(router, "agent_last_seen_at", None)
    return (
        bool(getattr(router, "router_agent_enabled", False))
        and last_seen is not None
        and (now - last_seen) <= ROUTER_AGENT_ALIVE_WINDOW
    )


def _record_cleanup_reachability(
    unreachable_router_ids: set,
    reachable_router_ids: set,
    now: datetime,
) -> None:
    """Remember which routers this job could not reach, and forget the ones it
    just reached so a recovered router is retried immediately."""
    for router_id in unreachable_router_ids:
        _expiry_cleanup_unreachable_routers[router_id] = now
    for router_id in reachable_router_ids:
        _expiry_cleanup_unreachable_routers.pop(router_id, None)


def _background_db_pool_is_busy(job_name: str) -> bool:
    snapshot = db_pool_snapshot()
    checked_out_percent = snapshot.get("checked_out_percent")
    if isinstance(checked_out_percent, (int, float)) and checked_out_percent >= BACKGROUND_DB_BUSY_THRESHOLD_PERCENT:
        logger.warning(
            "[%s] Skipping optional background work because DB pool is busy: "
            "checked_out=%s/%s (%.2f%%), status=%s",
            job_name,
            snapshot.get("checked_out"),
            snapshot.get("configured_max_app_connections"),
            checked_out_percent,
            snapshot.get("status"),
        )
        return True
    return False


def _interval_due(last_run_at: datetime | None, now: datetime, interval: timedelta) -> bool:
    return last_run_at is None or (now - last_run_at) >= interval


# =============================================================================
# ASYNC WRAPPERS FOR MIKROTIK OPERATIONS
# =============================================================================

def _run_mikrotik_health_sync(router_info: dict) -> dict:
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5
    )
    if not api.connect():
        return {"error": "Failed to connect", "router_name": router_info.get("name", "Unknown")}
    try:
        resources = api.get_system_resources()
        health = api.get_health()
        return {
            "success": True,
            "resources": resources,
            "health": health,
            "router_name": router_info.get("name", "Unknown")
        }
    finally:
        api.disconnect()


async def run_mikrotik_health_async(router_info: dict) -> dict:
    return await asyncio.to_thread(_run_mikrotik_health_sync, router_info)


def _run_mikrotik_operation_sync(router_info: dict, operation: str, **kwargs) -> dict:
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=kwargs.pop("timeout", 15),
        connect_timeout=kwargs.pop("connect_timeout", 5)
    )
    if not api.connect():
        return {"error": "Failed to connect", "router_name": router_info.get("name", "Unknown")}
    try:
        method = getattr(api, operation, None)
        if not method:
            return {"error": f"Unknown operation: {operation}"}
        result = method(**kwargs) if kwargs else method()
        return {"success": True, "data": result, "router_name": router_info.get("name", "Unknown")}
    except Exception as e:
        logger.error(f"MikroTik operation {operation} failed: {e}")
        return {"error": str(e)}
    finally:
        api.disconnect()


async def run_mikrotik_operation_async(router_info: dict, operation: str, **kwargs) -> dict:
    return await asyncio.to_thread(_run_mikrotik_operation_sync, router_info, operation, **kwargs)


def _run_mikrotik_commands_sync(router_info: dict, commands_func) -> dict:
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=router_info.get("timeout", 15),
        connect_timeout=router_info.get("connect_timeout", 5)
    )
    if not api.connect():
        return {"error": "connection_failed", "message": f"Failed to connect to {router_info.get('name', router_info['ip'])}"}
    try:
        return commands_func(api)
    except Exception as e:
        logger.error(f"MikroTik operation failed on {router_info.get('name', router_info['ip'])}: {e}")
        return {"error": "operation_failed", "message": str(e)}
    finally:
        api.disconnect()


async def run_mikrotik_commands_async(router_info: dict, commands_func) -> dict:
    return await asyncio.to_thread(_run_mikrotik_commands_sync, router_info, commands_func)


# =============================================================================
# SHARED: REMOVE USER FROM MIKROTIK
# =============================================================================

def _remove_user_from_mikrotik_sync(router_info: dict, normalized_mac: str, username: str, original_mac: str) -> dict:
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5
    )
    if not api.connect():
        logger.error(f"[CLEANUP] Failed to connect to MikroTik for {normalized_mac}")
        return {"error": "connection_failed", "message": "Failed to connect to MikroTik"}
    try:
        removed = {"user": False, "bindings": 0, "queues": 0, "leases": 0, "active_sessions": 0}

        users = api.send_command("/ip/hotspot/user/print")
        if users.get("success") and users.get("data"):
            for u in users["data"]:
                if hotspot_user_is_for_mac(u, normalized_mac):
                    api.send_command("/ip/hotspot/user/remove", {"numbers": u[".id"]})
                    removed["user"] = True
                    logger.info(f"[CLEANUP] Removed hotspot user: {u.get('name')}")
                    break

        bindings = api.send_command("/ip/hotspot/ip-binding/print")
        if bindings.get("success") and bindings.get("data"):
            for b in bindings["data"]:
                if is_reseller_block(b):
                    continue
                binding_mac = b.get("mac-address", "").upper()
                binding_name = b.get("name", "").upper()
                if binding_mac == normalized_mac.upper() or binding_name == username.upper():
                    api.send_command("/ip/hotspot/ip-binding/remove", {"numbers": b[".id"]})
                    removed["bindings"] += 1
                    logger.info(f"[CLEANUP] Removed IP binding: {binding_name} ({binding_mac})")

        queues = api.send_command("/queue/simple/print")
        if queues.get("success") and queues.get("data"):
            for q in queues["data"]:
                queue_name = q.get("name", "")
                queue_comment = q.get("comment", "")
                if (queue_name == f"queue_{username}" or
                    normalized_mac.upper() in queue_comment.upper() or
                    original_mac.upper() in queue_comment.upper()):
                    api.send_command("/queue/simple/remove", {"numbers": q[".id"]})
                    removed["queues"] += 1
                    logger.info(f"[CLEANUP] Removed queue: {queue_name}")

        leases = api.send_command("/ip/dhcp-server/lease/print")
        if leases.get("success") and leases.get("data"):
            for l in leases["data"]:
                lease_mac = l.get("mac-address", "")
                if lease_mac:
                    lease_mac_clean = lease_mac.replace(":", "").replace("-", "").upper()
                    normalized_mac_clean = normalized_mac.replace(":", "").replace("-", "").upper()
                    if lease_mac_clean == normalized_mac_clean:
                        api.send_command("/ip/dhcp-server/lease/remove", {"numbers": l[".id"]})
                        removed["leases"] += 1
                        logger.info(f"[CLEANUP-DHCP] Removed lease: {lease_mac}")

        active_sessions = api.send_command("/ip/hotspot/active/print")
        if active_sessions.get("success") and active_sessions.get("data"):
            for session in active_sessions["data"]:
                session_user = session.get("user", "").upper()
                session_mac = session.get("mac-address", "").upper()
                if session_user == username.upper() or session_mac == normalized_mac.upper():
                    session_id = session.get(".id")
                    if session_id:
                        api.send_command("/ip/hotspot/active/remove", {"numbers": session_id})
                        removed["active_sessions"] += 1
                        logger.info(f"[CLEANUP] Disconnected active session: {session_user}")

        logger.info(f"[CLEANUP] Successfully cleaned up {normalized_mac}: {removed}")
        return {"success": True, "removed": removed}
    finally:
        api.disconnect()


async def remove_user_from_mikrotik(mac_address: str, db: AsyncSession) -> dict:
    """
    Remove user from MikroTik router and update database status.
    Used by public_routes and dashboard_routes via import.
    """
    try:
        normalized_mac = normalize_mac_address(mac_address)
        username = normalized_mac.replace(":", "")

        customer_stmt = select(Customer).options(selectinload(Customer.router)).where(Customer.mac_address == normalized_mac)
        customer_result = await db.execute(customer_stmt)
        customer = customer_result.scalar_one_or_none()

        if not customer:
            return {"success": False, "error": "Customer not found in database"}

        customer.status = CustomerStatus.INACTIVE
        await db.commit()
        logger.info(f"[CLEANUP] Customer {customer.id} set to INACTIVE in database")

        if customer.router:
            router = customer.router
            router_info = {
                "ip": router.ip_address,
                "username": router.username,
                "password": router.password,
                "port": router.port,
                "name": router.name
            }
            logger.info(f"[CLEANUP] Will connect to router {router.name} at {router.ip_address}")
        else:
            router_info = {
                "ip": settings.MIKROTIK_HOST,
                "username": settings.MIKROTIK_USERNAME,
                "password": settings.MIKROTIK_PASSWORD,
                "port": settings.MIKROTIK_PORT,
                "name": "Default Router"
            }
            logger.warning(f"[CLEANUP] Customer {customer.id} has no router assigned, using default settings")

        result = await asyncio.to_thread(
            _remove_user_from_mikrotik_sync,
            router_info,
            normalized_mac,
            username,
            mac_address
        )

        if result.get("error"):
            return {"success": False, "error": result.get("message", "MikroTik operation failed")}

        return {
            "success": True,
            "customer_id": customer.id,
            "mac_address": normalized_mac,
            "removed": result.get("removed", {})
        }
    except Exception as e:
        logger.error(f"[CLEANUP] Error removing user {mac_address}: {e}")
        return {"success": False, "error": str(e)}


# =============================================================================
# EXPIRED USER CLEANUP (background job)
# =============================================================================

# Tables expiry cleanup reads, ONCE per router per run. It used to re-read all
# of them (plus up to four more inside get_client_ip_by_mac) for every single
# customer: ~10 full-table downloads each, 2.5-7 s per customer on healthy
# routers and 42 s on a slow link (router 210, measured 2026-09-25), so a
# 15-customer batch there held its slot for ~10 minutes.
_EXPIRY_SNAPSHOT_COMMANDS = {
    "active": "/ip/hotspot/active/print",
    "hosts": "/ip/hotspot/host/print",
    "arp": "/ip/arp/print",
    "leases": "/ip/dhcp-server/lease/print",
    "bindings": "/ip/hotspot/ip-binding/print",
    "users": "/ip/hotspot/user/print",
    "queues": "/queue/simple/print",
}


def _removed_ok(result: dict) -> bool:
    return bool(result.get("success")) or "error" not in result


def _mac_of(entry: dict) -> str:
    mac = entry.get("mac-address", "")
    return normalize_mac_address(mac) if mac else ""


def _client_ip_from_snapshot(snapshot: dict, mac: str) -> str | None:
    """Same sources and order as MikroTikAPI.get_client_ip_by_mac."""
    for entry in snapshot["active"]:
        if _mac_of(entry) == mac and entry.get("address"):
            return entry["address"]
    for entry in snapshot["hosts"]:
        if _mac_of(entry) == mac and (entry.get("address") or entry.get("to-address")):
            return entry.get("address") or entry.get("to-address")
    for entry in snapshot["arp"]:
        if _mac_of(entry) == mac:
            return entry.get("address")
    for entry in snapshot["leases"]:
        if _mac_of(entry) == mac:
            return entry.get("address")
    return None


def _cleanup_single_router_hotspot_sync(router_info: dict, customers_data: list) -> dict:
    """Cleanup expired hotspot users on ONE router.

    Reads each table once, removes every expired customer's entries from that
    snapshot, then verifies that bindings, users and active sessions are gone.
    A physical device can immediately reappear as an unauthorized hotspot host;
    only an authorized or bypassed host still represents access.
    """
    results = {"removed": [], "failed": [], "connected": False}
    if not customers_data:
        return results

    logger.info(f"[CRON] Processing {len(customers_data)} customers on router {router_info['name']} ({router_info['ip']})")

    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5
    )
    if not api.connect():
        logger.error(f"[CRON] Failed to connect to router {router_info['name']} at {router_info['ip']}")
        for cust in customers_data:
            results["failed"].append({"id": cust["id"], "error": f"Failed to connect to router {router_info['name']}"})
        return results

    results["connected"] = True

    try:
        snapshot: dict[str, list] = {}
        critical_read_failed = False
        for name, command in _EXPIRY_SNAPSHOT_COMMANDS.items():
            reply = api.send_command(command)
            if not reply.get("success"):
                if name in ("bindings", "users", "active", "hosts"):
                    critical_read_failed = True
                    logger.error(f"[CRON] Failed to fetch {name} on {router_info['name']}: {reply.get('error', 'unknown')}")
                snapshot[name] = []
                continue
            snapshot[name] = reply.get("data") or []

        # Several customers can match one entry (a host by IP); remove it once.
        gone: dict[str, set] = {name: set() for name in _EXPIRY_SNAPSHOT_COMMANDS}

        def remove(table: str, command: str, entry_id: str) -> bool:
            if entry_id in gone[table]:
                return True
            ok = _removed_ok(api.send_command(command, {"numbers": entry_id}))
            if ok:
                gone[table].add(entry_id)
            return ok

        outcomes: dict[int, dict] = {}
        for cust in customers_data:
            try:
                normalized_mac = normalize_mac_address(cust["mac_address"])
                username = normalized_mac.replace(":", "")
                removed = {"user": False, "binding_removed": False, "hosts": 0, "queues": 0, "leases": 0, "active_sessions": 0}

                client_ip = _client_ip_from_snapshot(snapshot, normalized_mac)

                # Load-balancing hook: an LB_PAID entry outliving its ip-binding
                # breaks the portal for the next holder of that IP, so remove it
                # alongside the binding. Best-effort — MUST NOT break cleanup.
                if router_info.get("lb_enabled") and client_ip:
                    try:
                        from app.services.mikrotik_lb import lb_remove_paid_entry

                        lb_removed = lb_remove_paid_entry(api, client_ip)
                        removed["lb_paid"] = lb_removed.get("removed", 0)
                    except Exception as lb_exc:
                        logger.warning(
                            f"[CRON] LB_PAID removal failed for {client_ip} "
                            f"(ignored): {lb_exc}"
                        )

                # Every matching user goes: a MAC-login user left behind logs
                # the device straight back in, so its removal must succeed.
                for u in snapshot["users"]:
                    comment = u.get("comment", "").upper()
                    if (hotspot_user_is_for_mac(u, normalized_mac)
                            or normalized_mac.upper() in comment
                            or cust["mac_address"].upper() in comment):
                        if remove("users", "/ip/hotspot/user/remove", u.get(".id")):
                            removed["user"] = True
                        elif is_mac_login_user(u):
                            logger.error(f"[CRON] Failed to remove MAC-login user {u.get('name')} for {normalized_mac}")

                for session in snapshot["active"]:
                    if (_mac_of(session) == normalized_mac
                            or session.get("user", "").upper() == username.upper()):
                        if remove("active", "/ip/hotspot/active/remove", session.get(".id")):
                            removed["active_sessions"] += 1

                for host in snapshot["hosts"]:
                    if _mac_of(host) == normalized_mac or (client_ip and host.get("address") == client_ip):
                        if remove("hosts", "/ip/hotspot/host/remove", host[".id"]):
                            removed["hosts"] += 1

                for b in snapshot["bindings"]:
                    if is_reseller_block(b):
                        continue
                    mac_match = _mac_of(b) == normalized_mac
                    username_match = f"USER:{username}" in b.get("comment", "").upper()
                    if mac_match or username_match:
                        if remove("bindings", "/ip/hotspot/ip-binding/remove", b.get(".id")):
                            removed["binding_removed"] = True
                        else:
                            logger.error(f"[CRON] Failed to remove IP binding {b.get('.id')} for {normalized_mac}")

                for q in snapshot["queues"]:
                    queue_name = q.get("name", "")
                    queue_comment = q.get("comment", "")
                    if (queue_name in (f"queue_{username}", f"plan_{username}")
                            or normalized_mac.upper() in queue_comment.upper()
                            or f"MAC:{cust['mac_address']}" in queue_comment):
                        if remove("queues", "/queue/simple/remove", q[".id"]):
                            removed["queues"] += 1

                for lease in snapshot["leases"]:
                    if _mac_of(lease) == normalized_mac:
                        if remove("leases", "/ip/dhcp-server/lease/remove", lease[".id"]):
                            removed["leases"] += 1

                outcomes[cust["id"]] = {
                    "cust": cust, "mac": normalized_mac, "removed": removed,
                }
            except Exception as e:
                results["failed"].append({"id": cust["id"], "error": str(e)})
                logger.error(f"[CRON] Failed to remove customer {cust['id']}: {e}")

        # Verify all three access paths for the whole batch. A command can
        # return success while RouterOS leaves a session behind.
        verified: dict[str, list] = {}
        for name in ("bindings", "users", "active", "hosts"):
            reply = api.send_command(_EXPIRY_SNAPSHOT_COMMANDS[name])
            if reply.get("success"):
                verified[name] = reply.get("data") or []
            else:
                critical_read_failed = True
                verified[name] = []
                logger.error("[CRON] Could not verify %s on %s: %s",
                             name, router_info["name"], reply.get("error", "unknown"))

        for customer_id, o in outcomes.items():
            cust, removed = o["cust"], o["removed"]
            mac = o["mac"]
            compact = mac.replace(":", "")
            # A reseller's block is not access: it stays, and does not count.
            bound = any((_mac_of(b) == mac or f"USER:{compact}" in b.get("comment", "").upper())
                        and not is_reseller_block(b)
                        for b in verified["bindings"])
            user = any(hotspot_user_is_for_mac(u, mac) for u in verified["users"])
            active = any(_mac_of(s) == mac or s.get("user", "").upper() in (mac, compact)
                         for s in verified["active"])
            host = any(
                _mac_of(h) == mac
                and (str(h.get("authorized", "false")).lower() == "true"
                     or str(h.get("bypassed", "false")).lower() == "true")
                for h in verified["hosts"]
            )
            if critical_read_failed or bound or user or active or host:
                reason = (f"Router access still present or unverified "
                          f"(binding={bound}, user={user}, active={active}, host={host})")
                results["failed"].append({"id": customer_id, "error": reason})
                logger.error("[CRON] %s for %s - keeping ACTIVE for retry", reason, cust["name"])
            else:
                results["removed"].append({"id": customer_id, "details": removed})
                logger.info(f"[CRON] Expired customer {cust['name']} removed: {removed}")
    finally:
        api.disconnect()

    return results


def _cleanup_customer_from_mikrotik_sync(router_customers_map: dict) -> dict:
    """Multi-router wrapper (sequential fallback). Prefer per-router calls."""
    merged = {"removed": [], "failed": [], "routers_connected": 0}
    for router_data in router_customers_map.values():
        r = _cleanup_single_router_hotspot_sync(router_data["router"], router_data["customers"])
        merged["removed"].extend(r["removed"])
        merged["failed"].extend(r["failed"])
        if r["connected"]:
            merged["routers_connected"] += 1
    return merged


def _mac_compact_expr(column):
    return func.replace(func.replace(func.upper(column), ":", ""), "-", "")


async def _load_authorized_bypass_macs(
    db: AsyncSession,
    candidate_macs: set[str] | None = None,
    now: datetime | None = None,
) -> set[str]:
    now = now or datetime.utcnow()
    candidate_compacts = {
        mac.replace(":", "").replace("-", "").upper()
        for mac in (candidate_macs or set())
        if mac
    }
    authorized_macs: set[str] = set()

    customer_stmt = select(Customer.mac_address, Customer.status, Customer.expiry).where(
        Customer.mac_address.isnot(None)
    )
    if candidate_compacts:
        customer_stmt = customer_stmt.where(
            _mac_compact_expr(Customer.mac_address).in_(candidate_compacts)
        )

    customer_result = await db.execute(customer_stmt)
    for mac_address, status, expiry in customer_result.all():
        if not mac_address:
            continue
        normalized = normalize_mac_address(mac_address)
        if status in (CustomerStatus.ACTIVE, CustomerStatus.PENDING):
            authorized_macs.add(normalized)
        elif expiry and expiry > (now - SAFETY_NET_BYPASS_GRACE_PERIOD):
            authorized_macs.add(normalized)
            logger.debug("[SAFETY-NET] Grace period: keeping %s (expiry: %s)", normalized, expiry)

    cred_stmt = select(AccessCredential.bound_mac_address).where(
        AccessCredential.bound_mac_address.isnot(None),
        AccessCredential.status == AccessCredStatus.ACTIVE,
    )
    if candidate_compacts:
        cred_stmt = cred_stmt.where(
            _mac_compact_expr(AccessCredential.bound_mac_address).in_(candidate_compacts)
        )

    cred_result = await db.execute(cred_stmt)
    for (bound_mac,) in cred_result.all():
        if bound_mac:
            authorized_macs.add(normalize_mac_address(bound_mac))

    return authorized_macs


async def _filter_current_orphan_bypass_macs(candidate_macs: set[str]) -> set[str]:
    normalized_candidates = {normalize_mac_address(mac) for mac in candidate_macs if mac}
    if not normalized_candidates:
        return set()

    async with async_session() as fresh_db:
        currently_authorized = await _load_authorized_bypass_macs(
            fresh_db,
            candidate_macs=normalized_candidates,
            now=datetime.utcnow(),
        )

    protected = normalized_candidates & currently_authorized
    if protected:
        logger.info(
            "[SAFETY-NET] Skipping %d bypass binding(s) that became active during cleanup: %s",
            len(protected),
            sorted(protected),
        )

    return normalized_candidates - currently_authorized


# Comments every ip-binding WE write carries (provisioning/checkin "USER:...",
# access credentials, static IPs, guest auto-registration, FUP, expiry marks).
# A bypass without one was added by the reseller (an AP in router mode, CCTV,
# upstream gear) and is not ours to remove: deleting it cuts everything behind it.
_OUR_BINDING_MARKERS = ("USER:", "ACCESS_CRED", "STATIC:", "Auto-registered:", "FUP_", "EXPIRED|")


def _is_our_binding(comment: str | None) -> bool:
    text = comment or ""
    return any(marker.lower() in text.lower() for marker in _OUR_BINDING_MARKERS)


def _find_router_binding_cleanup_candidates_sync(router_info: dict, active_macs: set) -> set[str]:
    candidates: set[str] = set()
    api = MikroTikAPI(
        router_info["ip"], router_info["username"], router_info["password"], router_info["port"],
        timeout=15, connect_timeout=5,
        lane=LANE_BACKGROUND,
    )
    if not api.connect():
        return set()
    try:
        bindings_result = api.send_command("/ip/hotspot/ip-binding/print")
        if not bindings_result.get("success"):
            return set()
        for binding in bindings_result.get("data", []):
            binding_mac = binding.get("mac-address", "")
            binding_type = binding.get("type", "")
            if not binding_mac or binding_type != "bypassed":
                continue
            if not _is_our_binding(binding.get("comment")):
                continue
            normalized_mac = normalize_mac_address(binding_mac)
            if normalized_mac not in active_macs:
                candidates.add(normalized_mac)
        return candidates
    finally:
        api.disconnect()


def _remove_router_bindings_sync(router_info: dict, orphan_macs: set[str]) -> int:
    removed = 0
    normalized_orphans = {normalize_mac_address(mac) for mac in orphan_macs if mac}
    if not normalized_orphans:
        return 0

    api = MikroTikAPI(
        router_info["ip"], router_info["username"], router_info["password"], router_info["port"],
        timeout=15, connect_timeout=5,
        lane=LANE_BACKGROUND,
    )
    if not api.connect():
        return 0
    try:
        bindings_result = api.send_command("/ip/hotspot/ip-binding/print")
        if not bindings_result.get("success"):
            return 0
        for binding in bindings_result.get("data", []):
            binding_mac = binding.get("mac-address", "")
            binding_type = binding.get("type", "")
            binding_id = binding.get(".id", "")
            if not binding_mac or binding_type != "bypassed" or is_reseller_block(binding):
                continue
            if not _is_our_binding(binding.get("comment")):
                continue
            if not binding_id:
                logger.warning(
                    "[SAFETY-NET] Skipping orphaned binding without .id for %s on %s",
                    binding_mac,
                    router_info["name"],
                )
                continue
            normalized_mac = normalize_mac_address(binding_mac)
            if normalized_mac in normalized_orphans:
                remove_result = api.send_command("/ip/hotspot/ip-binding/remove", {"numbers": binding_id})
                if remove_result.get("success") or "error" not in remove_result:
                    removed += 1
                    logger.info(f"[SAFETY-NET] Removed orphaned binding for {binding_mac} on {router_info['name']}")
        return removed
    finally:
        api.disconnect()


async def _cleanup_bypassing_for_all_routers(db: AsyncSession) -> int:
    total_removed = 0
    try:
        from app.db.models import User
        from app.services.ops_health import is_owner_cut_off

        result = await db.execute(
            select(Router, User.subscription_status)
            .outerjoin(User, User.id == Router.user_id)
        )
        rows = result.all()

        now = datetime.utcnow()
        active_macs = await _load_authorized_bypass_macs(
            db,
            now=now,
        )

        # Router scans below can take many seconds across multiple routers.
        # Release the caller's DB connection until we need to write again.
        await db.commit()

        # Payment callbacks can activate a MAC while this cleanup run is still
        # working. Scan routers first, then re-check all candidate MACs with a
        # single DB session before any removal, avoiding one checkout per
        # concurrent router task.
        async def _find_candidates_task(r):
            rk = f"{r.ip_address}:{r.port}"
            ri = {
                "id": r.id,
                "ip": r.ip_address, "username": r.username,
                "password": r.password, "port": r.port, "name": r.name,
            }
            # The router reports its own bindings (v3 push): same rule as
            # _find_router_binding_cleanup_candidates_sync, no login.
            reported = pushed_bindings(r.id)
            if reported is not None:
                return {
                    "router_key": rk,
                    "router_info": ri,
                    "candidates": {
                        normalize_mac_address(b["mac"]) for b in reported
                        if b.get("mac") and b.get("type") == "bypassed"
                        and normalize_mac_address(b["mac"]) not in active_macs
                    },
                }
            async with router_locks.acquire(rk, holder="safety-net bypass scan"):
                candidates = await asyncio.to_thread(
                    _find_router_binding_cleanup_candidates_sync,
                    ri,
                    active_macs,
                )
                return {
                    "router_key": rk,
                    "router_info": ri,
                    "candidates": {normalize_mac_address(mac) for mac in candidates if mac},
                }

        eligible = []
        skipped_offline = 0
        skipped_cut_off = 0
        for r, owner_status in rows:
            if getattr(r, "auth_method", None) == "RADIUS":
                continue
            if is_owner_cut_off(owner_status):
                # A suspended/inactive reseller's routers are not probed by the
                # reachability job, so last_checked_at freezes and
                # _router_recently_offline() stops skipping them. On 2026-11-23
                # that was 238 dead routers, each a 5 s connect timeout, pushed
                # through the 3 shared fleet slots on every run. The scan never
                # finished inside its 73 s interval, so the bandwidth poller
                # waited 150-330 s for a slot before every router read and
                # poll-only routers (hAP lites, router 750 TOLE #1) went
                # unread for a day: their customers showed 0 MB.
                skipped_cut_off += 1
                continue
            if _router_recently_offline(r, now):
                skipped_offline += 1
                continue
            eligible.append(r)
        if skipped_offline or skipped_cut_off:
            logger.info(
                "[SAFETY-NET] Skipping %d recently-offline router(s), %d of cut-off owners",
                skipped_offline,
                skipped_cut_off,
            )
        candidate_outcomes = await asyncio.gather(
            *[_find_candidates_task(r) for r in eligible],
            return_exceptions=True,
        )
        candidate_groups = []
        all_candidates: set[str] = set()
        for i, outcome in enumerate(candidate_outcomes):
            if isinstance(outcome, Exception):
                logger.error(f"[SAFETY-NET] Error scanning router {eligible[i].name}: {outcome}")
                continue
            candidates = outcome.get("candidates", set())
            if candidates:
                candidate_groups.append(outcome)
                all_candidates.update(candidates)

        if not all_candidates:
            return 0

        confirmed_orphans = await _filter_current_orphan_bypass_macs(all_candidates)
        if not confirmed_orphans:
            return 0

        async def _remove_task(group: dict):
            to_remove = group["candidates"] & confirmed_orphans
            if not to_remove:
                return 0
            async with router_locks.acquire(group["router_key"], holder="safety-net bypass removal"):
                return await asyncio.to_thread(
                    _remove_router_bindings_sync,
                    group["router_info"],
                    to_remove,
                )

        removal_outcomes = await asyncio.gather(
            *[_remove_task(group) for group in candidate_groups],
            return_exceptions=True,
        )
        removed_per_router: dict[int, int] = {}
        removed_macs_per_router: dict[int, set[str]] = {}
        for i, outcome in enumerate(removal_outcomes):
            if isinstance(outcome, Exception):
                logger.error(f"[SAFETY-NET] Error removing bindings on router {candidate_groups[i]['router_info']['name']}: {outcome}")
            else:
                total_removed += outcome
                router_id = candidate_groups[i]["router_info"].get("id")
                if outcome and router_id is not None:
                    removed_per_router[router_id] = removed_per_router.get(router_id, 0) + int(outcome)
                    removed_macs_per_router[router_id] = candidate_groups[i]["candidates"] & confirmed_orphans
        if removed_per_router:
            await _record_safety_net_removals(removed_per_router)
            # BD-8: tell the reseller (own short session, after all router I/O).
            from app.services.unpaid_device_alerts import notify_unpaid_devices_removed

            await notify_unpaid_devices_removed(removed_macs_per_router)
    except Exception as e:
        logger.error(f"[SAFETY-NET] Cleanup failed: {e}")
    return total_removed


async def _record_safety_net_removals(removed_per_router: dict[int, int]) -> None:
    """One ``safety_net_binding_removed`` provisioning_logs row per router.

    The ops-health monitor sums the ``count=N`` values to spot a spike (the
    2026-09-22 stale-database incident deleted 1,062 paid bindings in 90 min).
    Own short session, after all router I/O; never fatal to the cleanup.
    """
    try:
        async with async_session() as log_db:
            for router_id, count in removed_per_router.items():
                log_db.add(ProvisioningLog(
                    customer_id=None,
                    router_id=router_id,
                    action="safety_net_binding_removed",
                    status="success",
                    details=f"count={count}",
                ))
            await log_db.commit()
    except Exception as log_err:
        logger.warning("[SAFETY-NET] Could not record binding removals: %s", log_err)


def _cleanup_single_router_pppoe_sync(router_info: dict, customers_data: list) -> dict:
    """Cleanup expired PPPoE users on ONE router."""
    results = {"removed": [], "failed": [], "connected": False}
    if not customers_data:
        return results

    logger.info(f"[CRON-PPPoE] Processing {len(customers_data)} PPPoE customers on router {router_info['name']} ({router_info['ip']})")

    api = MikroTikAPI(
        router_info["ip"], router_info["username"],
        router_info["password"], router_info["port"],
        timeout=15, connect_timeout=5,
    )
    if not api.connect():
        logger.error(f"[CRON-PPPoE] Failed to connect to router {router_info['name']}")
        for cust in customers_data:
            results["failed"].append({"id": cust["id"], "error": f"Failed to connect to router {router_info['name']}"})
        return results

    results["connected"] = True

    try:
        if router_info.get("pppoe_expired_redirect"):
            customers_data = _wall_expired_pppoe_customers(api, router_info, customers_data, results)
        for cust in customers_data:
            try:
                pppoe_user = cust["pppoe_username"]
                logger.info(f"[CRON-PPPoE] Removing expired PPPoE user: {pppoe_user} (customer {cust['id']})")

                # Secret FIRST, then the session. The other way round, the
                # client's PPPoE redials within a second, lands while the secret
                # still exists, and the new session outlives the secret's removal
                # - expired customers stayed online for hours (Mutheu, router
                # 407, and A25 on 255, 2026-10-02). With the secret gone first
                # the redial is refused.
                remove_result = api.remove_pppoe_secret(pppoe_user)
                if remove_result.get("error"):
                    # Kicking now would only let them straight back in; retry next run.
                    disconnect_result = {"skipped": "secret removal failed"}
                else:
                    disconnect_result = api.disconnect_pppoe_session(pppoe_user)

                if remove_result.get("error"):
                    results["failed"].append({"id": cust["id"], "error": remove_result["error"]})
                    logger.error(f"[CRON-PPPoE] Failed to remove secret for {pppoe_user}: {remove_result['error']}")
                elif disconnect_result.get("error"):
                    # Secret removal succeeded (no re-auth possible) but the
                    # live session could not be confirmed dead. Report failure
                    # so the DB row stays ACTIVE and the next run retries the
                    # disconnect — marking it removed here leaves the client
                    # surfing on the established session while the DB says
                    # INACTIVE ("system disconnect doesn't cut client
                    # internet"), invisible to every retry path. Retry is
                    # cheap: remove_pppoe_secret returns not_found next run.
                    results["failed"].append({
                        "id": cust["id"],
                        "error": f"session disconnect failed: {disconnect_result['error']}",
                    })
                    logger.error(
                        f"[CRON-PPPoE] Secret removed but session disconnect failed for "
                        f"{pppoe_user}: {disconnect_result['error']}; keeping customer "
                        f"{cust['id']} ACTIVE for retry"
                    )
                else:
                    results["removed"].append({
                        "id": cust["id"],
                        "details": {
                            "disconnected": disconnect_result.get("disconnected", 0),
                            "secret_action": remove_result.get("action", "unknown"),
                        }
                    })
                    logger.info(f"[CRON-PPPoE] Removed PPPoE user {pppoe_user}")
            except Exception as e:
                results["failed"].append({"id": cust["id"], "error": str(e)})
                logger.error(f"[CRON-PPPoE] Error removing customer {cust['id']}: {e}")
    finally:
        api.disconnect()

    return results


def _expired_redirect_router_fields(router, *, create_missing: bool = True) -> dict:
    """router_info keys the PPPoE cleanup needs for the expired redirect."""
    if not getattr(router, "pppoe_expired_redirect", False):
        return {}
    return {
        "pppoe_expired_redirect": True,
        "pppoe_expired_redirect_config": dict(router.pppoe_expired_redirect_config or {}),
        "create_missing_walled": create_missing,
    }


async def _persist_redirect_configs(items) -> None:
    """Store a changed walled-state config reported by a PPPoE cleanup run."""
    from app.services.pppoe_expired_redirect import config_changed, persist_router_config

    for router_info, outcome in items:
        if not isinstance(outcome, dict) or not router_info.get("pppoe_expired_redirect"):
            continue
        new = outcome.get("redirect_config")
        err = outcome.get("redirect_error")
        if new and config_changed(router_info.get("pppoe_expired_redirect_config"), new):
            await persist_router_config(router_info["id"], new)
        elif err:
            await persist_router_config(router_info["id"], {}, error=err)


def _wall_expired_pppoe_customers(api, router_info: dict, customers_data: list, results: dict) -> list:
    """Routers with the PPPoE expired redirect: keep the secret, move it to the
    walled profile, kick the session (app/services/pppoe_expired_redirect.py).

    Walled customers go into results["removed"] with details.walled, which the
    caller treats exactly like a removal (they have no internet any more).
    Returns the customers still to be removed the old way: paused customers
    (a pause is not an expiry), and everyone when the walled state could not
    be ensured on this router, so a failure never leaves expired customers
    with access. ``create_missing_walled`` False (the inactive safety net)
    walls only secrets that still exist.
    """
    from app.services.pppoe_expired_redirect import ensure_expired_infra, wall_pppoe_users

    to_wall = [c for c in customers_data if not c.get("paused")]
    rest = [c for c in customers_data if c.get("paused")]
    if not to_wall:
        return rest

    ensured = ensure_expired_infra(
        api,
        router_id=router_info.get("id"),
        config=router_info.get("pppoe_expired_redirect_config") or {},
    )
    if ensured.get("error"):
        logger.error(
            "[CRON-PPPoE] Expired redirect unavailable on router %s (%s); removing "
            "expired customers the old way",
            router_info.get("name"), ensured["error"],
        )
        results["redirect_error"] = ensured["error"]
        return customers_data
    results["redirect_config"] = ensured["config"]

    try:
        outcome = wall_pppoe_users(
            api,
            [
                {
                    "id": c["id"],
                    "pppoe_username": c["pppoe_username"],
                    "pppoe_password": c.get("pppoe_password"),
                    "comment": f"CID:{c['id']}|{c.get('name') or ''}|expired"[:120],
                    "caller_id": c.get("pppoe_caller_id"),
                }
                for c in to_wall
            ],
            create_missing=router_info.get("create_missing_walled", True),
        )
    except Exception as exc:
        logger.error("[CRON-PPPoE] Walling failed on router %s: %s", router_info.get("name"), exc)
        return customers_data

    for cust in to_wall:
        res = outcome.get(cust["id"]) or {"ok": False, "error": "not processed"}
        if res.get("ok"):
            results["removed"].append({
                "id": cust["id"],
                "details": {
                    "walled": res.get("action") != "absent",
                    "action": res.get("action"),
                    "disconnected": res.get("disconnected", 0),
                },
            })
            logger.info(
                "[CRON-PPPoE] Expired PPPoE user %s (customer %s): %s",
                cust["pppoe_username"], cust["id"], res.get("action"),
            )
        else:
            # Same retry contract as a failed removal: row stays ACTIVE.
            results["failed"].append({"id": cust["id"], "error": res.get("error")})
    return rest


def _cleanup_pppoe_customers_sync(router_pppoe_map: dict) -> dict:
    """Multi-router wrapper (sequential fallback). Prefer per-router calls."""
    merged = {"removed": [], "failed": [], "routers_connected": 0}
    for router_data in router_pppoe_map.values():
        r = _cleanup_single_router_pppoe_sync(router_data["router"], router_data["customers"])
        merged["removed"].extend(r["removed"])
        merged["failed"].extend(r["failed"])
        if r["connected"]:
            merged["routers_connected"] += 1
    return merged


def _inactive_pppoe_candidates_stmt(after_customer_id: int):
    """Bounded candidates whose last known access grant lacks later cleanup proof."""
    last_deactivation = (
        select(func.max(ProvisioningLog.log_date))
        .where(
            ProvisioningLog.customer_id == Customer.id,
            ProvisioningLog.action == "pppoe_deactivation",
            ProvisioningLog.status == "success",
        )
        .correlate(Customer)
        .scalar_subquery()
    )
    last_payment = (
        select(func.max(CustomerPayment.payment_date))
        .where(
            CustomerPayment.customer_id == Customer.id,
            CustomerPayment.status == PaymentStatus.COMPLETED,
        )
        .correlate(Customer)
        .scalar_subquery()
    )
    last_pppoe_delivery = (
        select(func.max(ProvisioningLog.log_date))
        .where(
            ProvisioningLog.customer_id == Customer.id,
            ProvisioningLog.status == "success",
            or_(
                ProvisioningLog.action.like("pppoe%"),
                ProvisioningLog.action == "outage_compensation",
            ),
        )
        .correlate(Customer)
        .scalar_subquery()
    )
    return (
        select(Customer)
        .join(Router, Customer.router_id == Router.id)
        .options(selectinload(Customer.router))
        .where(
            Customer.id > after_customer_id,
            Customer.status == CustomerStatus.INACTIVE,
            Customer.pppoe_username.isnot(None),
            Customer.pppoe_username != "",
            Customer.router_id.isnot(None),
            Router.auth_method == RouterAuthMethod.DIRECT_API,
            or_(
                last_deactivation.is_(None),
                last_payment > last_deactivation,
                last_pppoe_delivery > last_deactivation,
            ),
        )
        .order_by(Customer.id.asc())
        .limit(INACTIVE_PPPOE_RECONCILE_BATCH_SIZE)
    )


async def _load_inactive_pppoe_reconcile_batch() -> list[dict]:
    global _inactive_pppoe_reconcile_cursor

    async with async_session() as db:
        candidates = (
            await db.execute(
                _inactive_pppoe_candidates_stmt(_inactive_pppoe_reconcile_cursor)
            )
        ).scalars().all()
        if not candidates and _inactive_pppoe_reconcile_cursor:
            _inactive_pppoe_reconcile_cursor = 0
            candidates = (
                await db.execute(_inactive_pppoe_candidates_stmt(0))
            ).scalars().all()

        if candidates:
            _inactive_pppoe_reconcile_cursor = candidates[-1].id

        now = datetime.utcnow()
        batch = []
        per_router_counts: dict[int, int] = {}
        for customer in candidates:
            router = customer.router
            if not router or router.auth_method == RouterAuthMethod.RADIUS:
                continue
            if _router_recently_offline(router, now):
                continue
            router_count = per_router_counts.get(router.id, 0)
            if router_count >= INACTIVE_PPPOE_RECONCILE_MAX_PER_ROUTER:
                continue
            per_router_counts[router.id] = router_count + 1
            batch.append({
                "id": customer.id,
                "name": customer.name,
                "pppoe_username": customer.pppoe_username,
                "expiry": customer.expiry,
                "router_id": router.id,
                "paused": customer.paused_at is not None,
                "router": {
                    "id": router.id,
                    "ip": router.ip_address,
                    "username": router.username,
                    "password": router.password,
                    "port": router.port,
                    "name": router.name,
                    # The safety net walls a leftover secret but never
                    # re-creates one that is already gone.
                    **_expired_redirect_router_fields(router, create_missing=False),
                },
            })
        await db.commit()
        return batch


async def _filter_still_inactive_pppoe_candidates(batch: list[dict]) -> list[dict]:
    """Recheck lifecycle state after selection and immediately before RouterOS I/O."""
    if not batch:
        return []
    by_id = {item["id"]: item for item in batch}
    async with async_session() as db:
        rows = await db.execute(
            select(
                Customer.id,
                Customer.status,
                Customer.router_id,
                Customer.pppoe_username,
            ).where(Customer.id.in_(by_id))
        )
        current = []
        for customer_id, status, router_id, pppoe_username in rows.all():
            candidate = by_id[customer_id]
            if (
                status == CustomerStatus.INACTIVE
                and router_id == candidate["router_id"]
                and pppoe_username == candidate["pppoe_username"]
            ):
                current.append(candidate)
        await db.commit()
        return current


async def reconcile_inactive_pppoe_access_background() -> dict:
    """Repair inactive DB rows that still have RouterOS PPPoE access.

    This is the PPPoE counterpart to the hotspot orphan-binding safety net. It
    rotates through a bounded batch, records durable cleanup proof, and repairs
    the rare renewal race by re-provisioning a customer that became active while
    RouterOS cleanup was in flight.
    """
    global inactive_pppoe_reconcile_running
    if inactive_pppoe_reconcile_running:
        return {"skipped": "already_running"}
    if _background_db_pool_is_busy("PPPOE-SAFETY-NET"):
        return {"skipped": "db_pool_busy"}

    inactive_pppoe_reconcile_running = True
    try:
        batch = await _load_inactive_pppoe_reconcile_batch()
        batch = await _filter_still_inactive_pppoe_candidates(batch)
        if not batch:
            return {"selected": 0, "removed": 0, "failed": 0, "restored": 0}

        router_groups: dict[str, dict] = {}
        for candidate in batch:
            router_info = candidate["router"]
            router_key = f"{router_info['ip']}:{router_info['port']}"
            group = router_groups.setdefault(
                router_key,
                {"router": router_info, "customers": []},
            )
            group["customers"].append({
                key: candidate[key]
                for key in ("id", "name", "pppoe_username", "expiry", "router_id", "paused")
            })

        async def _cleanup_group(router_key: str, group: dict):
            async with router_locks.acquire(router_key, holder="inactive PPPoE reconcile"):
                return await asyncio.to_thread(
                    _cleanup_single_router_pppoe_sync,
                    group["router"],
                    group["customers"],
                )

        group_items = list(router_groups.items())
        outcomes = await asyncio.gather(
            *[_cleanup_group(router_key, group) for router_key, group in group_items],
            return_exceptions=True,
        )

        await _persist_redirect_configs(
            (group["router"], outcome) for (_rk, group), outcome in zip(group_items, outcomes)
        )
        removed_ids: set[int] = set()
        walled_ids: set[int] = set()
        failed = 0
        for (router_key, group), outcome in zip(group_items, outcomes):
            if isinstance(outcome, Exception):
                failed += len(group["customers"])
                logger.error(
                    "[PPPOE-SAFETY-NET] Router cleanup failed for %s: %s",
                    router_key,
                    outcome,
                )
                continue
            removed_ids.update(row["id"] for row in outcome.get("removed", []))
            walled_ids.update(
                row["id"] for row in outcome.get("removed", [])
                if (row.get("details") or {}).get("walled")
            )
            failed += len(outcome.get("failed", []))

        restore_payloads = []
        durable_removed = 0
        if removed_ids:
            async with async_session() as db:
                refreshed = (
                    await db.execute(
                        select(Customer)
                        .options(selectinload(Customer.plan), selectinload(Customer.router))
                        .where(Customer.id.in_(removed_ids))
                    )
                ).scalars().all()
                from app.services.pppoe_provisioning import build_pppoe_payload

                for customer in refreshed:
                    if customer.status == CustomerStatus.INACTIVE:
                        db.add(ProvisioningLog(
                            customer_id=customer.id,
                            router_id=customer.router_id,
                            action="pppoe_deactivation",
                            status="success",
                            details=(
                                "Inactive PPPoE safety net moved the secret to the walled expired profile"
                                if customer.id in walled_ids
                                else "Inactive PPPoE safety net confirmed session and secret absent"
                            ),
                        ))
                        durable_removed += 1
                    elif (
                        customer.router
                        and customer.plan
                        and customer.pppoe_username
                        and customer.pppoe_password
                        and (
                            customer.status == CustomerStatus.ACTIVE
                            or (
                                customer.status == CustomerStatus.PENDING
                                and has_access_time(customer, datetime.utcnow())
                            )
                        )
                    ):
                        restore_payloads.append(build_pppoe_payload(customer, customer.router))
                await db.commit()

        restored = 0
        if restore_payloads:
            from app.services.pppoe_provisioning import call_pppoe_provision

            async def _restore_customer(payload: dict):
                router_key = f"{payload['router_ip']}:{payload['router_port']}"
                async with router_locks.acquire(router_key, holder="inactive PPPoE reconcile"):
                    return await call_pppoe_provision(payload)

            restore_results = await asyncio.gather(
                *[_restore_customer(payload) for payload in restore_payloads],
                return_exceptions=True,
            )
            restored = sum(
                1
                for result in restore_results
                if isinstance(result, dict) and result.get("success")
            )
            if restored != len(restore_payloads):
                logger.error(
                    "[PPPOE-SAFETY-NET] Restored %d/%d customer(s) that renewed during cleanup",
                    restored,
                    len(restore_payloads),
                )

        if durable_removed:
            logger.warning(
                "[PPPOE-SAFETY-NET] Confirmed access removed for %d inactive customer(s)",
                durable_removed,
            )
        return {
            "selected": len(batch),
            "removed": durable_removed,
            "failed": failed,
            "restored": restored,
        }
    finally:
        inactive_pppoe_reconcile_running = False


async def _deactivate_expired_identityless_customers(db: AsyncSession, now: datetime) -> list[int]:
    """Mark expired ACTIVE customers with no MAC and no PPPoE username INACTIVE.

    The router cleanup below can only select rows it has a device identity for,
    so these were never deactivated. They come from self-service reconnect: when
    a device's MAC moves to another customer row, the old row keeps ACTIVE with
    its MAC cleared. There is nothing on a router to remove for them (the old
    binding follows the MAC, and the safety net drops unowned bindings), so the
    status change is DB-only.
    """
    rows = (
        await db.execute(
            select(Customer.id, Customer.expiry, Customer.grace_period_minutes).where(
                Customer.status == CustomerStatus.ACTIVE,
                Customer.expiry.isnot(None),
                Customer.expiry <= now,
                Customer.mac_address.is_(None),
                Customer.pppoe_username.is_(None),
                # Static-IP customers have neither identity either, but they DO
                # have router access to remove: static_ip.enforce job owns them
                # and flips status only after the router confirms suspension.
                Customer.static_ip.is_(None),
            )
        )
    ).all()
    ids = [
        customer_id for customer_id, expiry, grace in rows
        if effective_expiry_of(expiry, grace) <= now
    ]
    if ids:
        await db.execute(
            update(Customer)
            .where(Customer.id.in_(ids), Customer.status == CustomerStatus.ACTIVE)
            .values(status=CustomerStatus.INACTIVE)
        )
        logger.warning(
            "[CRON] Deactivated %d expired customer(s) with no MAC or PPPoE username: %s",
            len(ids),
            ids[:50],
        )
    await db.commit()
    return list(ids)


async def cleanup_expired_users_background():
    global cleanup_running
    if cleanup_running:
        logger.warning("[CRON] Previous cleanup still running, skipping this run")
        return
    if _background_db_pool_is_busy("CRON"):
        return
    cleanup_running = True
    start_time = datetime.utcnow()
    try:
        async with async_session() as db:
            now = datetime.utcnow()
            await _hydrate_expiry_cleanup_unreachable_routers(db, now)
            await _deactivate_expired_identityless_customers(db, now)
            from sqlalchemy import or_

            stmt = select(Customer).options(
                selectinload(Customer.router),
                selectinload(Customer.plan),
            ).where(
                Customer.status == CustomerStatus.ACTIVE,
                Customer.expiry.isnot(None),
                Customer.expiry <= now,
                or_(
                    Customer.mac_address.isnot(None),
                    Customer.pppoe_username.isnot(None),
                )
            )
            result = await db.execute(stmt)
            # The SQL filter is on the paid expiry; customers still inside
            # their reseller-set grace window keep access until it closes.
            expired_customers = [
                c for c in result.scalars().all()
                if effective_expiry(c) <= now
            ]
            if not expired_customers:
                return
            logger.info(f"[CRON] Found {len(expired_customers)} expired ACTIVE customers to cleanup")

            # Do not keep a DB connection checked out while RouterOS cleanup
            # runs. Recheck expiry after releasing the first transaction so a
            # customer renewed during this DB phase is not removed from the
            # router with stale expiry data.
            await db.commit()

            candidate_ids = [customer.id for customer in expired_customers]
            current_state = await db.execute(
                select(
                    Customer.id, Customer.status, Customer.expiry, Customer.grace_period_minutes
                ).where(
                    Customer.id.in_(candidate_ids)
                )
            )
            now_before_router_cleanup = datetime.utcnow()
            still_expired_ids: set[int] = set()
            renewed_ids: list[int] = []
            for customer_id, status, expiry, grace in current_state.all():
                if (
                    status == CustomerStatus.ACTIVE
                    and expiry
                    and effective_expiry_of(expiry, grace) <= now_before_router_cleanup
                ):
                    still_expired_ids.add(customer_id)
                else:
                    renewed_ids.append(customer_id)

            if renewed_ids:
                logger.warning(
                    "[CRON] Skipping %d customer(s) renewed or already deactivated before router cleanup: %s",
                    len(renewed_ids),
                    renewed_ids,
                )

            expired_customers = [
                customer for customer in expired_customers
                if customer.id in still_expired_ids
            ]
            expiry_by_id = {c.id: effective_expiry(c) for c in expired_customers}

            await db.commit()

            if not expired_customers:
                return

            router_customers_map = {}
            router_pppoe_map = {}
            no_router_customers = []
            offline_skipped = []
            long_offline_quarantined = []
            agent_cleanup_items: dict[int, dict] = {}
            batch_deferred = []
            reaper_deferred = []
            directly_deactivated_ids: set[int] = set()
            scheduled_router_cleanup_count = 0
            per_router_cleanup_counts: dict[str, int] = {}

            def should_schedule_router_cleanup(customer_id: int, router_key: str) -> bool:
                nonlocal scheduled_router_cleanup_count
                if scheduled_router_cleanup_count >= EXPIRED_ROUTER_CLEANUP_MAX_CUSTOMERS_PER_RUN:
                    batch_deferred.append(customer_id)
                    return False
                current_router_count = per_router_cleanup_counts.get(router_key, 0)
                if current_router_count >= EXPIRED_ROUTER_CLEANUP_MAX_CUSTOMERS_PER_ROUTER:
                    batch_deferred.append(customer_id)
                    return False
                scheduled_router_cleanup_count += 1
                per_router_cleanup_counts[router_key] = current_router_count + 1
                return True

            # Whether to try a router is decided by this job's own back-off
            # alone. The shared summary also flips offline on other jobs'
            # failures, and a router whose payment provisioning fails every
            # minute (router 371, 2026-09-23) kept that summary "recently
            # offline" indefinitely, so its expired customers were never
            # retried. The summary still orders the batch: customers on routers
            # it believes are down go last, so they cannot take the slots of
            # routers that are known to be up.
            expired_customers = sorted(
                expired_customers,
                key=lambda c: bool(c.router and _router_recently_offline(c.router, now)),
            )

            for c in expired_customers:
                is_pppoe = c.pppoe_username and (
                    not c.mac_address
                    or (c.plan and c.plan.connection_type and c.plan.connection_type.value == "pppoe")
                )

                if is_pppoe:
                    if not c.router:
                        c.status = CustomerStatus.INACTIVE
                        directly_deactivated_ids.add(c.id)
                        continue
                    if _router_long_offline(c.router, now):
                        long_offline_quarantined.append(c.id)
                        continue
                    if _router_agent_alive(c.router, now):
                        agent_cleanup_items[c.id] = {
                            "kind": "pppoe",
                            "router_id": c.router.id,
                            "customer_id": c.id,
                            "username": c.pppoe_username,
                        }
                    if _cleanup_router_unreachable(c.router, now):
                        offline_skipped.append(c.id)
                        continue
                    router_key = f"{c.router.ip_address}:{c.router.port}"
                    if not should_schedule_router_cleanup(c.id, router_key):
                        continue
                    if router_key not in router_pppoe_map:
                        router_pppoe_map[router_key] = {
                            "router": {
                                "id": c.router.id,
                                "ip": c.router.ip_address, "username": c.router.username,
                                "password": c.router.password, "port": c.router.port, "name": c.router.name,
                                **_expired_redirect_router_fields(c.router),
                            },
                            "customers": []
                        }
                    router_pppoe_map[router_key]["customers"].append({
                        "id": c.id, "name": c.name, "pppoe_username": c.pppoe_username,
                        "expiry": c.expiry, "router_id": c.router_id,
                        "pppoe_password": c.pppoe_password,
                        "paused": c.paused_at is not None,
                        "pppoe_caller_id": desired_caller_id(c),
                    })
                    continue

                if not c.mac_address:
                    continue
                if c.router and getattr(c.router, 'auth_method', None) == 'RADIUS':
                    c.status = CustomerStatus.INACTIVE
                    directly_deactivated_ids.add(c.id)
                    continue
                if c.router and _router_long_offline(c.router, now):
                    long_offline_quarantined.append(c.id)
                    continue
                if (c.router and getattr(c.router, "expiry_reaper_enabled", False)
                        and c.expiry and now - effective_expiry(c) < EXPIRY_REAPER_GRACE
                        and _reaper_sees_customer(c.router)):
                    reaper_deferred.append(c.id)
                    continue
                if c.router and _router_agent_alive(c.router, now):
                    agent_cleanup_items[c.id] = {
                        "kind": "hotspot",
                        "router_id": c.router.id,
                        "customer_id": c.id,
                        "mac_address": c.mac_address,
                        "username": normalize_mac_address(c.mac_address).replace(":", ""),
                        "lb_enabled": bool(getattr(c.router, "lb_enabled", False)),
                    }
                if c.router and _cleanup_router_unreachable(c.router, now):
                    offline_skipped.append(c.id)
                    continue
                customer_data = {
                    "id": c.id, "name": c.name, "mac_address": c.mac_address,
                    "expiry": c.expiry, "router_id": c.router_id
                }
                if c.router:
                    router_key = f"{c.router.ip_address}:{c.router.port}"
                    if not should_schedule_router_cleanup(c.id, router_key):
                        continue
                    if router_key not in router_customers_map:
                        router_customers_map[router_key] = {
                            "router": {
                                "id": c.router.id,
                                "ip": c.router.ip_address, "username": c.router.username,
                                "password": c.router.password, "port": c.router.port, "name": c.router.name,
                                # so cleanup also drops the customer's LB_PAID entry
                                "lb_enabled": bool(getattr(c.router, "lb_enabled", False)),
                            },
                            "customers": []
                        }
                    router_customers_map[router_key]["customers"].append(customer_data)
                elif c.router_id:
                    logger.warning(f"[CRON] Customer {c.id} has router_id={c.router_id} but router doesn't exist (deleted?)")
                    no_router_customers.append(customer_data)
                else:
                    no_router_customers.append(customer_data)

            if no_router_customers:
                logger.warning(f"[CRON] Skipping {len(no_router_customers)} customer(s) with no router assigned: {[c['id'] for c in no_router_customers]}")

            if offline_skipped:
                logger.warning(
                    "[CRON] Skipping %d customer(s) on routers cleanup could not reach "
                    "in the last %s: %s",
                    len(offline_skipped), ROUTER_OFFLINE_CLEANUP_SKIP_PERIOD, offline_skipped[:50],
                )

            if long_offline_quarantined:
                logger.warning(
                    "[CRON] Quarantined %d expired customer(s) on routers offline for at least %s; "
                    "rows remain ACTIVE and automatically re-enter cleanup after the router reports online: %s",
                    len(long_offline_quarantined),
                    ROUTER_LONG_OFFLINE_CLEANUP_QUARANTINE,
                    long_offline_quarantined[:50],
                )

            if reaper_deferred:
                logger.info(
                    "[CRON] Left %d customer(s) to their router's expiry reaper for up to %s: %s",
                    len(reaper_deferred), EXPIRY_REAPER_GRACE, reaper_deferred[:50],
                )

            if batch_deferred:
                logger.warning(
                    "[CRON] Deferred router cleanup for %d expired customer(s) due to batch limits "
                    "(max_per_run=%d, max_per_router=%d); DB rows remain ACTIVE until router cleanup succeeds: %s",
                    len(batch_deferred),
                    EXPIRED_ROUTER_CLEANUP_MAX_CUSTOMERS_PER_RUN,
                    EXPIRED_ROUTER_CLEANUP_MAX_CUSTOMERS_PER_ROUTER,
                    batch_deferred[:50],
                )

            pppoe_count = sum(len(rd["customers"]) for rd in router_pppoe_map.values())
            hotspot_count = sum(len(rd["customers"]) for rd in router_customers_map.values())
            logger.info(f"[CRON] Grouped: {hotspot_count} hotspot across {len(router_customers_map)} router(s), "
                        f"{pppoe_count} PPPoE across {len(router_pppoe_map)} router(s)")

            # Do not keep a DB connection checked out while RouterOS cleanup
            # runs in worker threads.
            await db.commit()

            # --- Hotspot cleanup (concurrent per-router) ---
            mikrotik_results = {"removed": [], "failed": [], "routers_connected": 0}
            offline_router_ids: set[int] = set()
            connected_router_ids: set[int] = set()
            if router_customers_map:
                async def _hotspot_task(rk, rd):
                    return await _run_expiry_router_cleanup(
                        rk, _cleanup_single_router_hotspot_sync, rd["router"], rd["customers"],
                    )

                hotspot_items = list(router_customers_map.items())
                hotspot_outcomes = await asyncio.gather(
                    *[_hotspot_task(rk, rd) for rk, rd in hotspot_items],
                    return_exceptions=True,
                )
                for (_rk, rd), outcome in zip(hotspot_items, hotspot_outcomes):
                    if isinstance(outcome, Exception):
                        logger.error("[CRON] Hotspot cleanup task error: %s", outcome)
                        continue
                    mikrotik_results["removed"].extend(outcome["removed"])
                    mikrotik_results["failed"].extend(outcome["failed"])
                    if outcome["connected"]:
                        mikrotik_results["routers_connected"] += 1
                        if rd["router"].get("id"):
                            connected_router_ids.add(rd["router"]["id"])
                    elif rd["router"].get("id"):
                        offline_router_ids.add(rd["router"]["id"])

            # --- PPPoE cleanup (concurrent per-router) ---
            pppoe_results = {"removed": [], "failed": [], "routers_connected": 0}
            if router_pppoe_map:
                async def _pppoe_task(rk, rd):
                    return await _run_expiry_router_cleanup(
                        rk, _cleanup_single_router_pppoe_sync, rd["router"], rd["customers"],
                    )

                pppoe_items = list(router_pppoe_map.items())
                pppoe_outcomes = await asyncio.gather(
                    *[_pppoe_task(rk, rd) for rk, rd in pppoe_items],
                    return_exceptions=True,
                )
                await _persist_redirect_configs(
                    (rd["router"], outcome) for (_rk, rd), outcome in zip(pppoe_items, pppoe_outcomes)
                )
                for (_rk, rd), outcome in zip(pppoe_items, pppoe_outcomes):
                    if isinstance(outcome, Exception):
                        logger.error("[CRON] PPPoE cleanup task error: %s", outcome)
                        continue
                    pppoe_results["removed"].extend(outcome["removed"])
                    pppoe_results["failed"].extend(outcome["failed"])
                    if outcome["connected"]:
                        pppoe_results["routers_connected"] += 1
                        if rd["router"].get("id"):
                            connected_router_ids.add(rd["router"]["id"])
                    elif rd["router"].get("id"):
                        offline_router_ids.add(rd["router"]["id"])

            _record_cleanup_reachability(
                offline_router_ids, connected_router_ids, datetime.utcnow()
            )
            if offline_router_ids:
                logger.warning(
                    "[CRON] %d router(s) unreachable this run; skipping their expired "
                    "customers for %s so reachable routers are not starved: %s",
                    len(offline_router_ids),
                    ROUTER_OFFLINE_CLEANUP_SKIP_PERIOD,
                    sorted(offline_router_ids),
                )

            all_successful_ids = set(
                [r["id"] for r in mikrotik_results["removed"]] +
                [r["id"] for r in pppoe_results["removed"]]
            )
            pppoe_successful_ids = {
                r["id"] for r in pppoe_results["removed"]
            }
            pppoe_walled_ids = {
                r["id"] for r in pppoe_results["removed"]
                if (r.get("details") or {}).get("walled")
            }
            all_failed_ids = set(
                [r["id"] for r in mikrotik_results["failed"]] +
                [r["id"] for r in pppoe_results["failed"]]
            )

            # If direct cleanup could not reach/clean a router, leave the DB row
            # ACTIVE until the outbound agent verifies removal and acknowledges
            # it. Commands are generation-keyed, so a later renewal cancels an
            # old same-router removal instead of taking paid access away.
            agent_cleanup_ids = set(offline_skipped) | all_failed_ids
            if agent_cleanup_ids:
                from app.services.router_agent_commands import (
                    queue_hotspot_remove_command,
                    queue_pppoe_remove_command,
                )

                queued_agent_cleanups = 0
                for customer_id in sorted(agent_cleanup_ids):
                    item = agent_cleanup_items.get(customer_id)
                    if not item:
                        continue
                    try:
                        if item["kind"] == "pppoe":
                            command_id = await queue_pppoe_remove_command(
                                router_id=item["router_id"],
                                customer_id=item["customer_id"],
                                username=item["username"],
                            )
                        else:
                            command_id = await queue_hotspot_remove_command(
                                router_id=item["router_id"],
                                customer_id=item["customer_id"],
                                mac_address=item["mac_address"],
                                username=item["username"],
                                lb_enabled=item["lb_enabled"],
                            )
                        if command_id is not None:
                            queued_agent_cleanups += 1
                    except Exception as agent_cleanup_exc:
                        logger.warning(
                            "[CRON] Could not queue router-agent cleanup for customer %s: %s",
                            customer_id,
                            agent_cleanup_exc,
                        )
                if queued_agent_cleanups:
                    logger.warning(
                        "[CRON] Queued %d verified router-agent cleanup command(s)",
                        queued_agent_cleanups,
                    )

            now_after_cleanup = datetime.utcnow()
            post_cleanup_deactivated_count = 0
            skipped_repaid_count = 0
            hotspot_renewal_repairs: list[tuple[int, int, dict]] = []
            pppoe_renewal_repairs: list[dict] = []
            newly_deactivated_ids = set(directly_deactivated_ids)
            for router_id in offline_router_ids:
                try:
                    await record_router_availability(
                        db,
                        router_id,
                        False,
                        "expired_cleanup",
                        checked_at=now_after_cleanup,
                    )
                except Exception as availability_err:
                    logger.warning(
                        "[CRON] Failed to record router %s offline after cleanup failure: %s",
                        router_id,
                        availability_err,
                    )
            for customer in expired_customers:
                if customer.id in all_successful_ids:
                    await db.refresh(customer)
                    if customer.expiry and effective_expiry(customer) > now_after_cleanup:
                        logger.warning(
                            "[CRON] Customer %s received new payment during cleanup "
                            "(expiry=%s > now=%s), skipping deactivation",
                            customer.id, customer.expiry, now_after_cleanup,
                        )
                        if (
                            customer.id in pppoe_walled_ids
                            and customer.router
                            and customer.pppoe_username
                        ):
                            # Walled while the payment landed: put the plan
                            # profile back now instead of waiting for a sweep.
                            from app.services.pppoe_provisioning import build_pppoe_payload

                            pppoe_renewal_repairs.append(build_pppoe_payload(customer, customer.router))
                        if (
                            customer.id not in pppoe_successful_ids
                            and customer.router
                            and customer.plan
                            and customer.mac_address
                        ):
                            from app.services.hotspot_provisioning import build_hotspot_payload

                            hotspot_renewal_repairs.append(
                                (
                                    customer.id,
                                    customer.router.id,
                                    build_hotspot_payload(
                                        customer,
                                        customer.plan,
                                        customer.router,
                                        f"CID:{customer.id}|expiry-race-repair",
                                    ),
                                )
                            )
                        skipped_repaid_count += 1
                        continue
                    if customer.status != CustomerStatus.INACTIVE:
                        customer.status = CustomerStatus.INACTIVE
                        post_cleanup_deactivated_count += 1
                        if customer.id in pppoe_successful_ids:
                            db.add(ProvisioningLog(
                                customer_id=customer.id,
                                router_id=customer.router_id,
                                action="pppoe_deactivation",
                                status="success",
                                details=(
                                    "Expiry cleanup moved the secret to the walled expired profile "
                                    "(payment page) and kicked the session"
                                    if customer.id in pppoe_walled_ids
                                    else "Expiry cleanup confirmed session and secret absent"
                                ),
                            ))
                        else:
                            # Confirmed RouterOS removal only (all_successful_ids);
                            # quarantined/deferred/failed rows never reach here.
                            # Feeds the ops-health expiry removal-latency p95.
                            db.add(ProvisioningLog(
                                customer_id=customer.id,
                                router_id=customer.router_id,
                                mac_address=customer.mac_address,
                                action="hotspot_deactivation",
                                status="success",
                                details="Expiry cleanup removed hotspot access",
                            ))
                        newly_deactivated_ids.add(customer.id)
            await db.commit()

            # A payment can land after the last pre-cleanup DB recheck but
            # before RouterOS removal completes. The row correctly stays ACTIVE,
            # and this immediately restores the entitlement that was physically
            # removed. The durable agent command remains available if the tunnel
            # drops again during this repair.
            if hotspot_renewal_repairs:
                from app.services.hotspot_provisioning import provision_hotspot_customer

                repair_results = await asyncio.gather(
                    *[
                        provision_hotspot_customer(
                            customer_id=customer_id,
                            router_id=router_id,
                            hotspot_payload=payload,
                            action="expiry_race_repair",
                        )
                        for customer_id, router_id, payload in hotspot_renewal_repairs
                    ],
                    return_exceptions=True,
                )
                failed_repairs = sum(
                    1
                    for result in repair_results
                    if isinstance(result, Exception)
                    or not (isinstance(result, dict) and result.get("success"))
                )
                if failed_repairs:
                    logger.error(
                        "[CRON] Immediate hotspot renewal repair failed for %d/%d customer(s); "
                        "router-agent/direct retry remains queued",
                        failed_repairs,
                        len(hotspot_renewal_repairs),
                    )

            if pppoe_renewal_repairs:
                from app.services.pppoe_provisioning import call_pppoe_provision

                for payload in pppoe_renewal_repairs:
                    repaired = await call_pppoe_provision(payload)
                    if not (isinstance(repaired, dict) and repaired.get("success")):
                        logger.error(
                            "[CRON] Could not restore walled PPPoE user %s who renewed during "
                            "cleanup: %s", payload.get("pppoe_username"),
                            (repaired or {}).get("error"),
                        )

            # Expiry SMS is deliberately downstream of successful enforcement
            # and the INACTIVE commit. It uses its own short DB sessions and
            # dispatches provider I/O in background tasks.
            notify_ids = []
            stale_notify_count = 0
            for customer_id in sorted(newly_deactivated_ids):
                expiry = expiry_by_id.get(customer_id)
                if expiry is not None and (
                    now_after_cleanup - expiry
                ) > EXPIRY_NOTIFICATION_MAX_OVERDUE:
                    stale_notify_count += 1
                    continue
                notify_ids.append(customer_id)
            if stale_notify_count:
                logger.warning(
                    "[CRON] Suppressed expiry notification for %d customer(s) more than "
                    "%s overdue (enforcement still applied)",
                    stale_notify_count,
                    EXPIRY_NOTIFICATION_MAX_OVERDUE,
                )

            if notify_ids:
                try:
                    campaign_ids = await customer_expiry_notifications.queue_customer_expiry_notifications(
                        notify_ids,
                        session_factory=async_session,
                        now=now_after_cleanup,
                    )
                    customer_expiry_notifications.spawn_expiry_campaign_dispatch(campaign_ids)
                except Exception as notification_err:
                    logger.exception(
                        "[CRON] Customer expiry notification queue failed: %s",
                        notification_err,
                    )
            if skipped_repaid_count:
                logger.warning(
                    "[CRON] Skipped %d customer(s) that received new payments during cleanup",
                    skipped_repaid_count,
                )
            if post_cleanup_deactivated_count:
                logger.warning(
                    "[CRON] Marked %d additional expired customer(s) INACTIVE after router cleanup",
                    post_cleanup_deactivated_count,
                )

            if all_failed_ids:
                logger.warning(
                    "[CRON] %d customers kept ACTIVE for retry: %s",
                    len(all_failed_ids),
                    list(all_failed_ids)[:50],
                )

            duration = (datetime.utcnow() - start_time).total_seconds()
            removed_total = len(mikrotik_results["removed"]) + len(pppoe_results["removed"])
            failed_total = len(mikrotik_results["failed"]) + len(pppoe_results["failed"])
            logger.info(f"[CRON] Cleanup completed in {duration:.2f}s: {removed_total} removed "
                        f"(hotspot={len(mikrotik_results['removed'])}, pppoe={len(pppoe_results['removed'])}), "
                        f"{failed_total} failed")

    except Exception as e:
        from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError
        from app.db.database import db_pool_status

        logger.error(f"[CRON] Cleanup job failed: {e}")
        if isinstance(e, SQLAlchemyTimeoutError):
            logger.error("[CRON] DB pool status at cleanup failure: %s", db_pool_status())
    finally:
        cleanup_running = False


async def expiry_housekeeping_background():
    """Safety-net bypass scan and idle access-credential reaper.

    These used to run at the tail of cleanup_expired_users_background, and the
    fleet-wide safety-net scan (5-6 min per pass on 2026-09-25) held that job
    for its whole duration: no expired customer was removed for 5-6 minutes
    out of every ~10. On their own schedule they keep their cadence (the
    interval guards below) without delaying removals.
    """
    global housekeeping_running, _last_safety_net_cleanup_at, _last_access_credential_reaper_at
    global _last_deleted_customer_cleanup_at
    if housekeeping_running:
        return
    if _background_db_pool_is_busy("CRON-SAFETY-NET"):
        return
    housekeeping_running = True
    try:
        now = datetime.utcnow()
        try:
            if _interval_due(_last_safety_net_cleanup_at, now, SAFETY_NET_CLEANUP_MIN_INTERVAL):
                logger.info("[CRON] Running safety net bypass cleanup...")
                _last_safety_net_cleanup_at = now
                async with async_session() as db:
                    bypass_cleaned = await _cleanup_bypassing_for_all_routers(db)
                if bypass_cleaned > 0:
                    logger.warning(f"[CRON] Safety net removed {bypass_cleaned} orphaned IP bindings!")
        except Exception as bypass_err:
            logger.error(f"[CRON] Safety net cleanup failed: {bypass_err}")

        try:
            if _interval_due(_last_access_credential_reaper_at, now, ACCESS_CREDENTIAL_REAPER_MIN_INTERVAL):
                _last_access_credential_reaper_at = now
                async with async_session() as db:
                    released = await _reap_idle_access_credentials(db)
                if released:
                    logger.info(f"[CRON] Released {released} idle access credential(s)")
        except Exception as reap_err:
            logger.error(f"[CRON] Access credential reaper failed: {reap_err}")

        try:
            if _interval_due(_last_deleted_customer_cleanup_at, now, DELETED_CUSTOMER_CLEANUP_MIN_INTERVAL):
                _last_deleted_customer_cleanup_at = now
                from app.services.deleted_customer_cleanup import retry_pending_cleanups

                await retry_pending_cleanups(now)
        except Exception as deleted_err:
            logger.error(f"[CRON] Deleted-customer router cleanup retry failed: {deleted_err}")
    finally:
        housekeeping_running = False


# =============================================================================
# Idle access credential reaper
# =============================================================================

def _scan_router_idle_credentials_sync(
    router_info: dict,
    creds: list,
    idle_threshold_seconds: int,
) -> dict:
    """Inspect /ip/hotspot/host once per router and decide which credentials to release.

    A credential is released when its bound MAC is either:
      * absent from /ip/hotspot/host entirely, or
      * present with an idle-time exceeding ``idle_threshold_seconds``.

    Every credential that stays bound also gets its ``cred_<id>`` rate-limit
    queue created or re-targeted to the device's current IP. A bypassed
    binding skips the hotspot profile's rate-limit, so without this a device
    whose IP was unknown at login (or changed since) runs unlimited.

    Returns ``{"to_release": [{"id": int, "mac": str, "bytes_in": int, "bytes_out": int}, ...],
              "to_update": [{"id": int, "bytes_in": int, "bytes_out": int, "ip": str}, ...]}``.

    No DB writes happen here; the async caller applies the changes.
    """
    from app.services.access_credentials import (
        _queue_target_ips,
        ensure_credential_queue_sync,
        queue_name_for_credential,
    )

    out = {"to_release": [], "to_update": []}
    api = MikroTikAPI(
        router_info["ip"], router_info["username"],
        router_info["password"], router_info["port"],
        timeout=15, connect_timeout=5,
        lane=LANE_BACKGROUND,
    )
    if not api.connect():
        logger.warning(f"[REAPER] Could not connect to {router_info.get('name')}, skipping")
        return out

    try:
        hosts_resp = api.send_command("/ip/hotspot/host/print")
        if not hosts_resp.get("success"):
            logger.warning("[REAPER] Could not read hosts on %s; keeping credential bindings",
                           router_info.get("name"))
            return out
        hosts_by_mac = {}
        # Every address behind each MAC: a MAC-NAT repeater puts several
        # devices behind one bound MAC, and the queue must cover all of them.
        host_ips_by_mac: dict[str, list[str]] = defaultdict(list)
        if hosts_resp.get("success") and hosts_resp.get("data"):
            for h in hosts_resp["data"]:
                hm = h.get("mac-address", "")
                if hm:
                    hosts_by_mac[normalize_mac_address(hm)] = h
                    h_ip = h.get("address") or h.get("to-address")
                    if h_ip:
                        host_ips_by_mac[normalize_mac_address(hm)].append(h_ip)

        # Pull bindings + queues once so per-cred release is just a lookup + remove.
        bindings_resp = api.send_command("/ip/hotspot/ip-binding/print")
        if not bindings_resp.get("success"):
            logger.warning("[REAPER] Could not read bindings on %s; keeping credential bindings",
                           router_info.get("name"))
            return out
        bindings_by_credential: dict[tuple[int, str], list[str]] = defaultdict(list)
        if bindings_resp.get("success") and bindings_resp.get("data"):
            for b in bindings_resp["data"]:
                bm = b.get("mac-address", "")
                bid = b.get(".id")
                match = re.search(r"ACCESS_CRED\|cred:(\d+)", b.get("comment", ""))
                if bm and bid and match:
                    bindings_by_credential[(int(match.group(1)),
                                            normalize_mac_address(bm))].append(bid)

        queues_resp = api.send_command("/queue/simple/print")
        queues_read = bool(queues_resp.get("success"))
        queues_by_name: dict[str, dict] = {}
        if queues_resp.get("success") and queues_resp.get("data"):
            for q in queues_resp["data"]:
                qn = q.get("name", "")
                if qn and q.get(".id"):
                    queues_by_name[qn] = q
        limited_ips: list[str] = []

        now_utc = datetime.utcnow()

        pending_releases = []
        retained: set[int] = set()
        for cred in creds:
            macs = cred.get("bound_macs") or [cred.get("bound_mac_address")]
            live_ips: list[str] = []
            for mac in filter(None, macs):
                wanted = normalize_mac_address(mac)
                host = hosts_by_mac.get(wanted)
                should_release = False
                if not host:
                    # After a successful login the kick removes the host entry so
                    # MikroTik can re-evaluate the device as bypassed. There is a
                    # brief window (a few seconds) where the host entry is gone
                    # but the device is still active. Treat any credential bound
                    # within the last 2 minutes as "recently connected" and skip
                    # the absent-host release to avoid kicking live users.
                    bound_at_str = cred.get("bound_at")
                    recently_bound = False
                    if bound_at_str:
                        try:
                            from datetime import timezone
                            bound_at = datetime.fromisoformat(bound_at_str)
                            # Handle both timezone-aware and naive datetimes
                            if bound_at.tzinfo is not None:
                                age_seconds = (now_utc.replace(tzinfo=timezone.utc) - bound_at).total_seconds()
                            else:
                                age_seconds = (now_utc - bound_at).total_seconds()
                            recently_bound = age_seconds < 120
                        except (ValueError, TypeError):
                            pass
                    if not recently_bound:
                        should_release = True
                else:
                    idle_str = host.get("idle-time", "")
                    idle_seconds = _parse_mikrotik_duration(idle_str)
                    if idle_seconds >= idle_threshold_seconds:
                        should_release = True

                if should_release:
                    remove_failed = False
                    for binding_id in bindings_by_credential.get((cred["id"], wanted), []):
                        result = api.send_command("/ip/hotspot/ip-binding/remove",
                                                  {"numbers": binding_id})
                        if not result.get("success"):
                            remove_failed = True
                    if remove_failed:
                        logger.warning("[REAPER] Credential %s binding removal failed; keeping bound MAC",
                                       cred["id"])
                        retained.add(cred["id"])
                        continue
                    if host and str(host.get("bypassed", "false")).lower() == "true":
                        host_id = host.get(".id")
                        if host_id:
                            api.send_command("/ip/hotspot/host/remove", {"numbers": host_id})
                    pending_releases.append({
                        "id": cred["id"],
                        "mac": mac,
                        "normalized_mac": wanted,
                        "bytes_in": int(host.get("bytes-in", 0) or 0) if host else 0,
                        "bytes_out": int(host.get("bytes-out", 0) or 0) if host else 0,
                        "ip": (host.get("address") or host.get("to-address")) if host else None,
                    })
                else:
                    retained.add(cred["id"])
                    if not host:
                        continue
                    host_ip = host.get("address") or host.get("to-address")
                    out["to_update"].append({
                        "id": cred["id"],
                        "bytes_in": int(host.get("bytes-in", 0) or 0),
                        "bytes_out": int(host.get("bytes-out", 0) or 0),
                        "ip": host_ip,
                    })
                    live_ips.extend(host_ips_by_mac.get(wanted) or ([host_ip] if host_ip else []))
            if queues_read and live_ips and "rate_limit" in cred:
                cred_ips = _queue_target_ips(live_ips)
                queue_name = queue_name_for_credential(cred["id"])
                outcome = ensure_credential_queue_sync(
                    api, cred_id=cred["id"], username=cred.get("username") or "",
                    rate_limit=cred.get("rate_limit"), client_ip=cred_ips,
                    existing_queue=queues_by_name.get(queue_name),
                )
                if outcome in ("created", "updated", "removed"):
                    logger.warning("[REAPER] %s: %s queue %s (%s -> %s)",
                                   router_info.get("name"), outcome, queue_name,
                                   ",".join(cred_ips), cred.get("rate_limit"))
                if outcome in ("created", "updated", "unchanged") and cred.get("rate_limit"):
                    limited_ips.extend(cred_ips)
        if limited_ips:
            _ensure_credential_queue_fasttrack_bypass(api, router_info.get("name"), limited_ips)
        if pending_releases:
            verified_bindings = api.send_command("/ip/hotspot/ip-binding/print")
            verified_hosts = api.send_command("/ip/hotspot/host/print")
            if not verified_bindings.get("success") or not verified_hosts.get("success"):
                logger.warning("[REAPER] Could not verify credential release on %s; keeping bound MACs",
                               router_info.get("name"))
                return out
            remaining = {
                (int(match.group(1)), normalize_mac_address(b.get("mac-address")))
                for b in verified_bindings.get("data") or []
                if b.get("mac-address")
                if (match := re.search(r"ACCESS_CRED\|cred:(\d+)", b.get("comment", "")))
            }
            bypassed_macs = {
                normalize_mac_address(h.get("mac-address"))
                for h in verified_hosts.get("data") or []
                if h.get("mac-address")
                and str(h.get("bypassed", "false")).lower() == "true"
            }
            retained.update(entry["id"] for entry in pending_releases
                            if (entry["id"], entry["normalized_mac"]) in remaining
                            or entry["normalized_mac"] in bypassed_macs)
            removed_queues = set()
            for entry in pending_releases:
                key = (entry["id"], entry["normalized_mac"])
                if key in remaining or entry["normalized_mac"] in bypassed_macs:
                    logger.warning("[REAPER] Credential %s still bypassed; keeping bound MAC",
                                   entry["id"])
                    continue
                queue_id = (queues_by_name.get(queue_name_for_credential(entry["id"])) or {}).get(".id")
                if queue_id and entry["id"] not in retained and queue_id not in removed_queues:
                    api.send_command("/queue/simple/remove", {"numbers": queue_id})
                    removed_queues.add(queue_id)
                entry.pop("normalized_mac")
                out["to_release"].append(entry)
        return out
    finally:
        api.disconnect()


def _ensure_credential_queue_fasttrack_bypass(api, router_name, ips: list) -> None:
    """Keep credential-queue IPs out of FastTrack, like customer queue IPs.

    FastTracked connections skip simple queues entirely. Reads only our own
    address list and calls the shared helper (which rewrites the two accept
    rules) only when an IP is actually missing, so a steady state costs one
    filtered print per pass.
    """
    listed = api.send_command_optimized(
        "/ip/firewall/address-list/print",
        proplist=["address"],
        query=f"?list={QUEUE_FASTTRACK_BYPASS_LIST}",
    )
    if not listed.get("success"):
        return
    present = {str(e.get("address", "")).split("/")[0] for e in listed.get("data") or []}
    if set(ips) <= present:
        return
    result = api.ensure_queue_fasttrack_bypass(ips)
    if result.get("error"):
        logger.warning("[REAPER] FastTrack bypass for credential queues failed on %s: %s",
                       router_name, result.get("error"))


def _parse_mikrotik_duration(s: str) -> int:
    """Parse MikroTik durations like '1h22m13s', '45s', '2d3h' into total seconds."""
    if not s:
        return 0
    import re
    total = 0
    for value, unit in re.findall(r"(\d+)([wdhms])", s):
        v = int(value)
        if unit == "w":
            total += v * 7 * 86400
        elif unit == "d":
            total += v * 86400
        elif unit == "h":
            total += v * 3600
        elif unit == "m":
            total += v * 60
        elif unit == "s":
            total += v
    return total


async def _reap_idle_access_credentials(db: AsyncSession) -> int:
    """Free credentials whose bound MAC is gone or idle, and refresh usage stats."""
    from app.db.models import AccessCredential, AccessCredStatus, Router as RouterModel
    from app.config import settings as _settings
    from app.services.access_credentials import bound_credential_macs, set_bound_credential_macs

    threshold_minutes = max(1, int(getattr(_settings, "ACCESS_CRED_IDLE_RELEASE_MINUTES", 15)))
    threshold_seconds = threshold_minutes * 60

    stmt = (
        select(AccessCredential)
        .options(selectinload(AccessCredential.router))
        .where(
            AccessCredential.bound_mac_address.isnot(None),
            AccessCredential.status == AccessCredStatus.ACTIVE,
        )
    )
    result = await db.execute(stmt)
    creds = list(result.scalars().all())
    if not creds:
        return 0

    by_router: dict[int, dict] = {}
    now = datetime.utcnow()
    skipped_offline = 0
    for c in creds:
        if not c.router:
            continue
        # RADIUS routers manage sessions externally; we just trust DB state.
        am = getattr(c.router, "auth_method", None)
        if am is not None and getattr(am, "value", None) == "RADIUS":
            continue
        if _router_recently_offline(c.router, now):
            skipped_offline += 1
            continue
        rid = c.router.id
        if rid not in by_router:
            by_router[rid] = {
                "router_info": {
                    "ip": c.router.ip_address,
                    "username": c.router.username,
                    "password": c.router.password,
                    "port": c.router.port,
                    "name": c.router.name,
                },
                "creds": [],
            }
        by_router[rid]["creds"].append({
            "id": c.id,
            "bound_mac_address": c.bound_mac_address,
            "bound_macs": bound_credential_macs(c),
            "bound_at": c.bound_at.isoformat() if c.bound_at else None,
            "username": c.username,
            "rate_limit": c.rate_limit,
        })

    if not by_router:
        if skipped_offline:
            logger.info("[REAPER] Skipping %d credential(s) on recently-offline routers", skipped_offline)
        return 0
    if skipped_offline:
        logger.info("[REAPER] Skipping %d credential(s) on recently-offline routers", skipped_offline)

    await db.commit()

    async def _scan(rid: int, bundle: dict):
        async with router_locks.acquire(f"{bundle['router_info']['ip']}:{bundle['router_info']['port']}", holder="idle access-code reaper"):
            return rid, await asyncio.to_thread(
                _scan_router_idle_credentials_sync,
                bundle["router_info"],
                bundle["creds"],
                threshold_seconds,
            )

    outcomes = await asyncio.gather(
        *[_scan(rid, bundle) for rid, bundle in by_router.items()],
        return_exceptions=True,
    )

    cred_by_id = {c.id: c for c in creds}
    saved_bound_times = {c.id: c.bound_at for c in creds}
    released_count = 0
    now = datetime.utcnow()

    for outcome in outcomes:
        if isinstance(outcome, Exception):
            logger.error(f"[REAPER] Router scan failed: {outcome}")
            continue
        _rid, scan = outcome
        for entry in scan.get("to_release", []):
            # A login may have rebound this credential while RouterOS was
            # being checked. Refresh before clearing the bound MAC.
            cred = await db.get(AccessCredential, entry["id"], populate_existing=True)
            if not cred:
                continue
            mac = normalize_mac_address(entry["mac"])
            current = bound_credential_macs(cred)
            if (cred.status != AccessCredStatus.ACTIVE or mac not in current
                    or cred.bound_at != saved_bound_times[cred.id]):
                continue
            if entry.get("bytes_in"):
                cred.total_bytes_in = (cred.total_bytes_in or 0) + entry["bytes_in"]
            if entry.get("bytes_out"):
                cred.total_bytes_out = (cred.total_bytes_out or 0) + entry["bytes_out"]
            if entry.get("ip"):
                cred.last_seen_ip = entry["ip"]
            cred.last_seen_at = now
            set_bound_credential_macs(cred, [other for other in current if other != mac])
            await db.flush()
            released_count += 1

        for entry in scan.get("to_update", []):
            cred = cred_by_id.get(entry["id"])
            if not cred:
                continue
            cred.last_seen_at = now
            if entry.get("ip"):
                cred.last_seen_ip = entry["ip"]
            # Note: we don't accumulate bytes here because MikroTik counters
            # are session-cumulative; we only record final totals on release.

    await db.commit()
    return released_count


# =============================================================================
# QUEUE SYNC (background job, rotating bounded router batch)
# =============================================================================

SYNC_MAX_QUEUE_CONFLICT_FIXES_PER_RUN = 50


def _queue_sync_customer_item(c, fup_period) -> dict:
    """One customer's entry for queue sync: the speed their queue must enforce."""
    plan_speed = c.plan.speed
    fup_action = (
        fup_period.fup_action_taken
        or fup_period.fup_action_snapshot
        or c.plan.fup_action
        if fup_period
        else None
    )
    if fup_action == FupAction.THROTTLE:
        # Plan format, like c.plan.speed above: every consumer converts it.
        plan_speed = hotspot_throttle_speed_for_plan(c.plan)
    return {
        "id": c.id,
        "mac_address": c.mac_address,
        "plan_speed": plan_speed,
        "fup_active": bool(fup_period),
        "fup_action": fup_action.value if fup_action else None,
        # MAC-login users carry EXP:<second>; the reconcile writes it from here
        # so the router expiry reaper can enforce users it (re)creates. The
        # tag carries the effective expiry so grace survives a router that
        # cannot reach the server.
        "expiry": effective_expiry(c),
    }


def _queue_sync_router_info(router) -> dict:
    return {
        "id": router.id,
        "ip": router.ip_address, "username": router.username,
        "password": router.password, "port": router.port, "name": router.name,
    }


async def repair_router_queues_now(router_id: int) -> dict:
    """Run queue sync (with hygiene) for ONE router, right now.

    Used by the real-time push pilot: when a report shows a shadowed, missing
    or orphan queue, the fix should not wait for the router's turn in the
    rotation (~2 h). DB is read in one short session and released before any
    RouterOS I/O; the router lock serialises this with the scheduled sync.
    """
    if _background_db_pool_is_busy("QUEUE-REPAIR"):
        return {"skipped": "db_busy"}
    now = datetime.utcnow()
    async with async_session() as db:
        router = await db.get(Router, router_id)
        if router is None or router.auth_method != RouterAuthMethod.DIRECT_API:
            await db.commit()
            return {"skipped": "not_direct_api"}
        customers = (
            await db.execute(
                select(Customer)
                .join(Plan, Customer.plan_id == Plan.id)
                .where(
                    Customer.router_id == router_id,
                    Customer.status == CustomerStatus.ACTIVE,
                    Customer.mac_address.isnot(None),
                    Customer.expiry > access_floor(now),
                    Plan.connection_type == ConnectionType.HOTSPOT,
                )
                .options(selectinload(Customer.plan))
            )
        ).scalars().all()
        customers = [c for c in customers if has_access_time(c, now)]
        fup_periods = {
            p.customer_id: p
            for p in (
                await db.execute(
                    select(CustomerUsagePeriod).where(
                        CustomerUsagePeriod.customer_id.in_([c.id for c in customers] or [0]),
                        CustomerUsagePeriod.closed_at.is_(None),
                        CustomerUsagePeriod.fup_triggered_at.isnot(None),
                        CustomerUsagePeriod.fup_reverted_at.is_(None),
                    )
                )
            ).scalars().all()
        }
        items = [
            _queue_sync_customer_item(c, fup_periods.get(c.id))
            for c in customers
            if c.plan
        ]
        router_info = _queue_sync_router_info(router)
        await db.commit()

    router_key = f"{router_info['ip']}:{router_info['port']}"
    async with router_locks.acquire_router_only(router_key, holder="queue repair"):
        result = await asyncio.to_thread(
            _sync_single_router_queues_sync, router_info, items, True,
        )
    return result.get("details") or {}


def _build_ip_owner_map(
    dhcp_leases: list,
    arp_entries: list,
    hotspot_hosts: list,
    hotspot_active: list,
) -> dict:
    """IP -> normalized MAC of the device on that IP right now.

    Later sources override earlier ones: a lease can outlive the device that
    held it, while hotspot host / active entries are what the router is
    forwarding for at this moment.
    """
    ip_owner = {}

    def _put(ip, mac):
        if ip and mac:
            ip_owner[str(ip).strip()] = normalize_mac_address(mac)

    for lease in dhcp_leases:
        if str(lease.get("status", "bound")).lower() == "bound":
            _put(lease.get("address"), lease.get("mac-address"))
    for entry in arp_entries:
        if str(entry.get("complete", "true")).lower() != "false":
            _put(entry.get("address"), entry.get("mac-address"))
    for host in hotspot_hosts:
        _put(host.get("address"), host.get("mac-address"))
        _put(host.get("to-address"), host.get("mac-address"))
    for session in hotspot_active:
        _put(session.get("address"), session.get("mac-address"))
    return ip_owner


def _resolve_queue_ip_conflicts(
    api,
    router_name: str,
    existing_queues: list,
    customers_data: list,
    dhcp_leases: list,
    arp_entries: list,
    hotspot_hosts: list,
    hotspot_active: list,
) -> int:
    """Stop stale per-customer queues from swallowing another device's traffic.

    See ``find_conflicting_customer_queues``. A conflicting queue whose MAC is
    an active customer on this router is disabled — queue sync re-targets and
    re-enables it when that device next appears. Anything else (expired,
    deleted, never-paid MAC) is removed. Runs after the per-customer pass so
    queues it just re-targeted are judged on their new IP.
    """
    ip_owner = _build_ip_owner_map(dhcp_leases, arp_entries, hotspot_hosts, hotspot_active)
    conflicts = find_conflicting_customer_queues(existing_queues, ip_owner)
    if not conflicts:
        return 0

    active_macs = {
        normalize_mac_address(c["mac_address"])
        for c in customers_data
        if c.get("mac_address")
    }
    fixed = 0
    for conflict in conflicts[:SYNC_MAX_QUEUE_CONFLICT_FIXES_PER_RUN]:
        queue = conflict["queue"]
        queue_id = queue.get(".id")
        if not queue_id:
            continue
        time.sleep(SYNC_DELAY_BETWEEN_CUSTOMERS)
        if conflict["queue_mac"] in active_macs:
            action = "disabled"
            result = api.send_command("/queue/simple/set", {"numbers": queue_id, "disabled": "yes"})
        else:
            action = "removed"
            result = api.send_command("/queue/simple/remove", {"numbers": queue_id})
        if result.get("error"):
            logger.warning(
                "[SYNC] %s: failed to fix queue %s shadowing %s on %s: %s",
                router_name, queue.get("name"), conflict["holder_mac"], conflict["ip"], result["error"],
            )
            continue
        fixed += 1
        logger.warning(
            "[SYNC] %s: %s queue %s — its target %s now belongs to %s",
            router_name, action, queue.get("name"), conflict["ip"], conflict["holder_mac"],
        )
    if len(conflicts) > SYNC_MAX_QUEUE_CONFLICT_FIXES_PER_RUN:
        logger.info(
            "[SYNC] %s: %d more shadowing queue(s) left for the next run",
            router_name, len(conflicts) - SYNC_MAX_QUEUE_CONFLICT_FIXES_PER_RUN,
        )
    return fixed


def _sweep_orphan_customer_queues(
    api,
    router_name: str,
    existing_queues: list,
    customers_data: list,
) -> set:
    """Remove ``plan_<MAC>`` queues that belong to nobody entitled to them.

    A queue grants nothing — access comes from the ip-binding — so a queue whose
    MAC is neither an active customer on this router nor holding any binding is
    dead weight. It is not harmless, though: it keeps its old target IP, and the
    moment DHCP hands that IP to a new customer it sits above their queue and
    takes their traffic. Measured 2026-09-24: Bitwave Wangige carried 60 such
    queues (customers expired in March, some never in the DB) against 11 live
    customers, and every zero-usage customer there was shadowed by one.

    The binding check is the safety net for a paying device the DB places on
    another router: it keeps its binding here, so its queue is left alone. If the
    binding list cannot be read, nothing is removed.

    Returns the ``.id`` of every queue removed.
    """
    bindings_result = api.get_ip_bindings_minimal()
    if bindings_result.get("error") or not bindings_result.get("success", True):
        logger.warning(
            "[SYNC] %s: skipping orphan-queue sweep, could not read ip-bindings: %s",
            router_name, bindings_result.get("error"),
        )
        return set()
    bound_macs = {
        normalize_mac_address(b["mac-address"])
        for b in bindings_result.get("data") or []
        if b.get("mac-address")
    }
    active_macs = {
        normalize_mac_address(c["mac_address"])
        for c in customers_data
        if c.get("mac_address")
    }
    orphans = [
        q for q in existing_queues
        if q.get(".id")
        and (mac := customer_queue_mac(q))
        and mac not in active_macs
        and mac not in bound_macs
    ]
    removed = set()
    for queue in orphans[:SYNC_MAX_QUEUE_CONFLICT_FIXES_PER_RUN]:
        time.sleep(SYNC_DELAY_BETWEEN_CUSTOMERS)
        result = api.send_command("/queue/simple/remove", {"numbers": queue[".id"]})
        if result.get("error"):
            logger.warning(
                "[SYNC] %s: failed to remove orphan queue %s: %s",
                router_name, queue.get("name"), result["error"],
            )
            continue
        removed.add(queue[".id"])
    if removed:
        logger.warning(
            "[SYNC] %s: removed %d orphan queue(s) with no active customer and no binding%s",
            router_name, len(removed),
            f" ({len(orphans) - len(removed)} left for the next run)" if len(orphans) > len(removed) else "",
        )
    return removed


def _reconcile_mac_login_router_sync(router_info: dict, customers_data: list) -> dict:
    """MAC-login routers: the router owns the queues, so reconcile users instead.

    Makes sure every paid customer is a MAC-login user on the right profile,
    deletes MAC-login users with no paid customer behind them, and keeps the
    hotspot's login-by / FastTrack exemption in place. See
    app/services/hotspot_mac_login.py.
    """
    results = {"synced": 0, "errors": 0, "skipped": 0, "routers_connected": 0, "details": None}
    router_name = router_info["name"]
    api = MikroTikAPI(
        router_info["ip"], router_info["username"], router_info["password"], router_info["port"],
        timeout=30, connect_timeout=5, lane=LANE_BACKGROUND,
    )
    try:
        if not api.connect():
            results["errors"] = len(customers_data)
            results["details"] = {"router": router_name, "error": "Connection failed"}
            return results
        results["routers_connected"] = 1
        summary = reconcile_mac_login_router(api, customers_data)
        results["synced"] = summary.get("provisioned", 0) + summary.get("orphans_removed", 0)
        results["skipped"] = summary.get("already_ok", 0) + summary.get("blocked_skipped", 0)
        results["errors"] = len(summary.get("errors") or [])
        results["details"] = {
            "router": router_name,
            "mode": "mac_login",
            "provisioned": summary.get("provisioned", 0),
            "already_ok": summary.get("already_ok", 0),
            "orphans_removed": summary.get("orphans_removed", 0),
            "unstuck": summary.get("unstuck", 0),
            "exp_tagged": summary.get("exp_tagged", 0),
            "errors": (summary.get("errors") or [])[:10],
        }
        if summary.get("provisioned") or summary.get("orphans_removed") or summary.get("unstuck") or summary.get("errors"):
            logger.warning("[SYNC] MAC-login reconcile on %s: %s", router_name, results["details"])
        return results
    except Exception as exc:
        logger.error("[SYNC] MAC-login reconcile on %s failed: %s", router_name, exc)
        results["errors"] = len(customers_data)
        results["details"] = {"router": router_name, "error": str(exc)}
        return results
    finally:
        try:
            api.disconnect()
        except Exception:
            pass


def _sync_single_router_queues_sync(router_info: dict, customers_data: list, queue_hygiene: bool = False) -> dict:
    """
    Queue sync for ONE router.

    Isolated on purpose: this is designed to be invoked from `asyncio.to_thread`
    under `router_locks.acquire(router_key)`, so that a slow or broken router
    only delays its own task and never blocks sync for any other router in the
    fleet. Each invocation opens its own `MikroTikAPI` connection, does its
    work, and always disconnects in the `finally` block.

    Returns a dict with per-router counters plus an optional `details` entry
    describing what happened (consumed by the aggregator in
    `sync_active_user_queues`).
    """
    results = {
        "synced": 0,
        "errors": 0,
        "skipped": 0,
        "routers_connected": 0,
        "details": None,
    }
    if not customers_data:
        return results

    if mac_login_enabled(router_info.get("id")):
        return _reconcile_mac_login_router_sync(router_info, customers_data)

    router_name = router_info["name"]
    router_ip = router_info["ip"]
    logger.info(f"[SYNC] Connecting to {router_name} ({router_ip}) for {len(customers_data)} customers...")

    # Per-router operation budget. Was a global counter before the
    # parallel refactor; making it per-router means one large router
    # cannot starve the others, and any overflow just rolls over to the
    # next sync tick for that specific router.
    total_operations = 0

    api = None
    try:
        api = MikroTikAPI(router_info["ip"], router_info["username"], router_info["password"], router_info["port"], timeout=30, connect_timeout=5, lane=LANE_BACKGROUND)
        if not api.connect():
            logger.error(f"[SYNC] Failed to connect to {router_name} ({router_ip})")
            results["errors"] = len(customers_data)
            results["details"] = {"router": router_name, "error": "Connection failed"}
            return results

        results["routers_connected"] = 1
        logger.info(f"[SYNC] Connected to {router_name} successfully")

        logger.info(f"[SYNC] Fetching ARP table from {router_name} (optimized)...")
        arp_result = api.get_arp_minimal()
        if arp_result.get("error"):
            if arp_result.get("error") == "Not connected":
                logger.warning(f"[SYNC] Connection lost, reconnecting...")
                if api.connect():
                    arp_result = api.get_arp_minimal()
            if arp_result.get("error"):
                logger.error(f"[SYNC] Failed to fetch ARP table: {arp_result.get('error')}")
                arp_entries = []
            else:
                arp_entries = arp_result.get("data", [])
        else:
            arp_entries = arp_result.get("data", [])
        logger.info(f"[SYNC] Got {len(arp_entries)} ARP entries")
        time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

        logger.info(f"[SYNC] Fetching DHCP leases from {router_name} (optimized)...")
        dhcp_result = api.get_dhcp_leases_minimal()
        if dhcp_result.get("error"):
            if dhcp_result.get("error") == "Not connected":
                logger.warning(f"[SYNC] Connection lost, reconnecting...")
                if api.connect():
                    dhcp_result = api.get_dhcp_leases_minimal()
            if dhcp_result.get("error"):
                logger.error(f"[SYNC] Failed to fetch DHCP leases: {dhcp_result.get('error')}")
                dhcp_leases = []
            else:
                dhcp_leases = dhcp_result.get("data", [])
        else:
            dhcp_leases = dhcp_result.get("data", [])
        logger.info(f"[SYNC] Got {len(dhcp_leases)} DHCP leases")
        time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

        logger.info(f"[SYNC] Fetching hotspot hosts from {router_name} (optimized)...")
        hosts_result = api.get_hotspot_hosts_minimal()
        if hosts_result.get("error"):
            if hosts_result.get("error") == "Not connected":
                logger.warning(f"[SYNC] Connection lost, reconnecting...")
                if api.connect():
                    hosts_result = api.get_hotspot_hosts_minimal()
            if hosts_result.get("error"):
                logger.error(f"[SYNC] Failed to fetch hotspot hosts: {hosts_result.get('error')}")
                hotspot_hosts = []
            else:
                hotspot_hosts = hosts_result.get("data", [])
        else:
            hotspot_hosts = hosts_result.get("data", [])
        logger.info(f"[SYNC] Got {len(hotspot_hosts)} hotspot hosts")
        time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

        logger.info(f"[SYNC] Fetching hotspot active sessions from {router_name} (optimized)...")
        active_result = api.get_hotspot_active_minimal()
        if active_result.get("error"):
            if active_result.get("error") == "Not connected":
                logger.warning(f"[SYNC] Connection lost, reconnecting...")
                if api.connect():
                    active_result = api.get_hotspot_active_minimal()
            if active_result.get("error"):
                logger.error(f"[SYNC] Failed to fetch hotspot active sessions: {active_result.get('error')}")
                hotspot_active = []
            else:
                hotspot_active = active_result.get("data", [])
        else:
            hotspot_active = active_result.get("data", [])
        logger.info(f"[SYNC] Got {len(hotspot_active)} hotspot active sessions")
        time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

        logger.info(f"[SYNC] Fetching existing queues from {router_name} (optimized)...")
        queues_result = api.get_simple_queues_minimal()
        if queues_result.get("error"):
            if queues_result.get("error") == "Not connected":
                logger.warning(f"[SYNC] Connection lost, reconnecting...")
                if api.connect():
                    queues_result = api.get_simple_queues_minimal()
            if queues_result.get("error"):
                logger.error(f"[SYNC] Failed to fetch queues: {queues_result.get('error')}")
                existing_queues = []
            else:
                existing_queues = queues_result.get("data", [])
        else:
            existing_queues = queues_result.get("data", [])
        logger.info(f"[SYNC] Got {len(existing_queues)} existing queues")
        time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

        # Remove MikroTik's auto-generated hotspot parent simple queue(s).
        # MikroTik recreates a dynamic "hs-<hotspot-name>" simple queue
        # (target=bridge, max-limit=unlimited/unlimited) whenever the
        # hotspot service restarts. Because simple queues match top-down
        # and it targets the whole bridge, it shadows every per-user
        # plan_<username> queue - net effect: all hotspot users get
        # unlimited speed. Drop any such entry we just fetched and also
        # prune it from the router so subsequent matching works.
        hs_parent_queues = [
            q for q in existing_queues
            if is_hotspot_parent_queue_name(q.get("name", ""))
        ]
        if hs_parent_queues:
            logger.warning(
                "[SYNC] Found %d auto-generated hotspot parent queue(s) on %s: %s",
                len(hs_parent_queues), router_name,
                [q.get("name") for q in hs_parent_queues],
            )
            hs_cleanup = api.remove_hotspot_parent_queues()
            if hs_cleanup.get("removed"):
                logger.warning(
                    "[SYNC] Removed %d stale hotspot parent queue(s) on %s - "
                    "per-user plan queues will now enforce speed limits",
                    hs_cleanup["removed"], router_name,
                )
            existing_queues = [
                q for q in existing_queues
                if not is_hotspot_parent_queue_name(q.get("name", ""))
            ]
            time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

        mac_to_ip = {}
        for lease in dhcp_leases:
            mac = lease.get("mac-address", "")
            if mac and lease.get("address"):
                mac_to_ip[normalize_mac_address(mac)] = lease.get("address")
        for entry in arp_entries:
            mac = entry.get("mac-address", "")
            if mac and entry.get("address"):
                mac_to_ip[normalize_mac_address(mac)] = entry.get("address")
        for host in hotspot_hosts:
            mac = host.get("mac-address", "")
            host_ip = host.get("address") or host.get("to-address")
            if mac and host_ip:
                mac_to_ip[normalize_mac_address(mac)] = host_ip
        for session in hotspot_active:
            mac = session.get("mac-address", "")
            if mac and session.get("address"):
                mac_to_ip[normalize_mac_address(mac)] = session.get("address")

        connected_customer_ips = []
        for customer_item in customers_data:
            customer_mac = normalize_mac_address(customer_item["mac_address"])
            customer_ip = mac_to_ip.get(customer_mac)
            if customer_ip:
                connected_customer_ips.append(customer_ip)

        if connected_customer_ips:
            fasttrack_bypass_result = api.ensure_queue_fasttrack_bypass(connected_customer_ips)
            if fasttrack_bypass_result.get("error"):
                logger.warning(f"[SYNC] FastTrack bypass setup failed on {router_name}: {fasttrack_bypass_result.get('error')}")
            elif fasttrack_bypass_result.get("fasttrack_enabled"):
                logger.info(f"[SYNC] FastTrack bypass active on {router_name} (list={fasttrack_bypass_result.get('list_name')}, ips_added={fasttrack_bypass_result.get('ips_added', 0)})")

        queue_by_name = {str(q.get("name", "")).lower(): q for q in existing_queues if q.get("name")}
        queue_by_mac = {}
        for queue in existing_queues:
            queue_comment = str(queue.get("comment", ""))
            comment_upper = queue_comment.upper()
            if "MAC:" not in comment_upper:
                continue
            try:
                raw_mac = comment_upper.split("MAC:", 1)[1].split("|", 1)[0].strip().split(" ", 1)[0]
                if raw_mac:
                    queue_by_mac[normalize_mac_address(raw_mac)] = queue
            except Exception:
                continue
        logger.info(f"[SYNC] Built IP map with {len(mac_to_ip)} MAC->IP entries")

        synced = 0
        skipped_no_ip = 0
        skipped_already_ok = 0
        errors = 0
        created_queues = []
        updated_queues = []

        logger.info(f"[SYNC] Starting queue processing for {len(customers_data)} customers on {router_name}")

        for cust in customers_data:
            if total_operations >= SYNC_MAX_QUEUE_OPERATIONS_PER_RUN:
                logger.info(f"[SYNC] {router_name}: reached per-router max operations limit, will continue next run")
                break
            if not api.connected:
                logger.warning(f"[SYNC] Connection to {router_name} lost, attempting reconnect...")
                if not api.connect():
                    logger.error(f"[SYNC] Reconnect failed, aborting sync for {router_name}")
                    errors += len(customers_data) - (synced + skipped_no_ip + skipped_already_ok + errors)
                    break
                logger.info(f"[SYNC] Reconnected to {router_name}")
            try:
                if not cust.get("plan_speed"):
                    skipped_already_ok += 1
                    continue
                normalized_mac = normalize_mac_address(cust["mac_address"])
                username = normalized_mac.replace(":", "")
                queue_name = f"plan_{username}"
                rate_limit = api._parse_speed_to_mikrotik(cust["plan_speed"])
                client_ip = mac_to_ip.get(normalized_mac)
                if not client_ip:
                    skipped_no_ip += 1
                    continue
                existing_queue = queue_by_name.get(queue_name.lower())
                if not existing_queue:
                    existing_queue = queue_by_name.get(f"queue_{username}".lower())
                if not existing_queue:
                    existing_queue = queue_by_mac.get(normalized_mac)
                if existing_queue:
                    current_target = existing_queue.get("target", "")
                    current_limit = existing_queue.get("max-limit", "")
                    current_target_ip = current_target.split("/")[0].strip() if current_target else ""
                    queue_disabled = str(existing_queue.get("disabled", "false")).lower() == "true"
                    needs_update = (current_target_ip != client_ip or rate_limit != current_limit or queue_disabled)
                    if needs_update:
                        queue_id = existing_queue.get(".id")
                        if not queue_id:
                            logger.error(f"[SYNC] Queue {queue_name} has no .id, cannot update")
                            errors += 1
                            continue
                        time.sleep(SYNC_DELAY_BETWEEN_CUSTOMERS)
                        update_payload = {"numbers": queue_id, "target": f"{client_ip}/32", "max-limit": rate_limit}
                        if queue_disabled:
                            update_payload["disabled"] = "no"
                        update_result = api.send_command("/queue/simple/set", update_payload)
                        if update_result.get("error"):
                            logger.error(f"[SYNC] Failed to update queue {queue_name}: {update_result.get('error')}")
                            errors += 1
                        else:
                            logger.info(f"[SYNC] Updated queue {queue_name} -> {client_ip} ({rate_limit})")
                            # Keep the in-memory view current for the
                            # conflict pass below.
                            existing_queue["target"] = f"{client_ip}/32"
                            existing_queue["disabled"] = "false"
                            updated_queues.append({"name": queue_name, "ip": client_ip, "limit": rate_limit})
                            synced += 1
                            total_operations += 1
                    else:
                        skipped_already_ok += 1
                else:
                    time.sleep(SYNC_DELAY_BETWEEN_CUSTOMERS)
                    add_result = api.send_command("/queue/simple/add", {
                        "name": queue_name, "target": f"{client_ip}/32",
                        "max-limit": rate_limit, "comment": f"MAC:{cust['mac_address']}|Plan rate limit"
                    })
                    if add_result.get("error"):
                        if "already have" in add_result.get("error", "").lower():
                            logger.warning(f"[SYNC] Queue {queue_name} already exists (created elsewhere), reconciling...")
                            reconcile_result = api.get_simple_queues_minimal()
                            duplicate_queue = None
                            if reconcile_result.get("success") and reconcile_result.get("data"):
                                for queue_item in reconcile_result["data"]:
                                    if str(queue_item.get("name", "")).lower() == queue_name.lower():
                                        duplicate_queue = queue_item
                                        break
                            if duplicate_queue and duplicate_queue.get(".id"):
                                time.sleep(SYNC_DELAY_BETWEEN_CUSTOMERS)
                                set_result = api.send_command("/queue/simple/set", {
                                    "numbers": duplicate_queue[".id"], "target": f"{client_ip}/32",
                                    "max-limit": rate_limit, "disabled": "no"
                                })
                                if set_result.get("error"):
                                    logger.error(f"[SYNC] Failed to reconcile existing queue {queue_name}: {set_result.get('error')}")
                                    errors += 1
                                else:
                                    logger.info(f"[SYNC] Reconciled existing queue {queue_name} -> {client_ip} ({rate_limit})")
                                    updated_queues.append({"name": queue_name, "ip": client_ip, "limit": rate_limit})
                                    synced += 1
                                    total_operations += 1
                            else:
                                skipped_already_ok += 1
                        else:
                            logger.error(f"[SYNC] Failed to create queue {queue_name}: {add_result.get('error')}")
                            errors += 1
                    else:
                        logger.info(f"[SYNC] CREATED queue {queue_name} -> {client_ip} ({rate_limit}) - BANDWIDTH NOW LIMITED")
                        created_queues.append({"name": queue_name, "ip": client_ip, "limit": rate_limit})
                        synced += 1
                        total_operations += 1
            except Exception as e:
                logger.error(f"[SYNC] Error syncing customer {cust['id']} ({cust['mac_address']}): {e}")
                errors += 1

        conflicts_fixed = 0
        # Orphan sweep + shadowing fix: real-time pilot routers only for now
        # (fleet rollout is tracked separately).
        if queue_hygiene and api.connected:
            orphans_removed = _sweep_orphan_customer_queues(
                api, router_name, existing_queues, customers_data,
            )
            conflicts_fixed = len(orphans_removed) + _resolve_queue_ip_conflicts(
                api, router_name,
                [q for q in existing_queues if q.get(".id") not in orphans_removed],
                customers_data, dhcp_leases, arp_entries, hotspot_hosts, hotspot_active,
            )

        logger.info(f"[SYNC] Router {router_name} Summary:")
        logger.info(f"[SYNC]    - Queues created: {len(created_queues)}")
        logger.info(f"[SYNC]    - Queues updated: {len(updated_queues)}")
        logger.info(f"[SYNC]    - Skipped (no IP): {skipped_no_ip}")
        logger.info(f"[SYNC]    - Skipped (already correct): {skipped_already_ok}")
        logger.info(f"[SYNC]    - Errors: {errors}")
        logger.info(f"[SYNC]    - Shadowing queues fixed: {conflicts_fixed}")
        if created_queues:
            logger.info(f"[SYNC] Created queues: {[q['name'] + '=' + q['limit'] for q in created_queues]}")
        if updated_queues:
            logger.info(f"[SYNC] Updated queues: {[q['name'] + '=' + q['limit'] for q in updated_queues]}")

        results["synced"] = synced
        results["errors"] = errors
        results["skipped"] = skipped_no_ip + skipped_already_ok
        results["details"] = {
            "router": router_name, "synced": synced, "errors": errors,
            "skipped_no_ip": skipped_no_ip, "skipped_already_ok": skipped_already_ok,
            "shadowing_queues_fixed": conflicts_fixed,
        }
    except Exception as e:
        logger.error(f"[SYNC] Error processing router {router_name}: {e}")
        results["errors"] = len(customers_data)
        results["details"] = {"router": router_name, "error": str(e)}
    finally:
        if api:
            try:
                api.disconnect()
                logger.info(f"[SYNC] Disconnected from {router_name}")
            except Exception as e:
                logger.warning(f"[SYNC] Error disconnecting from {router_name}: {e}")

    return results


def _sync_queues_mikrotik_sync(router_customers_map: dict) -> dict:
    """
    Sequential multi-router wrapper around :func:`_sync_single_router_queues_sync`.

    Kept for any direct callers that still invoke the sync function without
    going through :func:`sync_active_user_queues` (which runs routers in
    parallel via ``asyncio.gather``). Prefer the async path for background
    jobs — one slow router here will still block the others because this
    wrapper iterates sequentially.
    """
    results = {"synced": 0, "errors": 0, "skipped": 0, "routers_connected": 0, "details": []}
    if not router_customers_map:
        logger.info("[SYNC] No routers to process")
        return results

    for router_data in router_customers_map.values():
        if not router_data.get("customers"):
            continue
        per_router = _sync_single_router_queues_sync(router_data["router"], router_data["customers"])
        results["synced"] += per_router["synced"]
        results["errors"] += per_router["errors"]
        results["skipped"] += per_router["skipped"]
        results["routers_connected"] += per_router["routers_connected"]
        if per_router.get("details"):
            results["details"].append(per_router["details"])
        time.sleep(SYNC_DELAY_BETWEEN_COMMANDS)

    return results


async def sync_active_user_queues():
    global queue_sync_running, _queue_sync_router_cursor, _mac_login_reconcile_cursor
    if queue_sync_running:
        logger.warning("[SYNC] Previous queue sync still running, skipping this run")
        return
    queue_sync_running = True
    start_time = datetime.utcnow()
    logger.info("[SYNC] Starting queue sync job...")
    try:
        if _background_db_pool_is_busy("QUEUE-SYNC"):
            return

        pending_router_items = []
        async with async_session() as db:
            now = datetime.utcnow()
            stmt = (
                select(Customer)
                .join(Plan, Customer.plan_id == Plan.id)
                .join(Router, Customer.router_id == Router.id)
                .where(
                    Customer.status == CustomerStatus.ACTIVE,
                    Customer.mac_address.isnot(None),
                    Customer.expiry > access_floor(now),
                    Plan.connection_type == ConnectionType.HOTSPOT,
                    Router.auth_method == RouterAuthMethod.DIRECT_API,
                )
                .options(selectinload(Customer.plan), selectinload(Customer.router))
            )
            result = await db.execute(stmt)
            active_customers = [c for c in result.scalars().all() if has_access_time(c, now)]
            if not active_customers:
                logger.info("[SYNC] No active customers to sync")
                return
            logger.info(f"[SYNC] Found {len(active_customers)} active customers to check")

            customer_ids = [c.id for c in active_customers]
            fup_periods_by_customer_id = {}
            if customer_ids:
                fup_result = await db.execute(
                    select(CustomerUsagePeriod).where(
                        CustomerUsagePeriod.customer_id.in_(customer_ids),
                        CustomerUsagePeriod.closed_at.is_(None),
                        CustomerUsagePeriod.fup_triggered_at.isnot(None),
                        CustomerUsagePeriod.fup_reverted_at.is_(None),
                    )
                )
                fup_periods_by_customer_id = {
                    period.customer_id: period for period in fup_result.scalars().all()
                }

            router_customers_map = {}
            no_router_customers = 0
            skipped_offline_router_keys = set()
            for c in active_customers:
                if not c.plan or not c.mac_address:
                    continue
                if not c.router:
                    no_router_customers += 1
                    continue

                router_key = f"{c.router.ip_address}:{c.router.port}"
                if _router_recently_offline(c.router, now):
                    skipped_offline_router_keys.add(router_key)
                    continue

                customer_data = _queue_sync_customer_item(c, fup_periods_by_customer_id.get(c.id))
                if router_key not in router_customers_map:
                    router_customers_map[router_key] = {
                        "router": _queue_sync_router_info(c.router),
                        "customers": []
                    }
                router_customers_map[router_key]["customers"].append(customer_data)

            if no_router_customers:
                logger.warning(f"[SYNC] Skipping {no_router_customers} customer(s) with no router assigned")
            if skipped_offline_router_keys:
                logger.info(
                    "[SYNC] Skipping %d recently-offline router(s)",
                    len(skipped_offline_router_keys),
                )
            logger.info(f"[SYNC] Grouped customers across {len(router_customers_map)} direct API router(s)")

            all_router_items = [
                (rk, rd) for rk, rd in router_customers_map.items() if rd.get("customers")
            ]
            if not all_router_items:
                logger.info("[SYNC] No eligible direct API routers need queue sync this run")
                return

            start_index = _queue_sync_router_cursor % len(all_router_items)
            ordered_router_items = all_router_items[start_index:] + all_router_items[:start_index]
            pending_router_items = ordered_router_items[:QUEUE_SYNC_MAX_ROUTERS_PER_RUN]
            _queue_sync_router_cursor = (start_index + len(pending_router_items)) % len(all_router_items)
            # Pilot routers are repaired every run, not once per rotation.
            pending_keys = {rk for rk, _ in pending_router_items}
            pending_router_items += [
                (rk, rd) for rk, rd in all_router_items
                if rk not in pending_keys and is_pilot_router(rd["router"].get("id"))
            ]
            # MAC-login routers: a cheap reconcile on their own, faster
            # rotation (fleet-wide, "every run" would be every router).
            pending_keys = {rk for rk, _ in pending_router_items}
            mac_login_items = [
                (rk, rd) for rk, rd in all_router_items
                if rk not in pending_keys and mac_login_enabled(rd["router"].get("id"))
            ]
            if mac_login_items:
                per_run = max(1, int(getattr(settings, "HOTSPOT_MAC_LOGIN_RECONCILE_PER_RUN", 8) or 8))
                ml_start = _mac_login_reconcile_cursor % len(mac_login_items)
                picked = (mac_login_items[ml_start:] + mac_login_items[:ml_start])[:per_run]
                _mac_login_reconcile_cursor = (ml_start + len(picked)) % len(mac_login_items)
                pending_router_items += picked

            logger.info(
                "[SYNC] Processing %d/%d eligible router(s) this run (cursor=%d)",
                len(pending_router_items),
                len(all_router_items),
                start_index,
            )
            await db.commit()

        if _background_db_pool_is_busy("QUEUE-SYNC"):
            return

        # Fan out per-router sync concurrently. Each router gets its own
        # task running in a thread pool, so one slow or broken router only
        # delays its own task and never blocks the whole fleet. The shared
        # `router_locks` manager serializes concurrent work for the same
        # router and caps overall MikroTik connection load.
        async def _sync_router_task(rk, rd):
            try:
                async with router_locks.acquire(rk, holder="queue sync"):
                    # The fleet snapshot can wait behind another router job.
                    # Re-read entitlement while holding this router's lock, so
                    # a completed expiry cleanup cannot be undone by a stale
                    # MAC-login reconcile. Close the DB session before I/O.
                    ids = [item["id"] for item in rd["customers"]]
                    async with async_session() as fresh_db:
                        states = (await fresh_db.execute(
                            select(Customer.id, Customer.status, Customer.expiry,
                                   Customer.grace_period_minutes).where(Customer.id.in_(ids))
                        )).all()
                        await fresh_db.commit()
                    checked_at = datetime.utcnow()
                    paid_ids = {
                        cid for cid, status, expiry, grace in states
                        if status == CustomerStatus.ACTIVE and expiry is not None
                        and effective_expiry_of(expiry, grace) > checked_at
                    }
                    current_customers = [item for item in rd["customers"] if item["id"] in paid_ids]
                    if not current_customers:
                        return {"synced": 0, "errors": 0, "skipped": len(ids),
                                "routers_connected": 0}
                    return await asyncio.to_thread(
                        _sync_single_router_queues_sync, rd["router"], current_customers,
                        *((True,) if is_pilot_router(rd["router"].get("id")) else ()),
                    )
            except Exception as exc:
                logger.error("[SYNC] Router task %s crashed: %s", rk, exc)
                return {
                    "synced": 0,
                    "errors": len(rd.get("customers", [])),
                    "skipped": 0,
                    "routers_connected": 0,
                    "details": {"router": rd["router"].get("name", rk), "error": str(exc)},
                }

        mikrotik_results = {
            "synced": 0,
            "errors": 0,
            "skipped": 0,
            "routers_connected": 0,
            "details": [],
        }
        outcomes = await asyncio.gather(
            *[_sync_router_task(rk, rd) for rk, rd in pending_router_items],
            return_exceptions=True,
        )
        for outcome in outcomes:
            if isinstance(outcome, Exception):
                logger.error("[SYNC] Router sync task error: %s", outcome)
                continue
            mikrotik_results["synced"] += outcome.get("synced", 0)
            mikrotik_results["errors"] += outcome.get("errors", 0)
            mikrotik_results["skipped"] += outcome.get("skipped", 0)
            mikrotik_results["routers_connected"] += outcome.get("routers_connected", 0)
            if outcome.get("details"):
                mikrotik_results["details"].append(outcome["details"])

        duration = (datetime.utcnow() - start_time).total_seconds()
        logger.info(f"[SYNC] Job completed in {duration:.2f}s: "
                    f"{mikrotik_results['synced']} synced, "
                    f"{mikrotik_results['errors']} errors, "
                    f"{mikrotik_results['skipped']} skipped, "
                    f"{mikrotik_results['routers_connected']} router(s) connected")
    except Exception as e:
        logger.error(f"[SYNC] Queue sync job failed: {e}", exc_info=True)
    finally:
        queue_sync_running = False


# =============================================================================
# BANDWIDTH COLLECTION (background job)
# =============================================================================

def _parse_speed_value(speed_str: str) -> float:
    speed_str = speed_str.strip().upper()
    try:
        if speed_str.endswith('G'):
            return float(speed_str[:-1]) * 1000
        elif speed_str.endswith('M'):
            return float(speed_str[:-1])
        elif speed_str.endswith('K'):
            return float(speed_str[:-1]) / 1000
        else:
            return float(speed_str)
    except ValueError:
        return 0.0


def _parse_queue_bytes(bytes_str: str) -> tuple[int, int]:
    parts = str(bytes_str or "0/0").split("/")
    upload = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0
    download = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    return upload, download


# RouterOS names the queue a hotspot user's rate-limit creates after the user:
# ``<hotspot-AA:BB:CC:DD:EE:FF>``, with ``-2``... for a second concurrent session.
_MAC_LOGIN_QUEUE_RE = re.compile(r"^<hotspot-((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(-\d+)?>$")


def mac_login_queue_identity(qname: str) -> tuple[str, str] | None:
    """``(MAC, usage key)`` for a MAC-login dynamic hotspot queue, else None.

    The key is per QUEUE (``hsq:<MAC>`` / ``hsq:<MAC>-2``): two sessions of one
    device are two counters, and diffing them against one row re-books whole
    counters (the 2026-09-29 ghost-host incident).
    """
    match = _MAC_LOGIN_QUEUE_RE.match(str(qname or "").strip())
    if not match:
        return None
    mac = normalize_mac_address(match.group(1)).upper()
    return mac, f"hsq:{mac}{match.group(2) or ''}"


def _find_hotspot_customer(
    customers: list[Customer], mac_variants: list[str]
) -> Customer | None:
    """Match the old case-insensitive substring lookup without a query per queue."""
    needles = [value.lower() for value in mac_variants if value]
    for customer in customers:
        stored_mac = str(customer.mac_address or "").lower()
        if stored_mac and any(needle in stored_mac for needle in needles):
            return customer
    return None


def _find_pppoe_customer(
    customers: list[Customer], pppoe_username: str
) -> Customer | None:
    """Return the same first router-scoped, case-insensitive PPPoE match as before."""
    wanted = pppoe_username.lower()
    return next(
        (
            customer
            for customer in customers
            if str(customer.pppoe_username or "").lower() == wanted
        ),
        None,
    )


def _usage_counter_delta(
    usage: UserBandwidthUsage,
    upload_bytes: int,
    download_bytes: int,
) -> tuple[int, int, bool]:
    """Return reset-safe deltas and whether the router counter reset.

    Older hotspot rows predate ``last_*_bytes`` and have lifetime counters in
    ``upload_bytes``/``download_bytes`` but zero baselines. Treat that state as
    a baseline instead of charging all historical bytes into the first period.
    """
    prev_up = int(usage.last_upload_bytes or 0)
    prev_dn = int(usage.last_download_bytes or 0)
    legacy_baseline = (
        prev_up == 0
        and prev_dn == 0
        and ((usage.upload_bytes or 0) > 0 or (usage.download_bytes or 0) > 0)
    )
    if legacy_baseline:
        return 0, 0, False
    if upload_bytes < prev_up or download_bytes < prev_dn:
        return upload_bytes, download_bytes, True
    return upload_bytes - prev_up, download_bytes - prev_dn, False


def _bandwidth_reconnect(api, router_info: dict) -> bool:
    try:
        api.disconnect()
        if api.connect():
            logger.info(f"[BANDWIDTH] Reconnected to router {router_info['id']} at {router_info['ip_address']}")
            return True
    except Exception:
        pass
    logger.warning(f"[BANDWIDTH] Reconnect failed for router {router_info['id']}")
    return False


def _fetch_bandwidth_data_sync_for_router(router_info: dict):
    api = MikroTikAPI(
        router_info["ip_address"], router_info["username"], router_info["password"], router_info["port"],
        timeout=15, connect_timeout=5,
        lane=LANE_BACKGROUND,
    )
    if not api.connect():
        logger.warning(f"[BANDWIDTH] Failed to connect to router ID {router_info['id']} at {router_info['ip_address']}")
        return None

    traffic = api.get_interface_traffic()
    if not traffic.get("success") and not api.connected:
        if _bandwidth_reconnect(api, router_info):
            traffic = api.get_interface_traffic()

    hotspot_hosts = api.get_hotspot_hosts()
    if not hotspot_hosts.get("success") and not api.connected:
        if _bandwidth_reconnect(api, router_info):
            hotspot_hosts = api.get_hotspot_hosts()

    arp_entries = api.get_arp_entries()
    if not arp_entries.get("success") and not api.connected:
        if _bandwidth_reconnect(api, router_info):
            arp_entries = api.get_arp_entries()

    active_sessions = api.get_active_hotspot_users()
    if not active_sessions.get("success") and not api.connected:
        if _bandwidth_reconnect(api, router_info):
            active_sessions = api.get_active_hotspot_users()

    speed_stats = api.get_queue_speed_stats()
    if not speed_stats.get("success") and not api.connected:
        if _bandwidth_reconnect(api, router_info):
            speed_stats = api.get_queue_speed_stats()

    queues = api.send_command("/queue/simple/print")

    pppoe_sessions = api.get_active_pppoe_sessions()
    if not pppoe_sessions.get("success") and not api.connected:
        if _bandwidth_reconnect(api, router_info):
            pppoe_sessions = api.get_active_pppoe_sessions()

    api.disconnect()

    pppoe_count = len(pppoe_sessions.get("data", [])) if pppoe_sessions.get("success") else 0
    interface_count = len(traffic.get("data", [])) if traffic.get("success") else 0
    logger.info(
        "[BANDWIDTH] Router %s summary: hotspot_sessions=%s, pppoe_sessions=%s, "
        "hotspot_hosts=%s, bypassed=%s, arp_entries=%s, active_queues=%s, "
        "total_queues=%s, interfaces=%s",
        router_info["id"],
        len(active_sessions.get("data", [])),
        pppoe_count,
        hotspot_hosts.get("total", 0),
        hotspot_hosts.get("bypassed", 0),
        arp_entries.get("count", 0),
        speed_stats.get("data", {}).get("active_queues", 0),
        speed_stats.get("data", {}).get("total_queues", 0),
        interface_count,
    )

    if traffic.get("success"):
        logger.debug("[BANDWIDTH] Router %s interfaces:", router_info["id"])
        for iface in traffic.get("data", []):
            rx_mb = round(iface.get("rx_byte", 0) / 1048576, 2)
            tx_mb = round(iface.get("tx_byte", 0) / 1048576, 2)
            logger.debug(
                "[BANDWIDTH]   * %s: running=%s, rx=%sMB, tx=%sMB",
                iface.get("name"),
                iface.get("running"),
                rx_mb,
                tx_mb,
            )
    else:
        logger.warning(f"  - Interface traffic fetch failed: {traffic.get('error', 'unknown')}")

    return {
        "router_id": router_info["id"],
        "active_sessions": active_sessions,
        "traffic": traffic,
        "speed_stats": speed_stats,
        "queues": queues,
        "hotspot_hosts": hotspot_hosts,
        "arp_entries": arp_entries,
        "pppoe_sessions": pppoe_sessions,
    }


def _fetch_bandwidth_data_sync():
    api = MikroTikAPI(
        settings.MIKROTIK_HOST, settings.MIKROTIK_USERNAME, settings.MIKROTIK_PASSWORD, settings.MIKROTIK_PORT,
        timeout=15, connect_timeout=5,
        lane=LANE_BACKGROUND,
    )
    if not api.connect():
        return None
    active_sessions = api.get_active_hotspot_users()
    traffic = api.get_interface_traffic()
    speed_stats = api.get_queue_speed_stats()
    queues = api.send_command("/queue/simple/print")
    api.disconnect()
    return {"router_id": None, "active_sessions": active_sessions, "traffic": traffic, "speed_stats": speed_stats, "queues": queues}


async def _prune_bandwidth_history(db, now) -> None:
    from app.db.models import CustomerUsageBucket
    from app.services import router_metric_history
    from app.services.usage_tracking import CUSTOMER_USAGE_BUCKET_RETENTION_DAYS

    await router_metric_history.prune(db, now)
    cutoff = now - timedelta(days=BANDWIDTH_HISTORY_RETENTION_DAYS)
    await db.execute(delete(BandwidthSnapshot).where(BandwidthSnapshot.recorded_at < cutoff))
    await db.execute(delete(RouterUsageBucket).where(RouterUsageBucket.bucket_start < cutoff))
    await db.execute(delete(CustomerUsageBucket).where(
        CustomerUsageBucket.bucket_start < now - timedelta(days=CUSTOMER_USAGE_BUCKET_RETENTION_DAYS)
    ))
    await prune_router_availability_history(db, now=now)
    await db.commit()


async def collect_bandwidth_snapshot():
    global _bandwidth_router_cursor
    try:
        if _background_db_pool_is_busy("BANDWIDTH"):
            return
        now = datetime.utcnow()
        run_started = time.monotonic()
        async with async_session() as db:
            # Stable ordering is what makes the cursor walk a true rotation.
            # Without it Postgres returns heap order, and every availability
            # UPDATE relocates a router's row — busy routers kept drifting to
            # positions the cursor had already passed and were starved for hours
            # while quiet ones were revisited 5-6x (observed 2026-07-29: 37
            # distinct routers covered in 210 visit slots).
            from app.db.models import User
            from app.services.ops_health import is_owner_cut_off

            routers_result = await db.execute(
                select(Router, User.subscription_status)
                .outerjoin(User, User.id == Router.user_id)
                .order_by(Router.id)
            )
            rows = routers_result.all()
            if not rows:
                logger.warning("No routers found in database for bandwidth collection")
                return
            await db.commit()
            routers = [router for router, _owner_status in rows]

            eligible_routers = []
            skipped_radius = 0
            skipped_offline = 0
            skipped_pushing = 0
            skipped_cut_off = 0
            for router, owner_status in rows:
                if getattr(router, 'auth_method', None) == 'RADIUS':
                    skipped_radius += 1
                    continue
                if is_owner_cut_off(owner_status):
                    # A suspended/inactive reseller's routers are not probed by
                    # the reachability job, so their last_checked_at goes stale
                    # and _router_recently_offline() stops skipping them. On
                    # 2026-11-23 that put 238 dead routers into a 270-slot
                    # rotation: each live poll-only router (hAP lites, which
                    # never push) was read about 3 times a day and its hotspot
                    # customers showed 0 MB (router 750 TOLE #1).
                    skipped_cut_off += 1
                    continue
                if reports_metrics(router.id, now):
                    # The router pushes its own interface counters and session
                    # counts (and the push writes the snapshot row). Logging in
                    # to read them again only duplicated rows and router load.
                    skipped_pushing += 1
                    continue
                if _router_recently_offline(router, now):
                    skipped_offline += 1
                    logger.debug(
                        "[BANDWIDTH] Skipping recently-offline router %s (%s)",
                        router.id,
                        router.ip_address,
                    )
                    continue
                eligible_routers.append(router)

            if not eligible_routers:
                logger.info(
                    "[BANDWIDTH] No eligible routers this run (total=%d, radius=%d, "
                    "owner_cut_off=%d, recently_offline=%d, pushing=%d)",
                    len(routers),
                    skipped_radius,
                    skipped_cut_off,
                    skipped_offline,
                    skipped_pushing,
                )
                # Retention still applies when every router pushes (the push
                # writes snapshot rows too) — otherwise history grows forever.
                await _prune_bandwidth_history(db, now)
                return

            start_index = _bandwidth_router_cursor % len(eligible_routers)
            ordered_routers = eligible_routers[start_index:] + eligible_routers[:start_index]
            # The cursor is process memory and every deploy resets it to 0, so
            # with frequent deploys the id-ordered walk never reached high-id
            # routers (router 750 TOLE #1: no snapshot for 2 days, 2026-11-24).
            # Serve the least recently snapshotted routers first; the snapshot
            # table survives restarts. One grouped read, no per-router query.
            last_snapshot = dict((await db.execute(
                select(BandwidthSnapshot.router_id, func.max(BandwidthSnapshot.recorded_at))
                .where(
                    BandwidthSnapshot.recorded_at >= now - BANDWIDTH_FAIRNESS_LOOKBACK,
                    BandwidthSnapshot.router_id.in_([r.id for r in eligible_routers]),
                )
                .group_by(BandwidthSnapshot.router_id)
            )).all())
            await db.commit()

            def _last_served(router) -> datetime:
                seen = [t for t in (last_snapshot.get(router.id), _bandwidth_last_attempt.get(router.id)) if t]
                return max(seen) if seen else datetime.min

            # sorted() is stable: ties (e.g. never snapshotted) keep cursor order.
            ordered_routers.sort(key=_last_served)
            rotation_index = {r.id: i for i, r in enumerate(eligible_routers)}
            routers_to_process = ordered_routers[:BANDWIDTH_MAX_ROUTERS_PER_RUN]
            processed_count = 0
            logger.info(
                "[BANDWIDTH] Processing %d/%d eligible router(s) this run "
                "(total=%d, radius=%d, owner_cut_off=%d, recently_offline=%d, pushing=%d, cursor=%d)",
                len(routers_to_process),
                len(eligible_routers),
                len(routers),
                skipped_radius,
                skipped_cut_off,
                skipped_offline,
                skipped_pushing,
                start_index,
            )

            for router in routers_to_process:
                if time.monotonic() - run_started >= BANDWIDTH_RUN_TIME_BUDGET_SECONDS:
                    logger.warning(
                        "[BANDWIDTH] Stopping run after %.1fs budget; processed %d router(s)",
                        time.monotonic() - run_started,
                        processed_count,
                    )
                    break
                if _background_db_pool_is_busy("BANDWIDTH"):
                    logger.warning(
                        "[BANDWIDTH] Stopping run due to DB pool pressure after %d router(s)",
                        processed_count,
                    )
                    break
                # Advance before this attempt, not before the whole batch. A
                # slow first router can consume the budget; the other seven
                # must remain next in the rotation. Advancing before I/O also
                # preserves progress if this attempt raises or is cancelled.
                _bandwidth_router_cursor = (rotation_index[router.id] + 1) % len(eligible_routers)
                _bandwidth_last_attempt[router.id] = now
                processed_count += 1
                try:
                    router_info = {
                        "id": router.id, "ip_address": router.ip_address,
                        "username": router.username, "password": router.password, "port": router.port
                    }
                    router_key = f"{router.ip_address}:{router.port}"
                    await db.commit()
                    # Taken BEFORE the router read: any usage row written after
                    # this moment (a push landing mid-visit) is fresher than
                    # what this visit fetched, and must win.
                    fetched_at = datetime.utcnow()
                    async with router_locks.acquire(router_key, holder="bandwidth stats collection"):
                        raw = await asyncio.to_thread(_fetch_bandwidth_data_sync_for_router, router_info)
                    if not raw:
                        logger.warning(f"Failed to connect to router {router.name} ({router.ip_address}) for bandwidth snapshot")
                        await record_router_availability(db, router.id, False, "bandwidth_snapshot", checked_at=now)
                        await db.commit()
                        continue

                    active_sessions = raw["active_sessions"]
                    traffic = raw["traffic"]
                    speed_stats = raw["speed_stats"]
                    router_id = raw["router_id"]
                    hotspot_hosts = raw.get("hotspot_hosts", {})
                    arp_entries = raw.get("arp_entries", {})
                    await record_router_availability(db, router_id, True, "bandwidth_snapshot", checked_at=now)

                    total_rx = 0
                    total_tx = 0
                    selected_interface = None
                    interfaces = traffic.get("data", [])

                    for iface in interfaces:
                        name = iface.get("name", "").lower()
                        if iface.get("running") and (name == "ether1" or "wan" in name or "gateway" in name):
                            total_rx = iface.get("rx_byte", 0)
                            total_tx = iface.get("tx_byte", 0)
                            selected_interface = iface.get("name")
                            break

                    if not selected_interface:
                        for iface in interfaces:
                            name = iface.get("name", "").lower()
                            if iface.get("running") and ("bridge" in name):
                                total_rx = iface.get("rx_byte", 0)
                                total_tx = iface.get("tx_byte", 0)
                                selected_interface = iface.get("name")
                                break

                    if not selected_interface:
                        for iface in interfaces:
                            name = iface.get("name", "")
                            if name.startswith("ether") and iface.get("running"):
                                total_rx += iface.get("rx_byte", 0)
                                total_tx += iface.get("tx_byte", 0)
                        if total_rx > 0 or total_tx > 0:
                            selected_interface = "all-ethers-summed"

                    logger.info(f"[BANDWIDTH] Router {router_id}: Using interface '{selected_interface}' for traffic - rx={total_rx}, tx={total_tx}")
                    speed_data = speed_stats.get("data", {})

                    prev_result = await db.execute(
                        select(BandwidthSnapshot)
                        .where(BandwidthSnapshot.router_id == router_id)
                        .order_by(BandwidthSnapshot.recorded_at.desc())
                        .limit(1)
                    )
                    prev = prev_result.scalar_one_or_none()

                    interface_fetch_failed = (selected_interface is None and total_rx == 0 and total_tx == 0)
                    if interface_fetch_failed and prev and prev.interface_rx_bytes > 0:
                        logger.warning(f"[BANDWIDTH] Router {router_id}: Interface fetch failed, carrying forward previous byte counters to avoid data gap")
                        total_rx = prev.interface_rx_bytes
                        total_tx = prev.interface_tx_bytes

                    avg_download_bps = 0.0
                    avg_upload_bps = 0.0
                    time_diff = 0
                    if prev and prev.interface_rx_bytes > 0 and not interface_fetch_failed:
                        time_diff = (now - prev.recorded_at).total_seconds()
                        if time_diff > 0:
                            byte_diff_rx = total_rx - prev.interface_rx_bytes
                            byte_diff_tx = total_tx - prev.interface_tx_bytes
                            if byte_diff_rx >= 0 and byte_diff_tx >= 0:
                                if selected_interface and ("ether1" in selected_interface or "wan" in selected_interface.lower()):
                                    avg_download_bps = (byte_diff_rx * 8) / time_diff
                                    avg_upload_bps = (byte_diff_tx * 8) / time_diff
                                else:
                                    avg_download_bps = (byte_diff_tx * 8) / time_diff
                                    avg_upload_bps = (byte_diff_rx * 8) / time_diff
                                logger.info(f"[BANDWIDTH] Router {router_id}: time_diff={time_diff:.1f}s, byte_diff_rx={byte_diff_rx}, byte_diff_tx={byte_diff_tx}")
                                logger.info(f"[BANDWIDTH] Router {router_id}: Using '{selected_interface}' perspective - avg_download={avg_download_bps/1000000:.2f}Mbps, avg_upload={avg_upload_bps/1000000:.2f}Mbps")
                            else:
                                logger.warning(f"[BANDWIDTH] Router {router_id}: Counter reset detected (negative diff), skipping rate calc")
                    elif not interface_fetch_failed:
                        logger.info(f"[BANDWIDTH] Router {router_id}: No previous snapshot or rx_bytes=0, first measurement")

                    # Hotspot host count (authorized + bypassed). We persist this
                    # SEPARATELY from the combined ``active_queues`` total so the
                    # /api/mikrotik/health endpoint can return a stable hotspot
                    # figure without having to subtract a live PPPoE count from a
                    # stale combined total (which produced the impossible
                    # "pppoe > total" symptom users were reporting).
                    hotspot_fetch_ok = hotspot_hosts.get("success", False)
                    active_static_users = None
                    # Loaded at most once per pass: shared by the static-IP
                    # count below and the per-queue usage loop.
                    router_customers = None
                    if hotspot_fetch_ok:
                        active_hotspot_users = hotspot_hosts.get("bypassed", 0) + hotspot_hosts.get("authorized", 0)
                        # Static-IP customers get in as bypassed hosts; count
                        # them apart so the dashboard does not call them hotspot.
                        router_customers = (
                            await db.execute(
                                select(Customer)
                                .options(selectinload(Customer.plan))
                                .where(Customer.router_id == router_id)
                            )
                        ).scalars().all()
                        static_ips = frozenset(
                            ip for ip in (
                                normalize_static_ip(c.static_ip) for c in router_customers
                                if c.static_ip and c.plan is not None
                                and c.plan.connection_type == ConnectionType.STATIC_IP
                            ) if ip
                        )
                        active_static_users = online_static_count(
                            frozenset(
                                h.get("ip_address") for h in hotspot_hosts.get("data", [])
                                if h.get("bypassed") and h.get("ip_address")
                            ),
                            static_ips,
                        )
                        active_hotspot_users = max(0, active_hotspot_users - active_static_users)
                    elif prev:
                        # Carry forward the hotspot-only count, not active_queues
                        # (which already includes the previous PPPoE sample).
                        active_hotspot_users = getattr(prev, "active_hotspot_users", None)
                        active_static_users = getattr(prev, "active_static_users", None)
                        if active_hotspot_users is None:
                            # Backfill for snapshots written before active_hotspot_users existed.
                            active_hotspot_users = max(0, (prev.active_queues or 0) - 0)
                        logger.warning(f"[BANDWIDTH] Router {router_id}: Hotspot hosts fetch failed, carrying forward previous active_hotspot_users={active_hotspot_users}")
                    else:
                        active_hotspot_users = 0

                    pppoe_sessions = raw.get("pppoe_sessions", {})
                    pppoe_active_count = len(pppoe_sessions.get("data", [])) if pppoe_sessions.get("success") else 0

                    # active_queues stays as the COMBINED hotspot+PPPoE count to
                    # preserve the historical contract for graphs and other
                    # consumers (see app/api/mikrotik_routes.py bandwidth-history).
                    active_devices = active_hotspot_users + (active_static_users or 0) + pppoe_active_count

                    # Snapshot = router HEALTH (interface counters, throughput,
                    # session counts). The per-queue bar fields stay at their
                    # zero default: usage bars come from router_usage_buckets,
                    # written by record_usage in the same transaction that
                    # credits each customer — one source of truth.
                    snapshot = BandwidthSnapshot(
                        router_id=router_id,
                        total_upload_bps=int(speed_data.get("total_upload_bps", 0)),
                        total_download_bps=int(speed_data.get("total_download_bps", 0)),
                        avg_upload_bps=avg_upload_bps,
                        avg_download_bps=avg_download_bps,
                        active_queues=active_devices,
                        active_hotspot_users=active_hotspot_users,
                        active_static_users=active_static_users,
                        active_sessions=len(active_sessions.get("data", [])),
                        interface_rx_bytes=total_rx,
                        interface_tx_bytes=total_tx,
                        recorded_at=now
                    )
                    db.add(snapshot)

                    queues = raw.get("queues", {})
                    if host_metering_active(router_id):
                        # Pilot routers are metered per device from their own
                        # push; crediting queue counters here too would count
                        # the same traffic twice. Only while the push is
                        # actually arriving — otherwise this poller is the
                        # router's usage collector, as before.
                        queues = {}
                    if queues.get("success") and queues.get("data"):
                        # Load the router's customer/plan rows once. Previously
                        # every simple queue issued its own customer SELECT and
                        # selectinload plan SELECT, producing hundreds of
                        # repeated reads for larger routers and keeping this
                        # background transaction checked out much longer.
                        if router_customers is None:
                            router_customers = (
                                await db.execute(
                                    select(Customer)
                                    .options(selectinload(Customer.plan))
                                    .where(Customer.router_id == router_id)
                                )
                            ).scalars().all()
                        # MACs the router still meters through an app-made
                        # plan_ queue; their MAC-login queue (if both exist
                        # mid-migration) must not be counted a second time.
                        commented_macs = set()
                        for q in queues["data"]:
                            c = q.get("comment", "") or ""
                            if "MAC:" in c:
                                try:
                                    commented_macs.add(normalize_mac_address(
                                        c.split("MAC:")[1].split("|")[0].strip()).upper())
                                except Exception:
                                    pass
                        mac_login = mac_login_enabled(router_id)
                        for q in queues["data"]:
                            qname = q.get("name", "")
                            comment = q.get("comment", "")

                            # --- MAC-login dynamic hotspot queues (<hotspot-MAC>) ---
                            # On MAC-login routers there is no plan_ queue: the
                            # customer's rate-limit lives in a router-managed
                            # dynamic queue with no comment, which the branch
                            # below never matched — every poll-only MAC-login
                            # router booked 0 MB (router 131 from 2026-09-29).
                            ml = mac_login_queue_identity(qname) if mac_login and "MAC:" not in comment else None
                            if ml is not None:
                                ml_mac, ml_key = ml
                                if ml_mac in commented_macs:
                                    continue
                                customer = _find_hotspot_customer(router_customers, [ml_mac])
                                if not (customer and customer.plan
                                        and customer.plan.connection_type == ConnectionType.HOTSPOT):
                                    continue
                                upload_bytes, download_bytes = _parse_queue_bytes(q.get("bytes", "0/0"))
                                try:
                                    update = await record_queue_usage_sample(
                                        db,
                                        customer=customer,
                                        plan=customer.plan,
                                        queue_key=ml_key,
                                        upload_bytes=upload_bytes,
                                        download_bytes=download_bytes,
                                        queue_name=qname,
                                        target_ip=q.get("target", ""),
                                        max_limit=q.get("max-limit", ""),
                                        now=now,
                                        # The queue is born with the session, so
                                        # its first reading is the session's usage.
                                        first_sample_is_total=True,
                                        sampled_at=fetched_at,
                                    )
                                    if update.period is not None:
                                        from app.services.fup import evaluate_and_enforce
                                        await evaluate_and_enforce(
                                            db, customer, update.period, plan=customer.plan, now=now
                                        )
                                except Exception as usage_err:
                                    logger.error(
                                        "[FUP] Failed to record MAC-login usage for %s: %s",
                                        ml_key, usage_err,
                                    )
                                continue

                            # --- Hotspot queues (MAC-based) ---
                            mac = ""
                            if "MAC:" in comment:
                                mac = comment.split("MAC:")[1].split("|")[0].strip()
                            if mac:
                                try:
                                    normalized_mac = normalize_mac_address(mac)
                                except Exception:
                                    normalized_mac = mac.upper()
                                compact_mac = normalized_mac.replace(":", "")
                                mac_variants = list({mac, normalized_mac, compact_mac})
                                upload_bytes, download_bytes = _parse_queue_bytes(q.get("bytes", "0/0"))
                                customer = _find_hotspot_customer(
                                    router_customers, mac_variants
                                )
                                existing = await db.execute(
                                    select(UserBandwidthUsage)
                                    .where(UserBandwidthUsage.mac_address.in_(mac_variants))
                                    .order_by(UserBandwidthUsage.last_updated.desc())
                                )
                                # Several rows can legitimately share a MAC (one per
                                # customer — randomised phone MACs collide across
                                # resellers). Pick this customer's row, else an
                                # unclaimed one; expecting exactly one row aborted the
                                # whole run and froze the rotation cursor (2026-07-29).
                                usage_rows = existing.scalars().all()
                                if customer is not None:
                                    usage = next(
                                        (u for u in usage_rows if u.customer_id == customer.id),
                                        next((u for u in usage_rows if u.customer_id is None), None),
                                    )
                                else:
                                    usage = usage_rows[0] if usage_rows else None
                                if usage and usage.last_updated and fetched_at < usage.last_updated:
                                    # A fresher writer (push, every ~2 min on
                                    # push-enabled routers) advanced this row
                                    # after our counters were read. Applying the
                                    # stale read would fake a "counter reset"
                                    # and re-book the queue's lifetime bytes
                                    # (142-182% bars, 2026-07-30). Skip whole.
                                    continue
                                if usage:
                                    delta_up, delta_dn, reset_detected = _usage_counter_delta(
                                        usage, upload_bytes, download_bytes
                                    )
                                    delta_up, delta_dn = clamp_to_line_rate(
                                        delta_up, delta_dn,
                                        customer.plan if customer else None,
                                        usage.last_updated, now, key=normalized_mac,
                                    )
                                    if reset_detected:
                                        logger.info(
                                            "[USAGE] Hotspot counter reset for %s "
                                            "(prev=%s/%s, now=%s/%s)",
                                            normalized_mac,
                                            usage.last_upload_bytes or 0,
                                            usage.last_download_bytes or 0,
                                            upload_bytes,
                                            download_bytes,
                                        )
                                    usage.mac_address = normalized_mac
                                    usage.upload_bytes = upload_bytes
                                    usage.download_bytes = download_bytes
                                    usage.last_upload_bytes = upload_bytes
                                    usage.last_download_bytes = download_bytes
                                    usage.max_limit = q.get("max-limit", "")
                                    usage.queue_name = qname
                                    usage.target_ip = q.get("target", "")
                                    usage.last_updated = now
                                    if customer:
                                        usage.customer_id = customer.id
                                else:
                                    delta_up = 0
                                    delta_dn = 0
                                    usage = UserBandwidthUsage(
                                        mac_address=normalized_mac, customer_id=customer.id if customer else None,
                                        queue_name=qname, target_ip=q.get("target", ""),
                                        upload_bytes=upload_bytes, download_bytes=download_bytes,
                                        last_upload_bytes=upload_bytes,
                                        last_download_bytes=download_bytes,
                                        max_limit=q.get("max-limit", ""), last_updated=now
                                    )
                                    db.add(usage)

                                if customer and customer.plan and customer.plan.connection_type == ConnectionType.HOTSPOT:
                                    try:
                                        period = await record_usage(
                                            db,
                                            customer,
                                            delta_up,
                                            delta_dn,
                                            plan=customer.plan,
                                            now=now,
                                        )
                                        try:
                                            from app.services.fup import evaluate_and_enforce
                                        except ImportError:
                                            evaluate_and_enforce = None
                                        if evaluate_and_enforce is not None:
                                            await evaluate_and_enforce(
                                                db, customer, period, plan=customer.plan, now=now
                                            )
                                    except Exception as usage_err:
                                        logger.error(
                                            "[FUP] Failed to record/enforce hotspot usage for %s: %s",
                                            normalized_mac,
                                            usage_err,
                                        )
                                continue

                            # --- PPPoE dynamic queues (<pppoe-USERNAME>) ---
                            if qname.startswith("<pppoe-") and qname.endswith(">"):
                                pppoe_user = qname[7:-1].strip()
                                upload_bytes, download_bytes = _parse_queue_bytes(q.get("bytes", "0/0"))

                                # Attribution must tolerate real-fleet drift or the
                                # customer's open period silently stays at 0 MB while
                                # the queue counters keep moving (observed in prod:
                                # 39/172 pppoe:* usage rows orphaned on 2026-07-26).
                                # Match case-insensitively on the sampled router first
                                # (resellers hand-recreate secrets in Winbox with
                                # different case) ...
                                customer = _find_pppoe_customer(
                                    router_customers, pppoe_user
                                )
                                if customer is None:
                                    # ... then fall back to the globally unique
                                    # username (create/update/import all enforce
                                    # uniqueness): a replaced or re-registered router
                                    # leaves Customer.router_id pointing at a stale
                                    # router row. Refuse to guess when the
                                    # case-insensitive match is ambiguous.
                                    fallback_result = await db.execute(
                                        select(Customer)
                                        .options(selectinload(Customer.plan))
                                        .where(func.lower(Customer.pppoe_username) == pppoe_user.lower())
                                        .limit(2)
                                    )
                                    fallback_matches = fallback_result.scalars().all()
                                    if len(fallback_matches) == 1:
                                        customer = fallback_matches[0]

                                # A username logged in on several devices gets one
                                # queue per session; RouterOS names the extras
                                # <pppoe-alice-1>, <pppoe-alice-2>. Credit them to
                                # alice, each on its own usage row so every session
                                # keeps its own counter baseline.
                                extra_session = None
                                if customer is None:
                                    customer = resolve_extra_session_customer(
                                        pppoe_user,
                                        q.get("target", ""),
                                        lambda username: _find_pppoe_customer(router_customers, username),
                                    )
                                    if customer is not None:
                                        extra_session = pppoe_user

                                # Canonical usage-row key comes from the DB username
                                # when the customer is known so the cap sampler and
                                # the snapshot job share one row even when the
                                # router-side secret drifted in case.
                                if customer and customer.pppoe_username:
                                    pppoe_key = f"pppoe:{customer.pppoe_username}"
                                    if extra_session:
                                        # Its own row: every session keeps its own baseline.
                                        pppoe_key = f"pppoe:{extra_session}"
                                else:
                                    pppoe_key = f"pppoe:{pppoe_user}"
                                lookup_keys = list({pppoe_key, f"pppoe:{pppoe_user}"})

                                existing = await db.execute(
                                    select(UserBandwidthUsage).where(
                                        UserBandwidthUsage.mac_address.in_(lookup_keys)
                                    )
                                )
                                usage_rows = existing.scalars().all()
                                usage = next(
                                    (u for u in usage_rows if u.mac_address == pppoe_key),
                                    usage_rows[0] if usage_rows else None,
                                )
                                if usage and usage.last_updated and fetched_at < usage.last_updated:
                                    # Stale read vs a fresher writer — same
                                    # guard as the hotspot branch above.
                                    continue

                                # --- Reset-safe delta computation ---
                                if usage:
                                    delta_up, delta_dn, reset_detected = _usage_counter_delta(
                                        usage, upload_bytes, download_bytes
                                    )
                                    delta_up, delta_dn = clamp_to_line_rate(
                                        delta_up, delta_dn,
                                        customer.plan if customer else None,
                                        usage.last_updated, now, key=pppoe_key,
                                    )
                                    if reset_detected:
                                        logger.info(
                                            f"[FUP] PPPoE counter reset for {pppoe_user} "
                                            f"(prev={usage.last_upload_bytes or 0}/{usage.last_download_bytes or 0}, "
                                            f"now={upload_bytes}/{download_bytes})"
                                        )
                                    if usage.mac_address != pppoe_key and len(usage_rows) == 1:
                                        # Normalize a case-drifted key in place once the
                                        # customer is known (skip when a canonical row
                                        # already exists to avoid growing duplicates).
                                        usage.mac_address = pppoe_key
                                    usage.upload_bytes = upload_bytes
                                    usage.download_bytes = download_bytes
                                    usage.last_upload_bytes = upload_bytes
                                    usage.last_download_bytes = download_bytes
                                    usage.max_limit = q.get("max-limit", "")
                                    usage.queue_name = qname
                                    usage.target_ip = q.get("target", "")
                                    usage.last_updated = now
                                    if customer:
                                        usage.customer_id = customer.id
                                else:
                                    # First time we see this user: record the baseline; no delta yet.
                                    delta_up = 0
                                    delta_dn = 0
                                    usage = UserBandwidthUsage(
                                        mac_address=pppoe_key,
                                        customer_id=customer.id if customer else None,
                                        queue_name=qname,
                                        target_ip=q.get("target", ""),
                                        upload_bytes=upload_bytes,
                                        download_bytes=download_bytes,
                                        last_upload_bytes=upload_bytes,
                                        last_download_bytes=download_bytes,
                                        max_limit=q.get("max-limit", ""),
                                        last_updated=now,
                                    )
                                    db.add(usage)

                                # --- Roll deltas into the open period (PPPoE only) ---
                                if customer and customer.plan and customer.plan.connection_type == ConnectionType.PPPOE:
                                    try:
                                        period = await record_usage(
                                            db,
                                            customer,
                                            delta_up,
                                            delta_dn,
                                            plan=customer.plan,
                                            now=now,
                                        )
                                        # Lazy FUP enforcement (skipped if module/cap not present)
                                        try:
                                            from app.services.fup import evaluate_and_enforce
                                        except ImportError:
                                            evaluate_and_enforce = None
                                        if evaluate_and_enforce is not None:
                                            await evaluate_and_enforce(
                                                db, customer, period, plan=customer.plan, now=now
                                            )
                                    except Exception as fup_err:
                                        logger.error(
                                            f"[FUP] Failed to record/enforce usage for {pppoe_user}: {fup_err}"
                                        )

                    logger.debug(f"Collected bandwidth snapshot for router {router.name} (ID: {router_id})")
                    await db.commit()
                except Exception as router_error:
                    logger.error(f"Error collecting bandwidth from router {router.name}: {router_error}")
                    # Roll the session back so a single failed query (e.g. a missing
                    # column on plans / user_bandwidth_usage) doesn't leave the
                    # connection in 'aborted-transaction' state and poison every
                    # subsequent query on that pooled asyncpg connection.
                    try:
                        await db.rollback()
                    except Exception as rb_err:
                        logger.error(f"[BANDWIDTH] Rollback after router error failed: {rb_err}")
                    continue

            await _prune_bandwidth_history(db, now)

        logger.info(
            "Bandwidth snapshot run processed %d/%d eligible router(s) out of %d total router(s)",
            processed_count,
            len(eligible_routers),
            len(routers),
        )
    except Exception as e:
        from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError
        from app.db.database import db_pool_status

        logger.error(f"Error collecting bandwidth snapshot: {e}")
        if isinstance(e, SQLAlchemyTimeoutError):
            logger.error("[BANDWIDTH] DB pool status at failure: %s", db_pool_status())
