"""Bulk power-outage compensation.

A reseller (or the admin) picks the window a power cut lasted and which
routers it hit; every customer whose paid time overlapped that window gets
their expiry pushed forward by the downtime, so nobody pays for hours the
network was dark.

Design constraints (see AGENTS.md):

* Pure DB work — expiry enforcement is server-driven (the MikroTik cleanup
  cron removes users only once ``Customer.expiry`` passes), so pushing the
  DB expiry forward is sufficient and no router I/O happens here. That also
  means the whole run can share one short transaction.
* Currently-active customers are credited by default. When the reseller opts
  in, customers whose paid time expired during or after the outage are revived
  from ``now`` and re-provisioned after the DB transaction commits. Router I/O
  never happens while this service holds a pooled connection.
* No ``CustomerPayment`` is written — the credit is free time, not money, so
  revenue/commission aggregates are untouched by design. The audit trail
  lives in ``outage_compensations`` / ``outage_compensation_items``.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional, Sequence

from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import settings
from app.services.customer_grace import access_floor, has_access_time
from app.services.outage_reprovision import (
    REPROVISION_FAILED,
    REPROVISION_PENDING,
    REPROVISION_ROUTER_OFFLINE,
    schedule_reprovision,
)
from app.db.models import (
    Customer,
    CustomerStatus,
    CustomerUsagePeriod,
    DevicePairing,
    OutageCompensation,
    OutageCompensationItem,
    Router,
    RouterAvailabilityCheck,
    User,
)

import logging

logger = logging.getLogger(__name__)


class OutageCompensationError(ValueError):
    """Validation failure with a message safe to surface to the client."""


class OutageOverlapError(OutageCompensationError):
    """A previous run already covers (part of) this window — needs explicit override."""


class OutageWindowMismatch(OutageCompensationError):
    """The window does not match the router's own recorded outage — needs explicit override."""


# Two concurrent apply requests for one reseller must not both pass the
# overlap check before either inserts its audit row. PostgreSQL transaction
# advisory locks serialize only this operation and release automatically on
# commit/rollback; SQLite remains a no-op for the test suite.
_OUTAGE_LOCK_NAMESPACE = 1330992205


async def _lock_reseller_outage_runs(db: AsyncSession, reseller_id: int) -> None:
    bind = db.get_bind()
    if bind.dialect.name != "postgresql":
        return
    await db.execute(
        text("SELECT pg_advisory_xact_lock(:namespace, :reseller_id)"),
        {"namespace": _OUTAGE_LOCK_NAMESPACE, "reseller_id": reseller_id},
    )


def _to_naive_utc(dt: datetime) -> datetime:
    """DB stores naive UTC; accept tz-aware input (frontend sends local+offset)."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _validate_window(outage_start: datetime, outage_end: datetime, now: datetime):
    if outage_end <= outage_start:
        raise OutageCompensationError("Outage end must be after outage start")
    # Small tolerance for client/server clock skew on "just ended" outages.
    if outage_end > now + timedelta(minutes=2):
        raise OutageCompensationError(
            "Outage end is in the future — you can only compensate an outage that has ended"
        )
    max_hours = settings.OUTAGE_COMPENSATION_MAX_HOURS
    if outage_end - outage_start > timedelta(hours=max_hours):
        raise OutageCompensationError(
            f"Outage window is longer than the {max_hours}h maximum. "
            "Run separate compensations if the outage really lasted longer."
        )


async def _resolve_routers(
    db: AsyncSession, reseller_id: int, router_ids: Optional[Sequence[int]]
) -> list[Router]:
    stmt = select(Router).where(Router.user_id == reseller_id)
    if router_ids:
        stmt = stmt.where(Router.id.in_(list(router_ids)))
    routers = (await db.execute(stmt)).scalars().all()
    if router_ids:
        missing = set(router_ids) - {r.id for r in routers}
        if missing:
            raise OutageCompensationError(
                f"Router(s) not found or not yours: {sorted(missing)}"
            )
    if not routers:
        raise OutageCompensationError("No routers to compensate")
    return routers


# How far a window may run past the router's own recorded outage before it is
# refused. On 2026-11-25 the assistant credited Dreamplug #2's 08:55 EAT outage
# from 05:55 EAT (a UTC clock time labelled +03:00): four customers got three
# hours they never lost, and the next run overlapped it.
WINDOW_SLACK = timedelta(minutes=30)


def _local(dt: datetime, zone: Optional[str]) -> str:
    """A naive-UTC moment on the reseller's own clock, "Wed 25 Nov 08:55 EAT"."""
    aware = dt.replace(tzinfo=timezone.utc)
    if zone:
        try:
            from zoneinfo import ZoneInfo
            local = aware.astimezone(ZoneInfo(zone))
            return local.strftime("%a %d %b %H:%M ") + (local.tzname() or zone)
        except Exception:  # noqa: BLE001 - an unknown zone falls back to UTC
            pass
    return aware.strftime("%a %d %b %H:%M UTC")


async def _recorded_outages(
    db: AsyncSession, routers: Sequence[Router], outage_start: datetime, outage_end: datetime, now: datetime
) -> dict[int, list[tuple[datetime, datetime, bool]]]:
    """Each router's own recorded outages near the window (naive UTC, and whether the start
    is known: a router already down at the first check looked at went down before it).

    Only routers with checks from before the window are judged: with no record of the
    router being up before it, nothing says the window is wrong."""
    from app.services.router_availability import uptime_outages

    since = outage_start - timedelta(hours=24)
    rows = (await db.execute(
        select(RouterAvailabilityCheck.router_id, RouterAvailabilityCheck.checked_at,
               RouterAvailabilityCheck.is_online, RouterAvailabilityCheck.source)
        .where(RouterAvailabilityCheck.router_id.in_([r.id for r in routers]),
               RouterAvailabilityCheck.checked_at >= since,
               RouterAvailabilityCheck.checked_at <= outage_end + timedelta(hours=6))
        .order_by(RouterAvailabilityCheck.checked_at, RouterAvailabilityCheck.id)
    )).all()
    by_router: dict[int, list[dict]] = {}
    for r in rows:
        by_router.setdefault(r.router_id, []).append(
            {"checked_at": r.checked_at, "is_online": r.is_online, "source": r.source})
    out: dict[int, list[tuple[datetime, datetime]]] = {}
    for router_id, checks in by_router.items():
        if not checks or checks[0]["checked_at"] > outage_start:
            continue
        spans = []
        # down already at the first check looked at: when it really went down is before the record
        down_at_first = not checks[0]["is_online"]
        for o in uptime_outages(checks, now=now)["outages"]:
            start = datetime.fromisoformat(o["started_at"]).replace(tzinfo=None)
            end = datetime.fromisoformat(o["ended_at"]).replace(tzinfo=None) if o.get("ended_at") else now
            if end >= outage_start - WINDOW_SLACK and start <= outage_end + WINDOW_SLACK:
                spans.append((start, end, not (down_at_first and start <= checks[0]["checked_at"])))
        out[router_id] = spans
    return out


async def _window_check(
    db: AsyncSession, reseller_id: int, routers: Sequence[Router], explicit: bool,
    outage_start: datetime, outage_end: datetime, now: datetime,
) -> tuple[Optional[str], list[dict]]:
    """Compare the window with the named routers' own recorded outages.

    Returns (warning or None, the recorded outages in the reseller's local time). Only for
    an outage on named routers: "all my routers" is a town-wide event, not one router's."""
    if not explicit:
        return None, []
    recorded = await _recorded_outages(db, routers, outage_start, outage_end, now)
    if not recorded:
        return None, []
    user = await db.get(User, reseller_id)
    from app.services.markets import reseller_market
    zone = reseller_market(user).timezone if user is not None else None
    names = {r.id: r.name for r in routers}
    listed = [
        {"router_id": rid, "router": names.get(rid),
         "down_from": _local(a, zone) if known else "before " + _local(a, zone),
         "back_at": _local(b, zone) if b < now else "still down",
         "down_from_utc": a.isoformat() + "Z", "down_from_known": known,
         "back_at_utc": b.isoformat() + "Z" if b < now else None}
        for rid, spans in recorded.items() for a, b, known in spans
    ]
    spans = [(a, b) for v in recorded.values() for a, b, _known in v]
    if not spans:
        # every judged router was recorded up through the whole window
        if len(recorded) == len(routers):
            return (f"{', '.join(names[r] for r in recorded)} {'was' if len(recorded) == 1 else 'were'} "
                    f"recorded online for the whole window {_local(outage_start, zone)}–{_local(outage_end, zone)}. "
                    "Check the times."), listed
        return None, listed
    first_down = min(a for a, _ in spans)
    last_back = max(b for _, b in spans)
    problems = []
    if outage_start < first_down - WINDOW_SLACK:
        problems.append(f"the window starts at {_local(outage_start, zone)}, but the router went down at "
                        f"{_local(first_down, zone)}")
    if outage_end > last_back + WINDOW_SLACK:
        problems.append(f"the window ends at {_local(outage_end, zone)}, but the router was back at "
                        f"{_local(last_back, zone)}")
    if not problems:
        return None, listed
    return ("The outage window does not match the router's own record: " + "; ".join(problems)
            + ". Use the recorded times."), listed


def _credit_seconds(customer: Customer, outage_start: datetime, outage_end: datetime) -> int:
    """Downtime this customer is owed: the outage window, clamped at both ends
    to the time they were actually paying for.

    Start clamp: someone registered mid-outage only lost the tail.
    End clamp: someone whose subscription ran out *during* the outage only lost
    the hours up to their expiry -- they were not paying for the rest of the
    dark window, so crediting it would be a gift, not a refund.
    """
    start = outage_start
    if customer.created_at and customer.created_at > start:
        start = customer.created_at
    end = outage_end
    if customer.expiry and customer.expiry < end:
        end = customer.expiry
    return max(0, int((end - start).total_seconds()))


async def _collect(
    db: AsyncSession,
    reseller_id: int,
    router_id_list: list[int],
    outage_start: datetime,
    outage_end: datetime,
    now: datetime,
    exclude_customer_ids: Optional[Sequence[int]] = None,
):
    """Load affected (credit-eligible) and skipped-expired customers."""
    excluded = set(exclude_customer_ids or [])

    base = (
        select(Customer)
        .options(selectinload(Customer.plan))
        .where(
            Customer.user_id == reseller_id,
            Customer.router_id.in_(router_id_list),
            # Companion devices mirror their owner's expiry; credited via the owner.
            Customer.subscription_owner_id.is_(None),
            Customer.expiry.isnot(None),
        )
    )

    # NULL created_at (some imported customers) must not silently exclude a
    # row — treat unknown creation time as "existed before the outage ended".
    existed_before_end = or_(
        Customer.created_at.is_(None), Customer.created_at < outage_end
    )

    affected = (
        (
            await db.execute(
                base.where(
                    Customer.status == CustomerStatus.ACTIVE,
                    Customer.expiry > access_floor(now),
                    # Bought after the power came back -> not affected.
                    existed_before_end,
                ).order_by(Customer.id)
            )
        )
        .scalars()
        .all()
    )
    # Still connected, counting a reseller grace period: their credit extends
    # the paid expiry like any active customer's, so the billing date holds.
    affected = [
        c for c in affected if c.id not in excluded and has_access_time(c, now)
    ]
    affected_ids = {c.id for c in affected}

    skipped_expired = (
        (
            await db.execute(
                base.where(
                    Customer.expiry > outage_start,
                    Customer.expiry <= now,
                    # A paused customer's expiry is the pause moment, not a
                    # lapse: reviving them would undo the pause.
                    Customer.paused_at.is_(None),
                    existed_before_end,
                ).order_by(Customer.id)
            )
        )
        .scalars()
        .all()
    )
    # The exclusion list has to reach this group too: now that expired
    # customers can be revived, unticking one in the preview must actually
    # keep them out of the run rather than being silently ignored.
    skipped_expired = [
        c for c in skipped_expired if c.id not in excluded and c.id not in affected_ids
    ]
    return affected, skipped_expired


async def _overlapping_runs(
    db: AsyncSession,
    reseller_id: int,
    router_id_list: list[int],
    outage_start: datetime,
    outage_end: datetime,
) -> list[OutageCompensation]:
    """Previous compensation runs whose window AND router set overlap this one
    (the double-apply / double-click guard)."""
    rows = (
        (
            await db.execute(
                select(OutageCompensation).where(
                    OutageCompensation.user_id == reseller_id,
                    OutageCompensation.outage_start < outage_end,
                    OutageCompensation.outage_end > outage_start,
                )
            )
        )
        .scalars()
        .all()
    )
    wanted = set(router_id_list)
    return [r for r in rows if wanted & set(r.router_ids or [])]


def _customer_row(c: Customer, credit: int) -> dict:
    return {
        "customer_id": c.id,
        "name": c.name,
        "phone": c.phone,
        "router_id": c.router_id,
        "plan_name": c.plan.name if c.plan else None,
        "connection_type": (
            c.plan.connection_type.value if c.plan and c.plan.connection_type else None
        ),
        "expiry": c.expiry.isoformat() if c.expiry else None,
        "credited_seconds": credit,
        "new_expiry": (c.expiry + timedelta(seconds=credit)).isoformat()
        if c.expiry
        else None,
    }


def _revival_row(c: Customer, credit: int, now: datetime) -> dict:
    """An expired customer's row.

    Note the different expiry arithmetic: adding the credit to an expiry that
    is already in the past would hand them time that has itself already
    elapsed -- a "compensation" worth nothing. Their lost hours are instead
    granted from now, which is what restores what the outage actually took.
    """
    return {
        "customer_id": c.id,
        "name": c.name,
        "phone": c.phone,
        "router_id": c.router_id,
        "plan_name": c.plan.name if c.plan else None,
        "connection_type": (
            c.plan.connection_type.value if c.plan and c.plan.connection_type else None
        ),
        "expiry": c.expiry.isoformat() if c.expiry else None,
        "credited_seconds": credit,
        "new_expiry": (now + timedelta(seconds=credit)).isoformat(),
        "was_expired": True,
    }


def _skipped_row(c: Customer) -> dict:
    return {
        "customer_id": c.id,
        "name": c.name,
        "phone": c.phone,
        "router_id": c.router_id,
        "expiry": c.expiry.isoformat() if c.expiry else None,
    }


async def preview_outage_compensation(
    db: AsyncSession,
    *,
    reseller_id: int,
    outage_start: datetime,
    outage_end: datetime,
    router_ids: Optional[Sequence[int]] = None,
    exclude_customer_ids: Optional[Sequence[int]] = None,
    include_expired: bool = False,
) -> dict:
    """Dry run: who would be credited and by how much. No writes."""
    now = datetime.utcnow()
    outage_start = _to_naive_utc(outage_start)
    outage_end = _to_naive_utc(outage_end)
    _validate_window(outage_start, outage_end, now)

    routers = await _resolve_routers(db, reseller_id, router_ids)
    router_id_list = [r.id for r in routers]
    window_warning, recorded = await _window_check(
        db, reseller_id, routers, bool(router_ids), outage_start, outage_end, now)

    affected, skipped_expired = await _collect(
        db, reseller_id, router_id_list, outage_start, outage_end, now,
        exclude_customer_ids,
    )
    overlaps = await _overlapping_runs(
        db, reseller_id, router_id_list, outage_start, outage_end
    )

    customers = [
        _customer_row(c, _credit_seconds(c, outage_start, outage_end)) for c in affected
    ]

    # Expired customers are shown either way so the reseller can see who the
    # outage stranded; include_expired decides whether they are acted on.
    expired_rows = [
        _revival_row(c, _credit_seconds(c, outage_start, outage_end), now)
        for c in skipped_expired
    ]
    expired_rows = [r for r in expired_rows if r["credited_seconds"] > 0]

    # Counts and totals are computed over everyone; only the rows sent for
    # display are capped. A town-wide outage on a large reseller would
    # otherwise ship thousands of rows to a phone browser, which is where this
    # actually hurts -- the server side of building them is cheap.
    total_customers = len(customers)
    total_expired = len(expired_rows)
    total_seconds = sum(c["credited_seconds"] for c in customers)
    cap = settings.OUTAGE_COMPENSATION_PREVIEW_ROWS
    customers_truncated = total_customers > cap
    expired_truncated = total_expired > cap

    return {
        "outage_start": outage_start.isoformat(),
        "outage_end": outage_end.isoformat(),
        "outage_seconds": int((outage_end - outage_start).total_seconds()),
        "routers": [{"id": r.id, "name": r.name} for r in routers],
        # the named routers' own recorded outages, and what does not match them
        "recorded_outages": recorded,
        "window_warning": window_warning,
        "customers": customers[:cap],
        "total_customers": total_customers,
        "customers_truncated": customers_truncated,
        "total_seconds_credited": total_seconds,
        "include_expired": include_expired,
        "expired_customers": expired_rows[:cap],
        "total_expired": total_expired,
        "expired_truncated": expired_truncated,
        "preview_row_cap": cap,
        # Backwards-compatible view: with include_expired these are no longer
        # skipped, so the list is empty rather than misleading.
        "skipped_expired": (
            [] if include_expired else [_skipped_row(c) for c in skipped_expired]
        ),
        "already_compensated": [
            {
                "id": r.id,
                "outage_start": r.outage_start.isoformat(),
                "outage_end": r.outage_end.isoformat(),
                "customers_credited": r.customers_credited,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in overlaps
        ],
    }


async def apply_outage_compensation(
    db: AsyncSession,
    *,
    reseller_id: int,
    outage_start: datetime,
    outage_end: datetime,
    router_ids: Optional[Sequence[int]] = None,
    exclude_customer_ids: Optional[Sequence[int]] = None,
    note: Optional[str] = None,
    allow_duplicate: bool = False,
    include_expired: bool = False,
    ignore_router_record: bool = False,
) -> dict:
    """Credit every affected customer with the downtime.

    All DB work happens in one short transaction which is committed here. When
    ``include_expired`` revives customers the cleanup cron already removed from
    their router, the router writes needed to actually restore their internet
    are handed to ``outage_reprovision`` *after* that commit -- never inline,
    so no pooled connection is held across RouterOS I/O.
    """
    now = datetime.utcnow()
    outage_start = _to_naive_utc(outage_start)
    outage_end = _to_naive_utc(outage_end)
    _validate_window(outage_start, outage_end, now)

    routers = await _resolve_routers(db, reseller_id, router_ids)
    router_id_list = [r.id for r in routers]
    if not ignore_router_record:
        window_warning, _ = await _window_check(
            db, reseller_id, routers, bool(router_ids), outage_start, outage_end, now)
        if window_warning:
            raise OutageWindowMismatch(
                window_warning + " Only if the person says customers really lost service outside the "
                "router's record, send ignore_router_record=true.")

    await _lock_reseller_outage_runs(db, reseller_id)
    overlaps = await _overlapping_runs(
        db, reseller_id, router_id_list, outage_start, outage_end
    )
    if overlaps and not allow_duplicate:
        first = overlaps[0]
        raise OutageOverlapError(
            "An overlapping compensation was already applied on "
            f"{first.created_at:%Y-%m-%d %H:%M} UTC for "
            f"{first.outage_start:%Y-%m-%d %H:%M}–{first.outage_end:%H:%M} "
            f"({first.customers_credited} customers). "
            "Pass allow_duplicate=true to apply anyway."
        )

    affected, skipped_expired = await _collect(
        db, reseller_id, router_id_list, outage_start, outage_end, now,
        exclude_customer_ids,
    )

    run = OutageCompensation(
        user_id=reseller_id,
        router_ids=router_id_list,
        outage_start=outage_start,
        outage_end=outage_end,
        note=note,
        include_expired=include_expired,
    )
    db.add(run)
    await db.flush()

    credited_rows: list[dict] = []
    total_seconds = 0
    owner_new_expiry: dict[int, datetime] = {}

    for customer in affected:
        credit = _credit_seconds(customer, outage_start, outage_end)
        if credit <= 0:
            continue
        credited_row = _customer_row(customer, credit)
        expiry_before = customer.expiry
        customer.expiry = customer.expiry + timedelta(seconds=credit)
        owner_new_expiry[customer.id] = customer.expiry
        total_seconds += credit
        db.add(
            OutageCompensationItem(
                compensation_id=run.id,
                customer_id=customer.id,
                customer_name=customer.name,
                router_id=customer.router_id,
                seconds_credited=credit,
                expiry_before=expiry_before,
                expiry_after=customer.expiry,
            )
        )
        credited_rows.append(credited_row)

    # --- revive customers the outage stranded -------------------------------
    # Their expiry is in the past, so unlike an active customer the credit is
    # granted from now (see _revival_row). They also need putting back on the
    # router, which is queued after the commit below.
    revived_rows: list[dict] = []
    reprovision_item_ids: list[int] = []
    new_items: list[OutageCompensationItem] = []
    if include_expired:
        for customer in skipped_expired:
            credit = _credit_seconds(customer, outage_start, outage_end)
            if credit <= 0:
                continue
            revived_row = _revival_row(customer, credit, now)
            expiry_before = customer.expiry
            customer.expiry = now + timedelta(seconds=credit)
            customer.status = CustomerStatus.ACTIVE
            owner_new_expiry[customer.id] = customer.expiry
            total_seconds += credit
            item = OutageCompensationItem(
                compensation_id=run.id,
                customer_id=customer.id,
                customer_name=customer.name,
                router_id=customer.router_id,
                seconds_credited=credit,
                expiry_before=expiry_before,
                expiry_after=customer.expiry,
                was_expired=True,
                reprovision_state=REPROVISION_PENDING,
            )
            db.add(item)
            new_items.append(item)
            revived_rows.append(revived_row)

    # One round trip for the whole group. Flushing per customer inside the
    # loop cost a DB round trip each, which on a big outage is the difference
    # between one short transaction and a long one holding a pooled
    # connection while it chats.
    if new_items:
        await db.flush()
        reprovision_item_ids = [i.id for i in new_items]

    owner_ids = list(owner_new_expiry.keys())
    companion_ids: list[int] = []
    companions_updated = 0
    if owner_ids:
        # Companion devices share the owner's subscription — mirror the new
        # expiry onto their Customer rows and active share pairings so the
        # cleanup cron and pairing checks agree with the owner.
        companions = (
            (
                await db.execute(
                    select(Customer).where(
                        Customer.subscription_owner_id.in_(owner_ids),
                        Customer.status == CustomerStatus.ACTIVE,
                    )
                )
            )
            .scalars()
            .all()
        )
        for comp in companions:
            comp.expiry = owner_new_expiry[comp.subscription_owner_id]
            companion_ids.append(comp.id)
            companions_updated += 1

        pairings = (
            (
                await db.execute(
                    select(DevicePairing).where(
                        DevicePairing.subscription_owner_customer_id.in_(owner_ids),
                        DevicePairing.is_subscription_share == True,  # noqa: E712
                        DevicePairing.is_active == True,  # noqa: E712
                    )
                )
            )
            .scalars()
            .all()
        )
        for pairing in pairings:
            pairing.expires_at = owner_new_expiry[pairing.subscription_owner_customer_id]

        # Usage periods are anchored to expiry — shift the open period's end by
        # the same credit so data-cap accounting stays aligned with the cycle.
        open_periods = (
            (
                await db.execute(
                    select(CustomerUsagePeriod).where(
                        CustomerUsagePeriod.customer_id.in_(owner_ids),
                        CustomerUsagePeriod.closed_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        for period in open_periods:
            period.period_end = owner_new_expiry[period.customer_id]

    run.customers_credited = len(credited_rows) + len(revived_rows)
    run.customers_reactivated = len(revived_rows)
    run.total_seconds_credited = total_seconds
    await db.commit()

    # --- transaction is closed: only now do we touch routers ----------------
    # Detached, so the reseller's request does not wait on hardware that may
    # still be dark. Each customer's outcome lands on its item row.
    if reprovision_item_ids:
        schedule_reprovision(reprovision_item_ids)
    # Routers that remove their own expired customers hold each deadline in
    # the binding; move the credited ones later (only ever later).
    if owner_ids:
        from app.services.expiry_tag_sync import schedule_expiry_tag_sync

        schedule_expiry_tag_sync(
            owner_ids + companion_ids, f"outage compensation run {run.id}"
        )

    logger.info(
        "[OUTAGE-COMP] Reseller %s credited %s customer(s) %ss total for outage "
        "%s..%s on routers %s (run %s)",
        reseller_id,
        len(credited_rows),
        total_seconds,
        outage_start.isoformat(),
        outage_end.isoformat(),
        router_id_list,
        run.id,
    )

    return {
        "compensation_id": run.id,
        "outage_start": outage_start.isoformat(),
        "outage_end": outage_end.isoformat(),
        "routers": [{"id": r.id, "name": r.name} for r in routers],
        "customers_credited": len(credited_rows) + len(revived_rows),
        "total_seconds_credited": total_seconds,
        "companion_devices_updated": companions_updated,
        "customers": credited_rows,
        "include_expired": include_expired,
        "customers_reactivated": len(revived_rows),
        "reactivated": revived_rows,
        # Revived customers are queued for re-provisioning; until that
        # finishes they have paid time but are not yet back on the router.
        "reprovisioning_queued": len(reprovision_item_ids),
        "skipped_expired": (
            [] if include_expired else [_skipped_row(c) for c in skipped_expired]
        ),
    }


async def list_outage_compensations(
    db: AsyncSession, *, reseller_id: int, limit: int = 50
) -> list[dict]:
    """Recent compensation runs for this reseller, newest first."""
    runs = (
        (
            await db.execute(
                select(OutageCompensation)
                .where(OutageCompensation.user_id == reseller_id)
                .order_by(OutageCompensation.created_at.desc(), OutageCompensation.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "outage_start": r.outage_start.isoformat(),
            "outage_end": r.outage_end.isoformat(),
            "router_ids": r.router_ids,
            "customers_credited": r.customers_credited,
            "total_seconds_credited": r.total_seconds_credited,
            "note": r.note,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in runs
    ]


async def get_outage_compensation(
    db: AsyncSession, *, reseller_id: int, compensation_id: int
) -> Optional[dict]:
    """One run plus its per-customer rows, or None if it isn't this reseller's.

    The re-provisioning outcome is per customer on purpose: after a power cut
    some routers are back and some are not, so "the run succeeded" is rarely
    true of everybody in it.
    """
    run = (
        await db.execute(
            select(OutageCompensation).where(
                OutageCompensation.id == compensation_id,
                OutageCompensation.user_id == reseller_id,
            )
        )
    ).scalar_one_or_none()
    if run is None:
        return None

    items = (
        (
            await db.execute(
                select(OutageCompensationItem)
                .where(OutageCompensationItem.compensation_id == run.id)
                .order_by(OutageCompensationItem.id)
            )
        )
        .scalars()
        .all()
    )

    return {
        "id": run.id,
        "outage_start": run.outage_start.isoformat(),
        "outage_end": run.outage_end.isoformat(),
        "router_ids": run.router_ids,
        "customers_credited": run.customers_credited,
        "customers_reactivated": run.customers_reactivated,
        "include_expired": run.include_expired,
        "total_seconds_credited": run.total_seconds_credited,
        "note": run.note,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "items": [
            {
                "id": i.id,
                "customer_id": i.customer_id,
                "customer_name": i.customer_name,
                "router_id": i.router_id,
                "seconds_credited": i.seconds_credited,
                "expiry_before": i.expiry_before.isoformat() if i.expiry_before else None,
                "expiry_after": i.expiry_after.isoformat() if i.expiry_after else None,
                "was_expired": bool(i.was_expired),
                "reprovision_state": i.reprovision_state,
                "reprovision_error": i.reprovision_error,
                "reprovision_attempted_at": (
                    i.reprovision_attempted_at.isoformat()
                    if i.reprovision_attempted_at
                    else None
                ),
            }
            for i in items
        ],
    }


async def list_retryable_items(
    db: AsyncSession, *, reseller_id: int, compensation_id: int
) -> Optional[list[int]]:
    """Item ids whose router write still needs doing.

    Returns None when the run isn't this reseller's. Only revived customers who
    did not get back online qualify -- a success is never re-pushed, and the
    time credit is never re-applied by this path.
    """
    run = (
        await db.execute(
            select(OutageCompensation).where(
                OutageCompensation.id == compensation_id,
                OutageCompensation.user_id == reseller_id,
            )
        )
    ).scalar_one_or_none()
    if run is None:
        return None

    rows = (
        (
            await db.execute(
                select(OutageCompensationItem.id).where(
                    OutageCompensationItem.compensation_id == run.id,
                    OutageCompensationItem.was_expired == True,  # noqa: E712
                    OutageCompensationItem.customer_id.isnot(None),
                    OutageCompensationItem.reprovision_state.in_(
                        [
                            REPROVISION_PENDING,
                            REPROVISION_FAILED,
                            REPROVISION_ROUTER_OFFLINE,
                        ]
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    return list(rows)
