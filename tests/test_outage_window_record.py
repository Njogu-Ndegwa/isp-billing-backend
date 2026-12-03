"""An outage window that does not match the router's own record is refused.

2026-11-25: Dreamplug #2 went down at 08:55 EAT; the assistant credited it from 05:55 EAT
(a UTC clock time labelled +03:00), so four customers got three hours they never lost and
the next run overlapped it. Apply now refuses a window that runs more than 30 minutes past
a named router's recorded outage; preview shows the record and the mismatch."""
from datetime import datetime, timedelta

import pytest

from app.db.models import CustomerStatus, RouterAvailabilityCheck
from app.services.outage_compensation import (
    OutageWindowMismatch,
    apply_outage_compensation,
    preview_outage_compensation,
)
from tests.factories import make_customer, make_plan, make_reseller, make_router

pytestmark = pytest.mark.asyncio


async def _setup(db):
    """A router up for hours, down from 4 h ago to 2 h ago (server checks every 5 min), up since."""
    reseller = await make_reseller(db)
    plan = await make_plan(db, reseller)
    router = await make_router(db, reseller, name="Dreamplug #2")
    await make_customer(db, reseller, plan, router, status=CustomerStatus.ACTIVE,
                        expiry=datetime.utcnow() + timedelta(days=10),
                        created_at=datetime.utcnow() - timedelta(days=5))
    now = datetime.utcnow()
    down_from, back_at = now - timedelta(hours=4), now - timedelta(hours=2)
    t = now - timedelta(hours=12)
    while t < now:
        db.add(RouterAvailabilityCheck(router_id=router.id, checked_at=t, source="health_check",
                                       is_online=not (down_from <= t < back_at)))
        t += timedelta(minutes=5)
    await db.commit()
    return reseller, router, down_from, back_at


async def test_a_window_hours_before_the_router_went_down_is_refused(db):
    reseller, router, down_from, back_at = await _setup(db)
    early = down_from - timedelta(hours=3)          # the UTC-as-local slip
    with pytest.raises(OutageWindowMismatch, match="went down at"):
        await apply_outage_compensation(db, reseller_id=reseller.id, outage_start=early,
                                        outage_end=back_at, router_ids=[router.id])

    preview = await preview_outage_compensation(db, reseller_id=reseller.id, outage_start=early,
                                                outage_end=back_at, router_ids=[router.id])
    assert "went down at" in preview["window_warning"]
    [rec] = preview["recorded_outages"]
    assert rec["router"] == "Dreamplug #2" and rec["down_from"].endswith("EAT")


async def test_the_recorded_window_applies(db):
    reseller, router, down_from, back_at = await _setup(db)
    preview = await preview_outage_compensation(db, reseller_id=reseller.id, outage_start=down_from,
                                                outage_end=back_at, router_ids=[router.id])
    assert preview["window_warning"] is None
    result = await apply_outage_compensation(db, reseller_id=reseller.id, outage_start=down_from,
                                             outage_end=back_at, router_ids=[router.id])
    assert result["customers_credited"] == 1


async def test_an_end_long_after_the_router_came_back_is_refused(db):
    reseller, router, down_from, back_at = await _setup(db)
    with pytest.raises(OutageWindowMismatch, match="was back at"):
        await apply_outage_compensation(db, reseller_id=reseller.id, outage_start=down_from,
                                        outage_end=back_at + timedelta(hours=1, minutes=30),
                                        router_ids=[router.id])


async def test_the_person_can_override_it(db):
    reseller, router, down_from, back_at = await _setup(db)
    result = await apply_outage_compensation(db, reseller_id=reseller.id, outage_start=down_from - timedelta(hours=3),
                                             outage_end=back_at, router_ids=[router.id],
                                             ignore_router_record=True)
    assert result["customers_credited"] == 1


async def test_no_record_or_all_routers_is_not_judged(db):
    reseller = await make_reseller(db)
    plan = await make_plan(db, reseller)
    router = await make_router(db, reseller)
    await make_customer(db, reseller, plan, router, status=CustomerStatus.ACTIVE,
                        expiry=datetime.utcnow() + timedelta(days=10),
                        created_at=datetime.utcnow() - timedelta(days=5))
    start, end = datetime.utcnow() - timedelta(hours=6), datetime.utcnow() - timedelta(hours=3)
    # no availability history for this router
    result = await apply_outage_compensation(db, reseller_id=reseller.id, outage_start=start, outage_end=end,
                                             router_ids=[router.id])
    assert result["customers_credited"] == 1


async def test_a_window_while_the_router_was_up_throughout_is_refused(db):
    reseller, router, down_from, back_at = await _setup(db)
    with pytest.raises(OutageWindowMismatch, match="online for the whole window"):
        await apply_outage_compensation(db, reseller_id=reseller.id,
                                        outage_start=down_from - timedelta(hours=7),
                                        outage_end=down_from - timedelta(hours=5), router_ids=[router.id])


async def test_the_api_refuses_it_with_400_not_409(db, monkeypatch):
    """409 would get the assistant's Do it anyway card, which sets allow_duplicate: the fix is the window."""
    from fastapi import HTTPException

    from app.api import outage_compensation_routes as routes

    reseller, router, down_from, back_at = await _setup(db)

    async def _me(_token, _db):
        return reseller
    monkeypatch.setattr(routes, "get_current_user", _me)
    monkeypatch.setattr(routes, "enforce_active_subscription", lambda _u: None)
    request = routes.OutageApplyRequest(outage_start=down_from - timedelta(hours=3), outage_end=back_at,
                                        router_ids=[router.id])
    with pytest.raises(HTTPException) as err:
        await routes.apply_outage(request, db=db, token="t")
    assert err.value.status_code == 400 and "recorded times" in err.value.detail


async def test_a_router_down_before_the_record_says_so(db):
    """Down at every check looked at (24 h back): the start is not known, so it is not stated as fact."""
    reseller = await make_reseller(db)
    plan = await make_plan(db, reseller)
    router = await make_router(db, reseller)
    now = datetime.utcnow()
    t = now - timedelta(hours=30)
    while t < now:
        db.add(RouterAvailabilityCheck(router_id=router.id, checked_at=t, source="health_check", is_online=False))
        t += timedelta(minutes=5)
    await db.commit()
    preview = await preview_outage_compensation(db, reseller_id=reseller.id, outage_start=now - timedelta(hours=5),
                                                outage_end=now - timedelta(hours=1), router_ids=[router.id])
    assert preview["window_warning"] is None
    [rec] = preview["recorded_outages"]
    assert rec["down_from"].startswith("before ") and rec["down_from_known"] is False
    assert rec["back_at"] == "still down" and rec["back_at_utc"] is None
