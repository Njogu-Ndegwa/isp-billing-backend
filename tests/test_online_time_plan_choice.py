"""Portal settings: which plans the online-time setting applies to."""
import pytest

import app.api.portal_routes as pr
from app.api.portal_routes import PortalSettingsUpdate, update_portal_settings
from app.db.models import SubscriptionStatus
from tests.factories import make_plan, make_reseller


@pytest.fixture
def as_user(monkeypatch):
    holder = {}

    async def _fake(token, db):
        return holder["user"]

    monkeypatch.setattr(pr, "get_current_user", _fake)
    return holder


async def _save(db, **kw):
    return await update_portal_settings(request=PortalSettingsUpdate(**kw), db=db, token="t")


async def test_all_plans_by_default(db, as_user):
    as_user["user"] = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    result = await _save(db, count_online_time_only=True)
    assert result["settings"]["online_time_plan_ids"] is None


async def test_keeps_only_the_resellers_own_plans(db, as_user):
    me = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    other = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    mine = await make_plan(db, me)
    theirs = await make_plan(db, other)
    as_user["user"] = me

    result = await _save(db, online_time_plan_ids=[mine.id, theirs.id, mine.id])
    assert result["settings"]["online_time_plan_ids"] == [mine.id]
    assert "online_time_plan_ids" in result["updated_fields"]


async def test_null_goes_back_to_all_plans(db, as_user):
    me = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    plan = await make_plan(db, me)
    as_user["user"] = me
    await _save(db, online_time_plan_ids=[plan.id])

    result = await _save(db, online_time_plan_ids=None)
    assert result["settings"]["online_time_plan_ids"] is None


async def test_other_saves_leave_the_choice_alone(db, as_user):
    me = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    plan = await make_plan(db, me)
    as_user["user"] = me
    await _save(db, online_time_plan_ids=[plan.id])

    result = await _save(db, show_ads=True)
    assert result["settings"]["online_time_plan_ids"] == [plan.id]
