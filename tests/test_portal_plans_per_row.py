"""Portal settings: packages per row on phones (`portal_settings.plans_per_row`).

A reseller wanted three packages side by side on phones, like a competitor's
login page, without changing anyone else's portal. NULL keeps the portal's
default responsive grid; 2 or 3 is what the portal client applies on phones.
"""
import pytest
from pydantic import ValidationError

import app.api.portal_routes as pr
from app.api.portal_routes import PortalSettingsUpdate, update_portal_settings
from app.api.public_routes import get_portal_data
from app.db.models import SubscriptionStatus
from app.services.plan_cache import invalidate_plan_cache
from tests.factories import make_plan, make_reseller, make_router


@pytest.fixture
def as_user(monkeypatch):
    holder = {}

    async def _fake(token, db):
        return holder["user"]

    monkeypatch.setattr(pr, "get_current_user", _fake)
    return holder


async def _save(db, **kw):
    return await update_portal_settings(request=PortalSettingsUpdate(**kw), db=db, token="t")


async def _public_settings(db, router):
    await invalidate_plan_cache()
    payload = await get_portal_data(identity=router.identity, db=db)
    return payload["portal_settings"]


async def test_default_is_unset_so_portals_do_not_change_on_deploy(db, as_user):
    reseller = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    site = await make_router(db, reseller, identity="ppr-default")
    await make_plan(db, reseller)

    assert (await _public_settings(db, site))["plans_per_row"] is None


async def test_three_per_row_reaches_the_portal(db, as_user):
    reseller = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    site = await make_router(db, reseller, identity="ppr-three")
    await make_plan(db, reseller)
    as_user["user"] = reseller

    result = await _save(db, plans_per_row=3)

    assert result["settings"]["plans_per_row"] == 3
    assert "plans_per_row" in result["updated_fields"]
    assert (await _public_settings(db, site))["plans_per_row"] == 3


async def test_only_that_reseller_changes(db, as_user):
    me = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    other = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    other_site = await make_router(db, other, identity="ppr-other")
    await make_plan(db, other)
    as_user["user"] = me

    await _save(db, plans_per_row=3)

    assert (await _public_settings(db, other_site))["plans_per_row"] is None


async def test_explicit_null_goes_back_to_the_default_grid(db, as_user):
    as_user["user"] = await make_reseller(db, subscription_status=SubscriptionStatus.ACTIVE)
    await _save(db, plans_per_row=3)

    result = await _save(db, plans_per_row=None)

    assert result["settings"]["plans_per_row"] is None
    assert "plans_per_row" in result["updated_fields"]


@pytest.mark.parametrize("bad", [0, 1, 4, 10])
def test_only_two_or_three_are_accepted(bad):
    with pytest.raises(ValidationError):
        PortalSettingsUpdate(plans_per_row=bad)
