"""Free setup window for new PPPoE customers (Dennis, 7 Dec 2026).

A reseller can turn on "new PPPoE customers start online for N minutes": the
customer is ACTIVE with expiry now + N, pushed to the router, and no payment
row is written (the window is free, for installation/maintenance). Off by
default; hotspot customers are never affected.

Real app: the settings API and /api/customers/register, router faked.
"""

from datetime import datetime, timedelta

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.api import customer_routes
from app.api.auth_routes import login_token_claims
from app.db.models import (
    ConnectionType,
    Customer,
    CustomerEvent,
    CustomerPayment,
    CustomerStatus,
)
from app.services import staff_access
from app.services.auth import create_access_token
from tests.factories import make_plan, make_reseller, make_router

pytestmark = pytest.mark.asyncio


def _bearer(owner):
    token = create_access_token(login_token_claims(owner), timedelta(hours=1))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def pushed(monkeypatch):
    staff_access.reset_cache()
    calls = []

    async def _provision(payload):
        calls.append(payload)
        return {"success": True}

    async def _no_alert(*_a, **_k):
        pass

    from app.services import customer_notifications

    monkeypatch.setattr(customer_routes, "call_pppoe_provision", _provision)
    monkeypatch.setattr(staff_access, "alert_owner", _no_alert)
    monkeypatch.setattr(customer_notifications, "spawn_welcome_message", lambda *_a, **_k: None)
    yield calls
    staff_access.reset_cache()


@pytest_asyncio.fixture
async def client(engine):
    import main
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as value:
        yield value


async def _register(client, owner, plan, router, phone="0712345678"):
    response = await client.post(
        "/api/customers/register",
        headers=_bearer(owner),
        json={"name": "New client", "phone": phone, "plan_id": plan.id, "router_id": router.id},
    )
    assert response.status_code == 200, response.text
    return response.json()


async def test_setting_is_off_by_default_and_round_trips(client, db):
    owner = await make_reseller(db)

    got = await client.get("/api/pppoe/setup-window", headers=_bearer(owner))
    assert got.status_code == 200, got.text
    assert got.json()["enabled"] is False
    assert got.json()["minutes"] == 60

    put = await client.put(
        "/api/pppoe/setup-window", headers=_bearer(owner), json={"enabled": True, "minutes": 30},
    )
    assert put.status_code == 200, put.text
    assert put.json()["enabled"] is True and put.json()["minutes"] == 30

    again = await client.get("/api/pppoe/setup-window", headers=_bearer(owner))
    assert again.json()["enabled"] is True and again.json()["minutes"] == 30


@pytest.mark.parametrize("minutes", [0, 4, 24 * 60 + 1])
async def test_minutes_out_of_range_are_rejected(client, db, minutes):
    owner = await make_reseller(db)
    response = await client.put(
        "/api/pppoe/setup-window", headers=_bearer(owner), json={"enabled": True, "minutes": minutes},
    )
    assert response.status_code == 422


async def test_off_new_pppoe_customer_stays_inactive(client, db, pushed):
    owner = await make_reseller(db)
    router = await make_router(db, owner)
    plan = await make_plan(db, owner, price=1500, connection_type=ConnectionType.PPPOE)

    body = await _register(client, owner, plan, router)

    assert body["status"] == "inactive"
    assert body["expiry"] is None
    assert pushed == []


async def test_on_new_pppoe_customer_is_online_for_the_window_for_free(client, db, pushed):
    owner = await make_reseller(db)
    router = await make_router(db, owner)
    plan = await make_plan(db, owner, price=1500, connection_type=ConnectionType.PPPOE)
    await client.put(
        "/api/pppoe/setup-window", headers=_bearer(owner), json={"enabled": True, "minutes": 30},
    )

    before = datetime.utcnow()
    body = await _register(client, owner, plan, router)

    assert body["status"] == "active"
    expiry = datetime.fromisoformat(body["expiry"])
    assert before + timedelta(minutes=29) <= expiry <= datetime.utcnow() + timedelta(minutes=31)

    # Pushed to the router with the login the customer will use.
    assert len(pushed) == 1
    assert pushed[0]["pppoe_username"] == body["pppoe_username"]

    # Free: no payment row at all, so nothing counts as revenue.
    payments = (await db.execute(
        select(CustomerPayment).where(CustomerPayment.customer_id == body["id"])
    )).scalars().all()
    assert payments == []

    customer = await db.get(Customer, body["id"])
    await db.refresh(customer)
    assert customer.status == CustomerStatus.ACTIVE

    events = (await db.execute(
        select(CustomerEvent.event_type).where(CustomerEvent.customer_id == body["id"])
    )).scalars().all()
    assert "pppoe_setup_window" in events


async def test_on_does_not_touch_hotspot_customers(client, db, pushed):
    owner = await make_reseller(db)
    router = await make_router(db, owner)
    plan = await make_plan(db, owner, price=50, connection_type=ConnectionType.HOTSPOT)
    await client.put(
        "/api/pppoe/setup-window", headers=_bearer(owner), json={"enabled": True, "minutes": 30},
    )

    body = await _register(client, owner, plan, router)

    assert body["status"] == "inactive"
    assert body["expiry"] is None
    assert pushed == []


async def test_setting_is_per_reseller(client, db, pushed):
    on = await make_reseller(db)
    off = await make_reseller(db)
    router = await make_router(db, off)
    plan = await make_plan(db, off, price=1500, connection_type=ConnectionType.PPPOE)
    await client.put(
        "/api/pppoe/setup-window", headers=_bearer(on), json={"enabled": True, "minutes": 30},
    )

    body = await _register(client, off, plan, router)

    assert body["status"] == "inactive"
    assert pushed == []
