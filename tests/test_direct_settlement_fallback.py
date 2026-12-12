"""Auto-fallback from direct settlement to platform collection.

On 2026-12-11 M-Pesa rejected about half of the STK payments into two Equity
(247247) resellers' accounts for hours — callback ResultCode 17, "System
internal error." — while they were on direct settlement. Customers could not
pay until the resellers were switched to platform collection by hand.

These tests pin the automatic version of that fix:
  * only merchant-side rejections count (2202, and 17 "System internal
    error"); 17 "Rule limited.", wrong PIN, PIN locked, cancelled do not;
  * the trigger needs >= MIN rejections AND more rejections than completed
    payments inside the window, on DIRECT rows only;
  * the switch is conditional, so a second check never notifies twice;
  * the reseller and the admins hear about it after the switch.
"""

import asyncio
from datetime import datetime, timedelta
from itertools import count
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from app.config import settings
from app.db.models import (
    CollectionMode,
    CustomerStatus,
    DurationUnit,
    MpesaTransaction,
    MpesaTransactionStatus,
    ResellerInboxMessage,
    ResellerPaymentMethod,
    ResellerPaymentMethodType,
    SmsMessage,
    User,
)
from app.services.direct_settlement import SETTLEMENT_DIRECT, SETTLEMENT_PLATFORM
from app.services.direct_settlement_fallback import (
    RESELLER_SMS_CATEGORY,
    check_direct_settlement_fallback,
    is_merchant_side_rejection,
    render_reseller_message,
)
from tests.conftest import running_on_postgres
from tests.factories import (
    make_admin,
    make_customer,
    make_plan,
    make_reseller,
    make_router,
)


SYSTEM_ERROR = ("17", "System internal error.")
RULE_LIMITED = ("17", "Rule limited.")
NO_ACCOUNT = ("2202", "The Account Number you provided is not exist")
_ids = count(1)


@pytest.fixture(autouse=True)
def fallback_settings(monkeypatch):
    monkeypatch.setattr(settings, "DIRECT_FALLBACK_ENABLED", True)
    monkeypatch.setattr(settings, "DIRECT_FALLBACK_WINDOW_MINUTES", 60)
    monkeypatch.setattr(settings, "DIRECT_FALLBACK_MIN_REJECTIONS", 5)
    monkeypatch.setattr(settings, "OPS_ALERT_SMS_PHONE", "")


@pytest.fixture
def sms_spy(monkeypatch):
    spy = AsyncMock()
    monkeypatch.setattr("app.services.sms_dispatch.dispatch_admin_sms_messages", spy)
    return spy


@pytest_asyncio.fixture
async def admin(db):
    return await make_admin(db)


@pytest_asyncio.fixture
async def reseller(db, admin):
    user = await make_reseller(db, support_phone="254700000001")
    user.settlement_mode = SETTLEMENT_DIRECT
    await db.commit()
    pm = ResellerPaymentMethod(
        user_id=user.id,
        method_type=ResellerPaymentMethodType.BANK_ACCOUNT,
        label="Equity",
        is_active=True,
        bank_paybill_number="247247",
        bank_account_number="1234567890123",
    )
    db.add(pm)
    await db.commit()
    return user


async def add_txns(db, reseller_id, n, *, status=MpesaTransactionStatus.failed,
                   code=None, desc=None, mode=CollectionMode.DIRECT,
                   minutes_ago=5, router_id=None):
    when = datetime.utcnow() - timedelta(minutes=minutes_ago)
    for _ in range(n):
        i = next(_ids)
        db.add(MpesaTransaction(
            checkout_request_id=f"ws_CO_FB_{i}",
            phone_number="254712345678",
            amount=10,
            reference=f"ref-{i}",
            reseller_id=reseller_id,
            router_id=router_id,
            collection_mode=mode,
            status=status,
            result_code=code,
            result_desc=desc,
            created_at=when,
            updated_at=when,
        ))
    await db.commit()


async def mode_of(session_factory, user_id):
    async with session_factory() as s:
        return (await s.execute(
            select(User.settlement_mode).where(User.id == user_id)
        )).scalar_one()


async def inbox_count(session_factory, user_id):
    async with session_factory() as s:
        return (await s.execute(
            select(func.count()).select_from(ResellerInboxMessage)
            .where(ResellerInboxMessage.recipient_user_id == user_id)
        )).scalar_one()


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code,desc,expected", [
    ("2202", "The Account Number you provided is not exist", True),
    ("17", "System internal error.", True),
    ("17", "  system INTERNAL error", True),
    ("17", "Rule limited.", False),
    ("17", None, False),
    ("8006", "The security credential is locked", False),
    ("2001", "The initiator information is invalid.", False),
    ("1032", "Request cancelled by user", False),
    ("1037", "DS timeout user cannot be reached", False),
    ("1", "The balance is insufficient for the transaction.", False),
    ("SVC0001", "System internal error", False),
    (None, None, False),
])
def test_merchant_side_classification(code, desc, expected):
    assert is_merchant_side_rejection(code, desc) is expected


def test_message_names_destination_reason_and_switch_back():
    body = render_reseller_message("bank account (paybill 247247)",
                                   "System internal error.", "daily")
    assert "bank account (paybill 247247)" in body
    assert "error: System internal error)" in body
    assert "Bitwave paybill" in body
    assert "nightly payout" in body
    assert "switch back to direct payments yourself in Settings" in body
    assert "withdraw" in render_reseller_message("till 123", None, "manual")


# ---------------------------------------------------------------------------
# Trigger
# ---------------------------------------------------------------------------

async def test_fires_at_threshold_and_notifies(db, session_factory, admin, reseller, sms_spy):
    await add_txns(db, reseller.id, 5, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    await add_txns(db, reseller.id, 2, status=MpesaTransactionStatus.completed, code="0")

    assert await check_direct_settlement_fallback(reseller.id) is True

    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_PLATFORM
    async with session_factory() as s:
        msg = (await s.execute(
            select(ResellerInboxMessage)
            .where(ResellerInboxMessage.recipient_user_id == reseller.id)
        )).scalar_one()
        assert "paybill 247247" in msg.body
        assert "System internal error" in msg.body
        assert msg.sent_sms is True
        sms = (await s.execute(
            select(SmsMessage).where(SmsMessage.category == RESELLER_SMS_CATEGORY)
        )).scalar_one()
        assert sms.recipient_phone == "254700000001"
        admin_msg = (await s.execute(
            select(ResellerInboxMessage)
            .where(ResellerInboxMessage.recipient_user_id == admin.id)
        )).scalar_one()
        assert str(reseller.id) in admin_msg.body
        assert "5 merchant-side" in admin_msg.body and "2 completed" in admin_msg.body
    sms_spy.assert_awaited_once()
    assert sms_spy.await_args.args[0] == [sms.id]


async def test_ops_sms_when_configured(db, session_factory, admin, reseller, sms_spy, monkeypatch):
    monkeypatch.setattr(settings, "OPS_ALERT_SMS_PHONE", "254799999999")
    await add_txns(db, reseller.id, 5, code=NO_ACCOUNT[0], desc=NO_ACCOUNT[1])

    assert await check_direct_settlement_fallback(reseller.id) is True
    async with session_factory() as s:
        phones = (await s.execute(select(SmsMessage.recipient_phone))).scalars().all()
    assert sorted(phones) == ["254700000001", "254799999999"]
    assert len(sms_spy.await_args.args[0]) == 2


async def test_below_threshold_does_not_fire(db, session_factory, reseller, sms_spy):
    await add_txns(db, reseller.id, 4, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT
    sms_spy.assert_not_awaited()


@pytest.mark.parametrize("code,desc", [
    RULE_LIMITED,
    ("8006", "The security credential is locked"),
    ("2001", "The initiator information is invalid."),
    ("1032", "Request cancelled by user"),
])
async def test_customer_side_failures_do_not_fire(db, session_factory, reseller, sms_spy, code, desc):
    await add_txns(db, reseller.id, 20, code=code, desc=desc)
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT
    assert await inbox_count(session_factory, reseller.id) == 0


async def test_does_not_fire_when_completed_keep_up(db, session_factory, reseller, sms_spy):
    await add_txns(db, reseller.id, 6, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    await add_txns(db, reseller.id, 6, status=MpesaTransactionStatus.completed, code="0")
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT


async def test_ignores_system_collected_rows(db, session_factory, reseller, sms_spy):
    await add_txns(db, reseller.id, 10, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1],
                   mode=CollectionMode.SYSTEM_COLLECTED)
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT


async def test_ignores_rejections_outside_window(db, session_factory, reseller, sms_spy):
    await add_txns(db, reseller.id, 10, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1],
                   minutes_ago=90)
    assert await check_direct_settlement_fallback(reseller.id) is False


async def test_ignores_routers_on_resellers_own_daraja_keys(db, session_factory, reseller, sms_spy):
    """Own-keys collection is also stamped DIRECT, but settlement mode does
    not route it — switching would change nothing for those payments."""
    keys = ResellerPaymentMethod(
        user_id=reseller.id,
        method_type=ResellerPaymentMethodType.MPESA_PAYBILL_WITH_KEYS,
        label="own keys", is_active=True, mpesa_shortcode="123456",
    )
    db.add(keys)
    await db.commit()
    router = await make_router(db, reseller, payment_method_id=keys.id)
    await add_txns(db, reseller.id, 10, code=NO_ACCOUNT[0], desc=NO_ACCOUNT[1],
                   router_id=router.id)
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT


async def test_platform_reseller_is_left_alone(db, session_factory, reseller, sms_spy):
    reseller.settlement_mode = SETTLEMENT_PLATFORM
    await db.commit()
    await add_txns(db, reseller.id, 10, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await inbox_count(session_factory, reseller.id) == 0


async def test_idempotent_second_run_does_nothing(db, session_factory, reseller, sms_spy):
    await add_txns(db, reseller.id, 6, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    assert await check_direct_settlement_fallback(reseller.id) is True
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await inbox_count(session_factory, reseller.id) == 1
    sms_spy.assert_awaited_once()


@pytest.mark.skipif(not running_on_postgres(), reason="needs real concurrent connections")
async def test_concurrent_checks_notify_once(db, session_factory, reseller, sms_spy):
    await add_txns(db, reseller.id, 6, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    results = await asyncio.gather(
        *(check_direct_settlement_fallback(reseller.id) for _ in range(4))
    )
    assert results.count(True) == 1
    assert await inbox_count(session_factory, reseller.id) == 1


async def test_disabled_by_setting(db, session_factory, reseller, sms_spy, monkeypatch):
    monkeypatch.setattr(settings, "DIRECT_FALLBACK_ENABLED", False)
    await add_txns(db, reseller.id, 10, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    assert await check_direct_settlement_fallback(reseller.id) is False
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT


# ---------------------------------------------------------------------------
# Wired into the STK callback
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def client(session_factory):
    from app.api.payment_routes import router as payment_router
    from app.db.database import get_db

    app = FastAPI()
    app.include_router(payment_router)

    async def _override_get_db():
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


def _callback(checkout_id, code, desc):
    return {"Body": {"stkCallback": {
        "MerchantRequestID": "mr-1",
        "CheckoutRequestID": checkout_id,
        "ResultCode": code,
        "ResultDesc": desc,
    }}}


async def _pending_direct_txn(db, reseller, checkout_id):
    plan = await make_plan(db, reseller, duration_value=1, duration_unit=DurationUnit.DAYS, price=10)
    router = await make_router(db, reseller)
    customer = await make_customer(db, reseller, plan, router, status=CustomerStatus.PENDING,
                                   mac_address="AA:BB:CC:DD:EE:31")
    db.add(MpesaTransaction(
        checkout_request_id=checkout_id, phone_number=customer.phone, amount=10,
        reference=f"customer-{customer.id}", customer_id=customer.id,
        reseller_id=reseller.id, router_id=router.id,
        collection_mode=CollectionMode.DIRECT, status=MpesaTransactionStatus.pending,
    ))
    await db.commit()


async def test_callback_rejection_triggers_switch(db, session_factory, client, reseller, sms_spy):
    await add_txns(db, reseller.id, 4, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    await _pending_direct_txn(db, reseller, "ws_CO_FB_CALLBACK")

    with patch("app.api.payment_routes.provision_hotspot_customer", new=AsyncMock()):
        resp = await client.post("/api/mpesa/callback",
                                 json=_callback("ws_CO_FB_CALLBACK", 17, "System internal error."))
    assert resp.status_code == 200
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_PLATFORM
    assert await inbox_count(session_factory, reseller.id) == 1


async def test_callback_customer_cancel_does_not_switch(db, session_factory, client, reseller, sms_spy):
    await add_txns(db, reseller.id, 4, code=SYSTEM_ERROR[0], desc=SYSTEM_ERROR[1])
    await _pending_direct_txn(db, reseller, "ws_CO_FB_CANCEL")

    resp = await client.post("/api/mpesa/callback",
                             json=_callback("ws_CO_FB_CANCEL", 1032, "Request cancelled by user"))
    assert resp.status_code == 200
    assert await mode_of(session_factory, reseller.id) == SETTLEMENT_DIRECT
