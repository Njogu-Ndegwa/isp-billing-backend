"""Reseller "send prompt" via /api/mpesa/initiate-payment (feedback #128/#129).

On 2026-12-12 a reseller on the legacy system-collected path (no payment
method on the router) asked the assistant to prompt a customer:

* a local ``07..`` number went to Daraja unchanged and came back
  400.002.02 "Invalid PhoneNumber", with the raw JSON as the error;
* every ``2547..`` attempt was ACCEPTED by Safaricom (the prompt went out),
  then the route crashed with "'StkPushResponse' object has no attribute
  'get'", so no transaction was saved and the callback was dropped as
  "Transaction not found".

These tests pin the fix: the object is read correctly, the transaction is
saved and linked, Kenyan numbers are normalised before Daraja, and a
rejection carries Safaricom's own reason.
"""
from datetime import datetime, timedelta

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api import payment_routes
from app.config import settings
from app.db.models import CustomerStatus, MpesaTransaction
from app.services import mpesa
from tests.factories import make_customer, make_plan, make_reseller, make_router


# --- phone normalisation -----------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("0712345678", "254712345678"),
        ("0112345678", "254112345678"),
        ("712345678", "254712345678"),
        ("254712345678", "254712345678"),
        ("+254712345678", "254712345678"),
        ("+2540712345678", "254712345678"),
        ("0712 345-678", "254712345678"),
    ],
)
def test_kenyan_numbers_are_normalised_for_daraja(raw, expected):
    assert mpesa.normalize_mpesa_msisdn(raw) == expected


@pytest.mark.parametrize("raw", ["", "abc", "12345", "237650000000"])
def test_non_kenyan_or_garbage_is_passed_through(raw):
    assert mpesa.normalize_mpesa_msisdn(raw) == raw


# --- initiate_stk_push_direct ---------------------------------------------------


@pytest.fixture
def daraja(monkeypatch):
    mpesa.reset_token_cache()
    monkeypatch.setattr(settings, "MPESA_ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "MPESA_CONSUMER_KEY", "key-a")
    monkeypatch.setattr(settings, "MPESA_CONSUMER_SECRET", "secret-a")
    monkeypatch.setattr(settings, "MPESA_SHORTCODE", "174379")
    monkeypatch.setattr(settings, "MPESA_PASSKEY", "pk")
    monkeypatch.setattr(settings, "MPESA_CALLBACK_URL", "https://example.test/cb")
    monkeypatch.setattr(mpesa, "require_external_side_effects_enabled", lambda *_a, **_k: None)
    state = {"stk": httpx.Response(200, json={
        "CheckoutRequestID": "ws_CO_1", "MerchantRequestID": "m-1", "ResponseCode": "0",
    }), "payloads": []}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/v1/generate":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": "3599"})
        import json
        state["payloads"].append(json.loads(request.content))
        return state["stk"]

    monkeypatch.setattr(mpesa, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    yield state
    mpesa.reset_token_cache()


async def test_local_number_is_sent_to_daraja_in_international_form(daraja):
    result = await mpesa.initiate_stk_push_direct("0712345678", 100, "REF1")

    assert isinstance(result, mpesa.StkPushResponse)
    [payload] = daraja["payloads"]
    assert payload["PartyA"] == "254712345678"
    assert payload["PhoneNumber"] == "254712345678"


async def test_rejection_carries_safaricoms_reason(daraja):
    daraja["stk"] = httpx.Response(400, json={
        "requestId": "r-1", "errorCode": "400.002.02",
        "errorMessage": "Bad Request - Invalid PhoneNumber",
    })

    with pytest.raises(mpesa.StkPushRejected) as exc:
        await mpesa.initiate_stk_push_direct("254712345678", 100, "REF1")

    assert exc.value.reason == "M-Pesa rejected the request: Bad Request - Invalid PhoneNumber"
    assert mpesa.stk_error_reason(exc.value) == exc.value.reason


def test_stk_push_ids_reads_object_and_dicts():
    assert mpesa.stk_push_ids(mpesa.StkPushResponse("ws_CO_9", "m-9")) == ("ws_CO_9", "m-9")
    assert mpesa.stk_push_ids({"checkoutRequestId": "a", "merchantRequestId": "b"}) == ("a", "b")
    assert mpesa.stk_push_ids({"checkout_request_id": "c", "merchant_request_id": "d"}) == ("c", "d")
    assert mpesa.stk_push_ids(None) == (None, None)


# --- the route, legacy (system-collected) path ---------------------------------


def _as(user):
    async def _get(_token, _db):
        return user
    return _get


async def _legacy_setup(db, monkeypatch, stk):
    from app.services import mpesa as mpesa_service
    from app.services import payment_gateway

    owner = await make_reseller(db)
    plan = await make_plan(db, owner)
    router = await make_router(db, owner)
    customer = await make_customer(
        db, owner, plan, router, status=CustomerStatus.ACTIVE,
        expiry=datetime.utcnow() + timedelta(days=10),
    )

    async def _no_method(_db, _router_id):
        return None

    monkeypatch.setattr(payment_routes, "get_current_user", _as(owner))
    monkeypatch.setattr(payment_gateway, "resolve_collection_payment_method", _no_method)
    monkeypatch.setattr(mpesa_service, "initiate_stk_push", stk)
    return customer


async def test_accepted_prompt_is_saved_and_linked_not_a_500(db, monkeypatch):
    async def _stk(**kwargs):
        return mpesa.StkPushResponse(checkout_request_id="ws_CO_hassan_1", merchant_request_id="m-h1")

    customer = await _legacy_setup(db, monkeypatch, _stk)
    request = payment_routes.InitiateMpesaPaymentRequest(
        customer_id=customer.id, amount=100, phone="254712345678",
    )

    resp = await payment_routes.initiate_mpesa_payment_api(request, db=db, token="t")

    assert resp["checkout_request_id"] == "ws_CO_hassan_1"
    assert resp["status"] == "PENDING"
    txn = (await db.execute(
        select(MpesaTransaction).where(MpesaTransaction.checkout_request_id == "ws_CO_hassan_1")
    )).scalar_one()
    assert txn.merchant_request_id == "m-h1"
    assert txn.customer_id == customer.id, "the callback must find the customer"


async def test_rejected_prompt_gives_a_readable_reason(db, monkeypatch):
    async def _stk(**kwargs):
        raise mpesa.StkPushRejected(
            400,
            'STK Push initiation failed: M-Pesa API returned 400: {"errorCode": "400.002.02"}',
            reason="M-Pesa rejected the request: Bad Request - Invalid PhoneNumber",
        )

    customer = await _legacy_setup(db, monkeypatch, _stk)
    request = payment_routes.InitiateMpesaPaymentRequest(
        customer_id=customer.id, amount=100, phone="0712345678",
    )

    with pytest.raises(HTTPException) as exc:
        await payment_routes.initiate_mpesa_payment_api(request, db=db, token="t")

    assert exc.value.status_code == 500
    assert exc.value.detail == (
        "Failed to initiate payment: M-Pesa rejected the request: Bad Request - Invalid PhoneNumber"
    )
