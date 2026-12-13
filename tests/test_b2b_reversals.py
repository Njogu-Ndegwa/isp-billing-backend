"""Reversed reseller payouts, detected from the M-Pesa org statement.

Incident (2026-11-30): nightly payout UKUSH8WG46, KES 527 to paybill 714777 for
reseller 88, was reversed by the receiving paybill the same day (receipt
UKUSHCJOXJ). Safaricom sent no callback and its status API still says
"Completed", so the reseller was silently unpaid for five days.

Money path, so these pin the properties that matter:

  * MATCHING  — the reversal's Linked Transaction ID finds our payout; the
    amount is compared with net_amount (527), never the gross amount (537).
  * RE-QUEUE  — applying restores exactly what we debited (payout + our fee),
    to the same per-router bucket, so the next normal payout carries it.
  * IDEMPOTENT — the same statement uploaded twice (or concurrently) credits
    the reseller once.
  * NO SENDING — nothing in this path moves money.
  * SAFETY    — mismatches are reported for review, never applied.
"""

import pathlib
from datetime import datetime

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

import app.api.b2b_routes as b2b_routes
from app.api.b2b_routes import router as b2b_router
from app.db.database import get_db
from app.db.models import (
    B2BTransaction,
    B2BTransactionStatus,
    CustomerPayment,
    PaymentMethod,
    ResellerInboxMessage,
    ResellerPayout,
    ResellerTransactionCharge,
)
from app.services import b2b_reversals as rv
from app.services.mpesa_b2b import (
    _settle_completed_transaction,
    get_unpaid_balance,
    get_unpaid_balance_by_router,
)
from app.services.money_audit import find_orphan_payouts
from tests.factories import make_admin, make_reseller, make_router

pytestmark = pytest.mark.asyncio

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "mpesa_org_statement_reversal.xls"

CSV_HEADER = (
    "Receipt No.,Completion Time,Initiation Time,Details,Transaction Status,Paid In,"
    "Withdrawn,Balance,Balance Confirmed,Reason Type,Other Party Info,"
    "Linked Transaction ID,A/C No.,Currency"
)


def _csv(*rows: str) -> bytes:
    preamble = "Account Holder:,TEST\nShort Code:,4159825\n"
    return (preamble + CSV_HEADER + "\n" + "\n".join(rows) + "\n").encode()


def _reversal_rows(receipt="REV1", linked="PAY1", principal="527", charge="13",
                   party="714777 - TEST C2B"):
    return (
        f"{receipt},30-11-2026 18:01:04,,Business Pay Bill Reversal from {party},Completed,"
        f"{principal},,0,true,Business Pay Bill Reversal,{party},{linked},,KES",
        f"{receipt},30-11-2026 18:01:04,,Reversal for Business Pay Bill Charge,Completed,"
        f"{charge},,0,true,Business Pay Bill Reversal,SP,{linked},,KES",
    )


async def _paid_out_reseller(db, *, receipt="PAY1", revenue=537.0, gross=537.0, fee=10.0,
                             party_b="714777", router=False):
    """A reseller whose 537 balance was paid out exactly like the nightly job does:
    write a completed B2B transaction and settle it through the real path."""
    await make_admin(db)
    reseller = await make_reseller(db, organization_name="Powernet Test")
    site = await make_router(db, reseller) if router else None
    db.add(CustomerPayment(
        reseller_id=reseller.id, amount=revenue, payment_method=PaymentMethod.MOBILE_MONEY,
        days_paid_for=1, counts_as_revenue=True, router_id=site.id if site else None,
    ))
    txn = B2BTransaction(
        reseller_id=reseller.id, amount=gross, fee=fee, net_amount=gross - fee,
        party_a="4159825", party_b=party_b, account_reference="0700000000",
        status=B2BTransactionStatus.PENDING, triggered_by="scheduled",
        router_id=site.id if site else None,
    )
    db.add(txn)
    await db.commit()
    await _settle_completed_transaction(db, txn, receipt)
    await db.commit()
    await db.refresh(txn)
    assert await get_unpaid_balance(db, reseller.id) == revenue - gross
    return reseller, txn, site


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

async def test_parses_the_portal_xls_export_folding_principal_and_charge_rows():
    reversals = rv.parse_statement(FIXTURE.read_bytes(), FIXTURE.name)
    assert len(reversals) == 1  # the original payout rows are not reversals
    r = reversals[0]
    assert r.receipt == "TSTREV0001"
    assert r.linked_transaction_id == "TSTPAY0001"
    assert r.principal_amount == 527.0
    assert r.charge_refund == 13.0
    assert r.other_party == "714777 - TEST C2B"


async def test_header_row_is_found_by_content_and_csv_works():
    reversals = rv.parse_statement(_csv(*_reversal_rows()), "statement.csv")
    assert [(r.receipt, r.linked_transaction_id, r.principal_amount) for r in reversals] == [
        ("REV1", "PAY1", 527.0)
    ]


async def test_rejects_files_that_are_not_statements():
    with pytest.raises(rv.StatementParseError):
        rv.parse_statement(b"hello,world\n1,2\n", "x.csv")
    with pytest.raises(rv.StatementParseError):
        rv.parse_statement(b"", "x.xls")


# ---------------------------------------------------------------------------
# Matching + re-queue
# ---------------------------------------------------------------------------

async def test_dry_run_reports_the_match_and_changes_nothing(db):
    reseller, txn, _ = await _paid_out_reseller(db)
    reversals = rv.parse_statement(_csv(*_reversal_rows()))

    [m] = await rv.process_reversals(db, reversals, apply=False, admin_id=1)
    await db.commit()

    assert m.outcome == rv.OUTCOME_MATCHED
    assert m.b2b_transaction_id == txn.id and m.reseller_id == reseller.id
    await db.refresh(txn)
    assert txn.status == B2BTransactionStatus.COMPLETED
    assert await get_unpaid_balance(db, reseller.id) == 0


async def test_apply_marks_reversed_and_reowes_payout_plus_our_fee(db):
    """537 owed again = 527 returned + the 10 we charged the reseller. Safaricom's
    own charge (13, refunded to us) is not the reseller's money and is ignored."""
    reseller, txn, _ = await _paid_out_reseller(db)
    reversals = rv.parse_statement(_csv(*_reversal_rows()))

    [m] = await rv.process_reversals(db, reversals, apply=True, admin_id=1)
    await db.commit()

    assert m.outcome == rv.OUTCOME_APPLIED
    assert m.requeued_amount == 537.0
    await db.refresh(txn)
    assert txn.status == B2BTransactionStatus.REVERSED
    assert txn.reversal_receipt == "REV1"
    assert txn.reversal_amount == 527.0
    assert txn.reversed_at is not None
    assert await get_unpaid_balance(db, reseller.id) == 537.0

    comp = await db.get(ResellerPayout, txn.reversal_payout_id)
    assert comp.amount == -527.0 and comp.payment_method == rv.REVERSAL_PAYOUT_METHOD
    assert comp.reference == "REV1"
    charge = await db.get(ResellerTransactionCharge, txn.reversal_charge_id)
    assert charge.amount == -10.0


async def test_requeue_lands_in_the_router_bucket_the_payout_came_from(db):
    reseller, txn, site = await _paid_out_reseller(db, router=True)
    await rv.process_reversals(db, rv.parse_statement(_csv(*_reversal_rows())), apply=True, admin_id=1)
    await db.commit()

    buckets = await get_unpaid_balance_by_router(db, reseller.id)
    # Before: site 537 - 527 paid = 10, default bucket -10 (the fee charge).
    assert buckets[site.id] == 537.0           # payout restored to its own site
    assert buckets[None] == 0.0                # fee refund cancels the fee, reseller-level
    assert sum(buckets.values()) == await get_unpaid_balance(db, reseller.id)


async def test_same_statement_twice_credits_once(db):
    reseller, txn, _ = await _paid_out_reseller(db)
    content = _csv(*_reversal_rows())

    await rv.process_reversals(db, rv.parse_statement(content), apply=True, admin_id=1)
    await db.commit()
    [again] = await rv.process_reversals(db, rv.parse_statement(content), apply=True, admin_id=1)
    await db.commit()

    assert again.outcome == rv.OUTCOME_ALREADY_REVERSED
    assert await get_unpaid_balance(db, reseller.id) == 537.0
    count = (await db.execute(
        select(func.count(ResellerPayout.id)).where(
            ResellerPayout.payment_method == rv.REVERSAL_PAYOUT_METHOD)
    )).scalar()
    assert count == 1


async def test_database_refuses_a_second_compensating_row_for_one_receipt(db):
    """Backstop if a future caller skips the row lock: the unique index holds."""
    reseller, _, _ = await _paid_out_reseller(db)
    for _ in range(2):
        db.add(ResellerPayout(reseller_id=reseller.id, amount=-527.0,
                              payment_method=rv.REVERSAL_PAYOUT_METHOD, reference="REV1"))
    with pytest.raises(IntegrityError):
        await db.commit()
    await db.rollback()


async def test_amount_is_matched_against_net_not_gross(db):
    """UKUSH8WG46: DB amount 537 is the gross balance, 527 actually left."""
    reseller, txn, _ = await _paid_out_reseller(db)
    assert (txn.amount, txn.net_amount) == (537.0, 527.0)

    gross = rv.parse_statement(_csv(*_reversal_rows(principal="537")))
    [m] = await rv.process_reversals(db, gross, apply=True, admin_id=1)
    await db.commit()

    assert m.outcome == rv.OUTCOME_AMOUNT_MISMATCH
    await db.refresh(txn)
    assert txn.status == B2BTransactionStatus.COMPLETED
    assert await get_unpaid_balance(db, reseller.id) == 0


async def test_partial_reversal_is_flagged_not_applied(db):
    reseller, txn, _ = await _paid_out_reseller(db)
    [m] = await rv.process_reversals(
        db, rv.parse_statement(_csv(*_reversal_rows(principal="200"))), apply=True, admin_id=1)
    assert m.outcome == rv.OUTCOME_AMOUNT_MISMATCH
    assert m.outcome in rv.BLOCKING_OUTCOMES


async def test_reversal_by_a_different_paybill_is_flagged(db):
    reseller, txn, _ = await _paid_out_reseller(db)
    [m] = await rv.process_reversals(
        db, rv.parse_statement(_csv(*_reversal_rows(party="999999 - OTHER"))),
        apply=True, admin_id=1)
    assert m.outcome == rv.OUTCOME_PARTY_MISMATCH
    await db.refresh(txn)
    assert txn.status == B2BTransactionStatus.COMPLETED


async def test_charge_row_alone_is_not_enough(db):
    reseller, txn, _ = await _paid_out_reseller(db)
    rows = _reversal_rows()[1:]  # only the SP charge refund
    [m] = await rv.process_reversals(db, rv.parse_statement(_csv(*rows)), apply=True, admin_id=1)
    assert m.outcome == rv.OUTCOME_NO_PRINCIPAL
    assert await get_unpaid_balance(db, reseller.id) == 0


async def test_reversals_of_other_transactions_are_ignored(db):
    await _paid_out_reseller(db)
    [m] = await rv.process_reversals(
        db, rv.parse_statement(_csv(*_reversal_rows(linked="SOMEC2B"))), apply=True, admin_id=1)
    assert m.outcome == rv.OUTCOME_NOT_OURS


async def test_unresolved_transaction_is_not_reversed(db):
    await make_admin(db)
    reseller = await make_reseller(db)
    txn = B2BTransaction(
        reseller_id=reseller.id, amount=537, fee=10, net_amount=527, party_a="4159825",
        party_b="714777", status=B2BTransactionStatus.FAILED, transaction_id="PAY1",
    )
    db.add(txn)
    await db.commit()
    [m] = await rv.process_reversals(db, rv.parse_statement(_csv(*_reversal_rows())),
                                     apply=True, admin_id=1)
    assert m.outcome == rv.OUTCOME_NOT_COMPLETED


async def test_reversed_payout_is_not_an_orphan_in_the_money_audit(db):
    _, txn, _ = await _paid_out_reseller(db)
    await rv.process_reversals(db, rv.parse_statement(_csv(*_reversal_rows())), apply=True, admin_id=1)
    await db.commit()
    assert await find_orphan_payouts(db) == []


# ---------------------------------------------------------------------------
# Route: upload, dry run, apply, alert, no money sent
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def client(session_factory):
    application = FastAPI()
    application.include_router(b2b_router)

    async def _override_get_db():
        async with session_factory() as s:
            yield s

    application.dependency_overrides[get_db] = _override_get_db
    application.dependency_overrides[b2b_routes.verify_token] = lambda: "tok"
    async with AsyncClient(transport=ASGITransport(app=application), base_url="http://test") as c:
        yield c


def _auth_as(monkeypatch, user):
    async def _fake(token, db):
        return user
    monkeypatch.setattr(b2b_routes, "get_current_user", _fake)


async def _upload(client, content, apply):
    return await client.post(
        "/api/admin/b2b-transactions/reversals/statement",
        files={"file": ("statement.xls", content, "application/vnd.ms-excel")},
        data={"apply": "true" if apply else "false"},
    )


async def test_route_dry_run_then_apply_alerts_admins_once(db, client, monkeypatch):
    reseller, txn, _ = await _paid_out_reseller(db, receipt="TSTPAY0001")
    admin = await make_admin(db)
    _auth_as(monkeypatch, admin)

    async def _no_send(*a, **k):
        raise AssertionError("statement upload must never send money")
    monkeypatch.setattr("app.services.mpesa_b2b.initiate_b2b_payment", _no_send)

    content = FIXTURE.read_bytes()
    dry = await _upload(client, content, apply=False)
    assert dry.status_code == 200, dry.text
    body = dry.json()
    assert body["to_apply"] == 1 and body["requeued_total"] == 0
    assert body["results"][0]["original_receipt"] == "TSTPAY0001"
    assert (await db.execute(select(func.count(ResellerInboxMessage.id)))).scalar() == 0

    applied = await _upload(client, content, apply=True)
    assert applied.status_code == 200, applied.text
    body = applied.json()
    assert body["counts"] == {"applied": 1}
    assert body["requeued_total"] == 537.0

    msgs = (await db.execute(select(ResellerInboxMessage))).scalars().all()
    assert len(msgs) == 2  # one per admin
    assert "Powernet Test" in msgs[0].subject and "527" in msgs[0].subject
    assert "TSTPAY0001" in msgs[0].body and "TSTREV0001" in msgs[0].body

    again = await _upload(client, content, apply=True)
    assert again.json()["counts"] == {"already_reversed": 1}
    assert (await db.execute(select(func.count(ResellerInboxMessage.id)))).scalar() == 2
    reseller_id = reseller.id
    db.expire_all()
    assert await get_unpaid_balance(db, reseller_id) == 537.0


async def test_route_is_admin_only(db, client, monkeypatch):
    reseller = await make_reseller(db)
    _auth_as(monkeypatch, reseller)
    resp = await _upload(client, FIXTURE.read_bytes(), apply=True)
    assert resp.status_code == 403


async def test_route_rejects_a_non_statement(db, client, monkeypatch):
    _auth_as(monkeypatch, await make_admin(db))
    resp = await _upload(client, b"not a spreadsheet", apply=False)
    assert resp.status_code == 400
