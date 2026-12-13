"""Detect reseller B2B payouts that the receiving paybill/till later reversed.

Why this exists
---------------
A nightly payout is recorded ``completed`` the moment Daraja's result callback
says the money left our shortcode. The receiving business can reverse it
afterwards (seen 2026-11-30: payout UKUSH8WG46, KES 527 to LOOP paybill 714777,
reversed the same day as receipt UKUSHCJOXJ "Business Pay Bill Reversal").
The money comes back to our org account, but nothing tells us, so the reseller
is silently unpaid.

Signals that exist (verified live 2026-12-05, see PR write-up):

* Safaricom sends NO callback for a reversal.
* Transaction Status Query on the ORIGINAL receipt keeps answering
  ``TransactionStatus=Completed``, ``ReasonType=Business Pay Bill via API``
  after the reversal — byte-for-byte like a payout that was never reversed.
  It cannot detect reversals.
* The M-Pesa org-portal statement export DOES show them: a "Business Pay Bill
  Reversal" row whose ``Linked Transaction ID`` is the original receipt, plus a
  second row with the same receipt refunding the transaction charge.

So detection is statement-driven: an admin uploads the export, we parse the
reversal rows, match ``Linked Transaction ID`` to ``b2b_transactions
.transaction_id`` and, on explicit apply, mark the payout reversed and post
compensating ledger rows so the money rides the reseller's NEXT normal payout.
Nothing here sends money.

Amounts: ``b2b_transactions.amount`` is the GROSS balance drained (net sent +
the fee we charged the reseller); ``net_amount`` is what actually left to the
receiver and is what a statement reversal pays back. UKUSH8WG46 is 537 gross =
527 net + 10 modelled fee, and Safaricom actually charged 13 (our tariff table
lags theirs). We therefore match the reversal's principal against
``net_amount`` only, and restore exactly what we debited the reseller (the
original payout row + the original fee charge row), never Safaricom's charge.

Idempotency (uploading the same statement twice must never double-credit):
row lock on the transaction + ``status == REVERSED`` check, a unique index on
``b2b_transactions.reversal_receipt``, and a unique partial index on the
compensating payout's reference.
"""

from __future__ import annotations

import csv
import io
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import database
from app.db.models import (
    B2BTransaction,
    B2BTransactionStatus,
    ResellerInboxMessage,
    ResellerPayout,
    ResellerTransactionCharge,
    User,
    UserRole,
)

logger = logging.getLogger(__name__)

# ResellerPayout.payment_method for the compensating (negative) row. Distinct
# from "mpesa_b2b" so the money-audit and the settlement unique index treat it
# as its own ledger entry.
REVERSAL_PAYOUT_METHOD = "mpesa_b2b_reversal"

# Statement amounts are whole shillings; allow float noise, nothing more.
AMOUNT_TOLERANCE = 0.5

HEADER_FIRST_CELL = "receipt no."
_REQUIRED_COLUMNS = (
    "Receipt No.",
    "Details",
    "Paid In",
    "Reason Type",
    "Other Party Info",
    "Linked Transaction ID",
)

# Per-reversal outcomes (``ReversalMatch.outcome``).
OUTCOME_MATCHED = "matched"                  # would be / was applied
OUTCOME_APPLIED = "applied"
OUTCOME_ALREADY_REVERSED = "already_reversed"
OUTCOME_NOT_OURS = "not_found"               # linked id is not one of our B2B payouts
OUTCOME_NOT_COMPLETED = "not_completed"      # our row is pending/failed/timeout
OUTCOME_AMOUNT_MISMATCH = "amount_mismatch"
OUTCOME_PARTY_MISMATCH = "party_mismatch"
OUTCOME_NO_PRINCIPAL = "no_principal_row"    # only a charge-refund row was found
OUTCOME_RECEIPT_CONFLICT = "receipt_conflict"  # reversal receipt already used elsewhere

BLOCKING_OUTCOMES = {
    OUTCOME_NOT_COMPLETED,
    OUTCOME_AMOUNT_MISMATCH,
    OUTCOME_PARTY_MISMATCH,
    OUTCOME_NO_PRINCIPAL,
    OUTCOME_RECEIPT_CONFLICT,
}


class StatementParseError(ValueError):
    """The upload is not a readable M-Pesa org statement."""


@dataclass
class StatementReversal:
    """One reversal on the statement, folded from its rows (principal + charge)."""

    receipt: str                    # the reversal's own receipt, e.g. UKUSHCJOXJ
    linked_transaction_id: str      # the original payout receipt, e.g. UKUSH8WG46
    principal_amount: Optional[float] = None   # money returned (527)
    charge_refund: float = 0.0                 # Safaricom fee refunded (13)
    other_party: Optional[str] = None
    reason_type: Optional[str] = None
    completion_time: Optional[str] = None
    details: list[str] = field(default_factory=list)


@dataclass
class ReversalMatch:
    reversal: StatementReversal
    outcome: str
    message: str
    b2b_transaction_id: Optional[int] = None
    reseller_id: Optional[int] = None
    reseller_name: Optional[str] = None
    net_amount: Optional[float] = None
    requeued_amount: Optional[float] = None

    def as_dict(self) -> dict:
        r = self.reversal
        return {
            "reversal_receipt": r.receipt,
            "original_receipt": r.linked_transaction_id,
            "statement_amount": r.principal_amount,
            "statement_charge_refund": r.charge_refund,
            "other_party": r.other_party,
            "completion_time": r.completion_time,
            "reason_type": r.reason_type,
            "outcome": self.outcome,
            "message": self.message,
            "b2b_transaction_id": self.b2b_transaction_id,
            "reseller_id": self.reseller_id,
            "reseller_name": self.reseller_name,
            "recorded_net_amount": self.net_amount,
            "requeued_amount": self.requeued_amount,
        }


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _cell_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _cell_amount(value) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace(",", "")
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _rows_from_xls(content: bytes) -> list[list]:
    try:
        import xlrd
    except ImportError as exc:  # pragma: no cover - dependency is pinned
        raise StatementParseError("xlrd is not installed on the server") from exc
    try:
        book = xlrd.open_workbook(file_contents=content)
    except Exception as exc:
        raise StatementParseError(f"Not a readable .xls statement: {exc}") from exc
    names = book.sheet_names()
    sheet = book.sheet_by_name("transaction") if "transaction" in names else book.sheet_by_index(0)
    return [sheet.row_values(i) for i in range(sheet.nrows)]


def _rows_from_csv(content: bytes) -> list[list]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = content.decode("latin-1")
    return [row for row in csv.reader(io.StringIO(text))]


def statement_rows(content: bytes, filename: str = "") -> list[dict]:
    """Return the statement's transaction rows as dicts keyed by header name.

    Accepts the org-portal ``.xls`` export (BIFF8, sheet ``transaction``) or a
    CSV with the same columns. The header row is found by content (first cell
    ``Receipt No.``), not by a fixed index, so a portal layout change in the
    preamble rows does not silently shift every column.
    """
    if not content:
        raise StatementParseError("The uploaded file is empty")
    is_xls = content[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or filename.lower().endswith(".xls")
    raw = _rows_from_xls(content) if is_xls else _rows_from_csv(content)

    header_idx = None
    for idx, row in enumerate(raw[:50]):
        if row and _cell_text(row[0]).lower() == HEADER_FIRST_CELL:
            header_idx = idx
            break
    if header_idx is None:
        raise StatementParseError("No 'Receipt No.' header row found — is this an M-Pesa org statement?")

    header = [_cell_text(h) for h in raw[header_idx]]
    missing = [c for c in _REQUIRED_COLUMNS if c not in header]
    if missing:
        raise StatementParseError(f"Statement is missing columns: {', '.join(missing)}")

    rows = []
    for row in raw[header_idx + 1:]:
        if not row or not _cell_text(row[0]):
            continue
        rows.append({header[i]: row[i] for i in range(min(len(header), len(row)))})
    return rows


def _is_charge_row(row: dict) -> bool:
    details = _cell_text(row.get("Details")).lower()
    party = _cell_text(row.get("Other Party Info")).upper()
    return party == "SP" or details.startswith("reversal for")


def extract_reversals(rows: Iterable[dict]) -> list[StatementReversal]:
    """Fold statement rows into one StatementReversal per (receipt, linked id).

    A reversal appears as two rows sharing one receipt: the principal coming
    back from the receiving business, and Safaricom refunding the transaction
    charge (Other Party Info ``SP``). Only rows whose Reason Type mentions a
    reversal, that are Completed, and that link to an original transaction
    are considered.
    """
    grouped: dict[tuple[str, str], StatementReversal] = {}
    for row in rows:
        reason = _cell_text(row.get("Reason Type"))
        if "reversal" not in reason.lower():
            continue
        status = _cell_text(row.get("Transaction Status"))
        if status and status.lower() != "completed":
            continue
        receipt = _cell_text(row.get("Receipt No.")).upper()
        linked = _cell_text(row.get("Linked Transaction ID")).upper()
        if not receipt or not linked:
            continue
        paid_in = _cell_amount(row.get("Paid In")) or 0.0
        withdrawn = _cell_amount(row.get("Withdrawn")) or 0.0
        amount = paid_in if paid_in else -abs(withdrawn)

        rev = grouped.setdefault(
            (receipt, linked),
            StatementReversal(receipt=receipt, linked_transaction_id=linked, reason_type=reason),
        )
        rev.details.append(_cell_text(row.get("Details")))
        if not rev.completion_time:
            rev.completion_time = _cell_text(row.get("Completion Time")) or None
        if _is_charge_row(row):
            rev.charge_refund = round(rev.charge_refund + amount, 2)
        else:
            rev.principal_amount = round((rev.principal_amount or 0.0) + amount, 2)
            rev.other_party = _cell_text(row.get("Other Party Info")) or rev.other_party
    return list(grouped.values())


def parse_statement(content: bytes, filename: str = "") -> list[StatementReversal]:
    return extract_reversals(statement_rows(content, filename))


# ---------------------------------------------------------------------------
# Matching + applying
# ---------------------------------------------------------------------------

def _party_code(other_party: Optional[str]) -> Optional[str]:
    """'714777 - LOOP C2B' -> '714777'."""
    if not other_party:
        return None
    m = re.match(r"\s*(\d+)", other_party)
    return m.group(1) if m else None


def _status_value(status) -> str:
    return status.value if hasattr(status, "value") else str(status)


async def _evaluate(
    db: AsyncSession, rev: StatementReversal, txn: Optional[B2BTransaction]
) -> ReversalMatch:
    if txn is None:
        return ReversalMatch(
            rev, OUTCOME_NOT_OURS,
            f"{rev.linked_transaction_id} is not one of our B2B payouts (ignored)",
        )

    reseller = await db.get(User, txn.reseller_id)
    base = dict(
        b2b_transaction_id=txn.id,
        reseller_id=txn.reseller_id,
        reseller_name=(reseller.organization_name or reseller.email) if reseller else None,
        net_amount=txn.net_amount,
    )

    if txn.status == B2BTransactionStatus.REVERSED:
        if txn.reversal_receipt and txn.reversal_receipt != rev.receipt:
            return ReversalMatch(
                rev, OUTCOME_RECEIPT_CONFLICT,
                f"Payout already reversed under a different receipt {txn.reversal_receipt}",
                **base,
            )
        return ReversalMatch(
            rev, OUTCOME_ALREADY_REVERSED,
            f"Already recorded as reversed on {txn.reversed_at:%Y-%m-%d %H:%M} UTC"
            if txn.reversed_at else "Already recorded as reversed",
            **base,
        )

    if txn.status != B2BTransactionStatus.COMPLETED:
        return ReversalMatch(
            rev, OUTCOME_NOT_COMPLETED,
            f"Our record is '{_status_value(txn.status)}', not completed — resolve it first",
            **base,
        )

    if rev.principal_amount is None:
        return ReversalMatch(
            rev, OUTCOME_NO_PRINCIPAL,
            "Statement has only the charge-refund row for this reversal; "
            "upload a statement covering the principal row",
            **base,
        )

    if abs(rev.principal_amount - float(txn.net_amount or 0)) > AMOUNT_TOLERANCE:
        return ReversalMatch(
            rev, OUTCOME_AMOUNT_MISMATCH,
            f"Statement returned KES {rev.principal_amount:g} but we sent KES "
            f"{float(txn.net_amount):g} net (gross {float(txn.amount):g}); "
            "partial reversal? Review by hand",
            **base,
        )

    code = _party_code(rev.other_party)
    if code and txn.party_b and code != str(txn.party_b).strip():
        return ReversalMatch(
            rev, OUTCOME_PARTY_MISMATCH,
            f"Reversed by {rev.other_party} but our payout went to {txn.party_b}",
            **base,
        )

    clash = (await db.execute(
        select(B2BTransaction.id).where(
            B2BTransaction.reversal_receipt == rev.receipt,
            B2BTransaction.id != txn.id,
        )
    )).scalar_one_or_none()
    if clash is not None:
        return ReversalMatch(
            rev, OUTCOME_RECEIPT_CONFLICT,
            f"Reversal receipt {rev.receipt} is already recorded on B2B transaction {clash}",
            **base,
        )

    return ReversalMatch(
        rev, OUTCOME_MATCHED,
        f"KES {float(txn.net_amount):g} to {txn.party_b} was reversed",
        **base,
    )


async def _apply(db: AsyncSession, txn: B2BTransaction, match: ReversalMatch, admin_id: int) -> float:
    """Mark ``txn`` reversed and post compensating ledger rows.

    Returns the amount made owed again. Restores exactly what the original
    settlement debited the reseller: the payout row's amount and the fee charge
    row's amount. A transaction that never created ledger rows (subscription
    owner transfers) is marked reversed and alerted on, but credits nothing.
    """
    rev = match.reversal
    requeued = 0.0

    if txn.payout_id is not None:
        original = await db.get(ResellerPayout, txn.payout_id)
        if original is not None and original.amount:
            comp = ResellerPayout(
                reseller_id=txn.reseller_id,
                amount=-float(original.amount),
                payment_method=REVERSAL_PAYOUT_METHOD,
                reference=rev.receipt,
                notes=(
                    f"Reversal of B2B payout {txn.transaction_id} by {rev.other_party or txn.party_b} "
                    f"({rev.completion_time or 'statement'}); amount owed again"
                )[:500],
                router_id=original.router_id,
            )
            db.add(comp)
            await db.flush()
            txn.reversal_payout_id = comp.id
            requeued += float(original.amount)

    if txn.charge_id is not None:
        charge = await db.get(ResellerTransactionCharge, txn.charge_id)
        if charge is not None and charge.amount:
            comp_charge = ResellerTransactionCharge(
                reseller_id=txn.reseller_id,
                amount=-float(charge.amount),
                description=(
                    f"Refund of M-Pesa B2B fee: payout {txn.transaction_id} was reversed"
                )[:255],
                reference=rev.receipt,
                created_by=admin_id,
            )
            db.add(comp_charge)
            await db.flush()
            txn.reversal_charge_id = comp_charge.id
            requeued += float(charge.amount)

    txn.status = B2BTransactionStatus.REVERSED
    txn.reversal_receipt = rev.receipt
    txn.reversal_amount = rev.principal_amount
    txn.reversed_at = datetime.utcnow()
    await db.flush()
    return round(requeued, 2)


async def process_reversals(
    db: AsyncSession,
    reversals: list[StatementReversal],
    *,
    apply: bool,
    admin_id: int,
) -> list[ReversalMatch]:
    """Match statement reversals to our payouts; when ``apply``, record them.

    The caller owns the session and must commit. No network I/O happens here,
    so one short session covers the whole upload. Every matched transaction is
    row-locked before its status is re-checked, so two concurrent uploads of
    the same statement cannot both apply it.
    """
    results: list[ReversalMatch] = []
    for rev in reversals:
        query = select(B2BTransaction).where(
            B2BTransaction.transaction_id == rev.linked_transaction_id
        )
        if apply:
            query = query.with_for_update()
        txn = (await db.execute(query)).scalars().first()
        match = await _evaluate(db, rev, txn)
        if apply and match.outcome == OUTCOME_MATCHED and txn is not None:
            match.requeued_amount = await _apply(db, txn, match, admin_id)
            match.outcome = OUTCOME_APPLIED
            match.message = (
                f"Marked reversed; KES {match.requeued_amount:g} owed again and "
                "will ride the reseller's next normal payout"
                if match.requeued_amount else
                "Marked reversed; no reseller ledger rows to restore (not a balance payout)"
            )
            logger.warning(
                "B2B payout reversed: txn=%s reseller=%s receipt=%s reversal=%s requeued=%s",
                txn.id, txn.reseller_id, txn.transaction_id, rev.receipt, match.requeued_amount,
            )
        results.append(match)
    return results


def _alert_text(applied: list[ReversalMatch]) -> tuple[str, str]:
    total = sum(m.requeued_amount or 0 for m in applied)
    if len(applied) == 1:
        m = applied[0]
        subject = (
            f"M-Pesa payout reversed: {m.reseller_name or m.reseller_id} "
            f"KES {m.reversal.principal_amount:g}"
        )
    else:
        subject = f"{len(applied)} M-Pesa payouts reversed (KES {total:g} owed again)"
    lines = ["The receiving paybill/till reversed these reseller payouts:", ""]
    for m in applied:
        lines.append(
            f"- {m.reseller_name or 'reseller'} (id {m.reseller_id}): KES "
            f"{m.reversal.principal_amount:g} sent as {m.reversal.linked_transaction_id}, "
            f"reversed as {m.reversal.receipt} by {m.reversal.other_party or '?'}"
            f" on {m.reversal.completion_time or '?'} (EAT). Owed again: KES {m.requeued_amount or 0:g}."
        )
    lines += [
        "",
        "The amount rides each reseller's next normal payout. If their paybill "
        "or till is wrong (the usual reason for a reversal), fix their payout "
        "method first or the next payout may bounce too.",
    ]
    return subject[:200], "\n".join(lines)[:2000]


async def notify_admins_of_reversals(applied: list[ReversalMatch]) -> int:
    """Inbox notice to every admin, in its own short session. Never raises."""
    if not applied:
        return 0
    subject, body = _alert_text(applied)
    try:
        async with database.async_session() as db:
            admin_ids = (await db.execute(
                select(User.id).where(User.role == UserRole.ADMIN).order_by(User.id)
            )).scalars().all()
            for admin_id in admin_ids:
                db.add(ResellerInboxMessage(
                    recipient_user_id=admin_id,
                    sender_user_id=admin_ids[0],
                    subject=subject,
                    body=body,
                    sent_sms=False,
                ))
            await db.commit()
            return len(admin_ids)
    except Exception as exc:
        logger.error("Could not deliver B2B reversal alert: %s", exc)
        return 0
