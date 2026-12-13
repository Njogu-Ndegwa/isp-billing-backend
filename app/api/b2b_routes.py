"""
B2B payout routes: Safaricom callbacks, admin manual trigger, reseller
self-service withdrawals + payout schedule, transaction history.
"""

import logging
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db.models import (
    B2BTransaction,
    B2BTransactionStatus,
    ResellerPaymentMethod,
    ResellerPaymentMethodType,
    User,
    UserRole,
)
from app.services.auth import verify_token, get_current_user
from app.services.mpesa_b2b import (
    MAX_CUSTOM_INTERVAL_DAYS,
    MIN_CUSTOM_INTERVAL_DAYS,
    RESELLER_TRIGGER,
    UNRESOLVED_STATUSES,
    VALID_PAYOUT_FREQUENCIES,
    PayoutInFlightError,
    _settle_completed_transaction,
    compute_fee_breakdown,
    get_payout_schedule,
    execute_payout,
    get_unpaid_balance,
    has_unresolved_b2b,
    payout_lock,
    payout_reseller,
    process_b2b_result,
    process_b2b_status_result,
    process_b2b_timeout,
    resolve_b2b_payment_method,
    set_payout_frequency,
)
from app.services.direct_settlement import (
    SETTLEMENT_DIRECT,
    VALID_SETTLEMENT_MODES,
    direct_destination,
    direct_received_total,
    get_settlement_mode,
    set_settlement_mode,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["b2b-payouts"])

# Minimum self-service withdrawal: matches the nightly job's floor — KES 1 can
# never net positive after the KES 1 Kadogo fee.
MIN_WITHDRAWAL_KES = 2

# Anti-abuse throttle on self-service withdrawals: at most one initiation
# attempt per reseller per window, whatever its outcome. Their own balance is
# all they can move, but unthrottled retries would hammer Safaricom's API
# with our credentials. Admin/scheduled payouts are not throttled.
WITHDRAWAL_COOLDOWN = timedelta(minutes=10)

# A manual "failed" verdict releases the same balance for payment again. Do
# not permit that while a delayed Safaricom result callback may still arrive;
# reconciliation gets the first 48 hours to obtain a provider verdict.
MANUAL_FAILURE_MIN_AGE = timedelta(hours=48)


async def _withdrawal_cooldown_remaining(db: AsyncSession, reseller_id: int) -> int:
    """Seconds until this reseller may attempt another self-withdrawal (0 = now)."""
    last_at = (await db.execute(
        select(func.max(B2BTransaction.created_at)).where(
            B2BTransaction.reseller_id == reseller_id,
            B2BTransaction.triggered_by == RESELLER_TRIGGER,
        )
    )).scalar()
    if not last_at:
        return 0
    elapsed = datetime.utcnow() - last_at
    if elapsed >= WITHDRAWAL_COOLDOWN:
        return 0
    return max(1, int((WITHDRAWAL_COOLDOWN - elapsed).total_seconds()))


async def _require_admin(token: str, db: AsyncSession) -> User:
    user = await get_current_user(token, db)
    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


async def _require_reseller(token: str, db: AsyncSession) -> User:
    user = await get_current_user(token, db)
    if user.role != UserRole.RESELLER:
        raise HTTPException(status_code=403, detail="Reseller access required")
    return user


# ---------------------------------------------------------------------------
# Safaricom callbacks (no auth — called by Safaricom servers)
# ---------------------------------------------------------------------------

@router.post("/api/mpesa/b2b/result")
async def b2b_result_callback(request: Request, db: AsyncSession = Depends(get_db)):
    """Safaricom ResultURL handler for B2B payments."""
    body = await request.json()
    logger.info("B2B result callback received: %s", body)
    txn = await process_b2b_result(db, body)
    await db.commit()
    return {"ResultCode": "0", "ResultDesc": "Accepted"}


@router.post("/api/mpesa/b2b/timeout")
async def b2b_timeout_callback(request: Request, db: AsyncSession = Depends(get_db)):
    """Safaricom QueueTimeOutURL handler for B2B payments."""
    body = await request.json()
    logger.info("B2B timeout callback received: %s", body)
    txn = await process_b2b_timeout(db, body)
    await db.commit()
    return {"ResultCode": "0", "ResultDesc": "Accepted"}


@router.post("/api/mpesa/b2b/status-result")
async def b2b_status_result_callback(request: Request, db: AsyncSession = Depends(get_db)):
    """Safaricom ResultURL handler for transaction-status queries — settles
    pending/timeout B2B transactions whose original callback was lost."""
    body = await request.json()
    logger.info("B2B status-query result received: %s", body)
    await process_b2b_status_result(db, body)
    await db.commit()
    return {"ResultCode": "0", "ResultDesc": "Accepted"}


@router.post("/api/mpesa/b2b/status-timeout")
async def b2b_status_timeout_callback(request: Request):
    """Status-query timeout: ignore — the reconciliation job re-queries."""
    body = await request.json()
    logger.warning("B2B status-query timeout received: %s", body)
    return {"ResultCode": "0", "ResultDesc": "Accepted"}


# ---------------------------------------------------------------------------
# Admin: Manual payout trigger
# ---------------------------------------------------------------------------

class ManualPayoutRequest(BaseModel):
    payment_method_id: Optional[int] = None


@router.post("/api/admin/resellers/{reseller_id}/b2b-payout")
async def trigger_b2b_payout(
    reseller_id: int,
    request: ManualPayoutRequest = ManualPayoutRequest(),
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Manually trigger a B2B payout to a reseller.

    Optionally specify payment_method_id; otherwise the first eligible
    active payment method (bank_account or mpesa_paybill) is used.
    """
    await _require_admin(token, db)

    reseller = await db.get(User, reseller_id)
    if not reseller or reseller.role != UserRole.RESELLER:
        raise HTTPException(status_code=404, detail="Reseller not found")

    lock = payout_lock(reseller_id)
    if lock.locked():
        raise HTTPException(
            status_code=409,
            detail="A payout for this reseller is already being processed",
        )
    async with lock:
        # A pending/timeout transaction means money may already be in flight with
        # no verdict from Safaricom. Manually re-sending on top of one is exactly
        # how the 2026-07-18 double-payouts happened (KES 12,713 duplicated).
        if await has_unresolved_b2b(db, reseller_id):
            raise HTTPException(
                status_code=409,
                detail=(
                    "This reseller has a payout whose outcome Safaricom has not yet "
                    "confirmed. It is being verified automatically (usually within "
                    "~10 minutes) — sending again now risks paying twice. Check the "
                    "B2B transaction history for the pending/timeout entry."
                ),
            )

        balance = await get_unpaid_balance(db, reseller_id)
        if balance <= 0:
            raise HTTPException(status_code=400, detail="No unpaid balance to pay out")

        # An explicit payment_method_id is an admin override: send the whole
        # balance there, no split. Otherwise use the same shared path as the
        # nightly run and the reseller's own Withdraw button.
        forced_pm = None
        default_pm = None
        if request.payment_method_id:
            forced_pm = await db.get(ResellerPaymentMethod, request.payment_method_id)
            if not forced_pm or forced_pm.user_id != reseller_id:
                raise HTTPException(status_code=404, detail="Payment method not found for this reseller")
        else:
            default_pm = await resolve_b2b_payment_method(db, reseller_id)
            if not default_pm:
                raise HTTPException(
                    status_code=400,
                    detail="No eligible payment method (bank_account or mpesa_paybill) found for this reseller",
                )

        try:
            results = await execute_payout(
                db, reseller_id, triggered_by="manual",
                payment_method=forced_pm, default_method=default_pm, balance=balance,
            )
            if not results:
                raise HTTPException(
                    status_code=400,
                    detail="No eligible payment method (bank_account or mpesa_paybill) found for this reseller",
                )
            sent = [leg for leg in results if leg.ok]
            if not sent:
                raise results[0].error
            for leg in sent:
                await db.refresh(leg.transaction)
            pm = sent[0].method
            txn = sent[0].transaction
        except PayoutInFlightError:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Another payout for this reseller is already in flight. "
                    "Check the B2B transaction history for the pending entry."
                ),
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            logger.error("B2B payout failed for reseller %s: %s", reseller_id, e)
            raise HTTPException(status_code=500, detail=f"B2B payout initiation failed: {e}")

    return {
        "transaction": _serialize_b2b_txn(txn),
        "balance_before": balance,
        "fee": txn.fee,
        "net_payout": txn.net_amount,
    }


# ---------------------------------------------------------------------------
# Admin: Fee preview
# ---------------------------------------------------------------------------

@router.get("/api/admin/resellers/{reseller_id}/b2b-fee-preview")
async def b2b_fee_preview(
    reseller_id: int,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """Preview what the B2B fee would be for a reseller's current balance."""
    await _require_admin(token, db)

    reseller = await db.get(User, reseller_id)
    if not reseller or reseller.role != UserRole.RESELLER:
        raise HTTPException(status_code=404, detail="Reseller not found")

    balance = await get_unpaid_balance(db, reseller_id)
    if balance > 0:
        fee, kadogo, net = compute_fee_breakdown(balance)
    else:
        fee, kadogo, net = 0, 0, 0

    return {
        "reseller_id": reseller_id,
        "unpaid_balance": balance,
        "safaricom_fee": fee - kadogo,
        "kadogo_surcharge": kadogo,
        "total_fee": fee,
        "net_payout": net,
    }


# ---------------------------------------------------------------------------
# Reseller self-service: payout settings + manual withdrawal
# (rendered on the Account Statement page)
# ---------------------------------------------------------------------------

class PayoutSettingsUpdate(BaseModel):
    payout_frequency: str
    payout_interval_days: Optional[int] = None


class SettlementModeUpdate(BaseModel):
    settlement_mode: str


def _serialize_withdrawal_txn(txn: B2BTransaction) -> dict:
    """Reseller-facing subset of a B2B transaction."""
    return {
        "id": txn.id,
        "amount": txn.amount,
        "fee": txn.fee,
        "net_amount": txn.net_amount,
        "status": txn.status.value if hasattr(txn.status, "value") else txn.status,
        "transaction_id": txn.transaction_id,
        "created_at": txn.created_at.isoformat() if txn.created_at else None,
        "completed_at": txn.completed_at.isoformat() if txn.completed_at else None,
        "reversal_receipt": getattr(txn, "reversal_receipt", None),
        "reversal_amount": getattr(txn, "reversal_amount", None),
        "reversed_at": txn.reversed_at.isoformat() if getattr(txn, "reversed_at", None) else None,
    }


@router.get("/api/reseller/payout-settings")
async def get_reseller_payout_settings(
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Everything the Account Statement page needs to render the withdrawal card:
    balance, fee preview, destination, payout schedule, and — when a
    withdrawal is currently blocked — why.
    """
    user = await _require_reseller(token, db)

    frequency, interval_days = await get_payout_schedule(db, user.id)
    balance = await get_unpaid_balance(db, user.id)
    pm = await resolve_b2b_payment_method(db, user.id)

    unresolved = (await db.execute(
        select(B2BTransaction)
        .where(
            B2BTransaction.reseller_id == user.id,
            B2BTransaction.status.in_(UNRESOLVED_STATUSES),
        )
        .order_by(B2BTransaction.created_at.desc())
        .limit(1)
    )).scalar_one_or_none()

    if balance > 0:
        fee, kadogo, net = compute_fee_breakdown(balance)
    else:
        fee, kadogo, net = 0, 0, 0

    cooldown_remaining = await _withdrawal_cooldown_remaining(db, user.id)
    settlement_mode = await get_settlement_mode(db, user.id)
    direct_target = (
        direct_destination(pm, user) if pm is not None and pm.is_active else None
    )
    direct_received_30d = await direct_received_total(db, user.id, days=30)

    blocked_reason = None
    if unresolved is not None:
        blocked_reason = "pending_withdrawal"
    elif pm is None:
        blocked_reason = "no_payment_method"
    elif balance < MIN_WITHDRAWAL_KES:
        blocked_reason = "balance_too_low"
    elif cooldown_remaining > 0:
        blocked_reason = "cooldown"

    return {
        "payout_frequency": frequency,
        "payout_interval_days": interval_days,
        "custom_interval_min_days": MIN_CUSTOM_INTERVAL_DAYS,
        "custom_interval_max_days": MAX_CUSTOM_INTERVAL_DAYS,
        "available_frequencies": list(VALID_PAYOUT_FREQUENCIES),
        "unpaid_balance": balance,
        "minimum_withdrawal": MIN_WITHDRAWAL_KES,
        "cooldown_seconds_remaining": cooldown_remaining,
        "fee_preview": {
            "safaricom_fee": fee - kadogo,
            "kadogo_surcharge": kadogo,
            "total_fee": fee,
            "net_payout": net,
        },
        "payment_method": (
            {
                "id": pm.id,
                "label": pm.label,
                "method_type": pm.method_type.value if hasattr(pm.method_type, "value") else pm.method_type,
                "destination": (
                    pm.bank_paybill_number
                    or pm.mpesa_paybill_number
                    or pm.mpesa_till_number
                ),
            }
            if pm
            else None
        ),
        "can_withdraw": blocked_reason is None,
        "blocked_reason": blocked_reason,
        "pending_withdrawal": _serialize_withdrawal_txn(unresolved) if unresolved else None,
        # 'direct': customer STK payments go straight into payment_method;
        # 'platform': collected by the system paybill, paid out on schedule.
        "settlement_mode": settlement_mode,
        "direct_settlement_available": direct_target is not None,
        "direct_received_30d": direct_received_30d,
    }


@router.put("/api/reseller/settlement-mode")
async def update_reseller_settlement_mode(
    request: SettlementModeUpdate,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Choose how customer M-Pesa payments reach the reseller: 'direct' (STK
    push pays their own paybill/till/bank immediately) or 'platform'
    (collected by the system paybill, paid out by scheduled B2B). A balance
    already collected keeps paying out on the existing schedule either way.
    """
    user = await _require_reseller(token, db)

    mode = request.settlement_mode.strip().lower()
    if mode not in VALID_SETTLEMENT_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"settlement_mode must be one of: {', '.join(VALID_SETTLEMENT_MODES)}",
        )

    if mode == SETTLEMENT_DIRECT:
        pm = await resolve_b2b_payment_method(db, user.id)
        if pm is None or not pm.is_active or direct_destination(pm, user) is None:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Add an active M-Pesa paybill, till or bank account (with its "
                    "account number) under Payment Methods before receiving "
                    "payments directly."
                ),
            )

    previous = await get_settlement_mode(db, user.id)
    await set_settlement_mode(db, user.id, mode)
    await db.commit()
    logger.info("Reseller %s set settlement mode %s -> %s", user.id, previous, mode)
    return {"settlement_mode": mode}


@router.put("/api/reseller/payout-settings")
async def update_reseller_payout_settings(
    request: PayoutSettingsUpdate,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Set how often the scheduled job pays this reseller out. 'manual' disables
    automatic payouts entirely — money only moves when the reseller withdraws.
    """
    user = await _require_reseller(token, db)

    frequency = request.payout_frequency.strip().lower()
    if frequency not in VALID_PAYOUT_FREQUENCIES:
        raise HTTPException(
            status_code=400,
            detail=f"payout_frequency must be one of: {', '.join(VALID_PAYOUT_FREQUENCIES)}",
        )

    try:
        await set_payout_frequency(db, user.id, frequency, request.payout_interval_days)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await db.commit()
    logger.info(
        "Reseller %s set payout schedule to %s (interval_days=%s)",
        user.id, frequency, request.payout_interval_days,
    )
    return {
        "payout_frequency": frequency,
        "payout_interval_days": request.payout_interval_days if frequency == "custom" else None,
    }


@router.post("/api/reseller/withdraw",
             openapi_extra={"x-payment-status": "/api/reseller/withdrawals/{withdrawal_ids}/status",
                            "x-payment-kind": "payout"})
async def reseller_withdraw(
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Reseller-triggered B2B payout of their full unpaid balance to their
    configured bank account / M-Pesa paybill.
    """
    user = await _require_reseller(token, db)

    lock = payout_lock(user.id)
    if lock.locked():
        raise HTTPException(
            status_code=409,
            detail="A withdrawal is already being processed",
        )
    async with lock:
        # Same in-flight guard as the admin endpoint: an unresolved transaction
        # means money may already be moving with no verdict from Safaricom.
        if await has_unresolved_b2b(db, user.id):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Your previous withdrawal is still being confirmed with "
                    "Safaricom (usually within ~10 minutes). Withdrawing again "
                    "now could pay you twice — please try again shortly."
                ),
            )

        cooldown_remaining = await _withdrawal_cooldown_remaining(db, user.id)
        if cooldown_remaining > 0:
            raise HTTPException(
                status_code=429,
                detail=(
                    "Please wait a few minutes between withdrawals "
                    f"(about {max(1, cooldown_remaining // 60)} min remaining)."
                ),
            )

        balance = await get_unpaid_balance(db, user.id)
        if balance < MIN_WITHDRAWAL_KES:
            raise HTTPException(
                status_code=400,
                detail=f"Balance is below the KES {MIN_WITHDRAWAL_KES} minimum withdrawal",
            )

        pm = await resolve_b2b_payment_method(db, user.id)
        if not pm:
            raise HTTPException(
                status_code=400,
                detail=(
                    "No eligible payout destination. Add a bank account, "
                    "M-Pesa paybill or M-Pesa till under payment methods first."
                ),
            )

        try:
            # Exactly the path the nightly run uses. A reseller who points
            # routers at different destinations gets one transfer per router;
            # everyone else gets the single transfer they always got.
            results = await execute_payout(
                db, user.id, triggered_by=RESELLER_TRIGGER,
                default_method=pm, balance=balance,
            )
        except Exception as e:
            logger.error("Self-service withdrawal failed for reseller %s: %s", user.id, e)
            raise HTTPException(
                status_code=500,
                detail="Withdrawal could not be initiated. Please try again later.",
            )

    if not results:
        raise HTTPException(
            status_code=400,
            detail="No eligible payout destination for your current balance.",
        )

    sent = [leg for leg in results if leg.ok]
    if not sent:
        first_error = results[0].error
        if isinstance(first_error, PayoutInFlightError):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Another payout to you is already in flight — "
                    "please try again once it completes."
                ),
            )
        raise HTTPException(status_code=400, detail=str(first_error))

    for leg in sent:
        await db.refresh(leg.transaction)

    if all(leg.transaction.status == B2BTransactionStatus.FAILED for leg in sent):
        # Safaricom rejected every transfer synchronously (e.g. invalid
        # paybill). They are committed for audit; surface a clear error.
        desc = sent[0].transaction.result_desc or "unknown error"
        raise HTTPException(
            status_code=502,
            detail=f"Safaricom rejected the withdrawal: {desc}",
        )

    for leg in sent:
        logger.info(
            "Self-service withdrawal initiated: reseller=%s router=%s amount=%s "
            "net=%s fee=%s -> %s",
            user.id, leg.router_id, leg.transaction.amount,
            leg.transaction.net_amount, leg.transaction.fee, leg.transaction.party_b,
        )

    primary = sent[0]
    txn = primary.transaction
    return {
        # The original single-transfer fields stay, so an older dashboard build
        # keeps working; `transfers` carries the full split.
        "transaction": _serialize_withdrawal_txn(txn),
        "balance_before": balance,
        "fee": sum(leg.transaction.fee for leg in sent),
        "net_payout": sum(leg.transaction.net_amount for leg in sent),
        "destination_label": primary.method.label,
        "transfers": [
            {
                **_serialize_withdrawal_txn(leg.transaction),
                "router_id": leg.router_id,
                "destination_label": leg.method.label,
            }
            for leg in sent
        ],
        "transfer_count": len(sent),
        "split_by_router": len(sent) > 1,
        # where the chat (and any page) follows the transfer until M-Pesa says it arrived
        "withdrawal_ids": ",".join(str(leg.transaction.id) for leg in sent),
    }


def withdrawal_state(txns: list) -> dict:
    """One withdrawal (one or more transfers) in words a reseller acts on: sent, not sent,
    or still on its way. A failed transfer never left, so its money stays in the balance;
    a timeout is not an answer yet (Bitwave keeps asking Safaricom)."""
    def money(v):
        return f"KES {v:,.0f}" if float(v).is_integer() else f"KES {v:,.2f}"
    status = [t.status.value if hasattr(t.status, "value") else str(t.status) for t in txns]
    net = sum(t.net_amount or 0 for t in txns)
    refs = [t.transaction_id for t in txns if t.transaction_id]
    if status and all(s == "completed" for s in status):
        ref = f" (M-Pesa ref {', '.join(refs)})" if refs else ""
        return {"status": "completed", "paid": True, "summary": f"Sent: {money(net)} reached your account{ref}."}
    if any(s == "failed" for s in status) and not any(s in ("pending", "timeout") for s in status):
        failed = [t for t in txns if (t.status.value if hasattr(t.status, "value") else str(t.status)) == "failed"]
        reason = next((t.result_desc for t in failed if t.result_desc), None)
        lost = sum(t.net_amount or 0 for t in failed)
        part = "" if len(failed) == len(txns) else f" {money(net - lost)} was sent; {money(lost)} was not."
        return {"status": "failed", "paid": False,
                "summary": f"Not sent{': ' + reason if reason else ''}.{part} The money is still in your balance."}
    if any(s == "timeout" for s in status):
        return {"status": "pending", "paid": False,
                "summary": "Safaricom has not confirmed yet; Bitwave is checking with them."}
    return {"status": "pending", "paid": False, "summary": f"Sending {money(net)} now."}


@router.get("/api/reseller/withdrawals/{withdrawal_ids}/status")
async def withdrawal_status(
    withdrawal_ids: str,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """Whether a withdrawal reached the reseller: completed, failed (with Safaricom's
    reason; the money stays in the balance) or still pending. ``withdrawal_ids`` is the
    comma-separated list the withdraw call returned."""
    user = await get_current_user(token, db)
    try:
        ids = [int(x) for x in withdrawal_ids.split(",") if x.strip()][:10]
    except ValueError:
        raise HTTPException(status_code=400, detail="withdrawal_ids must be numbers")
    if not ids:
        raise HTTPException(status_code=400, detail="withdrawal_ids is empty")
    # the same account the withdraw ran as (a staff member acts as their owner)
    txns = (await db.execute(
        select(B2BTransaction).where(B2BTransaction.id.in_(ids), B2BTransaction.reseller_id == user.id)
    )).scalars().all()
    if len(txns) != len(set(ids)):
        raise HTTPException(status_code=404, detail="Withdrawal not found")
    return {**withdrawal_state(txns), "transfers": [_serialize_withdrawal_txn(t) for t in txns]}


# ---------------------------------------------------------------------------
# Admin: B2B transaction history
# ---------------------------------------------------------------------------

def _serialize_b2b_txn(txn: B2BTransaction) -> dict:
    return {
        "id": txn.id,
        "reseller_id": txn.reseller_id,
        "conversation_id": txn.conversation_id,
        "amount": txn.amount,
        "fee": txn.fee,
        "net_amount": txn.net_amount,
        "party_a": txn.party_a,
        "party_b": txn.party_b,
        "account_reference": txn.account_reference,
        "command_id": txn.command_id,
        "remarks": txn.remarks,
        "status": txn.status.value if hasattr(txn.status, "value") else txn.status,
        "result_code": txn.result_code,
        "result_desc": txn.result_desc,
        "transaction_id": txn.transaction_id,
        "created_at": txn.created_at.isoformat() if txn.created_at else None,
        "completed_at": txn.completed_at.isoformat() if txn.completed_at else None,
    }


@router.get("/api/admin/b2b-transactions")
async def list_b2b_transactions(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    status: Optional[str] = Query(None, description="Filter by status: pending, completed, failed, timeout, reversed"),
    reseller_id: Optional[int] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """List all B2B transactions (admin only)."""
    await _require_admin(token, db)

    filters = []
    if status:
        try:
            filters.append(B2BTransaction.status == B2BTransactionStatus(status))
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid status: {status}")
    if reseller_id:
        filters.append(B2BTransaction.reseller_id == reseller_id)
    if start_date:
        try:
            filters.append(B2BTransaction.created_at >= datetime.strptime(start_date, "%Y-%m-%d"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid start_date format, use YYYY-MM-DD")
    if end_date:
        try:
            filters.append(
                B2BTransaction.created_at < datetime.strptime(end_date, "%Y-%m-%d") + timedelta(days=1)
            )
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid end_date format, use YYYY-MM-DD")

    total = (await db.execute(
        select(func.count(B2BTransaction.id)).where(*filters) if filters
        else select(func.count(B2BTransaction.id))
    )).scalar()

    total_amount = float((await db.execute(
        select(func.coalesce(func.sum(B2BTransaction.net_amount), 0)).where(
            B2BTransaction.status == B2BTransactionStatus.COMPLETED,
            *(filters if filters else []),
        )
    )).scalar())

    total_fees = float((await db.execute(
        select(func.coalesce(func.sum(B2BTransaction.fee), 0)).where(
            B2BTransaction.status == B2BTransactionStatus.COMPLETED,
            *(filters if filters else []),
        )
    )).scalar())

    offset = (page - 1) * per_page
    stmt = (
        select(B2BTransaction, User.email, User.organization_name)
        .join(User, B2BTransaction.reseller_id == User.id)
    )
    if filters:
        stmt = stmt.where(*filters)
    stmt = stmt.order_by(B2BTransaction.created_at.desc()).offset(offset).limit(per_page)

    result = await db.execute(stmt)
    transactions = [
        {
            **_serialize_b2b_txn(txn),
            "reseller_email": email,
            "reseller_name": org_name,
        }
        for txn, email, org_name in result
    ]

    return {
        "page": page,
        "per_page": per_page,
        "total_count": total,
        "total_pages": (total + per_page - 1) // per_page,
        "summary": {
            "total_paid_out": round(total_amount, 2),
            "total_fees": round(total_fees, 2),
        },
        "transactions": transactions,
    }


class ResolveB2BRequest(BaseModel):
    outcome: str  # 'completed' | 'failed'
    receipt: Optional[str] = None
    note: str


@router.post("/api/admin/b2b-transactions/{txn_id}/resolve")
async def resolve_b2b_transaction(
    txn_id: int,
    request: ResolveB2BRequest,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Manually close a stuck (pending/timeout) B2B transaction after verifying
    it on the M-Pesa org/bank statement — the escape hatch for transactions
    Safaricom's status API can no longer answer for (stale 2033).

    outcome='completed' requires the real M-Pesa receipt from the statement
    and creates the same payout + fee ledger rows as a normal callback;
    outcome='failed' releases the balance (the reseller stays owed).
    """
    admin = await _require_admin(token, db)

    if not request.note or not request.note.strip():
        raise HTTPException(
            status_code=400,
            detail="A note is required — say what you verified on the statement",
        )

    outcome = request.outcome.strip().lower()
    if outcome not in ("completed", "failed"):
        raise HTTPException(status_code=400, detail="outcome must be 'completed' or 'failed'")

    txn = (
        await db.execute(
            select(B2BTransaction)
            .where(B2BTransaction.id == txn_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if not txn:
        raise HTTPException(status_code=404, detail="Transaction not found")
    if txn.status not in UNRESOLVED_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Transaction is already {txn.status.value if hasattr(txn.status, 'value') else txn.status} — only pending/timeout transactions can be resolved",
        )

    note = request.note.strip()
    if outcome == "completed":
        receipt = (request.receipt or "").strip()
        if not receipt:
            raise HTTPException(
                status_code=400,
                detail="The M-Pesa receipt from the statement is required to mark a payment completed",
            )
        txn.result_code = "0"
        txn.result_desc = f"Manually resolved as completed by admin {admin.id}: {note}"[:500]
        await _settle_completed_transaction(db, txn, receipt)
    else:
        created_at = txn.created_at or datetime.utcnow()
        if created_at > datetime.utcnow() - MANUAL_FAILURE_MIN_AGE:
            raise HTTPException(
                status_code=409,
                detail=(
                    "A payment cannot be manually marked failed during its first "
                    "48 hours; wait for Safaricom callback/status reconciliation "
                    "or mark it completed with the verified statement receipt"
                ),
            )
        txn.status = B2BTransactionStatus.FAILED
        txn.result_code = txn.result_code or "MANUAL"
        txn.result_desc = f"Manually resolved as failed by admin {admin.id}: {note}"[:500]

    await db.commit()
    await db.refresh(txn)
    logger.warning(
        "B2B txn %s manually resolved as %s by admin %s (reseller %s)",
        txn.id, outcome, admin.id, txn.reseller_id,
    )
    return {"transaction": _serialize_b2b_txn(txn)}


# ---------------------------------------------------------------------------
# Admin: reversed-payout detection from the M-Pesa org statement
# ---------------------------------------------------------------------------

# The portal's statement export for a month of payouts is well under 1 MB.
MAX_STATEMENT_BYTES = 5 * 1024 * 1024


@router.post("/api/admin/b2b-transactions/reversals/statement")
async def upload_b2b_reversal_statement(
    file: UploadFile = File(...),
    apply: bool = Form(False),
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """Find reseller payouts the receiving paybill/till reversed.

    Upload the M-Pesa org-portal statement export for shortcode 4159825
    (.xls as downloaded, or a CSV with the same columns). Safaricom sends no
    callback for a reversal and its status API keeps reporting the original
    payout as Completed, so this statement is the only signal.

    ``apply=false`` (default) is a dry run: it lists every reversal on the
    statement and what would happen. ``apply=true`` marks matched payouts
    ``reversed`` and re-owes the amount (payout + the fee we charged), so it
    rides the reseller's NEXT normal payout. Nothing is sent from here.
    Re-uploading the same statement is a no-op for anything already applied.
    """
    from app.services.b2b_reversals import (
        BLOCKING_OUTCOMES,
        OUTCOME_APPLIED,
        OUTCOME_MATCHED,
        StatementParseError,
        notify_admins_of_reversals,
        parse_statement,
        process_reversals,
    )

    admin = await _require_admin(token, db)
    content = await file.read(MAX_STATEMENT_BYTES + 1)
    if len(content) > MAX_STATEMENT_BYTES:
        raise HTTPException(status_code=413, detail="Statement file is too large (max 5 MB)")
    try:
        reversals = parse_statement(content, file.filename or "")
    except StatementParseError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Pure DB work, no network I/O: one short transaction for the whole file.
    matches = await process_reversals(db, reversals, apply=apply, admin_id=admin.id)
    await db.commit()

    applied = [m for m in matches if m.outcome == OUTCOME_APPLIED]
    if applied:
        # Own short session, after the ledger transaction has committed.
        await notify_admins_of_reversals(applied)

    counts: dict[str, int] = {}
    for m in matches:
        counts[m.outcome] = counts.get(m.outcome, 0) + 1
    return {
        "applied": apply,
        "reversals_found": len(reversals),
        "counts": counts,
        "to_apply": sum(1 for m in matches if m.outcome == OUTCOME_MATCHED),
        "needs_review": sum(1 for m in matches if m.outcome in BLOCKING_OUTCOMES),
        "requeued_total": round(sum(m.requeued_amount or 0 for m in applied), 2),
        "results": [m.as_dict() for m in matches],
    }


@router.get("/api/admin/resellers/{reseller_id}/b2b-transactions")
async def list_reseller_b2b_transactions(
    reseller_id: int,
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """List B2B transactions for a specific reseller."""
    await _require_admin(token, db)

    reseller = await db.get(User, reseller_id)
    if not reseller or reseller.role != UserRole.RESELLER:
        raise HTTPException(status_code=404, detail="Reseller not found")

    base_filter = B2BTransaction.reseller_id == reseller_id

    total = (await db.execute(
        select(func.count(B2BTransaction.id)).where(base_filter)
    )).scalar()

    offset = (page - 1) * per_page
    stmt = (
        select(B2BTransaction)
        .where(base_filter)
        .order_by(B2BTransaction.created_at.desc())
        .offset(offset)
        .limit(per_page)
    )
    result = await db.execute(stmt)
    transactions = [_serialize_b2b_txn(txn) for txn in result.scalars().all()]

    return {
        "reseller_id": reseller_id,
        "page": page,
        "per_page": per_page,
        "total_count": total,
        "total_pages": (total + per_page - 1) // per_page,
        "transactions": transactions,
    }
