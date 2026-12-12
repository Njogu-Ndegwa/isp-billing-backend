"""Auto-fallback from direct settlement to platform collection.

A direct-settling reseller's STK pushes pay straight into their own bank,
paybill or till (``direct_settlement``). A push Safaricom refuses up front
already falls back per transaction (``payment_gateway``). This module covers
the other case: the prompt goes out, then the *callback* comes back failed
because M-Pesa cannot credit the reseller's account.

On 2026-12-11 two Equity (247247) resellers had about half of all payments
fail this way for hours (callback ResultCode 17, "System internal error.")
and customers simply could not pay until we switched them by hand.

Merchant-side signal, derived from 14 days of production callbacks:
  * 2202 "The Account Number you provided is not exist", or
  * 17 whose description starts with "System internal error".
Code 17 is also "Rule limited." — a customer-side limit — so the code alone
is not enough. Wrong PIN, cancelled, timeouts and the like are customer or
network side and never count.

Trigger: over the reseller's last ``DIRECT_FALLBACK_WINDOW_MINUTES`` of
direct transactions, merchant rejections >= ``DIRECT_FALLBACK_MIN_REJECTIONS``
and more rejections than completed payments. Replayed on history it fires for
resellers 66 and 356 (the incident) and 775/784 (short real bank outages) and
nothing else.

Session discipline: the callback only schedules the check after its own
commit. The check runs in its own short session; the switch and the inbox/SMS
rows commit together, and the SMS provider is called only after that session
has closed. The switch is a conditional UPDATE, so concurrent callbacks
cannot both win — only the winner notifies.
"""

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import and_, case, func, or_, select, update

from app.config import settings
from app.db import database
from app.db.models import (
    CollectionMode,
    MessagingSettings,
    MpesaTransaction,
    MpesaTransactionStatus,
    ResellerInboxMessage,
    ResellerPaymentMethod,
    ResellerPaymentMethodType,
    Router,
    SmsMessage,
    SmsMessageKind,
    SmsMessageStatus,
    User,
    UserRole,
)
from app.services.direct_settlement import (
    DIRECT_ELIGIBLE_TYPES,
    SETTLEMENT_DIRECT,
    SETTLEMENT_PLATFORM,
)

logger = logging.getLogger(__name__)

RESELLER_SMS_CATEGORY = "direct_settlement_fallback"
OPS_SMS_CATEGORY = "ops_alert"

MERCHANT_REJECTION_CODES_ANY_DESC = ("2202",)
SYSTEM_INTERNAL_ERROR_CODE = "17"
SYSTEM_INTERNAL_ERROR_PREFIX = "system internal error"


def is_merchant_side_rejection(result_code, result_desc: Optional[str]) -> bool:
    """True when a failed direct STK callback is the reseller's account's
    fault (M-Pesa could not credit it), not the customer's or the network's."""
    code = str(result_code).strip() if result_code is not None else ""
    if code in MERCHANT_REJECTION_CODES_ANY_DESC:
        return True
    if code == SYSTEM_INTERNAL_ERROR_CODE:
        return (result_desc or "").strip().lower().startswith(SYSTEM_INTERNAL_ERROR_PREFIX)
    return False


def _merchant_rejection_clause():
    return or_(
        MpesaTransaction.result_code.in_(MERCHANT_REJECTION_CODES_ANY_DESC),
        and_(
            MpesaTransaction.result_code == SYSTEM_INTERNAL_ERROR_CODE,
            func.lower(func.ltrim(MpesaTransaction.result_desc)).like(
                SYSTEM_INTERNAL_ERROR_PREFIX + "%"
            ),
        ),
    )


def _collection_mode_value(value) -> Optional[str]:
    return getattr(value, "value", value)


def should_check_after_callback(txn: MpesaTransaction) -> bool:
    """Cheap in-memory gate the callback uses before scheduling a check."""
    return bool(
        settings.DIRECT_FALLBACK_ENABLED
        and txn.reseller_id
        and txn.status == MpesaTransactionStatus.failed
        and _collection_mode_value(txn.collection_mode) == CollectionMode.DIRECT.value
        and is_merchant_side_rejection(txn.result_code, txn.result_desc)
    )


@dataclass
class FallbackStats:
    rejections: int
    completed: int
    sample_desc: Optional[str]
    latest_rejected_router_id: Optional[int]


async def _window_stats(db, reseller_id: int, since: datetime) -> FallbackStats:
    """Counts over the reseller's recent direct-settlement transactions.

    Rows from routers assigned a non-direct-settlement method (e.g. the
    reseller's own Daraja keys, also stamped DIRECT) are left out: switching
    settlement mode would not change how those are collected.
    """
    rejection = _merchant_rejection_clause()
    base = (
        select(
            func.coalesce(func.sum(case(
                (and_(MpesaTransaction.status == MpesaTransactionStatus.failed,
                      rejection), 1),
                else_=0,
            )), 0),
            func.coalesce(func.sum(case(
                (MpesaTransaction.status == MpesaTransactionStatus.completed, 1),
                else_=0,
            )), 0),
        )
        .select_from(MpesaTransaction)
        .outerjoin(Router, Router.id == MpesaTransaction.router_id)
        .outerjoin(ResellerPaymentMethod,
                   ResellerPaymentMethod.id == Router.payment_method_id)
        .where(
            MpesaTransaction.reseller_id == reseller_id,
            MpesaTransaction.collection_mode == CollectionMode.DIRECT,
            MpesaTransaction.created_at >= since,
            or_(
                ResellerPaymentMethod.id.is_(None),
                ResellerPaymentMethod.method_type.in_(list(DIRECT_ELIGIBLE_TYPES)),
            ),
        )
    )
    rejections, completed = (await db.execute(base)).one()

    latest = (await db.execute(
        select(MpesaTransaction.result_desc, MpesaTransaction.router_id)
        .where(
            MpesaTransaction.reseller_id == reseller_id,
            MpesaTransaction.collection_mode == CollectionMode.DIRECT,
            MpesaTransaction.created_at >= since,
            MpesaTransaction.status == MpesaTransactionStatus.failed,
            rejection,
        )
        .order_by(MpesaTransaction.created_at.desc())
        .limit(1)
    )).first()
    return FallbackStats(
        rejections=int(rejections or 0),
        completed=int(completed or 0),
        sample_desc=(latest.result_desc if latest else None),
        latest_rejected_router_id=(latest.router_id if latest else None),
    )


def trigger_holds(stats: FallbackStats, min_rejections: int) -> bool:
    return stats.rejections >= min_rejections and stats.rejections > stats.completed


def _method_type(pm: ResellerPaymentMethod) -> ResellerPaymentMethodType:
    mt = pm.method_type
    return ResellerPaymentMethodType(mt) if isinstance(mt, str) else mt


def describe_destination(pm: Optional[ResellerPaymentMethod]) -> str:
    if pm is None:
        return "your bank/paybill/till"
    mt = _method_type(pm)
    if mt == ResellerPaymentMethodType.BANK_ACCOUNT:
        return (f"bank account (paybill {pm.bank_paybill_number})"
                if pm.bank_paybill_number else "bank account")
    if mt == ResellerPaymentMethodType.MPESA_PAYBILL:
        return (f"paybill {pm.mpesa_paybill_number}"
                if pm.mpesa_paybill_number else "paybill")
    if mt == ResellerPaymentMethodType.MPESA_TILL:
        return f"till {pm.mpesa_till_number}" if pm.mpesa_till_number else "till"
    return "your bank/paybill/till"


async def _destination_method(db, reseller_id: int,
                              router_id: Optional[int]) -> Optional[ResellerPaymentMethod]:
    """The method the rejected payments were paying into, best effort."""
    if router_id is not None:
        pm = (await db.execute(
            select(ResellerPaymentMethod)
            .join(Router, Router.payment_method_id == ResellerPaymentMethod.id)
            .where(Router.id == router_id)
        )).scalar_one_or_none()
        if pm is not None and _method_type(pm) in DIRECT_ELIGIBLE_TYPES:
            return pm
    from app.services.mpesa_b2b import resolve_b2b_payment_method

    pm = await resolve_b2b_payment_method(db, reseller_id)
    if pm is not None and _method_type(pm) in DIRECT_ELIGIBLE_TYPES:
        return pm
    return None


def _payout_sentence(frequency: str) -> str:
    if frequency == "daily":
        return "Your money is sent to your account in the nightly payout."
    if frequency == "manual":
        return ("Your money is collected for you and you can withdraw it "
                "from the Payouts page at any time.")
    return "Your money is sent to your account on your payout schedule."


def render_reseller_message(destination: str, reason: Optional[str],
                            payout_frequency: str) -> str:
    reason_text = (reason or "payment rejected").strip().rstrip(".")[:120]
    return (
        f"M-Pesa has been rejecting payments into your {destination} "
        f"(error: {reason_text}), so your customers could not pay. "
        f"We have moved your payments to the Bitwave paybill so customers can "
        f"pay now. {_payout_sentence(payout_frequency)} Once your bank/paybill "
        f"is fixed, you can switch back to direct payments yourself in "
        f"Settings."
    )


RESELLER_SUBJECT = "Customer payments moved to the Bitwave paybill"


async def check_direct_settlement_fallback(reseller_id: int,
                                           now: Optional[datetime] = None) -> bool:
    """Switch ``reseller_id`` to platform collection if the trigger holds.

    Background entry point: own short session, never raises. Returns True
    only for the call that actually performed the switch.
    """
    if not settings.DIRECT_FALLBACK_ENABLED:
        return False
    now = now or datetime.utcnow()
    since = now - timedelta(minutes=settings.DIRECT_FALLBACK_WINDOW_MINUTES)
    min_rejections = settings.DIRECT_FALLBACK_MIN_REJECTIONS
    reseller_sms_ids: list[int] = []
    ops_sms_ids: list[int] = []

    try:
        async with database.async_session() as db:
            mode = (await db.execute(
                select(User.settlement_mode).where(User.id == reseller_id)
            )).scalar_one_or_none()
            if mode != SETTLEMENT_DIRECT:
                return False

            stats = await _window_stats(db, reseller_id, since)
            if not trigger_holds(stats, min_rejections):
                return False

            # Race-safe switch: only one concurrent check sees the row still
            # in 'direct'; everyone else updates 0 rows and stops here.
            switched = (await db.execute(
                update(User)
                .where(User.id == reseller_id,
                       User.settlement_mode == SETTLEMENT_DIRECT)
                .values(settlement_mode=SETTLEMENT_PLATFORM)
                .execution_options(synchronize_session=False)
            )).rowcount
            if switched != 1:
                await db.rollback()
                return False

            reseller = await db.get(User, reseller_id)
            pm = await _destination_method(db, reseller_id,
                                           stats.latest_rejected_router_id)
            destination = describe_destination(pm)
            from app.services.mpesa_b2b import get_payout_schedule

            frequency, _ = await get_payout_schedule(db, reseller_id)
            body = render_reseller_message(destination, stats.sample_desc, frequency)

            logger.warning(
                "[DIRECT-FALLBACK] Reseller %s switched direct -> platform: "
                "%d merchant-side rejections vs %d completed in the last %d min "
                "(destination=%s, sample=%r)",
                reseller_id, stats.rejections, stats.completed,
                settings.DIRECT_FALLBACK_WINDOW_MINUTES, destination,
                stats.sample_desc,
            )

            admin_ids = (await db.execute(
                select(User.id).where(User.role == UserRole.ADMIN).order_by(User.id)
            )).scalars().all()
            msg_settings = await db.get(MessagingSettings, 1)
            messaging_enabled = bool(msg_settings.enabled) if msg_settings else True
            phone = (reseller.support_phone or "").strip() if reseller else ""
            send_sms = bool(phone) and messaging_enabled

            from app.services.messaging import count_segments

            if admin_ids:
                db.add(ResellerInboxMessage(
                    recipient_user_id=reseller_id,
                    sender_user_id=admin_ids[0],
                    subject=RESELLER_SUBJECT,
                    body=body[:2000],
                    sent_sms=send_sms,
                ))
            else:
                logger.warning("[DIRECT-FALLBACK] No admin user; reseller %s "
                               "inbox notice skipped", reseller_id)
            if send_sms:
                segments = count_segments(body)
                row = SmsMessage(
                    user_id=reseller_id,
                    recipient_phone=phone[:20],
                    body=body,
                    segments=segments,
                    credits_charged=0,  # platform-paid notice, never billed to the reseller
                    kind=SmsMessageKind.ADMIN_TO_RESELLER,
                    category=RESELLER_SMS_CATEGORY,
                    status=SmsMessageStatus.QUEUED,
                )
                db.add(row)
                await db.flush()
                reseller_sms_ids.append(row.id)

            org = (reseller.organization_name if reseller else None) or f"#{reseller_id}"
            ops_body = (
                f"Reseller {reseller_id} ({org}) was switched from direct to "
                f"platform collection automatically: {stats.rejections} "
                f"merchant-side M-Pesa rejections vs {stats.completed} completed "
                f"payments in the last {settings.DIRECT_FALLBACK_WINDOW_MINUTES} "
                f"minutes into their {destination}. Sample error: "
                f"{stats.sample_desc!r}. The reseller has been told and can "
                f"switch back in Settings."
            )[:2000]
            for admin_id in admin_ids:
                db.add(ResellerInboxMessage(
                    recipient_user_id=admin_id,
                    sender_user_id=admin_ids[0],
                    subject=f"[Ops] Reseller {reseller_id} moved to platform collection"[:200],
                    body=ops_body,
                    sent_sms=False,
                ))
            ops_phone = (getattr(settings, "OPS_ALERT_SMS_PHONE", "") or "").strip()
            if ops_phone and admin_ids:
                ops_sms = (
                    f"OPS: reseller {reseller_id} auto-moved to platform "
                    f"collection ({stats.rejections} M-Pesa rejections vs "
                    f"{stats.completed} paid in {settings.DIRECT_FALLBACK_WINDOW_MINUTES}m)."
                )[:300]
                row = SmsMessage(
                    user_id=admin_ids[0],
                    recipient_phone=ops_phone[:20],
                    body=ops_sms,
                    segments=count_segments(ops_sms),
                    credits_charged=0,
                    kind=SmsMessageKind.ADMIN_TO_RESELLER,
                    category=OPS_SMS_CATEGORY,
                    status=SmsMessageStatus.QUEUED,
                )
                db.add(row)
                await db.flush()
                ops_sms_ids.append(row.id)

            await db.commit()
        # --- session closed; only now may anything leave the process ---
    except Exception:  # noqa: BLE001 - background check must never raise
        logger.exception("[DIRECT-FALLBACK] check failed for reseller %s", reseller_id)
        return False

    sms_ids = reseller_sms_ids + ops_sms_ids
    if sms_ids:
        try:
            from app.services.sms_dispatch import dispatch_admin_sms_messages

            await dispatch_admin_sms_messages(
                sms_ids, settings.SMS_SENDER_ID, owner_user_id=None,
            )
        except Exception:  # noqa: BLE001 - SMS is best effort
            logger.exception("[DIRECT-FALLBACK] SMS dispatch failed for reseller %s",
                             reseller_id)
    return True


def schedule_check_after_callback(background_tasks, txn: MpesaTransaction) -> None:
    """Called by the STK callback AFTER it committed the failed transaction."""
    try:
        if not should_check_after_callback(txn):
            return
        reseller_id = txn.reseller_id
        if background_tasks is not None:
            background_tasks.add_task(check_direct_settlement_fallback, reseller_id)
        else:
            asyncio.create_task(check_direct_settlement_fallback(reseller_id))
    except Exception:  # noqa: BLE001 - never break the callback
        logger.exception("[DIRECT-FALLBACK] could not schedule check")
