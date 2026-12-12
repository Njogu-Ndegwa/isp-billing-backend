from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, and_, func
from sqlalchemy.orm import selectinload
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timedelta
from app.db.database import get_db
from app.db.models import (
    Router, Customer, Plan, PlanType, MpesaTransaction, MpesaTransactionStatus,
    CustomerStatus, CustomerPayment, CollectionMode, ConnectionType, User, PaymentMethod,
    ProvisioningAttemptEntrypoint, ProvisioningAttemptSource,
    C2BTransaction, C2BTransactionStatus,
    OutageCompensation, OutageCompensationItem, PaymentStatus, UserRole,
)
from app.services.auth import verify_token, get_current_user
from app.services import local_day
from app.services.subscription import enforce_active_subscription
from app.services.hotspot_provisioning import (
    build_hotspot_payload,
    get_or_create_provisioning_attempt,
    get_recent_delivery_attempt_for_customer,
    load_delivery_attempts_by_source,
    log_provisioning_event,
    provision_hotspot_customer,
    schedule_provisioning_attempt,
    serialize_delivery_attempt,
)
from app.services.mpesa_transactions import update_mpesa_transaction_status
from app.services import mpesa_results
from app.services.payment_numbers import PAYMENT_SEARCH_DESCRIPTION, payment_search_condition
from app.services.billing import apply_failed_payment_customer_status, make_payment
from app.services.plan_cache import FREE_TRIAL_NOT_PURCHASABLE, plan_model_allows_router
from app.services.pppoe_provisioning import call_pppoe_provision, build_pppoe_payload
import logging
import json

logger = logging.getLogger(__name__)

# How long a pending M-Pesa txn blocks a second STK push for the same customer
DUP_GUARD_WINDOW = timedelta(minutes=3)


def _settlement_of_mpesa(collection_mode) -> str:
    """'direct' when the money went straight to the reseller's own account
    (direct settlement / reseller Daraja keys), else 'platform' (collected on
    the system paybill; NULL legacy rows are platform)."""
    return "direct" if collection_mode == CollectionMode.DIRECT else "platform"


def _settlement_of_c2b(business_shortcode) -> str:
    from app.config import settings as _settings
    return "platform" if str(business_shortcode or "") == str(_settings.MPESA_SHORTCODE) else "direct"


router = APIRouter(tags=["payments"])


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------

class HotspotPaymentRequest(BaseModel):
    phone: str
    plan_id: int
    mac_address: str
    router_id: int
    name: Optional[str] = None
    payment_method: str = "mobile_money"  # mobile_money or cash
    payment_reference: Optional[str] = None


class InitiateMpesaPaymentRequest(BaseModel):
    customer_id: int
    amount: float
    phone: str


async def _restore_customer_after_failed_mobile_money(
    customer_id: Optional[int],
    original_state: Optional[dict],
) -> None:
    """Compensate customer changes committed before a failed provider call.

    Existing customers regain their exact pre-attempt fields. A newly-created
    customer remains inactive so the guest can retry against the same row and
    the failed transaction retains a valid customer reference.
    """
    if not customer_id:
        return

    from app.db.database import AsyncSessionLocal

    async with AsyncSessionLocal() as fresh_db:
        customer = await fresh_db.get(Customer, customer_id)
        if not customer:
            return
        if original_state is None:
            customer.status = CustomerStatus.INACTIVE
        else:
            for field, value in original_state.items():
                setattr(customer, field, value)
        await fresh_db.commit()


def _router_auth_value(router: Optional[Router]) -> Optional[str]:
    auth_method = getattr(router, "auth_method", None)
    if auth_method is None:
        return None
    return auth_method.value if hasattr(auth_method, "value") else str(auth_method)


def _manual_provision_support(
    payment_method: str,
    status: str,
    customer: Optional[Customer],
    router_obj: Optional[Router],
    plan: Optional[Plan],
) -> tuple[bool, Optional[str]]:
    if payment_method == PaymentMethod.MOBILE_MONEY.value:
        if status not in (
            MpesaTransactionStatus.completed.value,
            MpesaTransactionStatus.pending.value,
        ):
            return False, "Only completed or pending mobile money transactions can be manually provisioned"
    elif status != "completed":
        return False, "Only completed transactions can be manually provisioned"

    if not customer:
        return False, "Transaction has no linked customer"
    if not router_obj:
        return False, "Customer has no router assigned"
    if not plan:
        return False, "Customer has no plan assigned"
    if _router_auth_value(router_obj) == "RADIUS":
        return False, "Manual provisioning is disabled for RADIUS routers"
    if plan.connection_type != ConnectionType.HOTSPOT:
        return False, "Only direct hotspot transactions are supported"
    if not customer.mac_address:
        return False, "Customer has no MAC address"
    # A pending payment is finalized (and the expiry extended) before the push;
    # a completed one only replays access. Replaying it after the paid time ran
    # out put the customer back online for free, and expiry cleanup, which only
    # looks at ACTIVE customers, never removed them again (2026-10-10, TDK).
    is_pending = (
        payment_method == PaymentMethod.MOBILE_MONEY.value
        and status == MpesaTransactionStatus.pending.value
    )
    if not is_pending and (customer.expiry is None or customer.expiry <= datetime.utcnow()):
        return False, "This customer's paid time has ended. Record a new payment to reconnect them."

    return True, None


def _calculate_days_paid_for(duration_value: int, duration_unit: str) -> int:
    if duration_unit == "MINUTES":
        return max(1, duration_value // (24 * 60))
    if duration_unit == "HOURS":
        return max(1, duration_value // 24)
    return duration_value


async def _resolve_customer_payment_plan(
    db: AsyncSession,
    customer: Customer,
) -> tuple[Optional[Plan], int, str]:
    pending_data = None
    if customer.pending_update_data:
        try:
            pending_data = (
                json.loads(customer.pending_update_data)
                if isinstance(customer.pending_update_data, str)
                else customer.pending_update_data
            )
        except (json.JSONDecodeError, TypeError):
            pending_data = None

    if pending_data and pending_data.get("plan_id"):
        pending_plan_stmt = select(Plan).where(Plan.id == pending_data["plan_id"])
        pending_plan_result = await db.execute(pending_plan_stmt)
        plan = pending_plan_result.scalar_one_or_none() or customer.plan
        if plan:
            customer.plan_id = plan.id
            customer.plan = plan
    else:
        plan = customer.plan

    duration_value = plan.duration_value if plan else 1
    duration_unit = plan.duration_unit.value.upper() if plan else "DAYS"
    customer.pending_update_data = None
    await db.flush()
    return plan, duration_value, duration_unit


async def _finalize_pending_mobile_money_transaction(
    db: AsyncSession,
    tx: MpesaTransaction,
    customer: Customer,
    actor_user_id: int,
) -> tuple[Plan, CustomerPayment]:
    from app.services.reseller_payments import (
        record_customer_payment,
        resolve_mpesa_collection_mode,
    )

    from app.services.pppoe_expired_guards import drop_unpaid_page_plan

    drop_unpaid_page_plan(customer, tx.amount)
    plan, duration_value, duration_unit = await _resolve_customer_payment_plan(db, customer)
    if not plan:
        raise HTTPException(status_code=400, detail="Customer has no plan assigned")

    days_paid_for = _calculate_days_paid_for(duration_value, duration_unit)
    reference = tx.mpesa_receipt_number or tx.checkout_request_id

    tx.status = MpesaTransactionStatus.completed
    tx.failure_source = None
    tx.result_code = tx.result_code or "MANUAL_COMPLETED"
    tx.result_desc = (
        tx.result_desc
        or f"Manually marked completed and provisioned by user {actor_user_id}"
    )
    tx.updated_at = datetime.utcnow()

    payment = await record_customer_payment(
        db=db,
        customer_id=customer.id,
        reseller_id=customer.user_id,
        amount=float(tx.amount),
        payment_method=PaymentMethod.MOBILE_MONEY,
        days_paid_for=days_paid_for,
        payment_reference=reference,
        notes=f"Manual completion from pending M-Pesa TX: {tx.checkout_request_id}",
        duration_value=duration_value,
        duration_unit=duration_unit,
        collection_mode=await resolve_mpesa_collection_mode(db, tx, customer),
    )
    await db.refresh(customer)
    return plan, payment


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

def _schedule_direct_fallback_check(background_tasks, mpesa_txn) -> None:
    from app.services.direct_settlement_fallback import schedule_check_after_callback

    schedule_check_after_callback(background_tasks, mpesa_txn)


@router.post("/api/mpesa/callback")
async def mpesa_direct_callback(payload: dict, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    """Handle standard M-Pesa STK Push callback"""
    logger.info(f"--- M-Pesa Direct Callback Received: {json.dumps(payload, indent=2)}")
    
    from app.db.models import MpesaTransaction, MpesaTransactionStatus, FailureSource
    checkout_request_id = None
    
    try:
        # Extract M-Pesa callback data
        body = payload.get("Body", {})
        stk_callback = body.get("stkCallback", {})
        
        checkout_request_id = stk_callback.get("CheckoutRequestID")
        merchant_request_id = stk_callback.get("MerchantRequestID")
        result_code = stk_callback.get("ResultCode")
        if result_code is not None:
            try:
                result_code = int(result_code)
            except (TypeError, ValueError):
                logger.error(f"Non-numeric ResultCode {result_code!r} in callback for {checkout_request_id}")
        result_desc = stk_callback.get("ResultDesc")
        
        if not checkout_request_id:
            logger.error("Missing CheckoutRequestID in callback")
            return {"ResultCode": 1, "ResultDesc": "Missing CheckoutRequestID"}
        
        # Look up transaction
        stmt = (
            select(MpesaTransaction)
            .where(MpesaTransaction.checkout_request_id == checkout_request_id)
            .with_for_update()
        )
        result = await db.execute(stmt)
        mpesa_txn = result.scalar_one_or_none()
        
        if not mpesa_txn:
            # --- Orphan payment recovery ---
            # If Safaricom processed the STK push but we never recorded the transaction
            # (e.g. httpx timeout reading their response), try to match by phone number.
            cb_metadata = stk_callback.get("CallbackMetadata", {})
            cb_items = cb_metadata.get("Item", [])
            cb_phone = cb_amount = cb_receipt = None
            for item in cb_items:
                name = item.get("Name")
                if name == "PhoneNumber":
                    cb_phone = str(item.get("Value"))
                elif name == "Amount":
                    cb_amount = item.get("Value")
                elif name == "MpesaReceiptNumber":
                    cb_receipt = item.get("Value")

            if result_code == 0 and cb_phone and cb_amount:
                logger.warning(
                    f"[RECOVERY] Transaction not found for {checkout_request_id} "
                    f"but payment SUCCEEDED (phone={cb_phone}, amount={cb_amount}, receipt={cb_receipt}). "
                    f"Attempting recovery..."
                )
                phone_variants = [cb_phone]
                if cb_phone.startswith("254"):
                    phone_variants.append("0" + cb_phone[3:])
                    phone_variants.append("+" + cb_phone)
                elif cb_phone.startswith("+254"):
                    phone_variants.append("0" + cb_phone[4:])
                    phone_variants.append(cb_phone[1:])
                elif cb_phone.startswith("0"):
                    phone_variants.append("254" + cb_phone[1:])
                    phone_variants.append("+254" + cb_phone[1:])

                customer_stmt = (
                    select(Customer)
                    .options(selectinload(Customer.plan), selectinload(Customer.router))
                    .where(
                        Customer.phone.in_(phone_variants),
                        Customer.status.in_([CustomerStatus.PENDING, CustomerStatus.INACTIVE]),
                    )
                    .order_by(Customer.created_at.desc())
                    .limit(1)
                )
                cust_result = await db.execute(customer_stmt)
                orphan_customer = cust_result.scalar_one_or_none()

                if orphan_customer:
                    logger.info(
                        f"[RECOVERY] Matched orphan payment to customer {orphan_customer.id} "
                        f"({orphan_customer.name}, phone={cb_phone})"
                    )
                    mpesa_txn = MpesaTransaction(
                        checkout_request_id=checkout_request_id,
                        merchant_request_id=merchant_request_id,
                        phone_number=cb_phone,
                        amount=float(cb_amount),
                        reference=f"RECOVERED-{checkout_request_id}",
                        customer_id=orphan_customer.id,
                        reseller_id=orphan_customer.user_id,
                        router_id=orphan_customer.router_id,
                        plan_id=orphan_customer.plan_id,
                        collection_mode=None,
                        status=MpesaTransactionStatus.pending,
                        created_at=datetime.utcnow(),
                        updated_at=datetime.utcnow(),
                    )
                    from app.services.reseller_payments import resolve_mpesa_collection_mode
                    mpesa_txn.collection_mode = await resolve_mpesa_collection_mode(
                        db, mpesa_txn, orphan_customer
                    )
                    db.add(mpesa_txn)
                    await db.flush()
                else:
                    logger.error(
                        f"[RECOVERY] No matching customer for orphan payment "
                        f"(phone={cb_phone}, amount={cb_amount}, receipt={cb_receipt}). "
                        f"Manual reconciliation required."
                    )
                    return {"ResultCode": 0, "ResultDesc": "Payment received - manual reconciliation needed"}
            else:
                logger.error(f"Transaction not found for CheckoutRequestID: {checkout_request_id}")
                return {"ResultCode": 1, "ResultDesc": "Transaction not found"}
        
        # DUPLICATE CALLBACK PROTECTION:
        # - completed is FINAL: ignore any further callbacks.
        # - failed/expired + a SUCCESS callback means an earlier reconcile pass
        #   misclassified the txn (e.g. old 4999 handling) or it expired during
        #   a Safaricom outage. Safaricom is the source of truth for money —
        #   process it so the customer gets what they paid for.
        if mpesa_txn.status == MpesaTransactionStatus.completed:
            logger.warning(f"Duplicate callback ignored for {checkout_request_id} - status: {mpesa_txn.status.value}")
            return {"ResultCode": 0, "ResultDesc": "Already processed"}
        if mpesa_txn.status in (MpesaTransactionStatus.failed, MpesaTransactionStatus.expired):
            if result_code == 0:
                logger.warning(
                    f"[REVIVAL] SUCCESS callback for previously-{mpesa_txn.status.value} "
                    f"txn {checkout_request_id} — processing it"
                )
            else:
                logger.warning(f"Duplicate callback ignored for {checkout_request_id} - status: {mpesa_txn.status.value}")
                return {"ResultCode": 0, "ResultDesc": "Already processed"}
        
        # Extract callback metadata
        callback_metadata = stk_callback.get("CallbackMetadata", {})
        items = callback_metadata.get("Item", [])
        
        receipt_number = None
        amount = None
        phone_number = None
        
        for item in items:
            name = item.get("Name")
            if name == "MpesaReceiptNumber":
                receipt_number = item.get("Value")
            elif name == "Amount":
                amount = item.get("Value")
            elif name == "PhoneNumber":
                phone_number = item.get("Value")
        
        # Update transaction status and always store result details
        mpesa_txn.result_code = str(result_code) if result_code is not None else None
        mpesa_txn.result_desc = result_desc
        
        if result_code == 0:
            mpesa_txn.status = MpesaTransactionStatus.completed
            mpesa_txn.mpesa_receipt_number = receipt_number
            mpesa_txn.failure_source = None  # Success - no failure
            status = "completed"
        else:
            mpesa_txn.status = MpesaTransactionStatus.failed
            mpesa_txn.failure_source = FailureSource.CLIENT
            status = "failed"
            logger.warning(f"Transaction {checkout_request_id} failed (client): code={result_code}, desc={result_desc}")
        
        mpesa_txn.updated_at = datetime.utcnow()
        if mpesa_txn.customer_id is None and mpesa_txn.reseller_id is not None:
            if status == "completed":
                from app.services.reseller_payments import record_detached_mpesa_payment

                await record_detached_mpesa_payment(
                    db, mpesa_txn, amount=float(amount or mpesa_txn.amount),
                    notes=f"M-Pesa STK Push. TX: {checkout_request_id}",
                )
            await db.commit()
            _schedule_direct_fallback_check(background_tasks, mpesa_txn)
            return {"ResultCode": 0, "ResultDesc": "Payment result recorded"}

        await db.commit()
        # A direct-settlement push the reseller's account rejected: check, in
        # its own session after this response, whether to move the reseller
        # to platform collection (app/services/direct_settlement_fallback.py).
        _schedule_direct_fallback_check(background_tasks, mpesa_txn)
        
        # Get customer via transaction
        customer_id = mpesa_txn.customer_id
        stmt = (
            select(Customer)
            .options(selectinload(Customer.plan), selectinload(Customer.router))
            .where(Customer.id == customer_id)
        )
        result = await db.execute(stmt)
        customer = result.scalar_one_or_none()
        
        if not customer:
            # Customer deletion may have committed since we saved the result.
            await db.refresh(mpesa_txn)
            if status == "completed" and mpesa_txn.customer_id is None and mpesa_txn.reseller_id is not None:
                from app.services.reseller_payments import record_detached_mpesa_payment

                await record_detached_mpesa_payment(
                    db, mpesa_txn, amount=float(amount or mpesa_txn.amount),
                    notes=f"M-Pesa STK Push. TX: {checkout_request_id}",
                )
                await db.commit()
                return {"ResultCode": 0, "ResultDesc": "Payment result recorded"}
            logger.error(f"Customer {customer_id} not found")
            return {"ResultCode": 1, "ResultDesc": "Customer not found"}
        
        # Process payment similar to lipay callback
        if status == "completed":
            logger.info(f"PAYMENT CONFIRMED for customer {customer.id}")
            
            # Record payment
            from app.services.reseller_payments import (
                record_customer_payment,
                resolve_mpesa_collection_mode,
            )
            from app.db.models import PaymentMethod
            
            # Check for pending plan change (customer paying for a different plan)
            from app.services.pppoe_expired_guards import drop_unpaid_page_plan

            drop_unpaid_page_plan(customer, mpesa_txn.amount)
            pending_data = None
            if customer.pending_update_data:
                try:
                    pending_data = json.loads(customer.pending_update_data) if isinstance(customer.pending_update_data, str) else customer.pending_update_data
                except (json.JSONDecodeError, TypeError):
                    pending_data = None
            
            # Use pending plan data if available, otherwise use customer's current plan
            if pending_data and pending_data.get("plan_id"):
                # Fetch the plan they're actually paying for
                pending_plan_stmt = select(Plan).where(Plan.id == pending_data["plan_id"])
                pending_plan_result = await db.execute(pending_plan_stmt)
                plan = pending_plan_result.scalar_one_or_none() or customer.plan
                
                # Update customer's plan_id to the new plan
                if plan:
                    customer.plan_id = plan.id
                    logger.info(f"[PLAN] Updated customer {customer.id} plan_id to {plan.id} ({plan.name})")
            else:
                plan = customer.plan
            
            duration_value = plan.duration_value if plan else 1
            duration_unit = plan.duration_unit.value.upper() if plan else "DAYS"
            
            logger.info(f"[PLAN DEBUG] Customer {customer.id} - Plan: {plan.name if plan else 'None'}, "
                       f"duration_value: {duration_value}, duration_unit: {duration_unit}")
            
            # Clear pending_update_data after applying
            customer.pending_update_data = None
            
            # Calculate days_paid_for for financial tracking (minimum 1 day)
            if duration_unit == "MINUTES":
                days_paid_for = max(1, duration_value // (24 * 60))  # minutes to days
            elif duration_unit == "HOURS":
                days_paid_for = max(1, duration_value // 24)  # hours to days
            else:  # DAYS
                days_paid_for = duration_value
            
            payment = await record_customer_payment(
                db=db,
                customer_id=customer.id,
                reseller_id=customer.user_id,
                amount=float(amount or mpesa_txn.amount),
                payment_method=PaymentMethod.MOBILE_MONEY,
                days_paid_for=days_paid_for,
                payment_reference=receipt_number,
                notes=f"M-Pesa STK Push. TX: {checkout_request_id}",
                duration_value=duration_value,
                duration_unit=duration_unit,
                collection_mode=await resolve_mpesa_collection_mode(
                    db, mpesa_txn, customer
                ),
            )
            
            logger.info(f"[AUDIT] Payment recorded: ID {payment.id}, Amount: {amount}, Days: {days_paid_for}")
            
            # Provision based on connection type
            if customer.plan and customer.plan.connection_type == ConnectionType.PPPOE:
                if customer.pppoe_username and customer.router:
                    pppoe_payload = build_pppoe_payload(customer, customer.router)
                    logger.info(f"Prepared PPPoE Payload for customer {customer.id} -> Router: {customer.router.ip_address}")
                    await db.commit()
                    background_tasks.add_task(call_pppoe_provision, pppoe_payload)
                else:
                    logger.error(
                        "[CALLBACK] Skipping PPPoE provisioning for customer %s - "
                        "missing pppoe_username or router (router_id=%s, username=%s)",
                        customer.id,
                        customer.router_id,
                        customer.pppoe_username,
                    )
            elif customer.plan and customer.plan.connection_type == ConnectionType.STATIC_IP:
                from app.services.static_ip import schedule_static_provision

                await db.commit()
                schedule_static_provision(customer.id)
            elif customer.mac_address and customer.router:
                router_obj = customer.router
                hotspot_payload = build_hotspot_payload(
                    customer,
                    plan,
                    router_obj,
                    comment=f"Payment successful for {customer.name}",
                )
                attempt = await get_or_create_provisioning_attempt(
                    db,
                    customer_id=customer.id,
                    router_id=router_obj.id,
                    mac_address=customer.mac_address,
                    source_table=ProvisioningAttemptSource.MPESA_TRANSACTION,
                    source_pk=mpesa_txn.id,
                    external_reference=checkout_request_id,
                    entrypoint=ProvisioningAttemptEntrypoint.HOTSPOT_PAYMENT,
                )
                await schedule_provisioning_attempt(db, attempt)
                await db.commit()
                logger.info(f"Prepared MikroTik Payload for customer {customer.id} -> Router: {router_obj.ip_address}")
                await log_provisioning_event(
                    customer_id=customer.id,
                    router_id=router_obj.id,
                    mac_address=customer.mac_address,
                    action="hotspot_payment",
                    status="scheduled",
                    details=f"Queued after M-Pesa callback for router {router_obj.ip_address}",
                    attempt_id=attempt.id,
                )
                background_tasks.add_task(
                    provision_hotspot_customer,
                    customer.id,
                    router_obj.id,
                    hotspot_payload,
                    "hotspot_payment",
                    attempt.id,
                )
            else:
                logger.error(
                    "[CALLBACK] Skipping hotspot provisioning for customer %s - "
                    "missing mac_address or router (router_id=%s, mac_address=%s)",
                    customer.id,
                    customer.router_id,
                    customer.mac_address,
                )

            # A paybill with C2B URLs registered also sends a C2B copy of this
            # receipt; if it beat this callback it sits in the reseller's
            # unmatched list. Retire it (own session, never raises).
            from app.services.c2b_handler import mark_stk_echo_after_stk_payment
            await mark_stk_echo_after_stk_payment(
                receipt_number,
                customer_id=customer.id,
                reseller_id=customer.user_id,
            )

            return {"ResultCode": 0, "ResultDesc": "Payment processed successfully"}
        
        else:
            logger.info(f"Payment failed for customer {customer.id}")
            apply_failed_payment_customer_status(customer)
            await db.commit()
            return {"ResultCode": 0, "ResultDesc": "Payment failed"}
            
    except Exception as e:
        logger.error(f"Error processing M-Pesa callback: {str(e)}")
        # Try to record the server-side failure on the transaction
        try:
            if checkout_request_id:
                async with db.begin():
                    fail_stmt = select(MpesaTransaction).where(
                        MpesaTransaction.checkout_request_id == checkout_request_id
                    )
                    fail_result = await db.execute(fail_stmt)
                    fail_txn = fail_result.scalar_one_or_none()
                    if fail_txn and fail_txn.status == MpesaTransactionStatus.pending:
                        fail_txn.status = MpesaTransactionStatus.failed
                        fail_txn.failure_source = FailureSource.SERVER
                        fail_txn.result_code = "SERVER_ERROR"
                        fail_txn.result_desc = f"Server error during callback processing: {str(e)[:450]}"
                        fail_txn.updated_at = datetime.utcnow()
        except Exception as inner_e:
            logger.error(f"Failed to record server error on transaction: {str(inner_e)}")
        return {"ResultCode": 1, "ResultDesc": f"Error: {str(e)}"}


@router.post("/api/mpesa/initiate-payment")
async def initiate_mpesa_payment_api(
    request: InitiateMpesaPaymentRequest,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token)
):
    """Initiate payment for existing customer. Routes through the correct gateway
    based on the customer's router payment method configuration."""
    current_user = await get_current_user(token, db)
    enforce_active_subscription(current_user)
    try:
        from app.services.mpesa import initiate_stk_push
        from app.services.mpesa_transactions import save_mpesa_transaction, link_transaction_to_customer
        from app.services.payment_gateway import resolve_collection_payment_method, initiate_customer_payment
        
        if request.amount <= 0:
            raise HTTPException(status_code=400, detail="Payment amount must be greater than 0")
        
        if not request.phone or len(request.phone.strip()) < 10:
            raise HTTPException(status_code=400, detail="Invalid phone number format")
        
        stmt = select(Customer).options(
            selectinload(Customer.plan), selectinload(Customer.router)
        ).where(Customer.id == request.customer_id)
        result = await db.execute(stmt)
        customer = result.scalar_one_or_none()
        if not customer:
            raise HTTPException(status_code=404, detail="Customer not found")
        # Tenant check: a reseller may only prompt their own customers (this
        # route always needs a login; the captive portal pays through the
        # public /api/hotspot/register-and-pay instead). Checked before any
        # side effect: no STK, no transaction row, no status change.
        # A staff token carries its owner's user_id, so current_user is the
        # owner here and staff pass for the owner's customers. Keep comparing
        # against current_user.id, never a staff id.
        if current_user.role != UserRole.ADMIN and customer.user_id != current_user.id:
            logger.warning(
                "Refused initiate-payment: user %s is not the owner of customer %s",
                current_user.id, customer.id,
            )
            raise HTTPException(
                status_code=403,
                detail="You can only send a payment request to your own customers",
            )

        # Snapshot the plan being paid for now — customer.plan_id gets
        # overwritten by later purchases, and the session may roll back
        # before the failure record below is written.
        purchased_plan_id = customer.plan_id

        reference = f"PAYMENT-{request.customer_id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"

        # Look up the reseller's display name for the STK push prompt
        account_reference = None
        if customer.user_id:
            owner_name_result = await db.execute(
                select(User.business_name, User.organization_name).where(User.id == customer.user_id)
            )
            owner_row = owner_name_result.one_or_none()
            if owner_row:
                account_reference = owner_row.business_name or owner_row.organization_name

        # Check-in delivery pilot: a hotspot customer on this router is about
        # to pay (same hint as register-and-pay). In-memory, exception-proof.
        if customer.plan is not None and getattr(customer.plan.connection_type, "value", None) == "hotspot":
            from app.services.checkin_delivery import note_payment_initiated
            note_payment_initiated(customer.router_id)

        # Check if the customer's router has a configured payment method
        payment_method = None
        if customer.router_id:
            payment_method = await resolve_collection_payment_method(db, customer.router_id)

        if payment_method:
            # --- New path: use configured payment method ---
            try:
                gw_result = await initiate_customer_payment(
                    db=db,
                    payment_method=payment_method,
                    customer=customer,
                    router=customer.router,
                    phone=request.phone,
                    amount=request.amount,
                    reference=reference,
                    plan_name=customer.plan.name if customer.plan else "",
                    account_reference=account_reference,
                )
            except Exception as gw_error:
                logger.error(f"Payment gateway failed for customer {request.customer_id}: {gw_error}")
                raise HTTPException(status_code=500, detail=f"Failed to initiate payment: {str(gw_error)}")

            customer.status = CustomerStatus.PENDING
            await db.commit()

            resp = {
                "message": "Payment initiated successfully. Please check your phone to complete payment.",
                "customer_id": request.customer_id,
                "status": "PENDING",
                "gateway": gw_result.get("gateway"),
            }
            if gw_result.get("checkout_request_id"):
                resp["checkout_request_id"] = gw_result["checkout_request_id"]
            if gw_result.get("order_id"):
                resp["order_id"] = gw_result["order_id"]
            if gw_result.get("reference_id"):
                resp["reference_id"] = gw_result["reference_id"]
            if gw_result.get("trans_id"):
                resp["trans_id"] = gw_result["trans_id"]
            if gw_result.get("external_id"):
                resp["external_id"] = gw_result["external_id"]
            return resp

        # --- Legacy path: use system M-Pesa credentials ---
        owner_shortcode = None
        if customer.user_id:
            owner_result = await db.execute(select(User.mpesa_shortcode).where(User.id == customer.user_id))
            owner_shortcode = owner_result.scalar_one_or_none()

        # All validation/snapshots are complete. Return this request's pooled
        # connection before waiting on Safaricom.
        await db.commit()
        try:
            stk_response = await initiate_stk_push(
                phone_number=request.phone,
                amount=request.amount,
                reference=reference,
                user_id=customer.user_id,
                mac_address=customer.mac_address,
                shortcode=owner_shortcode,
                account_reference=account_reference,
            )
        except Exception as stk_error:
            from app.db.models import FailureSource
            await db.rollback()
            try:
                from app.db.database import AsyncSessionLocal
                async with AsyncSessionLocal() as fresh_db:
                    failed_txn = MpesaTransaction(
                        checkout_request_id=f"FAILED-{reference}",
                        phone_number=request.phone,
                        amount=request.amount,
                        reference=reference,
                        customer_id=request.customer_id,
                        plan_id=purchased_plan_id,
                        collection_mode=CollectionMode.SYSTEM_COLLECTED,
                        status=MpesaTransactionStatus.failed,
                        failure_source=FailureSource.MPESA_API,
                        result_code="STK_PUSH_FAILED",
                        result_desc=f"STK Push initiation failed: {str(stk_error)[:450]}",
                        created_at=datetime.utcnow(),
                        updated_at=datetime.utcnow()
                    )
                    fresh_db.add(failed_txn)
                    await fresh_db.commit()
            except Exception as record_err:
                logger.error(f"Failed to record STK push failure: {str(record_err)}")
            logger.error(f"STK Push failed for customer {request.customer_id}: {str(stk_error)}")
            raise HTTPException(status_code=500, detail=f"Failed to initiate payment: {str(stk_error)}")
        
        if not stk_response:
            raise HTTPException(status_code=400, detail="Failed to initiate mobile money payment. Please try again.")
        
        transaction = await save_mpesa_transaction(
            db=db,
            checkout_request_id=stk_response.get("checkoutRequestId") or stk_response.get("checkout_request_id"),
            phone_number=request.phone,
            amount=request.amount,
            reference=reference,
            merchant_request_id=stk_response.get("merchantRequestId") or stk_response.get("merchant_request_id"),
            plan_id=purchased_plan_id,
        )
        
        await link_transaction_to_customer(
            db=db,
            checkout_request_id=stk_response.get("checkoutRequestId") or stk_response.get("checkout_request_id"),
            customer_id=request.customer_id
        )
        
        logger.info(f"STK Push initiated for customer {request.customer_id}, checkout_request_id: {stk_response.get('checkoutRequestId')}")
        
        return {
            "message": "Mobile money payment initiated successfully. Please check your phone to complete payment.",
            "checkout_request_id": stk_response.get("checkoutRequestId") or stk_response.get("checkout_request_id"),
            "customer_id": request.customer_id,
            "status": "PENDING"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        await db.rollback()
        logger.error(f"Error initiating M-Pesa payment: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to initiate payment: {str(e)}")


@router.post("/api/hotspot/register-and-pay")
async def register_hotspot_and_pay_api(
    request: HotspotPaymentRequest,
    db: AsyncSession = Depends(get_db)
):
    """Register guest hotspot user and initiate payment"""
    from app.db.models import MpesaTransaction, MpesaTransactionStatus, FailureSource
    try:
        from app.services.mpesa import initiate_stk_push
        from app.services.reseller_payments import record_customer_payment
        from app.db.models import PaymentMethod
        
        # Validate payment method
        try:
            payment_method_enum = PaymentMethod(request.payment_method.lower())
        except ValueError:
            valid_methods = [method.value for method in PaymentMethod]
            raise HTTPException(
                status_code=400,
                detail=f"Invalid payment method. Must be one of: {', '.join(valid_methods)}"
            )
        # This endpoint is public (the captive portal calls it with no login), so it
        # only starts a mobile-money payment. Anything else (cash, card, voucher...)
        # would be recorded as paid and switch the customer on without any money:
        # those are recorded by the reseller's own signed-in routes.
        if payment_method_enum != PaymentMethod.MOBILE_MONEY:
            raise HTTPException(
                status_code=400,
                detail="Only mobile money can be paid here. Ask your WiFi provider for other ways to pay.",
            )
        
        # Validate router exists and get user_id
        router_stmt = select(Router).where(Router.id == request.router_id)
        router_result = await db.execute(router_stmt)
        router = router_result.scalar_one_or_none()
        if not router:
            raise HTTPException(status_code=404, detail="Router not found")
        user_id = router.user_id

        # Check-in delivery pilot: a customer is about to pay on this router,
        # so its next check-in replies ask for the fast cadence. In-memory,
        # exception-proof, and a no-op unless the pilot is on for this router.
        from app.services.checkin_delivery import note_payment_initiated
        note_payment_initiated(request.router_id)

        # Block payments if the reseller's subscription is suspended
        if user_id:
            from app.db.models import SubscriptionStatus
            owner_sub_result = await db.execute(
                select(User.subscription_status).where(User.id == user_id)
            )
            owner_sub_row = owner_sub_result.one_or_none()
            if owner_sub_row:
                sub_val = owner_sub_row[0]
                if hasattr(sub_val, 'value'):
                    sub_val = sub_val.value
                if sub_val not in ("active", "trial"):
                    raise HTTPException(
                        status_code=503,
                        detail="This service is temporarily unavailable. Please contact your ISP."
                    )
        
        # Get the owner's shortcode and display name for STK push
        owner_shortcode = None
        account_reference = None
        if user_id:
            owner_info_result = await db.execute(
                select(User.mpesa_shortcode, User.business_name, User.organization_name)
                .where(User.id == user_id)
            )
            owner_info = owner_info_result.one_or_none()
            if owner_info:
                owner_shortcode = owner_info.mpesa_shortcode
                account_reference = owner_info.business_name or owner_info.organization_name
        
        # Validate plan exists
        plan_stmt = select(Plan).where(Plan.id == request.plan_id)
        plan_result = await db.execute(plan_stmt)
        plan = plan_result.scalar_one_or_none()
        if not plan:
            raise HTTPException(status_code=404, detail="Plan not found")
        if plan.user_id != user_id:
            raise HTTPException(status_code=400, detail="Selected plan does not belong to this router")
        if not plan_model_allows_router(plan, request.router_id):
            logger.warning(
                "[HOTSPOT PAY] Rejected plan %s scoped to routers %s for router %s",
                plan.id,
                plan.router_ids,
                request.router_id,
            )
            raise HTTPException(status_code=400, detail="Selected plan is not available on this router")
        if plan.plan_type == PlanType.FREE_TRIAL:
            raise HTTPException(status_code=400, detail=FREE_TRIAL_NOT_PURCHASABLE)
        if plan.connection_type != ConnectionType.HOTSPOT:
            logger.warning(
                "[HOTSPOT PAY] Rejected non-hotspot plan %s (%s) for router %s",
                plan.id,
                plan.connection_type.value if plan.connection_type else None,
                request.router_id,
            )
            raise HTTPException(status_code=400, detail="Selected plan is not a hotspot plan")
        # Validate phone number
        if not request.phone or len(request.phone.strip()) < 10:
            raise HTTPException(status_code=400, detail="Invalid phone number format")

        # Check if customer exists by MAC under this reseller
        customer_stmt = select(Customer).options(
            selectinload(Customer.plan),
            selectinload(Customer.router)
        ).where(
            Customer.mac_address == request.mac_address,
            Customer.user_id == user_id,
        )
        customer_result = await db.execute(customer_stmt)
        existing_customer = customer_result.scalar_one_or_none()
        original_customer_state = None
        if existing_customer:
            original_customer_state = {
                "status": existing_customer.status,
                "pending_update_data": existing_customer.pending_update_data,
                "router_id": existing_customer.router_id,
                "plan_id": existing_customer.plan_id,
                "name": existing_customer.name,
                "phone": existing_customer.phone,
            }

        # DUPLICATE-PAYMENT GUARD: if this customer already has an in-flight
        # M-Pesa payment, don't charge them again — point the portal back at
        # the existing transaction's polling loop instead.
        if existing_customer and payment_method_enum == PaymentMethod.MOBILE_MONEY:
            recent_cutoff = datetime.utcnow() - DUP_GUARD_WINDOW
            dup_stmt = (
                select(MpesaTransaction)
                .where(
                    MpesaTransaction.customer_id == existing_customer.id,
                    MpesaTransaction.status == MpesaTransactionStatus.pending,
                    MpesaTransaction.created_at >= recent_cutoff,
                    ~MpesaTransaction.checkout_request_id.startswith("FAILED-"),
                )
                .limit(1)
            )
            in_flight = (await db.execute(dup_stmt)).scalar_one_or_none()
            if in_flight:
                logger.info(
                    "[DUP GUARD] Customer %s already has pending txn %s — refusing second STK push",
                    existing_customer.id, in_flight.checkout_request_id,
                )
                raise HTTPException(
                    status_code=409,
                    detail={
                        "status": "payment_in_progress",
                        "customer_id": existing_customer.id,
                        "message": "Your payment is still being processed. "
                                   "Please wait — do not pay again.",
                    },
                )

        if existing_customer:
            # Store intended change in pending_update_data
            pending_data = {
                "requested_at": datetime.utcnow().isoformat(),
                "plan_id": request.plan_id,
                "plan_name": plan.name,
                "duration_value": plan.duration_value,
                "duration_unit": plan.duration_unit.value,
                "payment_method": payment_method_enum.value,
                "router_id": request.router_id,
                "phone": request.phone,
                "name": request.name,
                "requested_by_user_id": user_id
            }
            existing_customer.pending_update_data = json.dumps(pending_data)
            existing_customer.status = CustomerStatus.PENDING if payment_method_enum == PaymentMethod.MOBILE_MONEY else CustomerStatus.ACTIVE
            existing_customer.router_id = request.router_id  # Update router_id
            existing_customer.plan_id = request.plan_id      # Update plan_id
            if request.name:
                existing_customer.name = request.name
            existing_customer.phone = request.phone
            customer = existing_customer
            await db.flush()
        else:
            # Create new customer
            customer_name = request.name if request.name else f"Guest {request.phone[-4:]}"
            customer = Customer(
                name=customer_name,
                phone=request.phone,
                mac_address=request.mac_address,
                status=CustomerStatus.INACTIVE,
                plan_id=request.plan_id,
                user_id=user_id,
                router_id=request.router_id
            )
            db.add(customer)
            await db.flush()
        
        gw_result = None
        if payment_method_enum == PaymentMethod.MOBILE_MONEY:
            reference = f"HOTSPOT-{customer.id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"

            # Check if router has a configured payment method
            from app.services.payment_gateway import resolve_collection_payment_method, initiate_customer_payment
            router_pm = await resolve_collection_payment_method(db, request.router_id)

            if router_pm:
                # --- New path: use configured payment method ---
                try:
                    gw_result = await initiate_customer_payment(
                        db=db,
                        payment_method=router_pm,
                        customer=customer,
                        router=router,
                        phone=request.phone,
                        amount=float(plan.price),
                        reference=reference,
                        plan_name=plan.name,
                        account_reference=account_reference,
                    )
                    customer.status = CustomerStatus.PENDING
                    await db.commit()
                    await db.refresh(customer)
                    logger.info(
                        "Payment initiated via %s for customer %s (%s)",
                        gw_result.get("gateway"), customer.id, request.mac_address,
                    )
                except Exception as e:
                    customer_id = getattr(customer, "id", None)
                    await db.rollback()
                    await _restore_customer_after_failed_mobile_money(
                        customer_id, original_customer_state
                    )
                    logger.exception("Payment gateway failed for customer %s", customer_id)
                    raise HTTPException(
                        status_code=400,
                        detail=f"Payment initiation failed: {str(e)}",
                    )
            else:
                # --- Legacy path: use system M-Pesa credentials ---
                # Persist the customer attempt, then release the connection
                # before the external Daraja request. Failure compensation
                # below restores existing customers or leaves new ones inactive.
                await db.commit()
                try:
                    stk_response = await initiate_stk_push(
                        phone_number=request.phone,
                        amount=float(plan.price),
                        reference=reference,
                        shortcode=owner_shortcode,
                        account_reference=account_reference,
                    )
                    
                    mpesa_txn = MpesaTransaction(
                        checkout_request_id=stk_response.checkout_request_id,
                        merchant_request_id=stk_response.merchant_request_id,
                        phone_number=request.phone,
                        amount=float(plan.price),
                        reference=reference,
                        customer_id=customer.id,
                        reseller_id=customer.user_id,
                        router_id=customer.router_id,
                        plan_id=plan.id,
                        collection_mode=CollectionMode.SYSTEM_COLLECTED,
                        status=MpesaTransactionStatus.pending
                    )
                    db.add(mpesa_txn)
                    await db.flush()
                    
                    customer.status = CustomerStatus.PENDING
                    await db.commit()
                    await db.refresh(customer)
                    
                    logger.info(f"STK Push initiated for customer {customer.id} ({request.mac_address})")
                except Exception as e:
                    customer_id = getattr(customer, "id", None)
                    await db.rollback()
                    await _restore_customer_after_failed_mobile_money(
                        customer_id, original_customer_state
                    )
                    logger.exception("Payment initiation failed for customer %s", customer_id)
                    
                    try:
                        from app.db.database import AsyncSessionLocal
                        async with AsyncSessionLocal() as fresh_db:
                            failed_txn = MpesaTransaction(
                                checkout_request_id=f"FAILED-{reference}",
                                phone_number=request.phone,
                                amount=float(plan.price),
                                reference=reference,
                                customer_id=customer.id,
                                reseller_id=customer.user_id,
                                router_id=customer.router_id,
                                plan_id=plan.id,
                                collection_mode=CollectionMode.SYSTEM_COLLECTED,
                                status=MpesaTransactionStatus.failed,
                                failure_source=FailureSource.MPESA_API,
                                result_code="STK_PUSH_FAILED",
                                result_desc=f"STK Push initiation failed: {str(e)[:450]}",
                                created_at=datetime.utcnow(),
                                updated_at=datetime.utcnow()
                            )
                            fresh_db.add(failed_txn)
                            await fresh_db.commit()
                    except Exception as record_err:
                        logger.error(f"Failed to record STK push failure: {str(record_err)}")
                    
                    raise HTTPException(status_code=400, detail=f"Mobile money payment initiation failed: {str(e)}")
        else:
            # For cash payments, process immediately
            try:
                await record_customer_payment(
                    db, customer.id, user_id, float(plan.price),
                    payment_method_enum, plan.duration_value, request.payment_reference
                )
                customer.status = CustomerStatus.ACTIVE
                await db.commit()
            except Exception as e:
                await db.rollback()
                logger.error(f"Cash payment processing failed for customer {customer.id}: {str(e)}")
                raise HTTPException(status_code=500, detail=f"Payment processing failed: {str(e)}")
        response = {
            "id": customer.id,
            "customer_id": customer.id,
            "name": customer.name,
            "phone": customer.phone,
            "mac_address": customer.mac_address,
            "status": customer.status.value,
            "plan_id": customer.plan_id,
            "router_id": customer.router_id,
            "message": "STK Push sent to phone" if payment_method_enum == PaymentMethod.MOBILE_MONEY else "Payment recorded successfully"
        }
        if payment_method_enum == PaymentMethod.MOBILE_MONEY:
            response["gateway"] = gw_result.get("gateway") if gw_result else "mpesa"
            if gw_result:
                for key in ("checkout_request_id", "order_id", "reference_id", "trans_id", "external_id"):
                    if gw_result.get(key):
                        response[key] = gw_result[key]
        return response
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error in hotspot registration and payment")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to register and initiate payment: {str(e)}")


_PORTAL_FAILURE_WINDOW = timedelta(minutes=30)


async def _portal_mpesa_failure(db: AsyncSession, customer: Customer) -> Optional[dict]:
    """Why this customer's newest M-Pesa prompt failed, in their own words.

    Only when Safaricom confirmed it (status failed, source client) with a
    code the customer can act on, and only for a recent prompt; otherwise
    None, so a timeout is never shown as a failure.
    """
    if customer.status == CustomerStatus.ACTIVE:
        return None
    txn = await db.scalar(
        select(MpesaTransaction)
        .where(
            MpesaTransaction.customer_id == customer.id,
            MpesaTransaction.created_at > datetime.utcnow() - _PORTAL_FAILURE_WINDOW,
        )
        .order_by(MpesaTransaction.created_at.desc(), MpesaTransaction.id.desc())
        .limit(1)
    )
    from app.db.models import FailureSource
    if (
        txn is None
        or txn.status != MpesaTransactionStatus.failed
        or txn.failure_source != FailureSource.CLIENT
    ):
        return None
    return mpesa_results.customer_reason(txn.result_code, txn.result_desc)


@router.get("/api/hotspot/payment-status/{customerId}")
async def get_payment_status(
    customerId: int,
    background_tasks: BackgroundTasks,
    mac: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """Get payment status for a customer.

    When ``mac`` matches the paying device and the plan covers more than one
    device, the response also carries ``access_code``: the code the customer
    enters on their other devices. Customer ids are sequential, so the code is
    never returned without the matching device MAC.
    """
    try:
        stmt = select(Customer).options(
            selectinload(Customer.plan)
        ).where(Customer.id == customerId)
        result = await db.execute(stmt)
        customer = result.scalar_one_or_none()

        if not customer:
            raise HTTPException(status_code=404, detail="Customer not found")

        # Customer still waiting? Schedule an on-demand Safaricom check
        # (no-op unless their txn is >25s old; runs AFTER this response).
        if customer.status == CustomerStatus.PENDING:
            from app.services.mpesa_transactions import kick_pending_payment_check
            from app.api.fapshi_routes import kick_pending_fapshi_check
            background_tasks.add_task(kick_pending_payment_check, customerId)
            background_tasks.add_task(kick_pending_fapshi_check, customerId)

        attempt = await get_recent_delivery_attempt_for_customer(db, customer.id)

        from app.services.mikrotik_api import normalize_mac_address, validate_mac_address

        access_code = None
        max_devices = None
        paying_device = bool(
            mac
            and customer.mac_address
            and validate_mac_address(mac)
            and normalize_mac_address(mac) == normalize_mac_address(customer.mac_address)
        )
        if (
            paying_device
            and customer.status == CustomerStatus.ACTIVE
            and customer.subscription_owner_id is None
            and customer.router_id
            and customer.expiry
            and customer.expiry > datetime.utcnow()
        ):
            from app.api.device_pairing import _format_share_code, get_or_create_access_code
            from app.services.subscription_sharing import (
                max_devices_for_customer,
                sharing_enabled_for_customer,
            )

            if sharing_enabled_for_customer(customer, customer.plan):
                code_row = await get_or_create_access_code(db, customer)
                access_code = _format_share_code(code_row.code)
                max_devices = max_devices_for_customer(customer, customer.plan)
                await db.commit()

        from app.api.fapshi_routes import customer_payment_flags
        confirmation = await customer_payment_flags(db, customer.id)
        mpesa_failure = await _portal_mpesa_failure(db, customer)

        # {earned, balance} once this payment's loyalty award exists, for the
        # paying device only (same gate as access_code: ids are sequential).
        loyalty_award = None
        if paying_device and customer.status == CustomerStatus.ACTIVE:
            from app.services.loyalty import award_for_latest_payment

            try:
                loyalty_award = await award_for_latest_payment(customer)
            except Exception as loyalty_err:
                logger.warning("Loyalty award lookup failed for customer %s: %s", customer.id, loyalty_err)
        return {
            "customer_id": customer.id,
            "status": customer.status.value,
            "expiry": customer.expiry.isoformat() if customer.expiry else None,
            "plan_id": customer.plan_id,
            "plan_name": customer.plan.name if customer.plan else None,
            "delivery": serialize_delivery_attempt(attempt),
            **confirmation,
            "access_code": access_code,
            "max_devices": max_devices,
            # {reason_key, reason, next_step} once M-Pesa confirmed the prompt failed
            "mpesa_failure": mpesa_failure,
            "loyalty": loyalty_award,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error getting payment status for customer {customerId}")
        raise HTTPException(status_code=500, detail=f"Failed to get payment status: {str(e)}")


# ZenoPay, MTN MoMo and Fapshi only write a customer_payments row (method
# mobile_money). M-Pesa STK and C2B also write one, but keep their own tables,
# which the ledger lists instead. The gateway references carry these prefixes.
GATEWAY_REFERENCE_PREFIXES = ("ZENO-", "MTN-", "FAPSHI-")

_CP_SOURCE_BY_PREFIX = (
    ("VOUCHER-", "voucher"),
    ("FREE-TRIAL-", "free_trial"),
    ("LOYALTY-", "loyalty"),
    ("ZENO-", "zenopay"),
    ("MTN-", "mtn_momo"),
    ("FAPSHI-", "fapshi"),
)


def _gateway_payment_condition():
    return or_(*[
        CustomerPayment.payment_reference.like(f"{prefix}%")
        for prefix in GATEWAY_REFERENCE_PREFIXES
    ])


_STK_PAYMENT_NOTE_PREFIXES = (
    "M-Pesa STK Push. TX: ",
    "M-Pesa reconciliation. TX: ",
    "Manual completion from pending M-Pesa TX: ",
)


def _archived_stk_payment_condition():
    """Show the ledger entry when older code deleted the provider record."""
    return and_(
        CustomerPayment.customer_id.is_(None),
        CustomerPayment.payment_method == PaymentMethod.MOBILE_MONEY,
        CustomerPayment.status == PaymentStatus.COMPLETED,
        or_(*(func.coalesce(CustomerPayment.notes, "").startswith(prefix) for prefix in _STK_PAYMENT_NOTE_PREFIXES)),
        ~select(MpesaTransaction.id).where(
            MpesaTransaction.reseller_id == CustomerPayment.reseller_id,
            or_(
                MpesaTransaction.mpesa_receipt_number == CustomerPayment.payment_reference,
                MpesaTransaction.checkout_request_id == CustomerPayment.payment_reference,
                *(
                    and_(
                        CustomerPayment.notes.startswith(prefix),
                        MpesaTransaction.checkout_request_id == func.substr(CustomerPayment.notes, len(prefix) + 1),
                    )
                    for prefix in _STK_PAYMENT_NOTE_PREFIXES
                ),
            ),
        ).exists(),
    )


def _cp_ledger_condition(payment_method: Optional[str] = None):
    """Include ledger-only payments without counting provider records twice."""
    ledger_only = or_(_gateway_payment_condition(), _archived_stk_payment_condition())
    if payment_method == "mobile_money":
        return and_(CustomerPayment.payment_method == PaymentMethod.MOBILE_MONEY, ledger_only)
    return or_(CustomerPayment.payment_method != PaymentMethod.MOBILE_MONEY, ledger_only)


def _mpesa_owned_by(user_id: int):
    return or_(
        and_(MpesaTransaction.customer_id.is_(None), MpesaTransaction.reseller_id == user_id),
        and_(
            Customer.user_id == user_id,
            or_(MpesaTransaction.reseller_id.is_(None), MpesaTransaction.reseller_id == user_id),
        ),
    )


def _cp_source(reference: Optional[str]) -> Optional[str]:
    """Where a customer_payments row came from, read off its reference."""
    for prefix, source in _CP_SOURCE_BY_PREFIX:
        if reference and reference.startswith(prefix):
            return source
    return None


async def _customer_wallet_trail(db: AsyncSession, customer_id: int, reseller_id: int) -> dict:
    """Wallet credit before/after each applied paybill payment of one customer.

    Only paybill payments move the wallet (c2b_handler and manual
    attribution), so the trail can be replayed oldest first from 0. Payments
    recorded since c2b_transactions kept the balances are exact; older ones
    are replayed with the handler's formula and the price of the plan the
    payment bought, which may have changed since, so they are marked
    estimated. Returns {c2b_transaction_id: (before, after, estimated)}.
    """
    rows = (await db.execute(
        select(
            C2BTransaction.id,
            C2BTransaction.trans_amount,
            C2BTransaction.wallet_before_kes,
            C2BTransaction.wallet_after_kes,
            Plan.price,
        )
        .outerjoin(Customer, Customer.id == C2BTransaction.matched_customer_id)
        .outerjoin(CustomerPayment, and_(
            CustomerPayment.payment_reference == C2BTransaction.trans_id,
            CustomerPayment.customer_id == C2BTransaction.matched_customer_id,
        ))
        .outerjoin(Plan, Plan.id == func.coalesce(CustomerPayment.plan_id, Customer.plan_id))
        .where(
            C2BTransaction.matched_customer_id == customer_id,
            C2BTransaction.matched_reseller_id == reseller_id,
            C2BTransaction.status == C2BTransactionStatus.PROCESSED,
        )
        .order_by(C2BTransaction.received_at.asc(), C2BTransaction.id.asc())
    )).all()

    trail = {}
    wallet = 0
    for tx_id, amount, before, after, plan_price in rows:
        if before is not None and after is not None:
            trail[tx_id] = (before, after, False)
            wallet = after
            continue
        price = float(plan_price or 0)
        new_wallet = max(0, int(round(float(amount) + wallet - price))) if price > 0 else 0
        trail[tx_id] = (wallet, new_wallet, True)
        wallet = new_wallet
    return trail


# ``search`` comes first so it is among the parameters the assistant's API
# index lists for this route (it shows the first eight).
@router.get("/api/mpesa/transactions")
async def get_mpesa_transactions(
    search: Optional[str] = Query(None, description=PAYMENT_SEARCH_DESCRIPTION),
    router_id: Optional[int] = None,
    customer_id: Optional[int] = None,
    payment_method: Optional[str] = None,
    date: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
    settlement: Optional[str] = None,
    page: Optional[int] = None,
    per_page: Optional[int] = None,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token)
):
    """
    Get all transactions (M-Pesa, voucher, cash, etc.) with filters; search=
    finds one payment by its M-Pesa code or phone.

    ``search`` finds one payment by its M-Pesa code or phone: an exact,
    case-insensitive match on the receipt/transaction code (STK receipt,
    paybill TransID, a payment's reference) or the payer's phone in any of
    07…/7…/254…/+254…. It filters inside every ledger, so it works on any
    account size and ``total`` counts only the matches.

    With both ``page`` and ``per_page`` (what the Transactions page sends) the
    response is ``{data, page, per_page, total, total_pages}``: one page plus
    the true row count across all three ledgers. Before, those parameters were
    ignored, every request returned up to 200 rows (~250 KB) and the page
    could never show more than 10 pages. ``per_page`` is capped at 500.
    Without them the response is the plain array, paged by limit/offset.

    ``settlement`` ('direct' | 'platform') narrows to M-Pesa money that went
    straight to the reseller's own account vs. collected by the platform;
    every M-Pesa row carries the same ``settlement`` field.

    Merges three sources:
    - mpesa_transactions (includes pending/failed M-Pesa)
    - customer_payments outside M-Pesa (voucher, cash, ZenoPay/MTN/Fapshi, etc.)
    - c2b_transactions (paybill)

    Query Parameters:
    - router_id: Filter by specific router (optional)
    - customer_id: Only this customer's payments -- their account history (optional)
    - payment_method: Filter by type -- mobile_money, voucher, cash, card, etc. (optional)
    - date: Exact date filter (YYYY-MM-DD) -- that calendar day on the account's own clock (optional)
    - start_date: Range start: YYYY-MM-DD (a local day) or a time with its offset, e.g. 2026-11-23T00:30:00+03:00 (optional)
    - end_date: Range end, inclusive, same forms (optional)
    - status: Filter by status -- completed, pending, failed, expired (optional)
    - search: Find one payment by its M-Pesa code or phone (exact; optional)
    - limit: Max results per page (default 200)
    - offset: Skip first N results for pagination (default 0)
    """
    try:
        user = await get_current_user(token, db)
        # Called directly (not over HTTP) the default is the Query() marker.
        search = (search.strip() or None) if isinstance(search, str) else None

        # Parse date filters once. A date alone is that day on the account's
        # own clock (local_day), not a UTC day.
        date_start = None
        date_end = None
        if date:
            try:
                date_start, date_end = local_day.day_bounds(date, user)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD")
        else:
            if start_date:
                try:
                    date_start = local_day.range_start(start_date, user)
                except ValueError:
                    raise HTTPException(status_code=400, detail="Invalid start_date format")
            if end_date:
                try:
                    date_end = local_day.range_end(end_date, user)
                except ValueError:
                    raise HTTPException(status_code=400, detail="Invalid end_date format")

        # Each source is ordered independently before the three ledgers are
        # merged.  A row below the first ``offset + page_size`` rows in its own
        # source cannot appear in that many newest rows globally, so bounding
        # every source here preserves the response while avoiding an unbounded
        # history load and serialization pass.
        paged = page is not None and per_page is not None
        if paged:
            if page < 1 or per_page < 1:
                raise HTTPException(status_code=422, detail="page and per_page must be at least 1")
            per_page = min(per_page, 500)
            limit, offset = per_page, (page - 1) * per_page
        page_size = max(0, min(limit, 500))
        source_limit = max(0, offset) + page_size
        total_rows = 0

        async def _count(stmt) -> int:
            # Same statement, filters and joins as the listed rows, so the
            # total always matches what paging through would return.
            return int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar() or 0)

        results = []
        mpesa_source_ids = []
        customer_payment_source_ids = []
        if settlement is not None and settlement not in ("direct", "platform"):
            raise HTTPException(status_code=400, detail="settlement must be direct or platform")
        want_mpesa = payment_method in (None, "mobile_money")
        # Settlement only describes M-Pesa money; cash/vouchers have none.
        # With payment_method=mobile_money this still runs for the gateway
        # rows (see _cp_ledger_condition).
        want_other = settlement is None or want_mpesa

        # --- Query 1: M-Pesa transactions (preserves pending/failed/expired) ---
        if want_mpesa:
            mpesa_stmt = (
                select(MpesaTransaction, Customer, Router, Plan)
                .outerjoin(Customer, MpesaTransaction.customer_id == Customer.id)
                .outerjoin(Router, Router.id == func.coalesce(MpesaTransaction.router_id, Customer.router_id))
                # Prefer the plan snapshotted on the transaction itself; legacy
                # rows (plan_id NULL) fall back to the customer's current plan.
                .join(Plan, Plan.id == func.coalesce(MpesaTransaction.plan_id, Customer.plan_id), isouter=True)
                .where(_mpesa_owned_by(user.id))
            )
            if router_id:
                mpesa_stmt = mpesa_stmt.where(Router.id == router_id)
            if customer_id:
                mpesa_stmt = mpesa_stmt.where(MpesaTransaction.customer_id == customer_id)
            if date_start:
                mpesa_stmt = mpesa_stmt.where(MpesaTransaction.created_at >= date_start)
            if date_end:
                mpesa_stmt = mpesa_stmt.where(MpesaTransaction.created_at <= date_end)
            if status:
                try:
                    mpesa_status = MpesaTransactionStatus(status.lower())
                    mpesa_stmt = mpesa_stmt.where(MpesaTransaction.status == mpesa_status)
                except ValueError:
                    pass
            if settlement == "direct":
                mpesa_stmt = mpesa_stmt.where(MpesaTransaction.collection_mode == CollectionMode.DIRECT)
            elif settlement == "platform":
                mpesa_stmt = mpesa_stmt.where(or_(
                    MpesaTransaction.collection_mode.is_(None),
                    MpesaTransaction.collection_mode != CollectionMode.DIRECT,
                ))
            if search:
                mpesa_stmt = mpesa_stmt.where(payment_search_condition(
                    search,
                    code_columns=(MpesaTransaction.mpesa_receipt_number,),
                    phone_columns=(MpesaTransaction.phone_number, Customer.phone),
                ))

            if paged:
                total_rows += await _count(mpesa_stmt)
            mpesa_stmt = (
                mpesa_stmt
                .order_by(MpesaTransaction.created_at.desc().nulls_last())
                .limit(source_limit)
            )

            mpesa_rows = (await db.execute(mpesa_stmt)).all()

            for tx, customer, rtr, plan in mpesa_rows:
                manual_supported, manual_reason = _manual_provision_support(
                    PaymentMethod.MOBILE_MONEY.value,
                    tx.status.value,
                    customer,
                    rtr,
                    plan,
                )
                results.append({
                    "transaction_id": tx.id,
                    "checkout_request_id": tx.checkout_request_id,
                    "phone_number": tx.phone_number,
                    "amount": float(tx.amount),
                    "reference": tx.reference,
                    "lipay_tx_no": tx.lipay_tx_no,
                    "status": tx.status.value,
                    "payment_method": "mobile_money",
                    "settlement": _settlement_of_mpesa(tx.collection_mode),
                    "payment_reference": tx.mpesa_receipt_number,
                    "mpesa_receipt_number": tx.mpesa_receipt_number,
                    "result_code": tx.result_code,
                    "result_desc": tx.result_desc,
                    "failure_source": tx.failure_source.value if tx.failure_source else None,
                    **_failure_fields(tx),
                    "transaction_date": tx.transaction_date.isoformat() if tx.transaction_date else None,
                    "created_at": tx.created_at.isoformat(),
                    "customer": {
                        "id": customer.id,
                        "name": customer.name,
                        "phone": customer.phone,
                        "mac_address": customer.mac_address,
                        "status": customer.status.value,
                    } if customer else None,
                    "router": {
                        "id": rtr.id,
                        "name": rtr.name,
                        "ip_address": rtr.ip_address,
                        "auth_method": _router_auth_value(rtr),
                    } if rtr else None,
                    "plan": {
                        "id": plan.id,
                        "name": plan.name,
                        "price": plan.price,
                        "duration_value": plan.duration_value,
                        "duration_unit": plan.duration_unit.value,
                        "connection_type": plan.connection_type.value if plan.connection_type else None,
                    } if plan else None,
                    "manual_provision_supported": manual_supported,
                    "manual_provision_reason": manual_reason,
                    "counts_as_revenue": True,
                    "source": "mpesa_stk",
                    "_delivery_source_table": ProvisioningAttemptSource.MPESA_TRANSACTION.value,
                    "_delivery_source_pk": tx.id,
                })
                mpesa_source_ids.append(tx.id)

        # --- Query 2: Non-M-Pesa payments (voucher, cash, etc.) ---
        # Outer-join Customer so that payments whose customer was later deleted
        # (customer_id SET NULL) are still included in the ledger.
        if want_other:
            cp_stmt = (
                select(
                    CustomerPayment, Customer, Router, Plan,
                    _archived_stk_payment_condition().label("archived_stk"),
                )
                .outerjoin(Customer, CustomerPayment.customer_id == Customer.id)
                .outerjoin(Router, Router.id == func.coalesce(CustomerPayment.router_id, Customer.router_id))
                # Prefer the plan snapshotted on the payment itself; legacy
                # rows (plan_id NULL) fall back to the customer's current plan.
                .outerjoin(Plan, Plan.id == func.coalesce(CustomerPayment.plan_id, Customer.plan_id))
                .where(
                    CustomerPayment.reseller_id == user.id,
                    _cp_ledger_condition(payment_method),
                )
            )
            if payment_method and payment_method != "mobile_money":
                try:
                    pm_enum = PaymentMethod(payment_method.lower())
                    cp_stmt = cp_stmt.where(CustomerPayment.payment_method == pm_enum)
                except ValueError:
                    valid = [m.value for m in PaymentMethod]
                    raise HTTPException(
                        status_code=400,
                        detail=f"Invalid payment_method. Must be one of: {', '.join(valid)}",
                    )
            if router_id:
                cp_stmt = cp_stmt.where(Router.id == router_id)
            if customer_id:
                cp_stmt = cp_stmt.where(CustomerPayment.customer_id == customer_id)
            if date_start:
                cp_stmt = cp_stmt.where(CustomerPayment.created_at >= date_start)
            if date_end:
                cp_stmt = cp_stmt.where(CustomerPayment.created_at <= date_end)
            if settlement is not None:
                cp_stmt = cp_stmt.where(_archived_stk_payment_condition())
                if settlement == "direct":
                    cp_stmt = cp_stmt.where(CustomerPayment.collection_mode == CollectionMode.DIRECT)
                else:
                    cp_stmt = cp_stmt.where(or_(
                        CustomerPayment.collection_mode.is_(None),
                        CustomerPayment.collection_mode != CollectionMode.DIRECT,
                    ))
            if status:
                if status.lower() in ("failed", "expired"):
                    cp_stmt = cp_stmt.where(~_archived_stk_payment_condition())
                else:
                    try:
                        cp_status = PaymentStatus(status.lower())
                        cp_stmt = cp_stmt.where(CustomerPayment.status == cp_status)
                    except ValueError:
                        pass
            if search:
                cp_stmt = cp_stmt.where(payment_search_condition(
                    search,
                    code_columns=(CustomerPayment.payment_reference,),
                    phone_columns=(Customer.phone,),
                ))

            if paged:
                total_rows += await _count(cp_stmt)
            cp_stmt = (
                cp_stmt
                .order_by(CustomerPayment.created_at.desc().nulls_last())
                .limit(source_limit)
            )

            cp_rows = (await db.execute(cp_stmt)).all()

            for pay, customer, rtr, plan, archived_stk in cp_rows:
                payment_status = "completed" if pay.status and pay.status.value == "completed" else (pay.status.value if pay.status else "completed")
                manual_supported, manual_reason = _manual_provision_support(
                    pay.payment_method.value,
                    payment_status,
                    customer,
                    rtr,
                    plan,
                )
                # When the customer was deleted, customer is None but
                # pay.customer_name holds the name snapshot from deletion time.
                display_name = (customer.name if customer else None) or pay.customer_name or "Deleted customer"
                results.append({
                    "transaction_id": -pay.id if archived_stk else pay.id,
                    "checkout_request_id": None,
                    "phone_number": customer.phone if customer else None,
                    "amount": float(pay.amount),
                    "reference": pay.payment_reference,
                    "lipay_tx_no": pay.lipay_tx_no,
                    "status": payment_status,
                    "payment_method": pay.payment_method.value,
                    "payment_reference": pay.payment_reference,
                    "mpesa_receipt_number": (
                        pay.payment_reference
                        if archived_stk and not (pay.payment_reference or "").startswith("ws_CO")
                        else None
                    ),
                    "settlement": _settlement_of_mpesa(pay.collection_mode) if archived_stk else None,
                    "result_code": None,
                    "result_desc": None,
                    "failure_source": None,
                    "transaction_date": pay.payment_date.isoformat() if pay.payment_date else None,
                    "created_at": pay.created_at.isoformat() if pay.created_at else None,
                    "customer": {
                        "id": customer.id,
                        "name": customer.name,
                        "phone": customer.phone,
                        "mac_address": customer.mac_address,
                        "status": customer.status.value,
                    } if customer else {
                        "id": None,
                        "name": display_name,
                        "phone": None,
                        "mac_address": None,
                        "status": "deleted",
                    },
                    "router": {
                        "id": rtr.id,
                        "name": rtr.name,
                        "ip_address": rtr.ip_address,
                        "auth_method": _router_auth_value(rtr),
                    } if rtr else None,
                    "plan": {
                        "id": plan.id,
                        "name": plan.name,
                        "price": plan.price,
                        "duration_value": plan.duration_value,
                        "duration_unit": plan.duration_unit.value,
                        "connection_type": plan.connection_type.value if plan.connection_type else None,
                    } if plan else None,
                    "manual_provision_supported": manual_supported,
                    "manual_provision_reason": manual_reason,
                    "counts_as_revenue": bool(pay.counts_as_revenue),
                    "source": "mpesa_stk" if archived_stk else _cp_source(pay.payment_reference),
                    "days_paid_for": pay.days_paid_for,
                    "notes": pay.notes,
                    "_delivery_source_table": ProvisioningAttemptSource.CUSTOMER_PAYMENT.value,
                    "_delivery_source_pk": pay.id,
                })
                customer_payment_source_ids.append(pay.id)

        # --- Query 3: C2B Paybill transactions (customer pays via paybill) ---
        if want_mpesa:
            c2b_stmt = (
                select(C2BTransaction, Customer, Router, Plan, CustomerPayment.days_paid_for)
                .outerjoin(Customer, C2BTransaction.matched_customer_id == Customer.id)
                # A processed paybill payment wrote a customer_payments twin
                # (reference = TransID) that snapshots the plan it bought.
                .outerjoin(CustomerPayment, and_(
                    CustomerPayment.payment_reference == C2BTransaction.trans_id,
                    CustomerPayment.reseller_id == C2BTransaction.matched_reseller_id,
                ))
                .outerjoin(Router, Router.id == func.coalesce(CustomerPayment.router_id, Customer.router_id))
                .outerjoin(Plan, Plan.id == func.coalesce(CustomerPayment.plan_id, Customer.plan_id))
                .where(C2BTransaction.matched_reseller_id == user.id)
                # An STK echo is the C2B copy of an STK payment that Query 1
                # already lists; showing it again would double the sale.
                .where(C2BTransaction.status != C2BTransactionStatus.STK_ECHO)
            )
            if router_id:
                c2b_stmt = c2b_stmt.where(Router.id == router_id)
            if customer_id:
                c2b_stmt = c2b_stmt.where(C2BTransaction.matched_customer_id == customer_id)
            if date_start:
                c2b_stmt = c2b_stmt.where(C2BTransaction.received_at >= date_start)
            if date_end:
                c2b_stmt = c2b_stmt.where(C2BTransaction.received_at <= date_end)
            if status:
                s = status.lower()
                if s == "completed":
                    c2b_stmt = c2b_stmt.where(C2BTransaction.status == C2BTransactionStatus.PROCESSED)
                elif s == "failed":
                    c2b_stmt = c2b_stmt.where(C2BTransaction.status.in_([
                        C2BTransactionStatus.UNMATCHED, C2BTransactionStatus.REJECTED,
                    ]))

            if settlement is not None:
                from app.config import settings as _settings
                platform_sc = str(_settings.MPESA_SHORTCODE)
                if settlement == "platform":
                    c2b_stmt = c2b_stmt.where(C2BTransaction.business_shortcode == platform_sc)
                else:
                    c2b_stmt = c2b_stmt.where(or_(
                        C2BTransaction.business_shortcode.is_(None),
                        C2BTransaction.business_shortcode != platform_sc,
                    ))
            if search:
                # Paybill payers often type their phone as the account number.
                c2b_stmt = c2b_stmt.where(payment_search_condition(
                    search,
                    code_columns=(C2BTransaction.trans_id,),
                    phone_columns=(C2BTransaction.msisdn, C2BTransaction.bill_ref_number, Customer.phone),
                ))

            if paged:
                total_rows += await _count(c2b_stmt)
            c2b_stmt = (
                c2b_stmt
                .order_by(C2BTransaction.received_at.desc().nulls_last())
                .limit(source_limit)
            )

            c2b_rows = (await db.execute(c2b_stmt)).all()
            wallet_trail = (
                await _customer_wallet_trail(db, customer_id, user.id) if customer_id else {}
            )

            for tx, customer, rtr, plan, c2b_days_paid_for in c2b_rows:
                wallet = wallet_trail.get(tx.id)
                results.append({
                    "transaction_id": tx.id,
                    "checkout_request_id": None,
                    "phone_number": customer.phone if customer else None,
                    "amount": float(tx.trans_amount),
                    "reference": tx.bill_ref_number,
                    "lipay_tx_no": None,
                    "status": "completed" if tx.status == C2BTransactionStatus.PROCESSED else tx.status.value,
                    "payment_method": "mobile_money",
                    "settlement": _settlement_of_c2b(tx.business_shortcode),
                    "payment_reference": tx.trans_id,
                    "mpesa_receipt_number": tx.trans_id,
                    "result_code": None,
                    "result_desc": None,
                    "failure_source": None,
                    "transaction_date": tx.received_at.isoformat() if tx.received_at else None,
                    "created_at": tx.received_at.isoformat() if tx.received_at else None,
                    "source": "c2b_paybill",
                    "days_paid_for": c2b_days_paid_for,
                    "wallet_before_kes": wallet[0] if wallet else tx.wallet_before_kes,
                    "wallet_after_kes": wallet[1] if wallet else tx.wallet_after_kes,
                    "wallet_estimated": wallet[2] if wallet else False,
                    "customer": {
                        "id": customer.id,
                        "name": customer.name,
                        "phone": customer.phone,
                        "mac_address": customer.mac_address,
                        "status": customer.status.value,
                    } if customer else None,
                    "router": {
                        "id": rtr.id,
                        "name": rtr.name,
                        "ip_address": rtr.ip_address,
                        "auth_method": _router_auth_value(rtr),
                    } if rtr else None,
                    "plan": {
                        "id": plan.id,
                        "name": plan.name,
                        "price": plan.price,
                        "duration_value": plan.duration_value,
                        "duration_unit": plan.duration_unit.value,
                        "connection_type": plan.connection_type.value if plan.connection_type else None,
                    } if plan else None,
                    "manual_provision_supported": False,
                    "manual_provision_reason": "C2B payments are auto-provisioned",
                    "delivery": None,
                })

        attempt_map = await load_delivery_attempts_by_source(
            db,
            mpesa_ids=mpesa_source_ids,
            customer_payment_ids=customer_payment_source_ids,
        )

        for row in results:
            source_key = (row.get("_delivery_source_table"), row.get("_delivery_source_pk"))
            row["delivery"] = serialize_delivery_attempt(attempt_map.get(source_key))
            row.pop("_delivery_source_table", None)
            row.pop("_delivery_source_pk", None)

        # Merge and sort by date descending, then paginate
        results.sort(key=lambda r: r["created_at"] or "", reverse=True)
        paginated = results[offset: offset + page_size]

        if paged:
            return {
                "data": paginated,
                "page": page,
                "per_page": per_page,
                "total": total_rows,
                "total_pages": max(1, -(-total_rows // per_page)),
            }
        return paginated

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching transactions: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch transactions: {str(e)}")


@router.post("/api/transactions/{payment_method}/{transaction_id}/manual-provision")
async def manual_provision_transaction(
    payment_method: str,
    transaction_id: int,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """
    Manually re-run direct hotspot provisioning for a specific transaction.

    Intended for use from the transactions table when payment succeeded but
    router provisioning needs to be replayed.
    """
    try:
        user = await get_current_user(token, db)
        enforce_active_subscription(user)
        method = payment_method.lower()

        customer = None
        router_obj = None
        plan = None
        reference = None
        tx_status = None
        source_table = None
        source_pk = None

        if method == PaymentMethod.MOBILE_MONEY.value:
            stmt = (
                select(MpesaTransaction, Customer, Router, Plan)
                .join(Customer, MpesaTransaction.customer_id == Customer.id)
                .join(Router, Customer.router_id == Router.id, isouter=True)
                .join(Plan, Plan.id == func.coalesce(MpesaTransaction.plan_id, Customer.plan_id), isouter=True)
                .where(
                    MpesaTransaction.id == transaction_id,
                    Customer.user_id == user.id,
                )
            )
            row = (await db.execute(stmt)).one_or_none()
            if not row:
                raise HTTPException(status_code=404, detail="Transaction not found")

            tx, customer, router_obj, plan = row
            tx_status = tx.status.value
            reference = tx.mpesa_receipt_number or tx.reference or tx.checkout_request_id
            source_table = ProvisioningAttemptSource.MPESA_TRANSACTION
            source_pk = tx.id
        else:
            try:
                pm_enum = PaymentMethod(method)
            except ValueError:
                valid_methods = [m.value for m in PaymentMethod]
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid payment method. Must be one of: {', '.join(valid_methods)}",
                )

            stmt = (
                select(CustomerPayment, Customer, Router, Plan)
                .join(Customer, CustomerPayment.customer_id == Customer.id)
                .outerjoin(Router, Customer.router_id == Router.id)
                .outerjoin(Plan, Plan.id == func.coalesce(CustomerPayment.plan_id, Customer.plan_id))
                .where(
                    CustomerPayment.id == transaction_id,
                    CustomerPayment.reseller_id == user.id,
                    CustomerPayment.payment_method == pm_enum,
                )
            )
            row = (await db.execute(stmt)).one_or_none()
            if not row:
                raise HTTPException(status_code=404, detail="Transaction not found")

            pay, customer, router_obj, plan = row
            tx_status = pay.status.value if pay.status else "completed"
            reference = pay.payment_reference or f"{pm_enum.value}-{pay.id}"
            source_table = ProvisioningAttemptSource.CUSTOMER_PAYMENT
            source_pk = pay.id

        supported, reason = _manual_provision_support(method, tx_status, customer, router_obj, plan)
        if not supported:
            raise HTTPException(status_code=400, detail=reason or "Manual provisioning is not supported for this transaction")

        payment_record = None
        if method == PaymentMethod.MOBILE_MONEY.value and tx_status == MpesaTransactionStatus.pending.value:
            plan, payment_record = await _finalize_pending_mobile_money_transaction(
                db,
                tx,
                customer,
                user.id,
            )
            tx_status = MpesaTransactionStatus.completed.value
            reference = tx.mpesa_receipt_number or tx.checkout_request_id

        hotspot_payload = build_hotspot_payload(
            customer,
            plan,
            router_obj,
            comment=f"Manual provisioning for transaction {transaction_id}",
        )
        attempt = await get_or_create_provisioning_attempt(
            db,
            customer_id=customer.id,
            router_id=router_obj.id,
            mac_address=customer.mac_address,
            source_table=source_table,
            source_pk=source_pk,
            external_reference=reference,
            entrypoint=ProvisioningAttemptEntrypoint.MANUAL_TRANSACTION_PROVISION,
        )
        await schedule_provisioning_attempt(db, attempt)
        await db.commit()
        await log_provisioning_event(
            customer_id=customer.id,
            router_id=router_obj.id,
            mac_address=customer.mac_address,
            action="manual_transaction_provision",
            status="scheduled",
            details=f"Manual provisioning requested by user {user.id} for transaction {transaction_id}",
            attempt_id=attempt.id,
        )
        result = await provision_hotspot_customer(
            customer.id,
            router_obj.id,
            hotspot_payload,
            "manual_transaction_provision",
            attempt.id,
        )

        return {
            "success": result.get("success", False),
            "payment_method": method,
            "transaction_id": transaction_id,
            "reference": reference,
            "transaction_status": tx_status,
            "customer_id": customer.id,
            "router_id": router_obj.id,
            "router_name": router_obj.name,
            "payment_id": payment_record.id if payment_record else None,
            "attempt_id": attempt.id,
            "delivery": result.get("delivery"),
            "provisioning_error": result.get("provisioning_error"),
            "provisioning_result": result,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error manually provisioning transaction {transaction_id}: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to manually provision transaction: {str(e)}")


@router.get("/api/customers/{customer_id}/payment-summary")
async def get_customer_payment_summary(
    customer_id: int,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    """Lifetime payment totals for one customer, plus outage compensation.

    Totals are aggregated in SQL over the same three ledgers as
    /api/mpesa/transactions?customer_id=, so they stay exact past that
    endpoint's 500-row page. Outage compensation adds time without writing a
    payment row, so it is listed here to explain expiry moving with no payment.
    """
    try:
        user = await get_current_user(token, db)
        owned = (await db.execute(
            select(Customer.id).where(Customer.id == customer_id, Customer.user_id == user.id)
        )).scalar_one_or_none()
        if owned is None:
            raise HTTPException(status_code=404, detail="Customer not found")

        total_paid = 0.0
        paid_count = 0
        not_charged_total = 0.0
        not_charged_count = 0
        last_paid_at = None

        def _later(a, b):
            return b if a is None or (b is not None and b > a) else a

        mpesa_count, mpesa_sum, mpesa_last = (await db.execute(
            select(
                func.count(MpesaTransaction.id),
                func.coalesce(func.sum(MpesaTransaction.amount), 0),
                func.max(MpesaTransaction.created_at),
            ).where(
                MpesaTransaction.customer_id == customer_id,
                MpesaTransaction.status == MpesaTransactionStatus.completed,
            )
        )).one()
        total_paid += float(mpesa_sum)
        paid_count += mpesa_count
        last_paid_at = _later(last_paid_at, mpesa_last)

        cp_rows = (await db.execute(
            select(
                CustomerPayment.counts_as_revenue,
                func.count(CustomerPayment.id),
                func.coalesce(func.sum(CustomerPayment.amount), 0),
                func.max(func.coalesce(CustomerPayment.payment_date, CustomerPayment.created_at)),
            ).where(
                CustomerPayment.customer_id == customer_id,
                CustomerPayment.reseller_id == user.id,
                _cp_ledger_condition(),
                or_(
                    CustomerPayment.status == PaymentStatus.COMPLETED,
                    CustomerPayment.status.is_(None),
                ),
            ).group_by(CustomerPayment.counts_as_revenue)
        )).all()
        for counts_as_revenue, count, amount, last in cp_rows:
            if counts_as_revenue:
                total_paid += float(amount)
                paid_count += count
                last_paid_at = _later(last_paid_at, last)
            else:
                not_charged_total += float(amount)
                not_charged_count += count

        c2b_count, c2b_sum, c2b_last = (await db.execute(
            select(
                func.count(C2BTransaction.id),
                func.coalesce(func.sum(C2BTransaction.trans_amount), 0),
                func.max(C2BTransaction.received_at),
            ).where(
                C2BTransaction.matched_customer_id == customer_id,
                C2BTransaction.matched_reseller_id == user.id,
                C2BTransaction.status == C2BTransactionStatus.PROCESSED,
            )
        )).one()
        total_paid += float(c2b_sum)
        paid_count += c2b_count
        last_paid_at = _later(last_paid_at, c2b_last)

        comp_rows = (await db.execute(
            select(OutageCompensationItem, OutageCompensation.created_at, OutageCompensation.note)
            .join(OutageCompensation, OutageCompensationItem.compensation_id == OutageCompensation.id)
            .where(
                OutageCompensationItem.customer_id == customer_id,
                OutageCompensation.user_id == user.id,
            )
            .order_by(OutageCompensation.created_at.desc())
            .limit(100)
        )).all()

        return {
            "customer_id": customer_id,
            "total_paid": round(total_paid, 2),
            "paid_count": paid_count,
            "last_paid_at": last_paid_at.isoformat() if last_paid_at else None,
            "not_charged_total": round(not_charged_total, 2),
            "not_charged_count": not_charged_count,
            "outage_credits": [
                {
                    "id": item.id,
                    "credited_at": credited_at.isoformat() if credited_at else None,
                    "seconds_credited": item.seconds_credited,
                    "expiry_before": item.expiry_before.isoformat() if item.expiry_before else None,
                    "expiry_after": item.expiry_after.isoformat() if item.expiry_after else None,
                    "reprovision_state": item.reprovision_state,
                    "reprovision_error": item.reprovision_error,
                    "note": note,
                }
                for item, credited_at, note in comp_rows
            ],
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching payment summary for customer {customer_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch payment summary")


async def summary_rows(
    db: AsyncSession,
    user_id: int,
    *,
    router_id: Optional[int] = None,
    payment_method: Optional[str] = None,
    date_start: Optional[datetime] = None,
    date_end: Optional[datetime] = None,
) -> list[dict]:
    """Every payment and attempt the transactions summary counts, one dict each.

    The single source of "money made" for the reseller's figures: the
    transactions summary (what the assistant's chat says) and the assistant's
    home screen both add these rows up, so the two can never disagree.
    Bounds are naive UTC, ``date_end`` inclusive. Each row has ``at`` (the
    moment the money came: the STK prompt, the paybill receipt, the ledger
    entry), ``amount``, ``status``, ``method``, ``settlement``,
    ``router_name``, ``router_id``, ``counts_as_revenue`` and
    ``connection_type``.
    """
    rows = []
    want_mpesa = payment_method in (None, "mobile_money")
    want_other = True  # mobile_money still has gateway rows here

    if want_mpesa:
        mpesa_stmt = (
            select(
                MpesaTransaction.amount,
                MpesaTransaction.status,
                Router.name,
                Router.id,
                Plan.connection_type,
                MpesaTransaction.collection_mode,
                MpesaTransaction.created_at,
            )
            .outerjoin(Customer, MpesaTransaction.customer_id == Customer.id)
            .outerjoin(Router, Router.id == func.coalesce(MpesaTransaction.router_id, Customer.router_id))
            .join(Plan, Plan.id == func.coalesce(MpesaTransaction.plan_id, Customer.plan_id), isouter=True)
            .where(_mpesa_owned_by(user_id))
        )
        if router_id:
            mpesa_stmt = mpesa_stmt.where(Router.id == router_id)
        if date_start:
            mpesa_stmt = mpesa_stmt.where(MpesaTransaction.created_at >= date_start)
        if date_end:
            mpesa_stmt = mpesa_stmt.where(MpesaTransaction.created_at <= date_end)

        for amount, tx_status, router_name, router_pk, connection_type, collection_mode, at in (
            await db.execute(mpesa_stmt)
        ).all():
            rows.append({
                "at": at,
                "amount": float(amount),
                "status": tx_status.value,
                "method": "mobile_money",
                "settlement": _settlement_of_mpesa(collection_mode),
                "router_name": router_name,
                "router_id": router_pk,
                "counts_as_revenue": True,
                "connection_type": connection_type.value if connection_type else None,
            })

        # Paybill (C2B) payments. Their customer_payments twin is skipped
        # by _cp_ledger_condition, so without this they vanish from every
        # tile. Only processed rows count: STK echoes duplicate a row
        # above, and unmatched/rejected paybill money is not a sale.
        c2b_stmt = (
            select(
                C2BTransaction.trans_amount,
                C2BTransaction.business_shortcode,
                Router.name,
                Router.id,
                Plan.connection_type,
                C2BTransaction.received_at,
            )
            .outerjoin(Customer, C2BTransaction.matched_customer_id == Customer.id)
            .outerjoin(CustomerPayment, and_(
                CustomerPayment.payment_reference == C2BTransaction.trans_id,
                CustomerPayment.reseller_id == C2BTransaction.matched_reseller_id,
            ))
            .outerjoin(Router, Router.id == func.coalesce(CustomerPayment.router_id, Customer.router_id))
            .outerjoin(Plan, Plan.id == func.coalesce(CustomerPayment.plan_id, Customer.plan_id))
            .where(
                C2BTransaction.matched_reseller_id == user_id,
                C2BTransaction.status == C2BTransactionStatus.PROCESSED,
            )
        )
        if router_id:
            c2b_stmt = c2b_stmt.where(Router.id == router_id)
        if date_start:
            c2b_stmt = c2b_stmt.where(C2BTransaction.received_at >= date_start)
        if date_end:
            c2b_stmt = c2b_stmt.where(C2BTransaction.received_at <= date_end)

        for amount, shortcode, router_name, router_pk, connection_type, at in (
            await db.execute(c2b_stmt)
        ).all():
            rows.append({
                "at": at,
                "amount": float(amount),
                "status": "completed",
                "method": "mobile_money",
                "settlement": _settlement_of_c2b(shortcode),
                "router_name": router_name,
                "router_id": router_pk,
                "counts_as_revenue": True,
                "connection_type": connection_type.value if connection_type else None,
            })

    if want_other:
        cp_stmt = (
            select(
                CustomerPayment.amount,
                CustomerPayment.status,
                CustomerPayment.payment_method,
                CustomerPayment.counts_as_revenue,
                CustomerPayment.collection_mode,
                CustomerPayment.payment_reference,
                Router.name,
                Router.id,
                Plan.connection_type,
                CustomerPayment.created_at,
            )
            .outerjoin(Customer, CustomerPayment.customer_id == Customer.id)
            .outerjoin(Router, Router.id == func.coalesce(CustomerPayment.router_id, Customer.router_id))
            .outerjoin(Plan, Plan.id == func.coalesce(CustomerPayment.plan_id, Customer.plan_id))
            .where(
                CustomerPayment.reseller_id == user_id,
                _cp_ledger_condition(payment_method),
            )
        )
        if payment_method and payment_method != "mobile_money":
            try:
                pm_enum = PaymentMethod(payment_method.lower())
                cp_stmt = cp_stmt.where(CustomerPayment.payment_method == pm_enum)
            except ValueError:
                pass
        if router_id:
            cp_stmt = cp_stmt.where(Router.id == router_id)
        if date_start:
            cp_stmt = cp_stmt.where(CustomerPayment.created_at >= date_start)
        if date_end:
            cp_stmt = cp_stmt.where(CustomerPayment.created_at <= date_end)

        for (
            amount,
            payment_status,
            method,
            counts_as_revenue,
            collection_mode,
            payment_reference,
            router_name,
            router_pk,
            connection_type,
            at,
        ) in (await db.execute(cp_stmt)).all():
            # The ledger filter already verified the fallback. Any mobile
            # money row without a gateway prefix is an archived STK.
            archived_stk = (method == PaymentMethod.MOBILE_MONEY
                            and not (payment_reference or "").startswith(GATEWAY_REFERENCE_PREFIXES))
            rows.append({
                "at": at,
                "amount": float(amount),
                "status": payment_status.value if payment_status else "completed",
                "method": method.value,
                "settlement": _settlement_of_mpesa(collection_mode) if archived_stk else None,
                "router_name": router_name,
                "router_id": router_pk,
                "counts_as_revenue": bool(counts_as_revenue),
                "connection_type": connection_type.value if connection_type else None,
            })
    return rows


@router.get("/api/mpesa/transactions/summary")
async def get_mpesa_transactions_summary(
    router_id: Optional[int] = None,
    payment_method: Optional[str] = None,
    date: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token)
):
    """
    Get transactions summary with statistics.

    Uses the same sources as the main transactions endpoint so numbers stay
    consistent: STK (mpesa_transactions), processed paybill payments
    (c2b_transactions) and the non-M-Pesa customer_payments rows.

    Query Parameters:
    - router_id, payment_method, date, start_date, end_date (same as /transactions)

    Returns:
    - total_transactions, total_amount: what the reseller made, COMPLETED
      payments only (free compensation is counted in total_transactions, its
      money in compensation_total). Failed, expired and pending M-Pesa prompts
      are attempts, never part of these totals or of "money made".
    - not_completed: count and amount of those attempts (failed / expired /
      pending), only for when someone asks about failures
    - status_breakdown (completed / pending / failed / expired)
    - method_breakdown (mobile_money / voucher / cash / ...)
    - router_breakdown
    """
    try:
        user = await get_current_user(token, db)

        date_start = None
        date_end = None
        if date:
            try:
                date_start, date_end = local_day.day_bounds(date, user)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD")
        else:
            if start_date:
                date_start = local_day.range_start(start_date, user)
            if end_date:
                date_end = local_day.range_end(end_date, user)

        rows = await summary_rows(
            db, user.id, router_id=router_id, payment_method=payment_method,
            date_start=date_start, date_end=date_end,
        )

        # The headline totals are what the reseller actually made: completed
        # payments only. A failed, expired or pending M-Pesa prompt is an
        # attempt, not a sale; counting it inflated "Total transactions" and
        # "Total amount" (Dennis, 2026-11-25). Attempts stay in
        # status_breakdown and, summed, in not_completed.
        completed = [r for r in rows if r["status"] == "completed"]
        attempts = [r for r in rows if r["status"] != "completed"]
        total_transactions = len(completed)
        # Only sum amounts for rows that count as revenue (exclude compensation)
        total_amount = round(sum(r["amount"] for r in completed if r["counts_as_revenue"]), 2)
        compensation_total = round(sum(r["amount"] for r in completed if not r["counts_as_revenue"]), 2)
        not_completed = {
            "count": len(attempts),
            "amount": round(sum(r["amount"] for r in attempts if r["counts_as_revenue"]), 2),
        }

        status_breakdown: dict = {}
        for r in rows:
            s = r["status"]
            if s not in status_breakdown:
                status_breakdown[s] = {"count": 0, "amount": 0}
            status_breakdown[s]["count"] += 1  # always count
            if r["counts_as_revenue"]:
                status_breakdown[s]["amount"] += r["amount"]

        # By method and by router: completed payments only, like the totals (a failed
        # prompt is not a sale). Comp is counted, its money left out.
        method_breakdown: dict = {}
        for r in completed:
            m = r["method"]
            if m not in method_breakdown:
                method_breakdown[m] = {"count": 0, "amount": 0}
            method_breakdown[m]["count"] += 1
            if r["counts_as_revenue"]:
                method_breakdown[m]["amount"] += r["amount"]

        router_breakdown: dict = {}
        for r in rows:
            if not r["router_name"]:
                continue
            rname = r["router_name"]
            if rname not in router_breakdown:
                router_breakdown[rname] = {"count": 0, "amount": 0, "router_id": r["router_id"],
                                           "failed_attempts": 0}
            if r["status"] != "completed":
                router_breakdown[rname]["failed_attempts"] += 1
                continue
            router_breakdown[rname]["count"] += 1
            if r["counts_as_revenue"]:
                router_breakdown[rname]["amount"] += r["amount"]
        for entry in router_breakdown.values():
            entry["amount"] = round(entry["amount"], 2)

        # Hotspot vs PPPoE split — completed, revenue-counting rows only.
        # static_ip / null plans stay out of the split but remain in the totals.
        connection_type_breakdown: dict = {
            "hotspot": {"count": 0, "amount": 0},
            "pppoe": {"count": 0, "amount": 0},
        }
        for r in rows:
            ct = r.get("connection_type")
            if ct not in ("hotspot", "pppoe"):
                continue
            if r["status"] != "completed" or not r["counts_as_revenue"]:
                continue
            connection_type_breakdown[ct]["count"] += 1
            connection_type_breakdown[ct]["amount"] += r["amount"]
        for ct in connection_type_breakdown:
            connection_type_breakdown[ct]["amount"] = round(connection_type_breakdown[ct]["amount"], 2)

        # Where completed M-Pesa money went: straight to the reseller's own
        # account ('direct') or collected by the platform ('platform').
        settlement_breakdown: dict = {
            "direct": {"count": 0, "amount": 0},
            "platform": {"count": 0, "amount": 0},
        }
        for r in rows:
            st = r.get("settlement")
            if st not in settlement_breakdown or r["status"] != "completed":
                continue
            settlement_breakdown[st]["count"] += 1
            settlement_breakdown[st]["amount"] += r["amount"]
        for st in settlement_breakdown:
            settlement_breakdown[st]["amount"] = round(settlement_breakdown[st]["amount"], 2)

        return {
            "total_transactions": total_transactions,
            "total_amount": total_amount,
            "compensation_total": compensation_total,
            "not_completed": not_completed,
            "settlement_breakdown": settlement_breakdown,
            "status_breakdown": status_breakdown,
            "method_breakdown": method_breakdown,
            "router_breakdown": router_breakdown,
            "connection_type_breakdown": connection_type_breakdown,
            "period": {
                "date": date,
                "start_date": start_date,
                "end_date": end_date,
            },
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching transaction summary: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch summary: {str(e)}")


@router.get("/api/mpesa/transactions/by-router")
async def get_mpesa_transactions_by_router(
    payment_method: Optional[str] = None,
    date: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token)
):
    """
    Money made per router for a period, best first: which router earns most, sales per router.

    Same sources and rules as /api/mpesa/transactions/summary (completed payments only; a
    failed, expired or pending prompt is not a sale and is counted apart in failed_attempts).
    Dates are the person's own calendar days.

    Query Parameters:
    - date (one day) or start_date / end_date, payment_method (same as /transactions)

    Returns:
    - routers: [{router_id, router, amount, payments, failed_attempts}], highest amount first
    - total_amount, period
    """
    summary = await get_mpesa_transactions_summary(
        router_id=None, payment_method=payment_method, date=date, start_date=start_date,
        end_date=end_date, db=db, token=token)
    routers = sorted(
        ({"router_id": v["router_id"], "router": name, "amount": v["amount"], "payments": v["count"],
          "failed_attempts": v.get("failed_attempts", 0)}
         for name, v in summary["router_breakdown"].items()),
        key=lambda r: (-r["amount"], -r["payments"], r["router"]))
    return {"routers": routers, "total_amount": summary["total_amount"], "period": summary["period"]}


def _failure_fields(tx) -> dict:
    """failure_fault + failure_explained for a failed/expired STK row (one source:
    app/services/mpesa_results.py), so the same M-Pesa reply always reads the same."""
    if tx.status not in (MpesaTransactionStatus.failed, MpesaTransactionStatus.expired):
        return {}
    code = tx.result_code
    source = getattr(tx.failure_source, "value", tx.failure_source)
    if not code and (tx.status == MpesaTransactionStatus.expired or source == "timeout"):
        code = "TIMEOUT"
    e = mpesa_results.explain(code, tx.result_desc)
    return {
        "failure_fault": e["fault"],
        "failure_explained": f"{e['explanation']} Next: {e['next_step']}",
    }


@router.get("/api/mpesa/transactions/failed")
async def get_failed_mpesa_transactions(
    router_id: Optional[int] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token)
):
    """
    Get failed and expired M-Pesa transactions with failure reasons.
    
    Helps diagnose why payments are failing so you can take action.
    
    Query Parameters:
    - router_id: Filter by specific router (optional)
    - start_date: Start date (ISO format: 2025-10-20)
    - end_date: End date (ISO format: 2025-10-21)
    
    Returns:
    - List of failed/expired transactions with result_code, result_desc
    - Summary breakdown of failure reasons
    """
    try:
        user = await get_current_user(token, db)

        # Build query for failed + expired transactions
        stmt = select(MpesaTransaction, Customer, Router, Plan).join(
            Customer, MpesaTransaction.customer_id == Customer.id
        ).join(
            Router, Customer.router_id == Router.id, isouter=True
        ).join(
            Plan, Plan.id == func.coalesce(MpesaTransaction.plan_id, Customer.plan_id), isouter=True
        ).where(
            Customer.user_id == user.id
        ).where(
            MpesaTransaction.status.in_([MpesaTransactionStatus.failed, MpesaTransactionStatus.expired])
        )
        
        # Apply filters
        if router_id:
            stmt = stmt.where(Router.id == router_id)
        
        if start_date:
            try:
                start_dt = local_day.range_start(start_date, user)
                stmt = stmt.where(MpesaTransaction.created_at >= start_dt)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid start_date format. Use ISO format (YYYY-MM-DD)")
        
        if end_date:
            try:
                end_dt = local_day.range_end(end_date, user)
                stmt = stmt.where(MpesaTransaction.created_at <= end_dt)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid end_date format. Use ISO format (YYYY-MM-DD)")
        
        stmt = stmt.order_by(MpesaTransaction.created_at.desc())
        
        result = await db.execute(stmt)
        transactions = result.all()
        
        # Build failure source breakdown (client vs server vs mpesa_api vs timeout)
        source_breakdown = {}
        for tx, _, _, _ in transactions:
            source = tx.failure_source.value if tx.failure_source else "unknown"
            if source not in source_breakdown:
                source_breakdown[source] = {"count": 0, "total_amount": 0}
            source_breakdown[source]["count"] += 1
            source_breakdown[source]["total_amount"] += float(tx.amount)
        
        # Build failure reason breakdown
        failure_reasons = {}
        for tx, _, _, _ in transactions:
            reason = tx.result_desc or "Unknown (no failure reason recorded)"
            if reason not in failure_reasons:
                failure_reasons[reason] = {
                    "count": 0, "result_code": tx.result_code, "total_amount": 0,
                    "failure_source": tx.failure_source.value if tx.failure_source else "unknown",
                    **_failure_fields(tx),
                }
            failure_reasons[reason]["count"] += 1
            failure_reasons[reason]["total_amount"] += float(tx.amount)
        
        # Sort reasons by count descending
        sorted_reasons = sorted(failure_reasons.items(), key=lambda x: x[1]["count"], reverse=True)
        failure_summary = [
            {
                "reason": reason,
                "result_code": data["result_code"],
                "failure_source": data["failure_source"],
                "failure_fault": data.get("failure_fault"),
                "failure_explained": data.get("failure_explained"),
                "count": data["count"],
                "total_amount_lost": data["total_amount"]
            }
            for reason, data in sorted_reasons
        ]
        
        # Build transaction list
        failed_transactions = [
            {
                "transaction_id": tx.id,
                "checkout_request_id": tx.checkout_request_id,
                "phone_number": tx.phone_number,
                "amount": float(tx.amount),
                "reference": tx.reference,
                "status": tx.status.value,
                "failure_source": tx.failure_source.value if tx.failure_source else None,
                "result_code": tx.result_code,
                "result_desc": tx.result_desc,
                **_failure_fields(tx),
                "created_at": tx.created_at.isoformat(),
                "updated_at": tx.updated_at.isoformat() if tx.updated_at else None,
                "customer": {
                    "id": customer.id,
                    "name": customer.name,
                    "phone": customer.phone,
                    "mac_address": customer.mac_address,
                    "status": customer.status.value
                } if customer else None,
                "router": {
                    "id": router.id,
                    "name": router.name,
                    "ip_address": router.ip_address
                } if router else None,
                "plan": {
                    "id": plan.id,
                    "name": plan.name,
                    "price": plan.price,
                } if plan else None
            }
            for tx, customer, router, plan in transactions
        ]
        
        return {
            "total_failed": len(transactions),
            "total_amount_lost": sum(float(tx.amount) for tx, _, _, _ in transactions),
            "source_breakdown": source_breakdown,
            "failure_summary": failure_summary,
            "transactions": failed_transactions
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching failed transactions: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch failed transactions: {str(e)}")

