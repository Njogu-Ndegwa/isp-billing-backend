"""
Companion Device Pairing API

Allows hotspot customers to pair browserless devices (Smart TVs, consoles, IoT)
by entering the device's MAC address from their phone. The phone acts as the
companion that authorizes the TV's MAC on MikroTik via the existing provisioning
pipeline.
"""

import asyncio
import logging
import secrets
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.services.hotspot_block import is_reseller_block
from app.db.database import get_db
from app.db.models import (
    CollectionMode,
    ConnectionType,
    Customer,
    CustomerStatus,
    DevicePairing,
    DeviceType,
    MpesaTransaction,
    MpesaTransactionStatus,
    PaymentMethod,
    Plan,
    PlanType,
    ProvisioningAttemptEntrypoint,
    ProvisioningAttemptSource,
    Router,
    RouterAuthMethod,
    SubscriptionShareCode,
    User,
    Voucher,
    VoucherStatus,
)
from app.services.hotspot_provisioning import (
    build_hotspot_payload,
    get_or_create_provisioning_attempt,
    get_recent_delivery_attempt_for_customer,
    log_provisioning_event,
    provision_hotspot_customer,
    schedule_provisioning_attempt,
    serialize_delivery_attempt,
)
from app.services.mikrotik_api import MikroTikAPI, normalize_mac_address
from app.services.plan_cache import FREE_TRIAL_NOT_PURCHASABLE, plan_model_allows_router
from app.services.reseller_payments import record_customer_payment
from app.services.subscription_sharing import (
    active_shared_device_count,
    apply_voucher_plan_if_plan_ended,
    max_devices_for_customer,
    schedule_shared_device_delivery,
    shared_device_limit_for_customer,
    sharing_enabled_for_customer,
    smaller_voucher_refusal,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["device-pairing"])

SHARE_CODE_TTL_MINUTES = 30
SHARE_CODE_LENGTH = 6
SHARE_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SHARE_CODE_ACTIVE = "active"
SHARE_CODE_REDEEMED = "redeemed"
SHARE_CODE_EXPIRED = "expired"
# Multi-use code handed to the paying customer. It works on every device up to
# the plan's device limit and stays valid for as long as the owner's plan does.
SHARE_CODE_ACCESS = "access"


SHARING_NOT_ALLOWED = "This plan does not allow subscription sharing"


class DeviceLimitReached(HTTPException):
    """The subscription already has its full number of devices."""

    def __init__(self, max_shared_users: int):
        super().__init__(
            status_code=409,
            detail=f"This subscription already has the maximum {max_shared_users} total device(s)",
        )
        self.max_shared_users = max_shared_users


# ---------------------------------------------------------------------------
# Pydantic request/response models
# ---------------------------------------------------------------------------

class DevicePairAndPayRequest(BaseModel):
    device_mac: str = Field(..., description="MAC address of the device to pair (e.g. AA:BB:CC:DD:EE:FF)")
    owner_phone: str = Field(..., description="Phone number of the device owner (for payment / lookup)")
    plan_id: int
    router_id: int
    device_name: Optional[str] = Field(None, description="Friendly name like 'Living Room TV'")
    device_type: str = Field("tv", description="Device type: tv, console, laptop, iot, other")
    payment_method: str = Field("mobile_money", description="mobile_money or cash")
    payment_reference: Optional[str] = None
    owner_name: Optional[str] = None


class DevicePairVoucherRequest(BaseModel):
    device_mac: str
    voucher_code: str
    router_id: int
    device_name: Optional[str] = None
    device_type: str = Field("tv")


class DeviceReconnectRequest(BaseModel):
    device_mac: str
    router_id: int
    owner_phone: str


class ShareSubscriptionRequest(BaseModel):
    access_code: Optional[str] = Field(None, description="Access code or voucher of the paid plan")
    owner_phone: Optional[str] = Field(None, description="Deprecated: no longer accepted as proof of ownership")
    router_id: int
    device_mac: str = Field(..., description="MAC address of the device to add")
    owner_mac: Optional[str] = Field(None, description="Optional current MAC of the paying customer")
    device_name: Optional[str] = None
    device_type: str = Field("other")
    device_owner_phone: Optional[str] = None
    device_owner_name: Optional[str] = None


class ShareSubscriptionCodeCreateRequest(BaseModel):
    access_code: Optional[str] = Field(None, description="Access code, voucher or M-Pesa receipt of the paid plan")
    owner_phone: Optional[str] = Field(None, description="Deprecated: no longer accepted as proof of ownership")
    router_id: int
    owner_mac: Optional[str] = Field(None, description="Optional current MAC of the paying customer")


class ShareSubscriptionCodeRedeemRequest(BaseModel):
    code: str = Field(..., description="One-time share code from the paying customer")
    router_id: int
    device_mac: str = Field(..., description="MAC address of the device redeeming the code")
    device_name: Optional[str] = None
    device_type: str = Field("other")
    device_owner_phone: Optional[str] = None
    device_owner_name: Optional[str] = None


class ShareSubscriptionDisconnectRequest(BaseModel):
    access_code: Optional[str] = Field(None, description="Access code or voucher of the paid plan")
    owner_phone: Optional[str] = Field(None, description="Deprecated: no longer accepted as proof of ownership")
    router_id: int
    pairing_id: int = Field(..., description="Shared device pairing to disconnect")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _validate_device_mac(mac: str) -> str | None:
    """
    Validate and normalize a MAC address from user input.
    Accepts: AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, AABBCCDDEEFF
    Returns normalized MAC or None if invalid.
    """
    import re
    clean = re.sub(r'[:\-\.\s]', '', mac.strip().upper())
    if len(clean) != 12 or not re.fullmatch(r'[0-9A-F]{12}', clean):
        return None
    return ':'.join(clean[i:i+2] for i in range(0, 12, 2))


def _build_phone_variants(phone: str) -> list[str]:
    """Build common Kenyan phone variants for matching saved customers."""
    cleaned = phone.replace("+", "").replace(" ", "").replace("-", "")
    variants = {cleaned}
    if cleaned.startswith("254"):
        variants.add("0" + cleaned[3:])
        variants.add("+" + cleaned)
    elif cleaned.startswith("0") and len(cleaned) >= 10:
        variants.add("254" + cleaned[1:])
        variants.add("+254" + cleaned[1:])
    elif cleaned.startswith("+254"):
        variants.add("0" + cleaned[4:])
        variants.add(cleaned[1:])
    return list(variants)


def _device_type_value(dt) -> str:
    """Safely get the string value from a DeviceType that may be enum or plain str."""
    return dt.value if hasattr(dt, "value") else str(dt)


def _parse_device_type(value: str) -> DeviceType:
    try:
        return DeviceType(value.lower())
    except ValueError:
        return DeviceType.OTHER


def _duration_to_days(duration_value: int, duration_unit: str) -> int:
    unit = duration_unit.upper()
    if unit == "MINUTES":
        return max(1, duration_value // 1440)
    if unit == "HOURS":
        return max(1, duration_value // 24)
    return duration_value


async def _validate_router_and_plan(db: AsyncSession, router_id: int, plan_id: int):
    """Load and validate router + plan, return (router, plan, user_id) or raise."""
    router_obj = (await db.execute(select(Router).where(Router.id == router_id))).scalar_one_or_none()
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    user_id = router_obj.user_id
    if user_id:
        owner_sub = (await db.execute(
            select(User.subscription_status).where(User.id == user_id)
        )).one_or_none()
        if owner_sub:
            sub_val = owner_sub[0].value if hasattr(owner_sub[0], "value") else owner_sub[0]
            if sub_val not in ("active", "trial"):
                raise HTTPException(
                    status_code=503,
                    detail="This service is temporarily unavailable. Please contact your ISP.",
                )

    plan = (await db.execute(select(Plan).where(Plan.id == plan_id))).scalar_one_or_none()
    if not plan:
        raise HTTPException(status_code=404, detail="Plan not found")
    if plan.user_id != user_id:
        raise HTTPException(status_code=400, detail="Plan does not belong to this router's owner")
    if not plan_model_allows_router(plan, router_obj.id):
        raise HTTPException(status_code=400, detail="Selected plan is not available on this router")
    if plan.plan_type == PlanType.FREE_TRIAL:
        raise HTTPException(status_code=400, detail=FREE_TRIAL_NOT_PURCHASABLE)
    if plan.connection_type != ConnectionType.HOTSPOT:
        raise HTTPException(status_code=400, detail="Selected plan is not a hotspot plan")

    return router_obj, plan, user_id


async def _get_or_create_device_customer(
    db: AsyncSession,
    normalized_mac: str,
    user_id: int,
    router_id: int,
    plan_id: int,
    phone: str,
    name: Optional[str],
) -> Customer:
    """Find existing customer by device MAC or create a new one."""
    result = await db.execute(
        select(Customer)
        .options(selectinload(Customer.plan), selectinload(Customer.router))
        .where(Customer.mac_address == normalized_mac, Customer.user_id == user_id)
    )
    customer = result.scalar_one_or_none()

    if customer:
        customer.plan_id = plan_id
        customer.router_id = router_id
        customer.phone = phone
        if name:
            customer.name = name
        await db.flush()
    else:
        customer_name = name or f"Device {normalized_mac[-8:]}"
        customer = Customer(
            name=customer_name,
            phone=phone,
            mac_address=normalized_mac,
            status=CustomerStatus.INACTIVE,
            plan_id=plan_id,
            user_id=user_id,
            router_id=router_id,
        )
        db.add(customer)
        await db.flush()

    return customer


async def _create_or_update_pairing(
    db: AsyncSession,
    customer_id: int,
    device_mac: str,
    router_id: int,
    plan_id: int,
    device_name: Optional[str],
    device_type: DeviceType,
    expires_at: Optional[datetime] = None,
    subscription_owner_customer_id: Optional[int] = None,
    is_subscription_share: bool = False,
) -> DevicePairing:
    """Upsert a device pairing record."""
    result = await db.execute(
        select(DevicePairing).where(
            DevicePairing.device_mac == device_mac,
            DevicePairing.router_id == router_id,
        )
    )
    pairing = result.scalar_one_or_none()

    if pairing:
        pairing.customer_id = customer_id
        pairing.plan_id = plan_id
        pairing.device_name = device_name or pairing.device_name
        pairing.device_type = device_type
        pairing.is_active = True
        pairing.expires_at = expires_at
        pairing.subscription_owner_customer_id = subscription_owner_customer_id
        pairing.is_subscription_share = is_subscription_share
    else:
        pairing = DevicePairing(
            customer_id=customer_id,
            device_mac=device_mac,
            device_name=device_name,
            device_type=device_type,
            router_id=router_id,
            plan_id=plan_id,
            subscription_owner_customer_id=subscription_owner_customer_id,
            is_subscription_share=is_subscription_share,
            is_active=True,
            expires_at=expires_at,
        )
        db.add(pairing)

    await db.flush()
    return pairing


def _serialize_pairing(p: DevicePairing) -> dict:
    return {
        "id": p.id,
        "customer_id": p.customer_id,
        "device_mac": p.device_mac,
        "device_name": p.device_name,
        "device_type": p.device_type.value if hasattr(p.device_type, "value") else p.device_type,
        "router_id": p.router_id,
        "plan_id": p.plan_id,
        "subscription_owner_customer_id": p.subscription_owner_customer_id,
        "is_subscription_share": bool(p.is_subscription_share),
        "is_active": p.is_active,
        "provisioned_at": p.provisioned_at.isoformat() if p.provisioned_at else None,
        "expires_at": p.expires_at.isoformat() if p.expires_at else None,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


def _normalize_share_code(code: str) -> str:
    return "".join(ch for ch in code.strip().upper() if ch.isalnum())


def _format_share_code(code: str) -> str:
    normalized = _normalize_share_code(code)
    if len(normalized) == SHARE_CODE_LENGTH:
        return f"{normalized[:3]}-{normalized[3:]}"
    return normalized


async def _generate_unique_share_code(db: AsyncSession) -> str:
    for _ in range(12):
        code = "".join(secrets.choice(SHARE_CODE_ALPHABET) for _ in range(SHARE_CODE_LENGTH))
        existing = (
            await db.execute(
                select(SubscriptionShareCode.id).where(SubscriptionShareCode.code == code)
            )
        ).scalar_one_or_none()
        if existing is None:
            return code
    raise HTTPException(status_code=500, detail="Could not generate a share code. Please try again.")


def _serialize_share_code(
    share_code: SubscriptionShareCode,
    *,
    active_shared_devices: int,
    max_companion_devices: int,
) -> dict:
    return {
        "success": True,
        "code": _format_share_code(share_code.code),
        "raw_code": share_code.code,
        "status": share_code.status,
        "router_id": share_code.router_id,
        "owner_customer_id": share_code.owner_customer_id,
        "expires_at": share_code.expires_at.isoformat() if share_code.expires_at else None,
        "active_shared_devices": active_shared_devices,
        "max_companion_devices": max_companion_devices,
        "available_shared_devices": max(0, max_companion_devices - active_shared_devices),
        "message": "Share code ready.",
    }


async def _load_active_share_owner_stats(
    db: AsyncSession,
    *,
    owner: Customer,
    router_id: int,
    require_sharing: bool = True,
) -> tuple[Plan, Router, int, int, int]:
    plan = owner.plan
    router_obj = owner.router
    if not plan or not router_obj:
        raise HTTPException(status_code=400, detail="Subscription is missing plan or router details")
    if owner.router_id != router_id:
        raise HTTPException(status_code=400, detail="Subscription does not belong to this router")
    if not owner.expiry or owner.expiry <= datetime.utcnow() or owner.status != CustomerStatus.ACTIVE:
        raise HTTPException(status_code=404, detail="No active hotspot subscription found for this phone on this router")
    if require_sharing and not sharing_enabled_for_customer(owner, plan):
        raise HTTPException(status_code=403, detail=SHARING_NOT_ALLOWED)

    max_shared_users = max_devices_for_customer(owner, plan)
    max_companion_devices = shared_device_limit_for_customer(owner, plan)
    active_shared_count = await active_shared_device_count(db, owner.id)
    return plan, router_obj, max_shared_users, max_companion_devices, active_shared_count


def _mark_share_code_redeemed(
    share_code: SubscriptionShareCode | None,
    *,
    shared_customer: Customer,
    pairing: DevicePairing,
) -> None:
    if not share_code:
        return
    now = datetime.utcnow()
    share_code.status = SHARE_CODE_REDEEMED
    share_code.redeemed_customer_id = shared_customer.id
    share_code.redeemed_pairing_id = pairing.id
    share_code.redeemed_at = now
    share_code.updated_at = now


async def device_is_attached(
    db: AsyncSession,
    *,
    owner_id: int,
    router_id: int,
    normalized_mac: str,
) -> bool:
    """True when this MAC already holds a slot on the owner's plan."""
    pairing_id = (
        await db.execute(
            select(DevicePairing.id).where(
                DevicePairing.device_mac == normalized_mac,
                DevicePairing.router_id == router_id,
                DevicePairing.subscription_owner_customer_id == owner_id,
                DevicePairing.is_subscription_share == True,  # noqa: E712
                DevicePairing.is_active == True,  # noqa: E712
            )
        )
    ).scalar_one_or_none()
    return pairing_id is not None


def _existing_pairing_blocks_share(pairing: DevicePairing | None, owner: Customer) -> bool:
    if not pairing or not pairing.is_active:
        return False
    if pairing.subscription_owner_customer_id == owner.id:
        return False

    now = datetime.utcnow()
    paired_customer = getattr(pairing, "customer", None)
    if (
        paired_customer
        and (
            paired_customer.status != CustomerStatus.ACTIVE
            or not paired_customer.expiry
            or paired_customer.expiry <= now
        )
    ):
        return False

    if pairing.is_subscription_share:
        share_owner = getattr(pairing, "subscription_owner_customer", None)
        if pairing.subscription_owner_customer_id is None:
            return False
        if (
            share_owner
            and (
                share_owner.status != CustomerStatus.ACTIVE
                or not share_owner.expiry
                or share_owner.expiry <= now
            )
        ):
            return False

    return True


async def _open_shared_device_usage_period(
    db: AsyncSession,
    *,
    shared_customer: Customer,
    plan: Plan,
) -> None:
    from app.services.usage_tracking import open_new_period

    await open_new_period(db, shared_customer, plan=plan, now=datetime.utcnow())


def _remove_shared_device_from_direct_router_sync(router_info: dict, mac_address: str) -> dict:
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5,
    )
    if not api.connect():
        return {
            "success": False,
            "error": api.last_connect_error or "Failed to connect to router",
        }

    try:
        result = api.remove_bypassed_user(mac_address)
        if result.get("error"):
            return {"success": False, "error": result["error"], "details": result}
        return {"success": True, "details": result.get("details", result)}
    finally:
        api.disconnect()


async def _delete_radius_shared_device_entries(db: AsyncSession, mac_address: str) -> dict:
    username = normalize_mac_address(mac_address).replace(":", "").upper()
    check_result = await db.execute(
        text("DELETE FROM radius_check WHERE username = :username"),
        {"username": username},
    )
    await db.execute(
        text("DELETE FROM radius_reply WHERE username = :username"),
        {"username": username},
    )
    await db.execute(
        text("DELETE FROM radius_usergroup WHERE username = :username"),
        {"username": username},
    )
    return {
        "success": True,
        "username": username,
        "deleted_from_radius": check_result.rowcount > 0,
    }


async def _get_or_create_shared_customer(
    db: AsyncSession,
    *,
    normalized_mac: str,
    owner: Customer,
    plan: Plan,
    router_id: int,
    phone: str,
    name: Optional[str],
) -> Customer:
    result = await db.execute(
        select(Customer)
        .options(selectinload(Customer.plan), selectinload(Customer.router))
        .where(Customer.mac_address == normalized_mac, Customer.user_id == owner.user_id)
    )
    customer = result.scalar_one_or_none()

    if customer and customer.id == owner.id:
        raise HTTPException(status_code=400, detail="This device already owns the subscription")

    if customer and customer.subscription_owner_id is None:
        if customer.status == CustomerStatus.ACTIVE and customer.expiry and customer.expiry > datetime.utcnow():
            raise HTTPException(
                status_code=409,
                detail="This device already has its own active subscription",
            )

    customer_name = name or f"Shared Device {normalized_mac[-8:]}"
    if customer:
        # An expired owner coming back as someone else's shared device must not
        # stay the owner of its own devices: a chain of owners is never renewed
        # (owner -> shared -> shared) and those rows drift apart.
        children = (
            await db.execute(
                select(DevicePairing)
                .options(selectinload(DevicePairing.customer))
                .where(
                    DevicePairing.subscription_owner_customer_id == customer.id,
                    DevicePairing.is_subscription_share == True,  # noqa: E712
                    DevicePairing.is_active == True,  # noqa: E712
                )
            )
        ).scalars().all()
        for child in children:
            child.is_active = False
            if child.customer is not None:
                child.customer.subscription_owner_id = None
        customer.name = name or customer.name or customer_name
        customer.phone = phone
        customer.status = CustomerStatus.ACTIVE
        customer.expiry = owner.expiry
        customer.plan_id = plan.id
        customer.user_id = owner.user_id
        customer.router_id = router_id
        customer.subscription_owner_id = owner.id
        await db.flush()
        return customer

    customer = Customer(
        name=customer_name,
        phone=phone,
        mac_address=normalized_mac,
        status=CustomerStatus.ACTIVE,
        expiry=owner.expiry,
        plan_id=plan.id,
        user_id=owner.user_id,
        router_id=router_id,
        subscription_owner_id=owner.id,
    )
    db.add(customer)
    await db.flush()
    return customer


async def _share_subscription_for_owner(
    db: AsyncSession,
    *,
    owner: Customer,
    router_id: int,
    normalized_mac: str,
    device_type: DeviceType,
    device_name: Optional[str],
    device_owner_phone: Optional[str],
    device_owner_name: Optional[str],
    share_code: SubscriptionShareCode | None = None,
) -> dict:
    plan, router_obj, max_shared_users, max_companion_devices, _active_shared_count = (
        await _load_active_share_owner_stats(
            db, owner=owner, router_id=router_id, require_sharing=False,
        )
    )

    # Serialize concurrent adds for the same subscription so two devices
    # redeeming at once cannot both pass the device-limit count below.
    await db.execute(
        select(Customer.id).where(Customer.id == owner.id).with_for_update()
    )

    existing_pairing = (
        await db.execute(
            select(DevicePairing)
            .options(
                selectinload(DevicePairing.customer),
                selectinload(DevicePairing.subscription_owner_customer),
            )
            .where(
                DevicePairing.device_mac == normalized_mac,
                DevicePairing.router_id == router_id,
            )
        )
    ).scalar_one_or_none()

    if _existing_pairing_blocks_share(existing_pairing, owner):
        raise HTTPException(status_code=409, detail="This device is already paired on this hotspot")

    existing_pairing_id = (
        existing_pairing.id
        if existing_pairing and existing_pairing.subscription_owner_customer_id == owner.id
        else None
    )
    same_owner_active_pairing = bool(
        existing_pairing
        and existing_pairing.is_active
        and existing_pairing.subscription_owner_customer_id == owner.id
    )
    active_shared_count = await active_shared_device_count(
        db,
        owner.id,
        exclude_pairing_id=existing_pairing_id,
    )
    # A device already on this plan holds its slot, so it comes back even when the
    # limit has since dropped below the devices attached (a swapped or lowered
    # plan). It also keeps what it was paired as, instead of the request's default.
    if same_owner_active_pairing:
        if device_type == DeviceType.OTHER:
            device_type = existing_pairing.device_type
    else:
        if not sharing_enabled_for_customer(owner, plan):
            raise HTTPException(status_code=403, detail=SHARING_NOT_ALLOWED)
        if active_shared_count >= max_companion_devices:
            raise DeviceLimitReached(max_shared_users)

    shared_phone = (device_owner_phone or owner.phone or "").strip()
    shared_customer = await _get_or_create_shared_customer(
        db,
        normalized_mac=normalized_mac,
        owner=owner,
        plan=plan,
        router_id=router_id,
        phone=shared_phone,
        name=device_owner_name or device_name,
    )

    pairing = await _create_or_update_pairing(
        db,
        shared_customer.id,
        normalized_mac,
        router_id,
        plan.id,
        device_name,
        device_type,
        expires_at=owner.expiry,
        subscription_owner_customer_id=owner.id,
        is_subscription_share=True,
    )

    auth_method = getattr(router_obj, "auth_method", None)
    auth_value = auth_method.value if hasattr(auth_method, "value") else auth_method
    use_radius = auth_value == RouterAuthMethod.RADIUS.value

    if use_radius:
        from app.services.radius_provisioning import RadiusProvisioning

        provisioning = RadiusProvisioning(db)
        radius_result = await provisioning.provision_hotspot_user(
            customer_id=shared_customer.id,
            mac_address=normalized_mac,
            phone=shared_phone,
            plan_speed=plan.speed,
            plan_duration_value=plan.duration_value,
            plan_duration_unit=plan.duration_unit.value,
            router_id=router_obj.id,
            existing_expiry=shared_customer.expiry,
            fixed_expiry=owner.expiry,
        )
        if not radius_result.get("success"):
            raise HTTPException(
                status_code=502,
                detail=radius_result.get("error", "RADIUS provisioning failed"),
            )

        shared_customer.expiry = datetime.fromisoformat(radius_result["expiry"])
        pairing.provisioned_at = datetime.utcnow()
        pairing.expires_at = shared_customer.expiry
        if not same_owner_active_pairing:
            await _open_shared_device_usage_period(db, shared_customer=shared_customer, plan=plan)
        _mark_share_code_redeemed(share_code, shared_customer=shared_customer, pairing=pairing)
        await db.commit()
        return {
            "success": True,
            "customer_id": shared_customer.id,
            "owner_customer_id": owner.id,
            "pairing_id": pairing.id,
            "device_mac": normalized_mac,
            "device_type": device_type.value,
            "auth_method": "RADIUS",
            "radius_username": radius_result.get("username"),
            "radius_password": radius_result.get("password"),
            "expiry": shared_customer.expiry.isoformat() if shared_customer.expiry else None,
            "max_shared_users": max_shared_users,
            "active_shared_devices": active_shared_count + 1,
            "delivery": None,
            "message": "Device added to shared subscription via RADIUS.",
        }

    hotspot_payload = build_hotspot_payload(
        shared_customer,
        plan,
        router_obj,
        comment=(
            f"Shared subscription: owner {owner.id} | "
            f"Device: {device_name or device_type.value} | MAC: {normalized_mac}"
        ),
    )
    attempt = await schedule_shared_device_delivery(
        db,
        shared_customer=shared_customer,
        owner_customer=owner,
        pairing=pairing,
        router=router_obj,
    )
    pairing.provisioned_at = datetime.utcnow()
    if not same_owner_active_pairing:
        await _open_shared_device_usage_period(db, shared_customer=shared_customer, plan=plan)
    _mark_share_code_redeemed(share_code, shared_customer=shared_customer, pairing=pairing)
    await db.commit()

    await log_provisioning_event(
        customer_id=shared_customer.id,
        router_id=router_obj.id,
        mac_address=normalized_mac,
        action="subscription_share",
        status="scheduled",
        details=f"Shared subscription device #{pairing.id} under customer {owner.id}",
        attempt_id=attempt.id,
    )

    asyncio.create_task(
        provision_hotspot_customer(
            shared_customer.id,
            router_obj.id,
            hotspot_payload,
            "subscription_share",
            attempt.id,
        )
    )

    return {
        "success": True,
        "customer_id": shared_customer.id,
        "owner_customer_id": owner.id,
        "pairing_id": pairing.id,
        "device_mac": normalized_mac,
        "device_type": device_type.value,
        "attempt_id": attempt.id,
        "auth_method": "DIRECT_API",
        "expiry": shared_customer.expiry.isoformat() if shared_customer.expiry else None,
        "max_shared_users": max_shared_users,
        "active_shared_devices": active_shared_count + 1,
        "delivery": serialize_delivery_attempt(attempt),
        "message": "Device added to shared subscription. Provisioning started.",
    }


# ---------------------------------------------------------------------------
# Access codes: one code per purchase, valid on every device up to the limit
# ---------------------------------------------------------------------------

ACCESS_CODE_FRESH_VOUCHER = "fresh_voucher"
ACCESS_CODE_VOUCHER = "voucher"
ACCESS_CODE_ACCESS = "access_code"
ACCESS_CODE_ONE_TIME_SHARE = "one_time_share_code"
ACCESS_CODE_MPESA_RECEIPT = "mpesa_receipt"


class ResolvedAccessCode:
    def __init__(
        self,
        kind: str,
        *,
        owner_customer_id: Optional[int] = None,
        voucher: Optional[Voucher] = None,
        share_code: Optional[SubscriptionShareCode] = None,
        error: Optional[str] = None,
    ):
        self.kind = kind
        self.owner_customer_id = owner_customer_id
        self.voucher = voucher
        self.share_code = share_code
        self.error = error


async def resolve_access_code(
    db: AsyncSession,
    *,
    code: str,
    router_id: int,
) -> Optional[ResolvedAccessCode]:
    """Work out what a code typed on the portal refers to.

    Accepts a voucher (unused or already redeemed), a multi-use access code, a
    legacy one-time share code, or the M-Pesa receipt of the payment. Returns
    ``None`` when the code matches nothing, so the caller can count the miss.
    """
    from app.services.voucher_service import voucher_lookup_candidates

    normalized = _normalize_share_code(code or "")
    if len(normalized) < 4:
        return None

    if len(normalized) == SHARE_CODE_LENGTH:
        share_code = (
            await db.execute(
                select(SubscriptionShareCode).where(
                    SubscriptionShareCode.code == normalized,
                    SubscriptionShareCode.router_id == router_id,
                    SubscriptionShareCode.status.in_([SHARE_CODE_ACCESS, SHARE_CODE_ACTIVE]),
                )
            )
        ).scalar_one_or_none()
        if share_code:
            kind = (
                ACCESS_CODE_ACCESS
                if share_code.status == SHARE_CODE_ACCESS
                else ACCESS_CODE_ONE_TIME_SHARE
            )
            return ResolvedAccessCode(
                kind,
                owner_customer_id=share_code.owner_customer_id,
                share_code=share_code,
            )

    voucher = (
        await db.execute(
            select(Voucher).where(Voucher.code.in_(voucher_lookup_candidates(code)))
        )
    ).scalar_one_or_none()
    if voucher:
        if voucher.router_id and voucher.router_id != router_id:
            return ResolvedAccessCode(
                ACCESS_CODE_VOUCHER,
                voucher=voucher,
                error="This voucher is not valid for this hotspot",
            )
        if voucher.status == VoucherStatus.AVAILABLE:
            return ResolvedAccessCode(ACCESS_CODE_FRESH_VOUCHER, voucher=voucher)
        if voucher.status == VoucherStatus.REDEEMED and voucher.redeemed_by:
            return ResolvedAccessCode(
                ACCESS_CODE_VOUCHER,
                owner_customer_id=voucher.redeemed_by,
                voucher=voucher,
            )
        status_messages = {
            VoucherStatus.DISABLED: "Voucher has been disabled",
            VoucherStatus.EXPIRED: "Voucher has expired",
        }
        return ResolvedAccessCode(
            ACCESS_CODE_VOUCHER,
            voucher=voucher,
            error=status_messages.get(voucher.status, "Voucher is not available"),
        )

    receipt_customer_id = (
        await db.execute(
            select(MpesaTransaction.customer_id)
            .where(
                MpesaTransaction.mpesa_receipt_number == normalized,
                MpesaTransaction.status == MpesaTransactionStatus.completed,
                MpesaTransaction.customer_id.isnot(None),
            )
            .order_by(MpesaTransaction.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if receipt_customer_id:
        return ResolvedAccessCode(
            ACCESS_CODE_MPESA_RECEIPT,
            owner_customer_id=receipt_customer_id,
        )

    return None


async def load_access_code_owner(
    db: AsyncSession,
    *,
    owner_customer_id: int,
    router_id: int,
) -> Customer:
    """Load the paying customer behind a code, or raise if the plan is unusable."""
    owner = (
        await db.execute(
            select(Customer)
            .options(selectinload(Customer.plan), selectinload(Customer.router))
            .where(Customer.id == owner_customer_id)
        )
    ).scalar_one_or_none()
    if not owner or owner.router_id != router_id:
        raise HTTPException(status_code=400, detail="This code was used on a different network")
    if owner.subscription_owner_id is not None:
        raise HTTPException(status_code=400, detail="This code is no longer valid")
    if (
        owner.status != CustomerStatus.ACTIVE
        or not owner.expiry
        or owner.expiry <= datetime.utcnow()
    ):
        raise HTTPException(
            status_code=410,
            detail="The plan for this code has expired. Please buy a new plan.",
        )
    if not owner.plan or owner.plan.connection_type != ConnectionType.HOTSPOT:
        raise HTTPException(status_code=400, detail="This code is not for a WiFi hotspot plan")
    return owner


async def get_or_create_access_code(db: AsyncSession, owner: Customer) -> SubscriptionShareCode:
    """Return the owner's multi-use access code, creating it on first use.

    The code's ``expires_at`` follows the owner's expiry so admin views stay
    truthful; validity itself is always checked against the live owner row.
    """
    existing = (
        await db.execute(
            select(SubscriptionShareCode)
            .where(
                SubscriptionShareCode.owner_customer_id == owner.id,
                SubscriptionShareCode.router_id == owner.router_id,
                SubscriptionShareCode.status == SHARE_CODE_ACCESS,
            )
            .order_by(SubscriptionShareCode.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    now = datetime.utcnow()
    if existing:
        if owner.expiry and existing.expires_at != owner.expiry:
            existing.expires_at = owner.expiry
            existing.updated_at = now
        return existing

    access_code = SubscriptionShareCode(
        code=await _generate_unique_share_code(db),
        router_id=owner.router_id,
        owner_customer_id=owner.id,
        status=SHARE_CODE_ACCESS,
        expires_at=owner.expiry or now,
        created_at=now,
        updated_at=now,
    )
    db.add(access_code)
    await db.flush()
    return access_code


async def shareable_code_for_owner(
    db: AsyncSession,
    *,
    owner: Customer,
    resolved: ResolvedAccessCode,
) -> str:
    """The code the owner should hand to their other devices.

    Voucher customers keep sharing their voucher. Everyone else gets the
    generated access code — an M-Pesa receipt is payment data and should not
    be passed around.
    """
    if resolved.kind == ACCESS_CODE_VOUCHER and resolved.voucher:
        return resolved.voucher.code
    access_code = await get_or_create_access_code(db, owner)
    return _format_share_code(access_code.code)


async def list_subscription_devices(
    db: AsyncSession,
    *,
    owner: Customer,
    current_mac: Optional[str] = None,
) -> list[dict]:
    """The owner's main device followed by its active shared devices."""
    current = normalize_mac_address(current_mac) if current_mac else None
    devices: list[dict] = []
    if owner.mac_address:
        owner_mac = normalize_mac_address(owner.mac_address)
        devices.append(
            {
                "pairing_id": None,
                "is_main_device": True,
                "device_mac": owner_mac,
                "device_name": "Main device",
                "device_type": "other",
                "is_this_device": owner_mac == current,
                "added_at": None,
            }
        )

    pairings = (
        await db.execute(
            select(DevicePairing)
            .where(
                DevicePairing.subscription_owner_customer_id == owner.id,
                DevicePairing.router_id == owner.router_id,
                DevicePairing.is_subscription_share == True,  # noqa: E712
                DevicePairing.is_active == True,  # noqa: E712
            )
            .order_by(DevicePairing.created_at.asc(), DevicePairing.id.asc())
        )
    ).scalars().all()
    for pairing in pairings:
        pairing_mac = normalize_mac_address(pairing.device_mac)
        devices.append(
            {
                "pairing_id": pairing.id,
                "is_main_device": False,
                "device_mac": pairing_mac,
                "device_name": pairing.device_name,
                "device_type": _device_type_value(pairing.device_type),
                "is_this_device": pairing_mac == current,
                "added_at": pairing.created_at.isoformat() if pairing.created_at else None,
            }
        )
    return devices


def _router_cleanup_info(router_obj: Router) -> tuple[Optional[str], Optional[dict]]:
    auth_method = getattr(router_obj, "auth_method", None)
    auth_value = auth_method.value if hasattr(auth_method, "value") else auth_method
    if auth_value == RouterAuthMethod.RADIUS.value:
        return auth_value, None
    return auth_value, {
        "ip": router_obj.ip_address,
        "username": router_obj.username,
        "password": router_obj.password,
        "port": router_obj.port,
        "name": router_obj.name,
    }


async def disconnect_shared_pairing(
    db: AsyncSession,
    *,
    owner: Customer,
    router_id: int,
    pairing_id: int,
) -> dict:
    """Free one shared-device slot and remove that device from the router."""
    owner_id = owner.id
    pairing = (
        await db.execute(
            select(DevicePairing)
            .options(selectinload(DevicePairing.customer), selectinload(DevicePairing.router))
            .where(
                DevicePairing.id == pairing_id,
                DevicePairing.router_id == router_id,
                DevicePairing.subscription_owner_customer_id == owner_id,
                DevicePairing.is_subscription_share == True,  # noqa: E712
                DevicePairing.is_active == True,  # noqa: E712
            )
        )
    ).scalar_one_or_none()
    if not pairing:
        raise HTTPException(status_code=404, detail="Shared device not found for this subscription")
    if not pairing.customer or not pairing.router:
        raise HTTPException(status_code=400, detail="Shared device is missing customer or router details")

    normalized_mac = _validate_device_mac(pairing.device_mac)
    if not normalized_mac:
        raise HTTPException(status_code=400, detail="Shared device has an invalid MAC address")

    now = datetime.utcnow()
    shared_customer = pairing.customer
    shared_customer_id = shared_customer.id
    pairing.is_active = False
    pairing.expires_at = now
    shared_customer.expiry = now
    shared_customer.subscription_owner_id = None
    auth_value, router_info = _router_cleanup_info(pairing.router)
    await db.commit()

    cleanup_result: dict = {"success": True, "skipped": True}
    if auth_value == RouterAuthMethod.RADIUS.value:
        cleanup_result = await _delete_radius_shared_device_entries(db, normalized_mac)
    elif router_info:
        cleanup_result = await asyncio.to_thread(
            _remove_shared_device_from_direct_router_sync,
            router_info,
            normalized_mac,
        )

    cleanup_success = bool(cleanup_result.get("success"))
    shared_customer = await db.get(Customer, shared_customer_id)
    if shared_customer and cleanup_success:
        shared_customer.status = CustomerStatus.INACTIVE
        shared_customer.expiry = datetime.utcnow()

    remaining_shared_devices = await active_shared_device_count(db, owner_id)
    await db.commit()

    return {
        "success": True,
        "pairing_id": pairing_id,
        "customer_id": shared_customer_id,
        "device_mac": normalized_mac,
        "router_id": router_id,
        "owner_customer_id": owner_id,
        "active_shared_devices": remaining_shared_devices,
        "cleanup_status": "removed" if cleanup_success else "pending",
        "cleanup": cleanup_result,
        "message": (
            "Shared device disconnected."
            if cleanup_success
            else "Shared device slot freed. Router cleanup is still pending."
        ),
    }


async def release_main_device(db: AsyncSession, *, owner: Customer) -> dict:
    """Detach the owner's current device so the plan can move to another one.

    Used when the owner's phone changed MAC (or they replaced it) and every
    slot is taken. The next device that enters the code becomes the main device.
    """
    if not owner.mac_address:
        return {"success": True, "cleanup_status": "skipped", "message": "No main device to remove."}

    auth_value, router_info = _router_cleanup_info(owner.router)
    if auth_value == RouterAuthMethod.RADIUS.value:
        raise HTTPException(
            status_code=400,
            detail="The main device cannot be replaced on this network. Please contact your provider.",
        )

    old_mac = normalize_mac_address(owner.mac_address)
    owner_id = owner.id
    owner.mac_address = None
    await db.commit()

    cleanup_result: dict = {"success": True, "skipped": True}
    if router_info:
        cleanup_result = await asyncio.to_thread(
            _remove_shared_device_from_direct_router_sync,
            router_info,
            old_mac,
        )
    cleanup_success = bool(cleanup_result.get("success"))
    logger.info(
        "[ACCESS-CODE] Released main device %s from customer %s (cleanup=%s)",
        old_mac,
        owner_id,
        cleanup_success,
    )
    return {
        "success": True,
        "owner_customer_id": owner_id,
        "device_mac": old_mac,
        "cleanup_status": "removed" if cleanup_success else "pending",
        "cleanup": cleanup_result,
        "message": "Main device removed. Enter your code on the new device to connect it.",
    }


async def _owner_from_access_code_or_401(
    db: AsyncSession,
    *,
    access_code: Optional[str],
    router_id: int,
    device_key: Optional[str],
) -> tuple[Customer, ResolvedAccessCode]:
    """Authorize a subscription-management request by its access code."""
    from app.services.code_attempt_limiter import check_code_attempts, record_code_failure

    if not access_code or not access_code.strip():
        raise HTTPException(
            status_code=401,
            detail="Enter the access code or voucher for this plan to manage its devices.",
        )
    check_code_attempts(router_id, device_key)
    resolved = await resolve_access_code(db, code=access_code, router_id=router_id)
    if (
        not resolved
        or resolved.error
        or resolved.kind in (ACCESS_CODE_FRESH_VOUCHER, ACCESS_CODE_ONE_TIME_SHARE)
        or not resolved.owner_customer_id
    ):
        record_code_failure(router_id, device_key)
        raise HTTPException(status_code=401, detail="That code is not valid for an active plan on this network.")
    owner = await load_access_code_owner(
        db,
        owner_customer_id=resolved.owner_customer_id,
        router_id=router_id,
    )
    return owner, resolved


PAID_PLAN_ONE_DEVICE = (
    "Your plan covers 1 device. Choose a plan below to pay for this device."
)


async def _pair_device_onto_paid_plan(
    db: AsyncSession,
    *,
    code: str,
    router_id: int,
    normalized_mac: str,
    device_type: DeviceType,
    device_name: Optional[str],
) -> Optional[dict]:
    """Put a browserless device on a plan the customer already paid for.

    Returns ``None`` when ``code`` is not the code of an existing purchase
    (an unused voucher, a one-time share code, or nothing at all), so the
    caller carries on with its normal voucher redemption.
    """
    resolved = await resolve_access_code(db, code=code, router_id=router_id)
    if (
        not resolved
        or resolved.error
        or not resolved.owner_customer_id
        or resolved.kind in (ACCESS_CODE_FRESH_VOUCHER, ACCESS_CODE_ONE_TIME_SHARE)
    ):
        return None
    owner = await load_access_code_owner(
        db, owner_customer_id=resolved.owner_customer_id, router_id=router_id,
    )
    if normalize_mac_address(owner.mac_address or "") == normalized_mac:
        raise HTTPException(status_code=400, detail="This device already has this plan")
    try:
        result = await _share_subscription_for_owner(
            db,
            owner=owner,
            router_id=router_id,
            normalized_mac=normalized_mac,
            device_type=device_type,
            device_name=device_name,
            device_owner_phone=None,
            device_owner_name=None,
        )
    except HTTPException as exc:
        await db.rollback()
        if exc.detail == SHARING_NOT_ALLOWED:
            raise HTTPException(status_code=403, detail=PAID_PLAN_ONE_DEVICE)
        raise
    result.setdefault("plan_name", owner.plan.name if owner.plan else None)
    result["shared_from_paid_plan"] = True
    return result


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/api/public/device/share-subscription")
async def share_subscription_with_device(
    request: ShareSubscriptionRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Add a companion device (e.g. a TV typed in by MAC) under a paid hotspot plan.

    The plan's ``max_shared_users`` is the total-device allowance, including
    the owner's paid device. A value of 1 keeps sharing disabled; values above
    1 allow ``max_shared_users - 1`` shared devices. The caller must prove they
    hold the plan with its access code or voucher; a phone number alone is
    not enough.
    """
    try:
        normalized_mac = _validate_device_mac(request.device_mac)
        if not normalized_mac:
            raise HTTPException(status_code=400, detail="Invalid MAC address format. Expected format: AA:BB:CC:DD:EE:FF")

        device_type = _parse_device_type(request.device_type)
        owner, _resolved = await _owner_from_access_code_or_401(
            db,
            access_code=request.access_code,
            router_id=request.router_id,
            device_key=request.owner_mac or normalized_mac,
        )
        return await _share_subscription_for_owner(
            db,
            owner=owner,
            router_id=request.router_id,
            normalized_mac=normalized_mac,
            device_type=device_type,
            device_name=request.device_name,
            device_owner_phone=request.device_owner_phone,
            device_owner_name=request.device_owner_name,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error sharing subscription with device")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Subscription sharing failed: {str(e)}")


@router.post("/api/public/device/share-subscription/code")
async def create_share_subscription_code(
    request: ShareSubscriptionCodeCreateRequest,
    db: AsyncSession = Depends(get_db),
):
    """Return the code the paying customer should enter on their other devices."""
    try:
        owner, resolved = await _owner_from_access_code_or_401(
            db,
            access_code=request.access_code,
            router_id=request.router_id,
            device_key=request.owner_mac,
        )
        _plan, _router_obj, _max_shared_users, max_companion_devices, active_shared_count = (
            await _load_active_share_owner_stats(db, owner=owner, router_id=request.router_id)
        )
        code = await shareable_code_for_owner(db, owner=owner, resolved=resolved)
        await db.commit()
        return {
            "success": True,
            "code": code,
            "raw_code": _normalize_share_code(code),
            "status": SHARE_CODE_ACCESS,
            "router_id": request.router_id,
            "owner_customer_id": owner.id,
            "expires_at": owner.expiry.isoformat() if owner.expiry else None,
            "active_shared_devices": active_shared_count,
            "max_companion_devices": max_companion_devices,
            "available_shared_devices": max(0, max_companion_devices - active_shared_count),
            "message": "Enter this code on your other devices.",
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error creating subscription share code")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Share code creation failed: {str(e)}")


@router.post("/api/public/device/share-subscription/code/redeem")
async def redeem_share_subscription_code(
    request: ShareSubscriptionCodeRedeemRequest,
    db: AsyncSession = Depends(get_db),
):
    """Redeem a share code from the device that should get access.

    Kept for portals that predate ``/api/public/access-code/redeem``. Legacy
    one-time codes are marked used; multi-use access codes are not.
    """
    from app.services.code_attempt_limiter import check_code_attempts, record_code_failure

    try:
        normalized_mac = _validate_device_mac(request.device_mac)
        if not normalized_mac:
            raise HTTPException(status_code=400, detail="Invalid MAC address format. Expected format: AA:BB:CC:DD:EE:FF")

        normalized_code = _normalize_share_code(request.code)
        if len(normalized_code) < 4:
            raise HTTPException(status_code=400, detail="Share code is required")

        check_code_attempts(request.router_id, normalized_mac)
        share_code = (
            await db.execute(
                select(SubscriptionShareCode)
                .options(
                    selectinload(SubscriptionShareCode.owner_customer).selectinload(Customer.plan),
                    selectinload(SubscriptionShareCode.owner_customer).selectinload(Customer.router),
                )
                .where(
                    SubscriptionShareCode.code == normalized_code,
                    SubscriptionShareCode.router_id == request.router_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if not share_code:
            record_code_failure(request.router_id, normalized_mac)
            raise HTTPException(status_code=404, detail="Share code not found")

        now = datetime.utcnow()
        is_access_code = share_code.status == SHARE_CODE_ACCESS
        if share_code.status == SHARE_CODE_REDEEMED:
            raise HTTPException(status_code=409, detail="This share code has already been used")
        if share_code.status not in (SHARE_CODE_ACTIVE, SHARE_CODE_ACCESS):
            raise HTTPException(status_code=400, detail="This share code is no longer active")
        if not is_access_code and share_code.expires_at <= now:
            share_code.status = SHARE_CODE_EXPIRED
            share_code.updated_at = now
            await db.commit()
            raise HTTPException(status_code=400, detail="This share code has expired")

        owner = share_code.owner_customer
        if not owner or owner.subscription_owner_id is not None:
            share_code.status = SHARE_CODE_EXPIRED
            share_code.updated_at = now
            await db.commit()
            raise HTTPException(status_code=400, detail="This share code is no longer valid")

        device_type = _parse_device_type(request.device_type)
        return await _share_subscription_for_owner(
            db,
            owner=owner,
            router_id=request.router_id,
            normalized_mac=normalized_mac,
            device_type=device_type,
            device_name=request.device_name,
            device_owner_phone=request.device_owner_phone,
            device_owner_name=request.device_owner_name,
            share_code=None if is_access_code else share_code,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error redeeming subscription share code")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Share code redemption failed: {str(e)}")


@router.get("/api/public/device/share-subscription/status/{router_id}/{phone}")
async def get_share_subscription_owner_status(
    router_id: int,
    phone: str,
    db: AsyncSession = Depends(get_db),
):
    """Whether a phone has a shareable plan here.

    Deliberately reveals no devices, MACs or codes: a phone number is not proof
    of ownership. The device list lives behind ``/api/public/access-code/devices``.
    """
    try:
        router_obj = (await db.execute(select(Router).where(Router.id == router_id))).scalar_one_or_none()
        if not router_obj:
            raise HTTPException(status_code=404, detail="Router not found")

        phone_variants = _build_phone_variants(phone.strip())
        now = datetime.utcnow()
        owners = list(
            (
                await db.execute(
                    select(Customer)
                    .options(selectinload(Customer.plan))
                    .where(
                        Customer.router_id == router_id,
                        Customer.phone.in_(phone_variants),
                        Customer.subscription_owner_id.is_(None),
                        Customer.status == CustomerStatus.ACTIVE,
                        Customer.expiry.isnot(None),
                        Customer.expiry > now,
                    )
                    .order_by(Customer.expiry.desc(), Customer.id.desc())
                )
            ).scalars().all()
        )
        hotspot_owners = [
            owner for owner in owners
            if owner.plan and owner.plan.connection_type == ConnectionType.HOTSPOT
        ]
        shareable_owners = [
            owner for owner in hotspot_owners
            if sharing_enabled_for_customer(owner, owner.plan)
        ]
        owner = shareable_owners[0] if shareable_owners else (hotspot_owners[0] if hotspot_owners else None)

        if not owner:
            return {
                "router_id": router_id,
                "has_active_subscription": False,
                "sharing_enabled": False,
                "message": "No active hotspot subscription found for this phone on this router.",
            }

        plan = owner.plan
        sharing_enabled = sharing_enabled_for_customer(owner, plan)
        return {
            "router_id": router_id,
            "has_active_subscription": True,
            "sharing_enabled": sharing_enabled,
            "max_shared_users": max_devices_for_customer(owner, plan),
            "requires_access_code": True,
            "message": (
                "Enter your access code or voucher to manage devices on this plan."
                if sharing_enabled
                else "This subscription plan does not allow sharing."
            ),
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error getting share subscription owner status")
        raise HTTPException(status_code=500, detail=f"Failed to get sharing status: {str(e)}")


@router.post("/api/public/device/share-subscription/disconnect")
async def disconnect_shared_subscription_device(
    request: ShareSubscriptionDisconnectRequest,
    db: AsyncSession = Depends(get_db),
):
    """Disconnect an active shared device and free one subscription slot."""
    try:
        owner, _resolved = await _owner_from_access_code_or_401(
            db,
            access_code=request.access_code,
            router_id=request.router_id,
            device_key=None,
        )
        return await disconnect_shared_pairing(
            db,
            owner=owner,
            router_id=request.router_id,
            pairing_id=request.pairing_id,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error disconnecting shared subscription device")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to disconnect shared device: {str(e)}")


@router.post("/api/public/device/pair-and-pay")
async def pair_device_and_pay(
    request: DevicePairAndPayRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Pair a companion device (TV, console, etc.) and initiate payment.
    The device gets its own plan and Customer record. Works with both
    mobile_money (M-Pesa STK push) and cash payment methods.
    """
    try:
        normalized_mac = _validate_device_mac(request.device_mac)
        if not normalized_mac:
            raise HTTPException(status_code=400, detail="Invalid MAC address format. Expected format: AA:BB:CC:DD:EE:FF")

        if not request.owner_phone or len(request.owner_phone.strip()) < 10:
            raise HTTPException(status_code=400, detail="Invalid phone number format")

        try:
            payment_method_enum = PaymentMethod(request.payment_method.lower())
        except ValueError:
            valid = [m.value for m in PaymentMethod]
            raise HTTPException(status_code=400, detail=f"Invalid payment method. Must be one of: {', '.join(valid)}")

        device_type = _parse_device_type(request.device_type)
        router_obj, plan, user_id = await _validate_router_and_plan(db, request.router_id, request.plan_id)

        customer = await _get_or_create_device_customer(
            db, normalized_mac, user_id, request.router_id,
            request.plan_id, request.owner_phone, request.owner_name,
        )

        pairing = await _create_or_update_pairing(
            db, customer.id, normalized_mac, request.router_id,
            request.plan_id, request.device_name, device_type,
        )

        if payment_method_enum == PaymentMethod.MOBILE_MONEY:
            from app.services.mpesa import initiate_stk_push
            from app.services.payment_gateway import resolve_collection_payment_method, initiate_customer_payment
            from app.services.checkin_delivery import note_payment_initiated

            # Check-in delivery pilot: payment about to start on this router.
            # In-memory and exception-proof.
            note_payment_initiated(request.router_id)

            reference = f"DEVICE-{customer.id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"

            owner_info = (await db.execute(
                select(User.mpesa_shortcode, User.business_name, User.organization_name)
                .where(User.id == user_id)
            )).one_or_none()
            owner_shortcode = owner_info.mpesa_shortcode if owner_info else None
            account_reference = (owner_info.business_name or owner_info.organization_name) if owner_info else None

            router_pm = await resolve_collection_payment_method(db, request.router_id)

            if router_pm:
                gw_result = await initiate_customer_payment(
                    db=db,
                    payment_method=router_pm,
                    customer=customer,
                    router=router_obj,
                    phone=request.owner_phone,
                    amount=float(plan.price),
                    reference=reference,
                    plan_name=plan.name,
                    account_reference=account_reference,
                )
                customer.status = CustomerStatus.PENDING
                await db.commit()
                await db.refresh(customer)
            else:
                stk_response = await initiate_stk_push(
                    phone_number=request.owner_phone,
                    amount=float(plan.price),
                    reference=reference,
                    shortcode=owner_shortcode,
                    account_reference=account_reference,
                )
                mpesa_txn = MpesaTransaction(
                    checkout_request_id=stk_response.checkout_request_id,
                    merchant_request_id=stk_response.merchant_request_id,
                    phone_number=request.owner_phone,
                    amount=float(plan.price),
                    reference=reference,
                    customer_id=customer.id,
                    reseller_id=customer.user_id,
                    router_id=customer.router_id,
                    plan_id=plan.id,
                    collection_mode=CollectionMode.SYSTEM_COLLECTED,
                    status=MpesaTransactionStatus.pending,
                )
                db.add(mpesa_txn)
                customer.status = CustomerStatus.PENDING
                await db.commit()
                await db.refresh(customer)

            return {
                "success": True,
                "customer_id": customer.id,
                "pairing_id": pairing.id,
                "device_mac": normalized_mac,
                "device_name": request.device_name,
                "device_type": device_type.value,
                "status": customer.status.value,
                "message": "STK Push sent to phone. Device will be activated after payment.",
            }

        else:
            # Cash or other non-mobile-money methods: provision immediately
            days = _duration_to_days(plan.duration_value, plan.duration_unit.value)
            await record_customer_payment(
                db=db,
                customer_id=customer.id,
                reseller_id=user_id,
                amount=float(plan.price),
                payment_method=payment_method_enum,
                days_paid_for=days,
                payment_reference=request.payment_reference,
                duration_value=plan.duration_value,
                duration_unit=plan.duration_unit.value,
            )
            customer.status = CustomerStatus.ACTIVE
            await db.commit()
            await db.refresh(customer)

            # Trigger provisioning based on router auth method
            auth_method = getattr(router_obj, "auth_method", None)
            use_radius = auth_method == RouterAuthMethod.RADIUS if auth_method else False

            if use_radius:
                from app.services.radius_provisioning import RadiusProvisioning
                provisioning = RadiusProvisioning(db)
                radius_result = await provisioning.provision_hotspot_user(
                    customer_id=customer.id,
                    mac_address=normalized_mac,
                    phone=request.owner_phone,
                    plan_speed=plan.speed,
                    plan_duration_value=plan.duration_value,
                    plan_duration_unit=plan.duration_unit.value,
                    router_id=router_obj.id,
                    existing_expiry=customer.expiry,
                )
                if radius_result.get("success"):
                    customer.expiry = datetime.fromisoformat(radius_result["expiry"])
                    pairing.provisioned_at = datetime.utcnow()
                    pairing.expires_at = customer.expiry
                    await db.commit()
                    return {
                        "success": True,
                        "customer_id": customer.id,
                        "pairing_id": pairing.id,
                        "device_mac": normalized_mac,
                        "device_type": device_type.value,
                        "auth_method": "RADIUS",
                        "radius_username": radius_result.get("username"),
                        "radius_password": radius_result.get("password"),
                        "expiry": radius_result.get("expiry"),
                        "message": "Device paired and provisioned via RADIUS.",
                    }
                else:
                    return {"success": False, "error": radius_result.get("error", "RADIUS provisioning failed")}
            else:
                comment = f"TV/Device: {request.device_name or device_type.value} | MAC: {normalized_mac} | Owner: {request.owner_phone}"
                hotspot_payload = build_hotspot_payload(customer, plan, router_obj, comment=comment)
                attempt = await get_or_create_provisioning_attempt(
                    db,
                    customer_id=customer.id,
                    router_id=router_obj.id,
                    mac_address=normalized_mac,
                    source_table=ProvisioningAttemptSource.CUSTOMER_PAYMENT,
                    source_pk=customer.id,
                    external_reference=f"device-pair-{pairing.id}",
                    entrypoint=ProvisioningAttemptEntrypoint.HOTSPOT_PAYMENT,
                )
                await schedule_provisioning_attempt(db, attempt)
                pairing.provisioned_at = datetime.utcnow()
                pairing.expires_at = customer.expiry
                await db.commit()

                await log_provisioning_event(
                    customer_id=customer.id,
                    router_id=router_obj.id,
                    mac_address=normalized_mac,
                    action="device_pairing_provision",
                    status="scheduled",
                    details=f"Device pairing #{pairing.id} for {request.device_name or device_type.value}",
                    attempt_id=attempt.id,
                )

                asyncio.create_task(
                    provision_hotspot_customer(
                        customer.id, router_obj.id, hotspot_payload,
                        "device_pairing", attempt.id,
                    )
                )

                return {
                    "success": True,
                    "customer_id": customer.id,
                    "pairing_id": pairing.id,
                    "device_mac": normalized_mac,
                    "device_type": device_type.value,
                    "attempt_id": attempt.id,
                    "expiry": customer.expiry.isoformat() if customer.expiry else None,
                    "message": "Device paired and provisioning started.",
                }

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error in device pair-and-pay")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Device pairing failed: {str(e)}")


@router.post("/api/public/device/pair-voucher")
async def pair_device_with_voucher(
    request: DevicePairVoucherRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Pair a companion device using a voucher code.
    Reuses the existing voucher redemption logic with the device's MAC.
    """
    try:
        normalized_mac = _validate_device_mac(request.device_mac)
        if not normalized_mac:
            raise HTTPException(status_code=400, detail="Invalid MAC address format. Expected format: AA:BB:CC:DD:EE:FF")
        device_type = _parse_device_type(request.device_type)

        from app.services.code_attempt_limiter import check_code_attempts, record_code_failure
        from app.services.voucher_service import voucher_lookup_candidates
        candidates = voucher_lookup_candidates(request.voucher_code)
        if not candidates:
            raise HTTPException(status_code=400, detail="Voucher code is required")
        check_code_attempts(request.router_id, normalized_mac)

        # A customer who already paid on their phone types the code of that
        # purchase (access code, the voucher they used, or the M-Pesa receipt)
        # to put the TV on the same plan instead of paying again.
        shared = await _pair_device_onto_paid_plan(
            db,
            code=request.voucher_code,
            router_id=request.router_id,
            normalized_mac=normalized_mac,
            device_type=device_type,
            device_name=request.device_name,
        )
        if shared is not None:
            return shared
        result = await db.execute(
            select(Voucher).options(selectinload(Voucher.plan)).where(Voucher.code.in_(candidates))
        )
        voucher = result.scalar_one_or_none()

        if not voucher:
            record_code_failure(request.router_id, normalized_mac)
            raise HTTPException(status_code=404, detail="Voucher code not found")
        code = voucher.code
        if voucher.status != VoucherStatus.AVAILABLE:
            status_msgs = {
                VoucherStatus.REDEEMED: "Voucher has already been used",
                VoucherStatus.DISABLED: "Voucher has been disabled",
                VoucherStatus.EXPIRED: "Voucher has expired",
            }
            raise HTTPException(status_code=400, detail=status_msgs.get(voucher.status, "Voucher is not available"))
        if voucher.expires_at and voucher.expires_at <= datetime.utcnow():
            voucher.status = VoucherStatus.EXPIRED
            await db.commit()
            raise HTTPException(status_code=400, detail="Voucher has expired")
        if voucher.router_id and voucher.router_id != request.router_id:
            raise HTTPException(status_code=400, detail="This voucher is not valid for this hotspot")

        router_obj = (await db.execute(select(Router).where(Router.id == request.router_id))).scalar_one_or_none()
        if not router_obj:
            raise HTTPException(status_code=404, detail="Router not found")

        plan = voucher.plan
        if not plan:
            raise HTTPException(status_code=400, detail="Voucher plan is no longer available")

        existing_customer = (
            await db.execute(
                select(Customer)
                .options(selectinload(Customer.plan))
                .where(Customer.mac_address == normalized_mac, Customer.user_id == voucher.user_id)
            )
        ).scalar_one_or_none()
        refusal = await smaller_voucher_refusal(db, customer=existing_customer, new_plan=plan)
        if refusal:
            await db.commit()
            raise HTTPException(status_code=400, detail=refusal)
        if existing_customer:
            apply_voucher_plan_if_plan_ended(existing_customer, plan)

        customer = await _get_or_create_device_customer(
            db, normalized_mac, voucher.user_id, request.router_id,
            plan.id, "", request.device_name,
        )

        pairing = await _create_or_update_pairing(
            db, customer.id, normalized_mac, request.router_id,
            plan.id, request.device_name, device_type,
        )

        # Record payment
        days = _duration_to_days(plan.duration_value, plan.duration_unit.value)
        payment = await record_customer_payment(
            db=db,
            customer_id=customer.id,
            reseller_id=voucher.user_id,
            amount=float(plan.price),
            payment_method=PaymentMethod.CASH,
            days_paid_for=days,
            payment_reference=f"VOUCHER-{code}",
            notes=f"Device pairing voucher. Batch: {voucher.batch_id}",
            duration_value=plan.duration_value,
            duration_unit=plan.duration_unit.value,
        )
        await db.refresh(customer)

        # Mark voucher redeemed
        voucher.status = VoucherStatus.REDEEMED
        voucher.redeemed_by = customer.id
        voucher.redeemed_at = datetime.utcnow()
        await db.commit()

        # Provision
        auth_method = getattr(router_obj, "auth_method", None)
        use_radius = auth_method == RouterAuthMethod.RADIUS if auth_method else False

        if use_radius:
            from app.services.radius_provisioning import RadiusProvisioning
            provisioning = RadiusProvisioning(db)
            radius_result = await provisioning.provision_hotspot_user(
                customer_id=customer.id,
                mac_address=normalized_mac,
                phone=customer.phone,
                plan_speed=plan.speed,
                plan_duration_value=plan.duration_value,
                plan_duration_unit=plan.duration_unit.value,
                router_id=router_obj.id,
                existing_expiry=customer.expiry,
            )
            if radius_result.get("success"):
                customer.expiry = datetime.fromisoformat(radius_result["expiry"])
                pairing.provisioned_at = datetime.utcnow()
                pairing.expires_at = customer.expiry
                await db.commit()
                return {
                    "success": True,
                    "customer_id": customer.id,
                    "pairing_id": pairing.id,
                    "device_mac": normalized_mac,
                    "auth_method": "RADIUS",
                    "radius_username": radius_result.get("username"),
                    "radius_password": radius_result.get("password"),
                    "message": "Device paired with voucher via RADIUS.",
                }
            return {"success": False, "error": radius_result.get("error", "RADIUS provisioning failed")}
        else:
            comment = f"TV/Device: {request.device_name or device_type.value} | Voucher: {code} | MAC: {normalized_mac}"
            hotspot_payload = build_hotspot_payload(customer, plan, router_obj, comment=comment)
            attempt = await get_or_create_provisioning_attempt(
                db,
                customer_id=customer.id,
                router_id=router_obj.id,
                mac_address=normalized_mac,
                source_table=ProvisioningAttemptSource.CUSTOMER_PAYMENT,
                source_pk=payment.id,
                external_reference=code,
                entrypoint=ProvisioningAttemptEntrypoint.VOUCHER_DIRECT_API,
            )
            await schedule_provisioning_attempt(db, attempt)
            pairing.provisioned_at = datetime.utcnow()
            pairing.expires_at = customer.expiry
            await db.commit()

            await log_provisioning_event(
                customer_id=customer.id,
                router_id=router_obj.id,
                mac_address=normalized_mac,
                action="device_pairing_voucher",
                status="scheduled",
                details=f"Device pairing #{pairing.id} via voucher {code}",
                attempt_id=attempt.id,
            )

            asyncio.create_task(
                provision_hotspot_customer(
                    customer.id, router_obj.id, hotspot_payload,
                    "device_pairing_voucher", attempt.id,
                )
            )

            return {
                "success": True,
                "customer_id": customer.id,
                "pairing_id": pairing.id,
                "device_mac": normalized_mac,
                "device_type": device_type.value,
                "attempt_id": attempt.id,
                "plan_name": plan.name,
                "expiry": customer.expiry.isoformat() if customer.expiry else None,
                "message": "Device paired with voucher. Provisioning started.",
            }

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error in device pair-voucher")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Device voucher pairing failed: {str(e)}")


@router.get("/api/public/device/status/{router_id}/{mac}")
async def get_device_status(
    router_id: int,
    mac: str,
    db: AsyncSession = Depends(get_db),
):
    """Check the pairing and provisioning status of a device."""
    try:
        normalized_mac = _validate_device_mac(mac)
        if not normalized_mac:
            raise HTTPException(status_code=400, detail="Invalid MAC address format")

        pairing_result = await db.execute(
            select(DevicePairing)
            .where(DevicePairing.device_mac == normalized_mac, DevicePairing.router_id == router_id)
        )
        pairing = pairing_result.scalar_one_or_none()

        if not pairing:
            return {"paired": False, "message": "Device is not paired on this router"}

        # Get the customer record for delivery status
        customer = (await db.execute(
            select(Customer).options(selectinload(Customer.plan))
            .where(Customer.id == pairing.customer_id)
        )).scalar_one_or_none()

        attempt = None
        if customer:
            attempt = await get_recent_delivery_attempt_for_customer(db, customer.id)

        return {
            "paired": True,
            "pairing": _serialize_pairing(pairing),
            "customer": {
                "id": customer.id,
                "name": customer.name,
                "status": customer.status.value,
                "expiry": customer.expiry.isoformat() if customer.expiry else None,
                "plan_name": customer.plan.name if customer.plan else None,
            } if customer else None,
            "delivery": serialize_delivery_attempt(attempt),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error getting device status")
        raise HTTPException(status_code=500, detail=f"Failed to get device status: {str(e)}")


@router.get("/api/public/device/paired/{router_id}/{phone}")
async def list_paired_devices(
    router_id: int,
    phone: str,
    db: AsyncSession = Depends(get_db),
):
    """List all paired devices for a phone number on a specific router."""
    try:
        # Find all customers with this phone under this router's reseller
        router_obj = (await db.execute(select(Router).where(Router.id == router_id))).scalar_one_or_none()
        if not router_obj:
            raise HTTPException(status_code=404, detail="Router not found")

        # Separately paid devices only. Devices sharing a plan are listed behind
        # the plan's access code (/api/public/access-code/devices), because a
        # phone number is not proof of owning that plan.
        result = await db.execute(
            select(DevicePairing)
            .join(Customer, DevicePairing.customer_id == Customer.id)
            .where(
                Customer.phone == phone,
                DevicePairing.router_id == router_id,
                DevicePairing.is_active == True,
                DevicePairing.is_subscription_share == False,  # noqa: E712
            )
            .order_by(DevicePairing.created_at.desc())
        )
        pairings = result.scalars().all()

        return {
            "phone": phone,
            "router_id": router_id,
            "devices": [_serialize_pairing(p) for p in pairings],
            "count": len(pairings),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error listing paired devices")
        raise HTTPException(status_code=500, detail=f"Failed to list devices: {str(e)}")


@router.delete("/api/public/device/unpair/{pairing_id}")
async def unpair_device(
    pairing_id: int,
    router_id: Optional[int] = None,
    owner_phone: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """
    Deactivate a separately paid device. Marks pairing as inactive and removes
    the hotspot user + ip-binding from MikroTik.

    The caller must name the router and the phone the device was paired with,
    so pairing ids cannot simply be enumerated. Devices sharing a plan are
    removed with ``/api/public/access-code/disconnect`` instead.
    """
    try:
        if router_id is None or not owner_phone:
            raise HTTPException(status_code=400, detail="router_id and owner_phone are required")

        pairing = (await db.execute(
            select(DevicePairing)
            .options(selectinload(DevicePairing.customer))
            .where(DevicePairing.id == pairing_id, DevicePairing.router_id == router_id)
        )).scalar_one_or_none()

        phone_variants = set(_build_phone_variants(owner_phone.strip()))
        if (
            not pairing
            or not pairing.customer
            or (pairing.customer.phone or "") not in phone_variants
        ):
            raise HTTPException(status_code=404, detail="Pairing not found")
        if pairing.is_subscription_share:
            raise HTTPException(
                status_code=400,
                detail="This device shares a plan. Remove it with the plan's access code.",
            )

        if not pairing.is_active:
            return {"success": True, "message": "Device is already unpaired"}

        pairing.is_active = False
        await db.flush()

        # Try to remove from MikroTik (sync API, must run off event loop)
        router_obj = (await db.execute(select(Router).where(Router.id == pairing.router_id))).scalar_one_or_none()
        removal_result = None
        if router_obj:
            device_mac = pairing.device_mac
            router_info = {
                "ip": router_obj.ip_address,
                "username": router_obj.username,
                "password": router_obj.password,
                "port": router_obj.port,
            }
            await db.commit()

            def _remove_device_from_router_sync() -> str:
                username = device_mac.replace(":", "")
                api = MikroTikAPI(
                    router_info["ip"], router_info["username"],
                    router_info["password"], router_info["port"],
                    timeout=15, connect_timeout=5,
                )
                if not api.connect():
                    return "router_unreachable"
                try:
                    users = api.send_command("/ip/hotspot/user/print")
                    if users.get("success") and users.get("data"):
                        from app.services.hotspot_mac_login import hotspot_user_is_for_mac

                        for u in users["data"]:
                            if hotspot_user_is_for_mac(u, device_mac):
                                api.send_command("/ip/hotspot/user/remove", {".id": u[".id"]})

                    bindings = api.send_command("/ip/hotspot/ip-binding/print")
                    if bindings.get("success") and bindings.get("data"):
                        mac_normalized = device_mac.upper()
                        for b in bindings["data"]:
                            if is_reseller_block(b):
                                continue
                            binding_mac = b.get("mac-address", "").upper()
                            if binding_mac == mac_normalized:
                                api.send_command("/ip/hotspot/ip-binding/remove", {".id": b[".id"]})
                                break

                    return "removed_from_router"
                finally:
                    api.disconnect()

            try:
                removal_result = await asyncio.to_thread(_remove_device_from_router_sync)
            except Exception as ex:
                logger.warning("Failed to remove device %s from router: %s", device_mac, ex)
                removal_result = f"removal_error: {str(ex)}"

        await db.commit()

        return {
            "success": True,
            "pairing_id": pairing_id,
            "device_mac": pairing.device_mac,
            "router_cleanup": removal_result,
            "message": "Device unpaired successfully",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error unpairing device")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to unpair device: {str(e)}")


@router.post("/api/public/device/reconnect")
async def reconnect_device(
    request: DeviceReconnectRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Re-provision a paired device. Useful when the TV loses access
    but still has an active subscription.
    """
    try:
        normalized_mac = _validate_device_mac(request.device_mac)
        if not normalized_mac:
            raise HTTPException(status_code=400, detail="Invalid MAC address format. Expected format: AA:BB:CC:DD:EE:FF")

        pairing = (await db.execute(
            select(DevicePairing).where(
                DevicePairing.device_mac == normalized_mac,
                DevicePairing.router_id == request.router_id,
                DevicePairing.is_active == True,
            )
        )).scalar_one_or_none()

        if not pairing:
            raise HTTPException(status_code=404, detail="No active pairing found for this device on this router")

        customer = (await db.execute(
            select(Customer).options(selectinload(Customer.plan), selectinload(Customer.router))
            .where(Customer.id == pairing.customer_id)
        )).scalar_one_or_none()

        if not customer:
            raise HTTPException(status_code=404, detail="Customer record not found")

        # Verify ownership
        if customer.phone != request.owner_phone:
            raise HTTPException(status_code=403, detail="Phone number does not match the device owner")

        if customer.status != CustomerStatus.ACTIVE:
            raise HTTPException(status_code=400, detail="Customer subscription is not active. Please purchase a new plan.")

        if customer.expiry and customer.expiry < datetime.utcnow():
            raise HTTPException(status_code=400, detail="Subscription has expired. Please purchase a new plan.")

        router_obj = (await db.execute(select(Router).where(Router.id == request.router_id))).scalar_one_or_none()
        if not router_obj:
            raise HTTPException(status_code=404, detail="Router not found")

        plan = customer.plan
        if not plan:
            raise HTTPException(status_code=400, detail="No plan associated with this device")

        auth_method = getattr(router_obj, "auth_method", None)
        use_radius = auth_method == RouterAuthMethod.RADIUS if auth_method else False

        if use_radius:
            from app.services.radius_provisioning import RadiusProvisioning
            provisioning = RadiusProvisioning(db)
            radius_result = await provisioning.provision_hotspot_user(
                customer_id=customer.id,
                mac_address=normalized_mac,
                phone=customer.phone,
                plan_speed=plan.speed,
                plan_duration_value=plan.duration_value,
                plan_duration_unit=plan.duration_unit.value,
                router_id=router_obj.id,
                existing_expiry=customer.expiry,
            )
            if radius_result.get("success"):
                return {
                    "success": True,
                    "customer_id": customer.id,
                    "device_mac": normalized_mac,
                    "auth_method": "RADIUS",
                    "radius_username": radius_result.get("username"),
                    "radius_password": radius_result.get("password"),
                    "message": "Device reconnected via RADIUS.",
                }
            return {"success": False, "error": radius_result.get("error", "RADIUS reconnection failed")}
        else:
            comment = f"Reconnect: {pairing.device_name or _device_type_value(pairing.device_type)} | MAC: {normalized_mac}"
            hotspot_payload = build_hotspot_payload(customer, plan, router_obj, comment=comment)

            await log_provisioning_event(
                customer_id=customer.id,
                router_id=router_obj.id,
                mac_address=normalized_mac,
                action="device_reconnect",
                status="started",
                details=f"Device reconnect for pairing #{pairing.id}",
            )

            asyncio.create_task(
                provision_hotspot_customer(
                    customer.id, router_obj.id, hotspot_payload,
                    "device_reconnect",
                )
            )

            return {
                "success": True,
                "customer_id": customer.id,
                "device_mac": normalized_mac,
                "device_name": pairing.device_name,
                "message": "Device reconnection started. It should come online shortly.",
            }

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error reconnecting device")
        raise HTTPException(status_code=500, detail=f"Device reconnection failed: {str(e)}")
