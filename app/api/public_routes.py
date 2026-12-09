from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, func
from sqlalchemy.orm import selectinload
from typing import Any, Dict, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel

from app.services.hotspot_block import is_reseller_block
from app.db.database import get_db
from app.db.models import (
    Router, Customer, Plan, Ad, CustomerStatus, PlanType,
    ConnectionType, RouterAuthMethod, ReconnectionAttempt,
    Voucher, VoucherStatus,
)
from app.services.mikrotik_api import MikroTikAPI, validate_mac_address, normalize_mac_address
from app.services.router_helpers import get_router_by_id
from app.services.customer_grace import access_floor, effective_expiry, has_access_time
from app.services.ad_serving import ads_for_router, network_ads
from app.services.markets import reseller_market
from app.services.plan_cache import (
    get_plans_cached,
    select_portal_plans,
    sort_portal_plans,
)
from app.config import settings

import logging
import asyncio
import hashlib

logger = logging.getLogger(__name__)


router = APIRouter(tags=["public"])

# Reconnects for one customer must be serialized.  Production currently runs a
# single web worker; the database compare-and-swap below is the cross-process
# backstop if that ever changes.
_reconnect_locks: dict[int, asyncio.Lock] = {}


def _reconnect_lock(customer_id: int) -> asyncio.Lock:
    lock = _reconnect_locks.get(customer_id)
    if lock is None:
        lock = _reconnect_locks[customer_id] = asyncio.Lock()
    return lock


# ---------------------------------------------------------------------------
# Private sync helpers (run in thread pool to avoid blocking the event loop)
# ---------------------------------------------------------------------------

def _register_mac_on_mikrotik_sync(router_info: dict, registration_data: dict) -> dict:
    """
    Synchronous function to register MAC on MikroTik.
    Runs in thread pool to not block async event loop.
    CRITICAL: This is used during customer registration - must not block other customers!
    """
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5
    )
    
    if not api.connect():
        return {"error": "connection_failed", "message": "Failed to connect to router"}
    
    try:
        normalized_mac = registration_data["normalized_mac"]
        username = registration_data["username"]
        router_name = router_info["name"]
        router_user_id = router_info["user_id"]
        
        # Check if MAC address is already registered
        existing_users = api.send_command("/ip/hotspot/user/print")
        if existing_users.get("success") and existing_users.get("data"):
            for user in existing_users["data"]:
                if user.get("name", "").upper() == username.upper():
                    return {"error": "already_registered", "message": "MAC address already registered"}
        
        # Prepare user arguments
        bandwidth_limit = registration_data.get("bandwidth_limit")
        profile_name = "default"
        if bandwidth_limit:
            rate_limit = api._parse_speed_to_mikrotik(bandwidth_limit)
            profile_name = f"plan_{rate_limit.replace('/', '_')}"
            api._ensure_hotspot_profile(profile_name, rate_limit)
        
        args = {
            "name": username,
            "password": username,
            "profile": profile_name,
            "disabled": "no",
            "comment": registration_data.get("comment", f"MAC: {normalized_mac} | Router: {router_name} | Guest")
        }
        
        if registration_data.get("time_limit"):
            args["limit-uptime"] = registration_data["time_limit"]
        
        # Create hotspot user
        result = api.send_command("/ip/hotspot/user/add", args)
        if "error" in result:
            return {"error": "user_creation_failed", "message": result["error"]}
        
        # Add IP binding for seamless access
        binding_args = {
            "mac-address": normalized_mac,
            "type": "bypassed",
            "comment": f"Auto-registered: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} | Router: {router_name} | Guest"
        }
        binding_result = api.send_command("/ip/hotspot/ip-binding/add", binding_args)
        if "error" in binding_result and "already exists" in binding_result.get("error", ""):
            bindings = api.send_command("/ip/hotspot/ip-binding/print")
            if bindings.get("success") and bindings.get("data"):
                for b in bindings["data"]:
                    if normalize_mac_address(b.get("mac-address", "")) == normalized_mac:
                        if is_reseller_block(b):
                            break  # blocked by the reseller: stays blocked
                        api.send_command("/ip/hotspot/ip-binding/set", {
                            "numbers": b[".id"],
                            "type": "bypassed"
                        })
                        break
        
        # Handle bandwidth limit
        queue_result = None
        dhcp_lease_result = None
        assigned_ip = None
        
        if bandwidth_limit:
            mac_hash = int(hashlib.md5(normalized_mac.encode()).hexdigest()[:4], 16)
            assigned_ip = f"192.168.1.{100 + (mac_hash % 150)}"
            
            dhcp_lease_args = {
                "mac-address": normalized_mac,
                "address": assigned_ip,
                "server": "defconf",
                "comment": f"Auto-assigned for {username} | Router: {router_name} | Guest"
            }
            dhcp_lease_result = api.send_command("/ip/dhcp-server/lease/add", dhcp_lease_args)
            
            if dhcp_lease_result.get("success") and "error" not in dhcp_lease_result:
                queue_args = {
                    "name": f"queue_{username}",
                    "target": f"{assigned_ip}/32",
                    "max-limit": bandwidth_limit,
                    "comment": f"Bandwidth limit for {normalized_mac} | Router: {router_name} | Guest"
                }
                queue_result = api.send_command("/queue/simple/add", queue_args)
                
                if "error" in queue_result:
                    logger.warning(f"Failed to set bandwidth limit: {queue_result['error']}")
                    if dhcp_lease_result.get("data") and len(dhcp_lease_result["data"]) > 0:
                        lease_id = dhcp_lease_result["data"][0].get(".id")
                        if lease_id:
                            api.send_command("/ip/dhcp-server/lease/remove", {"numbers": lease_id})
        
        logger.info(f"[THREAD] MAC {normalized_mac} registered on router {router_name}")
        
        return {
            "success": True,
            "assigned_ip": assigned_ip,
            "binding_created": binding_result.get("success", False) if binding_result else False,
            "queue_created": queue_result.get("success", False) if queue_result else False
        }
    finally:
        api.disconnect()


def _check_mac_status_sync(router_info: dict, normalized_mac: str, username: str, router_id: int) -> dict:
    """
    Synchronous function to check MAC status on MikroTik.
    Runs in thread pool to not block async event loop.
    """
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5
    )
    
    if not api.connect():
        return {"error": "Failed to connect", "router_name": router_info.get("name", "Unknown")}
    
    try:
        # Check if user exists
        existing_users = api.send_command("/ip/hotspot/user/print")
        user_found = False
        user_details = None

        if existing_users.get("success") and existing_users.get("data"):
            for user in existing_users["data"]:
                if user.get("name", "").upper() == username.upper():
                    user_found = True
                    user_details = {
                        "registered": True,
                        "username": user.get("name"),
                        "disabled": user.get("disabled") == "true",
                        "profile": user.get("profile"),
                        "comment": user.get("comment", ""),
                        "mac_address": normalized_mac,
                        "router_id": router_id
                    }
                    break

        if not user_found:
            return {
                "registered": False,
                "mac_address": normalized_mac,
                "router_id": router_id
            }

        # Check for active sessions
        active_sessions = api.send_command("/ip/hotspot/active/print")
        is_active = False
        session_info = None

        if active_sessions.get("success") and active_sessions.get("data"):
            for session in active_sessions["data"]:
                if session.get("user") == username:
                    is_active = True
                    session_info = {
                        "login_time": session.get("login-time"),
                        "uptime": session.get("uptime"),
                        "bytes_in": session.get("bytes-in"),
                        "bytes_out": session.get("bytes-out"),
                        "address": session.get("address")
                    }
                    break

        user_details["active_session"] = is_active
        if session_info:
            user_details["session_info"] = session_info

        return user_details
    finally:
        api.disconnect()


def _disconnect_user_session_sync(router_info: dict, username: str) -> dict:
    """Synchronous function to disconnect user session. Runs in thread pool."""
    api = MikroTikAPI(
        router_info["ip"],
        router_info["username"],
        router_info["password"],
        router_info["port"],
        timeout=15,
        connect_timeout=5
    )
    
    if not api.connect():
        return {"error": "connection_failed"}
    
    try:
        active_sessions = api.send_command("/ip/hotspot/active/print")
        disconnected_sessions = 0

        if active_sessions.get("success") and active_sessions.get("data"):
            for session in active_sessions["data"]:
                if session.get("user") == username:
                    session_id = session.get(".id")
                    if session_id:
                        disconnect_result = api.send_command("/ip/hotspot/active/remove", {"numbers": session_id})
                        if disconnect_result.get("success", True):
                            disconnected_sessions += 1

        return {"success": True, "disconnected_sessions": disconnected_sessions}
    finally:
        api.disconnect()


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

# MAC address registration endpoint (NO JWT REQUIRED - for guests)
@router.post("/api/clients/mac-register/{router_id}")
async def register_mac_address(
    router_id: int,
    registration: Dict[str, str],
    db: AsyncSession = Depends(get_db)
):
    """
    Register a MAC address for hotspot access.
    This endpoint is for guest users, so no authentication required.
    Router ID is used to associate the registration with the router owner.
    Runs MikroTik operations in thread pool to not block other requests.

    Expected payload:
    {
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "time_limit": "24h" or "7d" (optional),
        "bandwidth_limit": "1M/2M" (optional)
    }
    """
    # First, verify the router exists and get its details
    router_obj = await get_router_by_id(db, router_id)
    if not router_obj:
        logger.warning(f"Registration attempt on non-existent router ID: {router_id}")
        raise HTTPException(status_code=404, detail="Router not found")

    # Validate MAC address
    mac_address = registration.get("mac_address")
    if not mac_address or not validate_mac_address(mac_address):
        logger.warning(f"Invalid MAC address format: {mac_address}")
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    normalized_mac = normalize_mac_address(mac_address)
    username = normalized_mac.replace(":", "")

    # Calculate expires_at before sending to thread
    expires_at = None
    comment = f"MAC: {normalized_mac} | Router: {router_obj.name} | Owner: {router_obj.user_id} | Guest"
    if registration.get("time_limit"):
        current_time = datetime.utcnow()
        time_limit = registration["time_limit"]
        
        if time_limit.endswith('m'):
            minutes = int(time_limit[:-1])
            expires_at = current_time + timedelta(minutes=minutes)
        elif time_limit.endswith('h'):
            hours = int(time_limit[:-1])
            expires_at = current_time + timedelta(hours=hours)
        elif time_limit.endswith('d'):
            days = int(time_limit[:-1])
            expires_at = current_time + timedelta(days=days)
        
        if expires_at:
            comment += f" | Expires: {expires_at.strftime('%Y-%m-%d %H:%M')}"

    router_info = {
        "ip": router_obj.ip_address,
        "username": router_obj.username,
        "password": router_obj.password,
        "port": router_obj.port,
        "name": router_obj.name,
        "user_id": router_obj.user_id
    }
    router_name = router_obj.name
    router_owner_id = router_obj.user_id
    
    registration_data = {
        "normalized_mac": normalized_mac,
        "username": username,
        "bandwidth_limit": registration.get("bandwidth_limit"),
        "time_limit": registration.get("time_limit"),
        "comment": comment
    }

    await db.commit()
    
    # Run MikroTik operations in thread pool (non-blocking!)
    result = await asyncio.to_thread(_register_mac_on_mikrotik_sync, router_info, registration_data)
    
    # Handle errors from thread
    if result.get("error"):
        error_type = result["error"]
        error_message = result.get("message", "Unknown error")
        
        if error_type == "connection_failed":
            logger.error(f"Failed to connect to router {router_name} at {router_info['ip']}")
            raise HTTPException(status_code=500, detail="Failed to connect to router")
        elif error_type == "already_registered":
            logger.warning(f"MAC address {normalized_mac} already registered on router {router_name}")
            raise HTTPException(status_code=409, detail="MAC address already registered")
        elif error_type == "user_creation_failed":
            logger.error(f"Failed to create hotspot user: {error_message}")
            raise HTTPException(status_code=400, detail=error_message)
        else:
            raise HTTPException(status_code=500, detail=f"Registration failed: {error_message}")

    logger.info(f"MAC {normalized_mac} registered on router {router_name} (ID: {router_id}, Owner: {router_owner_id})")

    return {
        "success": True,
        "message": f"MAC address {normalized_mac} registered successfully",
        "user_details": {
            "username": username,
            "mac_address": normalized_mac,
            "router_id": router_id,
            "router_name": router_name,
            "router_owner_id": router_owner_id,
            "registered_at": datetime.utcnow().isoformat(),
            "expires_at": expires_at.isoformat() if expires_at else None,
            "bandwidth_limit": registration.get("bandwidth_limit"),
            "assigned_ip": result.get("assigned_ip"),
            "binding_created": result.get("binding_created", False),
            "queue_created": result.get("queue_created", False)
        }
    }


# Public router info endpoint (no auth required)
@router.get("/api/public/router/{router_id}")
async def get_public_router_info(
    router_id: int,
    db: AsyncSession = Depends(get_db)
):
    """
    Get basic router information for guest users.
    This can be used by captive portals to show router/ISP details.
    """
    router_obj = await get_router_by_id(db, router_id)
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    # Return only public information
    return {
        "router_id": router_obj.id,
        "router_name": router_obj.name,
        "location": getattr(router_obj, 'location', None),
        "isp_name": getattr(router_obj, 'isp_name', None),
        "description": getattr(router_obj, 'description', None),
        "contact_info": getattr(router_obj, 'contact_info', None),
        "emergency_active": getattr(router_obj, 'emergency_active', False),
        "emergency_message": getattr(router_obj, 'emergency_message', None),
    }


# MAC registration status check (no auth required)
@router.get("/api/public/mac-status/{router_id}/{mac_address}")
async def check_mac_registration_status(
    router_id: int,
    mac_address: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Check if a MAC address is registered on a specific router.
    Useful for captive portals to determine user status.
    Runs MikroTik operations in thread pool to not block other requests.
    """
    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    router_obj = await get_router_by_id(db, router_id)
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    normalized_mac = normalize_mac_address(mac_address)
    username = normalized_mac.replace(":", "")

    router_info = {
        "ip": router_obj.ip_address,
        "username": router_obj.username,
        "password": router_obj.password,
        "port": router_obj.port,
        "name": router_obj.name
    }
    router_name = router_obj.name
    await db.commit()
    
    # Run MikroTik operations in thread pool (non-blocking!)
    result = await asyncio.to_thread(_check_mac_status_sync, router_info, normalized_mac, username, router_id)
    
    if result.get("error"):
        logger.error(f"Failed to connect to router {router_name} at {router_info['ip']}")
        raise HTTPException(status_code=500, detail="Failed to connect to router")

    return result


# Disconnect user endpoint (no auth required - for self-service)
@router.post("/api/public/disconnect/{router_id}/{mac_address}")
async def disconnect_user_session(
    router_id: int,
    mac_address: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Disconnect a user session. Can be used for self-service logout.
    Runs MikroTik operations in thread pool to not block other requests.
    """
    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    router_obj = await get_router_by_id(db, router_id)
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    normalized_mac = normalize_mac_address(mac_address)
    username = normalized_mac.replace(":", "")

    router_info = {
        "ip": router_obj.ip_address,
        "username": router_obj.username,
        "password": router_obj.password,
        "port": router_obj.port,
        "name": router_obj.name
    }
    router_name = router_obj.name
    await db.commit()
    
    # Run MikroTik operations in thread pool (non-blocking!)
    result = await asyncio.to_thread(_disconnect_user_session_sync, router_info, username)
    
    if result.get("error"):
        logger.error(f"Failed to connect to router {router_name} at {router_info['ip']}")
        raise HTTPException(status_code=500, detail="Failed to connect to router")

    return {
        "success": True,
        "message": f"Disconnected {result['disconnected_sessions']} session(s) for MAC {normalized_mac}",
        "mac_address": normalized_mac,
        "sessions_disconnected": result["disconnected_sessions"]
    }


@router.delete("/api/public/remove-bypassed/{router_id}/{mac_address}")
async def remove_bypassed_user_public(
    router_id: int,
    mac_address: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Remove expired user from MikroTik (hotspot user + bindings + queues + dhcp lease)
    Also updates database status to INACTIVE.
    No JWT required.
    """
    # Late import to avoid circular dependency — this function is shared with
    from app.services.mikrotik_background import remove_user_from_mikrotik

    logger.info(f"[REMOVE-BYPASSED] Endpoint hit! router_id={router_id}, mac={mac_address}")
    
    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    # Verify router exists
    router_obj = await get_router_by_id(db, router_id)
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    # Use shared cleanup function
    result = await remove_user_from_mikrotik(mac_address, db)
    
    if not result["success"]:
        raise HTTPException(status_code=500, detail=result.get("error", "Failed to remove user"))
    
    return {
        "success": True,
        "message": f"User with MAC {result['mac_address']} removed from MikroTik and set to INACTIVE",
        "customer_id": result.get("customer_id"),
        "mac_address": result["mac_address"],
        "router_id": router_id,
        "removed_items": result.get("removed", {})
    }


@router.delete("/api/public/cleanup-blocked-bindings")
async def cleanup_blocked_bindings_public():
    """
    Remove all blocked IP bindings from MikroTik (public endpoint).
    Blocked bindings prevent captive portal redirect - they need to be removed
    so users can see the login page again.
    
    Call this to fix users stuck with blocked status.
    """
    
    try:
        api = MikroTikAPI(
            settings.MIKROTIK_HOST,
            settings.MIKROTIK_USERNAME,
            settings.MIKROTIK_PASSWORD,
            settings.MIKROTIK_PORT,
            timeout=15,
            connect_timeout=5
        )
        
        if not api.connect():
            raise HTTPException(status_code=500, detail="Failed to connect to router")
        
        try:
            bindings = api.send_command("/ip/hotspot/ip-binding/print")
            removed_count = 0
            removed_macs = []
            
            if bindings.get("success") and bindings.get("data"):
                for b in bindings["data"]:
                    binding_type = b.get("type", "")
                    # Remove blocked bindings (type=blocked shows as "B" in Winbox),
                    # never a block a reseller added on purpose.
                    if binding_type == "blocked" and not is_reseller_block(b):
                        mac = b.get("mac-address", "unknown")
                        api.send_command("/ip/hotspot/ip-binding/remove", {"numbers": b[".id"]})
                        removed_count += 1
                        removed_macs.append(mac)
                        logger.info(f"[CLEANUP-BLOCKED] Removed blocked binding for {mac}")
            
            return {
                "success": True,
                "message": f"Removed {removed_count} blocked bindings",
                "removed_count": removed_count,
                "removed_macs": removed_macs
            }
        finally:
            api.disconnect()
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[CLEANUP-BLOCKED] Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/api/public/sync-queue/{customer_id}")
async def sync_customer_queue(
    customer_id: int,
    db: AsyncSession = Depends(get_db)
):
    """
    Sync/apply bandwidth queue for a customer.
    Call this after payment to ensure speed limit is applied.
    Finds customer's current IP and creates/updates the simple queue.
    """
    try:
        # Get customer with plan
        stmt = select(Customer).options(
            selectinload(Customer.plan),
            selectinload(Customer.router)
        ).where(Customer.id == customer_id)
        result = await db.execute(stmt)
        customer = result.scalar_one_or_none()
        
        if not customer:
            raise HTTPException(status_code=404, detail="Customer not found")
        
        if not customer.mac_address:
            raise HTTPException(status_code=400, detail="Customer has no MAC address")
        
        if not customer.plan or not customer.plan.speed:
            raise HTTPException(status_code=400, detail="Customer has no plan with speed limit")
        
        # Connect to the customer's assigned router (fallback to default settings)
        router_ip = customer.router.ip_address if customer.router else settings.MIKROTIK_HOST
        router_username = customer.router.username if customer.router else settings.MIKROTIK_USERNAME
        router_password = customer.router.password if customer.router else settings.MIKROTIK_PASSWORD
        router_port = customer.router.port if customer.router else settings.MIKROTIK_PORT
        customer_name = customer.name
        customer_mac = customer.mac_address
        plan_speed = customer.plan.speed

        await db.commit()

        api = MikroTikAPI(
            router_ip,
            router_username,
            router_password,
            router_port,
            timeout=15,
            connect_timeout=5
        )
        
        if not api.connect():
            raise HTTPException(status_code=500, detail="Failed to connect to router")
        
        try:
            normalized_mac = normalize_mac_address(customer_mac)
            username = normalized_mac.replace(":", "")
            rate_limit = api._parse_speed_to_mikrotik(plan_speed)
            
            # Find client IP from multiple sources
            client_ip = None
            
            # Check DHCP leases
            leases = api.send_command("/ip/dhcp-server/lease/print")
            if leases.get("success") and leases.get("data"):
                for lease in leases["data"]:
                    if normalize_mac_address(lease.get("mac-address", "")) == normalized_mac:
                        client_ip = lease.get("address")
                        break
            
            # Check hotspot hosts
            if not client_ip:
                hosts = api.send_command("/ip/hotspot/host/print")
                if hosts.get("success") and hosts.get("data"):
                    for host in hosts["data"]:
                        if normalize_mac_address(host.get("mac-address", "")) == normalized_mac:
                            client_ip = host.get("address")
                            break
            
            # Check ARP
            if not client_ip:
                arp = api.send_command("/ip/arp/print")
                if arp.get("success") and arp.get("data"):
                    for entry in arp["data"]:
                        if normalize_mac_address(entry.get("mac-address", "")) == normalized_mac:
                            client_ip = entry.get("address")
                            break
            
            if not client_ip:
                api.disconnect()
                return {
                    "success": False,
                    "message": "Client not currently connected. Queue will be applied when they connect.",
                    "customer_id": customer_id,
                    "mac_address": customer_mac
                }
            
            # Create or update queue
            queue_args = {
                "name": f"queue_{username}",
                "target": f"{client_ip}/32",
                "max-limit": rate_limit,
                "comment": f"Bandwidth limit for MAC: {customer_mac} -> IP: {client_ip}"
            }
            
            # Try update first, then add
            queue_result = api.send_command("/queue/simple/set", {
                "numbers": f"queue_{username}",
                "target": f"{client_ip}/32",
                "max-limit": rate_limit
            })
            
            if "error" in queue_result:
                queue_result = api.send_command("/queue/simple/add", queue_args)
            
            api.disconnect()
            
            return {
                "success": True,
                "message": f"Queue synced for customer {customer_name}",
                "customer_id": customer_id,
                "mac_address": customer_mac,
                "client_ip": client_ip,
                "rate_limit": rate_limit,
                "queue_result": queue_result
            }
            
        finally:
            api.disconnect()
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[SYNC-QUEUE] Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/api/public/portal/{identity}")
async def get_portal_data(
    identity: str,
    connection_type: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """
    Combined endpoint for captive portal landing page.
    Returns router info, plans, and ads in a single request,
    eliminating the waterfall of sequential API calls.
    """
    from app.db.models import (
        Ad,
        PortalSettings,
        ResellerPaymentMethod,
        ResellerPaymentMethodType,
        User,
    )
    from app.api.portal_routes import _build_public_response
    from app.services.loyalty import public_payload as loyalty_public_payload

    stmt = (
        select(Router, User, ResellerPaymentMethod.method_type)
        .join(User, Router.user_id == User.id)
        .outerjoin(
            ResellerPaymentMethod,
            ResellerPaymentMethod.id == Router.payment_method_id,
        )
        .where(func.lower(Router.identity) == identity.lower())
    )
    result = await db.execute(stmt)
    row = result.one_or_none()

    if not row:
        raise HTTPException(status_code=404, detail=f"Router with identity '{identity}' not found")

    router_obj, reseller, assigned_method_type = row
    assigned_method_value = (
        assigned_method_type.value
        if hasattr(assigned_method_type, "value")
        else assigned_method_type
    )
    gateway_by_method = {
        ResellerPaymentMethodType.FAPSHI.value: "fapshi",
        ResellerPaymentMethodType.ZENOPAY.value: "zenopay",
        ResellerPaymentMethodType.MTN_MOMO.value: "mtn_momo",
    }
    collection_gateway = gateway_by_method.get(assigned_method_value, "mpesa")

    # Both views are scoped to this router: a plan tied to other routers must not
    # appear here, and must not drive this router's plan flags either.
    visible_plans = await get_plans_cached(
        db, router_obj.user_id, connection_type, router_id=router_obj.id
    )
    all_plans_for_flags = await get_plans_cached(
        db,
        router_obj.user_id,
        connection_type,
        include_hidden=True,
        router_id=router_obj.id,
    )
    emergency_active = bool(getattr(router_obj, "emergency_active", False))
    plans = select_portal_plans(visible_plans, all_plans_for_flags, emergency_active)
    portal_settings_result = await db.execute(
        select(PortalSettings).where(PortalSettings.user_id == router_obj.user_id)
    )

    has_emergency = any(p.get("plan_type") == "emergency" for p in all_plans_for_flags)
    has_special = any(p.get("plan_type") == "special_offer" for p in all_plans_for_flags)
    shareable_plans = [
        p for p in all_plans_for_flags
        if p.get("connection_type") == "hotspot" and int(p.get("max_shared_users") or 1) > 1
    ]
    max_shared_users = max(
        (int(p.get("max_shared_users") or 1) for p in shareable_plans),
        default=1,
    )
    regular_all_hidden = all(
        p.get("is_hidden") for p in all_plans_for_flags if p.get("plan_type") == "regular"
    ) if any(p.get("plan_type") == "regular" for p in all_plans_for_flags) else False

    portal_settings = portal_settings_result.scalar_one_or_none()
    # This router's ads only (Bitwave's plus its owner's own, approved and
    # in date), from a cache shared by every portal load. None when the
    # reseller has ads switched off.
    ads_data = await ads_for_router(
        db, router_obj.id, router_obj.user_id,
        show_ads=bool(getattr(portal_settings, "show_ads", False)),
    )

    # Order the packages the way this reseller asked for. The portal applies the
    # same order client-side; sorting here as well means any client that renders
    # the array as-is (admin portal preview, an older cached script.js) still
    # shows the reseller's chosen order.
    plans = sort_portal_plans(
        plans,
        getattr(portal_settings, "plan_sort_order", None),
    )

    return {
        "router": {
            "router_id": router_obj.id,
            "name": router_obj.name,
            "identity": router_obj.identity,
            "user_id": router_obj.user_id,
            "auth_method": getattr(router_obj, 'auth_method', 'DIRECT_API') or 'DIRECT_API',
            "business_name": reseller.business_name,
            "payment_methods": getattr(router_obj, 'payment_methods', None) or ["mpesa", "voucher"],
            "payment_provider": collection_gateway,
            # Plan prices are in the owner's market currency (KES, XAF, ZMW, HTG...).
            "currency": reseller_market(reseller).currency,
            "support_phone": reseller.support_phone,
        },
        "plans": plans,
        "ads": ads_data,
        "plan_flags": {
            "has_emergency_plans": has_emergency,
            "has_special_offers": has_special,
            "emergency_mode_active": emergency_active,
            "emergency_message": getattr(router_obj, 'emergency_message', None),
            "sharing_enabled": bool(shareable_plans),
            "max_shared_users": max_shared_users,
        },
        "portal_settings": _build_public_response(portal_settings, reseller),
        # Loyalty points for this router's customers; null when the reseller has it off.
        "loyalty": await loyalty_public_payload(db, router_obj.user_id, router_obj.id),
    }


@router.post("/api/public/voucher/redeem")
async def redeem_voucher_public(
    payload: Dict[str, Any],
    db: AsyncSession = Depends(get_db),
):
    """
    Redeem a voucher code on the captive portal.
    No auth required -- customer enters code + connects to WiFi.

    Expected payload:
    {
        "code": "48392910",
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "router_id": 1
    }

    Codes generated before April 2026 used a "XXXX-XXXX" format; both that
    legacy form and the new plain 8-digit form are accepted here.
    """
    code = (payload.get("code") or "").strip()
    mac_address = payload.get("mac_address", "")
    router_id_str = payload.get("router_id", "")

    if not code:
        raise HTTPException(status_code=400, detail="Voucher code is required")
    if not mac_address:
        raise HTTPException(status_code=400, detail="MAC address is required")
    if not router_id_str:
        raise HTTPException(status_code=400, detail="Router ID is required")

    try:
        rid = int(router_id_str)
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid router ID")

    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    from app.services.code_attempt_limiter import check_code_attempts, record_code_failure
    from app.services.voucher_service import redeem_voucher

    normalized_mac = normalize_mac_address(mac_address)
    check_code_attempts(rid, normalized_mac)
    result = await redeem_voucher(db, code, mac_address, rid)

    if not result.get("success"):
        if result.get("error") == "Voucher code not found":
            record_code_failure(rid, normalized_mac)
        raise HTTPException(status_code=400, detail=result.get("error", "Redemption failed"))

    return result


@router.get("/api/public/free-trial/{router_id}/{mac_address}")
async def free_trial_eligibility_public(
    router_id: int,
    mac_address: str,
    db: AsyncSession = Depends(get_db),
):
    """Free-trial plans offered on this hotspot and whether this device can
    still claim each one. The portal uses it to show or hide the trial button."""
    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    from app.services.free_trial import get_trial_eligibility

    result = await get_trial_eligibility(db, router_id, mac_address)
    if not result.get("success"):
        raise HTTPException(status_code=404, detail=result.get("error", "Router not found"))
    return result


@router.post("/api/public/free-trial/claim")
async def claim_free_trial_public(
    payload: Dict[str, Any],
    db: AsyncSession = Depends(get_db),
):
    """
    Claim a free-trial plan on the captive portal. No auth, no payment.

    Expected payload:
    {
        "plan_id": 12,
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "router_id": 1,
        "phone": "0712345678"   # optional; also checked by the once-only rule
    }
    """
    mac_address = payload.get("mac_address", "")
    if not mac_address:
        raise HTTPException(status_code=400, detail="MAC address is required")
    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")
    try:
        plan_id = int(payload.get("plan_id"))
        rid = int(payload.get("router_id"))
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="plan_id and router_id are required")

    from app.services.free_trial import claim_free_trial

    result = await claim_free_trial(db, plan_id, mac_address, rid, payload.get("phone"))
    if not result.get("success"):
        raise HTTPException(
            status_code=result.get("status_code", 400),
            detail=result.get("error", "Could not start the free trial"),
        )
    return result


@router.post("/api/public/access-login")
async def access_credential_login_public(
    payload: Dict[str, Any],
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    """Authenticate a reseller-issued access credential and grant the device internet.

    Expected payload::

        {
            "router_id": 1,
            "username": "alice",
            "password": "s3cret",
            "mac_address": "AA:BB:CC:DD:EE:FF"
        }

    Returns 401 for invalid or revoked credentials and 409 when all device
    slots are occupied. On success the requester's MAC is
    added as a ``bypassed`` IP-binding on the router (with a per-MAC simple
    queue carrying the credential's rate-limit), and the credential's
    bound MAC list is updated.
    """
    from app.db.models import AccessCredential, AccessCredStatus
    from app.services.access_credentials import (
        bind_mac_for_login,
        bound_credential_macs,
        credential_device_limit,
        credential_lock,
        set_bound_credential_macs,
        kick_mac_async,
        router_info_for_kick,
    )

    username = (payload.get("username") or "").strip().lower()
    password = (payload.get("password") or "").strip()
    mac_address = payload.get("mac_address", "")
    router_id_raw = payload.get("router_id", "")

    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    if not password:
        raise HTTPException(status_code=400, detail="Password is required")
    if not mac_address:
        raise HTTPException(status_code=400, detail="MAC address is required")
    if not router_id_raw:
        raise HTTPException(status_code=400, detail="Router ID is required")

    try:
        rid = int(router_id_raw)
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid router ID")

    if not validate_mac_address(mac_address):
        raise HTTPException(status_code=400, detail="Invalid MAC address format")

    normalized_mac = normalize_mac_address(mac_address)

    cred_stmt = select(AccessCredential).where(
        AccessCredential.router_id == rid,
        func.lower(AccessCredential.username) == username,
    )
    cred = (await db.execute(cred_stmt)).scalar_one_or_none()

    if not cred or cred.password != password:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    credential_id = cred.id
    await db.commit()

    async with credential_lock(credential_id):
        cred = await db.get(AccessCredential, credential_id, populate_existing=True)
        if not cred or cred.password != password:
            raise HTTPException(status_code=401, detail="Invalid username or password")
        if cred.status != AccessCredStatus.ACTIVE:
            raise HTTPException(status_code=401, detail="Credential is revoked")

        router_obj = await db.get(Router, rid)
        if not router_obj:
            raise HTTPException(status_code=404, detail="Router not found")
        macs = bound_credential_macs(cred)
        device_limit = credential_device_limit(cred, router_obj)
        new_device = normalized_mac not in macs
        if new_device and len(macs) >= device_limit:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "credential_in_use",
                    "message": "This credential has reached its device limit",
                },
            )

        logger.info(
            f"[ACCESS-LOGIN] cred={cred.id} user={username} router={rid} mac={normalized_mac} -> binding"
        )
        if new_device and device_limit > 1:
            # Reserve the slot before RouterOS access. After a process crash or
            # an uncertain write, the reaper can still reconcile the device.
            set_bound_credential_macs(cred, [*macs, normalized_mac])
            cred.bound_at = datetime.utcnow()
        await db.commit()
        bind_result = await bind_mac_for_login(cred, router_obj, normalized_mac)
        if bind_result.get("error"):
            if new_device and device_limit > 1 and bind_result["error"] in {
                "connection_failed", "binding_conflict", "bindings_unavailable",
            }:
                set_bound_credential_macs(cred, macs)
                await db.commit()
            logger.warning(
                f"[ACCESS-LOGIN] binding FAILED cred={cred.id} mac={normalized_mac}: "
                f"{bind_result.get('message')}"
            )
            raise HTTPException(
                status_code=502,
                detail=f"Router binding failed: {bind_result.get('message', 'unknown error')}",
            )

        now = datetime.utcnow()
        set_bound_credential_macs(cred, list(dict.fromkeys([*macs, normalized_mac])))
        cred.bound_at = now
        cred.last_login_at = now
        cred.last_seen_at = now
        cred.last_seen_ip = bind_result.get("client_ip")
        await db.commit()

        # Force MikroTik to re-evaluate the device's hotspot state against the
        # bypass binding we just installed. MUST run after the response is sent:
        # the kick removes the device's /ip/hotspot/host row, which drops the
        # conntrack entry that's NATing this very HTTP response back to the
        # phone -- doing it inline here would deliver a "network error" instead
        # of the 200 below. We snapshot the router into a plain dict because the
        # DB session is closed by the time the BackgroundTask runs.
        is_radius_router = router_obj.auth_method == RouterAuthMethod.RADIUS
        if not is_radius_router:
            background_tasks.add_task(
                kick_mac_async,
                router_info_for_kick(router_obj),
                normalized_mac,
            )
            logger.info(
                f"[ACCESS-LOGIN] cred={cred.id} mac={normalized_mac} kick scheduled (post-response)"
            )
        else:
            logger.info(
                f"[ACCESS-LOGIN] cred={cred.id} mac={normalized_mac} radius router - kick skipped"
            )

        return {
            "success": True,
            "username": cred.username,
            "rate_limit": cred.rate_limit,
            "router_id": rid,
            "mac_address": normalized_mac,
            "client_ip": bind_result.get("client_ip"),
            "message": "You're online. Enjoy your WiFi.",
        }


@router.get("/api/public/voucher/verify/{code}")
async def verify_voucher_public(
    code: str,
    router_id: int = 0,
    db: AsyncSession = Depends(get_db),
):
    """
    Check if a voucher code is valid without redeeming it.
    Returns plan details so the customer knows what they're getting.

    Throttled like every other public code lookup. Current portals no longer
    call this; callers without ``router_id`` share one bucket.
    """
    from app.services.code_attempt_limiter import check_code_attempts, record_code_failure
    from app.services.voucher_service import verify_voucher

    check_code_attempts(router_id, None)
    result = await verify_voucher(db, code)

    if not result.get("valid"):
        if result.get("error") == "Voucher code not found":
            record_code_failure(router_id, None)
        raise HTTPException(status_code=400, detail=result.get("error", "Invalid voucher"))

    return result


# ---------------------------------------------------------------------------
# Self-service reconnection by phone number
# ---------------------------------------------------------------------------

class ReconnectRequest(BaseModel):
    phone: Optional[str] = None
    voucher_code: Optional[str] = None
    mac_address: str
    router_id: int


def _build_phone_variants(phone: str) -> list[str]:
    """Build all common Kenyan phone format variants for matching."""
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


def _cleanup_old_mac_from_router_sync(router_info: dict, old_mac: str) -> dict:
    """Revoke the old device and prove that it no longer has hotspot access."""
    normalized = normalize_mac_address(old_mac)
    username = normalized.replace(":", "")

    def _matches_old_mac_username(value: str | None) -> bool:
        # RouterOS MAC login users can be named with or without separators.
        return str(value or "").strip().upper().replace(":", "").replace("-", "") == username

    api = MikroTikAPI(
        router_info["ip"], router_info["username"],
        router_info["password"], router_info["port"],
        timeout=15, connect_timeout=5,
    )
    if not api.connect():
        return {"error": "Failed to connect to router for cleanup"}
    try:
        removed = {
            "bindings": 0, "sessions": 0, "hosts": 0,
            "users": 0, "queues": 0, "leases": 0, "lb_paid": 0,
        }
        command_errors: list[str] = []

        def _print(path: str) -> list[dict] | None:
            result = api.send_command(f"{path}/print")
            if not result.get("success"):
                command_errors.append(f"{path}/print: {result.get('error', 'failed')}")
                return None
            return result.get("data") or []

        def _remove(path: str, rows: list[dict] | None, matches, key: str) -> None:
            if rows is None:
                return
            for row in rows:
                if not matches(row):
                    continue
                result = api.send_command(f"{path}/remove", {"numbers": row.get(".id")})
                if result.get("success"):
                    removed[key] += 1
                else:
                    command_errors.append(
                        f"{path}/remove: {result.get('error', 'failed')}"
                    )

        hosts = _print("/ip/hotspot/host")
        client_ips = {
            str(row.get("address"))
            for row in (hosts or [])
            if row.get("address")
            and normalize_mac_address(row.get("mac-address", "")) == normalized
        }

        # Revoke authorization before removing the live session. Otherwise a
        # connected device using MAC login can authenticate again immediately.
        _remove(
            "/ip/hotspot/ip-binding", _print("/ip/hotspot/ip-binding"),
            lambda row: (normalize_mac_address(row.get("mac-address", "")) == normalized
                         and not is_reseller_block(row)),
            "bindings",
        )
        _remove(
            "/ip/hotspot/user", _print("/ip/hotspot/user"),
            lambda row: _matches_old_mac_username(row.get("name")),
            "users",
        )
        _remove(
            "/ip/hotspot/active", _print("/ip/hotspot/active"),
            lambda row: (
                normalize_mac_address(row.get("mac-address", "")) == normalized
                or _matches_old_mac_username(row.get("user"))
            ),
            "sessions",
        )
        _remove(
            "/ip/hotspot/host", hosts,
            lambda row: normalize_mac_address(row.get("mac-address", "")) == normalized,
            "hosts",
        )
        _remove(
            "/queue/simple", _print("/queue/simple"),
            lambda row: row.get("name") in {f"queue_{username}", f"plan_{username}"},
            "queues",
        )
        _remove(
            "/ip/dhcp-server/lease", _print("/ip/dhcp-server/lease"),
            lambda row: normalize_mac_address(row.get("mac-address", "")) == normalized,
            "leases",
        )

        if router_info.get("lb_enabled") and client_ips:
            lb_rows = _print("/ip/firewall/address-list")
            _remove(
                "/ip/firewall/address-list", lb_rows,
                lambda row: (
                    row.get("list") == "LB_PAID"
                    and (
                        row.get("address") in client_ips
                        or f"PAID:{normalized}" in str(row.get("comment", "")).upper()
                    )
                ),
                "lb_paid",
            )

        remaining: dict[str, int] = {}

        def _verify(path: str, key: str, matches) -> None:
            rows = _print(path)
            if rows is None:
                remaining[key] = -1
                return
            count = sum(1 for row in rows if matches(row))
            if count:
                remaining[key] = count

        _verify(
            "/ip/hotspot/ip-binding", "bindings",
            lambda row: (normalize_mac_address(row.get("mac-address", "")) == normalized
                         and not is_reseller_block(row)),
        )
        _verify(
            "/ip/hotspot/active", "sessions",
            lambda row: (
                normalize_mac_address(row.get("mac-address", "")) == normalized
                or _matches_old_mac_username(row.get("user"))
            ),
        )
        _verify(
            "/ip/hotspot/user", "users",
            lambda row: _matches_old_mac_username(row.get("name")),
        )
        _verify(
            "/queue/simple", "queues",
            lambda row: row.get("name") in {f"queue_{username}", f"plan_{username}"},
        )

        # A connected phone immediately creates a new host row.  It is safe
        # only when RouterOS explicitly says it is neither authorized nor
        # bypassed; an absent flag is treated as unverifiable and fails closed.
        def _host_still_authorized(row: dict) -> bool:
            if normalize_mac_address(row.get("mac-address", "")) != normalized:
                return False
            authorized = str(row.get("authorized", "")).lower()
            bypassed = str(row.get("bypassed", "")).lower()
            return not (authorized in {"false", "no"} and bypassed in {"false", "no"})

        _verify("/ip/hotspot/host", "authorized_hosts", _host_still_authorized)

        if router_info.get("lb_enabled") and client_ips:
            _verify(
                "/ip/firewall/address-list", "lb_paid",
                lambda row: (
                    row.get("list") == "LB_PAID"
                    and (
                        row.get("address") in client_ips
                        or f"PAID:{normalized}" in str(row.get("comment", "")).upper()
                    )
                ),
            )

        if remaining or command_errors:
            return {
                "error": "Old device revocation could not be verified",
                "remaining": remaining,
                "command_errors": command_errors,
                "removed": removed,
            }
        return {"success": True, "removed": removed}
    finally:
        api.disconnect()


async def _cleanup_old_mac_with_retry(router_info: dict, old_mac: str) -> dict:
    """Two bounded attempts; enough for a transient RouterOS miss, not a load spike."""
    result: dict = {"error": "cleanup_not_attempted"}
    for attempt in range(2):
        try:
            result = await asyncio.to_thread(
                _cleanup_old_mac_from_router_sync, router_info, old_mac
            )
        except Exception as exc:
            result = {"error": f"cleanup_crashed: {exc}"}
            logger.warning(
                "[RECONNECT] Old MAC cleanup attempt %s crashed: %s",
                attempt + 1, exc,
            )
        if result.get("success"):
            return result
        if attempt == 0:
            await asyncio.sleep(0.5)
    return result


async def _provision_reconnected_mac_if_current(
    *,
    customer_id: int,
    router_id: int,
    target_mac: str,
    hotspot_payload: dict,
    customer_name: str,
    router_name: str,
) -> None:
    """Provision only if this MAC is still the customer's current device."""
    from app.db import database as database_module
    from app.services.hotspot_provisioning import provision_hotspot_customer

    async with _reconnect_lock(customer_id):
        async with database_module.async_session() as verify_db:
            current = await verify_db.get(Customer, customer_id)
            still_current = bool(
                current
                and current.router_id == router_id
                and current.status == CustomerStatus.ACTIVE
                and current.expiry
                and has_access_time(current, datetime.utcnow())
                and normalize_mac_address(current.mac_address or "") == target_mac
            )
            await verify_db.rollback()

        if not still_current:
            logger.info(
                "[RECONNECT] Skipping stale provisioning for customer %s MAC %s",
                customer_id, target_mac,
            )
            return

        try:
            result = await provision_hotspot_customer(
                customer_id=customer_id,
                router_id=router_id,
                hotspot_payload=hotspot_payload,
                action="self_service_reconnect",
            )
            if result.get("success"):
                logger.info(
                    "[RECONNECT] Customer %s (%s) provisioned on router %s",
                    customer_id, customer_name, router_name,
                )
            else:
                logger.error(
                    "[RECONNECT] Background provisioning failed for customer %s: %s",
                    customer_id, result.get("provisioning_error"),
                )
        except Exception as exc:
            logger.error(
                "[RECONNECT] Background provisioning error for customer %s: %s",
                customer_id, exc,
            )


# Shown on the reseller's Devices card for a device a customer added by typing
# a phone number on the portal (no code), so a stranger can be spotted.
PHONE_ADDED_DEVICE_NAME = "Added by phone"


@router.post("/api/public/reconnect")
async def reconnect_self_service(
    request: ReconnectRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    """
    Self-service reconnection for hotspot users whose session dropped.

    Provide EITHER a phone number (for M-Pesa customers) OR a code. The code
    can be a voucher, the plan's access code, or the M-Pesa receipt; it goes
    through the same path as ``/api/public/access-code/redeem``, so on a plan
    that covers several devices it adds this device instead of moving the plan
    away from another one.
    """
    from app.services.code_attempt_limiter import check_code_attempts, record_code_failure

    phone_raw = (request.phone or "").strip()
    voucher_code = (request.voucher_code or "").strip()

    if not phone_raw and not voucher_code:
        raise HTTPException(
            status_code=400,
            detail="Please enter your phone number or voucher code",
        )

    if not request.mac_address or not validate_mac_address(request.mac_address):
        raise HTTPException(status_code=400, detail="Invalid device identifier")

    router_obj = await get_router_by_id(db, request.router_id)
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    normalized_mac = normalize_mac_address(request.mac_address)
    check_code_attempts(request.router_id, normalized_mac)

    # Code takes priority when both are provided
    if voucher_code:
        from app.api.access_code_routes import redeem_code_on_device

        return await redeem_code_on_device(
            db,
            code=voucher_code,
            router_obj=router_obj,
            normalized_mac=normalized_mac,
            background_tasks=background_tasks,
        )

    if len(phone_raw) < 9:
        raise HTTPException(status_code=400, detail="Please enter a valid phone number")

    # Only the paying customer's own row can be restored by phone. Devices
    # sharing a plan carry the payer's phone too; matching them here let one
    # reconnect silently steal another device's slot.
    now = datetime.utcnow()
    phone_variants = _build_phone_variants(phone_raw)
    customer_stmt = (
        select(Customer)
        .options(selectinload(Customer.plan), selectinload(Customer.router))
        .where(
            Customer.phone.in_(phone_variants),
            Customer.router_id == request.router_id,
            Customer.subscription_owner_id.is_(None),
            Customer.status == CustomerStatus.ACTIVE,
            Customer.expiry.isnot(None),
            Customer.expiry > access_floor(now),
        )
        .order_by(Customer.expiry.desc())
    )
    # Every purchase on this number that still has access (paid time or
    # grace), latest-expiring first. Each one belongs to its own device.
    candidates = [
        c for c in (await db.execute(customer_stmt)).scalars().all()
        if has_access_time(c, now)
    ]

    if not candidates:
        record_code_failure(request.router_id, normalized_mac)
        db.add(ReconnectionAttempt(
            phone=phone_raw, mac_address=normalized_mac,
            router_id=request.router_id, success=False,
            failure_reason="no_active_subscription",
            created_at=datetime.utcnow(),
        ))
        await db.commit()
        raise HTTPException(
            status_code=404,
            detail="No active subscription found for this phone number on this network",
        )

    # (1) A purchase already bound to this device: restore that one. One number
    # may hold a plan per device in the house (TV, phones); reconnecting from
    # the phone must give the phone its own plan back, never the TV's.
    own = next(
        (
            c for c in candidates
            if c.mac_address and normalize_mac_address(c.mac_address) == normalized_mac
        ),
        None,
    )
    if own is not None:
        return await restore_customer_on_device(
            db,
            customer=own,
            router_obj=router_obj,
            normalized_mac=normalized_mac,
            lookup_key=phone_raw,
            background_tasks=background_tasks,
        )

    # (2) On a plan that covers several devices, a new device reconnecting by
    # phone is added alongside the customer's other devices instead of taking
    # the plan away from them (the one-slot swap that dropped TVs). It is
    # labelled "Added by phone" so the reseller can spot a stranger using a
    # known phone number. Only for paid time: sharing requires an unexpired
    # plan, so a customer in grace goes to the move rules below.
    from app.services.subscription_sharing import sharing_enabled_for_customer

    device_limit_exc: HTTPException | None = None
    shared = next(
        (
            c for c in candidates
            if c.mac_address
            and c.plan
            and c.plan.connection_type == ConnectionType.HOTSPOT
            and c.expiry > now
            and sharing_enabled_for_customer(c, c.plan)
        ),
        None,
    )
    if shared is not None:
        from app.api.access_code_routes import add_device_to_owner_plan

        shared_id = shared.id
        try:
            result = await add_device_to_owner_plan(
                db,
                owner=shared,
                router_id=request.router_id,
                normalized_mac=normalized_mac,
                device_name=PHONE_ADDED_DEVICE_NAME,
            )
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, dict) else {}
            if exc.status_code != 409 or detail.get("error") != "device_limit_reached":
                raise
            # Full: its main device may still move below if it is not in use.
            # The failed add rolled back, so reload the rows.
            device_limit_exc = exc
            candidates = [
                c for c in (await db.execute(customer_stmt)).scalars().all()
                if has_access_time(c, datetime.utcnow())
            ]
        else:
            db.add(ReconnectionAttempt(
                phone=phone_raw, mac_address=normalized_mac,
                router_id=request.router_id, customer_id=shared_id,
                success=True, created_at=datetime.utcnow(),
            ))
            await db.commit()
            return result

    # A plan already carrying more devices than its current limit (a group
    # whose plan was swapped by a single-device voucher) is a FULL multi-device
    # plan: nothing is added, and its main device may only move under the
    # rules below (never when online or paired to a TV).
    if device_limit_exc is None:
        from app.api.access_code_routes import add_device_to_owner_plan, attached_devices_full_exc
        from app.api.device_pairing import device_is_attached

        for c in candidates:
            # A device already holding a slot on such a plan comes back, the
            # same as on a healthy group.
            if (
                c.plan
                and c.plan.connection_type == ConnectionType.HOTSPOT
                and c.expiry > now
                and not sharing_enabled_for_customer(c, c.plan)
                and await device_is_attached(
                    db, owner_id=c.id, router_id=request.router_id, normalized_mac=normalized_mac,
                )
            ):
                owner_id = c.id
                result = await add_device_to_owner_plan(
                    db, owner=c, router_id=request.router_id, normalized_mac=normalized_mac,
                )
                db.add(ReconnectionAttempt(
                    phone=phone_raw, mac_address=normalized_mac,
                    router_id=request.router_id, customer_id=owner_id,
                    success=True, created_at=datetime.utcnow(),
                ))
                await db.commit()
                return result

        for c in candidates:
            if c.plan and not sharing_enabled_for_customer(c, c.plan):
                device_limit_exc = await attached_devices_full_exc(
                    db, owner=c, normalized_mac=normalized_mac,
                )
                if device_limit_exc is not None:
                    break

    # (3) Move a purchase whose device is not in use (a phone whose randomized
    # MAC rotated, a replaced phone, a plan never bound to a device).
    # (4) Otherwise refuse: never revoke a device that is in use.
    return await _move_idle_purchase_or_refuse(
        db,
        candidates=candidates,
        router_obj=router_obj,
        normalized_mac=normalized_mac,
        lookup_key=phone_raw,
        background_tasks=background_tasks,
        device_limit_exc=device_limit_exc,
    )


async def _move_idle_purchase_or_refuse(
    db: AsyncSession,
    *,
    candidates: list[Customer],
    router_obj: Router,
    normalized_mac: str,
    lookup_key: str,
    background_tasks: BackgroundTasks,
    device_limit_exc: HTTPException | None = None,
) -> dict:
    """Move the best idle purchase to this device, or raise 409.

    See app/services/device_entitlements.py for what "in use" means. Raises
    the multi-device ``device_limit_reached`` 409 (with the device list the
    portal shows) when a full shared plan was the reason, else
    ``plan_in_use_on_another_device``.
    """
    from app.services.device_entitlements import (
        assess_bound_devices,
        pick_blocker,
        pick_movable,
        plan_in_use_detail,
        router_probe_info,
    )

    candidates = [
        c for c in candidates
        if not c.mac_address or normalize_mac_address(c.mac_address) != normalized_mac
    ]
    if not candidates:
        raise HTTPException(status_code=404, detail="Active subscription not found")

    uses = await assess_bound_devices(
        db,
        candidates,
        router_id=router_obj.id,
        router_info=router_probe_info(router_obj),
    )
    chosen = pick_movable(candidates, uses, requesting_mac=normalized_mac)
    if chosen is not None:
        return await restore_customer_on_device(
            db,
            customer=chosen,
            router_obj=router_obj,
            normalized_mac=normalized_mac,
            lookup_key=lookup_key,
            background_tasks=background_tasks,
            expected_mac=uses[chosen.id].mac,
        )

    blocker = pick_blocker(candidates, uses, requesting_mac=normalized_mac)
    logger.info(
        "[RECONNECT] Refusing %s on router %s: every purchase is in use (%s)",
        normalized_mac, router_obj.id,
        ", ".join(f"{u.customer_id}:{u.mac}:{u.reason}" for u in uses.values()),
    )
    db.add(ReconnectionAttempt(
        phone=lookup_key, mac_address=normalized_mac,
        router_id=router_obj.id, customer_id=blocker.customer_id,
        success=False, failure_reason=f"plan_in_use:{blocker.reason}",
        old_mac_address=blocker.mac, created_at=datetime.utcnow(),
    ))
    await db.commit()
    if device_limit_exc is not None:
        raise device_limit_exc
    raise HTTPException(status_code=409, detail=plan_in_use_detail(blocker))


_UNCHECKED_MAC = object()


async def restore_customer_on_device(
    db: AsyncSession,
    *,
    customer: Customer,
    router_obj: Router,
    normalized_mac: str,
    lookup_key: str,
    background_tasks: BackgroundTasks,
    expected_mac: Any = _UNCHECKED_MAC,
) -> dict:
    """Put a paying customer's plan on ``normalized_mac``.

    If the customer's recorded device is a different MAC (new phone, or a
    randomized MAC), direct-API routers revoke and verify the old device before
    the database moves the entitlement to the new one.

    ``expected_mac`` is the device the caller judged idle (or None for "no
    device"). If the row is bound elsewhere by the time the lock is held, the
    move is refused rather than revoking a device nobody assessed.
    """
    customer_id = customer.id
    router_id = router_obj.id

    # The lookup above opened a read transaction.  Release it before waiting
    # for the per-customer lock or talking to RouterOS.
    await db.commit()

    async with _reconnect_lock(customer_id):
        current_stmt = (
            select(Customer)
            .options(selectinload(Customer.plan), selectinload(Customer.router))
            .where(Customer.id == customer_id)
            .with_for_update()
        )
        customer = (await db.execute(current_stmt)).scalar_one_or_none()
        if not customer or customer.router_id != router_id:
            await db.rollback()
            raise HTTPException(status_code=404, detail="Active subscription not found")
        if expected_mac is not _UNCHECKED_MAC:
            bound_now = (
                normalize_mac_address(customer.mac_address) if customer.mac_address else None
            )
            if bound_now not in (expected_mac, normalized_mac):
                await db.rollback()
                raise HTTPException(
                    status_code=409,
                    detail="This subscription was moved by another request. Please try again.",
                )

        now = datetime.utcnow()
        if (
            customer.status != CustomerStatus.ACTIVE
            or not customer.expiry
            or not has_access_time(customer, now)
        ):
            await db.rollback()
            raise HTTPException(status_code=404, detail="Active subscription not found")
        if not customer.plan:
            await db.rollback()
            raise HTTPException(status_code=400, detail="Customer has no plan assigned")

        if customer.plan.connection_type != ConnectionType.HOTSPOT:
            db.add(ReconnectionAttempt(
                phone=lookup_key, mac_address=normalized_mac,
                router_id=router_id, customer_id=customer.id,
                success=False, failure_reason="not_hotspot",
                created_at=now,
            ))
            await db.commit()
            raise HTTPException(
                status_code=400,
                detail="Reconnection is only available for WiFi/hotspot connections. "
                       "PPPoE connections reconnect automatically.",
            )

        current_router = customer.router or router_obj
        old_mac = normalize_mac_address(customer.mac_address) if customer.mac_address else None
        mac_changed = old_mac is not None and old_mac != normalized_mac
        mac_is_new = old_mac is None
        auth_method = getattr(current_router, "auth_method", None)
        use_radius = auth_method == RouterAuthMethod.RADIUS if auth_method else False

        router_info = {
            "ip": current_router.ip_address,
            "username": current_router.username,
            "password": current_router.password,
            "port": current_router.port,
            "name": current_router.name,
            "lb_enabled": bool(getattr(current_router, "lb_enabled", False)),
        }

        async def _find_conflict() -> Customer | None:
            result = await db.execute(
                select(Customer).where(
                    Customer.mac_address == normalized_mac,
                    Customer.user_id == current_router.user_id,
                    Customer.id != customer_id,
                )
            )
            return result.scalar_one_or_none()

        conflicting = await _find_conflict() if (mac_changed or mac_is_new) else None
        if (
            conflicting
            and conflicting.status == CustomerStatus.ACTIVE
            and conflicting.expiry
            and has_access_time(conflicting, now)
        ):
            db.add(ReconnectionAttempt(
                phone=lookup_key, mac_address=normalized_mac,
                router_id=router_id, customer_id=customer_id,
                success=False, failure_reason="mac_conflict_active",
                created_at=now,
            ))
            await db.commit()
            raise HTTPException(
                status_code=409,
                detail="This device is currently registered to another active account",
            )

        if mac_changed and not use_radius:
            # Keep the database pointing at the old device while revocation is
            # attempted.  No pooled DB connection is held during router I/O.
            await db.commit()
            cleanup_result = await _cleanup_old_mac_with_retry(router_info, old_mac)
            if not cleanup_result.get("success"):
                logger.error(
                    "[RECONNECT] Refusing customer %s move %s -> %s; cleanup failed: %s",
                    customer_id, old_mac, normalized_mac, cleanup_result,
                )
                db.add(ReconnectionAttempt(
                    phone=lookup_key, mac_address=normalized_mac,
                    router_id=router_id, customer_id=customer_id,
                    success=False, failure_reason="old_mac_cleanup_unverified",
                    old_mac_address=old_mac, created_at=datetime.utcnow(),
                ))
                await db.commit()
                raise HTTPException(
                    status_code=503,
                    detail="We could not safely move your active session. Please try again shortly.",
                )

            # Cross-worker compare-and-swap: another process may have moved the
            # customer while this worker was talking to RouterOS.
            customer = (await db.execute(current_stmt)).scalar_one_or_none()
            actual_mac = (
                normalize_mac_address(customer.mac_address)
                if customer and customer.mac_address else None
            )
            if not customer or actual_mac != old_mac:
                db.add(ReconnectionAttempt(
                    phone=lookup_key, mac_address=normalized_mac,
                    router_id=router_id, customer_id=customer_id,
                    success=False, failure_reason="concurrent_device_move",
                    old_mac_address=old_mac, created_at=datetime.utcnow(),
                ))
                await db.commit()
                raise HTTPException(
                    status_code=409,
                    detail="This subscription was moved by another request. Please try again.",
                )
            current_router = customer.router or current_router
            conflicting = await _find_conflict()

        if mac_changed or mac_is_new:
            if conflicting:
                conflicting.mac_address = None
                await db.flush()
            customer.mac_address = normalized_mac
            await db.flush()
            logger.info(
                "[RECONNECT] Customer %s MAC updated: %s → %s",
                customer_id, old_mac or "(none)", normalized_mac,
            )

        customer_name = customer.name
        plan_name = customer.plan.name
        # Access runs to the effective expiry (paid expiry + reseller grace).
        expiry = effective_expiry(customer)
        expiry_iso = expiry.isoformat()
        router_name = current_router.name

        db.add(ReconnectionAttempt(
            phone=lookup_key, mac_address=normalized_mac,
            router_id=router_id, customer_id=customer_id,
            success=True,
            old_mac_address=old_mac if (mac_changed or mac_is_new) else None,
            created_at=datetime.utcnow(),
        ))

        if use_radius:
            await db.commit()
            remaining = expiry - now
            return {
                "success": True,
                "message": "Your session has been restored. You should be connected shortly.",
                "customer_name": customer_name,
                "plan_name": plan_name,
                "expires_at": expiry_iso,
                "remaining_hours": round(remaining.total_seconds() / 3600, 1),
            }

        from app.services.hotspot_provisioning import build_hotspot_payload

        hotspot_payload = build_hotspot_payload(
            customer, customer.plan, current_router,
            comment=f"Self-service reconnect for {customer_name} ({lookup_key})",
        )
        await db.commit()

        # Response delivery comes first so kicking the captive-portal host for
        # the new MAC cannot swallow the success response.
        background_tasks.add_task(
            _provision_reconnected_mac_if_current,
            customer_id=customer_id,
            router_id=router_id,
            target_mac=normalized_mac,
            hotspot_payload=hotspot_payload,
            customer_name=customer_name,
            router_name=router_name,
        )

        remaining = expiry - now
        return {
            "success": True,
            "message": "You're back online! Your session has been restored.",
            "customer_name": customer_name,
            "plan_name": plan_name,
            "expires_at": expiry_iso,
            "remaining_hours": round(remaining.total_seconds() / 3600, 1),
            "mac_changed": mac_changed,
        }


@router.get("/api/public/plans/{router_id}")
async def get_public_plans(
    router_id: int,
    connection_type: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """
    Get available plans for a specific router (public, no auth required).
    Used by the captive portal to show plans to guests before they pay.
    Only returns the owner's plans that are offered on this specific router.
    """
    router_obj = await get_router_by_id(db, router_id)
    if not router_obj:
        raise HTTPException(status_code=404, detail="Router not found")

    visible_plans = await get_plans_cached(
        db, router_obj.user_id, connection_type, router_id=router_obj.id
    )
    all_plans = await get_plans_cached(
        db, router_obj.user_id, connection_type, include_hidden=True, router_id=router_obj.id
    )
    plans = select_portal_plans(
        visible_plans, all_plans, bool(getattr(router_obj, "emergency_active", False))
    )

    from app.db.models import PortalSettings

    sort_order_result = await db.execute(
        select(PortalSettings.plan_sort_order).where(
            PortalSettings.user_id == router_obj.user_id
        )
    )
    return sort_portal_plans(plans, sort_order_result.scalar_one_or_none())


@router.get("/api/public/ads")
async def get_public_ads(
    page: int = 1,
    per_page: int = 20,
    category: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """
    Network-wide Bitwave ads for captive portal display (public, no auth).
    Router-scoped and reseller ads only reach a portal through
    /api/public/portal/{identity}, which knows the router.
    """
    try:
        ads = await network_ads(db, limit=100)
        if category:
            ads = [a for a in ads if a.get("category") == category]
        page, per_page = max(page, 1), min(max(per_page, 1), 50)
        total = len(ads)
        offset = (page - 1) * per_page
        return {
            "ads": ads[offset:offset + per_page],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }
    except Exception as e:
        logger.error(f"Error fetching public ads: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch ads")
