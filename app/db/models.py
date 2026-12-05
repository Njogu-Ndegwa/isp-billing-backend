from sqlalchemy import Column, Integer, SmallInteger, String, Text, Enum, Date, DateTime, ForeignKey, Float, Boolean, BigInteger, DECIMAL, Index, UniqueConstraint, CheckConstraint, text
from sqlalchemy.ext.asyncio import AsyncAttrs
from sqlalchemy.orm import Session, relationship
from sqlalchemy import event
from datetime import datetime
import enum
from sqlalchemy import JSON
from app.db.database import Base  # Import Base from database.py

class MpesaTransactionStatus(enum.Enum):
    pending = "pending"
    completed = "completed"
    failed = "failed"
    expired = "expired"

class FailureSource(str, enum.Enum):
    CLIENT = "client"          # Customer-side: cancelled, insufficient funds, wrong PIN
    MPESA_API = "mpesa_api"    # Safaricom API: rejected STK push, auth failure, network error
    SERVER = "server"          # Our server: crash during callback processing, DB error
    TIMEOUT = "timeout"        # No response: STK push sent but no callback received

class UserRole(str, enum.Enum):
    ADMIN = "admin"
    RESELLER = "reseller"

class ConnectionType(str, enum.Enum):
    HOTSPOT = "hotspot"
    PPPOE = "pppoe"
    STATIC_IP = "static_ip"


class RouterAuthMethod(str, enum.Enum):
    """Authentication method used by a router for hotspot users"""
    DIRECT_API = "DIRECT_API"  # Current method - direct MikroTik API calls
    RADIUS = "RADIUS"          # New method - FreeRADIUS server

class CustomerStatus(str, enum.Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    PENDING = "pending"

class PaymentStatus(str, enum.Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    REFUNDED = "refunded"


class ProvisioningAttemptSource(str, enum.Enum):
    MPESA_TRANSACTION = "mpesa_transaction"
    CUSTOMER_PAYMENT = "customer_payment"
    SUBSCRIPTION_SHARE = "subscription_share"
    OUTAGE_COMPENSATION = "outage_compensation"


class ProvisioningAttemptEntrypoint(str, enum.Enum):
    HOTSPOT_PAYMENT = "hotspot_payment"
    HOTSPOT_RECONCILIATION = "hotspot_reconciliation"
    VOUCHER_DIRECT_API = "voucher_direct_api"
    MANUAL_TRANSACTION_PROVISION = "manual_transaction_provision"
    SUBSCRIPTION_SHARE = "subscription_share"
    OUTAGE_COMPENSATION = "outage_compensation"
    FREE_TRIAL = "free_trial"
    LOYALTY_REDEMPTION = "loyalty_redemption"


class ProvisioningState(str, enum.Enum):
    SCHEDULED = "scheduled"
    IN_PROGRESS = "in_progress"
    RETRY_PENDING = "retry_pending"
    ROUTER_UPDATED = "router_updated"
    FAILED = "failed"


# provisioning_attempts.delivered_via values (plain varchar, not a PG enum, so
# a future path needs no enum migration).
#   push     - the direct API push added the customer.
#   checkin  - the router's check-in applier added the binding itself (the
#              router reported it in c=, or, for an applier too old to send
#              c=, the server sent it an A line after the payment).
#   observed - the check-in saw the customer present on the router after the
#              push had given up (retry_pending/failed), but not via a binding
#              the check-in added: some other path (router agent, a retry, a
#              legacy binding) delivered it. Counted separately so the pilot
#              numbers credit the check-in only for what it actually did.
DELIVERED_VIA_PUSH = "push"
DELIVERED_VIA_CHECKIN = "checkin"
DELIVERED_VIA_OBSERVED = "observed"


class ProvisioningOnlineState(str, enum.Enum):
    UNKNOWN = "unknown"
    OFFLINE = "offline"
    ONLINE = "online"

class PaymentMethod(str, enum.Enum):
    CASH = "cash"
    MOBILE_MONEY = "mobile_money"
    BANK_TRANSFER = "bank_transfer"
    CARD = "card"
    OTHER = "other"

class CollectionMode(str, enum.Enum):
    DIRECT = "direct"
    SYSTEM_COLLECTED = "system_collected"

class DurationUnit(str, enum.Enum):
    MINUTES = "MINUTES"
    HOURS = "HOURS"
    DAYS = "DAYS"

class PlanType(str, enum.Enum):
    REGULAR = "regular"
    EMERGENCY = "emergency"
    SPECIAL_OFFER = "special_offer"
    FREE_TRIAL = "free_trial"

class FupAction(str, enum.Enum):
    THROTTLE = "throttle"
    BLOCK = "block"
    NOTIFY_ONLY = "notify_only"

class SubscriptionStatus(str, enum.Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    TRIAL = "trial"
    SUSPENDED = "suspended"

class InvoiceStatus(str, enum.Enum):
    PENDING = "pending"
    PAID = "paid"
    OVERDUE = "overdue"
    WAIVED = "waived"

class SubscriptionPaymentStatus(str, enum.Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_code = Column(BigInteger, unique=True, nullable=False)
    email = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(Enum(UserRole, name="userrole"), nullable=False)
    organization_name = Column(String, nullable=False)
    business_name = Column(String(255), nullable=True)
    support_phone = Column(String(20), nullable=True)
    # Router status SMS alert recipients (app/services/alert_contacts.py): up to
    # 3 mobile numbers. NULL/empty = alerts go to support_phone as before.
    alert_phones = Column(JSON, nullable=True)
    mpesa_shortcode = Column(String(20), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login_at = Column(DateTime, nullable=True)
    subscription_status = Column(
        Enum(SubscriptionStatus, name="subscriptionstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=SubscriptionStatus.TRIAL,
        server_default="trial"
    )
    subscription_expires_at = Column(DateTime, nullable=True)
    # End of an admin "Free setup time" window (SubscriptionFreeSetupGrant has
    # who pressed it). Until then the invoice, reminder and suspension jobs leave
    # this account alone; afterwards normal billing resumes. NULL = never granted.
    free_setup_until = Column(DateTime, nullable=True)
    # Country market (app/services/markets.py): fixes the reseller's operating
    # currency (plan prices, customer payments, revenue), how the platform
    # bills them and how they pay, plus language/timezone defaults. Plain
    # string, not a Postgres enum, so adding a market never needs ALTER TYPE.
    market_code = Column(String(2), nullable=False, default="KE", server_default="KE")
    # Per-reseller price in the market's subscription currency: replaces the
    # flat fee (flat markets) or the minimum charge (usage markets).
    subscription_price_override = Column(Float, nullable=True)
    # UI/SMS language; NULL means the market default.
    preferred_language = Column(String(10), nullable=True)
    # Where this account came from, captured on the visitor's FIRST landing by
    # the marketing site and sent with the signup. Source and campaign are
    # broken out as indexed columns so "signups by source" and revenue-by-
    # channel reports never have to dig through JSON; the rest of the payload —
    # click ids, referrer, landing path — stays in acquisition_details, and the
    # click ids are what allow uploading offline conversions back to Google and
    # TikTok so they optimise toward resellers who actually pay. NULL on every
    # account created before this shipped and on every admin-created account.
    acquisition_source = Column(String(120), nullable=True, index=True)
    acquisition_campaign = Column(String(190), nullable=True, index=True)
    acquisition_details = Column(JSON, nullable=True)
    # How this reseller's customer M-Pesa payments settle (app/services/
    # direct_settlement.py): 'direct' = STK push pays straight into the
    # reseller's own paybill/till/bank (PartyB), nothing held by the platform;
    # 'platform' = collected on the system paybill and paid out by scheduled
    # B2B. Accounts that existed when this shipped were migrated to 'platform'
    # (they opt in from the Account Statement); new signups default to
    # 'direct'. Plain string, not a Postgres enum.
    settlement_mode = Column(String(20), nullable=False, default="direct", server_default="direct")
    # Bumped whenever this account's existing sessions must stop working (a
    # password change or reset). Login tokens carry it as the "tv" claim and
    # app/services/staff_access.py rejects a token whose tv is behind. Tokens
    # issued before this column existed carry no tv and count as 0, so nobody
    # is logged out by the deploy itself.
    token_version = Column(Integer, nullable=False, default=0, server_default="0")

class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # A staff/admin login has its own recovery identity within the owner account.
    staff_id = Column(Integer, ForeignKey("reseller_staff.id", ondelete="CASCADE"), nullable=True)
    staff_token_version = Column(Integer, nullable=True)
    identity_email = Column(String(255), nullable=True)
    # sha256 hex of the raw token; the raw token only ever lives in the email link
    token_hash = Column(String(64), unique=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)

class Customer(Base):
    __tablename__ = "customers"
    __table_args__ = (
        UniqueConstraint("mac_address", "user_id", name="uq_customer_mac_per_reseller"),
        Index("ix_customers_status_expiry_user", "status", "expiry", "user_id"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, nullable=True)
    phone = Column(String, nullable=False)
    mac_address = Column(String)
    pppoe_username = Column(String)
    pppoe_password = Column(String)
    static_ip = Column(String)
    # Static-IP customers only: the device MAC the static IP is pinned to. The
    # router drops forwarded traffic from the IP with any other MAC, so a
    # neighbour who types in a paying customer's IP gets nothing. Deliberately
    # NOT mac_address — that column is the hotspot identity and drives hotspot
    # bindings, the bypass safety net and expiry cleanup.
    static_mac = Column(String(50), nullable=True)
    status = Column(Enum(CustomerStatus), nullable=False, default=CustomerStatus.INACTIVE)
    expiry = Column(DateTime)
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"))
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    plan = relationship("Plan")
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True)
    pending_update_data = Column(JSON, nullable=True)
    router = relationship("Router")
    # Location fields for mapping
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    location_captured_at = Column(DateTime, nullable=True)
    # C2B Paybill: 8-digit Luhn-validated account number a customer types
    # into the M-Pesa Paybill menu. Nullable during backfill; flipped to
    # NOT NULL once migrations/make_customer_account_number_not_null.py runs.
    account_number = Column(String(8), unique=True, nullable=True, index=True)
    # Overpayment credit; applied on next renewal before the customer must
    # top up. Replaced (not incremented) by the C2B handler. CHECK >= 0 at
    # DB level (see migrations/add_customer_wallet_credit.py).
    wallet_credit_kes = Column(Integer, nullable=False, default=0, server_default="0")
    # Standing grace period set by the reseller: access is cut at
    # expiry + grace instead of at expiry, without moving the paid expiry.
    # See app/services/customer_grace.py.
    grace_period_minutes = Column(Integer, nullable=False, default=0, server_default="0")
    # Per-customer override of the plan's device allowance (Plan.max_shared_users,
    # total devices including the owner's). NULL = use the plan's value.
    # See app/services/subscription_sharing.py max_devices_for_customer.
    max_devices_override = Column(Integer, nullable=True)
    # Pause / resume (app/services/customer_pause.py). While paused the
    # customer is INACTIVE, `expiry` is frozen at the pause moment (so nothing
    # reads it as paid time) and the unused paid time waits in
    # paused_remaining_seconds; resume sets expiry = now + that. NULL paused_at
    # means not paused. pause_resume_at is an optional auto-resume time.
    paused_at = Column(DateTime, nullable=True)
    paused_remaining_seconds = Column(Integer, nullable=True)
    pause_resume_at = Column(DateTime, nullable=True)
    # Online-time plans (app/services/online_time_credit.py): seconds added to
    # `expiry` while the device was away, so only time on the network counts.
    # Reset to 0 by every payment; capped per purchase.
    online_time_credit_seconds = Column(Integer, nullable=False, default=0, server_default="0")
    # PPPoE device lock (app/services/pppoe_device_lock.py): when on, the PPP
    # secret carries caller-id=<pppoe_bound_mac> so the login only works from
    # the customer's own CPE. The MAC is learned from the first session that
    # starts after pppoe_lock_learn_after (NULL = any session). Off by default.
    # pppoe_lock_applied_mac is what we last wrote to the router's caller-id
    # (NULL = nothing of ours there), so a lock we turned off gets cleared even
    # if the router was unreachable at the time.
    pppoe_device_lock = Column(Boolean, nullable=False, default=False, server_default="false")
    pppoe_bound_mac = Column(String(17), nullable=True)
    pppoe_bound_at = Column(DateTime, nullable=True)
    pppoe_lock_learn_after = Column(DateTime, nullable=True)
    pppoe_lock_applied_mac = Column(String(17), nullable=True)
    # Customer register details the reseller fills in (all optional). See
    # app/services/customer_profile.py. national_id is personal data: lists
    # and exports carry it masked, it is never logged.
    national_id = Column(String(32), nullable=True)
    email = Column(String(254), nullable=True)
    alt_phone = Column(String(32), nullable=True)
    address_line = Column(String(200), nullable=True)  # house / unit
    building = Column(String(120), nullable=True)  # building / estate
    installation_date = Column(Date, nullable=True)
    notes = Column(Text, nullable=True)
    # Nullable self-reference used by managed companion devices that share the
    # paying customer's subscription/expiry instead of buying their own plan.
    subscription_owner_id = Column(
        Integer,
        ForeignKey("customers.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    subscription_owner = relationship(
        "Customer",
        remote_side=[id],
        backref="shared_subscription_customers",
    )

@event.listens_for(Session, "before_flush")
def _active_customers_are_never_paused(session, _flush_context, _instances):
    """Invariant: an ACTIVE customer is not paused.

    Pause/resume (app/services/customer_pause.py) keep this themselves. Any
    other path that makes a paused customer ACTIVE -- in practice a payment
    (M-Pesa, paybill, voucher, cash activation) while paused -- ends the pause
    here and adds the paused paid time on top of the new expiry, so the
    customer never loses time they already paid for and the pause can never
    be left behind on a paying customer (which would deny them access).
    """
    for obj in list(session.new) + list(session.dirty):
        # status first: it is what was just changed (already loaded), so
        # paused_at is only read for customers turning ACTIVE.
        if (
            isinstance(obj, Customer)
            and obj.status == CustomerStatus.ACTIVE
            and obj.paused_at is not None
        ):
            from app.services.customer_pause import end_pause_on_activation

            end_pause_on_activation(obj)


class CustomerRating(Base):
    """Customer ratings/feedback after purchase - identified by phone number"""
    __tablename__ = "customer_ratings"
    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)  # Nullable to allow non-customers
    phone = Column(String, nullable=False, index=True)  # For lookup by phone
    rating = Column(Integer, nullable=False)  # 1-5 stars
    comment = Column(String(500), nullable=True)
    service_quality = Column(Integer, nullable=True)  # Optional: 1-5
    support_rating = Column(Integer, nullable=True)  # Optional: 1-5
    value_for_money = Column(Integer, nullable=True)  # Optional: 1-5
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    # Store location snapshot at time of rating
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    customer = relationship("Customer", backref="ratings")


class Plan(Base):
    __tablename__ = "plans"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, nullable=False)
    speed = Column(String, nullable=False)
    price = Column(Integer, nullable=False)
    duration_value = Column(Integer, nullable=False)
    duration_unit = Column(Enum(DurationUnit), nullable=False)
    connection_type = Column(Enum(ConnectionType), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    router_profile = Column(String)
    plan_type = Column(
        Enum(PlanType, name="plantype", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=PlanType.REGULAR,
        server_default="regular"
    )
    is_hidden = Column(Boolean, nullable=False, default=False, server_default="false")
    badge_text = Column(String(100), nullable=True)
    original_price = Column(Integer, nullable=True)
    valid_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    data_cap_mb = Column(BigInteger, nullable=True)
    fup_action = Column(
        Enum(FupAction, name="fupaction", values_callable=lambda e: [x.value for x in e]),
        nullable=True,
    )
    fup_throttle_profile = Column(String(100), nullable=True)
    # Window the data cap applies to: "plan" = the whole paid period (resets on
    # renewal; the original behaviour and the default for every existing plan),
    # "daily" = usage since the last local daily reset (settings.FUP_DAILY_RESET_HOUR),
    # with throttled/blocked customers restored at the reset.
    fup_period = Column(String(16), nullable=False, default="plan", server_default="plan")
    # Total customers/devices allowed on one paid subscription. 1 = no sharing.
    max_shared_users = Column(Integer, nullable=False, default=1, server_default="1")
    # Routers this plan is offered on, e.g. [12, 47]. NULL means "every router the
    # owner has" — that is the pre-existing behaviour and stays the default, so no
    # existing plan changes when this column is added. An empty list is normalised
    # back to NULL on write and read as "all routers": a plan must never silently
    # vanish from every portal and stop earning. See app/services/plan_cache.py.
    router_ids = Column(JSON, nullable=True)
    # Free-trial plans only (plan_type=free_trial): True lets each device claim
    # the trial once; False lets it claim again after the previous trial ends.
    trial_once_per_customer = Column(Boolean, nullable=False, default=True, server_default="true")

class FreeTrialClaim(Base):
    """One row per free-trial plan claimed from the captive portal.

    The once-per-customer rule is checked against this table rather than
    customer_payments, because deleting a customer nulls its payments'
    customer_id and would otherwise make the device eligible again.
    """
    __tablename__ = "free_trial_claims"
    __table_args__ = (
        Index("ix_free_trial_claims_plan_mac", "plan_id", "mac_address"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"), nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="SET NULL"), nullable=True)
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="SET NULL"), nullable=True)
    payment_id = Column(Integer, ForeignKey("customer_payments.id", ondelete="SET NULL"), nullable=True)
    mac_address = Column(String(50), nullable=False)
    # Match key, not a dialable number: the last 9 digits (see free_trial.py).
    phone = Column(String(32), nullable=True, index=True)
    claimed_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class LoyaltySettings(Base):
    """A reseller's loyalty points programme (app/services/loyalty.py).

    Off by default. Only payments made after ``enabled_at`` earn, and a
    settings change only affects future earning.
    """
    __tablename__ = "loyalty_settings"
    user_id = Column(Integer, ForeignKey("users.id"), primary_key=True)
    enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    enabled_at = Column(DateTime, nullable=True)
    # "per_kes" (floor(amount / kes_per_point)) or "per_purchase".
    earn_mode = Column(String(16), nullable=False, default="per_kes", server_default="per_kes")
    kes_per_point = Column(Integer, nullable=False, default=10, server_default="10")
    points_per_purchase = Column(Integer, nullable=False, default=1, server_default="1")
    # {"<plan_id>": points}; replaces the mode's points for that plan, 0 = earns nothing.
    plan_points = Column(JSON, nullable=True)
    # [{"plan_id": int, "points_cost": int}], 1 to 3 rows.
    rewards = Column(JSON, nullable=True)
    expiry_days = Column(Integer, nullable=False, default=90, server_default="90")
    min_paid_amount = Column(Float, nullable=False, default=0, server_default="0")
    max_redemptions_per_day = Column(Integer, nullable=False, default=1, server_default="1")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class LoyaltyLedger(Base):
    """Every points movement for one (reseller, phone key).

    kind: earn | redeem | expire | adjust. ``points`` is signed. Rows that add
    points (earn, positive adjust) carry ``remaining`` and ``expires_at`` so
    spending and expiry take the oldest points first. The balance is the sum
    of ``remaining`` over rows that have not expired.
    """
    __tablename__ = "loyalty_ledger"
    __table_args__ = (
        Index("ix_loyalty_ledger_user_phone", "user_id", "phone_key"),
        Index("ix_loyalty_ledger_expires_at", "expires_at"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    # Match key, not a dialable number: the last 9 digits (free_trial._phone_match_key).
    phone_key = Column(String(16), nullable=False)
    kind = Column(String(16), nullable=False)
    points = Column(Integer, nullable=False)
    remaining = Column(Integer, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    # Exactly-once: one earn per payment (and the redemption's own payment).
    customer_payment_id = Column(
        Integer, ForeignKey("customer_payments.id", ondelete="SET NULL"),
        nullable=True, unique=True,
    )
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="SET NULL"), nullable=True)
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"), nullable=True)
    note = Column(String(255), nullable=True)
    created_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class LoyaltyCode(Base):
    """One-time SMS code that lets a device that never paid see and spend points."""
    __tablename__ = "loyalty_codes"
    __table_args__ = (
        Index("ix_loyalty_codes_user_phone", "user_id", "phone_key"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    phone_key = Column(String(16), nullable=False)
    mac = Column(String(50), nullable=False)
    code_hash = Column(String(64), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    attempts = Column(Integer, nullable=False, default=0, server_default="0")
    used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

class Payment(Base):
    __tablename__ = "payments"
    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    amount = Column(Integer, nullable=False)
    days_paid_for = Column(Integer, nullable=False)
    paid_on = Column(DateTime, default=datetime.utcnow)
    customer = relationship("Customer")

class CustomerCharge(Base):
    """Installation debt, independent of wallet, service and platform accounting."""
    __tablename__ = "customer_charges"
    id = Column(Integer, primary_key=True)
    # Immutable tenant/actor snapshots deliberately survive account deletion.
    owner_id = Column(Integer, nullable=False, index=True)
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="SET NULL"), nullable=True, index=True)
    customer_id_snapshot = Column(Integer, nullable=False)
    customer_name_snapshot = Column(String(255), nullable=False)
    description = Column(String(200), nullable=False)
    original_minor = Column(BigInteger, nullable=False)
    currency = Column(String(3), nullable=False, default="KES", server_default="KES")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    __table_args__ = (
        CheckConstraint("original_minor > 0", name="ck_customer_charge_positive"),
        CheckConstraint("currency = 'KES'", name="ck_customer_charge_currency"),
    )


class CustomerChargeEvent(Base):
    __tablename__ = "customer_charge_events"
    id = Column(Integer, primary_key=True)
    charge_id = Column(Integer, ForeignKey("customer_charges.id"), nullable=False, index=True)
    owner_id = Column(Integer, nullable=False)
    actor_id = Column(Integer, nullable=False)
    kind = Column(String(20), nullable=False)
    delta_minor = Column(BigInteger, nullable=False)
    reason = Column(String(500), nullable=False)
    external_reference = Column(String(120), nullable=True)
    reverses_event_id = Column(Integer, ForeignKey("customer_charge_events.id"), nullable=True, unique=True)
    idempotency_key = Column(String(80), nullable=False)
    request_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    __table_args__ = (
        UniqueConstraint("owner_id", "idempotency_key", name="uq_charge_event_request"),
        CheckConstraint("kind IN ('charge', 'external_payment', 'waiver', 'reversal')", name="ck_charge_event_kind"),
        CheckConstraint("delta_minor != 0", name="ck_charge_event_nonzero"),
        CheckConstraint("(kind = 'reversal' AND reverses_event_id IS NOT NULL) OR (kind != 'reversal' AND reverses_event_id IS NULL)", name="ck_charge_event_reversal"),
        CheckConstraint("kind = 'reversal' OR (kind = 'charge' AND delta_minor > 0) OR (kind IN ('external_payment', 'waiver') AND delta_minor < 0)", name="ck_charge_event_sign"),
    )


class CustomerPayment(Base):
    __tablename__ = "customer_payments"
    id = Column(Integer, primary_key=True, autoincrement=True)
    # Nullable so that deleting a customer preserves the payment history (SET NULL, not CASCADE DELETE)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    amount = Column(Float, nullable=False)
    payment_method = Column(Enum(PaymentMethod), nullable=False, default=PaymentMethod.CASH)
    payment_reference = Column(String(100), nullable=True)
    payment_date = Column(DateTime, default=datetime.utcnow)
    days_paid_for = Column(Integer, nullable=False)
    # Snapshot of the plan purchased in THIS payment. Customer.plan_id is
    # overwritten on every purchase, so it cannot be used for history.
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"), nullable=True)
    # Snapshot of the router that earned this payment, for per-router payout
    # attribution. Same reasoning as plan_id: Customer.router_id follows the
    # customer, so a customer moving sites would otherwise drag their whole
    # payment history — and the money owed for it — to the new router's till.
    # NULL means unattributed (pre-dates this column, or customer deleted) and
    # is paid out to the reseller's default method.
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="SET NULL"), nullable=True)
    status = Column(Enum(PaymentStatus), default=PaymentStatus.COMPLETED)
    notes = Column(String(500), nullable=True)
    # Snapshot of customer name at payment time — preserved after customer deletion
    customer_name = Column(String(255), nullable=True)
    lipay_tx_no = Column(String(255), nullable=True)
    collection_mode = Column(
        Enum(CollectionMode, name="collectionmode",
             values_callable=lambda e: [x.value for x in e]),
        nullable=True,
    )
    counts_as_revenue = Column(Boolean, nullable=False, default=True, server_default="true")
    # Router port the paying customer's device was seen on around payment time.
    # Stamped asynchronously by the port-attribution background job; NULL means
    # unattributed (customer offline at stamping time, no MAC on file, or the
    # payment predates port tracking).
    port_name = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    customer = relationship("Customer", backref="customer_payments")
    reseller = relationship("User", backref="received_payments", foreign_keys=[reseller_id])


class ResellerFinancials(Base):
    __tablename__ = "reseller_financials"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    total_revenue = Column(Float, default=0.00)
    total_customers = Column(Integer, default=0)
    active_customers = Column(Integer, default=0)
    last_payment_date = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    # One-time correction applied when historical payment rows were lost due to
    # cascading deletes. Always >= 0. Repaired via /api/admin/repair-balance.
    balance_correction = Column(Float, default=0.0, nullable=False)
    balance_corrected_at = Column(DateTime, nullable=True)
    # How often the scheduled B2B job pays this reseller out: 'daily'
    # (default), 'weekly', 'monthly', 'custom' (every payout_interval_days
    # days), or 'manual' (self-service only). Plain string, not a Postgres
    # enum — see the 2026-07-18 b2btransactionstatus enum incident for why
    # new values must never require an ALTER TYPE.
    payout_frequency = Column(String(10), nullable=False, default="daily", server_default="daily")
    payout_interval_days = Column(Integer, nullable=True)
    user = relationship("User", backref="financials")

class Subscription(Base):
    __tablename__ = "subscriptions"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    status = Column(
        Enum(SubscriptionStatus, name="subscriptionstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=SubscriptionStatus.TRIAL,
    )
    current_period_start = Column(DateTime, nullable=True)
    current_period_end = Column(DateTime, nullable=True)
    trial_ends_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    user = relationship("User", backref="subscription")

    # Legacy columns kept for migration compatibility
    is_active = Column(Boolean, nullable=True)
    paid_on = Column(DateTime, nullable=True)
    expires_on = Column(DateTime, nullable=True)
    plan_type = Column(String, nullable=True)
    cost = Column(Float, nullable=True)


class SubscriptionInvoice(Base):
    __tablename__ = "subscription_invoices"
    __table_args__ = (
        UniqueConstraint("user_id", "period_start", name="uq_subscription_invoice_user_period"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    period_start = Column(DateTime, nullable=False)
    period_end = Column(DateTime, nullable=False)
    hotspot_revenue = Column(Float, nullable=False, default=0)
    hotspot_charge = Column(Float, nullable=False, default=0)
    pppoe_user_count = Column(Integer, nullable=False, default=0)
    pppoe_charge = Column(Float, nullable=False, default=0)
    gross_charge = Column(Float, nullable=False, default=0)
    final_charge = Column(Float, nullable=False, default=0)
    # Currency of every money column on this invoice (and of its payments).
    currency = Column(String(3), nullable=False, default="KES", server_default="KES")
    # Copy of the pricing rule the charge was computed with, so a later price
    # or market change never rewrites what an old invoice meant.
    pricing_rule = Column(JSON, nullable=True)
    status = Column(
        Enum(InvoiceStatus, name="invoicestatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=InvoiceStatus.PENDING,
    )
    due_date = Column(DateTime, nullable=False)
    paid_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    user = relationship("User", backref="subscription_invoices")


class SubscriptionPayment(Base):
    __tablename__ = "subscription_payments"
    id = Column(Integer, primary_key=True, autoincrement=True)
    invoice_id = Column(Integer, ForeignKey("subscription_invoices.id"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    amount = Column(Float, nullable=False)
    payment_method = Column(String(50), nullable=False, default="mpesa")
    payment_reference = Column(String(255), nullable=True)
    mpesa_checkout_request_id = Column(String(255), nullable=True, unique=True, index=True)
    phone_number = Column(String(20), nullable=True)
    currency = Column(String(3), nullable=False, default="KES", server_default="KES")
    # Card payments (payment_method='card'): the PayAfrica reference (PAF-...)
    # returned when the Paystack checkout was created, and the hosted
    # checkout link handed to the reseller. payment_reference holds our own
    # external reference (SUBCARD-...) until the payment is confirmed.
    provider_reference = Column(String(120), nullable=True, unique=True, index=True)
    checkout_url = Column(String(500), nullable=True)
    # why M-Pesa did not take the payment (app/services/mpesa_results.py)
    failure_reason = Column(String(255), nullable=True)
    status = Column(
        Enum(SubscriptionPaymentStatus, name="subscriptionpaymentstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=SubscriptionPaymentStatus.PENDING,
    )
    created_at = Column(DateTime, default=datetime.utcnow)
    user = relationship("User", backref="subscription_payments")
    invoice = relationship("SubscriptionInvoice", backref="payments")


class Router(Base):
    __tablename__ = "routers"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    name = Column(String, nullable=False)
    identity = Column(String, nullable=True, unique=True)  # MikroTik system identity for frontend lookup
    ip_address = Column(String, nullable=False)
    username = Column(String, nullable=False)
    password = Column(String, nullable=False)
    port = Column(Integer, nullable=False, default=8728)
    created_at = Column(DateTime, default=datetime.utcnow)
    # RADIUS authentication fields (new - does not affect existing routers)
    auth_method = Column(
        Enum(RouterAuthMethod, name="routerauthmethod"), 
        nullable=False, 
        default=RouterAuthMethod.DIRECT_API,
        server_default="DIRECT_API"
    )
    radius_secret = Column(String(255), nullable=True)  # Shared secret for RADIUS
    radius_nas_identifier = Column(String(100), nullable=True)  # NAS-Identifier for this router
    payment_methods = Column(JSON, nullable=False, server_default='["mpesa", "voucher"]')
    pppoe_ports = Column(JSON, nullable=True)  # e.g. ["ether4", "ether5"]
    plain_ports = Column(JSON, nullable=True)  # e.g. ["ether6", "ether7"]
    dual_ports = Column(JSON, nullable=True)   # e.g. ["ether3"] — PPPoE + Hotspot on same port
    # Multi-WAN PCC load balancing (hotspot-safe; see app/services/mikrotik_lb.py).
    # lb_config shape: {"wan_ports": ["ether1", "ether2"], "applied_at": iso8601}.
    # lb_config survives a disable so re-enabling reuses the same WAN ports.
    lb_enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    lb_config = Column(JSON, nullable=True)
    lb_applied_at = Column(DateTime, nullable=True)
    last_status = Column(Boolean, nullable=True)
    last_checked_at = Column(DateTime, nullable=True)
    last_online_at = Column(DateTime, nullable=True)
    last_status_source = Column(String(50), nullable=True)
    availability_checks = Column(Integer, nullable=False, default=0, server_default="0")
    availability_successes = Column(Integer, nullable=False, default=0, server_default="0")
    emergency_active = Column(Boolean, nullable=False, default=False, server_default="false")
    emergency_message = Column(String(500), nullable=True)
    # Anti-tethering. New routers default to ON (provisioning installs the
    # rules in the setup script). server_default stays "false" so existing
    # rows and raw-SQL inserts are unchanged -- no migration. A router added
    # by hand (POST /api/routers/create) gets no rules and sets False itself.
    hotspot_sharing_blocked = Column(Boolean, nullable=False, default=True, server_default="false")
    # Opt-in per router: when true, paid-user provisioning that can't be pushed over
    # the WireGuard tunnel is queued for the router to PULL over an outbound HTTPS
    # check-in instead. Intended only for flaky/Starlink-fed routers. Default false
    # keeps every other router on the existing push-only path, untouched.
    # Opt-in per router: paid provisioning that can't be pushed over the tunnel is
    # instead handed to the secondary-server pull service for the router to fetch.
    # The queue itself lives on the secondary server; the old box keeps only this flag.
    pull_channel_enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    # Fleet command agent; separate from the retired secondary pull service so
    # enabling the new channel can never reactivate the legacy 8443 handoff.
    router_agent_enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    # Outbound command-agent telemetry is deliberately separate from
    # ``last_status``: a router can have working customer internet while its
    # WireGuard/L2TP management tunnel is unavailable.
    agent_last_seen_at = Column(DateTime, nullable=True)
    agent_tunnel_state = Column(String(20), nullable=True)
    agent_version = Column(String(20), nullable=True)
    # Management tunnel the router actually uses when it is not the one its
    # ip_address range implies. "sstp" = RouterOS 6 router moved off L2TP/IPsec
    # onto the Hetzner SSTP server; it keeps its 10.0.100.x address, so without
    # this flag it would be counted as L2TP. NULL = infer from ip_address.
    management_tunnel = Column(String(20), nullable=True)
    # When management_tunnel was last changed: ops health compares the router's
    # payments and reachability before vs after this moment ("did the fix work").
    management_tunnel_changed_at = Column(DateTime, nullable=True)
    # The router removes its own expired hotspot customers (the "expiry reaper"
    # scheduler, app/services/expiry_reaper_script.py). While true, the server
    # cleanup waits a short grace past expiry before acting, so it is the
    # backstop rather than the first responder. Set by scripts/expiry_reaper_install.py.
    expiry_reaper_enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    # When the reaper was (last) installed: before/after comparison for the pilot.
    expiry_reaper_installed_at = Column(DateTime, nullable=True)
    # Who removes this router's expired hotspot customers, as decided by the
    # enrolment job (app/services/expiry_reaper_enrol.py): "router" (the reaper)
    # or "server" (cleanup job only, e.g. hAP lite class boards). NULL = not
    # decided yet. The reason says why ("small board hAP lite", "installed").
    expiry_reaper_mode = Column(String(10), nullable=True)
    expiry_reaper_reason = Column(String(120), nullable=True)
    expiry_reaper_checked_at = Column(DateTime, nullable=True)
    # Standard router runtime, installed by app/services/standard_runtime_enrol.py.
    # Check-in applier: when it was installed (NULL = not by the installer, or
    # not yet), why not / what happened last ("small board hAP lite",
    # "unreachable", "installed"), and when the installer last looked.
    checkin_installed_at = Column(DateTime, nullable=True)
    checkin_install_reason = Column(String(120), nullable=True)
    checkin_checked_at = Column(DateTime, nullable=True)
    # Management-tunnel watchdog: same, plus which variant ("sstp" / "wg").
    mgmt_watchdog_installed_at = Column(DateTime, nullable=True)
    mgmt_watchdog_kind = Column(String(10), nullable=True)
    mgmt_watchdog_reason = Column(String(120), nullable=True)
    mgmt_watchdog_checked_at = Column(DateTime, nullable=True)
    # On by default, per-router opt-out: when true, the owner gets an inbox message
    # (and an SMS charged to their credits, when phone+balance allow) when the
    # router stays offline past a debounce threshold and again when it comes back
    # online. The *_notified_at stamps throttle repeats (and the offline stamp marks
    # the current outage as announced) so a flapping router cannot flood the inbox.
    status_alerts_enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    status_alert_delay_minutes = Column(Integer, nullable=False, default=15, server_default="15")
    online_notified_at = Column(DateTime, nullable=True)
    offline_notified_at = Column(DateTime, nullable=True)
    # Anti-spam daily budget for status alerts (router_status_alerts): local
    # (EAT) day 'YYYY-MM-DD' and how many offline/online/unstable messages this
    # router has produced that day. Capped at MAX_STATUS_ALERTS_PER_ROUTER_PER_DAY.
    status_alerts_day = Column(String(10), nullable=True)
    status_alerts_sent_today = Column(Integer, nullable=False, default=0, server_default="0")
    # Overload alerts (router_overload_alerts): one per level per local day.
    overload_warning_notified_at = Column(DateTime, nullable=True)
    overload_critical_notified_at = Column(DateTime, nullable=True)
    # SNMP CPU monitoring: set by scripts/router_snmp_rollout.py once SNMP is
    # enabled and verified on the router; the poller only reads enrolled routers.
    snmp_enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    cpu_load = Column(Integer, nullable=True)
    cpu_checked_at = Column(DateTime, nullable=True)
    # Expired PPPoE customers stay connected in a walled state and every web
    # page redirects to the payment portal (app/services/pppoe_expired_redirect.py).
    # Off by default; toggled per router by the owner, which applies or removes
    # the RouterOS side. _config holds what was applied (pool, proxy port, the
    # proxy-access syntax this RouterOS accepts, whether we enabled /ip proxy).
    pppoe_expired_redirect = Column(Boolean, nullable=False, default=False, server_default="false")
    pppoe_expired_redirect_config = Column(JSON, nullable=True)
    # New PPPoE customers registered on this router start with the device lock
    # on (Customer.pppoe_device_lock). Existing customers are never changed.
    pppoe_lock_new_customers = Column(Boolean, nullable=False, default=False, server_default="false")
    payment_method_id = Column(Integer, ForeignKey("reseller_payment_methods.id"), nullable=True)
    assigned_payment_method = relationship("ResellerPaymentMethod", back_populates="routers")

class ProvisioningLog(Base):
    __tablename__ = "provisioning_logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    # Nullable since the ops-health monitor (2026-09): the safety net logs one
    # "safety_net_binding_removed" row per router with no customer. Startup
    # migration: run_ops_health_migrations() in main.py (DROP NOT NULL).
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True)
    attempt_id = Column(Integer, ForeignKey("provisioning_attempts.id"), nullable=True)
    mac_address = Column(String(50), nullable=True)
    action = Column(String, nullable=False)
    status = Column(String, nullable=False)
    error = Column(String(255))
    details = Column(String(255))
    log_date = Column(DateTime, default=datetime.utcnow)


class ProvisioningAttempt(Base):
    __tablename__ = "provisioning_attempts"
    __table_args__ = (
        UniqueConstraint("source_table", "source_pk", name="uq_provisioning_attempt_source"),
        Index("idx_provisioning_attempt_state_updated", "provisioning_state", "updated_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=False, index=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True, index=True)
    mac_address = Column(String(50), nullable=True, index=True)
    source_table = Column(
        Enum(
            ProvisioningAttemptSource,
            name="provisioningattemptsource",
            values_callable=lambda enum_cls: [item.value for item in enum_cls],
        ),
        nullable=False,
    )
    source_pk = Column(Integer, nullable=False)
    external_reference = Column(String(255), nullable=True, index=True)
    entrypoint = Column(
        Enum(
            ProvisioningAttemptEntrypoint,
            name="provisioningattemptentrypoint",
            values_callable=lambda enum_cls: [item.value for item in enum_cls],
        ),
        nullable=False,
    )
    provisioning_state = Column(
        Enum(
            ProvisioningState,
            name="provisioningstate",
            values_callable=lambda enum_cls: [item.value for item in enum_cls],
        ),
        nullable=False,
        default=ProvisioningState.SCHEDULED,
        server_default=ProvisioningState.SCHEDULED.value,
    )
    online_state = Column(
        Enum(
            ProvisioningOnlineState,
            name="provisioningonlinestate",
            values_callable=lambda enum_cls: [item.value for item in enum_cls],
        ),
        nullable=False,
        default=ProvisioningOnlineState.UNKNOWN,
        server_default=ProvisioningOnlineState.UNKNOWN.value,
    )
    attempt_count = Column(Integer, nullable=False, default=0, server_default="0")
    last_error = Column(String(255), nullable=True)
    last_attempt_at = Column(DateTime, nullable=True)
    router_updated_at = Column(DateTime, nullable=True)
    last_online_at = Column(DateTime, nullable=True)
    # Which path got the customer onto the router: 'push' (direct API),
    # 'checkin' (the check-in applier added the binding) or 'observed' (the
    # check-in saw the customer present after the push gave up, via a binding
    # it did not add). See DELIVERED_VIA_* above. NULL on rows from before
    # 2026-09-26 and on other paths (PPPoE, router agent).
    # Startup migration: run_checkin_delivery_migrations() in main.py.
    delivered_via = Column(String(16), nullable=True)
    # When access was first confirmed (push: router_updated_at; check-in: the
    # report that showed the MAC). access_seen_at - created_at = payment->access.
    access_seen_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class RouterCommand(Base):
    """Durable, idempotent command delivered by an outbound router agent.

    The action script contains no authentication token.  The authenticated
    router-facing endpoint wraps it with an acknowledgement for the owning
    router when it is delivered.
    """

    __tablename__ = "router_commands"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_router_commands_idempotency_key"),
        Index(
            "idx_router_commands_router_state_available",
            "router_id",
            "state",
            "available_at",
        ),
        Index("idx_router_commands_attempt", "provisioning_attempt_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    router_id = Column(
        Integer,
        ForeignKey("routers.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    customer_id = Column(
        Integer,
        ForeignKey("customers.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    provisioning_attempt_id = Column(
        Integer,
        ForeignKey("provisioning_attempts.id", ondelete="SET NULL"),
        nullable=True,
    )
    idempotency_key = Column(String(128), nullable=False)
    command_type = Column(String(32), nullable=False)
    action_script = Column(Text, nullable=False)
    metadata_json = Column(JSON, nullable=True)
    state = Column(String(20), nullable=False, default="pending", server_default="pending")
    available_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)
    delivery_count = Column(Integer, nullable=False, default=0, server_default="0")
    failure_count = Column(Integer, nullable=False, default=0, server_default="0")
    first_delivered_at = Column(DateTime, nullable=True)
    last_delivered_at = Column(DateTime, nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    acknowledgement_source = Column(String(20), nullable=True)
    last_error = Column(String(500), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

class RouterCheckinAction(Base):
    """One fixed action a router runs when it next checks in (2026-11-14).

    The router's check-in applier (``checkin_applier_script``, v3) runs only
    the actions it has fixed code for; the server sends an action letter and
    numbers, never script text. ``action`` is one of
    ``router_checkin_actions.ACTIONS``. Lifecycle and the exactly-once rules
    for ``reboot`` live in ``app/services/router_checkin_actions.py``.
    Startup migration: run_router_checkin_action_migrations() in main.py.
    """

    __tablename__ = "router_checkin_actions"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_router_checkin_actions_key"),
        Index("idx_router_checkin_actions_router_state", "router_id", "state"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    # No FK: rows are history and must never block deleting a router.
    router_id = Column(Integer, nullable=False)
    action = Column(String(32), nullable=False)
    state = Column(String(20), nullable=False, default="pending", server_default="pending")
    idempotency_key = Column(String(128), nullable=False)
    requested_by_user_id = Column(Integer, nullable=True)
    reason = Column(String(500), nullable=True)
    delivery_count = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    delivered_at = Column(DateTime, nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    last_error = Column(String(255), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class MpesaTransaction(Base):
    __tablename__ = "mpesa_transactions"
    id = Column(Integer, primary_key=True, index=True)
    checkout_request_id = Column(String(255), unique=True, nullable=False, index=True)
    phone_number = Column(String(20), nullable=False)
    amount = Column(DECIMAL(10, 2), nullable=False)
    reference = Column(String(255), nullable=False)
    lipay_tx_no = Column(String(255), nullable=True)  # <-- Add this line
    status = Column(Enum(MpesaTransactionStatus), default=MpesaTransactionStatus.pending)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    # Keep ownership and router attribution when the customer is deleted.
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="SET NULL"), nullable=True)
    # Snapshot of the plan purchased in THIS transaction. Customer.plan_id is
    # overwritten on every purchase, so it cannot be used for history.
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"), nullable=True)
    # Snapshot who collected this transaction. Router payment-method assignments
    # can change before a delayed callback/reconciliation arrives, so payout
    # accounting must not infer this from the router's current configuration.
    collection_mode = Column(
        Enum(CollectionMode, name="collectionmode",
             values_callable=lambda e: [x.value for x in e]),
        nullable=True,
    )
    merchant_request_id = Column(String(255), nullable=True)
    mpesa_receipt_number = Column(String(255), nullable=True)
    result_code = Column(String(50), nullable=True)
    result_desc = Column(String(500), nullable=True)
    failure_source = Column(
        Enum(
            FailureSource,
            name="failuresource",
            values_callable=lambda enum_cls: [item.value for item in enum_cls]
        ),
        nullable=True
    )
    transaction_date = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class BandwidthSnapshot(Base):
    __tablename__ = "bandwidth_snapshots"
    id = Column(Integer, primary_key=True, autoincrement=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True)
    total_upload_bps = Column(BigInteger, default=0)
    total_download_bps = Column(BigInteger, default=0)
    avg_upload_bps = Column(Float, default=0)
    avg_download_bps = Column(Float, default=0)
    active_queues = Column(Integer, default=0)  # combined hotspot hosts + PPPoE sessions (legacy field; kept for back-compat)
    active_hotspot_users = Column(Integer, default=0)  # hotspot-only host count at snapshot time (authorized + bypassed)
    active_sessions = Column(Integer, default=0)
    # Interface-based counters for accurate averaging
    interface_rx_bytes = Column(BigInteger, default=0)
    interface_tx_bytes = Column(BigInteger, default=0)
    # Per-snapshot byte deltas from managed user queues. These are interval
    # counters, not lifetime counters, and let dashboards split usage by access
    # type without adding a separate time-series table.
    hotspot_upload_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    hotspot_download_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    pppoe_upload_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    pppoe_download_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    recorded_at = Column(DateTime, default=datetime.utcnow, index=True)


class RouterHealth(Base):
    """Latest health reading per router (app/services/router_health.py).

    Written by the push agent (every ~2 min) and the SNMP pilot poller; read by
    the dashboard CPU dial and the CPU overload alerts. Kept off the hot
    ``routers`` row on purpose.
    """
    __tablename__ = "router_health"

    router_id = Column(Integer, ForeignKey("routers.id", ondelete="CASCADE"), primary_key=True)
    source = Column(String(10), nullable=False)
    sampled_at = Column(DateTime, nullable=False)
    cpu_load = Column(Integer, nullable=True)
    memory_free_bytes = Column(BigInteger, nullable=True)
    memory_total_bytes = Column(BigInteger, nullable=True)
    storage_free_bytes = Column(BigInteger, nullable=True)
    storage_total_bytes = Column(BigInteger, nullable=True)
    uptime_seconds = Column(BigInteger, nullable=True)
    routeros_version = Column(String(40), nullable=True)
    board_name = Column(String(60), nullable=True)
    wan_link_downs = Column(BigInteger, nullable=True)


class RouterMetricBucket(Base):
    """Bounded history of router health for graphs (router_metric_history.py).

    ``router_health`` keeps only the latest reading, so the dashboard could show
    a CPU number but never a curve. Each health sample is folded into two tiers
    of buckets — 5-minute (kept ~1 day) and 1-hour (kept ~1 week) — so a router
    costs at most a few hundred narrow rows, whatever its push cadence. Sums
    and counts (not averages) are stored so that folding is a plain increment.

    Written in the same short session as ``router_health`` (inside a savepoint,
    so a history failure never loses the latest reading). Pruned with the
    bandwidth history. No surrogate id: the primary key is the only index.
    """
    __tablename__ = "router_metric_buckets"

    router_id = Column(Integer, ForeignKey("routers.id", ondelete="CASCADE"),
                       primary_key=True, autoincrement=False)
    step_seconds = Column(SmallInteger, primary_key=True, autoincrement=False)
    bucket_start = Column(DateTime, primary_key=True)
    cpu_samples = Column(SmallInteger, nullable=False, default=0, server_default="0")
    cpu_sum = Column(Integer, nullable=False, default=0, server_default="0")
    cpu_max = Column(SmallInteger, nullable=True)
    # Memory in use, percent of total (0-100), from free/total in the sample.
    mem_samples = Column(SmallInteger, nullable=False, default=0, server_default="0")
    mem_sum = Column(Integer, nullable=False, default=0, server_default="0")
    mem_max = Column(SmallInteger, nullable=True)
    # Reboots are placed in the bucket the router booted in (now - uptime);
    # WAN link drops in the bucket of the report that counted them.
    reboots = Column(SmallInteger, nullable=False, default=0, server_default="0")
    link_drops = Column(Integer, nullable=False, default=0, server_default="0")


class RouterCpuBucket(Base):
    """Fleet CPU per router model, one row per 5-minute bucket per
    (board_name, RouterOS major) (app/services/router_cpu_history.py).

    Built from the samples that already reach ``router_health``; each router
    counts once per bucket (its mean over the bucket), so a router that pushes
    every minute weighs the same as one that pushes every two. Feeds the admin
    "CPU by router model" chart, which is how a release or a fleet-wide router
    script change is checked for CPU regressions.
    """
    __tablename__ = "router_cpu_buckets"

    bucket_start = Column(DateTime, primary_key=True)
    board_name = Column(String(60), primary_key=True)
    ros_major = Column(String(4), primary_key=True)
    routers = Column(Integer, nullable=False, default=0)
    samples = Column(Integer, nullable=False, default=0)
    # Sum of per-router means; mean CPU = cpu_mean_sum / routers.
    cpu_mean_sum = Column(Float, nullable=False, default=0.0)
    # Highest single sample seen in the bucket.
    cpu_peak = Column(Integer, nullable=False, default=0)
    # Routers whose bucket mean was >= 80%, and routers with any sample >= 95%.
    routers_ge80 = Column(Integer, nullable=False, default=0)
    routers_peak_ge95 = Column(Integer, nullable=False, default=0)
    # Per-router means in ten 10%-wide bins ([0,10) ... [90,100]), for percentiles.
    hist = Column(JSON, nullable=False, default=list)


class RouterUsageBucket(Base):
    """Per-router 5-minute ledger of bytes credited to customers.

    Written by ``record_usage`` in the SAME transaction that credits a
    customer's usage period, so the dashboard's usage bars are the sum of the
    per-customer numbers by construction — one source of truth. Replaces the
    snapshot bar fields (still summed for pre-cutover history) and the
    in-memory push bank, which lost bytes on restart and double-counted when
    the poller raced the push channel (bars at 2.9%-182% of real traffic,
    2026-07-30).
    """
    __tablename__ = "router_usage_buckets"
    __table_args__ = (
        UniqueConstraint("router_id", "bucket_start", name="uq_router_usage_bucket"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=False, index=True)
    bucket_start = Column(DateTime, nullable=False, index=True)
    hotspot_upload_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    hotspot_download_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    pppoe_upload_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    pppoe_download_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class CustomerUsageBucket(Base):
    """Per-customer hourly ledger of bytes credited (2026-09-26).

    Written by ``record_usage`` in the same transaction that credits the
    customer's period, like ``RouterUsageBucket`` — so "top users over the last
    hour / today / 7 days / 30 days" is a sum over real credited usage for any
    window, instead of lifetime router counters (which ranked customers who
    expired months ago at the top). ``router_id`` is the router the usage was
    credited on. Retention: see ``CUSTOMER_USAGE_BUCKET_RETENTION_DAYS``.
    """
    __tablename__ = "customer_usage_buckets"
    __table_args__ = (
        UniqueConstraint("customer_id", "bucket_start", name="uq_customer_usage_bucket"),
        Index("ix_customer_usage_buckets_router_start", "router_id", "bucket_start"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=False, index=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True)
    bucket_start = Column(DateTime, nullable=False, index=True)
    upload_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    download_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class UserBandwidthUsage(Base):
    """Track cumulative bandwidth usage per user for top downloaders.

    ``upload_bytes`` / ``download_bytes`` keep the latest cumulative router
    counter (legacy semantics, used by existing UIs).  ``last_upload_bytes`` /
    ``last_download_bytes`` record the *previous* sample so the snapshot job
    can compute reset-safe deltas and add them into ``CustomerUsagePeriod``.
    """
    __tablename__ = "user_bandwidth_usage"
    id = Column(Integer, primary_key=True, autoincrement=True)
    mac_address = Column(String(50), index=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    queue_name = Column(String(100))
    target_ip = Column(String(50))
    upload_bytes = Column(BigInteger, default=0)
    download_bytes = Column(BigInteger, default=0)
    last_upload_bytes = Column(BigInteger, default=0, server_default="0")
    last_download_bytes = Column(BigInteger, default=0, server_default="0")
    max_limit = Column(String(50))
    last_updated = Column(DateTime, default=datetime.utcnow, index=True)


class CustomerUsagePeriod(Base):
    """Per-customer billing-period bandwidth aggregate, anchored to ``customer.expiry``.

    A new row is opened on each renewal (payment that extends ``expiry``) and the
    previous row is closed.  ``cap_mb_snapshot`` and ``fup_action_snapshot``
    capture the plan's FUP settings *at the time the period opened* so mid-period
    plan changes don't corrupt history.
    """
    __tablename__ = "customer_usage_periods"
    __table_args__ = (
        UniqueConstraint("customer_id", "period_start", name="uq_customer_period_start"),
        Index("ix_customer_usage_periods_customer_open", "customer_id", "closed_at"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=False, index=True)
    period_start = Column(DateTime, nullable=False, index=True)
    period_end = Column(DateTime, nullable=False)
    upload_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    download_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    total_bytes = Column(BigInteger, default=0, server_default="0", nullable=False)
    cap_mb_snapshot = Column(BigInteger, nullable=True)
    fup_action_snapshot = Column(
        Enum(FupAction, name="fupaction", values_callable=lambda e: [x.value for x in e]),
        nullable=True,
    )
    fup_triggered_at = Column(DateTime, nullable=True)
    fup_action_taken = Column(
        Enum(FupAction, name="fupaction", values_callable=lambda e: [x.value for x in e]),
        nullable=True,
    )
    fup_reverted_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    customer = relationship("Customer", backref="usage_periods")


class UsageCapWatchState(Base):
    """Durable scheduler state for lightweight capped-usage polling.

    Usage totals intentionally stay in ``user_bandwidth_usage`` and
    ``customer_usage_periods``.  This table only decides when a capped customer
    should next be sampled and records poll/enforcement failures.
    """
    __tablename__ = "usage_cap_watch_state"
    __table_args__ = (
        UniqueConstraint("customer_id", name="uq_usage_cap_watch_customer"),
        Index("ix_usage_cap_watch_due", "next_poll_at", "router_id"),
        Index("ix_usage_cap_watch_router_due", "router_id", "next_poll_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=False, index=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=False, index=True)
    queue_key = Column(String(100), nullable=True, index=True)
    next_poll_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    last_polled_at = Column(DateTime, nullable=True)
    poll_interval_seconds = Column(Integer, nullable=False, default=300, server_default="300")
    poll_tier = Column(String(32), nullable=False, default="normal", server_default="normal")
    consecutive_errors = Column(Integer, nullable=False, default=0, server_default="0")
    backoff_until = Column(DateTime, nullable=True, index=True)
    locked_at = Column(DateTime, nullable=True)
    locked_by = Column(String(64), nullable=True)
    last_error = Column(String(500), nullable=True)
    last_enforcement_attempt_at = Column(DateTime, nullable=True)
    last_enforcement_error = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    customer = relationship("Customer", backref="usage_cap_watch_state")
    router = relationship("Router")


# ========================================
# ADS MODELS
# ========================================

class VoucherStatus(str, enum.Enum):
    AVAILABLE = "available"
    REDEEMED = "redeemed"
    EXPIRED = "expired"
    DISABLED = "disabled"


class VoucherType(str, enum.Enum):
    SALE = "sale"
    COMPENSATION = "compensation"


class AdBadgeType(str, enum.Enum):
    HOT = "hot"
    NEW = "new"
    SALE = "sale"

class AdClickType(str, enum.Enum):
    VIEW_DETAILS = "view_details"
    CALL = "call"
    WHATSAPP = "whatsapp"

class Voucher(Base):
    __tablename__ = "vouchers"
    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(9), unique=True, nullable=False, index=True)  # 8 digits (new) or legacy "XXXX-XXXX"
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"), nullable=True)  # NULL once the plan is deleted
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    status = Column(
        Enum(VoucherStatus, name="voucherstatus", values_callable=lambda e: [x.value for x in e]),
        nullable=False, default=VoucherStatus.AVAILABLE
    )
    voucher_type = Column(
        Enum(VoucherType, name="vouchertype", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=VoucherType.SALE,
        server_default=VoucherType.SALE.value,
    )
    batch_id = Column(String(36), nullable=True, index=True)
    redeemed_by = Column(Integer, ForeignKey("customers.id"), nullable=True)
    redeemed_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    plan = relationship("Plan")
    router = relationship("Router")
    user = relationship("User", backref="vouchers")
    customer = relationship("Customer", foreign_keys=[redeemed_by])


class Advertiser(Base):
    __tablename__ = "advertisers"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    business_name = Column(String(150), nullable=True)
    phone_number = Column(String(20), nullable=False)
    email = Column(String(100), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    ads = relationship("Ad", back_populates="advertiser")

class Ad(Base):
    __tablename__ = "ads"
    id = Column(Integer, primary_key=True, autoincrement=True)
    # Optional since hero ads (2026-10): a reseller's own promo has no advertiser.
    advertiser_id = Column(Integer, ForeignKey("advertisers.id"), nullable=True)
    title = Column(String(150), nullable=False)
    description = Column(String(500), nullable=True)
    # Optional for a video ad, whose still frame is poster_url.
    image_url = Column(String(500), nullable=True)
    seller_name = Column(String(100), nullable=False)
    seller_location = Column(String(200), nullable=True)
    phone_number = Column(String(20), nullable=False)
    whatsapp_number = Column(String(20), nullable=True)
    price = Column(String(50), nullable=True)
    price_value = Column(Float, nullable=True)
    badge_type = Column(Enum(AdBadgeType, name="adbadgetype"), nullable=True)
    badge_text = Column(String(50), nullable=True)
    category = Column(String(50), nullable=True)
    is_active = Column(Boolean, default=True, index=True)
    priority = Column(Integer, default=0, index=True)
    views_count = Column(Integer, default=0)
    clicks_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True, index=True)

    # --- hero ads (2026-10): see app/services/ad_serving.py ---------------
    # placement: "hero" (rotates in the portal's photo hero, plays on the
    # M-Pesa wait and success screens) or "local" (the shops row / legacy
    # showcase). Values are plain strings, not PG enums, so adding one later
    # needs no type migration.
    placement = Column(String(20), nullable=False, default="local", server_default="local")
    media_type = Column(String(10), nullable=False, default="image", server_default="image")
    video_url = Column(String(500), nullable=True)
    poster_url = Column(String(500), nullable=True)
    image_fit = Column(String(10), nullable=False, default="cover", server_default="cover")
    bg_color = Column(String(9), nullable=True)
    # slot: "platform" (Bitwave sells it, network-wide or targeted),
    # "reseller" (a reseller sold it on their own routers), "house" (the
    # reseller's own free promo).
    slot = Column(String(10), nullable=False, default="platform", server_default="platform")
    # NULL owner = Bitwave. A reseller only ever sees and edits their own.
    owner_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    # NULL = every router of the owner (every router in the network for a
    # Bitwave ad); otherwise only these router ids.
    router_ids = Column(JSON, nullable=True)
    # pending -> approved | rejected. Nothing reaches a portal unapproved.
    # server_default "approved" only backfills ads that predate approval;
    # every new ad is written with an explicit status.
    status = Column(String(12), nullable=False, default="pending", server_default="approved", index=True)
    review_note = Column(String(300), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    reviewed_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    starts_at = Column(DateTime, nullable=True)

    advertiser = relationship("Advertiser", back_populates="ads")


class AdEvent(Base):
    """One row per ad per placement per device per day: an impression or a tap.

    Append-only and de-duplicated by the unique key below (inserted with ON
    CONFLICT DO NOTHING), so a portal load never updates a shared ads row —
    the old views_count/clicks_count increments did, on every load, which is
    the hot-row pattern behind the pool lock convoys. It also stops one phone
    refreshing the portal from inflating what an advertiser is billed for.
    """
    __tablename__ = "ad_events"
    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    ad_id = Column(Integer, nullable=False, index=True)
    event_type = Column(String(12), nullable=False)          # impression | click
    click_type = Column(String(20), nullable=False, default="", server_default="")
    placement = Column(String(20), nullable=False)           # hero | wait_screen | success_page | local
    device_key = Column(String(64), nullable=False)          # MAC when known, else the portal's device id
    router_identity = Column(String(100), nullable=True, index=True)
    day = Column(String(10), nullable=False)                  # UTC date, YYYY-MM-DD
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    __table_args__ = (
        UniqueConstraint(
            "ad_id", "event_type", "click_type", "placement", "device_key", "day",
            name="uq_ad_event_daily",
        ),
        Index("ix_ad_events_day", "day"),
    )


class AdSale(Base):
    """An ad a reseller sold to a local business, paid through Bitwave.

    One row per sold ad (slot "reseller"). The business pays Bitwave's own
    paybill by STK push; Bitwave keeps 20% and the reseller's 80% joins their
    normal payout balance once the paid weeks start running. See
    app/services/ad_sales.py.

    ad_id has no foreign key on purpose (like ad_events): money records must
    outlive an ad that is later deleted.
    """
    __tablename__ = "ad_sales"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ad_id = Column(Integer, nullable=False, unique=True, index=True)
    reseller_user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    business_name = Column(String(150), nullable=False)
    # Normalised 2547XXXXXXXX / 2541XXXXXXXX: who gets the M-Pesa prompt.
    business_phone = Column(String(20), nullable=False)
    price_per_week = Column(Integer, nullable=False)       # whole KES
    weeks = Column(Integer, nullable=False)                # weeks in the first order
    # Paid weeks that have not started running yet (paid before approval).
    weeks_banked = Column(Integer, nullable=False, default=0, server_default="0")
    # When the running paid period last stopped showing (paused, Show Ads off, or
    # an old pending status). NULL = the clock is running. Coming back moves
    # ads.expires_at out by the time it was off (app/services/ad_sales.py).
    off_since = Column(DateTime, nullable=True)
    # Total time given back so far, in seconds.
    off_seconds_total = Column(Integer, nullable=False, default=0, server_default="0")
    # The shop's read-only link: report, and the pay button while a payment is due.
    share_token = Column(String(48), nullable=False, unique=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AdSalePayment(Base):
    """One M-Pesa prompt for a sold ad, and the money it brought in.

    Prompts for the same order (the first sale, or one renewal) share
    order_key: resending a prompt adds a row with the same key. The first
    paid row of an order is the payment; a later paid row on the same key is
    a duplicate and is flagged for refund, never credited.

    Money is whole KES. bitwave_fee = floor(amount * 20 / 100) and
    reseller_share = amount - bitwave_fee (the remainder goes to the reseller).
    credited_at is set when the paid weeks start running; only then does
    reseller_share count towards the reseller's payout balance and
    bitwave_fee towards Bitwave's earnings.
    """
    __tablename__ = "ad_sale_payments"
    id = Column(Integer, primary_key=True, autoincrement=True)
    sale_id = Column(Integer, ForeignKey("ad_sales.id"), nullable=False, index=True)
    ad_id = Column(Integer, nullable=False, index=True)
    reseller_user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    kind = Column(String(10), nullable=False)               # initial | renewal
    order_key = Column(String(40), nullable=False, index=True)
    weeks = Column(Integer, nullable=False)
    price_per_week = Column(Integer, nullable=False)
    amount = Column(Integer, nullable=False)
    bitwave_fee = Column(Integer, nullable=False)
    reseller_share = Column(Integer, nullable=False)
    phone = Column(String(20), nullable=False)
    # awaiting_payment -> paid | failed | timed_out (a late success callback
    # still turns failed/timed_out into paid: the money is real).
    status = Column(String(20), nullable=False, default="awaiting_payment", index=True)
    checkout_request_id = Column(String(128), nullable=True, unique=True)
    merchant_request_id = Column(String(128), nullable=True)
    mpesa_receipt = Column(String(64), nullable=True, unique=True)
    result_desc = Column(String(255), nullable=True)
    paid_at = Column(DateTime, nullable=True)
    is_duplicate = Column(Boolean, nullable=False, default=False, server_default="false")
    credited_at = Column(DateTime, nullable=True, index=True)
    # None | due | refunded. Never automatic: an admin refunds by hand and
    # records it here.
    refund_status = Column(String(10), nullable=True, index=True)
    refund_reason = Column(String(300), nullable=True)
    # What the shop gets back. NULL = the whole amount (a payment that never ran).
    # Otherwise refund_amount = reseller_recovery + bitwave_refund_part, set once
    # when an ad that has run is stopped with whole days unused.
    refund_amount = Column(Integer, nullable=True)
    refund_unused_days = Column(Integer, nullable=True)
    reseller_recovery = Column(Integer, nullable=True)
    bitwave_refund_part = Column(Integer, nullable=True)
    # The reseller_transaction_charges row that recovers reseller_recovery. No
    # foreign key, like ad_id: money records outlive what they point at.
    recovery_charge_id = Column(Integer, nullable=True)
    refunded_at = Column(DateTime, nullable=True)
    refunded_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    requested_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AdReviewEvent(Base):
    """Append-only history of an ad's status: approve, reject, auto_approve,
    takedown. Remembers takedowns so an edit can't put an ad back live."""
    __tablename__ = "ad_review_events"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ad_id = Column(Integer, nullable=False, index=True)
    owner_user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    slot = Column(String(10), nullable=False)
    action = Column(String(20), nullable=False)
    actor_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    note = Column(String(300), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

class AdClick(Base):
    __tablename__ = "ad_clicks"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ad_id = Column(Integer, ForeignKey("ads.id"), nullable=False, index=True)
    click_type = Column(Enum(AdClickType, name="adclicktype"), nullable=False)
    device_id = Column(String(100), nullable=True)
    user_agent = Column(String(500), nullable=True)
    session_id = Column(String(100), nullable=True, index=True)
    referrer = Column(String(100), nullable=True)
    mac_address = Column(String(50), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    ad = relationship("Ad")

class AdImpression(Base):
    __tablename__ = "ad_impressions"
    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(String(100), nullable=True)
    session_id = Column(String(100), nullable=True, index=True)
    placement = Column(String(100), nullable=True)
    ad_ids = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class ProvisioningTokenStatus(str, enum.Enum):
    PENDING = "pending"
    PROVISIONED = "provisioned"
    EXPIRED = "expired"


class ProvisioningToken(Base):
    __tablename__ = "provisioning_tokens"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    token = Column(String(64), unique=True, nullable=False, index=True)
    router_name = Column(String, nullable=False)
    identity = Column(String, nullable=False)
    vpn_type = Column(String(20), nullable=False, server_default="wireguard")
    wireguard_ip = Column(String(15), nullable=False)
    ssid = Column(String(100), nullable=False, default="Bitwave WiFi")
    router_admin_password = Column(String, nullable=False, default="admin")
    wg_private_key = Column(String, nullable=True)
    wg_public_key = Column(String, nullable=True)
    l2tp_username = Column(String, nullable=True)
    l2tp_password = Column(String, nullable=True)
    # Set only for RouterOS 6 tokens created while PROVISION_MGMT_TO_HETZNER:
    # the router then gets an SSTP management tunnel to Hetzner (login
    # sstp-<identity>). NULL = no SSTP block in the script.
    sstp_username = Column(String, nullable=True)
    sstp_password = Column(String, nullable=True)
    # Management tunnel chosen at token creation: "wireguard" (RouterOS 7,
    # wg-hz to Hetzner wg2) or "sstp" (RouterOS 6, sstp-hetzner) when
    # PROVISION_MGMT_TO_HETZNER was on -- the router's ONLY tunnel. NULL = the
    # legacy layout (AWS primary + Hetzner insurance/standby). Copied to
    # routers.management_tunnel on /complete.
    management_tunnel = Column(String(20), nullable=True)
    server_wg_pubkey = Column(String, nullable=True)
    server_public_ip = Column(String(45), nullable=False)
    payment_methods = Column(JSON, nullable=False, server_default='["mpesa", "voucher"]')
    # Opt-in flag for the legacy v6 RouterBOARD split-filesystem workaround.
    # When True (and vpn_type == "l2tp"), the .rsc generator points the hotspot
    # html-directory at `flash/hotspot` so our custom login.html survives reboot
    # on hEX / hAP / RB-series boards whose root filesystem is RAM-backed
    # (tmpfs) and only `flash/` is NAND-persistent. When False (default), we use
    # plain `hotspot` -- the safe path that works on CHR, x86, and on every v6
    # board whose RouterOS build uses a unified persistent filesystem. v7 always
    # ignores this flag because v7 has a unified filesystem on all platforms.
    is_routerboard = Column(Boolean, nullable=False, server_default="false", default=False)
    status = Column(
        Enum(ProvisioningTokenStatus, name="provisioningtokenstatus", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=ProvisioningTokenStatus.PENDING,
        server_default="pending"
    )
    created_at = Column(DateTime, default=datetime.utcnow)
    provisioned_at = Column(DateTime, nullable=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=True)


class RouterLogSeverity(str, enum.Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class RouterLogEntry(Base):
    """Notable router log entries persisted for historical tracking."""
    __tablename__ = "router_log_entries"
    id = Column(Integer, primary_key=True, autoincrement=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=False, index=True)
    topic = Column(String(50), nullable=False, index=True)
    message = Column(String(1000), nullable=False)
    username = Column(String(255), nullable=True, index=True)
    severity = Column(
        Enum(RouterLogSeverity, name="routerlogseverity", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=RouterLogSeverity.INFO,
    )
    router_timestamp = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    router = relationship("Router")


class RouterAvailabilityCheck(Base):
    """Per-poll router reachability history used for uptime reporting."""
    __tablename__ = "router_availability_checks"
    __table_args__ = (
        Index("idx_router_availability_router_checked", "router_id", "checked_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    # RESTRICT (not CASCADE) — router deletion must explicitly clean these rows
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="RESTRICT"), nullable=False, index=True)
    checked_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    is_online = Column(Boolean, nullable=False, index=True)
    source = Column(String(50), nullable=False, default="unknown")

    router = relationship("Router")


class RouterPublicContact(Base):
    """A router reaching us over the public internet instead of its tunnel.

    Router scripts call through the management tunnel first and fall back to
    public HTTPS only when it fails, so a call here proves the site was online
    while its tunnel was not (2026-10-12: routers 448 and 351 kept calling for
    75 minutes while every tunnel check failed). Kept apart from
    router_availability_checks on purpose: those rows mean "we could manage
    the router", and a dozen readers treat a success there that way.
    """
    __tablename__ = "router_public_contacts"
    __table_args__ = (
        Index("idx_router_public_contacts_router_at", "router_id", "contacted_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    # No FK: rows are pruned with availability history and must never block
    # deleting a router.
    router_id = Column(Integer, nullable=False)
    contacted_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    source = Column(String(30), nullable=False)


# ========================================
# RESELLER PAYMENT METHODS
# ========================================

class ResellerPaymentMethodType(str, enum.Enum):
    BANK_ACCOUNT = "bank_account"
    MPESA_PAYBILL = "mpesa_paybill"
    # Buy Goods merchant till — B2B receiver identifier type 2, paid via
    # CommandID BusinessBuyGoods (a paybill is type 4 / BusinessPayBill).
    MPESA_TILL = "mpesa_till"
    MPESA_PAYBILL_WITH_KEYS = "mpesa_paybill_with_keys"
    ZENOPAY = "zenopay"
    MTN_MOMO = "mtn_momo"
    FAPSHI = "fapshi"


class ZenoPayTransactionStatus(str, enum.Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class MtnMomoTransactionStatus(str, enum.Enum):
    PENDING = "pending"
    SUCCESSFUL = "successful"
    FAILED = "failed"


class FapshiTransactionStatus(str, enum.Enum):
    CREATED = "created"
    PENDING = "pending"
    SUCCESSFUL = "successful"
    FAILED = "failed"
    EXPIRED = "expired"


class ResellerPaymentMethod(Base):
    """Payment method configured by a reseller, assignable to individual routers."""
    __tablename__ = "reseller_payment_methods"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    method_type = Column(
        Enum(ResellerPaymentMethodType, name="resellerpaymentmethodtype",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
    )
    label = Column(String(100), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True, server_default="true")

    # Bank Account fields
    bank_paybill_number = Column(String(20), nullable=True)
    bank_account_number = Column(String(50), nullable=True)

    # M-Pesa Paybill without API keys
    mpesa_paybill_number = Column(String(20), nullable=True)

    # M-Pesa Buy Goods till (payout destination, no account number)
    mpesa_till_number = Column(String(20), nullable=True)

    # M-Pesa Paybill/Till with API keys (encrypted at rest)
    mpesa_shortcode = Column(String(20), nullable=True)
    mpesa_passkey_encrypted = Column(String(500), nullable=True)
    mpesa_consumer_key_encrypted = Column(String(500), nullable=True)
    mpesa_consumer_secret_encrypted = Column(String(500), nullable=True)

    # ZenoPay (Tanzania)
    zenopay_api_key_encrypted = Column(String(500), nullable=True)
    zenopay_account_id = Column(String(100), nullable=True)

    # MTN Mobile Money (Collection / RequestToPay)
    mtn_api_user = Column(String(64), nullable=True)
    mtn_api_key_encrypted = Column(String(500), nullable=True)
    mtn_subscription_key_encrypted = Column(String(500), nullable=True)
    mtn_target_environment = Column(String(50), nullable=True)  # sandbox | mtnuganda | mtnghana | ...
    mtn_base_url = Column(String(255), nullable=True)  # https://sandbox.momodeveloper.mtn.com or prod host
    mtn_currency = Column(String(10), nullable=True)   # EUR for sandbox, UGX/GHS/... for prod

    # Fapshi (Cameroon Mobile Money / Orange Money)
    fapshi_api_user = Column(String(100), nullable=True)
    fapshi_api_key_encrypted = Column(String(500), nullable=True)
    fapshi_environment = Column(String(20), nullable=True)  # sandbox | live

    # M-Pesa C2B Paybill registration. Populated by POST /api/payment-methods/{id}/register-c2b,
    # which calls Daraja's /mpesa/c2b/v1/registerurl with the reseller's own credentials.
    # Only meaningful for method_type == MPESA_PAYBILL_WITH_KEYS — paybill-only resellers
    # use the platform's shared shortcode and never register their own URLs.
    c2b_validation_url = Column(String(500), nullable=True)
    c2b_confirmation_url = Column(String(500), nullable=True)
    c2b_registered_at = Column(DateTime, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", backref="payment_methods")
    routers = relationship("Router", back_populates="assigned_payment_method")


class ZenoPayTransaction(Base):
    """Tracks ZenoPay payment lifecycle (analogous to MpesaTransaction)."""
    __tablename__ = "zenopay_transactions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    order_id = Column(String(255), unique=True, nullable=False, index=True)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True, index=True)
    amount = Column(DECIMAL(10, 2), nullable=False)
    status = Column(
        Enum(ZenoPayTransactionStatus, name="zenopaytransactionstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=ZenoPayTransactionStatus.PENDING,
    )
    reference = Column(String(255), nullable=True)
    channel = Column(String(50), nullable=True)
    buyer_phone = Column(String(20), nullable=False)
    buyer_name = Column(String(100), nullable=True)
    buyer_email = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    customer = relationship("Customer")
    reseller = relationship("User")


class MtnMomoTransaction(Base):
    """Tracks MTN MoMo Collection (RequestToPay) lifecycle per reseller."""
    __tablename__ = "mtn_momo_transactions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # X-Reference-Id we generated (UUID v4) — doubles as the resource ID used by
    # GET /requesttopay/{referenceId} and as our local unique key.
    reference_id = Column(String(64), unique=True, nullable=False, index=True)
    # We also send this as `externalId` in the RequestToPay body for reconciliation.
    external_id = Column(String(64), nullable=True, index=True)

    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True, index=True)

    amount = Column(DECIMAL(10, 2), nullable=False)
    currency = Column(String(10), nullable=False)
    phone = Column(String(20), nullable=False)

    status = Column(
        Enum(MtnMomoTransactionStatus, name="mtnmomotransactionstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=MtnMomoTransactionStatus.PENDING,
    )
    # Returned by MTN once the payment succeeds
    financial_transaction_id = Column(String(128), nullable=True)
    # Populated on FAILED responses (code + message)
    reason_code = Column(String(100), nullable=True)
    reason_message = Column(String(500), nullable=True)

    target_environment = Column(String(50), nullable=False)
    payer_message = Column(String(160), nullable=True)
    payee_note = Column(String(160), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    customer = relationship("Customer")
    reseller = relationship("User")


class FapshiTransaction(Base):
    """Tracks a Fapshi Direct Pay collection from initiation to provisioning."""
    __tablename__ = "fapshi_transactions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # Fapshi assigns trans_id after accepting Direct Pay. external_id is our
    # pre-generated reconciliation key and exists before the provider call.
    trans_id = Column(String(100), unique=True, nullable=True, index=True)
    external_id = Column(String(100), unique=True, nullable=False, index=True)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True, index=True)
    payment_method_id = Column(
        Integer,
        ForeignKey("reseller_payment_methods.id"),
        nullable=False,
        index=True,
    )

    amount = Column(DECIMAL(10, 2), nullable=False)
    phone = Column(String(20), nullable=False)
    medium = Column(String(50), nullable=True)
    status = Column(
        Enum(
            FapshiTransactionStatus,
            name="fapshitransactionstatus",
            values_callable=lambda e: [x.value for x in e],
        ),
        nullable=False,
        default=FapshiTransactionStatus.PENDING,
    )
    financial_transaction_id = Column(String(128), nullable=True)
    failure_reason = Column(String(500), nullable=True)
    environment = Column(String(20), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    confirmed_at = Column(DateTime, nullable=True)
    # Immutable contract/baseline captured before Direct Pay; NULL legacy rows
    # require review rather than guessing what a later plan change purchased.
    purchase_snapshot = Column(JSON, nullable=True)
    customer_payment_id = Column(Integer, ForeignKey("customer_payments.id"), nullable=True, unique=True)
    provider_status = Column(String(20), nullable=True)
    review_reason = Column(String(100), nullable=True)
    next_check_at = Column(DateTime, nullable=True)
    check_attempts = Column(Integer, nullable=False, default=0, server_default="0")
    check_lease_until = Column(DateTime, nullable=True)
    check_lease_token = Column(String(64), nullable=True)
    last_check_error = Column(String(100), nullable=True)
    fulfillment_pending = Column(Boolean, nullable=False, default=False, server_default="false")
    applied_expiry = Column(DateTime, nullable=True)

    customer = relationship("Customer")
    reseller = relationship("User")
    payment_method = relationship("ResellerPaymentMethod")


class ResellerPayout(Base):
    """Manual payout recorded by admin when system-collected funds are sent to a reseller."""
    __tablename__ = "reseller_payouts"
    __table_args__ = (
        Index(
            "uq_reseller_payouts_mpesa_reference",
            "reference",
            unique=True,
            postgresql_where=text(
                "payment_method = 'mpesa_b2b' AND reference IS NOT NULL"
            ),
            sqlite_where=text(
                "payment_method = 'mpesa_b2b' AND reference IS NOT NULL"
            ),
        ),
        # Compensating row for a reversed B2B payout: one per reversal receipt.
        Index(
            "uq_reseller_payouts_reversal_reference",
            "reference",
            unique=True,
            postgresql_where=text(
                "payment_method = 'mpesa_b2b_reversal' AND reference IS NOT NULL"
            ),
            sqlite_where=text(
                "payment_method = 'mpesa_b2b_reversal' AND reference IS NOT NULL"
            ),
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    amount = Column(Float, nullable=False)
    payment_method = Column(String(50), nullable=False)
    reference = Column(String(255), nullable=True)
    notes = Column(String(500), nullable=True)
    period_start = Column(DateTime, nullable=True)
    period_end = Column(DateTime, nullable=True)
    # Which router's earnings this payout settled. NULL = the reseller-level
    # (default/unattributed) bucket, which is every payout made before
    # per-router payouts existed. Without this the next cycle could not tell
    # what had already been paid for a given router and would pay it again.
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    reseller = relationship("User", backref="payouts")


class ResellerTransactionCharge(Base):
    """Deduction recorded by admin against a reseller's balance (e.g. bank fees, M-Pesa charges)."""
    __tablename__ = "reseller_transaction_charges"

    id = Column(Integer, primary_key=True, autoincrement=True)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    amount = Column(Float, nullable=False)
    description = Column(String(255), nullable=False)
    reference = Column(String(255), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    reseller = relationship("User", foreign_keys=[reseller_id], backref="transaction_charges")
    admin = relationship("User", foreign_keys=[created_by])


class B2BTransactionStatus(str, enum.Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    # Completed, then reversed by the receiving paybill/till. Safaricom sends no
    # callback for this; it is recorded from the org statement upload
    # (app/services/b2b_reversals.py), which also re-owes the amount.
    REVERSED = "reversed"


class B2BTransaction(Base):
    """Tracks M-Pesa B2B payout API calls to resellers."""
    __tablename__ = "b2b_transactions"
    __table_args__ = (
        # One statement reversal receipt can reverse exactly one payout; the
        # backstop that makes re-uploading a statement a no-op.
        Index(
            "uq_b2b_transactions_reversal_receipt",
            "reversal_receipt",
            unique=True,
            postgresql_where=text("reversal_receipt IS NOT NULL"),
            sqlite_where=text("reversal_receipt IS NOT NULL"),
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    conversation_id = Column(String(255), unique=True, nullable=True, index=True)
    originator_conversation_id = Column(String(255), nullable=True)
    amount = Column(Float, nullable=False)
    fee = Column(Float, nullable=False, default=0)
    net_amount = Column(Float, nullable=False)
    party_a = Column(String(20), nullable=False)
    party_b = Column(String(20), nullable=False)
    account_reference = Column(String(255), nullable=True)
    command_id = Column(String(50), nullable=False, default="BusinessPayBill")
    remarks = Column(String(255), nullable=True)
    status = Column(
        Enum(B2BTransactionStatus, name="b2btransactionstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=B2BTransactionStatus.PENDING,
    )
    result_code = Column(String(50), nullable=True)
    result_desc = Column(String(500), nullable=True)
    transaction_id = Column(String(255), nullable=True)
    payout_id = Column(Integer, ForeignKey("reseller_payouts.id"), nullable=True)
    charge_id = Column(Integer, ForeignKey("reseller_transaction_charges.id"), nullable=True)
    # The payout completes asynchronously: the result callback builds the
    # ResellerPayout from this row, so the router has to travel with the
    # transaction or the settlement ledger cannot be attributed. Also scopes
    # the double-spend guard to one balance bucket. NULL = reseller-level.
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="SET NULL"), nullable=True)
    triggered_by = Column(String(20), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    completed_at = Column(DateTime, nullable=True)
    # Reversal by the receiving business, read off the M-Pesa org statement.
    # reversal_amount is the principal the statement says came back (compare
    # with net_amount, not amount: amount is the gross balance incl. our fee).
    reversal_receipt = Column(String(255), nullable=True)
    reversal_amount = Column(Float, nullable=True)
    reversed_at = Column(DateTime, nullable=True)
    reversal_payout_id = Column(Integer, ForeignKey("reseller_payouts.id"), nullable=True)
    reversal_charge_id = Column(Integer, ForeignKey("reseller_transaction_charges.id"), nullable=True)

    reseller = relationship("User", backref="b2b_transactions")
    payout = relationship("ResellerPayout", foreign_keys=[payout_id])
    charge = relationship("ResellerTransactionCharge", foreign_keys=[charge_id])


class DeviceType(str, enum.Enum):
    TV = "tv"
    CONSOLE = "console"
    LAPTOP = "laptop"
    IOT = "iot"
    OTHER = "other"


class DevicePairing(Base):
    """Tracks companion device pairings (TVs, consoles, etc.) linked to a customer."""
    __tablename__ = "device_pairings"
    __table_args__ = (
        UniqueConstraint("device_mac", "router_id", name="uq_device_mac_per_router"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=False, index=True)
    device_mac = Column(String, nullable=False, index=True)
    device_name = Column(String(100), nullable=True)
    device_type = Column(
        Enum(DeviceType, name="devicetype", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=DeviceType.TV,
    )
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=False)
    plan_id = Column(Integer, ForeignKey("plans.id", ondelete="SET NULL"), nullable=True)
    subscription_owner_customer_id = Column(
        Integer,
        ForeignKey("customers.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    is_subscription_share = Column(Boolean, nullable=False, default=False, server_default="false")
    is_active = Column(Boolean, default=True)
    provisioned_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    customer = relationship("Customer", foreign_keys=[customer_id], backref="paired_devices")
    subscription_owner_customer = relationship("Customer", foreign_keys=[subscription_owner_customer_id])
    router = relationship("Router")
    plan = relationship("Plan")


class SubscriptionShareCode(Base):
    """Code that adds devices to a paid subscription.

    ``status="access"`` rows are the multi-use access code shown to M-Pesa
    payers: valid on every device up to the plan limit while the owner's plan
    is active. ``active``/``redeemed``/``expired`` are legacy one-time codes.
    """
    __tablename__ = "subscription_share_codes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(16), unique=True, nullable=False, index=True)
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_customer_id = Column(Integer, ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="active", server_default="active", index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    redeemed_customer_id = Column(Integer, ForeignKey("customers.id", ondelete="SET NULL"), nullable=True, index=True)
    redeemed_pairing_id = Column(Integer, ForeignKey("device_pairings.id", ondelete="SET NULL"), nullable=True, index=True)
    redeemed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    router = relationship("Router")
    owner_customer = relationship("Customer", foreign_keys=[owner_customer_id])
    redeemed_customer = relationship("Customer", foreign_keys=[redeemed_customer_id])
    redeemed_pairing = relationship("DevicePairing")


class GrowthTarget(Base):
    __tablename__ = "growth_targets"
    id = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(String(100), unique=True, nullable=False)
    label = Column(String(255), nullable=False)
    target_value = Column(Float, nullable=False)
    unit = Column(String(50), nullable=False)
    period = Column(String(100), nullable=False)
    inverse = Column(Boolean, default=False, server_default="false")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ReconnectionAttempt(Base):
    """Tracks self-service reconnection attempts for rate limiting and audit."""
    __tablename__ = "reconnection_attempts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    phone = Column(String, nullable=False, index=True)
    mac_address = Column(String, nullable=False, index=True)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=False)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    success = Column(Boolean, nullable=False, default=False)
    failure_reason = Column(String(255), nullable=True)
    old_mac_address = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


# ========================================
# LEAD PIPELINE / CRM MODELS
# ========================================

class LeadStage(str, enum.Enum):
    NEW_LEAD = "new_lead"
    CONTACTED = "contacted"
    TALKING = "talking"
    INSTALLATION_HELP = "installation_help"
    SIGNED_UP = "signed_up"
    PAYING = "paying"
    CHURNED = "churned"
    LOST = "lost"


class LeadActivityType(str, enum.Enum):
    NOTE = "note"
    CALL = "call"
    DM = "dm"
    EMAIL = "email"
    MEETING = "meeting"
    STAGE_CHANGE = "stage_change"
    FOLLOWUP_COMPLETED = "followup_completed"
    OTHER = "other"


class LeadSource(Base):
    """Managed list of lead sources for consistent analytics."""
    __tablename__ = "lead_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False, unique=True)
    description = Column(String(255), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True, server_default="true")
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")


class Lead(Base):
    """Tracks potential reseller customers through the sales pipeline."""
    __tablename__ = "leads"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    phone = Column(String(20), nullable=True)
    email = Column(String(255), nullable=True)
    social_platform = Column(String(50), nullable=True)
    social_handle = Column(String(100), nullable=True)
    source_id = Column(Integer, ForeignKey("lead_sources.id"), nullable=True, index=True)
    source_detail = Column(String(500), nullable=True)
    stage = Column(
        Enum(LeadStage, name="leadstage", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=LeadStage.NEW_LEAD,
        server_default="new_lead",
    )
    stage_changed_at = Column(DateTime, default=datetime.utcnow)
    next_followup_at = Column(DateTime, nullable=True, index=True)
    notes = Column(String(2000), nullable=True)
    converted_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    lost_reason = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    owner = relationship("User", foreign_keys=[user_id], backref="leads")
    converted_user = relationship("User", foreign_keys=[converted_user_id])
    source = relationship("LeadSource", backref="leads")
    activities = relationship("LeadActivity", back_populates="lead", order_by="LeadActivity.created_at.desc()")
    follow_ups = relationship("LeadFollowUp", back_populates="lead", order_by="LeadFollowUp.due_at.asc()")


class LeadActivity(Base):
    """Timeline entry recording an interaction or event on a lead."""
    __tablename__ = "lead_activities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    lead_id = Column(Integer, ForeignKey("leads.id", ondelete="CASCADE"), nullable=False, index=True)
    activity_type = Column(
        Enum(LeadActivityType, name="leadactivitytype", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
    )
    description = Column(String(2000), nullable=True)
    old_stage = Column(String(50), nullable=True)
    new_stage = Column(String(50), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    lead = relationship("Lead", back_populates="activities")
    creator = relationship("User")


class LeadFollowUp(Base):
    """Scheduled follow-up reminder on a lead."""
    __tablename__ = "lead_follow_ups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    lead_id = Column(Integer, ForeignKey("leads.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    due_at = Column(DateTime, nullable=False, index=True)
    is_completed = Column(Boolean, nullable=False, default=False, server_default="false")
    completed_at = Column(DateTime, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    lead = relationship("Lead", back_populates="follow_ups")
    creator = relationship("User")


# ========================================
# ACCESS CREDENTIALS (reseller-managed comp accounts)
# ========================================

class AccessCredStatus(str, enum.Enum):
    ACTIVE = "active"
    REVOKED = "revoked"


class AccessCredential(Base):
    """Persistent username/password credential a reseller hands to someone for free
    hotspot access. Not tied to a Plan, no expiry, single concurrent device enforced
    via ``bound_mac_address`` plus MikroTik ``shared-users=1`` / RADIUS ``Simultaneous-Use``.
    """
    __tablename__ = "access_credentials"
    __table_args__ = (
        UniqueConstraint("router_id", "username", name="uq_access_cred_router_username"),
        Index("idx_access_cred_user", "user_id"),
        Index("idx_access_cred_router", "router_id"),
        Index("idx_access_cred_bound_mac", "bound_mac_address"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    router_id = Column(Integer, ForeignKey("routers.id"), nullable=False)

    username = Column(String(64), nullable=False)
    password = Column(String(128), nullable=False)

    rate_limit = Column(String(50), nullable=True)  # e.g. "5M/2M"; null = no throttle
    data_cap_mb = Column(BigInteger, nullable=True)  # null = unlimited
    label = Column(String(255), nullable=True)

    status = Column(
        Enum(AccessCredStatus, name="accesscredstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=AccessCredStatus.ACTIVE,
        server_default="active",
    )

    bound_mac_address = Column(String(50), nullable=True)
    additional_bound_macs = Column(JSON, nullable=True)
    bound_at = Column(DateTime, nullable=True)
    last_login_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    last_seen_ip = Column(String(45), nullable=True)
    total_bytes_in = Column(BigInteger, nullable=False, default=0, server_default="0")
    total_bytes_out = Column(BigInteger, nullable=False, default=0, server_default="0")

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)

    # Router state still owed for this credential (2026-11-14). The API call
    # that adds or removes the hotspot user can fail while the router is
    # unreachable; the DB change stands, and the router change is recorded
    # here until a retry (API back) or the check-in queue delivers it.
    # NULL = router in step. 'add' = user still to be added/updated on the
    # router. 'remove' = user (and the binding for router_sync_mac) still to be
    # removed. 'delete' = remove, then delete this row.
    # Startup migration: run_router_checkin_action_migrations() in main.py.
    router_sync = Column(String(10), nullable=True)
    router_sync_since = Column(DateTime, nullable=True)
    router_sync_error = Column(String(255), nullable=True)
    router_sync_mac = Column(String(50), nullable=True)

    user = relationship("User", backref="access_credentials")
    router = relationship("Router")


# ========================================
# SHOP / E-COMMERCE MODELS
# ========================================

class ShopOrderStatus(str, enum.Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    PROCESSING = "processing"
    SHIPPED = "shipped"
    DELIVERED = "delivered"
    CANCELLED = "cancelled"


class ShopOrderPaymentStatus(str, enum.Enum):
    UNPAID = "unpaid"
    PAID = "paid"
    REFUNDED = "refunded"


class ShopProduct(Base):
    __tablename__ = "shop_products"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    description = Column(String(2000), nullable=True)
    price = Column(DECIMAL(10, 2), nullable=False)
    stock_quantity = Column(Integer, default=0, server_default="0")
    image_url = Column(String(500), nullable=True)
    category = Column(String(100), nullable=True)
    is_active = Column(Boolean, default=True, server_default="true", index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", backref="shop_products")
    order_items = relationship("ShopOrderItem", back_populates="product")


class ShopOrder(Base):
    __tablename__ = "shop_orders"

    id = Column(Integer, primary_key=True, autoincrement=True)
    order_number = Column(String(20), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    buyer_name = Column(String(255), nullable=False)
    buyer_phone = Column(String(20), nullable=False)
    buyer_email = Column(String(100), nullable=True)
    delivery_address = Column(String(500), nullable=True)
    total_amount = Column(DECIMAL(10, 2), nullable=False)
    status = Column(
        Enum(ShopOrderStatus, name="shoporderstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=ShopOrderStatus.PENDING,
        server_default="pending",
    )
    payment_status = Column(
        Enum(ShopOrderPaymentStatus, name="shoporderpaymentstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=ShopOrderPaymentStatus.UNPAID,
        server_default="unpaid",
    )
    mpesa_checkout_request_id = Column(String(255), nullable=True, unique=True, index=True)
    mpesa_receipt_number = Column(String(255), nullable=True)
    notes = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", backref="shop_orders")
    items = relationship("ShopOrderItem", back_populates="order", cascade="all, delete-orphan")
    tracking_history = relationship(
        "ShopOrderTracking", back_populates="order",
        order_by="ShopOrderTracking.created_at.asc()",
    )


class ShopOrderItem(Base):
    __tablename__ = "shop_order_items"

    id = Column(Integer, primary_key=True, autoincrement=True)
    order_id = Column(Integer, ForeignKey("shop_orders.id", ondelete="CASCADE"), nullable=False, index=True)
    product_id = Column(Integer, ForeignKey("shop_products.id"), nullable=True)
    product_name = Column(String(255), nullable=False)
    product_price = Column(DECIMAL(10, 2), nullable=False)
    quantity = Column(Integer, nullable=False)
    subtotal = Column(DECIMAL(10, 2), nullable=False)

    order = relationship("ShopOrder", back_populates="items")
    product = relationship("ShopProduct", back_populates="order_items")


class ShopOrderTracking(Base):
    __tablename__ = "shop_order_tracking"

    id = Column(Integer, primary_key=True, autoincrement=True)
    order_id = Column(Integer, ForeignKey("shop_orders.id", ondelete="CASCADE"), nullable=False, index=True)
    status_label = Column(String(100), nullable=False)
    note = Column(String(500), nullable=True)
    updated_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    order = relationship("ShopOrder", back_populates="tracking_history")
    updated_by = relationship("User", foreign_keys=[updated_by_user_id])


# ========================================
# PORTAL CUSTOMIZATION SETTINGS
# ========================================

class PortalSettings(Base):
    """
    Per-reseller customization settings for the public captive portal.
    One row per user (unique on user_id). Missing rows are treated as defaults.
    """
    __tablename__ = "portal_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)

    # ── Theme ────────────────────────────────────────────────────────────────
    # Preselected options: ocean_blue | emerald_green | sunset_orange |
    #                      bright_violet | rose_gold | slate_gray |
    #                      teal_lagoon | royal_blue | cherry_red | amber_gold |
    #                      hot_pink | charcoal_black
    # (legacy midnight_purple is still accepted, see portal_routes.LEGACY_THEMES)
    color_theme = Column(String(50), nullable=False, default="slate_gray", server_default="slate_gray")

    # ── Header section ───────────────────────────────────────────────────────
    # standard | minimal | hero | compact
    header_style = Column(String(50), nullable=False, default="hero", server_default="hero")
    show_ads = Column(Boolean, nullable=False, default=False, server_default="false")
    show_welcome_banner = Column(Boolean, nullable=False, default=True, server_default="true")
    welcome_title = Column(String(200), nullable=True)
    welcome_subtitle = Column(String(500), nullable=True)

    # ── Branding ─────────────────────────────────────────────────────────────
    company_logo_url = Column(String(500), nullable=True)
    # background for hero header style
    header_bg_image_url = Column(
        String(500),
        nullable=True,
        default="https://images.unsplash.com/photo-1523805009345-7448845a9e53?w=750&h=370&fit=crop&q=80",
    )

    # ── Footer ───────────────────────────────────────────────────────────────
    footer_text = Column(String(500), nullable=True)

    # ── Support contacts shown on portal ─────────────────────────────────────
    # Falls back to users.support_phone when null
    portal_support_phone = Column(String(20), nullable=True)
    portal_support_whatsapp = Column(String(20), nullable=True)

    # ── Feature toggles ──────────────────────────────────────────────────────
    show_ratings = Column(Boolean, nullable=False, default=True, server_default="true")
    show_reconnect_button = Column(Boolean, nullable=False, default=True, server_default="true")
    show_social_links = Column(Boolean, nullable=False, default=False, server_default="false")
    # Hotspot plans count only the time the customer's device is on the network
    # (app/services/online_time_credit.py). Off = plans run on clock time.
    count_online_time_only = Column(Boolean, nullable=False, default=False, server_default="false")
    # Plan ids the online-time setting applies to; NULL = every hotspot plan.
    online_time_plan_ids = Column(JSON, nullable=True)

    # ── Social / community links ──────────────────────────────────────────────
    facebook_url = Column(String(500), nullable=True)
    whatsapp_group_url = Column(String(500), nullable=True)
    instagram_url = Column(String(500), nullable=True)

    # ── Announcement banner ───────────────────────────────────────────────────
    show_announcement = Column(Boolean, nullable=False, default=False, server_default="false")
    # info | warning | success
    announcement_type = Column(String(20), nullable=False, default="info", server_default="info")
    announcement_text = Column(String(500), nullable=True)

    # ── Localisation ─────────────────────────────────────────────────────────
    # ISO 639-1: en | sw (Swahili) | fr
    portal_language = Column(String(10), nullable=False, default="en", server_default="en")

    # ── Plan section ─────────────────────────────────────────────────────────
    plans_section_title = Column(String(200), nullable=True)
    # Comma-separated plan IDs to pin at top, e.g. "3,7"
    featured_plan_ids = Column(String(200), nullable=True)
    show_plan_speed = Column(Boolean, nullable=False, default=True, server_default="true")
    # How the captive portal orders the packages it lists.
    # default        - merchandised: bestseller/popular pinned, then price high->low (legacy)
    # price_asc      - cheapest package first  ("smallest to largest")
    # price_desc     - most expensive first, no pinning
    # duration_asc   - shortest package first
    # duration_desc  - longest package first
    plan_sort_order = Column(String(20), nullable=False, default="default", server_default="default")

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", backref="portal_settings")


# ========================================
# C2B PAYBILL (Customer-to-Business)
# ========================================

class C2BTransactionStatus(str, enum.Enum):
    PROCESSED = "processed"    # Matched a customer, provisioning triggered
    UNMATCHED = "unmatched"    # Account number unknown / amount too low — needs human attention
    REJECTED = "rejected"      # Paybill shortcode didn't resolve to anyone we know
    DUPLICATE = "duplicate"    # Safaricom retry — same TransID seen before, no-op
    # Safaricom's C2B copy of an STK push on a paybill that has C2B URLs
    # registered. The STK callback already credited this receipt, so the C2B
    # copy is archived for audit only: no payment, no wallet change, never
    # shown to the reseller as an unmatched payment.
    STK_ECHO = "stk_echo"


class UnmatchedC2BReason(str, enum.Enum):
    UNKNOWN_ACCOUNT = "unknown_account"      # account_number didn't match any customer
    AMOUNT_TOO_LOW = "amount_too_low"        # amount + wallet < plan.price
    WRONG_RESELLER = "wrong_reseller"        # account belongs to a different reseller's customer
    INVALID_LUHN = "invalid_luhn"            # BillRefNumber failed Luhn check


class C2BTransaction(Base):
    """Every Safaricom C2B confirmation we receive, archived in full.

    Idempotency anchor: trans_id is Safaricom's globally-unique TransID. The
    handler bails out early if it sees a duplicate TransID — Safaricom will
    retry confirmations on network errors, and we must not double-credit a
    customer on a retry.
    """
    __tablename__ = "c2b_transactions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    trans_id = Column(String(64), unique=True, nullable=False, index=True)
    bill_ref_number = Column(String(64), nullable=True, index=True)
    trans_amount = Column(Float, nullable=False)
    msisdn = Column(String(128), nullable=True)
    business_shortcode = Column(String(20), nullable=True, index=True)
    payload_json = Column(JSON, nullable=True)  # raw Safaricom payload for audit
    # Payer's name from FirstName/MiddleName/LastName, cleaned by
    # app/services/payer_names.py. NULL when Safaricom sent none (or only a
    # masked one) and on rows from before November 2026.
    payer_name = Column(String(120), nullable=True)
    status = Column(
        Enum(C2BTransactionStatus, name="c2btransactionstatus",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
    )
    matched_customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True, index=True)
    matched_reseller_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    received_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    processed_at = Column(DateTime, nullable=True)
    # The customer's wallet credit just before and after this payment was
    # applied. Paybill payments are the only thing that moves the wallet, so
    # these rows are its history. NULL on rows from before October 2026 and
    # on payments that were never applied.
    wallet_before_kes = Column(Integer, nullable=True)
    wallet_after_kes = Column(Integer, nullable=True)

    matched_customer = relationship("Customer")
    matched_reseller = relationship("User")


class AppSetting(Base):
    """Generic key/value table for platform-wide admin-editable settings.

    Keys are short ASCII identifiers (e.g. "compensation_daily_limit").
    Values are always stored as text and cast to the required type at read time.
    """
    __tablename__ = "app_settings"
    key = Column(String(100), primary_key=True)
    value = Column(String(500), nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class UnmatchedC2BPayment(Base):
    """Buffer for C2B payments that couldn't be auto-applied.

    Resellers see these on their dashboard and can attribute them to a
    customer manually via POST /api/c2b/unmatched/{id}/attribute. Once
    resolved, resolved_at is set; the row is kept for audit.
    """
    __tablename__ = "unmatched_c2b_payments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    c2b_transaction_id = Column(Integer, ForeignKey("c2b_transactions.id"), unique=True, nullable=False)
    reason = Column(
        Enum(UnmatchedC2BReason, name="unmatchedc2breason",
             values_callable=lambda e: [x.value for x in e]),
        nullable=False,
    )
    # Reseller the system thinks should triage this (paybill owner). May be
    # null if BusinessShortCode didn't resolve at all — in that case the
    # platform admin handles it.
    assigned_reseller_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    resolution_customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    notes = Column(String(500), nullable=True)

    c2b_transaction = relationship("C2BTransaction")
    assigned_reseller = relationship("User", foreign_keys=[assigned_reseller_id])
    resolved_by = relationship("User", foreign_keys=[resolved_by_user_id])
    resolution_customer = relationship("Customer", foreign_keys=[resolution_customer_id])


# ========================================
# MESSAGING / SMS
# ========================================

class SmsCreditTxnKind(str, enum.Enum):
    PURCHASE = "purchase"
    SEND_DEBIT = "send_debit"
    REFUND = "refund"
    ADMIN_ADJUSTMENT = "admin_adjustment"


class SmsCreditOrderStatus(str, enum.Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"


class SmsCampaignStatus(str, enum.Enum):
    QUEUED = "queued"
    SENDING = "sending"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELED = "canceled"


class SmsMessageStatus(str, enum.Enum):
    QUEUED = "queued"
    SENT = "sent"
    DELIVERED = "delivered"
    FAILED = "failed"


class SmsMessageKind(str, enum.Enum):
    RESELLER_TO_CUSTOMER = "reseller_to_customer"
    ADMIN_TO_RESELLER = "admin_to_reseller"


class MessagingSettings(Base):
    __tablename__ = "messaging_settings"
    id = Column(Integer, primary_key=True, autoincrement=True)
    price_per_sms_kes = Column(DECIMAL(6, 2), nullable=False, default=0.5, server_default="0.50")
    min_purchase_credits = Column(Integer, nullable=False, default=10, server_default="10")
    sender_id = Column(String(20), nullable=True)
    provider = Column(String(50), nullable=False, default="talksasa", server_default="talksasa")
    enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    # Whether resellers may configure their own SMS gateway from their portal.
    # Off by default: a reseller on their own gateway is still charged portal
    # SMS credits, so opening self-service is a commercial decision, not a
    # technical one. Admins can always configure a gateway on their behalf.
    allow_reseller_gateways = Column(Boolean, nullable=False, default=False,
                                     server_default="false")
    message_retention_days = Column(Integer, nullable=False, default=60, server_default="60")
    bundles = Column(JSON, nullable=True)
    welcome_enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    welcome_subject = Column(String(200), nullable=True)
    welcome_message_body = Column(String(2000), nullable=True)
    welcome_support_phone = Column(String(20), nullable=True)
    # Texts + inbox messages to resellers before their Bitwave subscription
    # expires (app/services/subscription_reminders.py). Platform-funded.
    subscription_reminders_enabled = Column(Boolean, nullable=False, default=True,
                                            server_default="true")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class MessagingProviderAccount(Base):
    """An SMS gateway account, owned by one reseller or by the platform.

    Resellers increasingly bring their own gateway — a different vendor from
    the platform default, on their own contract and sender ID. One row is one
    set of gateway credentials.

    user_id NULL marks a platform-wide account: the fallback used by any
    reseller who has not configured their own. Exactly one account per owner
    may be the default, enforced by two partial unique indexes (see the
    startup migration in main.py) because NULL user_id does not collide in a
    plain unique constraint.

    `credentials` is a JSON object keyed by the provider's declared
    ProviderField keys. Fields the provider marks `secret=True` are stored
    Fernet-encrypted and never returned in plaintext by the API. Keeping
    credentials in JSON rather than one column per vendor is deliberate: it is
    what lets a new provider ship as a single module with no migration.
    """

    __tablename__ = "messaging_provider_accounts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    provider = Column(String(50), nullable=False)
    label = Column(String(100), nullable=False)
    sender_id = Column(String(20), nullable=True)
    credentials = Column(JSON, nullable=False, default=dict)
    is_default = Column(Boolean, nullable=False, default=True, server_default="true")
    is_active = Column(Boolean, nullable=False, default=True, server_default="true")
    last_test_at = Column(DateTime, nullable=True)
    last_test_ok = Column(Boolean, nullable=True)
    last_test_error = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SmsCreditAccount(Base):
    __tablename__ = "sms_credit_accounts"
    __table_args__ = (
        CheckConstraint("balance >= 0", name="ck_sms_credit_balance_non_negative"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)
    balance = Column(Integer, nullable=False, default=0, server_default="0")
    total_purchased = Column(Integer, nullable=False, default=0, server_default="0")
    total_spent = Column(Integer, nullable=False, default=0, server_default="0")
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class CustomerExpirySmsSettings(Base):
    """A reseller's automatic customer SMS settings.

    Originally only the expiry schedule (`enabled`, `reminder_offsets_minutes`,
    `send_at_expiry`); it now also holds the event messages. Each event is an
    independent opt-in because every message spends the reseller's credits.
    """
    __tablename__ = "customer_expiry_sms_settings"
    user_id = Column(Integer, ForeignKey("users.id"), primary_key=True)
    enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    reminder_offsets_minutes = Column(JSON, nullable=False, default=lambda: [1440])
    send_at_expiry = Column(Boolean, nullable=False, default=True, server_default="true")
    # Expiry reminders and the at-expiry message go to hotspot customers too
    # unless the reseller turns this off (PPPoE and static always get them).
    # Defaults on so resellers who never touch it keep the original behaviour.
    expiry_include_hotspot = Column(Boolean, nullable=False, default=True,
                                    server_default="true")
    # "Payment received, active until ..." after every recorded payment.
    payment_receipt_enabled = Column(Boolean, nullable=False, default=False,
                                     server_default="false")
    # Hotspot sales are small and frequent, so receipts for them are a second
    # opt-in; PPPoE and static customers get one whenever receipts are on.
    receipt_include_hotspot = Column(Boolean, nullable=False, default=False,
                                     server_default="false")
    # Login details to a new PPPoE customer created from the dashboard.
    welcome_enabled = Column(Boolean, nullable=False, default=False,
                             server_default="false")
    # {event: text} reseller wording; a missing event uses the built-in default
    # (app/services/customer_sms_templates.py).
    custom_templates = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SmsCreditTransaction(Base):
    __tablename__ = "sms_credit_transactions"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    change = Column(Integer, nullable=False)
    balance_after = Column(Integer, nullable=False)
    kind = Column(Enum(SmsCreditTxnKind, name="smscredittxnkind",
                       values_callable=lambda e: [x.value for x in e]), nullable=False)
    reference = Column(String(64), nullable=True)
    note = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class SmsCreditOrder(Base):
    __tablename__ = "sms_credit_orders"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    quantity = Column(Integer, nullable=False)
    unit_price = Column(DECIMAL(6, 2), nullable=False)
    amount = Column(Integer, nullable=False)
    phone_number = Column(String(20), nullable=False)
    status = Column(Enum(SmsCreditOrderStatus, name="smscreditorderstatus",
                         values_callable=lambda e: [x.value for x in e]),
                    nullable=False, default=SmsCreditOrderStatus.PENDING)
    mpesa_checkout_request_id = Column(String(128), nullable=True, index=True)
    mpesa_merchant_request_id = Column(String(128), nullable=True)
    payment_reference = Column(String(128), nullable=True)
    # why M-Pesa did not take the payment (app/services/mpesa_results.py)
    failure_reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class MessageTemplate(Base):
    __tablename__ = "message_templates"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    body = Column(String(1000), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SmsCampaign(Base):
    __tablename__ = "sms_campaigns"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    body = Column(String(1000), nullable=False)
    recipient_count = Column(Integer, nullable=False)
    segments_per_message = Column(Integer, nullable=False)
    total_credits = Column(Integer, nullable=False)
    sent_count = Column(Integer, nullable=False, default=0, server_default="0")
    failed_count = Column(Integer, nullable=False, default=0, server_default="0")
    refunded_credits = Column(Integer, nullable=False, default=0, server_default="0")
    sender_id = Column(String(20), nullable=True)
    status = Column(Enum(SmsCampaignStatus, name="smscampaignstatus",
                         values_callable=lambda e: [x.value for x in e]),
                    nullable=False, default=SmsCampaignStatus.QUEUED)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SmsMessage(Base):
    __tablename__ = "sms_messages"
    __table_args__ = (
        Index(
            "uq_sms_messages_customer_category_user",
            "customer_id", "category", "user_id",
            unique=True,
        ),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    campaign_id = Column(Integer, ForeignKey("sms_campaigns.id"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    customer_id = Column(Integer, ForeignKey("customers.id"), nullable=True)
    recipient_phone = Column(String(20), nullable=False)
    body = Column(String(1000), nullable=False)
    segments = Column(Integer, nullable=False)
    credits_charged = Column(Integer, nullable=False)
    kind = Column(Enum(SmsMessageKind, name="smsmessagekind",
                       values_callable=lambda e: [x.value for x in e]), nullable=False)
    provider = Column(String(50), nullable=True)
    # Which gateway account actually carried this message. Kept alongside
    # `provider` so a reseller's billing dispute can be traced to one set of
    # credentials even after they switch vendors.
    provider_account_id = Column(
        Integer, ForeignKey("messaging_provider_accounts.id"), nullable=True
    )
    provider_message_id = Column(String(128), nullable=True)
    status = Column(Enum(SmsMessageStatus, name="smsmessagestatus",
                         values_callable=lambda e: [x.value for x in e]),
                    nullable=False, default=SmsMessageStatus.QUEUED)
    error = Column(String(255), nullable=True)
    category = Column(String(40), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ResellerInboxMessage(Base):
    __tablename__ = "reseller_inbox_messages"
    id = Column(Integer, primary_key=True, autoincrement=True)
    recipient_user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    sender_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    subject = Column(String(200), nullable=True)
    body = Column(String(2000), nullable=False)
    is_read = Column(Boolean, nullable=False, default=False, server_default="false")
    read_at = Column(DateTime, nullable=True)
    sent_sms = Column(Boolean, nullable=False, default=False, server_default="false")
    broadcast_id = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class SubscriptionExpiryReminder(Base):
    """One row per subscription reminder sent to a reseller.

    The unique constraint IS the dedupe: a reseller gets each stage at most once
    per ``subscription_expires_at`` value. When they pay, ``activate_subscription``
    moves the expiry forward, which naturally makes the next cycle eligible again
    without any cleanup. Also the admin dashboard's reminder log.

    ``sms_message_id`` is deliberately not a foreign key: sent SMS rows are pruned
    after ``messaging_settings.message_retention_days`` and must stay deletable.
    """
    __tablename__ = "subscription_expiry_reminders"
    __table_args__ = (
        UniqueConstraint("user_id", "stage", "expires_at",
                         name="uq_subscription_expiry_reminder"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    stage = Column(String(8), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    sms_message_id = Column(Integer, nullable=True)
    phone = Column(String(20), nullable=True)
    inbox_sent = Column(Boolean, nullable=False, default=False, server_default="false")
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class SubscriptionFreeSetupGrant(Base):
    """One row per press of the admin "Free setup time" button: the audit trail.

    Waivers have no other record, so this keeps who pressed it, what the account
    looked like before, and each invoice waived with its amounts. Also the
    one-use guard: an account with a row needs a deliberate override to get
    another window. ``waived_invoices`` is a copy, not a link, so a later change
    to an invoice never rewrites what was waived.
    """
    __tablename__ = "subscription_free_setup_grants"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    granted_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    granted_by_email = Column(String, nullable=False)
    free_until = Column(DateTime, nullable=False)
    previous_status = Column(String(20), nullable=False)
    new_status = Column(String(20), nullable=False)
    previous_expires_at = Column(DateTime, nullable=True)
    new_expires_at = Column(DateTime, nullable=False)
    waived_invoices = Column(JSON, nullable=False, default=list)
    is_override = Column(Boolean, nullable=False, default=False, server_default="false")
    override_reason = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class FeedbackKind(str, enum.Enum):
    BUG = "bug"
    IDEA = "idea"


class FeedbackStatus(str, enum.Enum):
    NEW = "new"
    UNDER_REVIEW = "under_review"
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    DECLINED = "declined"
    DUPLICATE = "duplicate"
    SPAM = "spam"


class FeedbackPost(Base):
    """A bug report or feature idea on the shared reseller feedback board."""
    __tablename__ = "feedback_posts"
    __table_args__ = (
        Index("ix_feedback_posts_user_created", "user_id", "created_at"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    kind = Column(Enum(FeedbackKind, name="feedbackkind",
                       values_callable=lambda e: [x.value for x in e]), nullable=False)
    title = Column(String(200), nullable=False)
    body = Column(String(5000), nullable=False)
    status = Column(Enum(FeedbackStatus, name="feedbackstatus",
                         values_callable=lambda e: [x.value for x in e]),
                    nullable=False, default=FeedbackStatus.NEW,
                    server_default="new", index=True)
    upvotes = Column(Integer, nullable=False, default=0, server_default="0")
    downvotes = Column(Integer, nullable=False, default=0, server_default="0")
    comment_count = Column(Integer, nullable=False, default=0, server_default="0")
    # Admin-confirmed duplicate target (self-FK); ai_duplicate_of_id is the
    # AI's unconfirmed suggestion.
    duplicate_of_id = Column(Integer, ForeignKey("feedback_posts.id", ondelete="SET NULL"),
                             nullable=True)
    ai_triaged_at = Column(DateTime, nullable=True)
    ai_spam = Column(Boolean, nullable=True)
    ai_kind = Column(String(16), nullable=True)
    ai_severity = Column(Integer, nullable=True)
    ai_summary = Column(String(300), nullable=True)
    ai_affected_area = Column(String(60), nullable=True)
    ai_duplicate_of_id = Column(Integer, ForeignKey("feedback_posts.id", ondelete="SET NULL"),
                                nullable=True)
    ai_raw = Column(JSON, nullable=True)
    ai_error = Column(String(255), nullable=True)
    # "assistant" when the chat recorded it (a feature someone asked for), else the board
    source = Column(String(20), nullable=True)
    # Bitwave's own order of what to build next (1 = first); NULL = ranked by score
    admin_rank = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", foreign_keys=[user_id])


class FeedbackVote(Base):
    __tablename__ = "feedback_votes"
    __table_args__ = (
        UniqueConstraint("post_id", "user_id", name="uq_feedback_votes_post_user"),
    )
    id = Column(Integer, primary_key=True, autoincrement=True)
    post_id = Column(Integer, ForeignKey("feedback_posts.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    value = Column(Integer, nullable=False)  # +1 or -1
    created_at = Column(DateTime, default=datetime.utcnow)


class FeedbackComment(Base):
    __tablename__ = "feedback_comments"
    id = Column(Integer, primary_key=True, autoincrement=True)
    post_id = Column(Integer, ForeignKey("feedback_posts.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    body = Column(String(2000), nullable=False)
    is_admin = Column(Boolean, nullable=False, default=False, server_default="false")
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", foreign_keys=[user_id])


# ---------------------------------------------------------------------------
# Agent work queue — the control surface for the agentic company.
#
# Before these tables, the state of agent work lived in a dozen places: markdown
# queues, a markdown ledger, a drafts log, git branches, GitHub PRs, published
# artifacts and a session-only cron job. None of them was somewhere Dennis
# actually looks, so "what is being worked on and what needs me?" could only be
# answered by asking an agent. These three tables are that answer, in the
# database he already runs, surfaced in the admin panel he already opens.
#
# Design note — why plain strings, not PG enums, for status/source/kind:
# these are workflow labels that will change as the desks evolve, and
# `ALTER TYPE ... ADD VALUE` is a migration hazard with no upside for internal
# bookkeeping. The permitted values live beside each model and are validated at
# the API boundary instead.
# ---------------------------------------------------------------------------

# Deliberately spans every desk, not just the software factory: the same board
# carries a reseller's bug report, a router incident, a content batch for TikTok
# and a payments sweep. `agent_runs.agent` is likewise free text, so a new desk
# needs no schema change — only a name.
WORK_ITEM_SOURCES = (
    "feedback", "backlog", "whatsapp", "incident", "content", "payments", "manual",
)
WORK_ITEM_STATUSES = ("queued", "in_progress", "blocked", "in_review", "done", "cancelled")
WORK_ITEM_OPEN_STATUSES = ("queued", "in_progress", "blocked", "in_review")
AGENT_RUN_OUTCOMES = ("running", "green", "blocked", "failed", "skipped")
APPROVAL_KINDS = ("whatsapp_reply", "pr_merge", "router_change", "payment", "other")
APPROVAL_STATUSES = ("pending", "approved", "rejected", "expired")


class WorkItem(Base):
    """One unit of work an agent is doing, or waiting to do."""

    __tablename__ = "work_items"
    id = Column(Integer, primary_key=True, autoincrement=True)
    # Human-facing handle carried over from the markdown queue (e.g. "PKT-001").
    code = Column(String(32), unique=True, nullable=True, index=True)
    title = Column(String(300), nullable=False)
    detail = Column(String(4000), nullable=True)
    source = Column(String(32), nullable=False, default="manual", server_default="manual")
    status = Column(String(32), nullable=False, default="queued",
                    server_default="queued", index=True)
    # Who holds it right now: "agent", "dennis", or NULL when unclaimed.
    owner = Column(String(64), nullable=True)
    priority = Column(Integer, nullable=False, default=0, server_default="0")
    branch = Column(String(200), nullable=True)
    pr_url = Column(String(300), nullable=True)
    blocked_reason = Column(String(500), nullable=True)
    # Where the actual conversation lives, so the board can hand you back to it.
    # A row is not a conversation: steering means sending a message into the
    # session that holds the context, so the board stores the pointer rather
    # than pretending to be a chat UI. Cloud sessions (claude.ai/code) are the
    # ones reachable from a phone; a local CLI session cannot be joined
    # remotely, which is itself worth seeing on the board.
    session_url = Column(String(500), nullable=True)
    session_surface = Column(String(32), nullable=True)  # cloud | cli | scheduled
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)


class AgentRun(Base):
    """One execution of one agent — the ledger, as rows instead of markdown."""

    __tablename__ = "agent_runs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    agent = Column(String(64), nullable=False, index=True)
    work_item_id = Column(Integer, ForeignKey("work_items.id", ondelete="SET NULL"),
                          nullable=True, index=True)
    outcome = Column(String(32), nullable=False, default="running",
                     server_default="running")
    summary = Column(String(4000), nullable=True)
    tokens = Column(Integer, nullable=True)
    # Same reasoning as WorkItem.session_url: a finished run should still hand
    # you back to the transcript that produced it.
    session_url = Column(String(500), nullable=True)
    session_surface = Column(String(32), nullable=True)  # cloud | cli | scheduled
    started_at = Column(DateTime, default=datetime.utcnow, index=True)
    ended_at = Column(DateTime, nullable=True)
    # A run that started and never ended is EITHER still working OR dead, and
    # those look identical without this. Long-running agents touch it as they
    # go; the board treats a stale heartbeat as "no longer trustworthy" rather
    # than quietly showing work that stopped hours ago.
    heartbeat_at = Column(DateTime, nullable=True)


class AgentSchedule(Base):
    """A standing cadence — what the assistant does without being asked.

    Runs and work items answer "what happened". This answers "what is SUPPOSED
    to happen", which is the only way to notice that something stopped. On
    2026-07-27 the nightly factory claimed a packet and silently produced
    nothing; there was no record that it was meant to run at all, so the failure
    was invisible until someone went looking a day later.

    `expected_interval_minutes` is what makes silence detectable: a schedule
    whose last run is older than twice its interval is reported overdue rather
    than assumed healthy.
    """

    __tablename__ = "agent_schedules"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), unique=True, nullable=False)
    agent = Column(String(64), nullable=False)
    description = Column(String(500), nullable=True)
    cadence = Column(String(120), nullable=True)      # human: "hourly at :13"
    cron_expr = Column(String(120), nullable=True)    # machine: "13 * * * *"
    expected_interval_minutes = Column(Integer, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    # Where it runs, which decides whether it survives closing a laptop:
    # session (dies with the Claude Code session) | server | cloud
    surface = Column(String(32), nullable=True)
    last_run_at = Column(DateTime, nullable=True)
    last_outcome = Column(String(32), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Approval(Base):
    """Something an agent wants to do that only Dennis may authorise.

    Money moves, router writes and outbound messages are capped at
    act-with-approval permanently, so this table is the queue that gate feeds.
    """

    __tablename__ = "approvals"
    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(32), nullable=False)
    subject = Column(String(300), nullable=False)
    payload = Column(String(4000), nullable=True)
    proposed_by = Column(String(64), nullable=False, default="agent",
                         server_default="agent")
    status = Column(String(32), nullable=False, default="pending",
                    server_default="pending", index=True)
    work_item_id = Column(Integer, ForeignKey("work_items.id", ondelete="SET NULL"),
                          nullable=True, index=True)
    note = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    decided_at = Column(DateTime, nullable=True)
    decided_by = Column(String(64), nullable=True)


class OutageCompensation(Base):
    """Audit header for one bulk power-outage compensation run.

    A reseller picks the outage window and the routers it hit; every customer
    whose paid time overlapped the window gets their expiry pushed forward by
    the downtime. No money moves and no CustomerPayment row is written -- the
    credit is free time, so revenue and commission are untouched by design.
    """

    __tablename__ = "outage_compensations"
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    # Snapshot of the router ids the run targeted (list of ints).
    router_ids = Column(JSON, nullable=False)
    outage_start = Column(DateTime, nullable=False)
    outage_end = Column(DateTime, nullable=False)
    customers_credited = Column(Integer, nullable=False, default=0)
    total_seconds_credited = Column(BigInteger, nullable=False, default=0)
    # Whether the run also revived customers whose subscription had already
    # run out (they are credited from "now" and pushed back onto the router).
    include_expired = Column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    customers_reactivated = Column(
        Integer, nullable=False, default=0, server_default="0"
    )
    note = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class OutageCompensationItem(Base):
    """One customer's credit within an OutageCompensation run.

    customer_id is SET NULL on customer deletion so the audit trail survives;
    customer_name/router_id are snapshots for the same reason.
    """

    __tablename__ = "outage_compensation_items"
    id = Column(Integer, primary_key=True, autoincrement=True)
    compensation_id = Column(
        Integer,
        ForeignKey("outage_compensations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    customer_id = Column(
        Integer,
        ForeignKey("customers.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    customer_name = Column(String, nullable=True)
    router_id = Column(Integer, ForeignKey("routers.id", ondelete="SET NULL"), nullable=True)
    seconds_credited = Column(Integer, nullable=False)
    expiry_before = Column(DateTime, nullable=True)
    expiry_after = Column(DateTime, nullable=True)
    # Set when this customer had already expired and was revived by the run.
    # Reviving is not enough on its own -- the cleanup cron has removed them
    # from the router, so they also need re-provisioning. That happens after
    # the transaction commits (never across DB I/O); this column is the
    # per-customer outcome, so a partial failure is visible instead of silent.
    was_expired = Column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    reprovision_state = Column(String(32), nullable=True, index=True)
    reprovision_error = Column(String(500), nullable=True)
    reprovision_attempted_at = Column(DateTime, nullable=True)


# ========================================
# OPERATIONS HEALTH MONITOR
# ========================================

class OpsHealthSnapshot(Base):
    """One evaluated operations-health snapshot (app/services/ops_health.py).

    ``payload`` carries the full ``sections`` + ``alerts`` object served by
    ``GET /api/admin/ops-health``; ``metrics`` is the small flat subset used for
    sparklines and 7-day baselines so history/baseline reads never have to load
    the full payload. Rows are pruned to 7 days by the snapshot job.
    """
    __tablename__ = "ops_health_snapshots"
    id = Column(Integer, primary_key=True, autoincrement=True)
    generated_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    overall_status = Column(String(16), nullable=False, default="unknown")
    payload = Column(JSON, nullable=False)
    metrics = Column(JSON, nullable=True)


class OvesHealthSnapshot(Base):
    """One OVES platform health cycle (app/services/oves_health/service.py).

    ``metrics`` is the small per-minute record (code counts and latencies,
    probe up/latency, cluster gauges, per-service ingress traffic) that the
    history charts, rolling alert windows and baselines read; kept 14 days.
    ``payload`` is the full panel object, kept only for recent rows (the prune
    step nulls it after a few hours) so the table stays small.
    """
    __tablename__ = "oves_health_snapshots"
    id = Column(Integer, primary_key=True, autoincrement=True)
    generated_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    overall_status = Column(String(16), nullable=False, default="unknown")
    payload = Column(JSON, nullable=True)
    metrics = Column(JSON, nullable=True)
    # The counters history charts SUM over every row, as plain columns: pulling
    # them out of the JSON blob cost ~0.3 ms/row (about 6 s for 14 days).
    codes_ok = Column(Integer, nullable=True)
    codes_failed = Column(Integer, nullable=True)
    codes_failed_system = Column(Integer, nullable=True)
    index_failures = Column(Integer, nullable=True)
    db_errors = Column(Integer, nullable=True)


class AppInstanceHeartbeat(Base):
    """Liveness row per running app process.

    Exactly one instance should ever be an active scheduler writer. The
    2026-09-22 incident (fenced AWS app restarted by CI, its scheduler running
    against a stale database) is detected by counting rows with
    ``runtime_mode == "active"`` and ``scheduler_enabled`` seen in the last 3
    minutes, and by any two rows disagreeing on ``db_identity``.
    """
    __tablename__ = "app_instance_heartbeats"
    instance_id = Column(String(128), primary_key=True)
    hostname = Column(String(255), nullable=True)
    runtime_mode = Column(String(16), nullable=False, default="unknown")
    scheduler_enabled = Column(Boolean, nullable=False, default=False)
    db_identity = Column(String(64), nullable=True)
    app_version = Column(String(64), nullable=True)
    started_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)


class AppDeploy(Base):
    """One row per app process start (a deploy or a restart), kept 180 days.

    ``app_instance_heartbeats`` holds only live processes (the outgoing one
    deletes its row at shutdown), so it cannot say when earlier releases went
    out. The admin "CPU by router model" chart marks these on its time axis;
    with heartbeats alone it showed one deploy of the six on 24 Nov 2026.
    Written once, on the process's first heartbeat (ops_health.write_heartbeat).
    """
    __tablename__ = "app_deploys"
    instance_id = Column(String(128), primary_key=True)
    started_at = Column(DateTime, nullable=False, index=True)
    app_version = Column(String(64), nullable=True)
    runtime_mode = Column(String(16), nullable=False, default="unknown")
    hostname = Column(String(255), nullable=True)


# ========================================
# CUSTOMER AUDIT LOG
# ========================================

class CustomerEvent(Base):
    """One entry in a customer's audit log (``GET /api/customers/{id}/audit-log``).

    Holds the facts that no other table keeps: session transitions seen in the
    router's push reports, the router's own log lines that name the customer,
    and who changed what on the customer record. Payments, M-Pesa attempts and
    provisioning actions already have tables and are merged in at read time.

    ``customer_id``/``router_id`` are plain ints, not FKs: the history must
    outlive a deleted customer or router, and must never block either delete.
    ``dedup_key`` makes re-reading the same router log lines a no-op.
    Startup migration: run_customer_event_migrations() in main.py.
    """
    __tablename__ = "customer_events"
    __table_args__ = (
        Index("ix_customer_events_customer_occurred", "customer_id", "occurred_at"),
        Index("ix_customer_events_category_occurred", "category", "occurred_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, nullable=True)
    user_id = Column(Integer, nullable=True, index=True)  # owning reseller
    router_id = Column(Integer, nullable=True)
    occurred_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # session | router_log | change
    category = Column(String(20), nullable=False)
    event_type = Column(String(40), nullable=False)
    # info | warning | error
    severity = Column(String(10), nullable=False, default="info", server_default="info")
    # router_push | router_log | admin | system
    source = Column(String(20), nullable=False)
    actor_user_id = Column(Integer, nullable=True)
    actor_label = Column(String(120), nullable=True)
    message = Column(String(1000), nullable=False)
    details = Column(JSON, nullable=True)
    dedup_key = Column(String(64), nullable=True, unique=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class ImpersonationSession(Base):
    """Audit row for one admin "View as reseller" session.

    The admin gets a short-lived, read-only token carrying ``imp_sid`` (this
    row's id). ``enforce_impersonation_read_only`` in main.py checks the row on
    every request that carries such a token, so ending the session here
    (``ended_at``) revokes the token before it expires.

    end_reason: "exit" (admin pressed exit) | "expired" (TTL ran out).
    Startup migration: ImpersonationSession.__table__.create in main.py.
    """
    __tablename__ = "impersonation_sessions"
    __table_args__ = (
        Index("ix_impersonation_sessions_admin_started", "admin_id", "started_at"),
        Index("ix_impersonation_sessions_reseller_started", "reseller_id", "started_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    admin_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reseller_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=False)
    started_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    ended_at = Column(DateTime, nullable=True)
    end_reason = Column(String(20), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(300), nullable=True)
    request_count = Column(Integer, nullable=False, default=0, server_default="0")


class ResellerStaff(Base):
    """A staff login that works inside one reseller's account.

    The owner (``parent_reseller_id``) creates it and grants named permissions
    (app/services/staff_permissions.py). A staff member logs in through the
    normal /api/auth/login with their own email and password and gets a token
    whose identity is the OWNER's -- so every existing endpoint scopes data to
    the owner exactly as before -- plus ``staff_id``/``stv`` claims that
    ``enforce_staff_access`` (app/services/staff_access.py) checks on every
    request: the row must be active, not removed, ``token_version`` must match
    ``stv``, and the route must be allowed by ``permissions``.

    Any change that must end the staff member's sessions (permissions edited,
    deactivated, removed, password reset) bumps ``token_version``.

    Removal is soft (``deleted_at``) so the activity log keeps a name for old
    rows; a removed row can never log in again. Emails are unique across live
    staff and ``users``: a partial unique index enforces live staff emails,
    and the account APIs also check across the two tables. Removed staff keep
    their email for history and do not block reuse.

    Startup migration: run_staff_migrations() in main.py.
    """
    __tablename__ = "reseller_staff"
    __table_args__ = (
        Index("ix_reseller_staff_email", "email"),
        Index("uq_reseller_staff_live_email", "email", unique=True,
              postgresql_where=text("deleted_at IS NULL"),
              sqlite_where=text("deleted_at IS NULL")),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    parent_reseller_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name = Column(String(120), nullable=False)
    email = Column(String(255), nullable=False)
    phone = Column(String(20), nullable=True)
    password_hash = Column(String, nullable=False)
    is_account_admin = Column(Boolean, nullable=False, default=False, server_default="false")
    # List of permission keys, e.g. ["customers.view", "routers.view"].
    permissions = Column(JSON, nullable=False, default=list)
    is_active = Column(Boolean, nullable=False, default=True, server_default="true")
    token_version = Column(Integer, nullable=False, default=0, server_default="0")
    permissions_updated_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=True)
    last_login_at = Column(DateTime, nullable=True)
    deleted_at = Column(DateTime, nullable=True)


class StaffActivityLog(Base):
    """Who did what in a reseller account: staff actions and owner money/settings changes.

    Written by ``enforce_staff_access`` after the request finishes, in its own
    short session. ``owner_id``/``staff_id`` are plain ints, not FKs, so the
    history outlives a removed staff member and never blocks a delete.
    ``staff_id`` NULL means the owner did it. Request bodies are never stored
    (they can hold API keys and passwords) -- only the route, result and a
    human summary.

    Startup migration: run_staff_migrations() in main.py.
    """
    __tablename__ = "staff_activity_log"
    __table_args__ = (
        Index("ix_staff_activity_owner_created", "owner_id", "created_at"),
        Index("ix_staff_activity_staff_created", "staff_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    owner_id = Column(Integer, nullable=False)
    staff_id = Column(Integer, nullable=True)
    actor_label = Column(String(160), nullable=True)
    action = Column(String(80), nullable=False)
    permission = Column(String(40), nullable=True)
    method = Column(String(10), nullable=False)
    path = Column(String(300), nullable=False)
    status_code = Column(Integer, nullable=True)
    summary = Column(String(300), nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class SupportDeskSnapshot(Base):
    """Latest WhatsApp support dashboard snapshot pushed from Dennis's laptop.

    One row only (id=1), overwritten on every push to
    POST /api/admin/support-desk/snapshot and read by the platform-admin-only
    GET /api/admin/support-desk. ``payload`` is already privacy-masked on the
    laptop and masked again on ingest (app/services/support_desk.py), so the
    table never holds phone numbers, emails or WhatsApp JIDs.
    """
    __tablename__ = "support_desk_snapshots"
    id = Column(Integer, primary_key=True)
    payload = Column(JSON, nullable=False)
    received_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    size_bytes = Column(Integer, nullable=False, default=0)
    sha256 = Column(String(64), nullable=False)
    masked_count = Column(Integer, nullable=False, default=0)


class SupportDeskDecision(Base):
    """Dennis's decision on a "Waiting on Dennis" support desk item.

    Written by the platform admin from the Support desk page
    (POST /api/admin/support-desk/decisions): ``go`` tells the support agent
    to start on the item, ``close`` closes it as not relevant. Dennis's laptop
    pulls unconsumed rows with the support desk machine token and stamps
    ``consumed_at`` once it has handed them to the inbox agent.

    ``item_id`` is the stable work-log entry id from the snapshot
    ("wl-" + 12 letters, optional "-N" suffix). ``note`` is masked like the
    snapshot (no phone numbers, emails or WhatsApp JIDs).
    """
    __tablename__ = "support_desk_decisions"
    id = Column(Integer, primary_key=True, autoincrement=True)
    item_id = Column(String(64), nullable=False, index=True)
    action = Column(String(8), nullable=False)
    note = Column(String(500), nullable=True)
    decided_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    consumed_at = Column(DateTime, nullable=True, index=True)


class RouterApCredential(Base):
    """Web admin login for an access point (a Tenda) behind a router.

    The reseller types the AP's admin password once on the router's
    Diagnostics page; it is stored Fernet-encrypted with the same helper as
    the M-Pesa keys (``app.services.payment_gateway.encrypt_credential``) and
    is never returned by the API or written to logs. Used only for on-demand
    actions run from the MikroTik with ``/tool fetch``
    (``app/services/ap_control.py``): status, reboot, "make it a safe AP".

    ``router_id`` is a plain int, not an FK, like ``customer_events``: a stale
    row must never block deleting a router. One row per (router, AP MAC).

    Lockout: ``failed_login_count`` counts consecutive failed logins; at
    ``ap_control.MAX_FAILED_LOGINS`` no further login is attempted until the
    password is replaced, so a wrong password is never retried blindly (and
    the AP's own lockout is never triggered by us).

    ``last_status`` is the last status read (mode, DHCP, IP, firmware...) with
    no secrets; the detector uses it to flag router-mode / DHCP-on APs.
    Startup migration: run_router_ap_credential_migrations() in main.py.
    """
    __tablename__ = "router_ap_credentials"
    __table_args__ = (
        UniqueConstraint("router_id", "ap_mac", name="uq_router_ap_credentials_router_mac"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    router_id = Column(Integer, nullable=False, index=True)
    ap_mac = Column(String(17), nullable=False)
    vendor = Column(String(30), nullable=False, default="Tenda", server_default="Tenda")
    model = Column(String(40), nullable=True)
    username = Column(String(64), nullable=False, default="admin", server_default="admin")
    password_encrypted = Column(Text, nullable=False)
    # base64 | md5 | plain, as detected from the AP's login page on last use
    login_method = Column(String(16), nullable=True)
    last_login_ok = Column(Boolean, nullable=True)
    failed_login_count = Column(Integer, nullable=False, default=0, server_default="0")
    last_error = Column(String(255), nullable=True)
    last_ip = Column(String(45), nullable=True)
    last_status = Column(JSON, nullable=True)
    last_status_at = Column(DateTime, nullable=True)
    last_action = Column(String(32), nullable=True)
    last_action_at = Column(DateTime, nullable=True)
    last_reboot_at = Column(DateTime, nullable=True)
    updated_by_user_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class CustomerCpeCredential(Base):
    """Web-admin login for a PPPoE customer's own router / CPE (a Tenda).

    Sibling of :class:`RouterApCredential`, but keyed by the PPPoE **customer**,
    not by a MAC on a router port. The device dials the reseller's PPPoE server
    (WAN = PPPoE) and sits at the customer's home behind APs/fibre; it is reached
    by resolving the customer's active PPPoE session on the MikroTik
    (``/ppp active`` -> ``address``) and ``/tool fetch`` to that IP on the
    device's remote-management port. The on-demand actions live in
    ``app/services/cpe_control.py``: status, reboot, and the "disconnect session"
    fallback (which reuses the existing reset-session path).

    The admin password is stored Fernet-encrypted with the same helper as the
    M-Pesa keys (``app.services.payment_gateway.encrypt_credential``) and is
    never returned by the API or written to logs.

    ``customer_id`` is a plain int, not an FK, like ``router_ap_credentials``: a
    stale row must never block deleting a customer. One row per customer.

    ``port`` is the device's web-admin port (80 on the LAN; the Tenda remote
    web-management port -- often 8080/8888 -- on the WAN). ``last_ip`` is only
    the last session address seen, kept for display; it is NEVER the identity
    and is re-resolved live on every action.

    Startup migration: run_customer_cpe_credential_migrations() in main.py.
    """
    __tablename__ = "customer_cpe_credentials"
    __table_args__ = (
        UniqueConstraint("customer_id", name="uq_customer_cpe_credentials_customer"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    customer_id = Column(Integer, nullable=False, index=True)
    vendor = Column(String(30), nullable=False, default="Tenda", server_default="Tenda")
    model = Column(String(40), nullable=True)
    username = Column(String(64), nullable=False, default="admin", server_default="admin")
    password_encrypted = Column(Text, nullable=False)
    port = Column(Integer, nullable=False, default=80, server_default="80")
    # Optional device MAC, for display only (the identity is the PPPoE customer).
    device_mac = Column(String(17), nullable=True)
    # base64 | md5 | plain, as detected from the device on last use
    login_method = Column(String(16), nullable=True)
    last_login_ok = Column(Boolean, nullable=True)
    failed_login_count = Column(Integer, nullable=False, default=0, server_default="0")
    last_error = Column(String(255), nullable=True)
    last_ip = Column(String(45), nullable=True)
    last_status = Column(JSON, nullable=True)
    last_status_at = Column(DateTime, nullable=True)
    last_action = Column(String(32), nullable=True)
    last_action_at = Column(DateTime, nullable=True)
    last_reboot_at = Column(DateTime, nullable=True)
    updated_by_user_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AssistantConversation(Base):
    """One dashboard-assistant chat (app/services/assistant/).

    ``messages`` is the model's history, append-only (the API rejects edited
    history once thinking blocks are in it); tool results in it are already
    shaped -- secrets masked, long lists cut. ``transcript`` is what the chat
    screen redraws when the conversation is reopened.

    Owner key: ``user_id`` is the token's identity (the reseller for staff and
    View-as tokens), ``staff_id`` the staff member, ``viewer_sid`` the View-as
    session -- so a staff member or an admin viewing an account never sees the
    owner's chats, nor the owner theirs. Deleted after
    ``ASSISTANT_RETENTION_DAYS`` without activity.

    Startup migration: run_assistant_migrations() in main.py.
    """
    __tablename__ = "assistant_conversations"
    __table_args__ = (
        Index("ix_assistant_conversations_owner", "user_id", "staff_id", "updated_at"),
        Index("ix_assistant_conversations_updated", "updated_at"),
    )

    id = Column(String(36), primary_key=True)
    user_id = Column(Integer, nullable=False)
    staff_id = Column(Integer, nullable=True)
    viewer_sid = Column(Integer, nullable=True)
    title = Column(String(200), nullable=False, default="New chat")
    messages = Column(JSON, nullable=False, default=list)
    transcript = Column(JSON, nullable=False, default=list)
    model = Column(String(60), nullable=True)
    input_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    output_tokens = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AssistantAction(Base):
    """A change the assistant proposed, waiting for the person to confirm it.

    The exact request (method, concrete path, query, body) is stored when the
    model proposes it and is what runs on confirmation -- the confirm card shows
    these fields, not the model's wording. Single use: ``status`` moves
    pending -> running -> done/failed, or pending -> declined/expired. Only the
    same identity (user, staff member, View-as session) that proposed it may
    decide it, and the call runs with the deciding request's own token, so a
    permission removed in between is enforced.

    Startup migration: run_assistant_migrations() in main.py.
    """
    __tablename__ = "assistant_actions"
    __table_args__ = (
        Index("ix_assistant_actions_conversation", "conversation_id", "created_at"),
    )

    id = Column(String(36), primary_key=True)
    conversation_id = Column(String(36), nullable=False)
    user_id = Column(Integer, nullable=False)
    staff_id = Column(Integer, nullable=True)
    viewer_sid = Column(Integer, nullable=True)
    method = Column(String(10), nullable=False)
    path = Column(String(300), nullable=False)
    template = Column(String(300), nullable=False)
    query = Column(JSON, nullable=True)
    body = Column(JSON, nullable=True)
    title = Column(String(200), nullable=False)
    permission = Column(String(40), nullable=True)
    status = Column(String(12), nullable=False, default="pending")
    tool_use_id = Column(String(80), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    decided_at = Column(DateTime, nullable=True)
    result_status = Column(Integer, nullable=True)
    result_summary = Column(String(500), nullable=True)


class AssistantUsageDaily(Base):
    """Assistant use per account per day: questions, tokens and estimated cost.

    One row per (day, user_id, staff_id); staff_id 0 means the account owner or
    an admin (not NULL, so the unique key also covers them). Written once per
    answered question, in its own short session (app/services/assistant/usage.py).
    cost_usd_micros is an estimate from the provider's list prices at the time
    of each model call (DeepSeek peak hours priced double).

    Startup migration: run_assistant_migrations() in main.py.
    """
    __tablename__ = "assistant_usage_daily"
    __table_args__ = (
        UniqueConstraint("day", "user_id", "staff_id", name="uq_assistant_usage_daily_owner"),
        Index("ix_assistant_usage_daily_day", "day"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    day = Column(Date, nullable=False)
    user_id = Column(Integer, nullable=False)
    staff_id = Column(Integer, nullable=False, default=0, server_default="0")
    questions = Column(Integer, nullable=False, default=0, server_default="0")
    model_calls = Column(Integer, nullable=False, default=0, server_default="0")
    input_tokens = Column(BigInteger, nullable=False, default=0, server_default="0")
    cache_read_tokens = Column(BigInteger, nullable=False, default=0, server_default="0")
    output_tokens = Column(BigInteger, nullable=False, default=0, server_default="0")
    cost_usd_micros = Column(BigInteger, nullable=False, default=0, server_default="0")
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AssistantHomeChoice(Base):
    """A person's own choice of start page: the assistant or the classic dashboard.

    One row per (user_id, staff_id); staff_id 0 means the account owner or an
    admin, as in assistant_usage_daily. No row means "no choice": the rollout
    percentage decides (app_settings key assistant_home_percent, see
    app/services/assistant/home.py).

    Startup migration: run_assistant_migrations() in main.py.
    """
    __tablename__ = "assistant_home_choices"
    __table_args__ = (
        UniqueConstraint("user_id", "staff_id", name="uq_assistant_home_choices_owner"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False)
    staff_id = Column(Integer, nullable=False, default=0, server_default="0")
    choice = Column(String(12), nullable=False)  # "assistant" | "classic"
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AssistantRating(Base):
    """What a person thinks of the assistant: 1-5 stars and a review, and when we asked.

    One row per (user_id, staff_id); staff_id 0 means the account owner, as in
    assistant_usage_daily. ``rating`` is NULL until they rate; the row may exist
    before that to pace the ask (shown_count / shown_at / dismissed_*), see
    app/services/assistant/ratings.py. Ideas go to feedback_posts instead.

    Startup migration: run_assistant_migrations() in main.py.
    """
    __tablename__ = "assistant_ratings"
    __table_args__ = (
        UniqueConstraint("user_id", "staff_id", name="uq_assistant_ratings_owner"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    staff_id = Column(Integer, nullable=False, default=0, server_default="0")
    rating = Column(Integer, nullable=True)
    review = Column(String(2000), nullable=True)
    source = Column(String(20), nullable=True)  # "prompt" | "menu"
    shown_count = Column(Integer, nullable=False, default=0, server_default="0")
    shown_at = Column(DateTime, nullable=True)
    dismissed_count = Column(Integer, nullable=False, default=0, server_default="0")
    dismissed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
