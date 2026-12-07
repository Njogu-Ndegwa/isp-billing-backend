"""Free setup window for new PPPoE customers (Dennis, 7 Dec 2026).

Resellers asked that a PPPoE customer created from the dashboard comes online
straight away, so the installer can test the line on site, and is cut off
again after a few minutes unless they pay. It is a reseller-wide opt-in
(``PppoeSetupWindowSettings``) with a minute count the reseller picks.

The window is free: no payment row is written, so it never shows as revenue.
It is plain ``expiry``: the customer is ACTIVE until ``now + minutes`` and the
normal PPPoE expiry cleanup removes the secret afterwards. A payment made
inside the window renews from that expiry like any other renewal.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import PppoeSetupWindowSettings

DEFAULT_MINUTES = 60
MIN_MINUTES = 5
# A day is plenty for an install visit; longer would be free service.
MAX_MINUTES = 24 * 60


def settings_payload(row: Optional[PppoeSetupWindowSettings]) -> dict:
    return {
        "enabled": bool(row.enabled) if row else False,
        "minutes": int(row.minutes) if row and row.minutes else DEFAULT_MINUTES,
        "min_minutes": MIN_MINUTES,
        "max_minutes": MAX_MINUTES,
    }


async def window_minutes(db: AsyncSession, reseller_id: int) -> int:
    """Minutes of free setup time for a new PPPoE customer, 0 when off."""
    row = await db.get(PppoeSetupWindowSettings, reseller_id)
    if row is None or not row.enabled:
        return 0
    return max(MIN_MINUTES, min(MAX_MINUTES, int(row.minutes or DEFAULT_MINUTES)))


def window_expiry(now: datetime, minutes: int) -> datetime:
    return now + timedelta(minutes=minutes)
