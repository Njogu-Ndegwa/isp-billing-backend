"""Reseller setting: new PPPoE customers start with a free setup window.

* ``GET /api/pppoe/setup-window`` - ``{"enabled", "minutes", "min_minutes", "max_minutes"}``
* ``PUT /api/pppoe/setup-window`` ``{"enabled": bool, "minutes"?: int}``

Behaviour: ``app/services/pppoe_setup_window.py``. Only customers registered
after the setting is on are affected; existing customers are not touched.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db.models import PppoeSetupWindowSettings
from app.services.auth import get_current_user, verify_token
from app.services.pppoe_setup_window import MAX_MINUTES, MIN_MINUTES, settings_payload

logger = logging.getLogger(__name__)
router = APIRouter(tags=["pppoe-setup-window"])


class SetupWindowRequest(BaseModel):
    enabled: bool
    minutes: Optional[int] = Field(default=None, ge=MIN_MINUTES, le=MAX_MINUTES)


@router.get("/api/pppoe/setup-window")
async def get_setup_window(
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    user = await get_current_user(token, db)
    return settings_payload(await db.get(PppoeSetupWindowSettings, user.id))


@router.put("/api/pppoe/setup-window")
async def update_setup_window(
    request: SetupWindowRequest,
    db: AsyncSession = Depends(get_db),
    token: str = Depends(verify_token),
):
    user = await get_current_user(token, db)
    row = await db.get(PppoeSetupWindowSettings, user.id)
    if row is None:
        row = PppoeSetupWindowSettings(user_id=user.id)
        db.add(row)
    row.enabled = request.enabled
    if request.minutes is not None:
        row.minutes = request.minutes
    elif row.minutes is None:
        row.minutes = 60
    await db.commit()
    await db.refresh(row)
    logger.info("User %s set PPPoE setup window enabled=%s minutes=%s", user.id, row.enabled, row.minutes)
    return settings_payload(row)
