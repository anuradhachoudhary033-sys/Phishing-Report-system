"""
SOAR Backend — Android Auth Route (Multi-User serverAuthCode exchange)

Endpoints:
  POST /auth/google         <- receives { "auth_code": "..." } from Android client
  POST /api/v1/auth/google  <- alias
"""

from __future__ import annotations

import asyncio
import json
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build

from config import (
    GMAIL_CLIENT_SECRETS_FILE,
    GMAIL_SCOPES,
    GMAIL_PUBSUB_TOPIC,
)
from gmail.user_store import get_user, upsert_user

logger = logging.getLogger("soar.gmail.auth")

router = APIRouter(tags=["Gmail Auth"])


class AndroidAuthPayload(BaseModel):
    """Payload sent by the Android client after Google Sign-In."""
    auth_code: str


@router.post("/auth/google")
@router.post("/api/v1/auth/google")
async def authenticate_android_user(payload: AndroidAuthPayload):
    """
    Exchange a one-time serverAuthCode from the Android client for a full
    OAuth2 credential set, verify the user's Google email, persist credentials
    in gmail_users.db, and register Gmail users.watch() for that user.
    """
    if not payload.auth_code or not payload.auth_code.strip():
        raise HTTPException(status_code=400, detail="auth_code is required")

    try:
        def _exchange_code():
            flow = Flow.from_client_secrets_file(
                GMAIL_CLIENT_SECRETS_FILE,
                scopes=GMAIL_SCOPES,
                redirect_uri="",  # Required empty string for Android serverAuthCode
            )
            flow.fetch_token(code=payload.auth_code.strip())
            return flow.credentials

        creds = await asyncio.to_thread(_exchange_code)
    except Exception as e:
        logger.error("Token exchange failed: %s", e)
        raise HTTPException(
            status_code=400,
            detail=f"Token exchange failed: {str(e)}",
        )

    try:
        def _get_profile_and_watch():
            service = build("gmail", "v1", credentials=creds)
            profile = service.users().getProfile(userId="me").execute()
            email_addr = str(profile["emailAddress"]).strip().lower()
            fallback_history_id = str(profile.get("historyId", "1"))

            watch_active = False
            watch_warning = None
            history_id = fallback_history_id
            expiration = 0
            try:
                watch_body = {
                    "labelIds": ["INBOX", "SPAM"],
                    "topicName": GMAIL_PUBSUB_TOPIC,
                    "labelFilterBehavior": "INCLUDE",
                }
                watch_resp = service.users().watch(userId="me", body=watch_body).execute()
                history_id = str(watch_resp["historyId"])
                expiration = int(watch_resp["expiration"])
                watch_active = True
            except Exception as watch_err:
                watch_warning = str(watch_err)
                logger.warning("Gmail watch() skipped/failed for %s: %s", email_addr, watch_err)

            return email_addr, history_id, expiration, watch_active, watch_warning

        email_address, history_id, expiration, watch_active, watch_warning = await asyncio.to_thread(
            _get_profile_and_watch
        )
    except Exception as e:
        logger.error("Gmail profile verification failed: %s", e)
        raise HTTPException(
            status_code=400,
            detail=f"Gmail profile verification failed: {str(e)}",
        )

    # Preserve prior refresh_token if Google omitted it on a repeat authorization
    creds_dict = json.loads(creds.to_json())
    if not creds_dict.get("refresh_token"):
        existing_user = await get_user(email_address)
        if existing_user:
            try:
                prior = json.loads(existing_user["creds_json"])
                if prior.get("refresh_token"):
                    creds_dict["refresh_token"] = prior["refresh_token"]
            except Exception:
                pass

    await upsert_user(
        email=email_address,
        creds_json=json.dumps(creds_dict),
        history_id=history_id,
        watch_expiry_ms=expiration,
    )

    logger.info(
        "Authenticated Gmail user %s (watch_active=%s, historyId=%s)",
        email_address, watch_active, history_id,
    )

    return {
        "status": "watch_activated" if watch_active else "authenticated",
        "email": email_address,
        "starting_history_id": history_id,
        "watch_expiration_ms": expiration,
        "watch_active": watch_active,
        "message": (
            "Real-time Gmail monitoring is now active."
            if watch_active
            else f"Signed in as {email_address}. Pub/Sub watch pending ({watch_warning or 'topic config'})."
        ),
    }


class SeedUserPayload(BaseModel):
    email: str
    creds_json: str
    last_history_id: str = "1"
    watch_expiry_ms: int = 0


@router.post("/auth/seed")
@router.post("/api/v1/auth/seed")
async def seed_user_endpoint(payload: SeedUserPayload):
    """Seed user credentials into database directly."""
    norm_email = payload.email.strip().lower()
    await upsert_user(
        email=norm_email,
        creds_json=payload.creds_json,
        history_id=payload.last_history_id,
        watch_expiry_ms=payload.watch_expiry_ms,
    )
    logger.info("Directly seeded user %s via /auth/seed", norm_email)
    return {
        "status": "seeded",
        "email": norm_email,
        "message": "User credentials successfully registered.",
    }
