"""
SOAR Backend — Gmail Inbox REST API

Three endpoints that let the Flutter client browse and act on the live inbox:

  GET  /api/v1/inbox                 list of inbox messages + phishing verdicts
  GET  /api/v1/inbox/{msg_id}        full parsed email + threat breakdown
  POST /api/v1/inbox/{msg_id}/trash  move a phishing email to Gmail Trash
  POST /api/v1/send                  compose + send a new email (or reply)

Authentication is credential-less from the Flutter perspective: the client
passes the email address it authenticated with, and we retrieve the stored
OAuth tokens from gmail_users.db (the same DB the webhook handler uses).

MIME parsing and analysis re-uses the exact helpers from webhook_handler.py
so the verdict logic is identical whether an email arrives via push or is
fetched on-demand.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import email as email_lib
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from datetime import datetime, timezone
from typing import Optional
import re
import time
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request as GoogleAuthRequest
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from campaign_db import (
    delete_quarantined_email,
    get_quarantined_emails,
    get_restored_msg_ids,
    record_incident,
    record_quarantined_email,
    restore_quarantined_email,
)
from config import GMAIL_PUBSUB_TOPIC, GMAIL_SCOPES
from gmail.user_store import get_user, update_creds, upsert_user
from models import EmailScanPayload, PhishingEvent
from models.email_analyzer import analyze_email
from models.feature_extractor import extract_domain
import html

logger = logging.getLogger("soar.gmail.inbox")


def _clean_snippet(body_text: str, body_html: str) -> str:
    candidate = body_text.strip() if body_text else ""
    if not candidate or candidate == "(failed to parse)":
        if body_html:
            text = re.sub(r"(?is)<!DOCTYPE[^>]*>", " ", body_html)
            text = re.sub(r"(?is)<head[\s\S]*?</head>", " ", text)
            text = re.sub(r"(?is)<style[\s\S]*?</style>", " ", text)
            text = re.sub(r"(?is)<script[\s\S]*?</script>", " ", text)
            text = re.sub(r"(?is)<xml[\s\S]*?</xml>", " ", text)
            text = re.sub(r"<[^>]+>", " ", text)
            text = html.unescape(text)
            candidate = re.sub(r"\s+", " ", text).strip()
    if "<" in candidate:
        candidate = re.sub(r"<[^>]+>", " ", candidate)
        candidate = re.sub(r"\s+", " ", candidate).strip()
    return candidate[:200].strip()


router = APIRouter(prefix="/api/v1", tags=["Gmail Inbox"])

# -- Shared MIME helpers (mirrors webhook_handler.py) ---------------------

_URL_PATTERN = re.compile(r'https?://[^\s<>"\')\]]+', re.IGNORECASE)
_HREF_PATTERN = re.compile(
    r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)


def _extract_email_addr(from_header: str) -> str:
    match = re.search(r'<([^>]+)>', from_header)
    if match:
        return match.group(1).strip()
    return from_header.strip()


def _extract_display_name(from_header: str) -> str:
    match = re.search(r'^(.*?)\s*<', from_header)
    if match:
        return match.group(1).strip().strip('"').strip("'")
    return ""


def _safe_decode_header(raw_val) -> str:
    """Decode RFC-2047 encoded email headers without raising on malformed charsets."""
    if raw_val is None:
        return ""
    raw_str = str(raw_val).strip()
    if not raw_str:
        return ""
    try:
        return str(make_header(decode_header(raw_str))).strip()
    except Exception:
        try:
            parts = []
            for chunk, enc in decode_header(raw_str):
                if isinstance(chunk, bytes):
                    parts.append(chunk.decode(enc or "utf-8", errors="replace"))
                else:
                    parts.append(str(chunk))
            return "".join(parts).strip()
        except Exception:
            return raw_str


def _safe_decode_part(part) -> str:
    """Safely extract text/html string from a MIME part across broken encodings."""
    try:
        payload = part.get_content()
        if isinstance(payload, str):
            return payload
    except Exception:
        pass

    try:
        raw_payload = part.get_payload(decode=True)
        if isinstance(raw_payload, bytes):
            declared = part.get_content_charset()
            for enc in [declared, "utf-8", "cp1252", "latin-1"]:
                if not enc:
                    continue
                try:
                    return raw_payload.decode(enc, errors="replace")
                except (LookupError, UnicodeDecodeError):
                    continue
            return raw_payload.decode("utf-8", errors="replace")
        elif isinstance(raw_payload, str):
            return raw_payload
    except Exception:
        pass

    raw_unparsed = part.get_payload()
    return raw_unparsed if isinstance(raw_unparsed, str) else ""


def _format_internal_date(internal_date_ms: int) -> str:
    if internal_date_ms <= 0:
        return ""
    try:
        dt = datetime.fromtimestamp(internal_date_ms / 1000.0, tz=timezone.utc)
        return dt.strftime("%a, %d %b %Y %H:%M:%S +0000")
    except Exception:
        return ""


def _parse_mime(raw_bytes: bytes) -> dict:
    """Parse raw RFC-5322 bytes into a structured dict ready for analysis."""
    try:
        parsed = email_lib.message_from_bytes(raw_bytes, policy=policy.default)
    except Exception:
        parsed = email_lib.message_from_bytes(raw_bytes, policy=policy.compat32)

    sender_full = _safe_decode_header(parsed.get("From", ""))
    body_text = ""
    body_html = ""
    attachment_names: list[str] = []

    if parsed.is_multipart():
        for part in parsed.walk():
            if part.is_multipart():
                continue
            ct = part.get_content_type()
            disposition = str(part.get("Content-Disposition", "")).lower()
            if "attachment" in disposition:
                fn = part.get_filename()
                if fn:
                    attachment_names.append(_safe_decode_header(fn))
                continue
            if ct == "text/plain" and not body_text:
                body_text = _safe_decode_part(part)
            elif ct == "text/html" and not body_html:
                body_html = _safe_decode_part(part)
    else:
        ct = parsed.get_content_type()
        decoded = _safe_decode_part(parsed)
        if ct == "text/html":
            body_html = decoded
        else:
            body_text = decoded

    reply_to = _safe_decode_header(parsed.get("Reply-To", ""))
    headers = {}
    if reply_to:
        headers["reply-to"] = reply_to
    # SPF / DKIM / DMARC verdicts stamped by Gmail's MX — the analyzer uses
    # these to tell genuinely authenticated senders from spoofed ones.
    try:
        auth_results = parsed.get_all("Authentication-Results") or []
    except Exception:
        auth_results = []
    if auth_results:
        headers["authentication-results"] = " ; ".join(str(h) for h in auth_results)
    to_header = _safe_decode_header(parsed.get("To", ""))

    return {
        "sender_email": _extract_email_addr(sender_full),
        "sender_display_name": _extract_display_name(sender_full),
        "subject": _safe_decode_header(parsed.get("Subject", "")),
        "body_text": body_text,
        "body_html": body_html,
        "attachment_names": attachment_names,
        "message_id": _safe_decode_header(parsed.get("Message-ID", "")),
        "date": _safe_decode_header(parsed.get("Date", "")),
        "to": to_header,
        "headers": headers,
    }


# -- Credential helper -----------------------------------------------------

_RENEWING_WATCHES: set[str] = set()


async def _renew_watch_in_background(email: str, creds: Credentials):
    """Renew Gmail users.watch() when missing or expiring within 12 hours."""
    if email in _RENEWING_WATCHES:
        return
    _RENEWING_WATCHES.add(email)
    try:
        def _do_watch():
            srv = build("gmail", "v1", credentials=creds)
            watch_body = {
                "labelIds": ["INBOX", "SPAM"],
                "topicName": GMAIL_PUBSUB_TOPIC,
                "labelFilterBehavior": "INCLUDE",
            }
            return srv.users().watch(userId="me", body=watch_body).execute()

        resp = await asyncio.to_thread(_do_watch)
        await upsert_user(
            email=email,
            creds_json=creds.to_json(),
            history_id=str(resp["historyId"]),
            watch_expiry_ms=int(resp["expiration"]),
        )
        logger.info("Renewed Gmail watch for %s (expires %s)", email, resp["expiration"])
    except Exception as e:
        logger.warning("Background watch renewal skipped for %s: %s", email, e)
    finally:
        _RENEWING_WATCHES.discard(email)


async def _get_service(email: Optional[str], force_refresh: bool = False):
    """
    Load stored credentials for *email*, refresh if expired, and return
    an authenticated Gmail service client.
    Raises HTTPException(401, detail="reauth_required") if the user is missing,
    unregistered, or their OAuth token cannot be refreshed.
    """
    norm_email = (email or "").strip().lower()
    if not norm_email or "@" not in norm_email:
        raise HTTPException(status_code=401, detail="reauth_required")

    user = await get_user(norm_email)
    if not user:
        raise HTTPException(status_code=401, detail="reauth_required")

    try:
        creds = Credentials.from_authorized_user_info(
            json.loads(user["creds_json"]), GMAIL_SCOPES
        )
    except Exception as e:
        logger.warning("Invalid stored credentials for %s: %s", norm_email, e)
        raise HTTPException(status_code=401, detail="reauth_required")

    if creds.expired or force_refresh or not creds.valid:
        if not creds.refresh_token:
            raise HTTPException(status_code=401, detail="reauth_required")
        try:
            await asyncio.to_thread(creds.refresh, GoogleAuthRequest())
            await update_creds(norm_email, creds.to_json())
            logger.info("Refreshed OAuth token for %s", norm_email)
        except Exception as e:
            logger.warning("Token refresh failed for %s: %s", norm_email, e)
            raise HTTPException(status_code=401, detail="reauth_required")

    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    watch_expiry_ms = int(user.get("watch_expiry_ms") or 0)
    if watch_expiry_ms == 0 or (watch_expiry_ms - now_ms) < 12 * 3600 * 1000:
        asyncio.create_task(_renew_watch_in_background(norm_email, creds))

    return build("gmail", "v1", credentials=creds)


# In-memory scan & detail caches strictly isolated per user: (user_email, msg_id) -> dict
_INBOX_SCAN_CACHE: dict[tuple[str, str], dict] = {}
_DETAIL_CACHE: dict[tuple[str, str], dict] = {}
_USER_SYNC_LOCKS: dict[str, asyncio.Lock] = {}


def _get_user_lock(norm_email: str) -> asyncio.Lock:
    lock = _USER_SYNC_LOCKS.get(norm_email)
    if lock is None:
        lock = asyncio.Lock()
        _USER_SYNC_LOCKS[norm_email] = lock
    return lock


def _is_rate_limit_error(err: Exception) -> bool:
    msg = str(err).lower()
    resp = getattr(err, "resp", None)
    status = getattr(resp, "status", 0) if resp is not None else 0
    return (
        status == 429
        or "429" in msg
        or "ratelimitexceeded" in msg
        or "userratelimitexceeded" in msg
        or "quota" in msg
    )


_FOLDER_LIST_CACHE: dict[tuple[str, str, Optional[str], int, bool], tuple[float, dict]] = {}
_USER_RATE_LIMIT_UNTIL: dict[str, float] = {}
_FOLDER_CACHE_TTL_SECONDS = 45.0


def _invalidate_user_folder_cache(norm_email: str):
    keys = [k for k in _FOLDER_LIST_CACHE if k[0] == norm_email]
    for k in keys:
        _FOLDER_LIST_CACHE.pop(k, None)


def _find_cached_folder_fallback(
    norm_email: str,
    target_label: str,
    page_token: Optional[str],
    include_quarantined: bool,
) -> Optional[dict]:
    for (em, lbl, ptok, _, inc_q), (_, payload) in _FOLDER_LIST_CACHE.items():
        if em == norm_email and lbl == target_label and ptok == page_token and inc_q == include_quarantined:
            out = dict(payload)
            out["rate_limited"] = True
            return out

    if page_token is None:
        items = []
        for (em, _), item in reversed(list(_INBOX_SCAN_CACHE.items())):
            if em != norm_email or item.get("source_label") != target_label:
                continue
            if target_label == "INBOX" and not include_quarantined and item.get("quarantined"):
                continue
            copy_item = dict(item)
            copy_item.pop("quarantined", None)
            items.append(copy_item)
        if items:
            return {
                "email": norm_email,
                "messages": items,
                "next_page_token": None,
                "count": len(items),
                "rate_limited": True,
            }
    return None


# In-memory simulated email stores (populated via /api/v1/simulate/email)
_SIMULATED_EMAILS: list[dict] = []
_SIMULATED_EMAIL_DETAILS: dict[str, dict] = {}

# -- GET /api/v1/inbox ----------------------------------------------------

@router.get("/inbox")
async def list_inbox(
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
    max_results: int = Query(50, ge=1, le=100),
    page_token: Optional[str] = Query(None),
    label: str = Query("INBOX", description="Gmail label: INBOX, SENT, or SPAM"),
    include_quarantined: bool = Query(False),
):
    """
    Return a paginated list of INBOX, SENT, or SPAM messages scoped to the signed-in user.
    """
    service = await _get_service(email)
    norm_email = (email or "").strip().lower()
    restored_ids = await get_restored_msg_ids(norm_email)

    target_label = label.strip().upper()
    folder_cache_key = (norm_email, target_label, page_token, max_results, include_quarantined)

    now_mono = time.monotonic()
    cached_entry = _FOLDER_LIST_CACHE.get(folder_cache_key)
    if cached_entry is not None and (now_mono - cached_entry[0]) < _FOLDER_CACHE_TTL_SECONDS:
        return dict(cached_entry[1])

    if now_mono < _USER_RATE_LIMIT_UNTIL.get(norm_email, 0.0):
        fallback = _find_cached_folder_fallback(norm_email, target_label, page_token, include_quarantined)
        if fallback is not None:
            return fallback
        raise HTTPException(
            status_code=429,
            detail="Gmail rate limit exceeded. Please wait a moment.",
        )

    list_kwargs: dict = {
        "userId": "me",
        "labelIds": [target_label],
        "maxResults": max_results,
    }
    if page_token:
        list_kwargs["pageToken"] = page_token

    async with _get_user_lock(norm_email):
        now_mono = time.monotonic()
        cached_entry = _FOLDER_LIST_CACHE.get(folder_cache_key)
        if cached_entry is not None and (now_mono - cached_entry[0]) < _FOLDER_CACHE_TTL_SECONDS:
            return dict(cached_entry[1])

        if now_mono < _USER_RATE_LIMIT_UNTIL.get(norm_email, 0.0):
            fallback = _find_cached_folder_fallback(norm_email, target_label, page_token, include_quarantined)
            if fallback is not None:
                return fallback
            raise HTTPException(
                status_code=429,
                detail="Gmail rate limit exceeded. Please wait a moment.",
            )

        list_resp = None
        backoff_delays = [2.5, 5.0]
        for attempt in range(3):
            try:
                list_resp = await asyncio.to_thread(
                    lambda: service.users().messages().list(**list_kwargs).execute()
                )
                break
            except HttpError as e:
                if _is_rate_limit_error(e):
                    if attempt < len(backoff_delays):
                        wait_s = backoff_delays[attempt]
                        logger.warning(
                            "Gmail list rate limit hit for %s (%s), waiting %.1fs (attempt %d/3)...",
                            norm_email, target_label, wait_s, attempt + 1,
                        )
                        await asyncio.sleep(wait_s)
                        continue
                    _USER_RATE_LIMIT_UNTIL[norm_email] = time.monotonic() + 25.0
                    logger.error("Gmail list rate limit persisted for %s (%s): %s", norm_email, target_label, e)
                    fallback = _find_cached_folder_fallback(norm_email, target_label, page_token, include_quarantined)
                    if fallback is not None:
                        return fallback
                    raise HTTPException(
                        status_code=429,
                        detail="Gmail rate limit exceeded. Please wait a moment.",
                    )
                if e.resp is not None and e.resp.status == 401:
                    logger.info("Got 401 from Gmail list for %s, refreshing token and retrying...", norm_email)
                    service = await _get_service(norm_email, force_refresh=True)
                    try:
                        list_resp = await asyncio.to_thread(
                            lambda: service.users().messages().list(**list_kwargs).execute()
                        )
                        break
                    except HttpError as e2:
                        logger.error("Gmail list retry error for %s (%s): %s", norm_email, target_label, e2)
                        if e2.resp is not None and e2.resp.status == 401:
                            raise HTTPException(status_code=401, detail="reauth_required")
                        if _is_rate_limit_error(e2):
                            _USER_RATE_LIMIT_UNTIL[norm_email] = time.monotonic() + 25.0
                            fallback = _find_cached_folder_fallback(norm_email, target_label, page_token, include_quarantined)
                            if fallback is not None:
                                return fallback
                            raise HTTPException(
                                status_code=429,
                                detail="Gmail rate limit exceeded. Please wait a moment.",
                            )
                        raise HTTPException(status_code=502, detail=f"Gmail API error: {e2}")
                logger.error("Gmail list error for %s (%s): %s", norm_email, target_label, e)
                status = e.resp.status if e.resp is not None else 502
                raise HTTPException(status_code=status if 400 <= status < 500 else 502, detail=f"Gmail API error: {e}")

        messages_meta = (list_resp or {}).get("messages", [])
        next_page = (list_resp or {}).get("nextPageToken")

        needed_meta = [m for m in messages_meta if (norm_email, m["id"]) not in _INBOX_SCAN_CACHE]

        if needed_meta:
            raw_map: dict[str, dict] = {}
            failed_ids: list[str] = []
            rate_limited_batch = False

            def _batch_cb(req_id, resp, ex):
                nonlocal rate_limited_batch
                if ex:
                    logger.warning("Batch get failed for %s: %s", req_id, ex)
                    if _is_rate_limit_error(ex):
                        rate_limited_batch = True
                    failed_ids.append(req_id)
                elif resp:
                    raw_map[req_id] = resp

            loop = asyncio.get_running_loop()
            chunk_size = 5
            for i in range(0, len(needed_meta), chunk_size):
                if rate_limited_batch:
                    break
                chunk = needed_meta[i : i + chunk_size]
                batch = service.new_batch_http_request(callback=_batch_cb)
                for m in chunk:
                    batch.add(
                        service.users().messages().get(userId="me", id=m["id"], format="raw"),
                        request_id=m["id"],
                    )
                await loop.run_in_executor(None, batch.execute)
                if i + chunk_size < len(needed_meta) and not rate_limited_batch:
                    await asyncio.sleep(0.5)

            if rate_limited_batch:
                _USER_RATE_LIMIT_UNTIL[norm_email] = time.monotonic() + 25.0
                logger.warning("Rate limit detected in batch fetch for %s; pausing 25s", norm_email)
            elif failed_ids:
                retry_ids = list(dict.fromkeys(failed_ids))
                failed_ids.clear()
                await asyncio.sleep(2.5)
                retry_chunk_size = 4
                for i in range(0, len(retry_ids), retry_chunk_size):
                    if rate_limited_batch:
                        break
                    chunk = retry_ids[i : i + retry_chunk_size]
                    batch = service.new_batch_http_request(callback=_batch_cb)
                    for mid in chunk:
                        batch.add(
                            service.users().messages().get(userId="me", id=mid, format="raw"),
                            request_id=mid,
                        )
                    await loop.run_in_executor(None, batch.execute)
                    if i + retry_chunk_size < len(retry_ids) and not rate_limited_batch:
                        await asyncio.sleep(0.5)
                if rate_limited_batch:
                    _USER_RATE_LIMIT_UNTIL[norm_email] = time.monotonic() + 25.0

            still_missing = [m for m in needed_meta if m["id"] not in raw_map]
            meta_map: dict[str, dict] = {}
            if still_missing and not rate_limited_batch:
                def _meta_cb(req_id, resp, ex):
                    if ex:
                        logger.warning("Metadata fallback get failed for %s: %s", req_id, ex)
                    elif resp:
                        meta_map[req_id] = resp

                meta_chunk_size = 4
                for i in range(0, len(still_missing), meta_chunk_size):
                    chunk = still_missing[i : i + meta_chunk_size]
                    batch = service.new_batch_http_request(callback=_meta_cb)
                    for m in chunk:
                        batch.add(
                            service.users().messages().get(
                                userId="me",
                                id=m["id"],
                                format="metadata",
                                metadataHeaders=["From", "To", "Subject", "Date", "Message-ID"],
                            ),
                            request_id=m["id"],
                        )
                    await loop.run_in_executor(None, batch.execute)
                    if i + meta_chunk_size < len(still_missing):
                        await asyncio.sleep(0.5)

        for m in needed_meta:
            msg_id = m["id"]
            raw_msg = raw_map.get(msg_id)
            if raw_msg:
                try:
                    raw_bytes = base64.urlsafe_b64decode(raw_msg["raw"])
                    parsed = _parse_mime(raw_bytes)
                    labels = raw_msg.get("labelIds", [])
                    internal_date_ms = int(raw_msg.get("internalDate") or 0)
                    gmail_snippet = html.unescape(raw_msg.get("snippet", "") or "").strip()

                    if target_label == "SENT":
                        verdict = "safe"
                        confidence = 1.0
                        threat_count = 0
                        urls_extracted = 0
                        threats_list: list[dict] = []
                        url_scores_map: dict = {}
                        scanned_at = datetime.now(timezone.utc).isoformat()
                    else:
                        scan_headers = dict(parsed["headers"])
                        scan_headers["x-soar-folder"] = target_label
                        scan_payload = EmailScanPayload(
                            sender_email=parsed["sender_email"],
                            sender_display_name=parsed["sender_display_name"],
                            subject=parsed["subject"],
                            body_text=parsed["body_text"],
                            body_html=parsed["body_html"],
                            urls=[],
                            headers=scan_headers,
                            attachment_names=parsed["attachment_names"],
                            message_id=parsed["message_id"],
                        )
                        result = await analyze_email(scan_payload)
                        verdict = result.verdict
                        confidence = round(result.confidence, 4)
                        threat_count = len(result.threats)
                        urls_extracted = result.urls_extracted
                        threats_list = [t.model_dump() for t in result.threats]
                        url_scores_map = result.url_scores
                        scanned_at = result.scanned_at.isoformat()

                    snippet_clean = _clean_snippet(
                        parsed.get("body_text", ""),
                        parsed.get("body_html", ""),
                    ) or _clean_snippet(gmail_snippet, "")
                    date_str = (parsed.get("date") or "").strip() or _format_internal_date(internal_date_ms)

                    is_quarantine_threat = (
                        target_label in ("INBOX", "SPAM")
                        and msg_id not in restored_ids
                        and (verdict == "phishing" or (verdict == "suspicious" and confidence >= 0.70))
                    )
                    if msg_id in restored_ids:
                        verdict = "safe"

                    if target_label in ("INBOX", "SPAM") and msg_id not in restored_ids and verdict in ("phishing", "suspicious"):
                        sync_source = f"gmail-{target_label.lower()}-sync"
                        for u, score in url_scores_map.items():
                            if score > 0.4:
                                dom = extract_domain(u)
                                if dom:
                                    await record_incident(dom, sync_source, user_email=norm_email)
                        if is_quarantine_threat:
                            await record_quarantined_email(
                                user_email=norm_email,
                                msg_id=msg_id,
                                sender_email=parsed["sender_email"],
                                subject=parsed["subject"],
                                verdict=verdict,
                                confidence=confidence,
                                threat_count=threat_count,
                                sender_display=parsed["sender_display_name"],
                                snippet=snippet_clean,
                                date=date_str,
                            )
                        from main import ws_manager
                        await ws_manager.send_to_user(
                            norm_email,
                            PhishingEvent(
                                id=f"inbox-{uuid4().hex[:12]}",
                                url=f"email://{parsed['sender_email']}",
                                risk_score=confidence,
                                is_phishing=is_quarantine_threat,
                                source_ip=sync_source,
                                peer_node=norm_email,
                            ),
                        )

                    item = {
                        "msg_id": msg_id,
                        "thread_id": raw_msg.get("threadId", ""),
                        "sender_email": parsed["sender_email"],
                        "sender_display": parsed["sender_display_name"],
                        "recipient": parsed.get("to", ""),
                        "subject": parsed["subject"],
                        "date": date_str,
                        "internal_date_ms": internal_date_ms,
                        "snippet": snippet_clean,
                        "is_unread": "UNREAD" in labels,
                        "has_attachment": len(parsed["attachment_names"]) > 0,
                        "attachment_count": len(parsed["attachment_names"]),
                        "source_label": target_label,
                        "verdict": verdict,
                        "confidence": confidence,
                        "threat_count": threat_count,
                        "urls_extracted": urls_extracted,
                        "quarantined": is_quarantine_threat,
                    }
                    _INBOX_SCAN_CACHE[(norm_email, msg_id)] = item
                    while len(_INBOX_SCAN_CACHE) > 600:
                        oldest_key = next(iter(_INBOX_SCAN_CACHE))
                        _INBOX_SCAN_CACHE.pop(oldest_key, None)

                    _DETAIL_CACHE[(norm_email, msg_id)] = {
                        "msg_id": msg_id,
                        "thread_id": raw_msg.get("threadId", ""),
                        "sender_email": parsed["sender_email"],
                        "sender_display": parsed["sender_display_name"],
                        "subject": parsed["subject"],
                        "date": date_str,
                        "message_id_header": parsed["message_id"],
                        "is_unread": "UNREAD" in labels,
                        "labels": labels,
                        "attachment_names": parsed["attachment_names"],
                        "body_text": parsed["body_text"],
                        "body_html": parsed["body_html"],
                        "verdict": verdict,
                        "confidence": confidence,
                        "threats": threats_list,
                        "url_scores": url_scores_map,
                        "urls_extracted": urls_extracted,
                        "scanned_at": scanned_at,
                    }
                    while len(_DETAIL_CACHE) > 250:
                        oldest_detail_key = next(iter(_DETAIL_CACHE))
                        _DETAIL_CACHE.pop(oldest_detail_key, None)
                except Exception as e:
                    logger.warning("Skipping msg %s raw parse for %s: %s", msg_id, norm_email, e)
            elif msg_id in meta_map:
                m_resp = meta_map[msg_id]
                hdrs = {
                    h.get("name", "").lower(): _safe_decode_header(h.get("value", ""))
                    for h in m_resp.get("payload", {}).get("headers", [])
                }
                from_full = hdrs.get("from", "")
                internal_date_ms = int(m_resp.get("internalDate") or 0)
                date_str = hdrs.get("date", "") or _format_internal_date(internal_date_ms)
                gmail_snippet = html.unescape(m_resp.get("snippet", "") or "").strip()
                labels = m_resp.get("labelIds", [])
                _INBOX_SCAN_CACHE[(norm_email, msg_id)] = {
                    "msg_id": msg_id,
                    "thread_id": m_resp.get("threadId", ""),
                    "sender_email": _extract_email_addr(from_full),
                    "sender_display": _extract_display_name(from_full),
                    "recipient": hdrs.get("to", ""),
                    "subject": hdrs.get("subject", ""),
                    "date": date_str,
                    "internal_date_ms": internal_date_ms,
                    "snippet": _clean_snippet(gmail_snippet, ""),
                    "is_unread": "UNREAD" in labels,
                    "has_attachment": False,
                    "attachment_count": 0,
                    "source_label": target_label,
                    "verdict": "safe" if target_label == "SENT" else "unknown",
                    "confidence": 1.0 if target_label == "SENT" else 0.0,
                    "threat_count": 0,
                    "urls_extracted": 0,
                    "quarantined": False,
                }

    results = []
    for meta in messages_meta:
        msg_id = meta["id"]
        cache_key = (norm_email, msg_id)
        if cache_key in _INBOX_SCAN_CACHE:
            cached = dict(_INBOX_SCAN_CACHE[cache_key])
            cached["source_label"] = target_label
            if msg_id in restored_ids:
                cached["verdict"] = "safe"
                cached["quarantined"] = False
            elif (
                target_label == "INBOX"
                and not include_quarantined
                and (
                    cached.get("quarantined")
                    or cached.get("verdict") == "phishing"
                    or (cached.get("verdict") == "suspicious" and float(cached.get("confidence", 0.0)) >= 0.70)
                )
            ):
                continue
            cached.pop("quarantined", None)
            results.append(cached)

    if target_label == "INBOX" and page_token is None and _SIMULATED_EMAILS:
        sim_matches = []
        for m in _SIMULATED_EMAILS:
            if m.get("_target_email", "").strip().lower() != norm_email:
                continue
            mid = m.get("msg_id", "")
            is_sim_phishing = (
                mid not in restored_ids
                and (
                    m.get("verdict") == "phishing"
                    or (m.get("verdict") == "suspicious" and float(m.get("confidence", 0.0)) >= 0.70)
                )
            )
            if not include_quarantined and is_sim_phishing:
                continue
            sim_matches.append({k: v for k, v in m.items() if not k.startswith("_")})
        results = sim_matches + results

    response_payload = {
        "email": norm_email,
        "messages": results,
        "next_page_token": next_page,
        "count": len(results),
    }
    _FOLDER_LIST_CACHE[folder_cache_key] = (time.monotonic(), dict(response_payload))
    while len(_FOLDER_LIST_CACHE) > 120:
        oldest_folder_key = next(iter(_FOLDER_LIST_CACHE))
        _FOLDER_LIST_CACHE.pop(oldest_folder_key, None)

    return response_payload


# -- GET /api/v1/sent ----------------------------------------------------

@router.get("/sent")
async def list_sent(
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
    max_results: int = Query(25, ge=1, le=100),
    page_token: Optional[str] = Query(None),
):
    """
    Return paginated list of SENT emails from Gmail.
    """
    return await list_inbox(
        email=email,
        max_results=max_results,
        page_token=page_token,
        label="SENT",
    )


# -- GET /api/v1/spam ----------------------------------------------------

@router.get("/spam")
async def list_spam(
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
    max_results: int = Query(25, ge=1, le=100),
    page_token: Optional[str] = Query(None),
):
    """
    Return paginated list of SPAM emails from Gmail with phishing verdicts.
    """
    return await list_inbox(
        email=email,
        max_results=max_results,
        page_token=page_token,
        label="SPAM",
    )


# -- GET /api/v1/quarantine & /api/v1/auto-blocked -----------------------

@router.get("/quarantine")
@router.get("/auto-blocked")
async def list_quarantined(
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
):
    """Return quarantined phishing threats scoped strictly to the requesting user."""
    await _get_service(email)
    norm_email = (email or "").strip().lower()
    items = await get_quarantined_emails(norm_email)
    return {
        "email": norm_email,
        "messages": items,
        "count": len(items),
    }


# -- GET /api/v1/inbox/{msg_id} -------------------------------------------

@router.get("/inbox/{msg_id}")
async def get_email_detail(
    msg_id: str,
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
):
    """
    Return full parsed email body plus complete threat breakdown.
    Strictly scoped to the authenticated user's mailbox.
    """
    service = await _get_service(email)
    norm_email = (email or "").strip().lower()

    if msg_id in _SIMULATED_EMAIL_DETAILS:
        sim_detail = _SIMULATED_EMAIL_DETAILS[msg_id]
        owner = str(sim_detail.get("_target_email", "")).strip().lower()
        if owner != norm_email:
            raise HTTPException(status_code=404, detail=f"Message {msg_id} not found")
        return {k: v for k, v in sim_detail.items() if not k.startswith("_")}

    cached_detail = _DETAIL_CACHE.get((norm_email, msg_id))
    if cached_detail is not None:
        return dict(cached_detail)

    async with _get_user_lock(norm_email):
        cached_detail = _DETAIL_CACHE.get((norm_email, msg_id))
        if cached_detail is not None:
            return dict(cached_detail)

        try:
            raw_msg = await asyncio.to_thread(
                lambda: service.users()
                .messages()
                .get(userId="me", id=msg_id, format="raw")
                .execute()
            )
        except HttpError as e:
            if _is_rate_limit_error(e):
                logger.warning("Gmail detail rate limit hit for %s (%s), waiting 2.0s...", norm_email, msg_id)
                await asyncio.sleep(2.0)
                try:
                    raw_msg = await asyncio.to_thread(
                        lambda: service.users()
                        .messages()
                        .get(userId="me", id=msg_id, format="raw")
                        .execute()
                    )
                except HttpError as e_quota:
                    if _is_rate_limit_error(e_quota):
                        raise HTTPException(
                            status_code=429,
                            detail="Gmail rate limit exceeded. Please wait a moment.",
                        )
                    raise HTTPException(status_code=502, detail=f"Gmail API error: {e_quota}")
            elif e.resp is not None and e.resp.status in (401, 403):
                logger.info("Got %s fetching email %s for %s, refreshing token and retrying...", e.resp.status, msg_id, email)
                service = await _get_service(email, force_refresh=True)
                try:
                    raw_msg = await asyncio.to_thread(
                        lambda: service.users()
                        .messages()
                        .get(userId="me", id=msg_id, format="raw")
                        .execute()
                    )
                except HttpError as e2:
                    if e2.resp is not None and e2.resp.status == 404:
                        raise HTTPException(status_code=404, detail=f"Message {msg_id} not found")
                    if e2.resp is not None and e2.resp.status == 401:
                        raise HTTPException(status_code=401, detail="reauth_required")
                    if _is_rate_limit_error(e2):
                        raise HTTPException(
                            status_code=429,
                            detail="Gmail rate limit exceeded. Please wait a moment.",
                        )
                    raise HTTPException(status_code=502, detail=f"Gmail API error: {e2}")
            elif e.resp is not None and e.resp.status == 404:
                raise HTTPException(status_code=404, detail=f"Message {msg_id} not found")
            else:
                raise HTTPException(status_code=502, detail=f"Gmail API error: {e}")

    raw_bytes = base64.urlsafe_b64decode(raw_msg["raw"])
    parsed = _parse_mime(raw_bytes)
    labels = raw_msg.get("labelIds", [])
    internal_date_ms = int(raw_msg.get("internalDate") or 0)
    date_str = (parsed.get("date") or "").strip() or _format_internal_date(internal_date_ms)

    detail_headers = dict(parsed["headers"])
    if "SPAM" in labels:
        detail_headers["x-soar-folder"] = "SPAM"

    scan_payload = EmailScanPayload(
        sender_email=parsed["sender_email"],
        sender_display_name=parsed["sender_display_name"],
        subject=parsed["subject"],
        body_text=parsed["body_text"],
        body_html=parsed["body_html"],
        urls=[],
        headers=detail_headers,
        attachment_names=parsed["attachment_names"],
        message_id=parsed["message_id"],
    )
    result = await analyze_email(scan_payload)

    detail_obj = {
        "msg_id": msg_id,
        "thread_id": raw_msg.get("threadId", ""),
        "sender_email": parsed["sender_email"],
        "sender_display": parsed["sender_display_name"],
        "subject": parsed["subject"],
        "date": date_str,
        "message_id_header": parsed["message_id"],
        "is_unread": "UNREAD" in labels,
        "labels": labels,
        "attachment_names": parsed["attachment_names"],
        # -- Full body --
        "body_text": parsed["body_text"],
        "body_html": parsed["body_html"],
        # -- Analysis --
        "verdict": result.verdict,
        "confidence": round(result.confidence, 4),
        "threats": [t.model_dump() for t in result.threats],
        "url_scores": result.url_scores,
        "urls_extracted": result.urls_extracted,
        "scanned_at": result.scanned_at.isoformat(),
    }
    _DETAIL_CACHE[(norm_email, msg_id)] = detail_obj
    while len(_DETAIL_CACHE) > 250:
        oldest_detail_key = next(iter(_DETAIL_CACHE))
        _DETAIL_CACHE.pop(oldest_detail_key, None)
    return detail_obj


# -- POST /api/v1/inbox/{msg_id}/restore ----------------------------------

@router.post("/inbox/{msg_id}/restore")
async def restore_email_to_inbox(
    msg_id: str,
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
):
    """
    Restore a quarantined or spam email back to Inbox and prevent automatic re-quarantine.
    """
    service = await _get_service(email)
    norm_email = (email or "").strip().lower()

    await restore_quarantined_email(norm_email, msg_id)
    _INBOX_SCAN_CACHE.pop((norm_email, msg_id), None)
    _DETAIL_CACHE.pop((norm_email, msg_id), None)
    _invalidate_user_folder_cache(norm_email)

    if not msg_id.startswith("sim-"):
        try:
            service.users().messages().modify(
                userId="me",
                id=msg_id,
                body={"addLabelIds": ["INBOX"], "removeLabelIds": ["SPAM"]},
            ).execute()
        except Exception as e:
            logger.warning("Gmail label modify failed while restoring %s for %s: %s", msg_id, norm_email, e)

    return {
        "status": "restored",
        "msg_id": msg_id,
        "email": norm_email,
    }


# -- POST /api/v1/inbox/{msg_id}/trash ------------------------------------

@router.post("/inbox/{msg_id}/trash")
async def trash_email(
    msg_id: str,
    email: Optional[str] = Query(None, description="The authenticated Gmail address"),
):
    """
    Move a Gmail message to Trash (requires gmail.modify scope,
    which is already granted during OAuth).
    """
    service = await _get_service(email)
    norm_email = (email or "").strip().lower()

    if msg_id.startswith("sim-") or msg_id in _SIMULATED_EMAIL_DETAILS:
        sim_detail = _SIMULATED_EMAIL_DETAILS.get(msg_id)
        if sim_detail and str(sim_detail.get("_target_email", "")).strip().lower() != norm_email:
            raise HTTPException(status_code=404, detail=f"Message {msg_id} not found")
        _SIMULATED_EMAIL_DETAILS.pop(msg_id, None)
        _INBOX_SCAN_CACHE.pop((norm_email, msg_id), None)
        _SIMULATED_EMAILS[:] = [
            m for m in _SIMULATED_EMAILS
            if not (m.get("msg_id") == msg_id and str(m.get("_target_email", "")).strip().lower() == norm_email)
        ]
        _invalidate_user_folder_cache(norm_email)
        await delete_quarantined_email(norm_email, msg_id)
        return {
            "status": "trashed",
            "msg_id": msg_id,
            "email": norm_email,
            "message": "Simulated email removed.",
        }

    try:
        service.users().messages().trash(userId="me", id=msg_id).execute()
        _INBOX_SCAN_CACHE.pop((norm_email, msg_id), None)
        _DETAIL_CACHE.pop((norm_email, msg_id), None)
        _invalidate_user_folder_cache(norm_email)
        await delete_quarantined_email(norm_email, msg_id)
        logger.info("Moved msg %s to Trash for %s", msg_id, norm_email)
    except HttpError as e:
        if e.resp is not None and e.resp.status in (401, 403):
            logger.info("Got %s trashing email %s for %s, refreshing token and retrying...", e.resp.status, msg_id, norm_email)
            service = await _get_service(norm_email, force_refresh=True)
            try:
                service.users().messages().trash(userId="me", id=msg_id).execute()
                _INBOX_SCAN_CACHE.pop((norm_email, msg_id), None)
                _DETAIL_CACHE.pop((norm_email, msg_id), None)
                _invalidate_user_folder_cache(norm_email)
                await delete_quarantined_email(norm_email, msg_id)
                logger.info("Moved msg %s to Trash for %s on retry", msg_id, norm_email)
            except HttpError as e2:
                if e2.resp is not None and e2.resp.status == 404:
                    raise HTTPException(status_code=404, detail=f"Message {msg_id} not found")
                if e2.resp is not None and e2.resp.status == 401:
                    raise HTTPException(status_code=401, detail="reauth_required")
                raise HTTPException(status_code=502, detail=f"Gmail trash failed: {e2}")
        elif e.resp is not None and e.resp.status == 404:
            raise HTTPException(status_code=404, detail=f"Message {msg_id} not found")
        else:
            raise HTTPException(status_code=502, detail=f"Gmail trash failed: {e}")

    return {
        "status": "trashed",
        "msg_id": msg_id,
        "email": norm_email,
        "message": "Email moved to Gmail Trash. The user can restore it within 30 days.",
    }


# -- POST /api/v1/send ----------------------------------------------------

_ADDR_PATTERN = re.compile(r"^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$")


class AttachmentItem(BaseModel):
    filename: str
    mime_type: str = "application/octet-stream"
    content_base64: str


class SendEmailPayload(BaseModel):
    """Body for POST /api/v1/send."""
    email: str = Field(..., description="Authenticated Gmail address (sender)")
    to: list[str] = Field(..., min_length=1)
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)
    subject: str = ""
    body: str = ""
    # Optional reply threading
    thread_id: Optional[str] = None
    in_reply_to: Optional[str] = None  # Message-ID header of the parent
    attachments: list[AttachmentItem] = Field(default_factory=list)


def _clean_header(value: str) -> str:
    """Strip CR/LF so user input can't inject extra headers."""
    return value.replace("\r", " ").replace("\n", " ").strip()


def _validate_addrs(field: str, addrs: list[str]) -> list[str]:
    cleaned = [_clean_header(a) for a in addrs if a and a.strip()]
    bad = [a for a in cleaned if not _ADDR_PATTERN.match(a)]
    if bad:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid {field} address(es): {', '.join(bad)}",
        )
    return cleaned


@router.post("/send")
@router.post("/inbox/send")
async def send_email(payload: SendEmailPayload):
    """
    Compose and send an email from the authenticated user's Gmail account.

    Uses users.messages.send, which is covered by the gmail.modify scope
    already granted at sign-in -- no re-consent needed. The sent message
    automatically lands in the user's Gmail SENT label.
    """
    to = _validate_addrs("to", payload.to)
    cc = _validate_addrs("cc", payload.cc)
    bcc = _validate_addrs("bcc", payload.bcc)
    if not to:
        raise HTTPException(status_code=422, detail="At least one recipient is required")

    service = await _get_service(payload.email)

    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = _clean_header(payload.email)
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    if bcc:
        # Gmail reads Bcc to route the message, then strips it before delivery.
        msg["Bcc"] = ", ".join(bcc)
    msg["Subject"] = _clean_header(payload.subject)
    if payload.in_reply_to:
        parent = _clean_header(payload.in_reply_to)
        msg["In-Reply-To"] = parent
        msg["References"] = parent
    msg.set_content(payload.body or "")

    for att in payload.attachments:
        if not att.content_base64:
            continue
        try:
            file_bytes = base64.b64decode(att.content_base64)
            maintype, subtype = "application", "octet-stream"
            if "/" in att.mime_type:
                parts = att.mime_type.split("/", 1)
                maintype, subtype = parts[0], parts[1]
            msg.add_attachment(
                file_bytes,
                maintype=maintype,
                subtype=subtype,
                filename=att.filename or "attachment"
            )
        except Exception as e:
            logger.warning("Failed to attach %s: %s", att.filename, e)

    raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    body: dict = {"raw": raw}
    if payload.thread_id and payload.thread_id.strip():
        body["threadId"] = payload.thread_id.strip()

    def _clean_httperror_detail(err: HttpError) -> str:
        try:
            if hasattr(err, "content") and err.content:
                data = json.loads(err.content.decode("utf-8"))
                e_msg = data.get("error", {}).get("message")
                if e_msg:
                    return f"Gmail API: {e_msg}"
        except Exception:
            pass
        return f"Gmail send failed: {err}"

    def _execute_send(srv, b: dict):
        return srv.users().messages().send(userId="me", body=b).execute()

    sent = None
    try:
        sent = await asyncio.to_thread(_execute_send, service, body)
    except HttpError as e:
        # 1. If threadId was rejected as invalid, strip it and retry sending as a clean thread
        if "thread" in str(e).lower() and "threadId" in body:
            logger.warning("Thread ID %s invalid for %s, retrying without threadId...", payload.thread_id, payload.email)
            body.pop("threadId", None)
            try:
                sent = await asyncio.to_thread(_execute_send, service, body)
            except HttpError as e_thread:
                e = e_thread

        # 2. Check if rate limited / quota exceeded -> wait 3.0s and retry once
        err_str = str(e).lower()
        if sent is None and ("ratelimitexceeded" in err_str or "quota" in err_str or (e.resp and e.resp.status == 403 and "usagelimits" in err_str)):
            logger.warning("Gmail rate limit/quota hit for %s, waiting 3.0s and retrying send...", payload.email)
            await asyncio.sleep(3.0)
            try:
                sent = await asyncio.to_thread(_execute_send, service, body)
            except HttpError as e_quota:
                logger.error("Gmail retry after rate limit failed for %s: %s", payload.email, e_quota)
                raise HTTPException(
                    status_code=429,
                    detail="Gmail API rate limit reached (Units per minute per user). Please wait 30 seconds before sending.",
                )

        # 3. If token expired (401), force refresh and retry once
        if sent is None:
            if e.resp is not None and e.resp.status == 401:
                logger.info("Got 401 from Gmail send for %s, refreshing token and retrying...", payload.email)
                service = await _get_service(payload.email, force_refresh=True)
                try:
                    sent = await asyncio.to_thread(_execute_send, service, body)
                except HttpError as e2:
                    logger.error("Gmail retry send failed for %s: %s", payload.email, e2)
                    status = e2.resp.status if e2.resp is not None else 502
                    raise HTTPException(
                        status_code=status if 400 <= status < 500 else 502,
                        detail=_clean_httperror_detail(e2),
                    )
            else:
                logger.error("Gmail send failed for %s: %s", payload.email, e)
                status = e.resp.status if e.resp is not None else 502
                raise HTTPException(
                    status_code=status if 400 <= status < 500 else 502,
                    detail=_clean_httperror_detail(e),
                )

    _invalidate_user_folder_cache(payload.email.strip().lower())
    logger.info(
        "Sent msg %s from %s to %d recipient(s)",
        sent.get("id"), payload.email, len(to) + len(cc) + len(bcc),
    )

    return {
        "status": "sent",
        "msg_id": sent.get("id", ""),
        "thread_id": sent.get("threadId", ""),
        "labels": sent.get("labelIds", []),
    }
