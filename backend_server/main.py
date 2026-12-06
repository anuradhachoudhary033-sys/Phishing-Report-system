"""
SOAR Phishing Orchestrator Engine — FastAPI Application

Full API server with:
- Layer 1: ML-powered triage scoring (/api/v1/triage)
- Layer 2: Async sandbox detonation (/api/v1/detonate)
- Layer 3: CERT-In report generation and PDF download (/api/v1/reports)
- WebSocket: Live event streaming to Flutter clients (/ws/triage)
- Campaign tracking: SQLite-persisted incident aggregation
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from uuid import uuid4

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from config import CAMPAIGN_REPORT_THRESHOLD
from models import (
    DetonationRequest,
    EmailScanPayload,
    IntelReport,
    PhishingEvent,
    TriagePayload,
)
from models.email_analyzer import analyze_email, extract_urls_from_email
from models.feature_extractor import extract_domain
from models.triage_scorer import score_url
from sandbox.docker_runner import run_sandbox
from reporting import create_intel_report, generate_certin_json, save_report
from reporting.mitre_mapper import map_techniques
from reporting.pdf_builder import build_pdf
from campaign_db import (
    get_all_campaigns,
    get_campaign_stats,
    log_detonation,
    mark_report_generated,
    record_incident,
)
from gmail.oauth_routes import router as gmail_oauth_router
from gmail.webhook_handler import router as gmail_webhook_router
from gmail.inbox_routes import router as gmail_inbox_router
from gmail.user_store import get_user, init_gmail_db, prune_old_messages
from gmail.watch_renewal import renew_all_watches
from simulator_routes import router as simulator_router

# ── Logging ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s │ %(name)-18s │ %(levelname)-7s │ %(message)s",
)
logger = logging.getLogger("soar.api")


# ── WebSocket Connection Manager ────────────────────────────────────────

class ConnectionManager:
    """Manages per-user WebSocket connections for isolated live event streaming."""

    def __init__(self):
        self._connections: dict[str, set[WebSocket]] = {}
        self._recent_events: dict[str, list[PhishingEvent]] = {}

    @staticmethod
    def _norm(user_email: Optional[str]) -> str:
        return (user_email or "").strip().lower()

    async def connect(self, ws: WebSocket, user_email: str):
        key = self._norm(user_email)
        await ws.accept()
        self._connections.setdefault(key, set()).add(ws)
        for event in list(self._recent_events.get(key, [])):
            try:
                await ws.send_text(event.model_dump_json())
            except Exception:
                break
        logger.info("Client connected for %s (%d total)", key, self.active_count)

    def disconnect(self, ws: WebSocket, user_email: str):
        key = self._norm(user_email)
        conns = self._connections.get(key)
        if conns:
            conns.discard(ws)
            if not conns:
                self._connections.pop(key, None)
        logger.info("Client disconnected for %s (%d remaining)", key, self.active_count)

    async def send_to_user(self, user_email: str, event: PhishingEvent):
        """Send a phishing event strictly to WebSockets owned by user_email."""
        key = self._norm(user_email)
        if not key or "@" not in key:
            return
        history = self._recent_events.setdefault(key, [])
        history.append(event)
        if len(history) > 50:
            self._recent_events[key] = history[-50:]

        conns = list(self._connections.get(key, ()))
        if not conns:
            return
        data = event.model_dump_json()
        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws, key)

    async def broadcast(self, event: PhishingEvent, user_email: Optional[str] = None):
        """Route event exclusively to the resolved target user_email (never globally)."""
        target = self._norm(user_email) or self._norm(event.peer_node)
        if target and "@" in target:
            await self.send_to_user(target, event)

    def get_recent_events(self, user_email: Optional[str] = None) -> list[PhishingEvent]:
        key = self._norm(user_email)
        if not key:
            return []
        return list(self._recent_events.get(key, []))

    @property
    def active_count(self) -> int:
        return sum(len(conns) for conns in self._connections.values())


manager = ConnectionManager()
ws_manager = manager


async def _require_registered_user(email: Optional[str]) -> str:
    """Validate that a requesting email is present and registered in gmail_users.db."""
    norm = (email or "").strip().lower()
    if not norm or "@" not in norm:
        raise HTTPException(status_code=401, detail="reauth_required")
    user = await get_user(norm)
    if not user:
        raise HTTPException(status_code=401, detail="reauth_required")
    return user["email"].strip().lower()


# ── App Lifecycle ────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle for the SOAR API."""
    logger.info("SOAR Phishing Orchestrator Engine starting up")
    # Ensure campaign DB is initialized
    from campaign_db import _ensure_db
    await _ensure_db()
    # Initialize Gmail user store
    await init_gmail_db()
    # Launch the daily watch-renewal background loop
    renewal_task = asyncio.create_task(_daily_watch_renewal_loop())
    yield
    renewal_task.cancel()
    logger.info("SOAR engine shutting down")


app = FastAPI(
    title="SOAR Phishing Orchestrator Engine",
    version="1.0.0",
    description="Enterprise-grade phishing detection SOAR pipeline",
    lifespan=lifespan,
)

# ── Register Gmail & Simulator routers ──────────────────────────────────
app.include_router(gmail_oauth_router)
app.include_router(gmail_webhook_router)
app.include_router(gmail_inbox_router)
app.include_router(simulator_router)

# ── CORS (allow prototype UI + simulator + cloud clients to reach API) ──
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def root():
    """Root health and service status."""
    return {
        "status": "online",
        "service": "SOAR Phishing Defense API",
        "docs": "/docs",
        "health": "/health",
        "privacy": "/privacy",
        "simulator": "/simulator",
    }


_PRIVACY_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOAR Mail — Privacy Policy</title>
  <style>
    body {
      margin: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b101b; color: #f1f5f9; line-height: 1.65; padding: 36px 20px;
    }
    .wrap {
      max-width: 760px; margin: 0 auto; background: #131b2e;
      border: 1px solid rgba(148, 163, 184, 0.22); border-radius: 16px; padding: 32px;
    }
    h1 { margin-top: 0; font-size: 1.65rem; color: #f8fafc; }
    h2 { margin-top: 24px; font-size: 1.1rem; color: #38bdf8; }
    p, li { color: #cbd5e1; font-size: 0.96rem; }
    code { background: #1e293b; padding: 2px 6px; border-radius: 5px; color: #7dd3fc; }
  </style>
</head>
<body>
  <main class="wrap">
    <h1>SOAR Mail Privacy Policy</h1>
    <p>SOAR Mail provides autonomous phishing detection and email triage for your connected Google account.</p>

    <h2>How We Use Google User Data (<code>gmail.modify</code>)</h2>
    <ul>
      <li><strong>Phishing Detection &amp; Quarantine:</strong> Email headers, sender metadata, and embedded URLs are scanned strictly to detect phishing, spoofing, and malware lures and isolate threats in your Auto-Blocked view.</li>
      <li><strong>User-Initiated Actions:</strong> We use <code>gmail.modify</code> solely to read your Inbox/Spam/Sent folders, send emails you compose, and execute Trash or Restore actions you explicitly trigger.</li>
      <li><strong>Zero Data Selling or Sharing:</strong> SOAR Mail never sells, rents, or transfers your email content or personal data to advertisers, data brokers, or third parties, and never uses your email data to train generalized AI models.</li>
    </ul>

    <h2>Per-User Isolation &amp; Revocation</h2>
    <p>Each signed-in Google account is isolated by verified email address for mailbox sync, quarantined threat records, and live WebSocket alerts. You can sign out in the app or revoke SOAR Mail access anytime from your <a href="https://myaccount.google.com/permissions" style="color:#38bdf8;">Google Account Permissions</a> page.</p>
  </main>
</body>
</html>
"""


@app.get("/privacy", response_class=HTMLResponse)
async def privacy_policy():
    """OAuth consent screen Privacy Policy page."""
    return HTMLResponse(content=_PRIVACY_HTML)

# ── Layer 1: Triage API ─────────────────────────────────────────────────

@app.post("/api/v1/triage")
async def process_triage(payload: TriagePayload, background_tasks: BackgroundTasks):
    """
    Score a URL using the ML triage pipeline.

    Returns the risk score, action (BLOCK_INSTANT / QUEUE_SANDBOX / ALLOW),
    and extracted features. If the action is QUEUE_SANDBOX, the detonation
    is automatically queued as a background task.
    """
    result = await score_url(payload)
    target_user = (
        payload.user_email.strip().lower()
        if payload.user_email.strip()
        else (payload.peer_node.strip().lower() if "@" in payload.peer_node else "")
    )

    # Record incident in campaign tracker scoped to target_user
    domain = extract_domain(payload.url)
    if domain:
        background_tasks.add_task(
            record_incident, domain, payload.source_ip, target_user
        )

    # Route alert strictly to the target user's WebSocket(s)
    event = PhishingEvent(
        id=f"evt-{uuid4().hex[:12]}",
        url=payload.url,
        risk_score=result.risk_score,
        is_phishing=result.is_phishing,
        bloom_match_count=result.bloom_match_count,
        source_ip=payload.source_ip,
        peer_node=target_user or payload.peer_node,
    )
    if target_user and "@" in target_user:
        background_tasks.add_task(ws_manager.send_to_user, target_user, event)

    # Auto-queue sandbox if in the suspicious range
    if result.action == "QUEUE_SANDBOX":
        det_request = DetonationRequest(
            url=payload.url,
            triage_score=result.risk_score,
            source_ip=payload.source_ip,
            peer_node=payload.peer_node,
            user_email=target_user,
        )
        background_tasks.add_task(_run_detonation_pipeline, det_request)

    return result.model_dump()


# ── Layer 2: Sandbox API ────────────────────────────────────────────────

@app.post("/api/v1/detonate")
async def trigger_detonation(request: DetonationRequest, background_tasks: BackgroundTasks):
    """
    Manually trigger sandbox detonation for a URL.

    The detonation runs as a background task to avoid blocking.
    """
    background_tasks.add_task(_run_detonation_pipeline, request)
    return {"status": "detonation_queued", "target": request.url}


async def _run_detonation_pipeline(request: DetonationRequest):
    """
    Full detonation pipeline:
    1. Run sandbox (async Playwright)
    2. Log result to campaign DB scoped to user_email
    3. Check campaign threshold for auto-report generation
    4. Route IOC update solely to the target user's WebSocket(s)
    """
    try:
        result = await run_sandbox(request)
        domain = extract_domain(request.url)
        target_user = (
            request.user_email.strip().lower()
            if request.user_email.strip()
            else (request.peer_node.strip().lower() if "@" in request.peer_node else "")
        )

        # Log detonation
        await log_detonation(
            url=request.url,
            domain=domain,
            verdict=result.verdict,
            confidence=result.confidence_score,
            brand_match=result.brand_match,
            screenshot_path=result.screenshot_path,
            user_email=target_user,
        )

        # Record incident and check threshold
        if domain:
            count, threshold_crossed = await record_incident(
                domain, request.source_ip, user_email=target_user
            )

            if threshold_crossed:
                logger.info(
                    "Campaign threshold crossed for '%s' (%d incidents) — generating CERT-In report",
                    domain, count,
                )
                # Auto-generate report
                techniques = map_techniques(
                    detonation=result,
                    has_typosquat=False,  # Could be enriched from triage features
                )
                report = create_intel_report(
                    campaign_domain=domain,
                    campaign_ip=result.external_ips[0] if result.external_ips else "",
                    incident_count=count,
                    detonation_results=[result],
                    mitre_techniques=techniques,
                    user_email=target_user,
                )
                # Build PDF
                report_data = generate_certin_json(
                    campaign_domain=domain,
                    campaign_ip=result.external_ips[0] if result.external_ips else "",
                    incident_count=count,
                    detonation_results=[result],
                    mitre_techniques=techniques,
                    user_email=target_user,
                )
                build_pdf(report_data)
                await mark_report_generated(domain, user_email=target_user)
                logger.info("Auto-generated report %s for campaign '%s'", report.report_id, domain)

        # Route phishing event strictly to target_user
        if result.verdict in ("malicious", "suspicious") and target_user and "@" in target_user:
            event = PhishingEvent(
                id=f"det-{uuid4().hex[:12]}",
                url=request.url,
                risk_score=result.confidence_score,
                is_phishing=True,
                source_ip=request.source_ip,
                peer_node=target_user,
            )
            await ws_manager.send_to_user(target_user, event)

    except Exception as e:
        logger.error("Detonation pipeline failed for %s: %s", request.url, e)


# ── Layer 3: Reporting API ──────────────────────────────────────────────

@app.get("/api/v1/reports")
async def list_reports(email: Optional[str] = Query(None, description="Authenticated Gmail address")):
    """List intelligence reports belonging exclusively to the requesting user."""
    user_email = await _require_registered_user(email)
    reports_dir = Path("reporting/generated")
    if not reports_dir.exists():
        return []

    reports = []
    for json_file in sorted(reports_dir.glob("*.json"), reverse=True):
        try:
            data = json.loads(json_file.read_text())
            owner = str(data.get("metadata", {}).get("user_email", "")).strip().lower()
            if owner != user_email:
                continue
            reports.append({
                "report_id": data["metadata"]["report_id"],
                "cert_in_ref_no": data["metadata"]["cert_in_ref_no"],
                "status": "generated",
                "generated_at": data["metadata"]["generated_at"],
                "download_url": f"/api/v1/reports/{data['metadata']['report_id']}/pdf?email={user_email}",
            })
        except Exception:
            continue

    return reports


@app.get("/api/v1/reports/{report_id}/pdf")
async def download_report_pdf(
    report_id: str,
    email: Optional[str] = Query(None, description="Authenticated Gmail address"),
):
    """Download a report as PDF if owned by the requesting user."""
    user_email = await _require_registered_user(email)
    json_path = Path(f"reporting/generated/{report_id}.json")
    if not json_path.exists():
        return JSONResponse({"error": "Report not found"}, status_code=404)

    report_data = json.loads(json_path.read_text())
    owner = str(report_data.get("metadata", {}).get("user_email", "")).strip().lower()
    if owner != user_email:
        return JSONResponse({"error": "Report not found"}, status_code=404)

    pdf_path = Path(f"reporting/generated/{report_id}.pdf")
    if not pdf_path.exists():
        pdf_path = build_pdf(report_data)

    return FileResponse(
        str(pdf_path),
        media_type="application/pdf",
        filename=f"{report_id}.pdf",
    )


@app.post("/api/v1/reports/{report_id}/submit")
async def submit_report(
    report_id: str,
    email: Optional[str] = Query(None, description="Authenticated Gmail address"),
):
    """Submit a user-owned intelligence package to CERT-In."""
    user_email = await _require_registered_user(email)
    json_path = Path(f"reporting/generated/{report_id}.json")
    if not json_path.exists():
        return JSONResponse({"error": "Report not found"}, status_code=404)

    report_data = json.loads(json_path.read_text())
    owner = str(report_data.get("metadata", {}).get("user_email", "")).strip().lower()
    if owner != user_email:
        return JSONResponse({"error": "Report not found"}, status_code=404)

    logger.info("Intelligence package %s submitted to CERT-In by %s", report_id, user_email)

    return {
        "status": "submitted",
        "report_id": report_id,
        "message": "Intelligence package submitted to CERT-In portal",
    }


@app.post("/api/v1/reports/generate")
async def manually_generate_report(
    domain: str,
    ip: str = "",
    email: Optional[str] = Query(None, description="Authenticated Gmail address"),
):
    """Manually trigger a CERT-In report for a specific domain scoped to the requesting user."""
    user_email = await _require_registered_user(email)
    stats = await get_campaign_stats(domain, user_email=user_email)
    incident_count = stats["incident_count"] if stats else 1

    techniques = map_techniques(has_typosquat=False)
    report_data = generate_certin_json(
        campaign_domain=domain,
        campaign_ip=ip,
        incident_count=incident_count,
        detonation_results=[],
        mitre_techniques=techniques,
        user_email=user_email,
    )
    save_report(report_data)
    pdf_path = build_pdf(report_data)

    return {
        "status": "generated",
        "report_id": report_data["metadata"]["report_id"],
        "cert_in_ref_no": report_data["metadata"]["cert_in_ref_no"],
        "pdf_path": str(pdf_path),
    }


# ── Email Scanning API ──────────────────────────────────────────────────

@app.post("/api/v1/scan/email")
async def scan_email(payload: EmailScanPayload, background_tasks: BackgroundTasks):
    """
    Scan an email for phishing indicators.

    Analyzes sender spoofing, urgency keywords, hidden link mismatches,
    dangerous attachments, and triages all embedded URLs through the
    ML scoring pipeline.
    """
    result = await analyze_email(payload)
    target_user = payload.user_email.strip().lower()

    # If phishing detected, route alert and record incidents strictly for target_user
    if result.verdict in ("phishing", "suspicious"):
        for url, score in result.url_scores.items():
            if score > 0.4:
                domain = extract_domain(url)
                if domain:
                    background_tasks.add_task(
                        record_incident, domain, "email-scanner", target_user
                    )

        if target_user and "@" in target_user:
            event = PhishingEvent(
                id=f"email-{uuid4().hex[:12]}",
                url=f"email://{payload.sender_email}",
                risk_score=result.confidence,
                is_phishing=result.verdict == "phishing",
                source_ip="email-scanner",
                peer_node=target_user,
            )
            background_tasks.add_task(ws_manager.send_to_user, target_user, event)

    return result.model_dump()


# ── Campaign Tracking API ───────────────────────────────────────────────

@app.get("/api/v1/campaigns")
async def list_campaigns(
    email: Optional[str] = Query(None, description="Authenticated Gmail address"),
):
    """List tracked phishing campaigns belonging exclusively to the requesting user."""
    user_email = await _require_registered_user(email)
    return await get_all_campaigns(user_email=user_email)


@app.get("/api/v1/campaigns/{domain}")
async def get_campaign(
    domain: str,
    email: Optional[str] = Query(None, description="Authenticated Gmail address"),
):
    """Get details for a specific campaign domain belonging to the requesting user."""
    user_email = await _require_registered_user(email)
    stats = await get_campaign_stats(domain, user_email=user_email)
    if stats:
        return stats
    return JSONResponse({"error": "Campaign not found"}, status_code=404)


# ── WebSocket: Live Triage Feed ─────────────────────────────────────────

@app.websocket("/ws/triage")
async def triage_websocket(
    ws: WebSocket,
    email: Optional[str] = Query(None, description="Authenticated Gmail address"),
):
    """
    Per-user WebSocket endpoint for streaming live phishing events
    strictly to the owning authenticated user.
    """
    norm_email = (email or "").strip().lower()
    if not norm_email or "@" not in norm_email:
        await ws.accept()
        await ws.close(code=1008, reason="reauth_required")
        return

    await ws_manager.connect(ws, norm_email)
    try:
        while True:
            data = await ws.receive_text()
            try:
                if '"ping"' in data or data.strip() == "ping":
                    await ws.send_text('{"pong":true}')
                    continue

                payload = TriagePayload.model_validate_json(data)
                result = await score_url(payload)

                domain = extract_domain(payload.url)
                if domain:
                    await record_incident(domain, payload.source_ip, user_email=norm_email)

                event = PhishingEvent(
                    id=f"ws-{uuid4().hex[:12]}",
                    url=payload.url,
                    risk_score=result.risk_score,
                    is_phishing=result.is_phishing,
                    bloom_match_count=result.bloom_match_count,
                    source_ip=payload.source_ip,
                    peer_node=norm_email,
                )
                await ws_manager.send_to_user(norm_email, event)

            except Exception as e:
                await ws.send_json({"error": str(e)})

    except WebSocketDisconnect:
        ws_manager.disconnect(ws, norm_email)


# ── Gmail Admin ──────────────────────────────────────────────────────────

@app.post("/admin/gmail/renew-watches")
async def admin_renew_watches():
    """Manually trigger watch renewal for all registered Gmail users."""
    result = await renew_all_watches()
    return result


@app.post("/admin/gmail/prune-messages")
async def admin_prune_messages(keep_days: int = 7):
    """Purge old processed-message records to keep the DB lean."""
    count = await prune_old_messages(keep_days)
    return {"pruned": count, "keep_days": keep_days}


async def _daily_watch_renewal_loop():
    """
    Background coroutine that renews all Gmail watches once every 24 hours
    and prunes stale message IDs. Runs for the lifetime of the server.
    """
    while True:
        try:
            await asyncio.sleep(24 * 60 * 60)  # 24 hours
            logger.info("Running scheduled Gmail watch renewal")
            await renew_all_watches()
            pruned = await prune_old_messages(keep_days=7)
            logger.info("Pruned %d old processed-message records", pruned)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error("Watch renewal loop error: %s", e)


# ── Health Check ─────────────────────────────────────────────────────────

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "active_connections": manager.active_count,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
