"""
SOAR Backend — Live Threat Feed & Auto-Block Simulator (/simulator)

Provides an interactive SOC web dashboard and simulation API so you can inject
realistic phishing and safe emails directly through the live SOAR analysis
pipeline (analyze_email + score_url), inspect extracted ML features/threats,
watch events stream over /ws/triage, and inspect quarantined vs clean emails
(which also sync into the Android client's Inbox / Auto Blocked screens).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from campaign_db import record_incident
from gmail.inbox_routes import (
    _INBOX_SCAN_CACHE,
    _SIMULATED_EMAILS,
    _SIMULATED_EMAIL_DETAILS,
    _clean_snippet,
    list_inbox,
)
from gmail.user_store import get_all_users
from models import EmailScanPayload, PhishingEvent, TriagePayload
from models.email_analyzer import analyze_email, extract_urls_from_email
from models.feature_extractor import extract_domain
from models.triage_scorer import score_url

router = APIRouter(tags=["Simulator"])


class SimulatedEmailRequest(BaseModel):
    """Payload for simulating an inbound email through the SOAR pipeline."""
    sender_email: str
    sender_display_name: str = ""
    subject: str = ""
    body_text: str = ""
    body_html: str = ""
    attachment_names: list[str] = Field(default_factory=list)
    reply_to: str = ""
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    target_email: str = ""
    broadcast: bool = True


class GmailLiveScanRequest(BaseModel):
    """Request to scan real Gmail INBOX and/or SPAM folders live."""
    email: str
    labels: list[str] = Field(default_factory=lambda: ["INBOX", "SPAM"])
    max_results: int = Field(default=15, ge=1, le=50)


def _build_auth_header(sender_email: str, spf: str, dkim: str, dmarc: str) -> str:
    domain = sender_email.split("@")[-1].strip() if "@" in sender_email else ""
    if not domain:
        return ""
    if spf == "none" and dkim == "none" and dmarc == "none":
        return ""
    return (
        f"mx.google.com; "
        f"dkim={dkim} header.i=@{domain} header.d={domain}; "
        f"spf={spf} smtp.mailfrom={domain}; "
        f"dmarc={dmarc} header.from={domain}"
    )


@router.post("/api/v1/simulate/email")
async def simulate_email(payload: SimulatedEmailRequest):
    """
    Run a simulated inbound email through analyze_email() and score_url(),
    persist it in the simulated inbox store, and broadcast to /ws/triage.
    """
    from main import manager

    headers: dict[str, str] = {}
    if payload.reply_to.strip():
        headers["reply-to"] = payload.reply_to.strip()
    auth_header = _build_auth_header(
        payload.sender_email,
        payload.spf.lower().strip(),
        payload.dkim.lower().strip(),
        payload.dmarc.lower().strip(),
    )
    if auth_header:
        headers["authentication-results"] = auth_header

    msg_id = f"sim-{uuid4().hex[:12]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    date_display = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")

    scan_payload = EmailScanPayload(
        sender_email=payload.sender_email.strip(),
        sender_display_name=payload.sender_display_name.strip(),
        subject=payload.subject,
        body_text=payload.body_text,
        body_html=payload.body_html,
        urls=[],
        headers=headers,
        attachment_names=[a.strip() for a in payload.attachment_names if a.strip()],
        message_id=f"<{msg_id}@simulator.soar.local>",
    )

    result = await analyze_email(scan_payload)
    verdict = result.verdict
    confidence = round(result.confidence, 4)
    auto_blocked = verdict.lower() == "phishing" and confidence >= 0.70

    # Collect per-URL ML feature breakdown for the simulator UI
    extracted_urls = extract_urls_from_email(scan_payload)
    url_features: list[dict] = []
    seen_urls: set[str] = set()
    for url in extracted_urls:
        if url in seen_urls:
            continue
        seen_urls.add(url)
        triage = await score_url(
            TriagePayload(
                url=url,
                client_score=0.0,
                source_ip="simulator",
                peer_node="web-simulator",
            )
        )
        url_features.append({
            "url": url,
            "risk_score": triage.risk_score,
            "action": triage.action,
            "is_phishing": triage.is_phishing,
            "features": triage.features.model_dump(),
        })

    if verdict in ("phishing", "suspicious"):
        target_user = payload.target_email.strip().lower() or "simulator@soar.local"
        for url, score in result.url_scores.items():
            if score > 0.4:
                dom = extract_domain(url)
                if dom:
                    await record_incident(dom, "web-simulator", user_email=target_user)

    threats_dump = [t.model_dump() for t in result.threats]
    target_user = payload.target_email.strip().lower() or "simulator@soar.local"
    recipient_display = target_user
    clean_attachments = [a.strip() for a in payload.attachment_names if a.strip()]

    summary_item = {
        "msg_id": msg_id,
        "thread_id": f"thr-{msg_id}",
        "sender_email": scan_payload.sender_email,
        "sender_display": scan_payload.sender_display_name,
        "recipient": recipient_display,
        "subject": scan_payload.subject or "(No Subject)",
        "date": date_display,
        "snippet": _clean_snippet(scan_payload.body_text, scan_payload.body_html),
        "is_unread": True,
        "has_attachment": len(clean_attachments) > 0,
        "attachment_count": len(clean_attachments),
        "verdict": verdict,
        "confidence": confidence,
        "threat_count": len(threats_dump),
        "urls_extracted": result.urls_extracted,
        "auto_blocked": auto_blocked,
        "threats": threats_dump,
        "simulated_at": now_iso,
        "_target_email": target_user,
    }

    detail_item = {
        "msg_id": msg_id,
        "thread_id": f"thr-{msg_id}",
        "sender_email": scan_payload.sender_email,
        "sender_display": scan_payload.sender_display_name,
        "subject": scan_payload.subject or "(No Subject)",
        "date": date_display,
        "message_id_header": scan_payload.message_id,
        "is_unread": True,
        "labels": ["INBOX", "UNREAD", "SIMULATED"],
        "attachment_names": clean_attachments,
        "body_text": scan_payload.body_text,
        "body_html": scan_payload.body_html,
        "verdict": verdict,
        "confidence": confidence,
        "threats": threats_dump,
        "url_scores": result.url_scores,
        "urls_extracted": result.urls_extracted,
        "scanned_at": result.scanned_at.isoformat(),
        "_target_email": target_user,
    }

    _SIMULATED_EMAILS.insert(0, summary_item)
    if len(_SIMULATED_EMAILS) > 100:
        removed = _SIMULATED_EMAILS.pop()
        _SIMULATED_EMAIL_DETAILS.pop(removed.get("msg_id", ""), None)
    _SIMULATED_EMAIL_DETAILS[msg_id] = detail_item

    event = PhishingEvent(
        id=f"sim-{uuid4().hex[:12]}",
        url=f"email://{scan_payload.sender_email}",
        risk_score=confidence,
        is_phishing=(verdict == "phishing"),
        source_ip="web-simulator",
        peer_node=target_user,
    )
    if payload.broadcast:
        await manager.send_to_user(target_user, event)

    return {
        "msg_id": msg_id,
        "verdict": verdict,
        "confidence": confidence,
        "auto_blocked": auto_blocked,
        "threat_count": len(threats_dump),
        "urls_extracted": result.urls_extracted,
        "threats": threats_dump,
        "url_scores": result.url_scores,
        "url_features": url_features,
        "summary": {k: v for k, v in summary_item.items() if not k.startswith("_")},
        "event": event.model_dump(mode="json"),
    }


@router.get("/api/v1/simulate/state")
async def get_simulation_state(email: Optional[str] = Query(None)):
    """Return current simulated emails, registered Gmail users, and user-scoped WebSocket events."""
    from main import manager

    users = await get_all_users()
    target = (email or "").strip().lower()
    return {
        "registered_users": [u["email"] for u in users],
        "simulated_emails": [
            {k: v for k, v in m.items() if not k.startswith("_")}
            for m in _SIMULATED_EMAILS
        ],
        "recent_events": [e.model_dump(mode="json") for e in manager.get_recent_events(target)],
    }


@router.post("/api/v1/simulate/scan-gmail")
async def scan_real_gmail_live(payload: GmailLiveScanRequest):
    """
    Scan real emails from a registered Google account across INBOX and/or SPAM,
    stream every scanned item to /ws/triage, and return verdict breakdowns.
    """
    from main import manager

    target_email = payload.email.strip()
    if not target_email:
        raise HTTPException(status_code=422, detail="Gmail address is required")

    allowed = {"INBOX", "SPAM"}
    target_labels = [lbl.strip().upper() for lbl in payload.labels if lbl.strip().upper() in allowed]
    if not target_labels:
        target_labels = ["INBOX", "SPAM"]

    # Always evaluate real Gmail messages with the latest analyzer rules
    _INBOX_SCAN_CACHE.clear()

    scanned_messages: list[dict] = []
    phishing_count = 0
    suspicious_count = 0
    safe_count = 0

    for label in target_labels:
        resp = await list_inbox(
            email=target_email,
            max_results=payload.max_results,
            page_token=None,
            label=label,
        )
        for msg in resp.get("messages", []):
            msg_id = msg.get("msg_id", "")
            if msg_id.startswith("sim-"):
                continue

            item = dict(msg)
            item["source_label"] = label
            verdict = str(item.get("verdict", "safe")).lower()
            confidence = float(item.get("confidence", 0.0) or 0.0)
            item["auto_blocked"] = verdict == "phishing" and confidence >= 0.70

            if verdict == "phishing":
                phishing_count += 1
            elif verdict == "suspicious":
                suspicious_count += 1
            else:
                safe_count += 1

            scanned_messages.append(item)

            event = PhishingEvent(
                id=f"live-{uuid4().hex[:12]}",
                url=f"email://{item.get('sender_email') or 'unknown'}",
                risk_score=confidence,
                is_phishing=(verdict == "phishing"),
                source_ip=f"gmail-live-{label.lower()}",
                peer_node=target_email.lower(),
            )
            await manager.send_to_user(target_email.lower(), event)

    return {
        "email": target_email,
        "labels_scanned": target_labels,
        "total_scanned": len(scanned_messages),
        "phishing_count": phishing_count,
        "suspicious_count": suspicious_count,
        "safe_count": safe_count,
        "messages": scanned_messages,
    }


@router.delete("/api/v1/simulate/clear")
async def clear_simulations():
    """Clear all simulated emails from memory."""
    count = len(_SIMULATED_EMAILS)
    _SIMULATED_EMAILS.clear()
    _SIMULATED_EMAIL_DETAILS.clear()
    for key in [
        k for k in _INBOX_SCAN_CACHE
        if (isinstance(k, tuple) and str(k[1]).startswith("sim-")) or str(k).startswith("sim-")
    ]:
        _INBOX_SCAN_CACHE.pop(key, None)
    return {"status": "cleared", "removed": count}


_SIMULATOR_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOAR Live Threat Feed &amp; Auto-Block Simulator</title>
  <style>
    :root {
      --bg: #070b14;
      --surface: #0f172a;
      --surface-2: #162038;
      --border: rgba(148, 163, 184, 0.18);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --cyan: #00e5ff;
      --danger: #ff4757;
      --warning: #ffa502;
      --success: #2ed573;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top right, rgba(0, 229, 255, 0.08), transparent 40%), var(--bg);
      color: var(--text);
      line-height: 1.45;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 18px 24px;
      background: rgba(15, 23, 42, 0.85);
      border-bottom: 1px solid var(--border);
      backdrop-filter: blur(12px);
      position: sticky;
      top: 0;
      z-index: 20;
    }
    .brand h1 { margin: 0; font-size: 1.2rem; display: flex; align-items: center; gap: 8px; }
    .brand p { margin: 2px 0 0; color: var(--muted); font-size: 0.82rem; }
    .header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .ws-pill {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 7px 12px; border-radius: 999px;
      font-size: 0.78rem; font-weight: 700;
      background: var(--surface-2); border: 1px solid var(--border);
    }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--warning); }
    .dot.ok { background: var(--success); box-shadow: 0 0 8px var(--success); }
    .dot.err { background: var(--danger); }
    button {
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 13px;
      border-radius: 10px;
      font-size: 0.84rem;
      font-weight: 600;
      cursor: pointer;
      transition: transform 0.1s ease, border-color 0.15s ease, background 0.15s ease;
    }
    button:hover { border-color: var(--cyan); }
    button:active { transform: scale(0.98); }
    button.primary {
      background: linear-gradient(135deg, #00c4db, #0095ff);
      color: #03101d;
      border-color: transparent;
      font-weight: 700;
    }
    button.danger {
      background: rgba(255, 71, 87, 0.15);
      border-color: rgba(255, 71, 87, 0.45);
      color: #ff8a95;
    }
    button.stream-active {
      background: rgba(46, 213, 115, 0.16);
      border-color: var(--success);
      color: var(--success);
    }
    main { max-width: 1440px; margin: 0 auto; padding: 20px 24px 48px; }
    .presets-bar {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px 16px;
      margin-bottom: 18px;
    }
    .presets-title { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 700; margin-bottom: 10px; }
    .preset-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
    .preset-btn { text-align: left; padding: 10px 12px; display: flex; flex-direction: column; gap: 3px; }
    .preset-btn .p-tag { font-size: 0.7rem; font-weight: 700; text-transform: uppercase; }
    .preset-btn .p-name { font-size: 0.86rem; color: var(--text); }
    .preset-btn .p-sub { font-size: 0.74rem; color: var(--muted); }
    .tag-danger { color: var(--danger); }
    .tag-warn { color: var(--warning); }
    .tag-safe { color: var(--success); }

    .grid-2 { display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 18px; margin-bottom: 18px; }
    .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; }
    @media (max-width: 1280px) { .grid-4 { grid-template-columns: repeat(2, 1fr); } }
    @media (max-width: 1060px) { .grid-2 { grid-template-columns: 1fr; } }
    @media (max-width: 760px) { .grid-4 { grid-template-columns: 1fr; } }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      min-height: 220px;
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 0.98rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .count-pill {
      font-size: 0.74rem; padding: 2px 9px; border-radius: 999px;
      background: var(--surface-2); color: var(--cyan); border: 1px solid var(--border);
    }
    .form-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
    .form-grid .full { grid-column: 1 / -1; }
    .auth-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
    label { display: block; font-size: 0.74rem; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
    input, select, textarea {
      width: 100%;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 9px;
      padding: 8px 10px;
      font-size: 0.84rem;
      font-family: inherit;
    }
    textarea { min-height: 76px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; }
    input:focus, select:focus, textarea:focus { outline: none; border-color: var(--cyan); }
    .form-footer { margin-top: 12px; display: flex; gap: 10px; justify-content: flex-end; }

    .verdict-box {
      padding: 14px; border-radius: 12px; background: var(--surface-2);
      border: 1px solid var(--border); margin-bottom: 12px;
    }
    .verdict-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; }
    .verdict-badge {
      padding: 4px 10px; border-radius: 999px; font-size: 0.76rem; font-weight: 800; letter-spacing: 0.04em;
    }
    .v-phishing { background: rgba(255, 71, 87, 0.2); color: #ff6b7a; border: 1px solid rgba(255, 71, 87, 0.5); }
    .v-suspicious { background: rgba(255, 165, 2, 0.2); color: #ffc048; border: 1px solid rgba(255, 165, 2, 0.5); }
    .v-safe { background: rgba(46, 213, 115, 0.18); color: #55efc4; border: 1px solid rgba(46, 213, 115, 0.45); }
    .progress-track { height: 8px; border-radius: 999px; background: rgba(255,255,255,0.08); overflow: hidden; }
    .progress-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease; }

    .scroll-list { display: flex; flex-direction: column; gap: 9px; max-height: 440px; overflow-y: auto; padding-right: 4px; }
    .item-card {
      background: var(--surface-2); border: 1px solid var(--border);
      border-radius: 12px; padding: 11px 12px; font-size: 0.82rem;
    }
    .item-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 4px; }
    .item-title { font-weight: 700; color: var(--text); word-break: break-word; }
    .item-meta { font-size: 0.74rem; color: var(--muted); word-break: break-word; }
    .threat-chip {
      display: inline-block; margin: 4px 6px 0 0; padding: 3px 8px; border-radius: 6px;
      font-size: 0.72rem; background: rgba(255, 71, 87, 0.14); border: 1px solid rgba(255, 71, 87, 0.35); color: #ff9aa3;
    }
    .threat-chip.medium {
      background: rgba(255, 165, 2, 0.14); border-color: rgba(255, 165, 2, 0.35); color: #ffd07b;
    }
    .feature-table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.74rem; }
    .feature-table th, .feature-table td { text-align: left; padding: 5px 6px; border-bottom: 1px solid var(--border); }
    .feature-table th { color: var(--muted); font-weight: 600; }
    .empty { color: var(--muted); font-size: 0.82rem; text-align: center; padding: 28px 12px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .gmail-bar {
      background: var(--surface);
      border: 1px solid rgba(0, 229, 255, 0.28);
      border-radius: 14px;
      padding: 14px 16px;
      margin-bottom: 18px;
    }
    .gmail-controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 10px; }
    .gmail-controls input { flex: 1 1 260px; max-width: 380px; }
    .gmail-status { font-size: 0.8rem; color: var(--muted); margin-bottom: 10px; }
    .gmail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 10px; max-height: 290px; overflow-y: auto; }
    .clickable-card { cursor: pointer; transition: border-color 0.15s ease; }
    .clickable-card:hover { border-color: var(--cyan); }
    .folder-tag {
      font-size: 0.68rem; font-weight: 800; padding: 2px 6px; border-radius: 5px;
      margin-right: 6px; background: rgba(0, 229, 255, 0.14); color: var(--cyan);
    }
    .folder-tag.spam { background: rgba(255, 165, 2, 0.16); color: #ffc048; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1><span>🛡️</span> SOAR Live Threat Feed &amp; Auto-Block Simulator</h1>
      <p>Scan your real Google account (<code>INBOX</code> + <code>SPAM</code>) or inject simulated emails directly into <code>analyze_email()</code>, <code>score_url()</code>, and <code>/ws/triage</code>.</p>
    </div>
    <div class="header-actions">
      <div class="ws-pill"><span id="wsDot" class="dot"></span><span id="wsText">Connecting /ws/triage...</span></div>
      <button id="streamBtn" onclick="toggleStream()">▶ Start Live Attack Stream</button>
      <button class="danger" onclick="clearSimulations()">Clear Simulated Emails</button>
    </div>
  </header>

  <main>
    <section class="gmail-bar">
      <div class="presets-title">Real Google Account Live Scanner (INBOX + SPAM)</div>
      <div class="gmail-controls">
        <input id="gmailAccountInput" list="registeredUsersList" type="email" placeholder="Registered Gmail address (e.g. user@gmail.com)" />
        <datalist id="registeredUsersList"></datalist>
        <button class="primary" onclick="scanRealGmail(['INBOX','SPAM'])">Scan Real Gmail (INBOX + SPAM)</button>
        <button onclick="scanRealGmail(['SPAM'])">Scan SPAM Only</button>
        <button onclick="scanRealGmail(['INBOX'])">Scan INBOX Only</button>
      </div>
      <div id="gmailScanStatus" class="gmail-status">Select or enter a registered Gmail account to live-scan real Inbox and Spam messages through the model.</div>
      <div id="gmailScanResults" class="gmail-grid"></div>
    </section>

    <section class="presets-bar">
      <div class="presets-title">One-Click Attack &amp; Safe Email Presets</div>
      <div class="preset-grid" id="presetGrid"></div>
    </section>

    <section class="grid-2">
      <div class="card">
        <h2>Custom Email &amp; Header Inspector</h2>
        <div class="form-grid">
          <div>
            <label for="senderEmail">Sender Email</label>
            <input id="senderEmail" type="text" value="security@paypa1.com" />
          </div>
          <div>
            <label for="senderDisplay">Display Name</label>
            <input id="senderDisplay" type="text" value="PayPal Security" />
          </div>
          <div class="full">
            <label for="subject">Subject</label>
            <input id="subject" type="text" value="Urgent: Your account will be suspended within 24 hours" />
          </div>
          <div>
            <label for="replyTo">Reply-To (optional)</label>
            <input id="replyTo" type="text" value="" placeholder="attacker@evil.xyz" />
          </div>
          <div>
            <label for="attachments">Attachment Names (comma-separated)</label>
            <input id="attachments" type="text" value="" placeholder="invoice.docm, payload.exe" />
          </div>
          <div class="full auth-row">
            <div>
              <label for="spf">SPF</label>
              <select id="spf"><option value="fail">fail</option><option value="softfail">softfail</option><option value="none">none</option><option value="pass">pass</option></select>
            </div>
            <div>
              <label for="dkim">DKIM</label>
              <select id="dkim"><option value="none">none</option><option value="fail">fail</option><option value="pass">pass</option></select>
            </div>
            <div>
              <label for="dmarc">DMARC</label>
              <select id="dmarc"><option value="fail">fail</option><option value="none">none</option><option value="pass">pass</option></select>
            </div>
          </div>
          <div class="full">
            <label for="bodyText">Plain Text Body</label>
            <textarea id="bodyText">Unauthorized access detected. Failure to verify your account within 24 hours will result in suspension.</textarea>
          </div>
          <div class="full">
            <label for="bodyHtml">HTML Body (optional)</label>
            <textarea id="bodyHtml">&lt;p&gt;Click below to verify:&lt;/p&gt;&lt;a href="http://paypa1-account-verify.xyz/login/auth"&gt;https://paypal.com/verify&lt;/a&gt;</textarea>
          </div>
        </div>
        <div class="form-footer">
          <button class="primary" onclick="submitCustomForm()">Scan &amp; Inject Email</button>
        </div>
      </div>

      <div class="card">
        <h2>Real-Time Model Verdict &amp; Feature Breakdown <span id="lastMsgId" class="count-pill">Ready</span></h2>
        <div id="breakdownPanel">
          <div class="empty">Click any preset above or submit the custom form to inspect the ML + heuristic verdict, extracted threats, and URL risk vectors.</div>
        </div>
      </div>
    </section>

    <section class="grid-4">
      <div class="card">
        <h2>Live WebSocket Threat Feed <span id="wsCount" class="count-pill">0</span></h2>
        <div id="wsFeed" class="scroll-list"><div class="empty">Waiting for /ws/triage events...</div></div>
      </div>
      <div class="card">
        <h2>Auto-Blocked Quarantine <span id="blockedCount" class="count-pill">0</span></h2>
        <div id="blockedList" class="scroll-list"><div class="empty">No quarantined emails yet.</div></div>
      </div>
      <div class="card">
        <h2>Spam Folder <span id="spamCount" class="count-pill">0</span></h2>
        <div id="spamList" class="scroll-list"><div class="empty">No spam/suspicious emails yet.</div></div>
      </div>
      <div class="card">
        <h2>Clean Inbox <span id="inboxCount" class="count-pill">0</span></h2>
        <div id="inboxList" class="scroll-list"><div class="empty">No clean emails yet.</div></div>
      </div>
    </section>
  </main>

  <script>
    const PRESETS = [
      {
        tag: "PHISHING • TYPOSQUAT",
        tagClass: "tag-danger",
        name: "PayPal Typosquat + Hidden Link",
        sub: "paypa1.com • DMARC fail • mismatched href",
        payload: {
          sender_email: "security@paypa1.com",
          sender_display_name: "PayPal Security",
          subject: "Urgent: Verify your account within 24 hours",
          reply_to: "",
          spf: "fail", dkim: "none", dmarc: "fail",
          attachment_names: [],
          body_text: "We detected unauthorized access. Verify your account immediately or your account will be suspended within 24 hours.",
          body_html: '<p>Please confirm your identity:</p><a href="http://paypa1-account-verify.xyz/login/auth">https://paypal.com/verify</a>'
        }
      },
      {
        tag: "PHISHING • CREDENTIAL HARVEST",
        tagClass: "tag-danger",
        name: "Microsoft 365 Urgent Harvest",
        sub: "msft-auth-verify.top • IP URL • pressure text",
        payload: {
          sender_email: "alerts@msft-auth-verify.top",
          sender_display_name: "Microsoft Security",
          subject: "Your account has been locked due to unauthorized access",
          reply_to: "",
          spf: "fail", dkim: "fail", dmarc: "fail",
          attachment_names: [],
          body_text: "Your account has been locked following a login attempt. Reset your password immediately within 24 hours: http://185.220.101.45/login/verify/account",
          body_html: ""
        }
      },
      {
        tag: "PHISHING • MALWARE DROPPER",
        tagClass: "tag-danger",
        name: "Weaponized Invoice Dropper",
        sub: ".docm macro • Reply-To mismatch",
        payload: {
          sender_email: "invoices@vendor-billing-portal.org",
          sender_display_name: "Billing Department",
          subject: "Overdue Invoice #INV-2026-8841",
          reply_to: "collect@darkmail.ru",
          spf: "fail", dkim: "none", dmarc: "fail",
          attachment_names: ["INV_2026_Overdue_Macro.docm"],
          body_text: "Please review the attached overdue invoice and confirm payment.",
          body_html: ""
        }
      },
      {
        tag: "PHISHING • SPEAR-PHISH",
        tagClass: "tag-danger",
        name: "HDFC Bank KYC Suspension",
        sub: "Brand spoof • hidden KYC URL",
        payload: {
          sender_email: "no-reply@hdfcbank-kyc-portal.xyz",
          sender_display_name: "HDFC Bank Alert",
          subject: "Action Required: KYC verification pending",
          reply_to: "",
          spf: "fail", dkim: "none", dmarc: "fail",
          attachment_names: [],
          body_text: "Failure to verify your account within 24 hours means your account will be suspended.",
          body_html: '<p>Update KYC:</p><a href="http://hdfc-kyc-update-secure.top/login/verify/pan-card/update">https://hdfcbank.com/kyc</a>'
        }
      },
      {
        tag: "SUSPICIOUS • GREY ZONE",
        tagClass: "tag-warn",
        name: "Suspicious Grey-Zone Promo",
        sub: "Unauthenticated • Reply-To + urgency",
        payload: {
          sender_email: "promo@daily-offers-online.click",
          sender_display_name: "Deals Desk",
          subject: "Verify your account reward within 24 hours",
          reply_to: "support@promo-redirector.xyz",
          spf: "none", dkim: "none", dmarc: "none",
          attachment_names: [],
          body_text: "Claim your voucher within 24 hours and verify your account at http://daily-offers-online.click/claim/bonus",
          body_html: ""
        }
      },
      {
        tag: "SAFE • AUTHENTICATED",
        tagClass: "tag-safe",
        name: "GitHub Security Notice",
        sub: "SPF/DKIM/DMARC pass • official link",
        payload: {
          sender_email: "noreply@github.com",
          sender_display_name: "GitHub",
          subject: "Security notice: new SSH key added to your account",
          reply_to: "",
          spf: "pass", dkim: "pass", dmarc: "pass",
          attachment_names: [],
          body_text: "A new SSH key was added to your GitHub account. Review your keys at https://github.com/settings/security",
          body_html: ""
        }
      }
    ];

    let ws = null;
    let wsEvents = [];
    let streamTimer = null;
    let streamCursor = 0;

    function el(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    function renderPresets() {
      const grid = document.getElementById("presetGrid");
      grid.innerHTML = "";
      PRESETS.forEach((p, idx) => {
        const btn = el("button", "preset-btn");
        btn.onclick = () => triggerPreset(idx);
        btn.appendChild(el("span", "p-tag " + p.tagClass, p.tag));
        btn.appendChild(el("span", "p-name", p.name));
        btn.appendChild(el("span", "p-sub", p.sub));
        grid.appendChild(btn);
      });
    }

    function fillForm(p) {
      document.getElementById("senderEmail").value = p.sender_email || "";
      document.getElementById("senderDisplay").value = p.sender_display_name || "";
      document.getElementById("subject").value = p.subject || "";
      document.getElementById("replyTo").value = p.reply_to || "";
      document.getElementById("attachments").value = (p.attachment_names || []).join(", ");
      document.getElementById("spf").value = p.spf || "none";
      document.getElementById("dkim").value = p.dkim || "none";
      document.getElementById("dmarc").value = p.dmarc || "none";
      document.getElementById("bodyText").value = p.body_text || "";
      document.getElementById("bodyHtml").value = p.body_html || "";
    }

    async function triggerPreset(idx) {
      const p = PRESETS[idx].payload;
      fillForm(p);
      await sendSimulation(p);
    }

    async function submitCustomForm() {
      const attachmentsRaw = document.getElementById("attachments").value;
      const payload = {
        sender_email: document.getElementById("senderEmail").value,
        sender_display_name: document.getElementById("senderDisplay").value,
        subject: document.getElementById("subject").value,
        reply_to: document.getElementById("replyTo").value,
        attachment_names: attachmentsRaw.split(",").map(s => s.trim()).filter(Boolean),
        spf: document.getElementById("spf").value,
        dkim: document.getElementById("dkim").value,
        dmarc: document.getElementById("dmarc").value,
        body_text: document.getElementById("bodyText").value,
        body_html: document.getElementById("bodyHtml").value
      };
      await sendSimulation(payload);
    }

    function getActiveSimulatorEmail() {
      const inp = document.getElementById("gmailAccountInput");
      const val = inp ? (inp.value || "").trim().toLowerCase() : "";
      return val && val.includes("@") ? val : "simulator@soar.local";
    }

    async function sendSimulation(payload) {
      const enriched = Object.assign({}, payload, { target_email: getActiveSimulatorEmail() });
      const res = await fetch("/api/v1/simulate/email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(enriched)
      });
      const data = await res.json();
      renderBreakdown(data);
      await loadState();
    }

    function renderBreakdown(data) {
      const panel = document.getElementById("breakdownPanel");
      document.getElementById("lastMsgId").textContent = data.msg_id || "Done";
      panel.innerHTML = "";

      const pct = Math.round((data.confidence || 0) * 100);
      const box = el("div", "verdict-box");
      const top = el("div", "verdict-top");

      let badgeClass = "v-safe";
      let badgeLabel = "SAFE (DELIVERED TO INBOX)";
      let fillColor = "var(--success)";
      if (data.auto_blocked || data.verdict === "phishing") {
        badgeClass = "v-phishing";
        badgeLabel = data.auto_blocked ? "AUTO-BLOCKED / QUARANTINED" : "PHISHING";
        fillColor = "var(--danger)";
      } else if (data.verdict === "suspicious") {
        badgeClass = "v-suspicious";
        badgeLabel = "SUSPICIOUS (FLAGGED)";
        fillColor = "var(--warning)";
      }

      top.appendChild(el("span", "verdict-badge " + badgeClass, badgeLabel));
      top.appendChild(el("strong", null, "Confidence: " + pct + "% (" + data.threat_count + " threats)"));
      box.appendChild(top);

      const track = el("div", "progress-track");
      const fill = el("div", "progress-fill");
      fill.style.width = Math.min(100, Math.max(4, pct)) + "%";
      fill.style.background = fillColor;
      track.appendChild(fill);
      box.appendChild(track);
      panel.appendChild(box);

      const threatsWrap = el("div");
      if ((data.threats || []).length === 0) {
        threatsWrap.appendChild(el("div", "item-meta", "No threat indicators detected."));
      } else {
        data.threats.forEach(t => {
          const chip = el("div", "threat-chip" + (t.severity === "medium" ? " medium" : ""));
          chip.textContent = "[" + t.severity.toUpperCase() + "] " + t.type + ": " + t.detail;
          threatsWrap.appendChild(chip);
        });
      }
      panel.appendChild(threatsWrap);

      const hasUrlFeatures = (data.url_features || []).length > 0;
      const urlScoreEntries = Object.entries(data.url_scores || {});
      if (hasUrlFeatures) {
        const tbl = el("table", "feature-table");
        const thead = el("thead");
        const hr = el("tr");
        ["Extracted URL", "Score", "Action", "Entropy", "Typosquat", "TLD", "Keywords"].forEach(h => hr.appendChild(el("th", null, h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = el("tbody");
        data.url_features.forEach(u => {
          const f = u.features || {};
          const tr = el("tr");
          tr.appendChild(el("td", "mono", u.url));
          tr.appendChild(el("td", null, (u.risk_score * 100).toFixed(0) + "%"));
          tr.appendChild(el("td", null, u.action));
          tr.appendChild(el("td", null, Number(f.entropy || 0).toFixed(2)));
          tr.appendChild(el("td", null, Number(f.typosquat_score || 0).toFixed(2) + (f.typosquat_target ? " (" + f.typosquat_target + ")" : "")));
          tr.appendChild(el("td", null, Number(f.tld_risk || 0).toFixed(2)));
          tr.appendChild(el("td", null, f.suspicious_keyword_count || 0));
          tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        panel.appendChild(tbl);
      } else if (urlScoreEntries.length > 0) {
        const tbl = el("table", "feature-table");
        const thead = el("thead");
        const hr = el("tr");
        ["Extracted URL", "Risk Score"].forEach(h => hr.appendChild(el("th", null, h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = el("tbody");
        urlScoreEntries.forEach(([u, score]) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono", u));
          tr.appendChild(el("td", null, (Number(score || 0) * 100).toFixed(0) + "%"));
          tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        panel.appendChild(tbl);
      }
    }

    let lastRealMessages = [];
    let lastRealEmail = "";

    function isBlockedItem(m) {
      return Boolean(m.auto_blocked || (String(m.verdict || "").toLowerCase() === "phishing" && Number(m.confidence || 0) >= 0.70));
    }

    function isSpamItem(m) {
      if (isBlockedItem(m)) return false;
      return String(m.verdict || "").toLowerCase() === "suspicious" || String(m.source_label || "").toUpperCase() === "SPAM";
    }

    function renderEmailLists(items) {
      const allItems = items || [];
      const blocked = allItems.filter(isBlockedItem);
      const spam = allItems.filter(isSpamItem);
      const clean = allItems.filter(m => !isBlockedItem(m) && !isSpamItem(m));

      document.getElementById("blockedCount").textContent = blocked.length;
      document.getElementById("spamCount").textContent = spam.length;
      document.getElementById("inboxCount").textContent = clean.length;

      const blockedEl = document.getElementById("blockedList");
      const spamEl = document.getElementById("spamList");
      const inboxEl = document.getElementById("inboxList");
      blockedEl.innerHTML = "";
      spamEl.innerHTML = "";
      inboxEl.innerHTML = "";

      if (blocked.length === 0) blockedEl.appendChild(el("div", "empty", "No quarantined emails yet."));
      if (spam.length === 0) spamEl.appendChild(el("div", "empty", "No spam/suspicious emails yet."));
      if (clean.length === 0) inboxEl.appendChild(el("div", "empty", "No clean emails yet."));

      blocked.forEach(m => blockedEl.appendChild(buildEmailCard(m, "blocked")));
      spam.forEach(m => spamEl.appendChild(buildEmailCard(m, "spam")));
      clean.forEach(m => inboxEl.appendChild(buildEmailCard(m, "clean")));
    }

    function buildEmailCard(m, bucket) {
      const card = el("div", "item-card" + (m.source_label && lastRealEmail ? " clickable-card" : ""));
      if (m.source_label && lastRealEmail) {
        card.onclick = () => inspectRealEmail(m.msg_id, lastRealEmail);
      }
      const head = el("div", "item-head");
      const titleWrap = el("span", "item-title");
      if (m.source_label) {
        const lbl = String(m.source_label).toUpperCase();
        titleWrap.appendChild(el("span", "folder-tag" + (lbl === "SPAM" ? " spam" : ""), lbl));
      }
      titleWrap.appendChild(document.createTextNode(m.subject || "(No Subject)"));
      head.appendChild(titleWrap);

      const badgeClass = bucket === "blocked" ? "v-phishing" : (bucket === "spam" || m.verdict === "suspicious" ? "v-suspicious" : "v-safe");
      head.appendChild(el("span", "verdict-badge " + badgeClass,
        (m.verdict || "safe").toUpperCase() + " " + Math.round((m.confidence || 0) * 100) + "%"));
      card.appendChild(head);
      card.appendChild(el("div", "item-meta", "From: " + (m.sender_display ? m.sender_display + " <" + m.sender_email + ">" : m.sender_email)));
      if (m.snippet) card.appendChild(el("div", "item-meta", m.snippet));
      return card;
    }

    function renderWsFeed() {
      const feed = document.getElementById("wsFeed");
      document.getElementById("wsCount").textContent = wsEvents.length;
      feed.innerHTML = "";
      if (wsEvents.length === 0) {
        feed.appendChild(el("div", "empty", "Waiting for /ws/triage events..."));
        return;
      }
      wsEvents.forEach(ev => {
        const card = el("div", "item-card");
        const head = el("div", "item-head");
        const isPhish = ev.is_phishing || ev.risk_score >= 0.70;
        head.appendChild(el("span", "item-title", isPhish ? "🚨 MALICIOUS EVENT" : "✅ TRIAGE EVENT"));
        head.appendChild(el("span", "verdict-badge " + (isPhish ? "v-phishing" : "v-safe"), Math.round((ev.risk_score || 0) * 100) + "%"));
        card.appendChild(head);
        card.appendChild(el("div", "item-meta mono", ev.url || ""));
        card.appendChild(el("div", "item-meta", "Source: " + (ev.source_ip || "n/a") + " • Node: " + (ev.peer_node || "n/a")));
        feed.appendChild(card);
      });
    }

    async function loadState() {
      const activeEmail = getActiveSimulatorEmail();
      const res = await fetch("/api/v1/simulate/state?email=" + encodeURIComponent(activeEmail));
      const state = await res.json();
      const users = state.registered_users || [];
      const datalist = document.getElementById("registeredUsersList");
      const acctInput = document.getElementById("gmailAccountInput");
      if (datalist) {
        datalist.innerHTML = "";
        users.forEach(u => {
          const opt = document.createElement("option");
          opt.value = u;
          datalist.appendChild(opt);
        });
      }
      if (acctInput && !acctInput.value && users.length > 0) {
        acctInput.value = users[0];
        if (wsEmail !== getActiveSimulatorEmail()) {
          connectWebSocket();
        }
      }
      renderEmailLists((state.simulated_emails || []).concat(lastRealMessages));
      if (wsEvents.length === 0 && (state.recent_events || []).length > 0) {
        wsEvents = state.recent_events.slice().reverse().slice(0, 50);
        renderWsFeed();
      }
    }

    async function scanRealGmail(labels) {
      const email = (document.getElementById("gmailAccountInput").value || "").trim();
      const statusEl = document.getElementById("gmailScanStatus");
      const grid = document.getElementById("gmailScanResults");
      if (!email) {
        statusEl.textContent = "Enter a registered Gmail address first (or sign in through the Android app).";
        return;
      }
      if (wsEmail !== email.toLowerCase()) {
        wsEvents = [];
        renderWsFeed();
        connectWebSocket();
      }
      statusEl.textContent = "Scanning real Gmail (" + labels.join(" + ") + ") for " + email + "...";
      grid.innerHTML = "";
      try {
        const res = await fetch("/api/v1/simulate/scan-gmail", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: email, labels: labels, max_results: 15 })
        });
        const data = await res.json();
        if (!res.ok) {
          statusEl.textContent = "Scan failed: " + (data.detail || res.statusText);
          return;
        }
        statusEl.textContent =
          "Scanned " + data.total_scanned + " real message(s) across " + (data.labels_scanned || []).join(" + ") +
          " — Phishing: " + data.phishing_count + " | Suspicious: " + data.suspicious_count + " | Safe: " + data.safe_count +
          " (click any card below to inspect full threat breakdown)";
        lastRealEmail = email;
        lastRealMessages = data.messages || [];
        renderRealGmailResults(lastRealMessages, email);
        await loadState();
      } catch (err) {
        statusEl.textContent = "Request failed: " + err;
      }
    }

    function renderRealGmailResults(messages, email) {
      const grid = document.getElementById("gmailScanResults");
      grid.innerHTML = "";
      if (messages.length === 0) {
        grid.appendChild(el("div", "empty", "No messages returned for the selected folder(s)."));
        return;
      }
      messages.forEach(m => {
        const card = el("div", "item-card clickable-card");
        card.onclick = () => inspectRealEmail(m.msg_id, email);

        const head = el("div", "item-head");
        const titleWrap = el("span", "item-title");
        const lbl = m.source_label || "INBOX";
        titleWrap.appendChild(el("span", "folder-tag" + (lbl === "SPAM" ? " spam" : ""), lbl));
        titleWrap.appendChild(document.createTextNode(m.subject || "(No Subject)"));
        head.appendChild(titleWrap);

        const isPhish = m.auto_blocked || m.verdict === "phishing";
        const badgeClass = isPhish ? "v-phishing" : (m.verdict === "suspicious" ? "v-suspicious" : "v-safe");
        head.appendChild(el("span", "verdict-badge " + badgeClass,
          (m.verdict || "safe").toUpperCase() + " " + Math.round((m.confidence || 0) * 100) + "%"));
        card.appendChild(head);
        card.appendChild(el("div", "item-meta", "From: " + (m.sender_display ? m.sender_display + " <" + m.sender_email + ">" : m.sender_email)));
        if (m.snippet) card.appendChild(el("div", "item-meta", m.snippet));
        grid.appendChild(card);
      });
    }

    async function inspectRealEmail(msgId, email) {
      const res = await fetch("/api/v1/inbox/" + encodeURIComponent(msgId) + "?email=" + encodeURIComponent(email));
      if (!res.ok) return;
      const detail = await res.json();
      detail.threat_count = (detail.threats || []).length;
      detail.auto_blocked = detail.verdict === "phishing" && Number(detail.confidence || 0) >= 0.70;
      renderBreakdown(detail);
    }

    async function clearSimulations() {
      await fetch("/api/v1/simulate/clear", { method: "DELETE" });
      lastRealMessages = [];
      lastRealEmail = "";
      document.getElementById("gmailScanResults").innerHTML = "";
      await loadState();
    }

    function toggleStream() {
      const btn = document.getElementById("streamBtn");
      if (streamTimer) {
        clearInterval(streamTimer);
        streamTimer = null;
        btn.textContent = "▶ Start Live Attack Stream";
        btn.classList.remove("stream-active");
      } else {
        btn.textContent = "⏹ Stop Live Attack Stream";
        btn.classList.add("stream-active");
        triggerPreset(streamCursor % PRESETS.length);
        streamCursor += 1;
        streamTimer = setInterval(() => {
          triggerPreset(streamCursor % PRESETS.length);
          streamCursor += 1;
        }, 3500);
      }
    }

    let wsEmail = "";
    let wsReconnectTimer = null;

    function connectWebSocket() {
      if (wsReconnectTimer) {
        clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
      }
      if (ws) {
        ws.onclose = null;
        try { ws.close(); } catch (e) {}
      }
      wsEmail = getActiveSimulatorEmail();
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      const url = proto + "//" + location.host + "/ws/triage?email=" + encodeURIComponent(wsEmail);
      const dot = document.getElementById("wsDot");
      const text = document.getElementById("wsText");
      dot.className = "dot";
      text.textContent = "Connecting /ws/triage (" + wsEmail + ")...";

      ws = new WebSocket(url);
      ws.onopen = () => {
        dot.className = "dot ok";
        text.textContent = "LIVE /ws/triage (" + wsEmail + ")";
      };
      ws.onmessage = (msg) => {
        try {
          const ev = JSON.parse(msg.data);
          if (ev.pong) return;
          if (!wsEvents.some(existing => existing.id === ev.id)) {
            wsEvents = [ev].concat(wsEvents).slice(0, 50);
            renderWsFeed();
          }
        } catch (e) {}
      };
      ws.onclose = () => {
        dot.className = "dot err";
        text.textContent = "Reconnecting /ws/triage...";
        wsReconnectTimer = setTimeout(connectWebSocket, 3000);
      };
    }

    document.getElementById("gmailAccountInput").addEventListener("change", () => {
      if (wsEmail !== getActiveSimulatorEmail()) {
        wsEvents = [];
        renderWsFeed();
        connectWebSocket();
      }
    });

    renderPresets();
    loadState();
    connectWebSocket();
  </script>
</body>
</html>
"""


@router.get("/simulator", response_class=HTMLResponse)
async def simulator_dashboard():
    """Serve the interactive SOAR Live Threat Feed & Auto-Block Simulator webpage."""
    return HTMLResponse(content=_SIMULATOR_HTML)
