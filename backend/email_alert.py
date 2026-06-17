import smtplib
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
import os
import threading

# ─── YOUR EMAIL SETTINGS ────────────────────
SENDER_EMAIL    = "abhijitharavindakshan01@gmail.com"
SENDER_PASSWORD = "wuxb jixz wntm malk"
RECEIVER_EMAIL  = "abhijitharavindakshan01@gmail.com"
SMTP_SERVER     = "smtp.gmail.com"
SMTP_PORT       = 587
# ────────────────────────────────────────────

last_email_time  = 0
EMAIL_COOLDOWN   = 60  # seconds between emails
attack_buffer    = []
BUFFER_THRESHOLD = 5   # send email after 5 attacks


def send_email_alert(alerts, stats, pdf_path=None):
    global last_email_time

    now = time.time()
    if now - last_email_time < EMAIL_COOLDOWN:
        return
    last_email_time = now

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"NEXUS ALERT — {len(alerts)} Threats Detected!"
        msg["From"]    = SENDER_EMAIL
        msg["To"]      = RECEIVER_EMAIL

        total   = stats.get("total_scanned", 0)
        attacks = stats.get("attacks_found", 0)
        rate    = stats.get("threat_rate",   0)

        recent = alerts[:5]
        rows   = ""
        for a in recent:
            color = "#ffcccc" if a.get("is_threat") else "#ccffcc"
            rows += f"""
            <tr style="background:{color}">
                <td style="padding:6px;border:1px solid #ddd">{a.get('timestamp','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">
                    <b>{'ATTACK' if a.get('is_threat') else 'NORMAL'}</b>
                </td>
                <td style="padding:6px;border:1px solid #ddd">{a.get('src_ip','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">{a.get('dst_port','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">{a.get('protocol','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">{a.get('confidence',0)}%</td>
            </tr>"""

        html = f"""
        <html><body style="font-family:Arial,sans-serif;margin:0;padding:0">
        <div style="background:#1a1a2e;padding:20px;text-align:center">
            <h1 style="color:#ff4444;margin:0">⚠ NEXUS THREAT ALERT</h1>
            <p style="color:#aaa;margin:5px 0">
                AI-Powered Network Security System
            </p>
        </div>
        <div style="padding:20px">
            <div style="display:flex;gap:12px;margin-bottom:20px">
                <div style="background:#fff0f0;border:1px solid #ffcccc;
                            border-radius:8px;padding:14px;flex:1;text-align:center">
                    <div style="font-size:12px;color:#888">Total Events</div>
                    <div style="font-size:28px;font-weight:bold;color:#1a1a2e">
                        {total}
                    </div>
                </div>
                <div style="background:#fff0f0;border:1px solid #ffcccc;
                            border-radius:8px;padding:14px;flex:1;text-align:center">
                    <div style="font-size:12px;color:#888">Threats</div>
                    <div style="font-size:28px;font-weight:bold;color:#ff4444">
                        {attacks}
                    </div>
                </div>
                <div style="background:#fff0f0;border:1px solid #ffcccc;
                            border-radius:8px;padding:14px;flex:1;text-align:center">
                    <div style="font-size:12px;color:#888">Threat Rate</div>
                    <div style="font-size:28px;font-weight:bold;color:#ff8800">
                        {rate}%
                    </div>
                </div>
            </div>

            <h3 style="color:#1a1a2e">Recent Alerts</h3>
            <table style="width:100%;border-collapse:collapse;font-size:13px">
                <tr style="background:#1a1a2e;color:white">
                    <th style="padding:8px;border:1px solid #ddd">Time</th>
                    <th style="padding:8px;border:1px solid #ddd">Status</th>
                    <th style="padding:8px;border:1px solid #ddd">Source IP</th>
                    <th style="padding:8px;border:1px solid #ddd">Port</th>
                    <th style="padding:8px;border:1px solid #ddd">Protocol</th>
                    <th style="padding:8px;border:1px solid #ddd">Confidence</th>
                </tr>
                {rows}
            </table>

            <div style="margin-top:20px;padding:14px;background:#f8f8f8;
                        border-radius:8px;font-size:12px;color:#666">
                This alert was generated automatically by NEXUS Threat Intelligence.
                Model accuracy: 100% | Detection mode: Real-Time
            </div>
        </div>
        </body></html>"""

        msg.attach(MIMEText(html, "html"))

        # Attach PDF if provided
        if pdf_path and os.path.exists(pdf_path):
            with open(pdf_path, "rb") as f:
                part = MIMEBase("application", "octet-stream")
                part.set_payload(f.read())
                encoders.encode_base64(part)
                part.add_header(
                    "Content-Disposition",
                    f"attachment; filename={os.path.basename(pdf_path)}"
                )
                msg.attach(part)

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())

        print(f"Email alert sent to {RECEIVER_EMAIL}")

    except Exception as e:
        print(f"Email failed: {e}")


def check_and_alert(alert, all_alerts, stats):
    global attack_buffer
    if alert.get("is_threat"):
        attack_buffer.append(alert)
    if len(attack_buffer) >= BUFFER_THRESHOLD:
        thread = threading.Thread(
            target=send_email_alert,
            args=(all_alerts, stats),
            daemon=True
        )
        thread.start()
        attack_buffer = []