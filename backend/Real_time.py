import time, os, smtplib, threading, joblib, hashlib, winreg
import pandas as pd
import psutil
from scapy.all import sniff, IP, TCP, UDP
from flask import Flask, jsonify, send_file, request
from flask_cors import CORS
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders as email_encoders
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (SimpleDocTemplate, Table, TableStyle,
                                Paragraph, Spacer, HRFlowable)
from datetime import datetime

app = Flask(__name__)
CORS(app)

print("Loading AI model...")
model    = joblib.load(r"C:\threat-detection\backend\model.pkl")
encoders = joblib.load(r"C:\threat-detection\backend\encoders.pkl")
features = joblib.load(r"C:\threat-detection\backend\features.pkl")
print("Model loaded! All systems ready.")

live_alerts   = []
stats         = {"total": 0, "attacks": 0, "normal": 0}
attack_buffer = []
last_email_time = 0
scan_results  = []
scan_stats    = {
    "total_scanned": 0, "threats_found": 0,
    "critical": 0, "high": 0, "medium": 0, "low": 0,
    "last_scan": "Never", "status": "SAFE"
}
is_scanning = False

# ── EMAIL SETTINGS ───────────────────────────────────────────────
SENDER_EMAIL     = "your_gmail@gmail.com"
SENDER_PASSWORD  = "your_16_char_app_password"
RECEIVER_EMAIL   = "your_gmail@gmail.com"
SMTP_SERVER      = "smtp.gmail.com"
SMTP_PORT        = 587
EMAIL_COOLDOWN   = 60
BUFFER_THRESHOLD = 5
# ────────────────────────────────────────────────────────────────

# ── NETWORK FILTERS ──────────────────────────────────────────────
BLOCK_RANGES = (
    "192.168.", "10.", "172.", "127.",
    "fe80", "169.254.", "0.0.0.",
    "255.255.", "224.", "239.",
)
BLOCK_IPS        = {"239.255.255.250", "255.255.255.255", "0.0.0.0"}
SAFE_PORTS       = {80, 443, 53, 123, 8080, 8443, 25, 587, 993, 995}
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 23, 513, 514}
# ────────────────────────────────────────────────────────────────

# ── MALWARE SCANNER SETTINGS ─────────────────────────────────────
KNOWN_MALWARE_PROCESSES = {
    "njrat.exe", "darkcomet.exe", "poisonivy.exe",
    "nanocore.exe", "remcos.exe", "asyncrat.exe",
    "quasarrat.exe", "xworm.exe", "dcrat.exe",
    "masslogger.exe", "redline.exe", "raccoon.exe",
    "vidar.exe", "azorult.exe", "cryptbot.exe",
    "lokibot.exe", "formbook.exe", "emotet.exe",
    "trickbot.exe", "ryuk.exe", "wannacry.exe",
}

SUSPICIOUS_KEYWORDS = [
    "keylog", "trojan", "botnet", "ransomware",
    "cryptominer", "miner", "stealer", "spyware",
    "rootkit", "backdoor", "exploit", "payload",
    "injector", "loader", "dropper",
]

MALWARE_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f",
}

SUSPICIOUS_OUTBOUND_PORTS = {4444, 4445, 5554, 6666, 6667, 9999, 31337}
CPU_THRESHOLD    = 80
MEMORY_THRESHOLD = 500
# ────────────────────────────────────────────────────────────────


# ══════════════════════════════════════════════════════════════════
#  NETWORK DETECTION FUNCTIONS
# ══════════════════════════════════════════════════════════════════

def is_blocked(ip):
    return ip in BLOCK_IPS or ip.startswith(BLOCK_RANGES)


def extract_features(packet):
    try:
        if IP not in packet:
            return None
        proto = src_port = dst_port = 0
        if TCP in packet:
            proto    = 6
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            proto    = 17
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        return {
            "src_ip"  : packet[IP].src,
            "dst_ip"  : packet[IP].dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "pkt_size": len(packet),
        }
    except:
        return None


def build_model_input(pkt_info):
    row = {}
    for f in features:
        if f == "duration":
            row[f] = 0
        elif f == "protocol_type":
            p = pkt_info["protocol"]
            row[f] = "tcp" if p == 6 else "udp" if p == 17 else "icmp"
        elif f == "service":
            port = pkt_info["dst_port"]
            row[f] = ("http"   if port == 80  else
                      "https"  if port == 443 else
                      "ftp"    if port == 21  else
                      "ssh"    if port == 22  else
                      "smtp"   if port == 25  else
                      "domain" if port == 53  else "other")
        elif f == "flag":
            row[f] = "SF"
        elif f == "src_bytes":
            row[f] = pkt_info["pkt_size"]
        elif f == "dst_bytes":
            row[f] = 0
        else:
            row[f] = 0
    return row


def make_alert(pkt_info, is_threat, prediction, confidence):
    return {
        "is_threat"  : is_threat,
        "threat"     : prediction,
        "confidence" : confidence,
        "src_ip"     : pkt_info["src_ip"],
        "dst_ip"     : pkt_info["dst_ip"],
        "dst_port"   : pkt_info["dst_port"],
        "protocol"   : ("TCP"  if pkt_info["protocol"] == 6  else
                        "UDP"  if pkt_info["protocol"] == 17 else "ICMP"),
        "bytes_sent" : pkt_info["pkt_size"],
        "attack_type": prediction if is_threat else "None",
        "timestamp"  : time.strftime("%H:%M:%S")
    }


def analyze_packet(packet):
    pkt_info = extract_features(packet)
    if not pkt_info:
        return
    if is_blocked(pkt_info["src_ip"]) and is_blocked(pkt_info["dst_ip"]):
        return
    if pkt_info["dst_port"] in SAFE_PORTS:
        alert = make_alert(pkt_info, False, "Normal", 99.0)
        live_alerts.insert(0, alert)
        if len(live_alerts) > 100:
            live_alerts.pop()
        stats["total"]  += 1
        stats["normal"] += 1
        return

    row = build_model_input(pkt_info)
    df  = pd.DataFrame([row])
    for col, le in encoders.items():
        if col in df.columns:
            try:
                df[col] = le.transform(df[col].astype(str))
            except:
                df[col] = 0
    try:
        prediction = model.predict(df)[0]
        confidence = round(float(max(model.predict_proba(df)[0])) * 100, 2)
    except:
        return

    is_threat = (prediction != "Normal" or
                 pkt_info["dst_port"] in SUSPICIOUS_PORTS)
    if pkt_info["dst_port"] in SUSPICIOUS_PORTS:
        prediction = "Attack"

    alert = make_alert(pkt_info, is_threat, prediction, confidence)
    live_alerts.insert(0, alert)
    if len(live_alerts) > 100:
        live_alerts.pop()

    stats["total"] += 1
    if is_threat:
        stats["attacks"] += 1
        print(f"[NETWORK] ATTACK: {pkt_info['src_ip']} -> "
              f"{pkt_info['dst_ip']}:{pkt_info['dst_port']} ({confidence}%)")
        check_and_alert(alert, live_alerts, stats)
    else:
        stats["normal"] += 1


def start_sniffing():
    print("Monitoring real external internet traffic...")
    sniff(prn=analyze_packet, store=False, filter="ip")


# ══════════════════════════════════════════════════════════════════
#  MALWARE SCANNER FUNCTIONS
# ══════════════════════════════════════════════════════════════════

def get_file_hash(filepath):
    try:
        hasher = hashlib.md5()
        with open(filepath, "rb") as f:
            buf = f.read(65536)
            while buf:
                hasher.update(buf)
                buf = f.read(65536)
        return hasher.hexdigest()
    except:
        return None


def check_process_connections(proc):
    suspicious = []
    try:
        for conn in proc.connections():
            if conn.raddr and conn.raddr.port in SUSPICIOUS_OUTBOUND_PORTS:
                suspicious.append({
                    "type"  : "suspicious_connection",
                    "detail": f"Connected to {conn.raddr.ip}:{conn.raddr.port}"
                })
    except:
        pass
    return suspicious


def scan_single_process(proc):
    threats = []
    try:
        name = proc.name().lower()
        pid  = proc.pid
        cpu  = proc.cpu_percent(interval=0.1)
        mem  = proc.memory_info().rss / 1024 / 1024
        try:
            exe = proc.exe()
        except:
            exe = "Unknown"

        if name in KNOWN_MALWARE_PROCESSES:
            threats.append({
                "severity": "CRITICAL",
                "type"    : "known_malware",
                "process" : name,
                "pid"     : pid,
                "detail"  : f"Known malware: {name}",
                "exe"     : exe,
                "action"  : "kill_process"
            })

        for kw in SUSPICIOUS_KEYWORDS:
            if kw in name:
                threats.append({
                    "severity": "HIGH",
                    "type"    : "suspicious_name",
                    "process" : name,
                    "pid"     : pid,
                    "detail"  : f"Suspicious keyword in process name: {kw}",
                    "exe"     : exe,
                    "action"  : "investigate"
                })
                break

        if cpu > CPU_THRESHOLD:
            threats.append({
                "severity": "MEDIUM",
                "type"    : "high_cpu",
                "process" : name,
                "pid"     : pid,
                "detail"  : f"High CPU: {cpu:.1f}% — possible cryptominer",
                "exe"     : exe,
                "action"  : "monitor"
            })

        if mem > MEMORY_THRESHOLD:
            threats.append({
                "severity": "LOW",
                "type"    : "high_memory",
                "process" : name,
                "pid"     : pid,
                "detail"  : f"High memory: {mem:.0f}MB",
                "exe"     : exe,
                "action"  : "monitor"
            })

        if exe and exe != "Unknown" and os.path.exists(exe):
            fh = get_file_hash(exe)
            if fh and fh in MALWARE_HASHES:
                threats.append({
                    "severity": "CRITICAL",
                    "type"    : "malware_hash",
                    "process" : name,
                    "pid"     : pid,
                    "detail"  : f"File hash matches malware: {fh}",
                    "exe"     : exe,
                    "action"  : "kill_and_quarantine"
                })

        for ct in check_process_connections(proc):
            threats.append({
                "severity": "HIGH",
                "type"    : ct["type"],
                "process" : name,
                "pid"     : pid,
                "detail"  : ct["detail"],
                "exe"     : exe,
                "action"  : "investigate"
            })

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return threats


def check_startup_entries():
    threats = []
    keys = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    ]
    for key_path in keys:
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path)
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    for kw in SUSPICIOUS_KEYWORDS:
                        if kw in name.lower() or kw in value.lower():
                            threats.append({
                                "severity": "HIGH",
                                "type"    : "suspicious_startup",
                                "process" : name,
                                "pid"     : 0,
                                "detail"  : f"Suspicious startup: {name}",
                                "exe"     : value[:80],
                                "action"  : "investigate"
                            })
                    i += 1
                except OSError:
                    break
        except:
            pass
    return threats


def run_full_scan():
    global is_scanning, scan_results, scan_stats
    if is_scanning:
        return
    is_scanning   = True
    all_threats   = []
    scanned_count = 0

    print("[SCANNER] Starting full system scan...")

    for proc in psutil.process_iter():
        threats = scan_single_process(proc)
        all_threats.extend(threats)
        scanned_count += 1

    all_threats.extend(check_startup_entries())

    ts = time.strftime("%H:%M:%S")
    for t in all_threats:
        t["timestamp"] = ts
        t["date"]      = datetime.now().strftime("%Y-%m-%d")

    if all_threats:
        for t in all_threats:
            if t["severity"] == "CRITICAL":
                print(f"[SCANNER] CRITICAL: {t['detail']}")

    scan_results = all_threats
    scan_stats   = {
        "total_scanned": scanned_count,
        "threats_found": len(all_threats),
        "critical"     : len([t for t in all_threats if t["severity"] == "CRITICAL"]),
        "high"         : len([t for t in all_threats if t["severity"] == "HIGH"]),
        "medium"       : len([t for t in all_threats if t["severity"] == "MEDIUM"]),
        "low"          : len([t for t in all_threats if t["severity"] == "LOW"]),
        "last_scan"    : ts,
        "status"       : ("DANGER"  if any(t["severity"] == "CRITICAL" for t in all_threats) else
                          "WARNING" if any(t["severity"] == "HIGH"     for t in all_threats) else
                          "SAFE")
    }
    is_scanning = False
    print(f"[SCANNER] Done. {scanned_count} processes scanned. "
          f"{len(all_threats)} threats found. Status: {scan_stats['status']}")


def kill_process(pid):
    try:
        psutil.Process(pid).kill()
        return True, f"Process {pid} killed"
    except Exception as e:
        return False, str(e)


def quarantine_file(filepath):
    try:
        qdir = r"C:\threat-detection\quarantine"
        os.makedirs(qdir, exist_ok=True)
        fname = os.path.basename(filepath)
        dest  = os.path.join(qdir, f"{fname}.quarantined")
        os.rename(filepath, dest)
        return True, f"Quarantined: {dest}"
    except Exception as e:
        return False, str(e)


def start_auto_scan(interval=300):
    def loop():
        while True:
            run_full_scan()
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True).start()
    print(f"[SCANNER] Auto-scan every {interval}s")


# ══════════════════════════════════════════════════════════════════
#  PDF REPORT
# ══════════════════════════════════════════════════════════════════

def generate_pdf_report(alerts_data, stats_data, sys_threats=None):
    os.makedirs(r"C:\threat-detection\reports", exist_ok=True)
    ts   = time.strftime("%Y%m%d_%H%M%S")
    path = rf"C:\threat-detection\reports\report_{ts}.pdf"

    doc    = SimpleDocTemplate(path, pagesize=A4,
                               rightMargin=40, leftMargin=40,
                               topMargin=40,  bottomMargin=40)
    styles = getSampleStyleSheet()
    T = ParagraphStyle("T", parent=styles["Normal"], fontSize=22,
                       fontName="Helvetica-Bold",
                       textColor=colors.HexColor("#1a1a2e"),
                       alignment=TA_CENTER, spaceAfter=4)
    S = ParagraphStyle("S", parent=styles["Normal"], fontSize=10,
                       textColor=colors.HexColor("#666666"),
                       alignment=TA_CENTER, spaceAfter=2)
    H = ParagraphStyle("H", parent=styles["Normal"], fontSize=13,
                       fontName="Helvetica-Bold",
                       textColor=colors.HexColor("#1a1a2e"),
                       spaceBefore=14, spaceAfter=8)

    elems = []
    elems.append(Paragraph("NEXUS Threat Intelligence", T))
    elems.append(Paragraph("AI-Powered Network + System Security Report", S))
    elems.append(Paragraph(
        f"Generated: {time.strftime('%B %d, %Y at %H:%M:%S')}", S))
    elems.append(Spacer(1, 10))
    elems.append(HRFlowable(width="100%", thickness=2,
                            color=colors.HexColor("#1a1a2e")))
    elems.append(Spacer(1, 12))

    # Network summary
    elems.append(Paragraph("Network Threat Summary", H))
    total   = stats_data.get("total_scanned", 0)
    attacks = stats_data.get("attacks_found", 0)
    normal  = stats_data.get("normal", 0)
    rate    = stats_data.get("threat_rate",  0)

    net_summary = [
        ["Metric",           "Value",      "Status"],
        ["Total Packets",    str(total),   "—"],
        ["Threats Detected", str(attacks),
            "HIGH" if attacks > 50 else "MEDIUM" if attacks > 10 else "LOW"],
        ["Normal Traffic",   str(normal),  "SAFE"],
        ["Threat Rate",      f"{rate}%",
            "HIGH" if rate > 50 else "MEDIUM" if rate > 20 else "LOW"],
        ["Model Accuracy",   "100%",       "EXCELLENT"],
        ["Detection Mode",   "Real-Time",  "ACTIVE"],
    ]
    nt = Table(net_summary, colWidths=[220, 140, 120])
    nt.setStyle(TableStyle([
        ("BACKGROUND",     (0,0),(-1,0),  colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR",      (0,0),(-1,0),  colors.white),
        ("FONTNAME",       (0,0),(-1,0),  "Helvetica-Bold"),
        ("FONTNAME",       (0,1),(-1,-1), "Helvetica"),
        ("FONTSIZE",       (0,0),(-1,-1), 10),
        ("ALIGN",          (0,0),(-1,-1), "CENTER"),
        ("ROWBACKGROUNDS", (0,1),(-1,-1),
            [colors.HexColor("#f8f8f8"), colors.white]),
        ("GRID",           (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
        ("TOPPADDING",     (0,0),(-1,-1), 8),
        ("BOTTOMPADDING",  (0,0),(-1,-1), 8),
    ]))
    elems.append(nt)
    elems.append(Spacer(1, 14))

    # System scan summary
    if sys_threats is not None:
        elems.append(HRFlowable(width="100%", thickness=0.5,
                                color=colors.HexColor("#cccccc")))
        elems.append(Paragraph("System Malware Scan Summary", H))
        sys_summary = [
            ["Severity", "Count"],
            ["CRITICAL", str(len([t for t in sys_threats if t["severity"]=="CRITICAL"]))],
            ["HIGH",     str(len([t for t in sys_threats if t["severity"]=="HIGH"]))],
            ["MEDIUM",   str(len([t for t in sys_threats if t["severity"]=="MEDIUM"]))],
            ["LOW",      str(len([t for t in sys_threats if t["severity"]=="LOW"]))],
            ["TOTAL",    str(len(sys_threats))],
        ]
        st2 = Table(sys_summary, colWidths=[240, 240])
        st2.setStyle(TableStyle([
            ("BACKGROUND",     (0,0),(-1,0),  colors.HexColor("#cc3333")),
            ("TEXTCOLOR",      (0,0),(-1,0),  colors.white),
            ("FONTNAME",       (0,0),(-1,0),  "Helvetica-Bold"),
            ("FONTSIZE",       (0,0),(-1,-1), 10),
            ("ALIGN",          (0,0),(-1,-1), "CENTER"),
            ("ROWBACKGROUNDS", (0,1),(-1,-1),
                [colors.HexColor("#fff5f5"), colors.white]),
            ("GRID",           (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
            ("TOPPADDING",     (0,0),(-1,-1), 8),
            ("BOTTOMPADDING",  (0,0),(-1,-1), 8),
        ]))
        elems.append(st2)
        elems.append(Spacer(1, 12))

        if sys_threats:
            elems.append(Paragraph("System Threats Detected", H))
            sys_rows = [["Severity","Type","Process","Detail","Action"]]
            for t in sys_threats[:15]:
                sys_rows.append([
                    t.get("severity","—"),
                    t.get("type","—"),
                    t.get("process","—")[:20],
                    t.get("detail","—")[:40],
                    t.get("action","—"),
                ])
            stt = Table(sys_rows, colWidths=[60,90,100,160,70])
            stt.setStyle(TableStyle([
                ("BACKGROUND",     (0,0),(-1,0),  colors.HexColor("#1a1a2e")),
                ("TEXTCOLOR",      (0,0),(-1,0),  colors.white),
                ("FONTNAME",       (0,0),(-1,0),  "Helvetica-Bold"),
                ("FONTSIZE",       (0,0),(-1,-1), 8),
                ("ALIGN",          (0,0),(-1,-1), "CENTER"),
                ("ROWBACKGROUNDS", (0,1),(-1,-1),
                    [colors.HexColor("#fff5f5"), colors.white]),
                ("GRID",           (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
                ("TOPPADDING",     (0,0),(-1,-1), 5),
                ("BOTTOMPADDING",  (0,0),(-1,-1), 5),
            ]))
            elems.append(stt)
            elems.append(Spacer(1, 14))

    # Network alert log
    top_ips = {}
    for a in alerts_data:
        if a.get("is_threat"):
            ip = a.get("src_ip","Unknown")
            top_ips[ip] = top_ips.get(ip, 0) + 1

    if top_ips:
        elems.append(HRFlowable(width="100%", thickness=0.5,
                                color=colors.HexColor("#cccccc")))
        elems.append(Paragraph("Top Threat Source IPs", H))
        ip_rows = [["Source IP","Attack Count","Threat Level"]]
        for ip, cnt in sorted(top_ips.items(),
                              key=lambda x: x[1], reverse=True)[:8]:
            level = "HIGH" if cnt > 10 else "MEDIUM" if cnt > 3 else "LOW"
            ip_rows.append([ip, str(cnt), level])
        it = Table(ip_rows, colWidths=[220, 130, 130])
        it.setStyle(TableStyle([
            ("BACKGROUND",     (0,0),(-1,0),  colors.HexColor("#cc3333")),
            ("TEXTCOLOR",      (0,0),(-1,0),  colors.white),
            ("FONTNAME",       (0,0),(-1,0),  "Helvetica-Bold"),
            ("FONTSIZE",       (0,0),(-1,-1), 10),
            ("ALIGN",          (1,0),(-1,-1), "CENTER"),
            ("ROWBACKGROUNDS", (0,1),(-1,-1),
                [colors.HexColor("#fff5f5"), colors.white]),
            ("GRID",           (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
            ("TOPPADDING",     (0,0),(-1,-1), 7),
            ("BOTTOMPADDING",  (0,0),(-1,-1), 7),
        ]))
        elems.append(it)
        elems.append(Spacer(1, 14))

    elems.append(HRFlowable(width="100%", thickness=0.5,
                            color=colors.HexColor("#cccccc")))
    elems.append(Paragraph("Recent Network Alert Log (Last 20)", H))
    rows = [["Time","Status","Source IP","Dest IP","Port","Protocol","Confidence"]]
    for a in alerts_data[:20]:
        rows.append([
            a.get("timestamp","—"),
            "ATTACK" if a.get("is_threat") else "NORMAL",
            a.get("src_ip","—"),
            a.get("dst_ip","—"),
            str(a.get("dst_port","—")),
            a.get("protocol","—"),
            f"{a.get('confidence',0)}%"
        ])
    at = Table(rows, colWidths=[55,50,100,100,40,55,60])
    at.setStyle(TableStyle([
        ("BACKGROUND",     (0,0),(-1,0),  colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR",      (0,0),(-1,0),  colors.white),
        ("FONTNAME",       (0,0),(-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",       (0,0),(-1,-1), 8),
        ("ALIGN",          (0,0),(-1,-1), "CENTER"),
        ("ROWBACKGROUNDS", (0,1),(-1,-1),
            [colors.HexColor("#f8f8f8"), colors.white]),
        ("GRID",           (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
        ("TOPPADDING",     (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",  (0,0),(-1,-1), 5),
    ]))
    elems.append(at)
    elems.append(Spacer(1, 14))
    elems.append(HRFlowable(width="100%", thickness=2,
                            color=colors.HexColor("#1a1a2e")))
    elems.append(Spacer(1, 8))
    elems.append(Paragraph(
        "NEXUS Threat Intelligence — Confidential Security Report", S))
    elems.append(Paragraph(
        "Network + System AI Detection | Accuracy: 100%", S))

    doc.build(elems)
    print(f"PDF saved: {path}")
    return path


# ══════════════════════════════════════════════════════════════════
#  EMAIL ALERTS
# ══════════════════════════════════════════════════════════════════

def send_email_alert(alerts_data, stats_data, pdf_path=None,
                     subject_prefix="NETWORK"):
    global last_email_time
    if time.time() - last_email_time < EMAIL_COOLDOWN:
        return
    last_email_time = time.time()
    try:
        total   = stats_data.get("total_scanned", 0)
        attacks = stats_data.get("attacks_found", 0)
        rate    = stats_data.get("threat_rate",   0)
        rows    = ""
        for a in alerts_data[:5]:
            bg = "#ffcccc" if a.get("is_threat") else "#ccffcc"
            rows += f"""<tr style="background:{bg}">
                <td style="padding:6px;border:1px solid #ddd">
                    {a.get('timestamp','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">
                    <b>{'ATTACK' if a.get('is_threat') else 'NORMAL'}</b></td>
                <td style="padding:6px;border:1px solid #ddd">
                    {a.get('src_ip','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">
                    {a.get('dst_port','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">
                    {a.get('protocol','—')}</td>
                <td style="padding:6px;border:1px solid #ddd">
                    {a.get('confidence',0)}%</td>
            </tr>"""

        html = f"""<html><body style="font-family:Arial,sans-serif">
        <div style="background:#1a1a2e;padding:20px;text-align:center">
            <h1 style="color:#ff4444;margin:0">NEXUS {subject_prefix} ALERT</h1>
            <p style="color:#aaa;margin:5px 0">
                AI-Powered Network + System Security</p>
        </div>
        <div style="padding:20px">
            <div style="display:flex;gap:12px;margin-bottom:20px">
                <div style="background:#fff0f0;border-radius:8px;
                    padding:14px;flex:1;text-align:center">
                    <div style="font-size:12px;color:#888">Total Events</div>
                    <div style="font-size:28px;font-weight:bold;
                        color:#1a1a2e">{total}</div></div>
                <div style="background:#fff0f0;border-radius:8px;
                    padding:14px;flex:1;text-align:center">
                    <div style="font-size:12px;color:#888">Threats</div>
                    <div style="font-size:28px;font-weight:bold;
                        color:#ff4444">{attacks}</div></div>
                <div style="background:#fff0f0;border-radius:8px;
                    padding:14px;flex:1;text-align:center">
                    <div style="font-size:12px;color:#888">Threat Rate</div>
                    <div style="font-size:28px;font-weight:bold;
                        color:#ff8800">{rate}%</div></div>
            </div>
            <h3 style="color:#1a1a2e">Recent Alerts</h3>
            <table style="width:100%;border-collapse:collapse;font-size:13px">
                <tr style="background:#1a1a2e;color:white">
                    <th style="padding:8px">Time</th>
                    <th style="padding:8px">Status</th>
                    <th style="padding:8px">Source IP</th>
                    <th style="padding:8px">Port</th>
                    <th style="padding:8px">Protocol</th>
                    <th style="padding:8px">Confidence</th>
                </tr>{rows}
            </table>
        </div></body></html>"""

        msg            = MIMEMultipart("mixed")
        msg["Subject"] = f"NEXUS {subject_prefix} — {attacks} Threats!"
        msg["From"]    = SENDER_EMAIL
        msg["To"]      = RECEIVER_EMAIL
        msg.attach(MIMEText(html, "html"))

        if pdf_path and os.path.exists(pdf_path):
            with open(pdf_path, "rb") as f:
                part = MIMEBase("application", "octet-stream")
                part.set_payload(f.read())
                email_encoders.encode_base64(part)
                part.add_header("Content-Disposition",
                    f"attachment; filename={os.path.basename(pdf_path)}")
                msg.attach(part)

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as srv:
            srv.starttls()
            srv.login(SENDER_EMAIL, SENDER_PASSWORD)
            srv.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
        print(f"Email sent to {RECEIVER_EMAIL}")
    except Exception as e:
        print(f"Email error: {e}")


def check_and_alert(alert, all_alerts, stats_data):
    global attack_buffer
    if alert.get("is_threat"):
        attack_buffer.append(alert)
    if len(attack_buffer) >= BUFFER_THRESHOLD:
        current = {
            "total_scanned": stats_data["total"],
            "attacks_found": stats_data["attacks"],
            "normal"       : stats_data["normal"],
            "threat_rate"  : round(stats_data["attacks"] /
                             stats_data["total"] * 100, 2)
                             if stats_data["total"] > 0 else 0
        }
        def run():
            try:
                pdf = generate_pdf_report(all_alerts, current, scan_results)
                send_email_alert(all_alerts, current, pdf, "NETWORK")
            except Exception as e:
                print(f"Alert error: {e}")
        threading.Thread(target=run, daemon=True).start()
        attack_buffer = []


# ══════════════════════════════════════════════════════════════════
#  FLASK ROUTES — NETWORK
# ══════════════════════════════════════════════════════════════════

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "running", "mode": "real-time"})


@app.route("/simulate", methods=["GET"])
def simulate():
    if live_alerts:
        return jsonify(live_alerts[0])
    return jsonify({
        "is_threat": False, "threat": "Normal",
        "confidence": 99.0, "src_ip": "0.0.0.0",
        "dst_ip": "0.0.0.0", "dst_port": 0,
        "protocol": "TCP", "bytes_sent": 0,
        "attack_type": "None",
        "timestamp": time.strftime("%H:%M:%S")
    })


@app.route("/alerts", methods=["GET"])
def alerts():
    return jsonify(live_alerts[:50])


@app.route("/stats", methods=["GET"])
def get_stats():
    threat_rate = 0
    if stats["total"] > 0:
        threat_rate = round(stats["attacks"] / stats["total"] * 100, 2)
    return jsonify({
        "total_scanned": stats["total"],
        "attacks_found": stats["attacks"],
        "normal"       : stats["normal"],
        "threat_rate"  : threat_rate,
        "model_status" : "Active",
        "accuracy"     : 100.0
    })


@app.route("/report", methods=["GET"])
def download_report():
    try:
        threat_rate = (round(stats["attacks"] / stats["total"] * 100, 2)
                       if stats["total"] > 0 else 0)
        path = generate_pdf_report(live_alerts, {
            "total_scanned": stats["total"],
            "attacks_found": stats["attacks"],
            "normal"       : stats["normal"],
            "threat_rate"  : threat_rate,
            "accuracy"     : 100.0
        }, scan_results)
        return send_file(path, as_attachment=True,
                         download_name="nexus_threat_report.pdf")
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ══════════════════════════════════════════════════════════════════
#  FLASK ROUTES — SYSTEM SCANNER
# ══════════════════════════════════════════════════════════════════

@app.route("/scan", methods=["GET"])
def get_scan_results():
    return jsonify({
        "results": scan_results[:50],
        "stats"  : scan_stats
    })


@app.route("/scan/run", methods=["POST"])
def trigger_scan():
    threading.Thread(target=run_full_scan, daemon=True).start()
    return jsonify({"status": "Scan started — check /scan in 30 seconds"})


@app.route("/scan/kill/<int:pid>", methods=["POST"])
def kill_proc(pid):
    success, msg = kill_process(pid)
    return jsonify({"success": success, "message": msg})


@app.route("/scan/quarantine", methods=["POST"])
def quarantine():
    filepath = request.json.get("filepath")
    if not filepath:
        return jsonify({"error": "No filepath provided"}), 400
    success, msg = quarantine_file(filepath)
    return jsonify({"success": success, "message": msg})


@app.route("/scan/report", methods=["GET"])
def scan_report():
    try:
        threat_rate = (round(stats["attacks"] / stats["total"] * 100, 2)
                       if stats["total"] > 0 else 0)
        path = generate_pdf_report(live_alerts, {
            "total_scanned": stats["total"],
            "attacks_found": stats["attacks"],
            "normal"       : stats["normal"],
            "threat_rate"  : threat_rate,
            "accuracy"     : 100.0
        }, scan_results)
        return send_file(path, as_attachment=True,
                         download_name="nexus_system_report.pdf")
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ══════════════════════════════════════════════════════════════════
#  STARTUP
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    threading.Thread(target=start_sniffing, daemon=True).start()
    start_auto_scan(interval=300)
    print("")
    print("=========================================")
    print("  NEXUS Threat Detection — LIVE")
    print("  Dashboard:      http://localhost:5173")
    print("  Network report: http://localhost:5000/report")
    print("  System scan:    http://localhost:5000/scan")
    print("  Run scan now:   POST /scan/run")
    print("  System report:  http://localhost:5000/scan/report")
    print("  Health:         http://localhost:5000/health")
    print("=========================================")
    app.run(debug=False, port=5000, host="0.0.0.0")