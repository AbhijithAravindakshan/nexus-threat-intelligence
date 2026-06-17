from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
import time
import os

def generate_pdf_report(alerts, stats, output_path=None):
    if not output_path:
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        output_path = rf"C:\threat-detection\reports\report_{timestamp}.pdf"

    os.makedirs(r"C:\threat-detection\reports", exist_ok=True)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "title",
        parent=styles["Normal"],
        fontSize=24,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1a1a2e"),
        alignment=TA_CENTER,
        spaceAfter=4
    )
    subtitle_style = ParagraphStyle(
        "subtitle",
        parent=styles["Normal"],
        fontSize=11,
        fontName="Helvetica",
        textColor=colors.HexColor("#666666"),
        alignment=TA_CENTER,
        spaceAfter=2
    )
    section_style = ParagraphStyle(
        "section",
        parent=styles["Normal"],
        fontSize=13,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1a1a2e"),
        spaceBefore=16,
        spaceAfter=8
    )
    normal_style = ParagraphStyle(
        "normal",
        parent=styles["Normal"],
        fontSize=10,
        fontName="Helvetica",
        textColor=colors.HexColor("#333333"),
        spaceAfter=4
    )

    elements = []

    # Header
    elements.append(Paragraph("NEXUS Threat Intelligence", title_style))
    elements.append(Paragraph("AI-Powered Network Security Report", subtitle_style))
    elements.append(Paragraph(
        f"Generated: {time.strftime('%B %d, %Y at %H:%M:%S')}",
        subtitle_style
    ))
    elements.append(Spacer(1, 10))
    elements.append(HRFlowable(width="100%", thickness=2,
                               color=colors.HexColor("#1a1a2e")))
    elements.append(Spacer(1, 12))

    # Executive Summary
    elements.append(Paragraph("Executive Summary", section_style))

    total     = stats.get("total_scanned", 0)
    attacks   = stats.get("attacks_found", 0)
    normal    = stats.get("normal", 0)
    rate      = stats.get("threat_rate", 0)
    accuracy  = stats.get("accuracy", 100)

    summary_data = [
        ["Metric", "Value", "Status"],
        ["Total Packets Analyzed", str(total),     "—"],
        ["Threats Detected",       str(attacks),   "HIGH" if attacks > 50 else "MEDIUM" if attacks > 10 else "LOW"],
        ["Normal Traffic",         str(normal),    "SAFE"],
        ["Threat Rate",            f"{rate}%",     "HIGH" if rate > 50 else "MEDIUM" if rate > 20 else "LOW"],
        ["Model Accuracy",         f"{accuracy}%", "EXCELLENT"],
        ["Detection Mode",         "Real-Time",    "ACTIVE"],
    ]

    summary_table = Table(summary_data, colWidths=[220, 140, 120])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0),  colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, 0),  11),
        ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME",     (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",     (0, 1), (-1, -1), 10),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.HexColor("#f8f8f8"), colors.white]),
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("TOPPADDING",   (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
        # Color status column
        ("TEXTCOLOR",    (2, 2), (2, 2),   colors.HexColor("#cc0000")),
        ("TEXTCOLOR",    (2, 4), (2, 4),   colors.HexColor("#cc0000")),
        ("TEXTCOLOR",    (2, 3), (2, 3),   colors.HexColor("#008800")),
        ("TEXTCOLOR",    (2, 5), (2, 5),   colors.HexColor("#008800")),
        ("FONTNAME",     (2, 1), (2, -1),  "Helvetica-Bold"),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 16))

    # Threat breakdown
    elements.append(HRFlowable(width="100%", thickness=0.5,
                               color=colors.HexColor("#cccccc")))
    elements.append(Paragraph("Threat Analysis", section_style))

    attack_alerts = [a for a in alerts if a.get("is_threat")]
    normal_alerts = [a for a in alerts if not a.get("is_threat")]

    # Count attack types
    attack_types = {}
    protocols    = {}
    top_ips      = {}

    for a in attack_alerts:
        at = a.get("attack_type", "Unknown")
        attack_types[at] = attack_types.get(at, 0) + 1
        pr = a.get("protocol", "Unknown")
        protocols[pr] = protocols.get(pr, 0) + 1
        ip = a.get("src_ip", "Unknown")
        top_ips[ip] = top_ips.get(ip, 0) + 1

    # Attack types table
    if attack_types:
        elements.append(Paragraph("Attack Type Breakdown", normal_style))
        at_data = [["Attack Type", "Count", "Percentage"]]
        for at, count in sorted(attack_types.items(),
                                key=lambda x: x[1], reverse=True)[:10]:
            pct = round((count / attacks * 100), 1) if attacks > 0 else 0
            at_data.append([at, str(count), f"{pct}%"])

        at_table = Table(at_data, colWidths=[250, 100, 130])
        at_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0),  colors.HexColor("#cc3333")),
            ("TEXTCOLOR",    (0, 0), (-1, 0),  colors.white),
            ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 10),
            ("ALIGN",        (1, 0), (-1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#fff5f5"), colors.white]),
            ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
            ("TOPPADDING",   (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
        ]))
        elements.append(at_table)
        elements.append(Spacer(1, 12))

    # Top source IPs
    if top_ips:
        elements.append(Paragraph("Top Source IPs", normal_style))
        ip_data = [["Source IP", "Attack Count", "Threat Level"]]
        for ip, count in sorted(top_ips.items(),
                                key=lambda x: x[1], reverse=True)[:8]:
            level = "HIGH" if count > 10 else "MEDIUM" if count > 3 else "LOW"
            ip_data.append([ip, str(count), level])

        ip_table = Table(ip_data, colWidths=[220, 130, 130])
        ip_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0),  colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR",    (0, 0), (-1, 0),  colors.white),
            ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 10),
            ("ALIGN",        (1, 0), (-1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.HexColor("#f8f8f8"), colors.white]),
            ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
            ("TOPPADDING",   (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
        ]))
        elements.append(ip_table)
        elements.append(Spacer(1, 12))

    # Recent alerts table
    elements.append(HRFlowable(width="100%", thickness=0.5,
                               color=colors.HexColor("#cccccc")))
    elements.append(Paragraph("Recent Alert Log (Last 20)", section_style))

    alert_data = [["Time", "Status", "Source IP", "Port", "Protocol", "Confidence"]]
    for a in alerts[:20]:
        status = "ATTACK" if a.get("is_threat") else "NORMAL"
        alert_data.append([
            a.get("timestamp", "—"),
            status,
            a.get("src_ip", "—"),
            str(a.get("dst_port", "—")),
            a.get("protocol", "—"),
            f"{a.get('confidence', 0)}%"
        ])

    alert_table = Table(alert_data,
                        colWidths=[65, 60, 130, 50, 65, 80])
    alert_table.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0),  colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 8),
        ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.HexColor("#f8f8f8"), colors.white]),
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("TOPPADDING",   (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
    ]))

    # Color ATTACK rows red
    for i, a in enumerate(alerts[:20], start=1):
        if a.get("is_threat"):
            alert_table.setStyle(TableStyle([
                ("TEXTCOLOR", (1, i), (1, i), colors.HexColor("#cc0000")),
                ("FONTNAME",  (1, i), (1, i), "Helvetica-Bold"),
            ]))

    elements.append(alert_table)
    elements.append(Spacer(1, 16))

    # Footer
    elements.append(HRFlowable(width="100%", thickness=2,
                               color=colors.HexColor("#1a1a2e")))
    elements.append(Spacer(1, 8))
    elements.append(Paragraph(
        "NEXUS Threat Intelligence — Confidential Security Report",
        subtitle_style
    ))
    elements.append(Paragraph(
        "Generated by AI-Powered Network Anomaly Detection System",
        subtitle_style
    ))

    doc.build(elements)
    print(f"Report saved: {output_path}")
    return output_path