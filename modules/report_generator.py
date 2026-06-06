"""
FluxGuard — Incident Investigation Report Generator
Compiles domain metrics and threat diagnostics into a PDF.
"""

import io
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from modules.database import (
    get_domain_by_id, get_latest_risk, get_dns_history, get_recent_ips, get_alerts
)

def generate_incident_pdf(domain_id: int) -> bytes:
    # 1. Fetch domain metadata and logs
    d = get_domain_by_id(domain_id)
    if not d:
        raise ValueError("Domain not found in database")
        
    risk = get_latest_risk(domain_id)
    recent_ips = get_recent_ips(domain_id, hours=24)
    
    all_alerts = get_alerts(limit=100)
    domain_alerts = [a for a in all_alerts if a["domain_id"] == domain_id]
    
    # 2. Set up PDF Document
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )
    
    styles = getSampleStyleSheet()
    
    # Theme colors (matching the dark/blue HSL dashboard palette)
    c_primary = colors.HexColor("#0C447C")
    c_text = colors.HexColor("#1C1C1A")
    c_sub = colors.HexColor("#6B6B67")
    c_border = colors.HexColor("#E5E5E0")
    
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=c_primary,
        spaceAfter=4
    )
    
    h1_style = ParagraphStyle(
        'SectionH1',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=c_primary,
        spaceBefore=14,
        spaceAfter=6,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=12,
        textColor=c_text
    )
    
    meta_style = ParagraphStyle(
        'DocMeta',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=c_sub
    )

    bold_body_style = ParagraphStyle(
        'DocBodyBold',
        parent=body_style,
        fontName='Helvetica-Bold'
    )
    
    story = []
    
    # Header: Title & Timestamp
    story.append(Paragraph("FluxGuard — Incident Investigation Report", title_style))
    story.append(Paragraph(f"Generated on {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%SZ')} | Target: {d['domain']}", meta_style))
    story.append(Spacer(1, 12))
    
    # Table 1: Core Threat Summary Card
    score_val = "-"
    sev_val = "UNRATED"
    is_flux = "No"
    avg_ttl = "-"
    ip_count = 0
    country_count = 0
    
    if risk:
        score_val = str(risk["score"])
        sev_val = risk["severity"].upper()
        is_flux = "YES (Confirmed Fast-Flux) ⚠️" if risk["is_fast_flux"] else "No"
        avg_ttl = f"{risk['avg_ttl']}s"
        ip_count = risk["unique_ips_1h"]
        country_count = risk["country_count"]
        
    summary_data = [
        [Paragraph("Target Domain", bold_body_style), Paragraph(d['domain'], body_style),
         Paragraph("Latest Risk Score", bold_body_style), Paragraph(score_val, body_style)],
        [Paragraph("Threat Severity", bold_body_style), Paragraph(sev_val, body_style),
         Paragraph("Fast-Flux Detected", bold_body_style), Paragraph(is_flux, body_style)],
        [Paragraph("Source Ingest", bold_body_style), Paragraph(d['source'], body_style),
         Paragraph("Priority Level", bold_body_style), Paragraph(d['priority'], body_style)],
        [Paragraph("Avg DNS TTL", bold_body_style), Paragraph(avg_ttl, body_style),
         Paragraph("Unique IPs (24h)", bold_body_style), Paragraph(str(len(recent_ips)), body_style)],
    ]
    
    summary_table = Table(summary_data, colWidths=[110, 160, 120, 150])
    summary_table.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, c_border),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F5F5F4")),
        ('BACKGROUND', (2,0), (2,-1), colors.HexColor("#F5F5F4")),
        ('PADDING', (0,0), (-1,-1), 5),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 10))
    
    # Section: Heuristics Breakdown
    story.append(Paragraph("Fast-Flux Heuristic Assessment", h1_style))
    heuristics_desc = (
        "Fast-Flux botnet hosting leverages rapid IP address rotations and extremely low TTLs "
        "to continuously redirect traffic through proxy relays, masking the backend command server. "
        "FluxGuard evaluates several indicators to compute its threat risk score."
    )
    story.append(Paragraph(heuristics_desc, body_style))
    story.append(Spacer(1, 8))
    
    # Heuristics Details Table
    feed_match_status = "No Match"
    vt_status = "0 flagged IPs"
    abuse_status = "No reports"
    
    if risk:
        if risk["feed_matched"]:
            feed_match_status = "MATCHED (Active threat feed lists)"
        if risk["vt_detections"] > 0:
            vt_status = f"{risk['vt_detections']} / {risk['vt_total']} engines flagged IPs"
        if risk["abuseipdb_score"] > 0:
            abuse_status = f"Abuse confidence: {risk['abuseipdb_score']}%"
            
    heuristics_data = [
        [Paragraph("Heuristic Metric", bold_body_style), Paragraph("Threshold Target", bold_body_style), Paragraph("Observed Status", bold_body_style)],
        [Paragraph("IP Rotation Rate", body_style), Paragraph("Under threshold limit", body_style), Paragraph(f"{ip_count} IPs / hr", body_style)],
        [Paragraph("Average TTL", body_style), Paragraph("Above threshold limit", body_style), Paragraph(avg_ttl, body_style)],
        [Paragraph("Geographic Diversity", body_style), Paragraph("Under country limit", body_style), Paragraph(f"{country_count} distinct countries ({', '.join({r['country'] for r in recent_ips if r.get('country')}) or 'None'})", body_style)],
        [Paragraph("Threat Feed Match", body_style), Paragraph("No matches", body_style), Paragraph(feed_match_status, body_style)],
        [Paragraph("VirusTotal Reputation", body_style), Paragraph("Clean IPs", body_style), Paragraph(vt_status, body_style)],
        [Paragraph("AbuseIPDB Score", body_style), Paragraph("< 50% confidence", body_style), Paragraph(abuse_status, body_style)],
    ]
    
    heuristics_table = Table(heuristics_data, colWidths=[140, 140, 260])
    heuristics_table.setStyle(TableStyle([
        ('LINEBELOW', (0,0), (-1,0), 1, c_primary),
        ('GRID', (0,0), (-1,-1), 0.5, c_border),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F5F5F4")),
        ('PADDING', (0,0), (-1,-1), 5),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(heuristics_table)
    story.append(Spacer(1, 10))
    
    # Section: Active Resolved IPs Table
    story.append(Paragraph("Resolved IP Addresses (Last 24 Hours)", h1_style))
    if not recent_ips:
        story.append(Paragraph("No IP resolutions tracked for this domain within the window.", body_style))
    else:
        ip_data = [
            [Paragraph("IP Address", bold_body_style), Paragraph("Geographic Country", bold_body_style), Paragraph("ASN / Organization", bold_body_style), Paragraph("Lowest TTL", bold_body_style)]
        ]
        for ip in recent_ips:
            ip_data.append([
                Paragraph(ip["ip_address"], body_style),
                Paragraph(ip["country"] or "Unknown", body_style),
                Paragraph(ip["asn_org"] or "Unknown", body_style),
                Paragraph(f"{ip['ttl']}s" if ip['ttl'] else "-", body_style),
            ])
            
        ip_table = Table(ip_data, colWidths=[110, 120, 230, 80])
        ip_table.setStyle(TableStyle([
            ('LINEBELOW', (0,0), (-1,0), 1, c_primary),
            ('GRID', (0,0), (-1,-1), 0.5, c_border),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F5F5F4")),
            ('PADDING', (0,0), (-1,-1), 4),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(ip_table)
        
    story.append(Spacer(1, 10))
    
    # Section: Alerts Log Table
    story.append(Paragraph("Security Alerts Logs", h1_style))
    if not domain_alerts:
        story.append(Paragraph("No security alerts generated for this domain.", body_style))
    else:
        alert_data = [
            [Paragraph("Timestamp", bold_body_style), Paragraph("Severity", bold_body_style), Paragraph("Type", bold_body_style), Paragraph("Alert Message", bold_body_style)]
        ]
        for a in domain_alerts[:15]:
            ts = a["created_at"][:19].replace("T", " ")
            alert_data.append([
                Paragraph(ts, body_style),
                Paragraph(a["severity"].upper(), bold_body_style),
                Paragraph(a["alert_type"], body_style),
                Paragraph(a["message"], body_style),
            ])
            
        alert_table = Table(alert_data, colWidths=[110, 60, 90, 280])
        alert_table.setStyle(TableStyle([
            ('LINEBELOW', (0,0), (-1,0), 1, c_primary),
            ('GRID', (0,0), (-1,-1), 0.5, c_border),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F5F5F4")),
            ('PADDING', (0,0), (-1,-1), 4),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(alert_table)
        
    # Build Document
    doc.build(story)
    
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes
