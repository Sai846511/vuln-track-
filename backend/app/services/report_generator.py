import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_csv_report(report_type: str, rows: List[Dict[str, Any]]) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output)

    if report_type == "scan_history":
        writer.writerow(["Scan ID", "Asset", "Target", "Profile", "Engine", "Status", "Findings", "Started At", "Duration (ms)"])
        for r in rows:
            writer.writerow([
                r.get("id", ""),
                r.get("asset_name", ""),
                r.get("target", ""),
                r.get("scan_profile", ""),
                r.get("scanner_engine", ""),
                r.get("status", ""),
                r.get("findings_count", 0),
                r.get("started_at", ""),
                r.get("duration_ms", 0),
            ])
    else:
        writer.writerow(["Risk Score", "Risk Tier", "Severity", "CVE / ID", "Title", "Asset", "Target", "Port", "CVSS", "Status", "Prioritization Reason"])
        for r in rows:
            writer.writerow([
                r.get("risk_score", 0),
                r.get("risk_tier", ""),
                r.get("severity", ""),
                r.get("cve_id", ""),
                r.get("title", ""),
                r.get("asset_name", ""),
                r.get("asset_target", ""),
                r.get("port", ""),
                r.get("cvss_score", ""),
                r.get("status", ""),
                r.get("prioritization_reason", ""),
            ])

    return output.getvalue().encode("utf-8")


def generate_pdf_report(org_name: str, report_title: str, report_type: str, rows: List[Dict[str, Any]]) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph(f"VulnTrack SaaS — {report_title}", styles["Title"]))
    elements.append(Paragraph(f"Organization: {org_name} | Report Type: {report_type.replace('_', ' ').title()} | Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]))
    elements.append(Spacer(1, 14))

    if report_type == "scan_history":
        table_data = [["Asset", "Target", "Profile", "Status", "Findings", "Started At"]]
        for r in rows[:60]:
            table_data.append([
                str(r.get("asset_name", ""))[:22],
                str(r.get("target", ""))[:22],
                str(r.get("scan_profile", "")),
                str(r.get("status", "")).upper(),
                str(r.get("findings_count", 0)),
                str(r.get("started_at", ""))[:19],
            ])
    else:
        table_data = [["Risk", "Tier", "CVE", "Asset", "Port", "Status", "Finding"]]
        for r in rows[:60]:
            table_data.append([
                str(r.get("risk_score", 0)),
                str(r.get("risk_tier", "")),
                str(r.get("cve_id", ""))[:16],
                str(r.get("asset_name", ""))[:18],
                str(r.get("port", "")),
                str(r.get("status", "")),
                str(r.get("title", ""))[:32],
            ])

    table = Table(table_data, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(table)
    doc.build(elements)
    return buffer.getvalue()
