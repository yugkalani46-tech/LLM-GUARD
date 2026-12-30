"""
Workspace-scoped Excel (.xlsx) and print-ready PDF (.pdf) report generation for LLM Guard v2.4.

Security controls:
- Strictly uses `workspace_id` filtered aggregates and `redacted_excerpt` (NEVER `raw_payload`).
- Neutralizes spreadsheet formula injection (CWE-1236) on all string cells written to `.xlsx`.
- Caps exported event rows (`MAX_EXPORT_EVENTS = 5000`) to bound memory and file size.
- Sanitizes dynamic filenames and emits `nosniff` + `no-store` download headers in API layer.
"""

from __future__ import annotations

import io
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from reportlab.graphics.charts.barcharts import HorizontalBarChart, VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from core.config import get_settings
from models.entities import SecurityEvent, Workspace
from services.analytics_service import (
    DateWindow,
    get_activity_patterns,
    get_benchmark_trends,
    get_distribution_analytics,
    get_summary_analytics,
    get_timeseries_analytics,
)

MAX_EXPORT_EVENTS = 5000
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _strip_xml_control_chars(value: str) -> str:
    return _XML_ILLEGAL_RE.sub("", value)


def _safe_excel_cell(value: Any) -> Any:
    """Strip XML-1.0 illegal control chars and prevent Excel formula injection (CWE-1236)."""
    if isinstance(value, str):
        cleaned = _strip_xml_control_chars(value)
        if cleaned.startswith(_FORMULA_PREFIXES):
            return "'" + cleaned
        return cleaned
    return value


def _style_header(ws, row_idx: int = 1, col_count: int = 1) -> None:
    fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    font = Font(color="F8FAFC", bold=True, size=10)
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row_idx, column=col)
        cell.fill = fill
        cell.font = font
        cell.alignment = Alignment(vertical="center", horizontal="left")


def _autosize_columns(ws, max_width: int = 56) -> None:
    for col_idx, col_cells in enumerate(ws.columns, start=1):
        length = 10
        for cell in col_cells[:200]:
            val = "" if cell.value is None else str(cell.value)
            length = max(length, min(max_width, len(val) + 3))
        ws.column_dimensions[get_column_letter(col_idx)].width = length


def _fetch_redacted_events(
    db: Session,
    workspace_id: str,
    window: DateWindow,
    limit: int = MAX_EXPORT_EVENTS,
) -> List[Dict[str, Any]]:
    rows = (
        db.query(
            SecurityEvent.created_at,
            SecurityEvent.request_id,
            SecurityEvent.direction,
            SecurityEvent.source,
            SecurityEvent.decision,
            SecurityEvent.severity,
            SecurityEvent.overall_risk_score,
            SecurityEvent.primary_category,
            SecurityEvent.latency_ms,
            SecurityEvent.llm_called,
            SecurityEvent.redacted_excerpt,
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .order_by(SecurityEvent.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "request_id": r.request_id,
            "direction": r.direction,
            "source": r.source,
            "decision": r.decision,
            "severity": r.severity,
            "risk_score": int(r.overall_risk_score or 0),
            "category": r.primary_category,
            "latency_ms": round(float(r.latency_ms or 0.0), 2),
            "llm_called": "Yes" if r.llm_called else "No",
            "redacted_excerpt": (r.redacted_excerpt or "")[:240],
        }
        for r in rows
    ]


def build_excel_report(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> bytes:
    settings = get_settings()
    ws_obj = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    ws_name = ws_obj.name if ws_obj else "Workspace"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    summary = get_summary_analytics(db, workspace_id, window)
    timeseries = get_timeseries_analytics(db, workspace_id, window)
    dist = get_distribution_analytics(db, workspace_id, window)
    patterns = get_activity_patterns(db, workspace_id, window)
    benchmarks = get_benchmark_trends(db, workspace_id, limit=50)
    events = _fetch_redacted_events(db, workspace_id, window)

    wb = Workbook()

    # 1. Executive Summary
    ws1 = wb.active
    ws1.title = "Executive Summary"
    ws1.append(["Metric", "Value"])
    _style_header(ws1, 1, 2)
    summary_rows = [
        ("Product", f"LLM GUARD v{settings.APP_VERSION}"),
        ("Workspace", ws_name),
        ("Report Period", window.label),
        ("Range Key", window.range_key),
        ("Generated At", generated_at),
        ("Unique Requests Analyzed", summary["requests_analyzed"]),
        ("Total Inspection Events (Input + Output + Chat)", summary["events_total"]),
        ("Threats Detected", summary["threats_detected"]),
        ("Blocked Requests", summary["blocked_count"]),
        ("Sanitized Requests", summary["sanitized_count"]),
        ("Review Requests", summary["review_count"]),
        ("Pending Reviews (Current)", summary["pending_reviews"]),
        ("Sensitive Data Incidents Prevented", summary["sensitive_data_incidents_prevented"]),
        ("Detection Rate (%)", summary["detection_rate_pct"]),
        ("Average Inspection Latency (ms)", summary["avg_latency_ms"]),
        ("Note on Redaction", "Raw prompts, API keys, and tokens are excluded from all report sheets."),
    ]
    for k, v in summary_rows:
        ws1.append([_safe_excel_cell(k), _safe_excel_cell(v)])
    ws1.freeze_panes = "A2"
    _autosize_columns(ws1)

    # 2. Security KPIs (current vs previous period)
    ws2 = wb.create_sheet("Security KPIs")
    ws2.append(["KPI", "Current Period", "Previous Period", "Abs Delta", "Pct Delta (%)"])
    _style_header(ws2, 1, 5)
    kpi_labels = [
        ("requests_analyzed", "Unique Requests Analyzed"),
        ("events_total", "Total Inspection Events"),
        ("threats_detected", "Threats Detected"),
        ("blocked_count", "Blocked"),
        ("sanitized_count", "Sanitized"),
        ("review_count", "Review Required"),
        ("sensitive_data_incidents_prevented", "Sensitive Data Incidents Prevented"),
        ("detection_rate_pct", "Detection Rate (%)"),
        ("avg_latency_ms", "Avg Latency (ms)"),
    ]
    for key, label in kpi_labels:
        d = summary["deltas"][key]
        ws2.append([label, summary[key], summary["previous_period"][key], d["abs"], d["pct"] if d["pct"] is not None else "N/A"])
    ws2.auto_filter.ref = f"A1:E{ws2.max_row}"
    ws2.freeze_panes = "A2"
    _autosize_columns(ws2)

    # 3. Time Trends (Daily or Hourly depending on selected range)
    ws3 = wb.create_sheet("Time Trends")
    headers3 = ["Bucket (UTC)", "Total Events", "Threats", "ALLOW", "SANITIZE", "REVIEW", "BLOCK", "Input Events", "Output Events", "Avg Latency (ms)"]
    ws3.append(headers3)
    _style_header(ws3, 1, len(headers3))
    for pt in timeseries:
        ws3.append([pt["date"], pt["total"], pt["threats"], pt["ALLOW"], pt["SANITIZE"], pt["REVIEW"], pt["BLOCK"], pt["input_count"], pt["output_count"], pt["avg_latency_ms"]])
    ws3.auto_filter.ref = f"A1:J{max(1, ws3.max_row)}"
    ws3.freeze_panes = "A2"
    _autosize_columns(ws3)

    # 4. Threat Categories
    ws4 = wb.create_sheet("Threat Categories")
    ws4.append(["Category", "Event Count", "Share (%)", "Avg Risk Score"])
    _style_header(ws4, 1, 4)
    cat_total = sum(c["count"] for c in dist["categories"]) or 1
    for c in dist["categories"]:
        ws4.append([_safe_excel_cell(c["name"]), c["count"], round((c["count"] / cat_total) * 100.0, 1), c["avg_risk"]])
    ws4.auto_filter.ref = f"A1:D{max(1, ws4.max_row)}"
    ws4.freeze_panes = "A2"
    _autosize_columns(ws4)

    # 5. Severity Distribution
    ws5 = wb.create_sheet("Severity Distribution")
    ws5.append(["Severity", "Event Count", "Share (%)"])
    _style_header(ws5, 1, 3)
    sev_total = sum(s["count"] for s in dist["severities"]) or 1
    for s in dist["severities"]:
        ws5.append([s["name"].upper(), s["count"], round((s["count"] / sev_total) * 100.0, 1)])
    ws5.auto_filter.ref = f"A1:C{max(1, ws5.max_row)}"
    ws5.freeze_panes = "A2"
    _autosize_columns(ws5)

    # 6. Security Events (redacted, formula-safe, capped at 5000)
    ws6 = wb.create_sheet("Security Events")
    headers6 = ["Timestamp (UTC)", "Request ID", "Direction", "Source", "Decision", "Severity", "Risk Score", "Category", "Latency (ms)", "LLM Called", "Redacted Excerpt"]
    ws6.append(headers6)
    _style_header(ws6, 1, len(headers6))
    for ev in events:
        ws6.append([
            _safe_excel_cell(ev["created_at"]),
            _safe_excel_cell(ev["request_id"]),
            _safe_excel_cell(ev["direction"]),
            _safe_excel_cell(ev["source"]),
            _safe_excel_cell(ev["decision"]),
            _safe_excel_cell(ev["severity"]),
            ev["risk_score"],
            _safe_excel_cell(ev["category"]),
            ev["latency_ms"],
            ev["llm_called"],
            _safe_excel_cell(ev["redacted_excerpt"]),
        ])
    ws6.auto_filter.ref = f"A1:K{max(1, ws6.max_row)}"
    ws6.freeze_panes = "A2"
    _autosize_columns(ws6, max_width=48)

    # 7. Performance Analysis
    ws7 = wb.create_sheet("Performance Analysis")
    ws7.append(["Dimension", "Bucket", "Total Events", "Threats"])
    _style_header(ws7, 1, 4)
    ws7.append(["Summary", "Latency Min (ms)", summary["min_latency_ms"], ""])
    ws7.append(["Summary", "Latency Avg (ms)", summary["avg_latency_ms"], ""])
    ws7.append(["Summary", "Latency Max (ms)", summary["max_latency_ms"], ""])
    for h in patterns["hourly"]:
        ws7.append(["Hour (UTC)", h["hour"], h["total"], h["threats"]])
    for d in patterns["daily"]:
        ws7.append(["Day of Week", d["day"], d["total"], d["threats"]])
    ws7.auto_filter.ref = f"A1:D{max(1, ws7.max_row)}"
    ws7.freeze_panes = "A2"
    _autosize_columns(ws7)

    # 8. Benchmark Results
    ws8 = wb.create_sheet("Benchmark Results")
    headers8 = ["Completed At", "Dataset", "Engine Version", "Total Cases", "Passed", "Failed", "Precision (%)", "Recall (%)", "F1 (%)", "FPR (%)"]
    ws8.append(headers8)
    _style_header(ws8, 1, len(headers8))
    for b in benchmarks:
        ws8.append([
            _safe_excel_cell(b["date"]),
            _safe_excel_cell(b["dataset_name"]),
            _safe_excel_cell(b["engine_version"]),
            b["total_cases"],
            b["passed_cases"],
            b["failed_cases"],
            b["precision"],
            b["recall"],
            b["f1"],
            b["fpr"],
        ])
    ws8.auto_filter.ref = f"A1:J{max(1, ws8.max_row)}"
    ws8.freeze_panes = "A2"
    _autosize_columns(ws8)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _make_trend_chart(timeseries: List[Dict[str, Any]]) -> Drawing:
    drawing = Drawing(500, 175)
    if not timeseries:
        drawing.add(String(180, 85, "No activity data in selected period.", fontSize=10, fillColor=colors.grey))
        return drawing
    pts = timeseries[-14:]
    chart = VerticalBarChart()
    chart.x = 40
    chart.y = 30
    chart.height = 120
    chart.width = 440
    chart.data = [
        [p["ALLOW"] for p in pts],
        [p["SANITIZE"] for p in pts],
        [p["REVIEW"] for p in pts],
        [p["BLOCK"] for p in pts],
    ]
    chart.categoryAxis.categoryNames = [p["date"][-5:] for p in pts]
    chart.categoryAxis.labels.fontSize = 7
    chart.categoryAxis.labels.angle = 30
    chart.valueAxis.valueMin = 0
    chart.bars.strokeColor = colors.white
    chart.bars[0].fillColor = colors.HexColor("#10b981")
    chart.bars[1].fillColor = colors.HexColor("#f59e0b")
    chart.bars[2].fillColor = colors.HexColor("#8b5cf6")
    chart.bars[3].fillColor = colors.HexColor("#ef4444")
    chart.categoryAxis.style = "stacked"
    drawing.add(
        String(
            40,
            158,
            f"Firewall Decisions ({'Last ' + str(len(pts)) + ' of ' + str(len(timeseries)) + ' buckets' if len(timeseries) > 14 else 'All ' + str(len(pts)) + ' buckets'}; Green=ALLOW, Amber=SANITIZE, Purple=REVIEW, Red=BLOCK)",
            fontSize=7.2,
            fillColor=colors.HexColor("#334155"),
        )
    )
    drawing.add(chart)
    return drawing


def _make_category_chart(categories: List[Dict[str, Any]]) -> Drawing:
    drawing = Drawing(500, 155)
    top = categories[:8]
    if not top:
        drawing.add(String(170, 75, "No threat categories triggered in selected period.", fontSize=10, fillColor=colors.grey))
        return drawing
    chart = HorizontalBarChart()
    chart.x = 135
    chart.y = 20
    chart.height = 115
    chart.width = 335
    chart.data = [[c["count"] for c in reversed(top)]]
    chart.categoryAxis.categoryNames = [c["name"][:24] for c in reversed(top)]
    chart.categoryAxis.labels.fontSize = 7.5
    chart.valueAxis.valueMin = 0
    chart.bars[0].fillColor = colors.HexColor("#10b981")
    drawing.add(String(10, 142, "Top Threat Categories (Event Count)", fontSize=8.5, fillColor=colors.HexColor("#334155")))
    drawing.add(chart)
    return drawing


def build_pdf_report(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> bytes:
    settings = get_settings()
    ws_obj = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    ws_name = ws_obj.name if ws_obj else "Workspace"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    summary = get_summary_analytics(db, workspace_id, window)
    timeseries = get_timeseries_analytics(db, workspace_id, window)
    dist = get_distribution_analytics(db, workspace_id, window)
    benchmarks = get_benchmark_trends(db, workspace_id, limit=10)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=f"LLM GUARD v{settings.APP_VERSION} Security Report",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("LgTitle", parent=styles["Title"], fontSize=18, textColor=colors.HexColor("#0f172a"), alignment=0, spaceAfter=4)
    sub_style = ParagraphStyle("LgSub", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#475569"), spaceAfter=12)
    h2_style = ParagraphStyle("LgH2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#0f172a"), spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("LgBody", parent=styles["Normal"], fontSize=9, leading=13, textColor=colors.HexColor("#1e293b"))

    def _escape_xml(text: str) -> str:
        cleaned = _strip_xml_control_chars(str(text))
        return (
            cleaned
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

    story: List[Any] = [
        Paragraph(f"LLM GUARD v{settings.APP_VERSION} — Security Analytics Report", title_style),
        Paragraph(
            f"Workspace: <b>{_escape_xml(ws_name)}</b> &nbsp;|&nbsp; Period: <b>{_escape_xml(window.label)}</b> "
            f"({window.range_key}) &nbsp;|&nbsp; Generated: {generated_at}",
            sub_style,
        ),
        Paragraph("Executive Summary", h2_style),
        Paragraph(
            f"During the selected window, LLM Guard analyzed <b>{summary['requests_analyzed']}</b> unique requests "
            f"(<b>{summary['events_total']}</b> total inspection events: {summary['input_events_count']} input, "
            f"{summary['output_events_count']} output, {summary['chat_events_count']} chat). "
            f"<b>{summary['threats_detected']}</b> threats were flagged ({summary['detection_rate_pct']}% detection rate), "
            f"with <b>{summary['blocked_count']}</b> blocked, <b>{summary['sanitized_count']}</b> sanitized, "
            f"and <b>{summary['review_count']}</b> held for review. "
            f"Average inspection latency was <b>{summary['avg_latency_ms']} ms</b>. "
            "All raw payloads, API keys, and credentials are redacted.",
            body_style,
        ),
        Spacer(1, 8),
        Paragraph("KPI Overview (vs Previous Equivalent Period)", h2_style),
    ]

    kpi_data = [
        ["Metric", "Current", "Previous", "Delta"],
        ["Unique Requests Analyzed", str(summary["requests_analyzed"]), str(summary["previous_period"]["requests_analyzed"]), f"{summary['deltas']['requests_analyzed']['abs']:+.0f}"],
        ["Total Inspection Events", str(summary["events_total"]), str(summary["previous_period"]["events_total"]), f"{summary['deltas']['events_total']['abs']:+.0f}"],
        ["Threats Detected", str(summary["threats_detected"]), str(summary["previous_period"]["threats_detected"]), f"{summary['deltas']['threats_detected']['abs']:+.0f}"],
        ["Blocked Requests", str(summary["blocked_count"]), str(summary["previous_period"]["blocked_count"]), f"{summary['deltas']['blocked_count']['abs']:+.0f}"],
        ["Sanitized Requests", str(summary["sanitized_count"]), str(summary["previous_period"]["sanitized_count"]), f"{summary['deltas']['sanitized_count']['abs']:+.0f}"],
        ["Review Required / Pending", f"{summary['review_count']} ({summary['pending_reviews']} pending)", str(summary["previous_period"]["review_count"]), f"{summary['deltas']['review_count']['abs']:+.0f}"],
        ["Sensitive Data Prevented", str(summary["sensitive_data_incidents_prevented"]), str(summary["previous_period"]["sensitive_data_incidents_prevented"]), f"{summary['deltas']['sensitive_data_incidents_prevented']['abs']:+.0f}"],
        ["Avg Latency (ms)", f"{summary['avg_latency_ms']} ms", f"{summary['previous_period']['avg_latency_ms']} ms", f"{summary['deltas']['avg_latency_ms']['abs']:+.2f} ms"],
    ]
    kpi_tbl = Table(kpi_data, colWidths=[2.5 * inch, 1.45 * inch, 1.3 * inch, 1.15 * inch])
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 10))
    story.append(Paragraph("Trend Analysis", h2_style))
    story.append(_make_trend_chart(timeseries))
    story.append(Spacer(1, 6))
    story.append(Paragraph("Threat Distribution", h2_style))
    story.append(_make_category_chart(dist["categories"]))

    story.append(Paragraph("Severity Distribution", h2_style))
    sev_rows = [["Severity", "Count"]] + [[s["name"].upper(), str(s["count"])] for s in dist["severities"]]
    sev_tbl = Table(sev_rows, colWidths=[2.0 * inch, 1.2 * inch])
    sev_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(sev_tbl)

    if benchmarks:
        story.append(Paragraph("Benchmark Performance History", h2_style))
        b_rows = [["Date", "Dataset", "Cases", "Precision", "Recall", "F1", "FPR"]]
        for b in benchmarks:
            b_rows.append(
                [
                    b["date"][:10],
                    _escape_xml(b["dataset_name"][:28]),
                    str(b["total_cases"]),
                    f"{b['precision']}%",
                    f"{b['recall']}%",
                    f"{b['f1']}%",
                    f"{b['fpr']}%",
                ]
            )
        b_tbl = Table(b_rows, colWidths=[0.85 * inch, 2.0 * inch, 0.55 * inch, 0.75 * inch, 0.7 * inch, 0.7 * inch, 0.65 * inch])
        b_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(b_tbl)

    story.append(Paragraph("Key Findings & Conclusions", h2_style))
    top_cat = dist["categories"][0]["name"] if dist["categories"] else "none"
    story.append(
        Paragraph(
            f"• Top triggered threat category: <b>{_escape_xml(top_cat)}</b>.<br/>"
            f"• Fail-safe posture: sensitive incidents prevented = <b>{summary['sensitive_data_incidents_prevented']}</b>; "
            f"pending manual analyst reviews = <b>{summary['pending_reviews']}</b>.<br/>"
            "• Metrics reflect actual persisted workspace telemetry with distinct request counting (no fabricated or demo data).",
            body_style,
        )
    )

    doc.build(story)
    return buf.getvalue()
