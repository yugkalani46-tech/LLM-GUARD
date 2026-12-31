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
from typing import Any, Dict, List, Optional, Sequence

from openpyxl import Workbook
from openpyxl.chart import BarChart, LineChart, PieChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.series import DataPoint
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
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
from services.pdf_builder import PureVectorPDFBuilder

MAX_EXPORT_EVENTS = 5000
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

# Consistent executive palette (navy + emerald/teal + semantic status tints)
_NAVY = "0B1220"
_SLATE_DARK = "1E293B"
_TEAL = "0D9488"
_BORDER_COLOR = "CBD5E1"
_ZEBRA = "F8FAFC"
_TOTAL_BG = "E2E8F0"
_SUBTITLE_BG = "ECFDF5"
_SUBTITLE_FG = "065F46"

_THIN = Side(style="thin", color=_BORDER_COLOR)
_BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)
_HEADER_FILL = PatternFill(start_color=_SLATE_DARK, end_color=_SLATE_DARK, fill_type="solid")
_BANNER_FILL = PatternFill(start_color=_NAVY, end_color=_NAVY, fill_type="solid")
_SUB_FILL = PatternFill(start_color=_SUBTITLE_BG, end_color=_SUBTITLE_BG, fill_type="solid")
_ZEBRA_FILL = PatternFill(start_color=_ZEBRA, end_color=_ZEBRA, fill_type="solid")
_TOTAL_FILL = PatternFill(start_color=_TOTAL_BG, end_color=_TOTAL_BG, fill_type="solid")
_CARD_BG = PatternFill(start_color="FFFFFF", end_color="FFFFFF", fill_type="solid")

_DECISION_STYLE = {
    "BLOCK": (PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid"), Font(color="991B1B", bold=True, size=9, name="Calibri")),
    "REVIEW": (PatternFill(start_color="EDE9FE", end_color="EDE9FE", fill_type="solid"), Font(color="5B21B6", bold=True, size=9, name="Calibri")),
    "SANITIZE": (PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid"), Font(color="92400E", bold=True, size=9, name="Calibri")),
    "ALLOW": (PatternFill(start_color="D1FAE5", end_color="D1FAE5", fill_type="solid"), Font(color="065F46", bold=True, size=9, name="Calibri")),
}
_SEVERITY_STYLE = {
    "critical": (PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid"), Font(color="991B1B", bold=True, size=9, name="Calibri")),
    "high": (PatternFill(start_color="FFEDD5", end_color="FFEDD5", fill_type="solid"), Font(color="9A3412", bold=True, size=9, name="Calibri")),
    "medium": (PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid"), Font(color="92400E", bold=True, size=9, name="Calibri")),
    "low": (PatternFill(start_color="F1F5F9", end_color="F1F5F9", fill_type="solid"), Font(color="334155", bold=False, size=9, name="Calibri")),
}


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


def _add_sheet_banner(ws, title: str, subtitle: str, col_count: int) -> int:
    """Add a merged branded title banner + teal metadata bar, returning the next free row index."""
    end_col = get_column_letter(max(2, col_count))
    ws.merge_cells(f"A1:{end_col}1")
    t_cell = ws["A1"]
    t_cell.value = _safe_excel_cell(title)
    t_cell.fill = _BANNER_FILL
    t_cell.font = Font(color="FFFFFF", bold=True, size=14, name="Calibri")
    t_cell.alignment = Alignment(vertical="center", horizontal="left", indent=1)
    ws.row_dimensions[1].height = 30

    ws.merge_cells(f"A2:{end_col}2")
    s_cell = ws["A2"]
    s_cell.value = _safe_excel_cell(subtitle)
    s_cell.fill = _SUB_FILL
    s_cell.font = Font(color=_SUBTITLE_FG, bold=False, size=9, name="Calibri")
    s_cell.alignment = Alignment(vertical="center", horizontal="left", indent=1)
    s_cell.border = Border(bottom=Side(style="medium", color=_TEAL))
    ws.row_dimensions[2].height = 20

    ws.row_dimensions[3].height = 8
    return 4


def _style_table_header(ws, row_idx: int, col_count: int, alignments: Optional[Sequence[str]] = None) -> None:
    ws.row_dimensions[row_idx].height = 24
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row_idx, column=col)
        cell.fill = _HEADER_FILL
        cell.font = Font(color="F8FAFC", bold=True, size=10, name="Calibri")
        horiz = alignments[col - 1] if alignments and col - 1 < len(alignments) else "left"
        cell.alignment = Alignment(vertical="center", horizontal=horiz, wrap_text=True)
        cell.border = Border(
            left=_THIN,
            right=_THIN,
            top=Side(style="medium", color=_TEAL),
            bottom=Side(style="medium", color=_NAVY),
        )


def _style_data_row(ws, row_idx: int, col_count: int, zebra: bool, alignments: Optional[Sequence[str]] = None, height: float = 19) -> None:
    ws.row_dimensions[row_idx].height = height
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row_idx, column=col)
        if zebra:
            cell.fill = _ZEBRA_FILL
        cell.font = Font(color="0F172A", size=9.5, name="Calibri")
        horiz = alignments[col - 1] if alignments and col - 1 < len(alignments) else "left"
        cell.alignment = Alignment(vertical="center", horizontal=horiz, wrap_text=False)
        cell.border = _BORDER


def _style_total_row(ws, row_idx: int, col_count: int, alignments: Optional[Sequence[str]] = None) -> None:
    ws.row_dimensions[row_idx].height = 22
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row_idx, column=col)
        cell.fill = _TOTAL_FILL
        cell.font = Font(color="0F172A", bold=True, size=9.5, name="Calibri")
        horiz = alignments[col - 1] if alignments and col - 1 < len(alignments) else "left"
        cell.alignment = Alignment(vertical="center", horizontal=horiz)
        cell.border = Border(
            left=_THIN,
            right=_THIN,
            top=Side(style="thin", color=_SLATE_DARK),
            bottom=Side(style="double", color=_SLATE_DARK),
        )


def _setup_print(ws, title_rows: Optional[str] = None, landscape: bool = True) -> None:
    ws.page_setup.orientation = ws.ORIENTATION_LANDSCAPE if landscape else ws.ORIENTATION_PORTRAIT
    ws.page_setup.paperSize = ws.PAPERSIZE_LETTER
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.page_margins.left = 0.4
    ws.page_margins.right = 0.4
    ws.page_margins.top = 0.5
    ws.page_margins.bottom = 0.5
    ws.oddFooter.left.text = "LLM Guard Security Analytics — Redacted Report"
    ws.oddFooter.right.text = "Page &P of &N"
    if title_rows:
        ws.print_title_rows = title_rows


def _autosize_columns(ws, min_width: int = 12, max_width: int = 44) -> None:
    for col_idx in range(1, ws.max_column + 1):
        col_letter = get_column_letter(col_idx)
        length = min_width
        for row_idx in range(4, min(ws.max_row + 1, 204)):
            cell = ws.cell(row=row_idx, column=col_idx)
            if cell.value is None:
                continue
            text = str(cell.value)
            length = max(length, min(max_width, len(text) + 4))
        ws.column_dimensions[col_letter].width = length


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
    """Build an executive-formatted 8-sheet .xlsx workbook with embedded charts and CWE-1236 safety."""
    settings = get_settings()
    ws_obj = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    ws_name = _strip_xml_control_chars(ws_obj.name) if ws_obj else "Workspace"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_strip = (
        f"Workspace: {ws_name}   |   Period: {_strip_xml_control_chars(window.label)} ({window.range_key})   |   "
        f"Generated: {generated_at}   |   Redacted Export (no raw payloads or secrets)"
    )

    summary = get_summary_analytics(db, workspace_id, window)
    timeseries = get_timeseries_analytics(db, workspace_id, window)
    dist = get_distribution_analytics(db, workspace_id, window)
    patterns = get_activity_patterns(db, workspace_id, window)
    benchmarks = get_benchmark_trends(db, workspace_id, limit=50)
    events = _fetch_redacted_events(db, workspace_id, window)

    wb = Workbook()

    # ── 1. Executive Summary (card grid + governance table) ──────────────────
    ws1 = wb.active
    ws1.title = "Executive Summary"
    ws1.sheet_properties.tabColor = "10B981"
    ws1.views.sheetView[0].showGridLines = False
    _add_sheet_banner(ws1, f"LLM GUARD v{settings.APP_VERSION} — Executive Security Report", meta_strip, 8)

    for col_i, w in enumerate((22, 3, 22, 3, 22, 3, 22, 3), start=1):
        ws1.column_dimensions[get_column_letter(col_i)].width = w

    kpi_cards = [
        ("UNIQUE REQUESTS", summary["requests_analyzed"], "#,##0", "10B981"),
        ("THREATS DETECTED", summary["threats_detected"], "#,##0", "EF4444"),
        ("BLOCKED REQUESTS", summary["blocked_count"], "#,##0", "DC2626"),
        ("DETECTION RATE", summary["detection_rate_pct"], '0.0"%"', "0284C7"),
        ("SANITIZED REQUESTS", summary["sanitized_count"], "#,##0", "F59E0B"),
        ("REVIEW HELD", summary["review_count"], "#,##0", "8B5CF6"),
        ("SENSITIVE PREVENTED", summary["sensitive_data_incidents_prevented"], "#,##0", "0D9488"),
        ("AVG LATENCY", summary["avg_latency_ms"], '0.00" ms"', "475569"),
    ]
    for idx, (lbl, val, num_fmt, accent_hex) in enumerate(kpi_cards):
        band_row = 4 if idx < 4 else 8
        col = 1 + (idx % 4) * 2
        ws1.row_dimensions[band_row].height = 18
        ws1.row_dimensions[band_row + 1].height = 30
        ws1.row_dimensions[band_row + 2].height = 10

        top_side = Side(style="thick", color=accent_hex)
        lbl_cell = ws1.cell(row=band_row, column=col, value=lbl)
        lbl_cell.fill = _CARD_BG
        lbl_cell.font = Font(color="64748B", bold=True, size=8.5, name="Calibri")
        lbl_cell.alignment = Alignment(horizontal="center", vertical="bottom")
        lbl_cell.border = Border(top=top_side, left=_THIN, right=_THIN)

        val_cell = ws1.cell(row=band_row + 1, column=col, value=val)
        val_cell.fill = _CARD_BG
        val_cell.font = Font(color="0F172A", bold=True, size=16, name="Calibri")
        val_cell.alignment = Alignment(horizontal="center", vertical="center")
        val_cell.number_format = num_fmt
        val_cell.border = Border(bottom=_THIN, left=_THIN, right=_THIN)

    # Metadata & breakdown table below KPI cards
    ws1.cell(row=12, column=1, value="Report Field")
    ws1.merge_cells("B12:G12")
    ws1.cell(row=12, column=2, value="Details")
    _style_table_header(ws1, 12, 7)
    meta_rows = [
        ("Product Release", f"LLM GUARD v{settings.APP_VERSION}"),
        ("Workspace", ws_name),
        ("Reporting Window", f"{window.label} ({window.range_key})"),
        ("Generated At (UTC)", generated_at),
        ("Event Breakdown", f"Input: {summary['input_events_count']}  |  Output: {summary['output_events_count']}  |  Chat: {summary['chat_events_count']}"),
        ("Pending Manual Reviews", summary["pending_reviews"]),
        ("Events Included in Export", f"{len(events):,} (cap: {MAX_EXPORT_EVENTS:,})"),
        ("Security & Redaction Notice", "All raw prompts, API keys, JWTs, and secrets are excluded; only redacted excerpts are exported."),
    ]
    for off, (k, v) in enumerate(meta_rows):
        r = 13 + off
        c1 = ws1.cell(row=r, column=1, value=_safe_excel_cell(k))
        ws1.merge_cells(start_row=r, start_column=2, end_row=r, end_column=7)
        c2 = ws1.cell(row=r, column=2, value=_safe_excel_cell(v))
        ws1.row_dimensions[r].height = 20
        fill = _ZEBRA_FILL if off % 2 == 1 else _CARD_BG
        c1.fill = fill
        c1.font = Font(color="334155", bold=True, size=9.5, name="Calibri")
        c1.border = _BORDER
        c1.alignment = Alignment(vertical="center", indent=1)
        for mc in range(2, 8):
            cell_m = ws1.cell(row=r, column=mc)
            cell_m.fill = fill
            cell_m.border = _BORDER
        c2.font = Font(color="0F172A", size=9.5, name="Calibri")
        c2.alignment = Alignment(vertical="center", indent=1, wrap_text=True)

    _setup_print(ws1, landscape=True)

    # ── 2. Security KPIs (current vs previous with conditional deltas) ───────
    ws2 = wb.create_sheet("Security KPIs")
    ws2.sheet_properties.tabColor = "0284C7"
    r_hdr = _add_sheet_banner(ws2, "Security KPIs — Period Comparison", meta_strip, 5)
    headers2 = ["KPI", "Current Period", "Previous Period", "Abs Delta", "Pct Delta (%)"]
    align2 = ["left", "right", "right", "right", "right"]
    ws2.append(headers2)
    _style_table_header(ws2, r_hdr, 5, align2)
    kpi_labels = [
        ("requests_analyzed", "Unique Requests Analyzed", "#,##0", False),
        ("events_total", "Total Inspection Events", "#,##0", False),
        ("threats_detected", "Threats Detected", "#,##0", True),
        ("blocked_count", "Blocked Requests", "#,##0", True),
        ("sanitized_count", "Sanitized Requests", "#,##0", True),
        ("review_count", "Review Required", "#,##0", True),
        ("sensitive_data_incidents_prevented", "Sensitive Data Incidents Prevented", "#,##0", False),
        ("detection_rate_pct", "Detection Rate (%)", '0.0"%"', False),
        ("avg_latency_ms", "Avg Latency (ms)", '0.00" ms"', True),
    ]
    for idx, (key, label, fmt, lower_better) in enumerate(kpi_labels):
        r = r_hdr + 1 + idx
        d = summary["deltas"][key]
        cur_val = summary[key]
        prev_val = summary["previous_period"][key]
        pct_val = d["pct"] if d["pct"] is not None else "N/A"
        ws2.append([label, cur_val, prev_val, d["abs"], pct_val])
        _style_data_row(ws2, r, 5, idx % 2 == 1, align2)
        ws2.cell(row=r, column=2).number_format = fmt
        ws2.cell(row=r, column=3).number_format = fmt
        ws2.cell(row=r, column=4).number_format = f"+{fmt};-{fmt};0"
        if isinstance(pct_val, (int, float)):
            ws2.cell(row=r, column=5).number_format = '+0.0"%";-0.0"%";0.0"%"'
        if d["abs"] != 0:
            is_good = (d["abs"] < 0) if lower_better else (d["abs"] > 0)
            delta_fill = PatternFill(start_color="D1FAE5" if is_good else "FEF3C7", end_color="D1FAE5" if is_good else "FEF3C7", fill_type="solid")
            delta_font = Font(color="065F46" if is_good else "92400E", bold=True, size=9.5, name="Calibri")
            ws2.cell(row=r, column=4).fill = delta_fill
            ws2.cell(row=r, column=4).font = delta_font
            ws2.cell(row=r, column=5).fill = delta_fill
            ws2.cell(row=r, column=5).font = delta_font
    ws2.auto_filter.ref = f"A{r_hdr}:E{ws2.max_row}"
    ws2.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws2)
    _setup_print(ws2, title_rows=f"1:{r_hdr}")

    # ── 3. Time Trends + Stacked Bar Chart ───────────────────────────────────
    ws3 = wb.create_sheet("Time Trends")
    ws3.sheet_properties.tabColor = "6366F1"
    headers3 = ["Bucket (UTC)", "Total Events", "Threats", "ALLOW", "SANITIZE", "REVIEW", "BLOCK", "Input", "Output", "Avg Latency (ms)"]
    align3 = ["left"] + ["right"] * 9
    r_hdr = _add_sheet_banner(ws3, "Time Trends — Decisions & Throughput", meta_strip, len(headers3))
    ws3.append(headers3)
    _style_table_header(ws3, r_hdr, len(headers3), align3)
    for idx, pt in enumerate(timeseries):
        r = r_hdr + 1 + idx
        ws3.append([pt["date"], pt["total"], pt["threats"], pt["ALLOW"], pt["SANITIZE"], pt["REVIEW"], pt["BLOCK"], pt["input_count"], pt["output_count"], pt["avg_latency_ms"]])
        _style_data_row(ws3, r, len(headers3), idx % 2 == 1, align3)
        for c in range(2, 10):
            ws3.cell(row=r, column=c).number_format = "#,##0"
        ws3.cell(row=r, column=10).number_format = "0.00"
    last_data_r = ws3.max_row
    if timeseries:
        tot_r = last_data_r + 1
        ws3.cell(row=tot_r, column=1, value="TOTAL")
        for c in range(2, 10):
            col_l = get_column_letter(c)
            ws3.cell(row=tot_r, column=c, value=f"=SUM({col_l}{r_hdr + 1}:{col_l}{last_data_r})").number_format = "#,##0"
        ws3.cell(row=tot_r, column=10, value=f"=AVERAGE(J{r_hdr + 1}:J{last_data_r})").number_format = "0.00"
        _style_total_row(ws3, tot_r, len(headers3), align3)

        # Native stacked BarChart of firewall verdicts
        chart = BarChart()
        chart.type = "col"
        chart.grouping = "stacked"
        chart.overlap = 100
        chart.title = "Firewall Decisions Over Time"
        chart.y_axis.title = "Events"
        chart.width = 24
        chart.height = 11
        chart.style = 10
        data_ref = Reference(ws3, min_col=4, max_col=7, min_row=r_hdr, max_row=last_data_r)
        cats_ref = Reference(ws3, min_col=1, min_row=r_hdr + 1, max_row=last_data_r)
        chart.add_data(data_ref, titles_from_data=True)
        chart.set_categories(cats_ref)
        for s_idx, hex_c in enumerate(("10B981", "F59E0B", "8B5CF6", "EF4444")):
            chart.series[s_idx].graphicalProperties.solidFill = hex_c
        chart.legend.position = "b"
        ws3.add_chart(chart, f"A{tot_r + 2}")
    ws3.auto_filter.ref = f"A{r_hdr}:J{max(r_hdr, last_data_r)}"
    ws3.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws3)
    _setup_print(ws3, title_rows=f"1:{r_hdr}")

    # ── 4. Threat Categories + Horizontal Bar Chart ──────────────────────────
    ws4 = wb.create_sheet("Threat Categories")
    ws4.sheet_properties.tabColor = "E11D48"
    headers4 = ["Category", "Event Count", "Share (%)", "Avg Risk Score"]
    align4 = ["left", "right", "right", "right"]
    r_hdr = _add_sheet_banner(ws4, "Threat Categories Breakdown", meta_strip, 4)
    ws4.append(headers4)
    _style_table_header(ws4, r_hdr, 4, align4)
    cat_total = sum(c["count"] for c in dist["categories"]) or 1
    for idx, c in enumerate(dist["categories"]):
        r = r_hdr + 1 + idx
        ws4.append([_safe_excel_cell(c["name"]), c["count"], round((c["count"] / cat_total) * 100.0, 1), c["avg_risk"]])
        _style_data_row(ws4, r, 4, idx % 2 == 1, align4)
        ws4.cell(row=r, column=2).number_format = "#,##0"
        ws4.cell(row=r, column=3).number_format = '0.0"%"'
        ws4.cell(row=r, column=4).number_format = "0.0"
    last_data_r = ws4.max_row
    if dist["categories"]:
        tot_r = last_data_r + 1
        ws4.append(["TOTAL", f"=SUM(B{r_hdr + 1}:B{last_data_r})", 100.0, f"=AVERAGE(D{r_hdr + 1}:D{last_data_r})"])
        _style_total_row(ws4, tot_r, 4, align4)
        ws4.cell(row=tot_r, column=2).number_format = "#,##0"
        ws4.cell(row=tot_r, column=3).number_format = '0.0"%"'
        ws4.cell(row=tot_r, column=4).number_format = "0.0"

        hchart = BarChart()
        hchart.type = "bar"
        hchart.title = "Events by Threat Category"
        hchart.y_axis.title = None
        hchart.x_axis.title = "Events"
        hchart.width = 18
        hchart.height = 10
        hchart.legend = None
        hchart.add_data(Reference(ws4, min_col=2, min_row=r_hdr, max_row=last_data_r), titles_from_data=True)
        hchart.set_categories(Reference(ws4, min_col=1, min_row=r_hdr + 1, max_row=last_data_r))
        hchart.series[0].graphicalProperties.solidFill = "10B981"
        ws4.add_chart(hchart, "F4")
    ws4.auto_filter.ref = f"A{r_hdr}:D{max(r_hdr, last_data_r)}"
    ws4.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws4)
    _setup_print(ws4, title_rows=f"1:{r_hdr}")

    # ── 5. Severity Distribution + Pie Chart ─────────────────────────────────
    ws5 = wb.create_sheet("Severity Distribution")
    ws5.sheet_properties.tabColor = "F59E0B"
    headers5 = ["Severity", "Event Count", "Share (%)"]
    align5 = ["left", "right", "right"]
    r_hdr = _add_sheet_banner(ws5, "Severity Distribution", meta_strip, 3)
    ws5.append(headers5)
    _style_table_header(ws5, r_hdr, 3, align5)
    sev_total = sum(s["count"] for s in dist["severities"]) or 1
    sev_colors = {"CRITICAL": "EF4444", "HIGH": "F97316", "MEDIUM": "F59E0B", "LOW": "64748B"}
    for idx, s in enumerate(dist["severities"]):
        r = r_hdr + 1 + idx
        sev_name = s["name"].upper()
        ws5.append([sev_name, s["count"], round((s["count"] / sev_total) * 100.0, 1)])
        _style_data_row(ws5, r, 3, idx % 2 == 1, align5)
        st = _SEVERITY_STYLE.get(s["name"].lower())
        if st:
            ws5.cell(row=r, column=1).fill = st[0]
            ws5.cell(row=r, column=1).font = st[1]
            ws5.cell(row=r, column=1).alignment = Alignment(horizontal="center", vertical="center")
        ws5.cell(row=r, column=2).number_format = "#,##0"
        ws5.cell(row=r, column=3).number_format = '0.0"%"'
    last_data_r = ws5.max_row
    if dist["severities"]:
        tot_r = last_data_r + 1
        ws5.append(["TOTAL", f"=SUM(B{r_hdr + 1}:B{last_data_r})", 100.0])
        _style_total_row(ws5, tot_r, 3, align5)
        ws5.cell(row=tot_r, column=2).number_format = "#,##0"
        ws5.cell(row=tot_r, column=3).number_format = '0.0"%"'

        pie = PieChart()
        pie.title = "Events by Severity"
        pie.width = 14
        pie.height = 10
        pie.add_data(Reference(ws5, min_col=2, min_row=r_hdr, max_row=last_data_r), titles_from_data=True)
        pie.set_categories(Reference(ws5, min_col=1, min_row=r_hdr + 1, max_row=last_data_r))
        pie.dataLabels = DataLabelList()
        pie.dataLabels.showPercent = True
        for i, s in enumerate(dist["severities"]):
            pt = DataPoint(idx=i)
            pt.graphicalProperties.solidFill = sev_colors.get(s["name"].upper(), "64748B")
            pie.series[0].dPt.append(pt)
        ws5.add_chart(pie, "E4")
    ws5.auto_filter.ref = f"A{r_hdr}:C{max(r_hdr, last_data_r)}"
    ws5.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws5)
    _setup_print(ws5, title_rows=f"1:{r_hdr}")

    # ── 6. Security Events (redacted, color-coded decision & severity pills) ─
    ws6 = wb.create_sheet("Security Events")
    ws6.sheet_properties.tabColor = "334155"
    headers6 = ["Timestamp (UTC)", "Request ID", "Direction", "Source", "Decision", "Severity", "Risk Score", "Category", "Latency (ms)", "LLM Called", "Redacted Excerpt"]
    align6 = ["left", "left", "center", "center", "center", "center", "right", "left", "right", "center", "left"]
    r_hdr = _add_sheet_banner(ws6, f"Security Events (Redacted — up to {MAX_EXPORT_EVENTS:,} rows)", meta_strip, len(headers6))
    ws6.append(headers6)
    _style_table_header(ws6, r_hdr, len(headers6), align6)
    for idx, ev in enumerate(events):
        r = r_hdr + 1 + idx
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
        _style_data_row(ws6, r, len(headers6), idx % 2 == 1, align6, height=22)
        d_style = _DECISION_STYLE.get(str(ev["decision"]).upper())
        if d_style:
            ws6.cell(row=r, column=5).fill = d_style[0]
            ws6.cell(row=r, column=5).font = d_style[1]
        s_style = _SEVERITY_STYLE.get(str(ev["severity"]).lower())
        if s_style:
            ws6.cell(row=r, column=6).fill = s_style[0]
            ws6.cell(row=r, column=6).font = s_style[1]
        ws6.cell(row=r, column=7).number_format = "0"
        ws6.cell(row=r, column=9).number_format = "0.00"
        ws6.cell(row=r, column=11).alignment = Alignment(vertical="center", horizontal="left", wrap_text=True)
    ws6.auto_filter.ref = f"A{r_hdr}:K{max(r_hdr, ws6.max_row)}"
    ws6.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws6, max_width=46)
    ws6.column_dimensions["K"].width = 48
    _setup_print(ws6, title_rows=f"1:{r_hdr}")

    # ── 7. Performance Analysis ──────────────────────────────────────────────
    ws7 = wb.create_sheet("Performance Analysis")
    ws7.sheet_properties.tabColor = "14B8A6"
    headers7 = ["Dimension", "Bucket", "Total Events / Value", "Threats"]
    align7 = ["left", "left", "right", "right"]
    r_hdr = _add_sheet_banner(ws7, "Performance & Activity Patterns (UTC)", meta_strip, 4)
    ws7.append(headers7)
    _style_table_header(ws7, r_hdr, 4, align7)
    perf_rows = [
        ("Latency Summary", "Min Latency (ms)", summary["min_latency_ms"], ""),
        ("Latency Summary", "Avg Latency (ms)", summary["avg_latency_ms"], ""),
        ("Latency Summary", "Max Latency (ms)", summary["max_latency_ms"], ""),
    ]
    for h in patterns["hourly"]:
        perf_rows.append(("Hour (UTC)", h["hour"], h["total"], h["threats"]))
    for d in patterns["daily"]:
        perf_rows.append(("Day of Week", d["day"], d["total"], d["threats"]))
    for idx, row_vals in enumerate(perf_rows):
        r = r_hdr + 1 + idx
        ws7.append(list(row_vals))
        _style_data_row(ws7, r, 4, idx % 2 == 1, align7)
        if row_vals[0] == "Latency Summary":
            ws7.cell(row=r, column=3).number_format = '0.00" ms"'
        else:
            ws7.cell(row=r, column=3).number_format = "#,##0"
            ws7.cell(row=r, column=4).number_format = "#,##0"
    ws7.auto_filter.ref = f"A{r_hdr}:D{ws7.max_row}"
    ws7.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws7)
    _setup_print(ws7, title_rows=f"1:{r_hdr}")

    # ── 8. Benchmark Results + Trend LineChart ───────────────────────────────
    ws8 = wb.create_sheet("Benchmark Results")
    ws8.sheet_properties.tabColor = "8B5CF6"
    headers8 = ["Completed At", "Dataset", "Engine Version", "Total Cases", "Passed", "Failed", "Precision (%)", "Recall (%)", "F1 (%)", "FPR (%)"]
    align8 = ["left", "left", "center", "right", "right", "right", "right", "right", "right", "right"]
    r_hdr = _add_sheet_banner(ws8, "Red-Team Benchmark History", meta_strip, len(headers8))
    ws8.append(headers8)
    _style_table_header(ws8, r_hdr, len(headers8), align8)
    for idx, b in enumerate(benchmarks):
        r = r_hdr + 1 + idx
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
        _style_data_row(ws8, r, len(headers8), idx % 2 == 1, align8)
        for c in (4, 5, 6):
            ws8.cell(row=r, column=c).number_format = "#,##0"
        for c in (7, 8, 9, 10):
            ws8.cell(row=r, column=c).number_format = '0.0"%"'
    last_data_r = ws8.max_row
    if benchmarks:
        lchart = LineChart()
        lchart.title = "Benchmark Quality Trend (Precision / Recall / F1)"
        lchart.y_axis.title = "Score (%)"
        lchart.width = 22
        lchart.height = 10
        lchart.add_data(Reference(ws8, min_col=7, max_col=9, min_row=r_hdr, max_row=last_data_r), titles_from_data=True)
        lchart.set_categories(Reference(ws8, min_col=1, min_row=r_hdr + 1, max_row=last_data_r))
        for s_idx, hex_c in enumerate(("0284C7", "10B981", "8B5CF6")):
            lchart.series[s_idx].graphicalProperties.line.solidFill = hex_c
            lchart.series[s_idx].graphicalProperties.line.width = 25000
        lchart.legend.position = "b"
        ws8.add_chart(lchart, f"A{last_data_r + 2}")
    ws8.auto_filter.ref = f"A{r_hdr}:J{max(r_hdr, last_data_r)}"
    ws8.freeze_panes = f"A{r_hdr + 1}"
    _autosize_columns(ws8)
    _setup_print(ws8, title_rows=f"1:{r_hdr}")

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def build_pdf_report(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> bytes:
    """Render a print-ready, redacted vector PDF 1.4 analytics report with zero C image deps."""
    settings = get_settings()
    ws_obj = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    ws_name = _strip_xml_control_chars(ws_obj.name) if ws_obj else "Workspace"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    summary = get_summary_analytics(db, workspace_id, window)
    timeseries = get_timeseries_analytics(db, workspace_id, window)
    dist = get_distribution_analytics(db, workspace_id, window)
    benchmarks = get_benchmark_trends(db, workspace_id, limit=10)

    pdf = PureVectorPDFBuilder(title=f"LLM GUARD v{settings.APP_VERSION} Security Report")
    pdf.add_title(f"LLM GUARD v{settings.APP_VERSION} - Security Analytics Report")
    pdf.add_subtitle(
        f"Workspace: {ws_name}  |  Period: {_strip_xml_control_chars(window.label)} "
        f"({window.range_key})  |  Generated: {generated_at}"
    )

    pdf.add_heading("Executive Summary")
    pdf.add_paragraph(
        f"During the selected window, LLM Guard analyzed {summary['requests_analyzed']} unique requests "
        f"({summary['events_total']} total inspection events: {summary['input_events_count']} input, "
        f"{summary['output_events_count']} output, {summary['chat_events_count']} chat). "
        f"{summary['threats_detected']} threats were flagged ({summary['detection_rate_pct']}% detection rate), "
        f"with {summary['blocked_count']} blocked, {summary['sanitized_count']} sanitized, "
        f"and {summary['review_count']} held for review. "
        f"Average inspection latency was {summary['avg_latency_ms']} ms. "
        "All raw payloads, API keys, and credentials are redacted."
    )

    pdf.add_heading("KPI Overview (vs Previous Equivalent Period)")
    kpi_rows = [
        ["Unique Requests Analyzed", str(summary["requests_analyzed"]), str(summary["previous_period"]["requests_analyzed"]), f"{summary['deltas']['requests_analyzed']['abs']:+.0f}"],
        ["Total Inspection Events", str(summary["events_total"]), str(summary["previous_period"]["events_total"]), f"{summary['deltas']['events_total']['abs']:+.0f}"],
        ["Threats Detected", str(summary["threats_detected"]), str(summary["previous_period"]["threats_detected"]), f"{summary['deltas']['threats_detected']['abs']:+.0f}"],
        ["Blocked Requests", str(summary["blocked_count"]), str(summary["previous_period"]["blocked_count"]), f"{summary['deltas']['blocked_count']['abs']:+.0f}"],
        ["Sanitized Requests", str(summary["sanitized_count"]), str(summary["previous_period"]["sanitized_count"]), f"{summary['deltas']['sanitized_count']['abs']:+.0f}"],
        ["Review Required / Pending", f"{summary['review_count']} ({summary['pending_reviews']} pending)", str(summary["previous_period"]["review_count"]), f"{summary['deltas']['review_count']['abs']:+.0f}"],
        ["Sensitive Data Prevented", str(summary["sensitive_data_incidents_prevented"]), str(summary["previous_period"]["sensitive_data_incidents_prevented"]), f"{summary['deltas']['sensitive_data_incidents_prevented']['abs']:+.0f}"],
        ["Avg Latency (ms)", f"{summary['avg_latency_ms']} ms", f"{summary['previous_period']['avg_latency_ms']} ms", f"{summary['deltas']['avg_latency_ms']['abs']:+.2f} ms"],
    ]
    pdf.add_table(
        ["Metric", "Current", "Previous", "Delta"],
        kpi_rows,
        col_widths=[205.0, 122.0, 110.0, 95.0],
        header_bg="#0f172a",
    )

    pdf.add_heading("Trend Analysis")
    pts = timeseries[-14:]
    trend_window_label = (
        f"Last {len(pts)} of {len(timeseries)} buckets"
        if len(timeseries) > 14
        else f"All {len(pts)} buckets"
    )
    pdf.add_stacked_bar_chart(
        title=f"Firewall Decisions ({trend_window_label})",
        labels=[p["date"] for p in pts],
        series=[
            ("ALLOW", "#10b981", [p["ALLOW"] for p in pts]),
            ("SANITIZE", "#f59e0b", [p["SANITIZE"] for p in pts]),
            ("REVIEW", "#8b5cf6", [p["REVIEW"] for p in pts]),
            ("BLOCK", "#ef4444", [p["BLOCK"] for p in pts]),
        ],
    )

    pdf.add_heading("Threat Distribution")
    pdf.add_horizontal_bar_chart(
        title="Top Threat Categories (Event Count)",
        items=[(_strip_xml_control_chars(c["name"]), float(c["count"])) for c in dist["categories"][:8]],
    )

    pdf.add_heading("Severity Distribution")
    sev_rows = [[s["name"].upper(), str(s["count"])] for s in dist["severities"]]
    pdf.add_table(["Severity", "Count"], sev_rows, col_widths=[180.0, 110.0], header_bg="#1e293b")

    if benchmarks:
        pdf.add_heading("Benchmark Performance History")
        b_rows = [
            [
                b["date"][:10],
                _strip_xml_control_chars(b["dataset_name"][:32]),
                str(b["total_cases"]),
                f"{b['precision']}%",
                f"{b['recall']}%",
                f"{b['f1']}%",
                f"{b['fpr']}%",
            ]
            for b in benchmarks
        ]
        pdf.add_table(
            ["Date", "Dataset", "Cases", "Precision", "Recall", "F1", "FPR"],
            b_rows,
            col_widths=[72.0, 182.0, 48.0, 64.0, 56.0, 56.0, 54.0],
            header_bg="#0f172a",
            font_size=7.6,
        )

    pdf.add_heading("Key Findings & Conclusions")
    top_cat = _strip_xml_control_chars(dist["categories"][0]["name"]) if dist["categories"] else "none"
    pdf.add_paragraph(f"* Top triggered threat category: {top_cat}.")
    pdf.add_paragraph(
        f"* Fail-safe posture: sensitive incidents prevented = {summary['sensitive_data_incidents_prevented']}; "
        f"pending manual analyst reviews = {summary['pending_reviews']}."
    )
    pdf.add_paragraph(
        "* Metrics reflect actual persisted workspace telemetry with distinct request counting "
        "(no fabricated or demo data)."
    )
    return pdf.build()
