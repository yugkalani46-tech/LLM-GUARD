"""
Zero-dependency pure-Python PDF 1.4 vector report builder.

Produces multi-page, FlateDecode-compressed US Letter PDF documents using standard
Type1 fonts (Helvetica / Helvetica-Bold with WinAnsiEncoding), styled tables, and
vector stacked/horizontal bar charts. Eliminates native C imaging dependencies
(reportlab / pillow) for server-generated analytics reports.
"""

from __future__ import annotations

import textwrap
import zlib
from datetime import datetime, timezone
from typing import List, Sequence, Tuple

PAGE_W = 612.0
PAGE_H = 792.0
MARGIN_X = 40.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
TOP_Y = PAGE_H - 44.0
BOTTOM_Y = 52.0


def _hex_to_rgb(hex_color: str) -> Tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)


def _sanitize_text(value: object) -> str:
    text = str(value)
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2022": "*",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    # Strip control characters except space/newline
    cleaned = "".join(ch if (ch >= " " or ch == "\n") and ch != "\x7f" else "" for ch in text)
    return cleaned.encode("cp1252", errors="replace").decode("cp1252")


def _pdf_str(text: object) -> bytes:
    raw = _sanitize_text(text).replace("\n", " ").encode("cp1252", errors="replace")
    escaped = raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
    return b"(" + escaped + b")"


def _est_text_width(text: str, font_size: float, bold: bool = False) -> float:
    avg_factor = 0.54 if bold else 0.50
    return len(text) * font_size * avg_factor


def _wrap_lines(text: str, max_width: float, font_size: float, bold: bool = False) -> List[str]:
    char_w = max(font_size * (0.54 if bold else 0.50), 1.0)
    max_chars = max(8, int(max_width / char_w))
    out: List[str] = []
    for para in _sanitize_text(text).splitlines() or [""]:
        wrapped = textwrap.wrap(para, width=max_chars, break_long_words=True, break_on_hyphens=True)
        out.extend(wrapped or [""])
    return out


class PureVectorPDFBuilder:
    """Builds a valid multi-page vector PDF 1.4 document with zero external deps."""

    def __init__(self, title: str) -> None:
        self.title = title
        self._pages: List[List[bytes]] = []
        self._y = TOP_Y
        self._new_page()

    def _new_page(self) -> None:
        self._pages.append([])
        self._y = TOP_Y

    def _ensure_space(self, needed: float) -> None:
        if self._y - needed < BOTTOM_Y:
            self._new_page()

    def _cmd(self, data: bytes) -> None:
        self._pages[-1].append(data)

    def _fill_rgb(self, hex_color: str) -> None:
        r, g, b = _hex_to_rgb(hex_color)
        self._cmd(f"{r:.3f} {g:.3f} {b:.3f} rg\n".encode("ascii"))

    def _stroke_rgb(self, hex_color: str) -> None:
        r, g, b = _hex_to_rgb(hex_color)
        self._cmd(f"{r:.3f} {g:.3f} {b:.3f} RG\n".encode("ascii"))

    def _rect(self, x: float, y: float, w: float, h: float, fill: str | None = None, stroke: str | None = None, line_w: float = 0.5) -> None:
        self._cmd(f"q {line_w:.2f} w\n".encode("ascii"))
        if fill:
            self._fill_rgb(fill)
        if stroke:
            self._stroke_rgb(stroke)
        op = "B" if (fill and stroke) else ("f" if fill else "S")
        self._cmd(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re {op}\nQ\n".encode("ascii"))

    def _line(self, x1: float, y1: float, x2: float, y2: float, stroke: str = "#cbd5e1", line_w: float = 0.5) -> None:
        self._cmd(f"q {line_w:.2f} w\n".encode("ascii"))
        self._stroke_rgb(stroke)
        self._cmd(f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S\nQ\n".encode("ascii"))

    def _text(self, x: float, y: float, text: object, size: float = 9.0, bold: bool = False, color: str = "#0f172a") -> None:
        font = "/F2" if bold else "/F1"
        self._cmd(b"q\n")
        self._fill_rgb(color)
        self._cmd(f"BT {font} {size:.2f} Tf 1 0 0 1 {x:.2f} {y:.2f} Tm ".encode("ascii"))
        self._cmd(_pdf_str(text))
        self._cmd(b" Tj ET\nQ\n")

    def add_spacer(self, height: float) -> None:
        self._y -= height

    def add_title(self, text: str) -> None:
        self._ensure_space(28)
        self._text(MARGIN_X, self._y - 16, text, size=17.0, bold=True, color="#0f172a")
        self._y -= 24

    def add_subtitle(self, text: str) -> None:
        lines = _wrap_lines(text, CONTENT_W, 8.5, bold=False)
        for line in lines:
            self._ensure_space(12)
            self._text(MARGIN_X, self._y - 9, line, size=8.5, bold=False, color="#475569")
            self._y -= 12
        self._line(MARGIN_X, self._y - 2, MARGIN_X + CONTENT_W, self._y - 2, stroke="#e2e8f0", line_w=0.8)
        self._y -= 10

    def add_heading(self, text: str) -> None:
        self._ensure_space(26)
        self._y -= 6
        self._text(MARGIN_X, self._y - 11, text, size=11.5, bold=True, color="#0f172a")
        self._y -= 17

    def add_paragraph(self, text: str, size: float = 8.8, leading: float = 12.6, color: str = "#1e293b") -> None:
        lines = _wrap_lines(text, CONTENT_W, size, bold=False)
        for line in lines:
            self._ensure_space(leading)
            self._text(MARGIN_X, self._y - size, line, size=size, bold=False, color=color)
            self._y -= leading
        self._y -= 3

    def add_table(
        self,
        headers: Sequence[str],
        rows: Sequence[Sequence[object]],
        col_widths: Sequence[float],
        header_bg: str = "#0f172a",
        font_size: float = 8.0,
        row_h: float = 17.0,
    ) -> None:
        if len(headers) != len(col_widths):
            raise ValueError("headers and col_widths must have matching length")
        total_w = sum(col_widths)
        scale = CONTENT_W / total_w if total_w > CONTENT_W else 1.0
        widths = [w * scale for w in col_widths]

        def _draw_row(cells: Sequence[object], y_top: float, bg: str, fg: str, bold: bool) -> None:
            x = MARGIN_X
            for cell, cw in zip(cells, widths):
                self._rect(x, y_top - row_h, cw, row_h, fill=bg, stroke="#cbd5e1", line_w=0.4)
                max_chars = max(4, int((cw - 8) / (font_size * (0.54 if bold else 0.50))))
                label = _sanitize_text(cell).replace("\n", " ")
                if len(label) > max_chars:
                    label = label[: max(1, max_chars - 3)] + "..."
                self._text(x + 4, y_top - row_h + (row_h - font_size) / 2 + 1.5, label, size=font_size, bold=bold, color=fg)
                x += cw

        self._ensure_space(row_h * 2)
        _draw_row(headers, self._y, header_bg, "#ffffff", True)
        self._y -= row_h

        for idx, row in enumerate(rows):
            if self._y - row_h < BOTTOM_Y:
                self._new_page()
                _draw_row(headers, self._y, header_bg, "#ffffff", True)
                self._y -= row_h
            bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
            _draw_row(row, self._y, bg, "#1e293b", False)
            self._y -= row_h
        self._y -= 6

    def add_stacked_bar_chart(
        self,
        title: str,
        labels: Sequence[str],
        series: Sequence[Tuple[str, str, Sequence[float]]],
        height: float = 165.0,
    ) -> None:
        self._ensure_space(height + 16)
        box_top = self._y
        box_bottom = box_top - height
        self._rect(MARGIN_X, box_bottom, CONTENT_W, height, fill="#f8fafc", stroke="#e2e8f0", line_w=0.6)
        self._text(MARGIN_X + 10, box_top - 14, title, size=8.3, bold=True, color="#334155")

        if not labels:
            self._text(MARGIN_X + 180, box_bottom + height / 2 - 4, "No activity data in selected period.", size=9.0, color="#64748b")
            self._y = box_bottom - 8
            return

        # Legend row under title
        lx = MARGIN_X + 10
        ly = box_top - 26
        for name, color, _ in series:
            self._rect(lx, ly, 7, 7, fill=color)
            self._text(lx + 10, ly + 0.5, name, size=6.8, color="#475569")
            lx += 14 + _est_text_width(name, 6.8) + 12

        plot_x = MARGIN_X + 38
        plot_y = box_bottom + 26
        plot_w = CONTENT_W - 52
        plot_h = height - 62

        totals = [sum(float(vals[i]) for _, _, vals in series) for i in range(len(labels))]
        max_val = max(max(totals, default=0.0), 1.0)
        y_ticks = 4
        for t in range(y_ticks + 1):
            frac = t / y_ticks
            ty = plot_y + frac * plot_h
            self._line(plot_x, ty, plot_x + plot_w, ty, stroke="#e2e8f0" if t > 0 else "#94a3b8", line_w=0.4 if t > 0 else 0.7)
            tick_lbl = f"{int(round(max_val * frac))}"
            self._text(MARGIN_X + 6, ty - 2.5, tick_lbl, size=6.6, color="#64748b")

        n = len(labels)
        slot_w = plot_w / max(n, 1)
        bar_w = min(24.0, slot_w * 0.68)
        for i, lbl in enumerate(labels):
            bx = plot_x + i * slot_w + (slot_w - bar_w) / 2
            cur_y = plot_y
            for _, color, vals in series:
                v = float(vals[i])
                if v <= 0:
                    continue
                bh = (v / max_val) * plot_h
                self._rect(bx, cur_y, bar_w, bh, fill=color, stroke="#ffffff", line_w=0.35)
                cur_y += bh
            short_lbl = lbl[-5:]
            lbl_x = bx + bar_w / 2 - _est_text_width(short_lbl, 6.2) / 2
            self._text(max(plot_x, lbl_x), plot_y - 10, short_lbl, size=6.2, color="#475569")

        self._y = box_bottom - 8

    def add_horizontal_bar_chart(
        self,
        title: str,
        items: Sequence[Tuple[str, float]],
        bar_color: str = "#10b981",
        height: float = 152.0,
    ) -> None:
        self._ensure_space(height + 12)
        box_top = self._y
        box_bottom = box_top - height
        self._rect(MARGIN_X, box_bottom, CONTENT_W, height, fill="#f8fafc", stroke="#e2e8f0", line_w=0.6)
        self._text(MARGIN_X + 10, box_top - 14, title, size=8.3, bold=True, color="#334155")

        if not items:
            self._text(MARGIN_X + 160, box_bottom + height / 2 - 4, "No threat categories triggered in selected period.", size=9.0, color="#64748b")
            self._y = box_bottom - 8
            return

        shown = list(items[:8])
        max_val = max(max((float(v) for _, v in shown), default=0.0), 1.0)
        label_col_w = 135.0
        plot_x = MARGIN_X + label_col_w
        plot_w = CONTENT_W - label_col_w - 46.0
        plot_top = box_top - 26.0
        plot_h = height - 38.0
        row_step = plot_h / max(len(shown), 1)
        bar_h = min(13.0, row_step * 0.65)

        self._line(plot_x, plot_top, plot_x, plot_top - plot_h, stroke="#94a3b8", line_w=0.7)
        for i, (label, value) in enumerate(shown):
            cy = plot_top - i * row_step - row_step / 2
            short = _sanitize_text(label)[:26]
            self._text(MARGIN_X + 10, cy - 2.6, short, size=7.2, color="#334155")
            bw = max(1.0, (float(value) / max_val) * plot_w) if float(value) > 0 else 0.0
            if bw > 0:
                self._rect(plot_x, cy - bar_h / 2, bw, bar_h, fill=bar_color)
            val_txt = f"{int(value)}" if float(value).is_integer() else f"{value:.1f}"
            self._text(plot_x + bw + 4, cy - 2.6, val_txt, size=7.0, bold=True, color="#0f172a")

        self._y = box_bottom - 8

    def build(self) -> bytes:
        total_pages = len(self._pages)
        # Stamp subtle footer on every page
        for idx, page_cmds in enumerate(self._pages, start=1):
            footer = f"LLM Guard Security Analytics  |  Redacted Report  |  Page {idx} of {total_pages}"
            fw = _est_text_width(footer, 7.2)
            fx = (PAGE_W - fw) / 2
            page_cmds.append(b"q\n0.392 0.455 0.545 rg\n")
            page_cmds.append(f"BT /F1 7.20 Tf 1 0 0 1 {fx:.2f} 24.00 Tm ".encode("ascii"))
            page_cmds.append(_pdf_str(footer))
            page_cmds.append(b" Tj ET\nQ\n")

        # Object numbering:
        # 1: Catalog, 2: Pages, 3: Helvetica (/F1), 4: Helvetica-Bold (/F2), 5: Info
        # For each page i: (6 + 2*i) = Page object, (7 + 2*i) = Content stream
        objects: List[bytes] = []
        page_obj_nums = [6 + 2 * i for i in range(total_pages)]

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
        objects.append(f"<< /Type /Pages /Kids [ {kids} ] /Count {total_pages} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        ts = datetime.now(timezone.utc).strftime("D:%Y%m%d%H%M%SZ")
        objects.append(
            b"<< /Title " + _pdf_str(self.title)
            + b" /Producer (LLM Guard PureVectorPDF) /CreationDate " + _pdf_str(ts) + b" >>"
        )

        for idx, page_cmds in enumerate(self._pages):
            page_num = 6 + 2 * idx
            content_num = page_num + 1
            compressed = zlib.compress(b"".join(page_cmds), level=6)
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0f} {PAGE_H:.0f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_num} 0 R >>"
            ).encode("ascii")
            stream_obj = (
                f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + compressed
                + b"\nendstream"
            )
            objects.append(page_dict)
            objects.append(stream_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = [0]
        for obj_id, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)
