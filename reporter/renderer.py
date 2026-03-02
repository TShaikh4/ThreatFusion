"""HTML renderer for ThreatFusion digest."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any



def _render_fallback_html(context: dict[str, Any]) -> str:
    def render_cards(items: list[dict[str, Any]]) -> str:
        if not items:
            return "<div class='empty'>No items in this section.</div>"
        cards = []
        for item in items:
            cards.append(
                "<article class='card'>"
                f"<h3>{escape(item.get('title', 'Untitled'))}</h3>"
                f"<p><strong>{escape(item.get('source', 'UNKNOWN'))}</strong> | "
                f"{escape(str(item.get('severity', 'low')).upper())} | "
                f"{escape(str(item.get('threat_category', 'other')).upper())}</p>"
                f"<p>{escape(item.get('description', ''))}</p>"
                f"<p><a href='{escape(item.get('source_url', '#'))}'>Source link</a></p>"
                "</article>"
            )
        return "<div class='card-grid'>" + "".join(cards) + "</div>"

    category_blocks: list[str] = []
    for category, items in context.get("categories", {}).items():
        category_blocks.append(
            "<details>"
            f"<summary>{escape(str(category).upper())} ({len(items)})</summary>"
            f"{render_cards(items)}"
            "</details>"
        )

    table_rows: list[str] = []
    for item in context.get("all_items", []):
        table_rows.append(
            "<tr>"
            f"<td>{escape(item.get('date_published', ''))}</td>"
            f"<td>{escape(item.get('title', ''))}</td>"
            f"<td>{escape(item.get('source', ''))}</td>"
            f"<td>{escape(str(item.get('severity', '')).upper())}</td>"
            f"<td>{escape(str(item.get('threat_category', '')).upper())}</td>"
            f"<td>{escape(', '.join(item.get('affected_sectors', [])))}</td>"
            f"<td><a href='{escape(item.get('source_url', '#'))}'>Open</a></td>"
            "</tr>"
        )
    table_html = (
        "<table><thead><tr><th>Date</th><th>Title</th><th>Source</th><th>Severity</th>"
        "<th>Category</th><th>Sectors</th><th>Link</th></tr></thead><tbody>"
        + "".join(table_rows)
        + "</tbody></table>"
        if table_rows
        else "<div class='empty'>No normalized items were available for tabular summary.</div>"
    )

    warnings_html = "".join(
        f"<div class='notice warn'>Warning: {escape(warning)}</div>" for warning in context.get("warnings", [])
    )
    errors_html = "".join(
        f"<div class='notice error'>Source Error: {escape(error)}</div>" for error in context.get("errors", [])
    )

    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>ThreatFusion</title><style>"
        "body{font-family:Segoe UI,Arial,sans-serif;background:#f3f6f9;color:#1f2937;padding:24px;}"
        "section{background:#fff;border:1px solid #dbe3ea;border-radius:12px;padding:14px;margin-bottom:14px;}"
        ".metric-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;}"
        ".metric{border:1px solid #dbe3ea;border-radius:8px;padding:8px;background:#fbfdff;}"
        ".card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;}"
        ".card{border:1px solid #dbe3ea;border-radius:8px;padding:10px;}"
        ".notice{padding:8px;border-radius:8px;margin-top:8px;}"
        ".warn{background:#fff7ed;border:1px solid #fed7aa;}.error{background:#fef2f2;border:1px solid #fecaca;}"
        ".empty{border:1px dashed #dbe3ea;border-radius:8px;padding:10px;color:#6b7280;}"
        "table{width:100%;border-collapse:collapse;}th,td{padding:8px;border-bottom:1px solid #dbe3ea;text-align:left;}"
        "</style></head><body>"
        "<section><h1>ThreatFusion Daily Digest</h1>"
        f"<p>Generated at {escape(str(context.get('generated_at', '')))}</p></section>"
        "<section><h2>Digest Header</h2><div class='metric-grid'>"
        f"<div class='metric'><strong>Raw Ingested</strong><div>{context.get('raw_ingested_total', 0)}</div></div>"
        f"<div class='metric'><strong>After Dedup</strong><div>{context.get('deduplicated_total', 0)}</div></div>"
        f"<div class='metric'><strong>Finance Relevant</strong><div>{context.get('finance_total', 0)}</div></div>"
        f"<div class='metric'><strong>CISA KEV</strong><div>{context.get('source_breakdown', {}).get('CISA_KEV', 0)}</div></div>"
        f"<div class='metric'><strong>OTX</strong><div>{context.get('source_breakdown', {}).get('OTX', 0)}</div></div>"
        f"<div class='metric'><strong>CISA Alerts</strong><div>{context.get('source_breakdown', {}).get('CISA_ALERTS', 0)}</div></div>"
        "</div>"
        f"{warnings_html}{errors_html}</section>"
        "<section><h2>Critical &amp; High Priority Items</h2>"
        f"{render_cards(context.get('priority_items', []))}</section>"
        "<section><h2>Finance Sector Highlights</h2>"
        f"{render_cards(context.get('finance_items', []))}</section>"
        "<section><h2>By Category Breakdown</h2>"
        f"{''.join(category_blocks)}</section>"
        "<section><h2>Raw Feed Summary</h2>"
        f"{table_html}</section>"
        "</body></html>"
    )



def render_digest(
    *,
    context: dict[str, Any],
    output_path: Path,
    template_dir: Path | None = None,
    template_name: str = "digest.html",
) -> Path:
    rendered: str

    try:
        from jinja2 import Environment, FileSystemLoader, select_autoescape

        if template_dir is None:
            template_dir = Path(__file__).resolve().parents[1] / "templates"

        environment = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )
        template = environment.get_template(template_name)
        rendered = template.render(**context)
    except ModuleNotFoundError:
        rendered = _render_fallback_html(context)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8")
    return output_path
