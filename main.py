"""ThreatFusion entrypoint: collect, normalize, classify, deduplicate, render digest."""

from __future__ import annotations

import argparse
import logging
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from collectors.cisa_alerts import collect_cisa_alerts
from collectors.cisa_kev import collect_cisa_kev
from collectors.otx import collect_otx_pulses
from config import DEFAULT_MAX_ITEMS_PER_SOURCE, DEFAULT_TIMEZONE, load_settings
from models import CollectorResult
from processor.deduplicator import deduplicate_items
from processor.normalizer import normalize_records
from reporter.digest import build_digest_context
from reporter.renderer import render_digest

logger = logging.getLogger("threatfusion")



def _default_output_path(timezone: str) -> Path:
    now = datetime.now(ZoneInfo(timezone))
    return Path("reports") / f"threatfusion-digest-{now.date().isoformat()}.html"



def _collect_sources(
    *,
    max_items_per_source: int,
    timeout_seconds: int,
    otx_api_key: str | None,
) -> list[CollectorResult]:
    return [
        collect_cisa_kev(max_items=max_items_per_source, timeout_seconds=timeout_seconds),
        collect_otx_pulses(
            max_items=max_items_per_source,
            timeout_seconds=timeout_seconds,
            api_key=otx_api_key,
        ),
        collect_cisa_alerts(max_items=max_items_per_source, timeout_seconds=timeout_seconds),
    ]



def generate_digest(
    *,
    output_path: Path,
    max_items_per_source: int,
    strict: bool,
    timezone: str,
    otx_api_key_override: str | None,
) -> tuple[Path, dict]:
    settings = load_settings(otx_api_key_override=otx_api_key_override)
    now = datetime.now(ZoneInfo(timezone))

    collector_results = _collect_sources(
        max_items_per_source=max_items_per_source,
        timeout_seconds=settings.request_timeout_seconds,
        otx_api_key=settings.otx_api_key,
    )

    normalized_items = []
    source_counts: dict[str, int] = {"CISA_KEV": 0, "OTX": 0, "CISA_ALERTS": 0}

    for result in collector_results:
        for warning in result.warnings:
            logger.warning("%s", warning)

        if result.error:
            logger.error("Source %s failed: %s", result.source, result.error)
            if strict:
                raise RuntimeError(f"Strict mode enabled; source {result.source} failed: {result.error}")
            continue

        source_items = normalize_records(result.source, result.items)
        source_counts[result.source] += len(source_items)
        normalized_items.extend(source_items)

    deduplicated = deduplicate_items(normalized_items)

    context = build_digest_context(
        deduplicated_items=deduplicated,
        normalized_source_counts=source_counts,
        raw_ingested_total=sum(source_counts.values()),
        collector_results=collector_results,
        generated_at=now,
        max_items_per_source=max_items_per_source,
    )

    output = render_digest(context=context, output_path=output_path)
    return output, context



def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate a ThreatFusion OSINT digest.")
    parser.add_argument("--output-path", type=Path, default=None, help="Output HTML path")
    parser.add_argument(
        "--max-items-per-source",
        type=int,
        default=DEFAULT_MAX_ITEMS_PER_SOURCE,
        help="Maximum records to ingest from each source",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail the entire run if any source collection fails",
    )
    parser.add_argument(
        "--otx-api-key",
        default=None,
        help="Optional OTX API key override (falls back to OTX_API_KEY env var)",
    )
    parser.add_argument(
        "--timezone",
        default=DEFAULT_TIMEZONE,
        help="IANA timezone for report generation timestamp",
    )
    return parser



def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    try:
        ZoneInfo(args.timezone)
    except ZoneInfoNotFoundError:
        parser.error(f"Invalid timezone: {args.timezone}")

    output_path = args.output_path or _default_output_path(args.timezone)

    try:
        report_path, context = generate_digest(
            output_path=output_path,
            max_items_per_source=max(1, args.max_items_per_source),
            strict=args.strict,
            timezone=args.timezone,
            otx_api_key_override=args.otx_api_key,
        )
    except RuntimeError as exc:
        logger.error("%s", exc)
        return 1

    logger.info("Digest generated: %s", report_path)
    logger.info(
        "Summary: raw=%s dedup=%s finance=%s warnings=%s errors=%s",
        context["raw_ingested_total"],
        context["deduplicated_total"],
        context["finance_total"],
        len(context["warnings"]),
        len(context["errors"]),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
