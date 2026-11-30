"""BÖRÜ command-line interface.

Built on argparse (standard library) to avoid an extra dependency.
Subcommands are added phase by phase; ``version`` and ``info`` exist now.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from boru import __version__
from boru.core.config import get_settings
from boru.core.exceptions import BoruError, ConfigurationError
from boru.core.logging import configure_logging, get_logger

BANNER = "BÖRÜ — Security Event Analytics & Detection Platform · Observe. Detect. Protect."


def _cmd_version(_: argparse.Namespace) -> int:
    print(f"boru {__version__}")
    return 0


def _cmd_info(_: argparse.Namespace) -> int:
    s = get_settings()
    print(BANNER)
    print(f"  version      : {__version__}")
    print(f"  environment  : {s.environment}")
    print(f"  data_dir     : {s.data_dir}")
    print(f"  rules_file   : {s.rules_file}")
    print(f"  database_url : {s.database_url}")
    return 0


def _cmd_generate_samples(args: argparse.Namespace) -> int:
    from boru.demo.synthetic import generate_dataset, write_dataset

    out_dir = Path(args.out) if args.out else get_settings().samples_dir
    dataset = generate_dataset(seed=args.seed)
    for name, path in write_dataset(dataset, out_dir).items():
        print(f"  {name:<13} -> {path}")
    print(
        f"Synthetic dataset (seed={args.seed}): {len(dataset.auth)} auth, "
        f"{len(dataset.firewall)} firewall, {len(dataset.web)} web events; "
        f"{len(dataset.scenarios)} scenarios."
    )
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    from boru.ingestion import get_source, ingest_file

    result = ingest_file(args.path, get_source(args.source))
    print(f"Source   : {result.source} ({result.source_file})")
    print(
        f"Records  : {result.accepted} accepted, {result.rejected} rejected, "
        f"{result.skipped_blank} blank {result.location_unit}s skipped"
    )
    if result.timezone_assumed_count:
        print(f"Timezone : {result.timezone_assumed_count} records had no offset; UTC assumed")
    if result.issues:
        counts = ", ".join(f"{k}={v}" for k, v in sorted(result.issue_counts().items()))
        print(f"Issues   : {counts}")
        for issue in result.issues[: args.show_issues]:
            print(f"  {result.location_unit} {issue.location} [{issue.kind}] {issue.message}")
        if result.rejected > args.show_issues:
            print(f"  … {result.rejected - args.show_issues} more")
    return 0


def _parse_input(spec: str) -> tuple[Path, object]:
    from boru.ingestion import get_source

    path, sep, source = spec.rpartition(":")
    if not sep or not path:
        raise ConfigurationError(f"expected PATH:SOURCE, got {spec!r}")
    return Path(path), get_source(source)


def _cmd_process(args: argparse.Namespace) -> int:
    from boru.core.pipeline import process_files, sample_inputs

    inputs = [_parse_input(s) for s in args.inputs] or sample_inputs(get_settings().samples_dir)
    result = process_files(inputs)

    print(f"{'file':<22}{'source':<10}{'events':>8}{'rejected':>10}  status")
    for report in result.files:
        status = f"FAILED: {report.error}" if report.error else "ok"
        print(
            f"{report.path.name:<22}{report.source:<10}{report.events:>8}{report.rejected:>10}  "
            f"{status}"
        )
    print(f"\nTotal normalized events: {len(result.events)}")
    for event_type, count in result.event_type_counts().items():
        print(f"  {event_type:<30}{count:>6}")

    if args.export:
        out = Path(args.export)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8", newline="\n") as fh:
            for event in result.events:
                fh.write(event.model_dump_json() + "\n")
        print(f"\nExported {len(result.events)} events -> {out}")
    return 1 if result.failed_files else 0


def _cmd_detect(args: argparse.Namespace) -> int:
    from boru.core.pipeline import process_files, sample_inputs
    from boru.detection import DetectionEngine

    inputs = [_parse_input(s) for s in args.inputs] or sample_inputs(get_settings().samples_dir)
    engine = DetectionEngine.from_file(args.rules)
    processed = process_files(inputs)
    result = engine.run(processed.events)

    print(f"Analysed {len(processed.events)} events with {len(engine.rules)} rules.\n")
    for alert in result.alerts:
        print(
            f"[{alert.severity.upper():<8}] {alert.detected_at:%Y-%m-%d %H:%M} "
            f"{alert.rule_id:<16} {alert.entity_type}={alert.entity_value}"
        )
        if args.verbose:
            print(f"    {alert.reason}")
            print(f"    events: {len(alert.event_ids)}  mitre: {', '.join(alert.mitre_attack)}")
    print(f"\n{len(result.alerts)} alert(s).")
    for run in result.errors:
        print(f"RULE ERROR {run.rule_id}: {run.error}")

    if args.export:
        out = Path(args.export)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8", newline="\n") as fh:
            for alert in result.alerts:
                fh.write(alert.model_dump_json() + "\n")
        print(f"Exported alerts -> {out}")
    return 1 if result.errors or processed.failed_files else 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    from boru.core.analysis import analyze_files
    from boru.core.pipeline import sample_inputs

    inputs = [_parse_input(s) for s in args.inputs] or sample_inputs(get_settings().samples_dir)
    result = analyze_files(inputs, args.rules)
    print(
        f"{len(result.pipeline.events)} events -> {len(result.alerts)} alerts -> "
        f"{len(result.incidents)} incidents\n"
    )
    for inc in result.incidents:
        risk = result.risk[inc.incident_id]
        print(
            f"risk {risk.score:5.1f} [{risk.priority.upper():<8}] "
            f"{inc.first_seen:%Y-%m-%d %H:%M}  {inc.title}"
        )
        if args.verbose:
            print(f"    {inc.summary}")
            print(f"    {risk.summary}")
            for f in risk.factors:
                print(f"      {f.name:<20} {f.points:5.1f} / {f.weight:<4g} {f.explanation}")
            for link in inc.links:
                print(f"    link: {link.explanation}")
            for entry in inc.timeline:
                print(f"    {entry.timestamp:%H:%M:%S} {entry.summary}")
            print()
    for run in result.rule_errors:
        print(f"RULE ERROR {run.rule_id}: {run.error}")

    if args.export:
        import json

        out = Path(args.export)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "incidents": [i.model_dump(mode="json") for i in result.incidents],
            "risk": {k: v.model_dump(mode="json") for k, v in result.risk.items()},
            "alerts": [a.model_dump(mode="json") for a in result.alerts],
        }
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Exported -> {out}")
    return 1 if result.rule_errors or result.pipeline.failed_files else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="boru", description=BANNER)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version", help="Show version.").set_defaults(func=_cmd_version)
    sub.add_parser("info", help="Show resolved configuration.").set_defaults(func=_cmd_info)

    gen = sub.add_parser("generate-samples", help="Generate the synthetic demo dataset.")
    gen.add_argument("--seed", type=int, default=42)
    gen.add_argument("--out", help="Output directory (default: data/samples).")
    gen.set_defaults(func=_cmd_generate_samples)

    ing = sub.add_parser("ingest", help="Validate and ingest a log file, report issues.")
    ing.add_argument("path")
    ing.add_argument("--source", required=True, help="Source name: auth, firewall, web.")
    ing.add_argument("--show-issues", type=int, default=10, metavar="N")
    ing.set_defaults(func=_cmd_ingest)

    proc = sub.add_parser("process", help="Ingest + normalize files (default: sample data).")
    proc.add_argument("inputs", nargs="*", metavar="PATH:SOURCE")
    proc.add_argument("--export", metavar="FILE", help="Write normalized events as JSONL.")
    proc.set_defaults(func=_cmd_process)

    det = sub.add_parser("detect", help="Run detection rules (default: sample data).")
    det.add_argument("inputs", nargs="*", metavar="PATH:SOURCE")
    det.add_argument("--rules", help="Rules YAML (default: config/rules.yaml).")
    det.add_argument("--export", metavar="FILE", help="Write alerts as JSONL.")
    det.add_argument("-v", "--verbose", action="store_true", help="Show reasons.")
    det.set_defaults(func=_cmd_detect)

    ana = sub.add_parser("analyze", help="Detect + correlate into incidents (default: samples).")
    ana.add_argument("inputs", nargs="*", metavar="PATH:SOURCE")
    ana.add_argument("--rules", help="Rules YAML (default: config/rules.yaml).")
    ana.add_argument("--export", metavar="FILE", help="Write incidents + alerts as JSON.")
    ana.add_argument("-v", "--verbose", action="store_true", help="Show links and timelines.")
    ana.set_defaults(func=_cmd_analyze)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Windows consoles may default to a legacy code page; force UTF-8 so "BÖRÜ" renders.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except BoruError as exc:
        get_logger(__name__).error("%s: %s", type(exc).__name__, exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
