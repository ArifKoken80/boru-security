"""BÖRÜ command-line interface.

Built on argparse (standard library) to avoid an extra dependency.
Subcommands are added phase by phase; ``version`` and ``info`` exist now.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from boru import __version__
from boru.core.config import get_settings
from boru.core.exceptions import BoruError, ConfigurationError
from boru.core.logging import configure_logging, get_logger
from boru.sigma import SigmaRuleError

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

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
    print(f"  database_url : {s.database_url_safe}")
    return 0


def _cmd_generate_samples(args: argparse.Namespace) -> int:
    from boru.demo.synthetic import generate_dataset, write_dataset

    out_dir = Path(args.out) if args.out else get_settings().samples_dir
    dataset = generate_dataset(seed=args.seed)
    for name, path in write_dataset(dataset, out_dir).items():
        print(f"  {name:<13} -> {path}")
    print(
        f"Synthetic dataset (seed={args.seed}): {len(dataset.auth)} auth, "
        f"{len(dataset.firewall)} firewall, {len(dataset.web)} web, "
        f"{len(dataset.windows)} windows, {len(dataset.syslog)} syslog events; "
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


@contextmanager
def _db_session() -> Iterator[Session]:
    """One transactional session on a fresh engine that is always disposed afterwards."""
    from boru.storage import migrate
    from boru.storage.db import create_db_engine, make_session_factory, session_scope

    migrate.ensure_current()
    engine = create_db_engine()
    try:
        with session_scope(make_session_factory(engine)) as session:
            yield session
    finally:
        engine.dispose()


def _cmd_db(args: argparse.Namespace) -> int:
    from boru.storage import migrate

    if args.db_command == "upgrade":
        migrate.upgrade()
        print(f"Database at revision {migrate.current_revision()} (head {migrate.head_revision()})")
    else:
        current, head = migrate.current_revision(), migrate.head_revision()
        state = "up to date" if current == head else "upgrade needed: run `boru db upgrade`"
        print(f"current: {current}  head: {head}  ({state})")
    return 0


def _cmd_load(args: argparse.Namespace) -> int:
    from boru.core.analysis import analyze_files
    from boru.core.pipeline import sample_inputs
    from boru.storage import migrate
    from boru.storage.repository import save_analysis

    migrate.upgrade()
    inputs = [_parse_input(s) for s in args.inputs] or sample_inputs(get_settings().samples_dir)
    result = analyze_files(inputs, args.rules)
    with _db_session() as session:
        s = save_analysis(session, result)
    print(
        f"Loaded into {get_settings().database_url_safe}\n"
        f"  events    : {s.new_events} new, {s.existing_events} already stored\n"
        f"  alerts    : {s.new_alerts} new\n"
        f"  incidents : {s.new_incidents} new, {s.updated_incidents} updated"
    )
    return 1 if result.rule_errors or result.pipeline.failed_files else 0


def _cmd_incident(args: argparse.Namespace) -> int:
    from boru.investigation import InvestigationService
    from boru.storage.queries import get_incident_detail, list_incidents, resolve_incident_id

    with _db_session() as session:
        if args.incident_command == "list":
            rows = list_incidents(session, status=args.status)
            print(f"{'id':<14}{'risk':>6}  {'priority':<9}{'status':<16}{'alerts':>6}  title")
            for r in rows:
                print(
                    f"{r.incident_id[:12]:<14}{r.risk_score:>6.1f}  {r.risk_priority:<9}"
                    f"{r.status:<16}{r.alert_count:>6}  {r.title}"
                )
            print(f"\n{len(rows)} incident(s).")
            return 0

        incident_id = resolve_incident_id(session, args.incident_id)
        service = InvestigationService(session)

        if args.incident_command == "status":
            view = service.change_status(
                incident_id, args.new_status, actor=args.actor, comment=args.comment
            )
            print(f"{incident_id[:12]} -> {view.status}")
        elif args.incident_command == "note":
            service.add_note(incident_id, author=args.author, body=args.text)
            print(f"Note added to {incident_id[:12]}")
        elif args.incident_command == "assign":
            view = service.assign(incident_id, args.assignee, actor=args.actor)
            print(f"{incident_id[:12]} assigned to {view.assignee or 'nobody'}")

        detail = get_incident_detail(session, incident_id)
        view = service.get(incident_id)
        if args.incident_command == "show":
            inc, risk = detail.incident, detail.risk
            print(f"{inc.title}\n{inc.incident_id}")
            print(
                f"risk {risk.score} ({risk.priority})  severity {inc.severity}  "
                f"status {view.status}  assignee {view.assignee or '-'}"
            )
            print(f"{inc.first_seen:%Y-%m-%d %H:%M:%S} .. {inc.last_seen:%Y-%m-%d %H:%M:%S} UTC")
            print(f"\n{inc.summary}\n{risk.summary}\n\nAlerts:")
            for a in detail.alerts:
                print(f"  [{a.severity}] {a.rule_id} {a.reason}")
            print(f"\nEvents ({len(detail.events)}):")
            for e in detail.events[: args.events]:
                print(f"  {e.timestamp:%m-%d %H:%M:%S} {e.event_type:<28} {e.description}")
            if len(detail.events) > args.events:
                print(f"  … {len(detail.events) - args.events} more (use --events N)")
            print("\nHistory:")
            for h in view.history:
                change = f"{h.old_value or ''} -> {h.new_value}" if h.new_value else ""
                print(
                    f"  {h.changed_at:%Y-%m-%d %H:%M} {h.actor:<12} {h.action:<15} "
                    f"{change} {h.comment or ''}"
                )
            print(f"\nAllowed next status: {', '.join(view.allowed_transitions)}")
    return 0


def _read_new_password(args: argparse.Namespace) -> str:
    """Never take a password as an argument: it would end up in shell history."""
    import getpass

    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Repeat password: "):
        raise ConfigurationError("passwords do not match")
    return first


def _cmd_user(args: argparse.Namespace) -> int:
    from boru.auth import UserService

    with _db_session() as session:
        users = UserService(session)
        if args.user_command == "add":
            user = users.create(args.username, _read_new_password(args), args.role)
            print(f"Created {user.username} ({user.role})")
        elif args.user_command == "list":
            rows = users.list()
            print(f"{'username':<24}{'role':<10}{'active':<8}{'last login (UTC)':<20}")
            for r in rows:
                last = f"{r.last_login_at:%Y-%m-%d %H:%M}" if r.last_login_at else "-"
                active = "yes" if r.is_active else "no"
                print(f"{r.username:<24}{r.role:<10}{active:<8}{last:<20}")
            print(f"\n{len(rows)} user(s).")
        elif args.user_command == "passwd":
            users.set_password(args.username, _read_new_password(args))
            print(f"Password changed for {args.username}; lockout cleared.")
        elif args.user_command in ("disable", "enable"):
            users.set_active(args.username, args.user_command == "enable")
            print(f"{args.username} {args.user_command}d.")
        elif args.user_command == "role":
            users.set_role(args.username, args.role)
            print(f"{args.username} is now {args.role}.")
    return 0


def _cmd_sigma(args: argparse.Namespace) -> int:
    from boru.detection.engine import load_config_file, load_sigma

    if args.sigma_command == "list":
        loaded = load_sigma(load_config_file(args.rules).get("sigma"))
        if loaded is None:
            print("Sigma is disabled in the configuration.")
            return 0
        print(f"{'rule id':<16}{'level':<10}{'type':<18}{'sources':<10}title")
        for r in loaded.rules:
            kind = getattr(r, "corr_type", "detection")
            sources = ",".join(sorted(r.source_filter.sources))
            print(f"{r.rule_id:<16}{r.default_severity.value:<10}{kind:<18}{sources:<10}{r.name}")
        if loaded.reference_only:
            print("\nBuilding blocks (used by correlations, no alerts of their own):")
            for r in loaded.reference_only:
                print(f"  {r.rule_id:<16}{r.reference_name or r.sigma_id:<34}{r.name}")
        print(
            f"\n{len(loaded.rules)} alerting, {len(loaded.reference_only)} building block(s), "
            f"{len(loaded.skipped)} skipped."
        )
        for file, reason in loaded.skipped:
            print(f"  skipped {Path(file).name}: {reason}")
        return 0

    # test: run one rule file against the sample data (or given inputs)
    from boru.core.pipeline import process_files, sample_inputs
    from boru.sigma import SigmaRuleError, load_rules
    from boru.sigma.rule import read_document, rule_from_document

    path = Path(args.file)
    doc = read_document(path)
    if "correlation" in doc:
        # A correlation needs the rules it references: load its whole folder.
        loaded = load_rules([path.parent])
        candidates = [r for r in loaded.rules if Path(r.path).resolve() == path.resolve()]
        if not candidates:
            reason = next(
                (why for f, why in loaded.skipped if Path(f).resolve() == path.resolve()),
                "not loaded",
            )
            raise SigmaRuleError(reason)
        rule = candidates[0]
    else:
        rule = rule_from_document(doc, path)
    inputs = [_parse_input(s) for s in args.inputs] or sample_inputs(get_settings().samples_dir)
    events = process_files(inputs).events
    alerts = rule.evaluate(events)
    print(f"{rule.rule_id}  {rule.name}  [{rule.default_severity.value}]")
    print(
        f"condition: {rule.condition_text}   "
        f"sources: {', '.join(sorted(rule.source_filter.sources))}"
    )
    print(f"{len(events)} events scanned -> {len(alerts)} alert(s)\n")
    for a in alerts:
        print(f"  {a.detected_at:%Y-%m-%d %H:%M}  {a.entity_type}={a.entity_value}  {a.reason}")
    return 0


def _launch_dashboard(port: int, address: str = "localhost") -> int:
    import subprocess

    from boru.core.config import PROJECT_ROOT

    try:
        import streamlit  # noqa: F401
    except ImportError:
        raise ConfigurationError(
            "dashboard dependencies are not installed: run `uv sync --all-extras`"
        ) from None
    app = Path(__file__).parent / "dashboard" / "app.py"
    print(f"Starting BÖRÜ Insight on http://{address}:{port}  (Ctrl+C to stop)")
    # cwd=PROJECT_ROOT so Streamlit picks up .streamlit/config.toml (theme).
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app),
        "--server.port",
        str(port),
        "--server.address",
        address,
    ]
    try:
        return subprocess.call(cmd, cwd=PROJECT_ROOT)
    except KeyboardInterrupt:
        return 0


def _cmd_dashboard(args: argparse.Namespace) -> int:
    return _launch_dashboard(args.port, args.address)


def _cmd_demo(args: argparse.Namespace) -> int:
    print("BÖRÜ demo: loading the synthetic sample week (no real data involved)…")
    status = _cmd_load(argparse.Namespace(inputs=[], rules=None))
    if status != 0 or args.no_dashboard:
        return status
    return _launch_dashboard(args.port, args.address)


def _cmd_report(args: argparse.Namespace) -> int:
    from boru.reporting import generate_report, get_report, list_reports
    from boru.storage.queries import resolve_incident_id

    with _db_session() as session:
        if args.report_command == "list":
            for r in list_reports(session):
                print(
                    f"{r.id:>4}  {r.created_at:%Y-%m-%d %H:%M}  {r.kind:<9}{r.format:<5}"
                    f"{r.created_by:<12} {r.title}"
                )
            return 0
        if args.report_command == "get":
            report = get_report(session, args.report_id)
        else:
            incident_id = (
                resolve_incident_id(session, args.incident_id)
                if args.report_command == "incident"
                else None
            )
            report = generate_report(
                session,
                args.report_command,
                args.format,
                created_by=args.author,
                incident_id=incident_id,
            )

    default_dir = get_settings().data_dir.parent / "reports"
    out = Path(args.out) if args.out else default_dir / report.filename
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report.content, encoding="utf-8", newline="\n")
    print(f"Report #{report.id} ({report.kind}, {report.format}) -> {out}")
    return 0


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

    db = sub.add_parser("db", help="Database migrations.")
    db_sub = db.add_subparsers(dest="db_command", required=True)
    db_sub.add_parser("upgrade", help="Apply all migrations.")
    db_sub.add_parser("current", help="Show current and head revision.")
    db.set_defaults(func=_cmd_db)

    load = sub.add_parser("load", help="Analyze and store results (default: samples).")
    load.add_argument("inputs", nargs="*", metavar="PATH:SOURCE")
    load.add_argument("--rules", help="Rules YAML (default: config/rules.yaml).")
    load.set_defaults(func=_cmd_load)

    inc = sub.add_parser("incident", help="List, inspect and investigate stored incidents.")
    inc_sub = inc.add_subparsers(dest="incident_command", required=True)
    lst = inc_sub.add_parser("list", help="List incidents by risk.")
    lst.add_argument("--status", choices=["new", "investigating", "resolved", "false_positive"])
    show = inc_sub.add_parser("show", help="Show incident details, events and history.")
    show.add_argument("incident_id", help="Incident ID or unique prefix.")
    show.add_argument("--events", type=int, default=15, help="Events to display.")
    st = inc_sub.add_parser("status", help="Change investigation status.")
    st.add_argument("incident_id")
    st.add_argument("new_status", choices=["new", "investigating", "resolved", "false_positive"])
    st.add_argument("--comment", help="Required when closing (resolved / false_positive).")
    st.add_argument("--actor", default="analyst")
    note = inc_sub.add_parser("note", help="Add an investigation note.")
    note.add_argument("incident_id")
    note.add_argument("text")
    note.add_argument("--author", default="analyst")
    asg = inc_sub.add_parser("assign", help="Assign (or unassign with no name).")
    asg.add_argument("incident_id")
    asg.add_argument("assignee", nargs="?")
    asg.add_argument("--actor", default="analyst")
    inc.set_defaults(func=_cmd_incident)

    rep = sub.add_parser("report", help="Generate, list and export reports.")
    rep_sub = rep.add_subparsers(dest="report_command", required=True)
    for name, help_text in (
        ("incident", "Report for one incident."),
        ("summary", "Detection summary for the whole dataset."),
    ):
        r = rep_sub.add_parser(name, help=help_text)
        if name == "incident":
            r.add_argument("incident_id", help="Incident ID or unique prefix.")
        r.add_argument("--format", choices=["md", "html", "json"], default="md")
        r.add_argument("--author", default="analyst")
        r.add_argument("--out", help="Output file (default: reports/<generated name>).")
    rep_sub.add_parser("list", help="List stored reports.")
    get = rep_sub.add_parser("get", help="Export a stored report again.")
    get.add_argument("report_id", type=int)
    get.add_argument("--out")
    rep.set_defaults(func=_cmd_report)

    sig = sub.add_parser("sigma", help="Inspect and test Sigma rules.")
    sig_sub = sig.add_subparsers(dest="sigma_command", required=True)
    sig_list = sig_sub.add_parser("list", help="Loaded rules, and skipped rules with reasons.")
    sig_list.add_argument("--rules", help="Rules YAML (default: config/rules.yaml).")
    sig_test = sig_sub.add_parser("test", help="Run one Sigma rule file against events.")
    sig_test.add_argument("file", help="Sigma rule (.yml).")
    sig_test.add_argument("inputs", nargs="*", metavar="PATH:SOURCE")
    sig.set_defaults(func=_cmd_sigma)

    usr = sub.add_parser("user", help="Manage dashboard accounts.")
    usr_sub = usr.add_subparsers(dest="user_command", required=True)
    add = usr_sub.add_parser("add", help="Create an account (password is prompted).")
    add.add_argument("username")
    add.add_argument("--role", choices=["viewer", "analyst"], default="analyst")
    add.add_argument("--password-stdin", action="store_true", help="Read the password from stdin.")
    usr_sub.add_parser("list", help="List accounts.")
    pw = usr_sub.add_parser("passwd", help="Set a new password (also clears a lockout).")
    pw.add_argument("username")
    pw.add_argument("--password-stdin", action="store_true", help="Read the password from stdin.")
    for name in ("disable", "enable"):
        usr_sub.add_parser(name, help=f"{name.capitalize()} an account.").add_argument("username")
    rl = usr_sub.add_parser("role", help="Change an account's role.")
    rl.add_argument("username")
    rl.add_argument("role", choices=["viewer", "analyst"])
    usr.set_defaults(func=_cmd_user)

    dash = sub.add_parser("dashboard", help="Start the BÖRÜ Insight dashboard.")
    dash.add_argument("--port", type=int, default=8501)
    dash.add_argument(
        "--address",
        default="localhost",
        help="Interface to listen on (default: localhost; use 0.0.0.0 in containers).",
    )
    dash.set_defaults(func=_cmd_dashboard)

    demo = sub.add_parser("demo", help="Load the sample week and open the dashboard.")
    demo.add_argument("--port", type=int, default=8501)
    demo.add_argument(
        "--address",
        default="localhost",
        help="Interface to listen on (default: localhost; use 0.0.0.0 in containers).",
    )
    demo.add_argument("--no-dashboard", action="store_true", help="Only load the data.")
    demo.set_defaults(func=_cmd_demo)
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
    except (BoruError, SigmaRuleError) as exc:
        get_logger(__name__).error("%s: %s", type(exc).__name__, exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
