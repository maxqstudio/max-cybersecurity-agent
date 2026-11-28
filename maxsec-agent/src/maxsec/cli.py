"""Command-line interface: `maxsec <command>` (or `python -m maxsec`)."""

from __future__ import annotations

import argparse
import copy
import json
import platform
import shutil
import sys
from pathlib import Path

from maxsec import __version__
from maxsec.agent import Agent
from maxsec.collectors import cloudflare, deps, fim, firebase_rules, host, secrets, workflows
from maxsec.commands import KNOWN_TOOLS
from maxsec.config import default_state_dir, load_config
from maxsec.models import CheckResult, CheckStatus, CollectorReport, Severity, max_severity
from maxsec.policy import PolicyViolation, current_platform
from maxsec.report import RENDERERS, summary

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_UNVERIFIED = 0, 1, 2, 3
SCANNERS = {
    "secrets": lambda a, p: secrets.scan_secrets(a.policy, p),
    "workflows": lambda a, p: workflows.scan_workflows(a.policy, p),
    "firebase": lambda a, p: firebase_rules.scan_firebase(a.policy, p),
    "deps": lambda a, p: deps.scan_deps(a.policy, p, a.runner),
}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="maxsec", description="MAX Security Agent (defensive, read-only).")
    p.add_argument("--version", action="version", version=f"maxsec {__version__}")
    p.add_argument("--config", help="JSON config file (scope, schedule, AI, alerts)")
    p.add_argument("--state-dir", help="state directory (default: per-OS user data dir or $MAXSEC_STATE_DIR)")
    p.add_argument("--quiet", action="store_true", help="no console alerts")
    sub = p.add_subparsers(dest="cmd", required=True)

    def out_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--format", choices=["text", *RENDERERS], default="text")
        sp.add_argument("--out", help="write report to file instead of stdout")
        sp.add_argument("--fail-on", choices=[s.value for s in Severity], help="exit 1 at/above this severity")
        sp.add_argument("--strict", action="store_true", help="exit 3 when any check is unverified/error")
        sp.add_argument("--no-store", action="store_true", help="do not record results in the state database")

    sub.add_parser("doctor", help="platform, tools and configuration check")
    out_opts(sub.add_parser("host-audit", help="audit this machine's security posture"))
    sc = sub.add_parser("scan", help="scan a directory you own/are authorized to audit")
    sc.add_argument("kind", choices=[*SCANNERS, "all"])
    sc.add_argument("path")
    out_opts(sc)

    fm = sub.add_parser("fim", help="file integrity monitoring")
    fsub = fm.add_subparsers(dest="fim_cmd", required=True)
    fb = fsub.add_parser("baseline")
    fb.add_argument("path")
    fb.add_argument("--baseline", required=True, help="baseline JSON file to write")
    fc = fsub.add_parser("check")
    fc.add_argument("path")
    fc.add_argument("--baseline", required=True)
    out_opts(fc)

    cf = sub.add_parser("cloudflare", help="read-only Cloudflare posture audit")
    cf.add_argument("--zone", action="append", default=[], help="zone ID (must be registered in scope)")
    cf.add_argument("--account", action="append", default=[], help="account ID for audit logs")
    cf.add_argument("--fixture", help="offline fixture JSON instead of the live API")
    cf.add_argument("--token-env", default=None, help="env var holding a scoped read-only API token")
    out_opts(cf)

    d = sub.add_parser("daemon", help="run the continuous monitoring scheduler")
    d.add_argument("--once", action="store_true", help="run one scheduler tick and exit")
    sub.add_parser("status", help="heartbeats, degraded state, coverage gaps, audit chain")
    fl = sub.add_parser("findings", help="list stored findings")
    fl.add_argument("--min-severity", default="info")
    fl.add_argument("--all", action="store_true", help="include resolved")
    fl.add_argument("--json", action="store_true")
    rp = sub.add_parser("report", help="render stored findings")
    rp.add_argument("--format", choices=list(RENDERERS), default="md")
    rp.add_argument("--out")
    st = sub.add_parser("stop", help="EMERGENCY STOP: halt scheduler and cancel queued jobs")
    st.add_argument("--reason", default="operator")
    sub.add_parser("resume", help="clear emergency stop")
    au = sub.add_parser("audit", help="tamper-evident audit trail")
    asub = au.add_subparsers(dest="audit_cmd", required=True)
    asub.add_parser("verify")
    at = asub.add_parser("tail")
    at.add_argument("-n", type=int, default=20)
    hi = sub.add_parser("history", help="local session history (desktop chat, CLI runs, scheduler)")
    hsub = hi.add_subparsers(dest="history_cmd", required=True)
    hl = hsub.add_parser("list", help="recent sessions with their summaries")
    hl.add_argument("-n", type=int, default=20)
    hs = hsub.add_parser("search", help="keyword search (SQLite FTS5)")
    hs.add_argument("query")
    hs.add_argument("-n", type=int, default=20)
    hw = hsub.add_parser("show", help="messages of one session")
    hw.add_argument("session")
    hc = hsub.add_parser("context", help="preview the bounded snippet block the local AI would receive")
    hc.add_argument("query")
    hsub.add_parser("stats")
    return p


def _config(args: argparse.Namespace, extra_paths: list[str] | None = None) -> dict:
    cfg = load_config(args.config)
    if extra_paths and not args.config:
        # Ad-hoc CLI use: the path the operator names explicitly becomes the (only) scope.
        cfg = copy.deepcopy(cfg)
        cfg["scope"]["paths"] = [str(Path(p).resolve()) for p in extra_paths]
    if args.quiet:
        cfg["alerts"]["console"] = False
    return cfg


def _agent(args: argparse.Namespace, cfg: dict) -> Agent:
    return Agent(cfg, args.state_dir or default_state_dir())


def _emit(args: argparse.Namespace, reports: list[CollectorReport], cfg: dict, agent: Agent) -> int:
    if not args.no_store:
        stats = agent.ingest(reports, triage=True)
        s = summary(reports)
        agent.record("cli", "task_result", f"{args.cmd}: {s['findings']} finding(s), {stats['new']} new",
                     {"task": args.cmd, "summary": s, "ingest": stats})
    fmt = args.format
    text = _text(reports) if fmt == "text" else RENDERERS[fmt](reports)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"report written: {args.out}", file=sys.stderr)
    else:
        _print(text)
    fail_on = Severity.parse(args.fail_on or cfg.get("fail_on", "high"))
    worst = max_severity([f for r in reports for f in r.findings])
    if worst is not None and worst.rank >= fail_on.rank:
        return EXIT_FINDINGS
    if args.strict and any(c.status in (CheckStatus.UNVERIFIED, CheckStatus.ERROR) for r in reports for c in r.checks):
        return EXIT_UNVERIFIED
    return EXIT_OK


def _print(text: str) -> None:
    try:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    except UnicodeEncodeError:  # legacy Windows consoles
        sys.stdout.write(text.encode("ascii", "replace").decode("ascii") + "\n")


def _text(reports: list[CollectorReport]) -> str:
    s = summary(reports)
    lines = []
    for r in reports:
        lines.append(f"== {r.collector} :: {r.target}")
        for c in r.checks:
            lines.append(f"  [{c.status.value.upper():10}] {c.check_id:32} {c.detail[:90]}")
            for f in c.findings:
                where = f" @ {f.location}{':' + str(f.line) if f.line else ''}" if f.location else ""
                lines.append(f"      - {f.severity.value.upper():8} {f.rule_id} {f.title}{where}")
    sev = ", ".join(f"{k}={v}" for k, v in s["by_severity"].items() if v)
    cov = ", ".join(f"{k}={v}" for k, v in s["coverage"].items() if v)
    lines.append(f"\nfindings: {s['findings']} ({sev or 'none'}) | checks: {cov}")
    if s["coverage"].get("unverified") or s["coverage"].get("error"):
        lines.append("note: unverified checks could not observe their target; missing data is not safety.")
    return "\n".join(lines)


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = _config(args)
    state = Path(args.state_dir or default_state_dir())
    tools = {t: bool(shutil.which(t)) for t in KNOWN_TOOLS}
    info = {
        "version": __version__, "platform": current_platform(), "os": platform.platform(),
        "python": sys.version.split()[0], "state_dir": str(state), "config": args.config,
        "scope_paths": cfg["scope"]["paths"], "ai_provider": cfg["ai"]["provider"],
        "ai_cloud_allowed": cfg["ai"]["allow_cloud"], "tools": tools,
        "notes": [
            "Live Cloudflare audit needs a read-only API token in $" + cfg["cloudflare"]["token_env"],
            "Firebase checks are static (rules/config files); no production access is performed.",
            "Missing optional tools reduce coverage; affected checks report UNVERIFIED.",
        ],
    }
    _print(json.dumps(info, indent=2))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _dispatch(args)
    except PolicyViolation as exc:
        print(f"policy violation: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _dispatch(args: argparse.Namespace) -> int:
    if args.cmd == "doctor":
        return cmd_doctor(args)

    if args.cmd == "host-audit":
        cfg = _config(args)
        with _agent(args, cfg) as agent:
            ctx = host.HostContext(agent.runner, state_dir=str(agent.state_dir))
            return _emit(args, [host.audit_host(ctx)], cfg, agent)

    if args.cmd == "scan":
        cfg = _config(args, [args.path])
        with _agent(args, cfg) as agent:
            kinds = list(SCANNERS) if args.kind == "all" else [args.kind]
            return _emit(args, [SCANNERS[k](agent, args.path) for k in kinds], cfg, agent)

    if args.cmd == "fim":
        cfg = _config(args, [args.path])
        with _agent(args, cfg) as agent:
            if args.fim_cmd == "baseline":
                b = fim.build_baseline(agent.policy, args.path)
                fim.save_baseline(b, args.baseline)
                print(f"baseline: {len(b['files'])} files -> {args.baseline}", file=sys.stderr)
                return EXIT_OK
            base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            return _emit(args, [fim.check_baseline(agent.policy, args.path, base)], cfg, agent)

    if args.cmd == "cloudflare":
        cfg = _config(args)
        if not args.config:
            cfg["scope"]["cloudflare_zones"] = list(args.zone)
            cfg["scope"]["cloudflare_accounts"] = list(args.account)
        with _agent(args, cfg) as agent:
            if args.fixture:
                transport = cloudflare.FixtureTransport.from_file(args.fixture)
            else:
                transport = cloudflare.ApiTransport(agent.policy, args.token_env or cfg["cloudflare"]["token_env"])
            reports = [cloudflare.audit_zone(agent.policy, transport, z) for z in args.zone]
            if args.account:
                from datetime import datetime, timedelta, timezone

                since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
                reports += [cloudflare.audit_account_logs(agent.policy, transport, a, since) for a in args.account]
            if not reports:
                print("nothing to audit: pass --zone and/or --account", file=sys.stderr)
                return EXIT_ERROR
            return _emit(args, reports, cfg, agent)

    if args.cmd == "daemon":
        cfg = _config(args)
        if not cfg["scope"]["paths"] and not args.config:
            print("note: no --config given; only host audit will run", file=sys.stderr)
        with _agent(args, cfg) as agent:
            if args.once:
                res = agent.tick()
                _print(json.dumps(res, indent=2))
                return EXIT_OK
            agent.run_forever()
            return EXIT_OK

    cfg = _config(args)
    with _agent(args, cfg) as agent:
        if args.cmd == "status":
            st = agent.status()
            _print(json.dumps(st, indent=2, default=str))
            return EXIT_ERROR if not st["audit_chain"]["ok"] else EXIT_OK
        if args.cmd == "findings":
            fs = agent.store.list_findings(args.min_severity, include_resolved=args.all)
            if args.json:
                _print(json.dumps([f.to_dict() for f in fs], indent=2))
            else:
                for f in fs:
                    _print(f"{f.severity.value.upper():8} {f.status:9} {f.rule_id:8} {f.title} [{f.target}]")
                _print(f"{len(fs)} finding(s)")
            return EXIT_OK
        if args.cmd == "report":
            reports = _reports_from_store(agent)
            text = RENDERERS[args.format](reports)
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            else:
                _print(text)
            return EXIT_OK
        if args.cmd == "stop":
            n = agent.emergency_stop(args.reason)
            print(f"EMERGENCY STOP active; cancelled {n} queued job(s). Run `maxsec resume` to clear.",
                  file=sys.stderr)
            return EXIT_OK
        if args.cmd == "resume":
            agent.resume()
            print("emergency stop cleared", file=sys.stderr)
            return EXIT_OK
        if args.cmd == "history":
            return _history(args, agent)
        if args.cmd == "audit":
            if args.audit_cmd == "verify":
                ok, bad, rows = agent.store.verify_audit_chain()
                _print(json.dumps({"ok": ok, "rows": rows, "first_bad_id": bad}))
                return EXIT_OK if ok else EXIT_ERROR
            for row in reversed(agent.store.audit_rows(args.n)):
                _print(f"{row['id']:6} {row['ts']} {row['actor']:8} {row['action']:16} {row['decision']:5} "
                       f"{row['target']}")
            return EXIT_OK
    return EXIT_ERROR


def _history(args: argparse.Namespace, agent: Agent) -> int:
    h = agent.history
    if h is None:
        print("history is disabled in the config (history.enabled=false)", file=sys.stderr)
        return EXIT_ERROR
    if args.history_cmd == "list":
        for s in h.sessions(args.n):
            _print(f"{s['id']:22} {s['updated_at']} {s['channel']:9} {s['message_count']:4} msg  {s['title']}")
            if s.get("summary"):
                _print(f"{'':22} {s['summary']}")
    elif args.history_cmd == "search":
        rows = h.search(args.query, args.n)
        for r in rows:
            _print(f"{r['ts']} {r['session_id']:22} {r['role']:8} {r['snippet']}")
        _print(f"{len(rows)} match(es)")
    elif args.history_cmd == "show":
        if h.session(args.session) is None:
            print("unknown session", file=sys.stderr)
            return EXIT_ERROR
        for m in h.messages(args.session):
            _print(f"{m['ts']} {m['role']:8} {m['kind']:12} {m['text']}")
    elif args.history_cmd == "context":
        _print(h.context_for(args.query) or "(no relevant history)")
    else:
        _print(json.dumps(h.stats(), indent=2))
    return EXIT_OK


def _reports_from_store(agent: Agent) -> list[CollectorReport]:
    by_key: dict[tuple[str, str], CollectorReport] = {}
    for c in agent.store.coverage():
        r = by_key.setdefault((c["source"], c["target"]), CollectorReport(c["source"], c["target"]))
        r.checks.append(CheckResult(c["check_id"], c["check_id"], CheckStatus(c["status"]), c["detail"] or ""))
    for f in agent.store.list_findings():
        r = by_key.setdefault((f.source, f.target), CollectorReport(f.source, f.target))
        bucket = next((c for c in r.checks if c.check_id == "stored"), None)
        if bucket is None:
            bucket = CheckResult("stored", "Stored findings", CheckStatus.FAIL)
            r.checks.append(bucket)
        bucket.findings.append(f)
    return [r.finish() for r in by_key.values()]


if __name__ == "__main__":
    raise SystemExit(main())
