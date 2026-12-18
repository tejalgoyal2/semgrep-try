#!/usr/bin/env python3
"""One gate for every scanner.

Reads the SARIF that Semgrep, gitleaks and Grype write, gives each finding a
fingerprint that survives line shifts, then sorts every finding into one state:

  baselined  - it was there when the repo was onboarded (baseline file)
  accepted   - a valid, unexpired risk-acceptance or false-positive entry covers it
  new        - neither; this is what the gate judges

Mode `audit` reports and always passes (rollout stage 1, non-blocking).
Mode `enforce` fails when a new finding is at or above --fail-on (stage 2, blocking).

It also writes sanitized SARIF (gitleaks puts commit author names and emails
in partialFingerprints; those never leave the agent), a Markdown summary for
the pipeline UI, and a normalized findings.json for metrics.

Standard library only, Python 3.11+ (tomllib), so it runs unchanged on a
Microsoft-hosted agent, a self-hosted Mac agent and a GitHub runner.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

LEVELS = {"none": 0, "note": 1, "warning": 2, "error": 3}
MAX_DAYS = {"accepted-risk": 90, "false-positive": 365}
TOOL_KEYS = {"semgrep": "sast", "gitleaks": "secrets", "grype": "sca"}
SCRUB_KEYS = {"email", "author", "commitMessage", "date"}


# ---------------------------------------------------------------- normalize
def tool_key(run: dict) -> str:
    name = run.get("tool", {}).get("driver", {}).get("name", "").lower()
    for k, v in TOOL_KEYS.items():
        if k in name:
            return v
    return name or "unknown"


def clean_path(uri: str) -> str:
    uri = re.sub(r"^file://", "", uri or "")
    return uri.lstrip("/").removeprefix("./")


def severity(kind: str, level: str, rule: dict) -> str:
    """critical/high/medium/low for reporting; the gate itself uses SARIF level."""
    score = rule.get("properties", {}).get("security-severity")
    if score is not None:
        s = float(score)
        return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
    if kind == "secrets":
        return "high"
    return {"error": "high", "warning": "medium", "note": "low"}.get(level, "low")


def normalize(sarif_paths: list[Path]) -> tuple[list[dict], list[tuple[Path, dict]]]:
    findings, docs = [], []
    for p in sarif_paths:
        doc = json.loads(p.read_text())
        docs.append((p, doc))
        for run in doc.get("runs", []):
            kind = tool_key(run)
            rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for res in run.get("results", []):
                rid = res.get("ruleId", "?")
                rule = rules.get(rid, {})
                level = res.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
                if kind == "secrets":
                    level = "error"  # a live secret is never a style issue
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                path = clean_path(loc.get("artifactLocation", {}).get("uri", ""))
                region = loc.get("region", {})
                line = region.get("startLine", 0)
                # Fingerprint key: what identifies "the same finding" for each tool.
                if kind == "secrets":
                    commit = (res.get("partialFingerprints") or {}).get("commitSha", "")
                    key = f"{commit}:{line}"  # commits are immutable, so this is stable
                elif kind == "sca":
                    key = ",".join(rule.get("properties", {}).get("purls", [])) or res.get("message", {}).get("text", "")
                else:
                    key = re.sub(r"\s+", " ", region.get("snippet", {}).get("text", "")).strip() or str(line)
                short_rule = rid.split(".")[-1] if kind == "sast" else rid
                findings.append({
                    "tool": kind,
                    "rule": short_rule,
                    "rule_full": rid,
                    "path": path,
                    "line": line,
                    "level": level,
                    "severity": severity(kind, level, rule),
                    "message": (res.get("message", {}).get("text", "") or "")[:300],
                    # short_rule, not rid: Semgrep prefixes custom rule ids with
                    # the rules directory's path, which differs per agent.
                    "_base": hashlib.sha256(f"{kind}|{short_rule}|{path}|{key}".encode()).hexdigest()[:16],
                    "_res": res,
                })
    # Identical snippets in one file get an occurrence index, in line order.
    seen: dict[str, int] = {}
    for f in sorted(findings, key=lambda f: (f["_base"], f["line"])):
        n = seen.get(f["_base"], 0)
        seen[f["_base"]] = n + 1
        f["fingerprint"] = f["_base"] if n == 0 else f"{f['_base']}-{n}"
    return findings, docs


# ---------------------------------------------------------------- policy
def load_acceptances(path: Path | None, today: dt.date) -> tuple[list[dict], list[str], list[dict]]:
    """Returns (valid entries, errors, expired entries)."""
    if not path or not path.exists():
        return [], [], []
    data = tomllib.loads(path.read_text())
    valid, errors, expired = [], [], []
    for i, e in enumerate(data.get("accept", []), start=1):
        where = f"{path.name} entry {i}"
        kind = e.get("type")
        problems = []
        if kind not in MAX_DAYS:
            problems.append(f"type must be one of {sorted(MAX_DAYS)}")
        if not str(e.get("owner", "")).strip():
            problems.append("owner is required")
        if len(str(e.get("reason", "")).strip()) < 20:
            problems.append("reason is required (20+ characters: say why, not just 'accepted')")
        exp = e.get("expires")
        if not isinstance(exp, dt.date):
            problems.append("expires is required, as a TOML date like 2027-03-31")
        elif kind in MAX_DAYS and (exp - today).days > MAX_DAYS[kind]:
            problems.append(f"expires is more than {MAX_DAYS[kind]} days out for {kind}")
        if not e.get("fingerprint") and not (e.get("rule") and e.get("path")):
            problems.append("needs a fingerprint, or both rule and path")
        if problems:
            errors.append(f"{where}: " + "; ".join(problems))
        elif exp < today:
            expired.append(e)
        else:
            valid.append(e)
    return valid, errors, expired


def covered_by(f: dict, entries: list[dict]) -> dict | None:
    for e in entries:
        if e.get("fingerprint"):
            if e["fingerprint"] == f["fingerprint"]:
                return e
        elif (fnmatch.fnmatch(f["rule"], e["rule"]) or fnmatch.fnmatch(f["rule_full"], e["rule"])) \
                and fnmatch.fnmatch(f["path"], e["path"]):
            return e
    return None


# ---------------------------------------------------------------- output
def write_sarif(docs: list[tuple[Path, dict]], findings: list[dict], out_dir: Path) -> None:
    """Sanitize and annotate each tool's SARIF in place of the raw file."""
    by_res = {id(f["_res"]): f for f in findings}
    for src, doc in docs:
        for run in doc.get("runs", []):
            for res in run.get("results", []):
                f = by_res.get(id(res))
                pf = res.get("partialFingerprints")
                if isinstance(pf, dict):
                    for k in SCRUB_KEYS:
                        pf.pop(k, None)
                if not f:
                    continue
                res.setdefault("partialFingerprints", {})["semgrepTryGate/v1"] = f["fingerprint"]
                res["baselineState"] = "unchanged" if f["state"] == "baselined" else "new"
                if f["state"] == "accepted":
                    res["suppressions"] = [{
                        "kind": "external",
                        "status": "accepted",
                        "justification": f"{f['accept']['type']} by {f['accept']['owner']} until {f['accept']['expires']}: {f['accept']['reason']}",
                    }]
        (out_dir / "sarif").mkdir(parents=True, exist_ok=True)
        (out_dir / "sarif" / src.name).write_text(json.dumps(doc, indent=1))


def summary_md(findings, blocking, args, errors, expired, stale) -> str:
    states = ["new", "baselined", "accepted"]
    sev_order = ["critical", "high", "medium", "low"]
    lines = [f"## Security scan: {'PASS' if not blocking or args.mode == 'audit' else 'FAIL'} "
             f"(mode `{args.mode}`, blocks on `{args.fail_on}` and above)", ""]
    if args.mode == "audit" and blocking:
        lines += [f"> Audit mode: **{len(blocking)}** new finding(s) would block once this repo moves to `enforce`.", ""]
    lines += ["| Scanner | Severity | " + " | ".join(states) + " |", "|---|---|" + "---|" * len(states)]
    for tool in ["sast", "sca", "secrets"]:
        for sev in sev_order:
            row = [sum(1 for f in findings if f["tool"] == tool and f["severity"] == sev and f["state"] == s) for s in states]
            if any(row):
                lines.append(f"| {tool} | {sev} | " + " | ".join(map(str, row)) + " |")
    lines.append("")
    if blocking:
        lines += ["### Blocking" if args.mode == "enforce" else "### Would block", ""]
        lines += ["| Tool | Rule | Location | Fingerprint |", "|---|---|---|---|"]
        for f in blocking[:50]:
            lines.append(f"| {f['tool']} | `{f['rule']}` | `{f['path']}:{f['line']}` | `{f['fingerprint']}` |")
        if len(blocking) > 50:
            lines.append(f"| … | {len(blocking) - 50} more in findings.json | | |")
        lines.append("")
        lines += ["Fix it, or record a decision in the risk-acceptance file with `owner`, `reason` and `expires` "
                  "(see docs/triage.md).", ""]
    if errors:
        lines += ["### Invalid risk-acceptance entries (these fail `enforce`)", ""] + [f"- {e}" for e in errors] + [""]
    if expired:
        lines += ["### Expired acceptances (their findings count again)", ""]
        lines += [f"- `{e.get('fingerprint') or e.get('rule') + ' ' + e.get('path')}` owner {e.get('owner')}, expired {e.get('expires')}" for e in expired] + [""]
    if stale:
        lines += [f"{stale} baseline entr{'y is' if stale == 1 else 'ies are'} no longer found (fixed): prune with `--write-baseline`.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sarif", nargs="+", type=Path, help="raw SARIF files from the scanners (out/raw/*.sarif)")
    ap.add_argument("--baseline", type=Path, help="baseline JSON (findings present at onboarding)")
    ap.add_argument("--risk-file", type=Path, help="risk-acceptance TOML")
    ap.add_argument("--mode", choices=["audit", "enforce"], default="audit")
    ap.add_argument("--fail-on", choices=["error", "warning", "note"], default="error")
    ap.add_argument("--out-dir", type=Path, default=Path("out"))
    ap.add_argument("--write-baseline", type=Path, help="write all current non-accepted findings here")
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    findings, docs = normalize([p for p in args.sarif if p.exists()])
    baseline = set()
    if args.baseline and args.baseline.exists():
        baseline = {e["fingerprint"] for e in json.loads(args.baseline.read_text())["findings"]}
    entries, errors, expired = load_acceptances(args.risk_file, args.today)

    for f in findings:
        acc = covered_by(f, entries)
        f["state"] = "accepted" if acc else "baselined" if f["fingerprint"] in baseline else "new"
        f["accept"] = acc
    stale = len(baseline - {f["fingerprint"] for f in findings})
    threshold = LEVELS[args.fail_on]
    blocking = sorted((f for f in findings if f["state"] == "new" and LEVELS.get(f["level"], 0) >= threshold),
                      key=lambda f: (-LEVELS[f["level"]], f["tool"], f["path"], f["line"]))

    write_sarif(docs, findings, args.out_dir)
    public = [{k: (str(v) if isinstance(v, dt.date) else v) for k, v in f.items() if not k.startswith("_")} | {
        "accept": {k: str(v) for k, v in f["accept"].items()} if f["accept"] else None} for f in findings]
    report = args.out_dir / "report"
    report.mkdir(parents=True, exist_ok=True)
    (report / "findings.json").write_text(json.dumps(public, indent=1))
    md = summary_md(findings, blocking, args, errors, expired, stale)
    (report / "summary.md").write_text(md)
    print(md)

    if args.write_baseline:
        keep = [{k: f[k] for k in ("fingerprint", "tool", "rule", "path", "line", "level", "severity")}
                for f in sorted(findings, key=lambda f: (f["tool"], f["path"], f["line"])) if f["state"] != "accepted"]
        args.write_baseline.write_text(json.dumps({"generated": str(args.today), "findings": keep}, indent=1) + "\n")
        print(f"Wrote {len(keep)} findings to {args.write_baseline}")

    if args.mode == "enforce" and (blocking or errors):
        print(f"Gate failed: {len(blocking)} new blocking finding(s), {len(errors)} invalid risk-acceptance entr(y/ies)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
