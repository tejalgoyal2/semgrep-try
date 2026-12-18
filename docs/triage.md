# Triage workflow

Every finding ends in one of four outcomes. The gate enforces the paperwork.

```
            new finding (gate: "Blocking" / "Would block")
                              |
        is it real, and reachable in code we ship?
           /                  |                   \
         yes             yes, but not now          no
          |                   |                     |
        FIX            ACCEPTED-RISK          FALSE-POSITIVE
   (PR; baseline      (entry: owner,        (entry: owner, reason,
    entry goes         reason, expires       expires <= 365 days;
    stale -> prune)    <= 90 days)           or a rule fix + fixture)
```

## 1. Read the finding

- **Pipeline summary**: Azure DevOps "Extensions" tab or GitHub job summary. It counts findings by scanner, severity and state, and lists what blocks.
- **SARIF**: the `CodeAnalysisLogs` artifact in Azure DevOps (the SARIF SAST Scans Tab extension renders it), and Code scanning alerts on GitHub.
- **findings.json** in the `security-report` artifact has every finding with its `fingerprint`.

## 2. Decide

| Question | If yes |
|---|---|
| Does user input reach it, or does it ship? | Real. Fix it, or accept the risk with an expiry. |
| Is there a fixed version (SCA)? | Upgrade. If not, accept with an expiry no later than your next check. |
| Is it a secret? | Rotate first, then remove it. A secret in history stays leaked after deletion. |
| Is the match wrong? | False positive. Record it. If the rule is ours, fix the rule and add the case to its fixture. |

## 3. Record it

`risk-acceptance.toml` (`.security/` in an app repo, `fleet/<repo>/` for the central fleet):

```toml
[[accept]]
fingerprint = "3de5c6e28e0328fd"   # one exact finding, from findings.json
type = "false-positive"            # or "accepted-risk"
owner = "tejalgoyal2"
reason = "Auth is in logWithAi(), which calls supabase.auth.getUser() first."
expires = 2027-12-01

[[accept]]
rule = "*"                         # or a class of findings: rule + path glob
path = "samples/*"
type = "false-positive"
owner = "tejalgoyal2"
reason = "Deliberately old manifests used as test inputs; never built."
expires = 2027-12-01
```

The gate rejects an entry, and fails `enforce`, when:

- `owner` is missing
- `reason` is shorter than 20 characters
- `expires` is missing, or further out than 90 days (accepted-risk) or 365 days (false-positive)
- it has neither a fingerprint nor both rule and path

An expired entry stops suppressing. Its finding blocks again until someone re-decides, and the summary lists it under "Expired acceptances".

Changes to this file and to the baseline go through a pull request like code. Branch policy makes that review the control: a developer can't wave a finding through alone.

## 4. Baseline vs acceptance

- **Baseline** (`baseline.json`): a one-time snapshot at onboarding, so turning on `enforce` doesn't break a working repo on day one. It never expires, so it's debt: the summary counts entries that are no longer found, and `gate.py --write-baseline` prunes them.
- **Acceptance**: a decision about one finding, with a name and a date on it.

Fix a baselined finding: its entry goes stale, and the next baseline rewrite drops it.

## Fingerprints

`sha256(scanner | rule | path | key)`, truncated to 16 hex characters. The key is:

| Scanner | Key |
|---|---|
| Semgrep | the matched code with whitespace collapsed (no line number, so edits above it don't re-open it) |
| Grype | the package URL (name + version), so an upgrade that still has the CVE stays the same finding until the version changes |
| gitleaks | commit SHA + line (commits are immutable) |

Identical matches in one file get `-1`, `-2` suffixes in line order.
