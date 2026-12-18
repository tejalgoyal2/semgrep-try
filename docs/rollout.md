# Rollout: non-blocking to blocking

The plan for making scanning a standard step in every shared pipeline without breaking builds on day one.

| Stage | Template setting | What developers see | Exit criterion |
|---|---|---|---|
| 0. Inventory | none | nothing | every repo has an owner and a lockfile |
| 1. Audit | `mode: audit` | summary tab: "N findings would block" | triage done, baseline + risk file committed |
| 2. Enforce new | `mode: enforce`, `failOn: error` | builds fail only on **new** high-severity findings | two weeks with no gate bypasses |
| 3. Tighten | `failOn: warning` for repos holding personal or financial data | medium findings block too | baseline shrinking month over month |
| 4. Burn down | baseline rewrites on a schedule | baselined debt visible on the summary | baseline empty |

## Why a baseline file, not only Semgrep's `--baseline-commit`

Semgrep's diff-aware mode only covers SAST, and only Semgrep. The baseline file works the same way for all three scanners and on both CI systems. It also lives in the repo, so changing it is a reviewed pull request. A diff-aware scan tells you what a PR added. The baseline also covers what a new CVE did to code nobody touched: that shows up as *new* and blocks, which is the point.

## Why SCA blocks on `error` (High/Critical) and not on everything

A gate that fails on Mediums with no fixed version teaches people to bypass it. Highs and Criticals block. When there's no fix yet, the answer is an accepted-risk entry that expires in at most 90 days, so the finding comes back for another decision.

## What "fleet" means here

[`fleet.yml`](../.github/workflows/fleet.yml) runs the shared workflow against six repos weekly, with baselines and decisions held centrally in [`fleet/`](../fleet). That's the AppSec team's view: one place to see every repo's state before each team owns its own `.security/` folder.
