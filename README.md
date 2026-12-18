# semgrep-try

A reusable security-scanning stage for Azure DevOps YAML and GitHub Actions. It runs three scanners and one gate:

- **SAST**: Semgrep CE, running 15 custom rules for mistakes common in AI-built web apps plus the `p/default` registry pack. Each custom rule is proven by `semgrep --test` fixtures.
- **SCA + SBOM**: Syft writes a CycloneDX SBOM, and Grype scans that SBOM. Maven modules get a second SBOM from Maven itself.
- **Secrets**: gitleaks over the full git history.
- **Gate**: [`scan/gate.py`](scan/gate.py) reads all three scanners' SARIF and applies a baseline and a risk-acceptance file. It runs in `audit` mode (report only) or `enforce` mode (new findings fail the build).

It ran against six real repos. Results: [docs/results.md](docs/results.md).

```
 app repo ──► SecurityScan stage (templates/azure/security-scan.yml | .github/workflows/security-scan.yml)
               ├─ install-tools.sh   pinned versions, SHA-256 checked
               ├─ scan.sh sast       Semgrep  ──► raw/semgrep.sarif
               ├─ scan.sh sca        Syft ──► sbom/*.cdx.json ──► Grype ──► raw/grype*.sarif
               ├─ scan.sh secrets    gitleaks ──► raw/gitleaks.sarif
               └─ gate.py            baseline + risk-acceptance.toml ──► pass / fail
                                      ├─ sarif/   sanitized (no author emails) ──► code scanning / CodeAnalysisLogs
                                      └─ report/  summary.md (pipeline summary tab), findings.json
```

## Running in Azure DevOps

Org `tejpol`, private project `semgrep` (public projects are retired for new Azure DevOps organizations). Every job runs on the self-hosted agent pool `local-mac`.

- **semgrep-try's own pipeline** (GitHub repo, via a GitHub service connection) runs test → security scan in `enforce` → release behind an approval on the `template-release` environment. Its results also post back to GitHub as Azure Pipelines checks on each commit, so they're visible from [the commit list](https://github.com/tejalgoyal2/semgrep-try/commits/main).
- **Dime**, imported into Azure Repos, consumes the template cross-repo, exactly as an app team would. Its `main` has a branch policy: `Security scan` is required build validation, plus a minimum of one reviewer. Release waits on the `dime-release` approval check.
- **Demo:** a PR adding a route that exposes a Supabase service-role key through a `NEXT_PUBLIC_` variable fails the required check, so it can't be completed even with a reviewer's approval.

| | |
|---|---|
| ![semgrep-try pipeline on the self-hosted agent](docs/azure-devops/semgrep-try-run-self-hosted.png) | ![Dime main: scan passed, release passed its approval check, Scans tab](docs/azure-devops/dime-main-scan-and-approval.png) |
| ![Demo PR blocked by the required security scan](docs/azure-devops/dime-demo-pr-blocked.png) | Setup from zero: [docs/azure-devops-setup.md](docs/azure-devops-setup.md) |

## Use it

**Azure DevOps** ([full example](examples/azure-pipelines.consumer.yml)):

```yaml
resources:
  repositories:
    - repository: security
      type: github
      name: tejalgoyal2/semgrep-try
      endpoint: github-semgrep-try   # GitHub service connection
stages:
  - template: templates/azure/security-scan.yml@security
    parameters:
      templateRepo: security
      mode: audit                    # then enforce
```

**GitHub Actions:**

```yaml
jobs:
  security:
    uses: tejalgoyal2/semgrep-try/.github/workflows/security-scan.yml@<sha>
    with: { mode: audit, tools-ref: <sha> }
    permissions: { contents: read, security-events: write }
```

**Azure DevOps setup from zero** (org, self-hosted agent, service connection, branch policy, approvals): [docs/azure-devops-setup.md](docs/azure-devops-setup.md).

**Locally:** `scan/install-tools.sh && scan/run-all.sh <repo> out --mode audit`

## Rollout

1. **Audit:** start every repo in `audit` mode. Nothing blocks, and the summary says what would.
2. **Baseline:** triage the findings, then commit `.security/baseline.json` and `.security/risk-acceptance.toml`.
3. **Enforce:** switch to `enforce`. Baselined findings still report. Anything new at or above `failOn` fails the build.

See [docs/rollout.md](docs/rollout.md).

## Triage

Every finding is fixed, accepted as a risk, or marked a false positive. Accept and false-positive entries need an `owner`, a `reason` and an `expires` date:

- accepted risk: at most 90 days
- false positive: at most 365 days

The gate fails on an incomplete entry, and an expired entry blocks again. See [docs/triage.md](docs/triage.md).

## Onboarding AI-built apps

Intake, scanning, containerization and deployment checklist: [docs/ai-app-intake.md](docs/ai-app-intake.md).

## Layout

| Path | What |
|---|---|
| `rules/ai-webapp/` | custom Semgrep rules, each with a fixture file of `ruleid:` / `ok:` cases |
| `scan/` | `install-tools.sh`, `scan.sh`, `gate.py`, `run-all.sh` |
| `templates/azure/security-scan.yml` | Azure DevOps stage template |
| `.github/workflows/security-scan.yml` | GitHub Actions reusable workflow |
| `azure-pipelines.yml` | this repo's own pipeline: test → scan (enforce) → release behind an approval |
| `fleet/<repo>/` | central baseline and triage decisions for the six scanned repos |
| `tests/` | gate unit tests |

## Rules for this repo

- No secrets, ever: gitleaks runs in a pre-commit hook (`git config core.hooksPath .githooks`) and in CI. Real values live only in pipeline secret variables.
- Rule fixtures use obviously fake, low-entropy values, so there's no path allowlist that could hide a real key.
- Every action is pinned to a commit SHA. Every scanner binary is pinned to a version and a SHA-256.
- $0: Semgrep CE, Syft, Grype and gitleaks are free and open source. Azure DevOps runs on a free organization with a self-hosted agent.
