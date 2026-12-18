# Results: six real repos

On 2026-12-17 the shared stage scanned six public repos at their `main` heads: tejalgoyal2/Dime, bide, clearance, lockin, sudoku-app and wiki. Together they hold:

- 2,440 commits of history, which gitleaks read in full
- 652 SBOM components

Versions: Semgrep 1.189.0, Syft 1.58.0, Grype 0.124.0, gitleaks 8.30.1. Every run used [`scan/run-all.sh`](../scan/run-all.sh), the same scripts the pipeline steps call.

## Findings: 78, every one triaged

| Severity | Fixed | Accepted risk | False positive | Not applicable | Total |
|---|---|---|---|---|---|
| Critical | 2 | 0 | 0 | 0 | 2 |
| High | 8 | 5 | 2 | 9 | 24 |
| Medium | 28 | 0 | 10 | 9 | 47 |
| Low | 1 | 0 | 2 | 2 | 5 |
| **Total** | **39** | **5** | **14** | **20** | **78** |

| Scanner | Fixed | Accepted risk | False positive | Not applicable |
|---|---|---|---|---|
| SAST (Semgrep) | 16 | 0 | 13 | 0 |
| SCA (Grype) | 23 | 0 | 0 | 20 |
| Secrets (gitleaks) | 0 | 5 | 1 | 0 |

| Repo | Fixed | Accepted risk | False positive | Not applicable | Fix PR |
|---|---|---|---|---|---|
| Dime | 11 | 0 | 5 | 0 | [Dime#1](https://github.com/tejalgoyal2/Dime/pull/1) |
| bide | 8 | 0 | 3 | 0 | [bide#1](https://github.com/tejalgoyal2/bide/pull/1) |
| clearance | 9 | 0 | 0 | 20 | [clearance#1](https://github.com/tejalgoyal2/clearance/pull/1) |
| lockin | 2 | 0 | 3 | 0 | [lockin#39](https://github.com/tejalgoyal2/lockin/pull/39) |
| sudoku-app | 0 | 0 | 2 | 0 | none needed |
| wiki | 9 | 5 | 1 | 0 | [wiki#1](https://github.com/tejalgoyal2/wiki/pull/1) |

All 5 PRs are merged. Re-scanned at the merged heads, each repo passes in `enforce` mode with 0 new and 0 baselined findings. The onboarding baselines held 39 entries. All 39 went stale once the fixes merged and were pruned. [`fleet/`](../fleet) has every decision.

Of the 78 findings, 44 were real (39 fixed, 5 accepted), so **56% were true positives**. The other 34 were 14 code-level false positives and 20 not-applicable hits in deliberate test fixtures.

## What was fixed

| Fix | Findings |
|---|---|
| clearance: Spring Boot 4.1.2 → 4.1.4 (embedded Tomcat 11.0.27 → 11.0.30) | 2 Critical, 6 High, 1 Medium |
| bide: `${{ inputs.date }}` pasted into a `run:` script beside `BIDE_KEY`, now an env var validated as `YYYY-MM-DD` | 1 High (shell injection) |
| Dime: ws 8.21.0 → 8.23.3 for `@google/genai`, by override, because miniflare pins the shared copy | 1 High |
| Dime: next 16.4.3 → 16.4.5, semver 7.8.5 → 7.8.6 | 8 Medium |
| wiki: astro 7.3.8 → 7.4.14; css-what 7 → 8.1.0 by override; CI Node 22.16 → 22.24 (astro's new floor) | 4 Medium, 1 Low |
| 12 mutable action tags pinned to commit SHAs (Dime, bide, wiki) | 12 Medium |
| Supply-chain delay: Dependabot `cooldown: 7` (lockin), npm `min-release-age=7` (wiki) | 3 Medium |

Each PR passed the repo's own CI or local checks before merge. clearance's CI ran `mvnw verify`, Testcontainers and a Docker end-to-end test. wiki ran its check suite and a built-site link check.

## What was not fixed, and why

- **5 secrets, accepted (wiki):** an Operand API key committed in 2022 by the upstream Quartz template author, inherited by the fork. It's real, but it isn't ours to rotate, and the service has shut down. Rewriting 2,109 commits of shared history would break every clone for nothing. Accepted until 2027-03-17, then re-checked.
- **20 not applicable (clearance `samples/`):** old guava, mariadb, lodash and highcharts manifests that clearance's own tests use as inputs. They're never built.
- **14 false positives:**
  - 1 documentation placeholder (`Bearer YOUR_TOKEN`)
  - 3 SHA-1 used as cache keys
  - 3 build scripts with no user input
  - 2 log lines flagged as format strings
  - 1 LLM prompt template flagged as raw HTML
  - 1 regex built from literal tags
  - 3 from the custom rules (below)

## Finding the scanner almost missed

The first SCA run reported **0** vulnerabilities in clearance's Java backend. Syft reads `pom.xml` as written, and Spring Boot's parent BOM manages every version, so every dependency it manages came out `UNKNOWN`, and Grype can't match an unknown version. Syft's network resolution mode was no better: it resolved `jackson-databind` to 2.15.0, a version that isn't in the build at all.

The fix: when a module ships a Maven wrapper, `scan.sh sca` asks Maven for the resolved tree (CycloneDX Maven plugin) and scans that SBOM too. That surfaced the 9 Tomcat CVEs.

The lesson behind [the intake checklist](ai-app-intake.md): **an SBOM is only as good as its versions.** Generate it from the build when the build is what resolves them.

## Custom rules on real code

- **Fixtures:** 15 rules with 76 annotated cases, 38 that must match (`ruleid:`) and 38 that must not (`ok:`). CI runs them on every push.
- **On the six repos, rules v1 flagged 12 matches, all false positives.** Two tuning passes fixed the causes, and each fix added a fixture case:
  - the SQL rule treated any `.get()` call as a query, which caught Angular's `HttpClient.get` and a storage `get` (4 hits)
  - interpolated table names from a fixed list (`for (const t of ['vp','tu','al'])` or an `includes()` guard) were flagged as injection (4 hits)
  - sign-up routes, public by design, were flagged as missing auth (1 hit)
- **Rules v2 leave 3, all recorded as false positives:**
  - 2 Next.js routes in Dime that authenticate inside a shared helper. Semgrep CE matches within one function, so it can't see the check.
  - 1 table name in bide passed from constants by a caller in another method.
- **0 true positives:** none of the six repos has the AI-app patterns the rules target. Their 38 positive fixtures are the evidence that they work.

## Time

Each repo took 5–45 s to scan on an M-series Mac with warm caches. wiki was the slowest: 2,109 commits through gitleaks and 302 npm components.
