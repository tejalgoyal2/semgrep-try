# Onboarding an AI-built app

A checklist for taking an app someone built with an AI assistant ("vibe-coded") from a laptop to a shared pipeline. Each step names the control that checks it.

## 1. Intake (before the repo joins the pipeline)

- [ ] **Owner named.** A person, not a team alias, answers for the app and its risk-acceptance entries.
- [ ] **Data classified.** What it stores and who can reach it. This decides the `failOn` threshold: `error` for internal tools, `warning` for anything holding personal or financial data.
- [ ] **Secrets out of history.** Run once over the full history:
  `scan/scan.sh secrets <repo> out && python3 scan/gate.py out/raw/gitleaks.sarif --out-dir out`.
  Rotate anything real before the repo moves, even if a later commit deleted it.
- [ ] **Dependencies locked.** A lockfile (package-lock.json, requirements.txt with hashes, Maven via the wrapper). Without one the SBOM can't name versions and SCA sees nothing. clearance's backend showed this: from source alone, Syft listed its Spring dependencies with no versions, and Grype found 0 of the 9 Tomcat CVEs a Maven-resolved SBOM shows.

## 2. Scan in audit mode (week 1)

- [ ] Add the shared template with `mode: audit`. Nothing blocks. The summary says what *would* block.
- [ ] Triage every finding ([triage.md](triage.md)). Fix the cheap ones now.
- [ ] Commit `.security/baseline.json` (`gate.py --write-baseline`) for what's left, and `.security/risk-acceptance.toml` for the decisions.

The custom rules in [`rules/ai-webapp`](../rules/ai-webapp) target what assistants get wrong most often:

| Rule | What it catches |
|---|---|
| `hardcoded-secret-js` / `-py` | the key pasted into source "for now" |
| `client-bundled-secret-env` | `NEXT_PUBLIC_…SERVICE_ROLE…`: a secret given a public prefix so the browser stops saying undefined |
| `llm-sdk-in-browser` | `dangerouslyAllowBrowser: true`: the model API key shipped to every visitor |
| `route-handler-missing-auth` | POST/PUT/PATCH/DELETE handlers with no session or token check |
| `sql-built-from-strings-js` / `-py` / `-java` | SQL built with template literals, f-strings or `+` |
| `cors-wildcard-js` / `-py` / `-java` | `cors()`, `*`, or a reflected Origin added to silence a CORS error |
| `error-detail-leak` | `catch (e) { return json({ error: e.message }) }` |
| `insecure-random-secret` | `Math.random()` for tokens, OTPs, reset codes |
| `jwt-decode-without-verify` | reading claims from an unverified token |
| `flask-debug-enabled` | the tutorial's `app.run(debug=True)`, which allows remote code execution |

## 3. Enforce (week 2 on)

- [ ] Switch to `mode: enforce`. New findings at or above `failOn` fail the build. Baselined ones still report.
- [ ] Branch policy on `main`: the scan is required build validation, plus at least one reviewer. Changes to `.security/` need the same review as code.

## 4. Containerize and deploy

- [ ] Build from a pinned base image (digest, not tag), non-root user, no secrets in layers or build args.
- [ ] Scan the image, not just the source: `syft <image> -o cyclonedx-json` then `grype sbom:…`. What ships is what gets judged.
- [ ] Secrets come from the platform at runtime (pipeline secret variables, Key Vault references), never from the repo or the image.
- [ ] Release goes through an environment with a required approver. The SBOM artifact from the scan travels with the release.
