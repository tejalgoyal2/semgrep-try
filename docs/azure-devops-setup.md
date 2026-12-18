# Azure DevOps setup, step by step

What this builds, all on the free tier:

- **Organization** `tejpol` with one **private project**, `semgrep`. New organizations can't make public projects any more: Microsoft retired the feature, and existing public projects turn private in 2027. Everything below works the same in a private project, and the self-hosted agent is free with no time limit.
- **Agent pool** `local-mac`: a self-hosted agent on your Mac (the free tier includes one self-hosted parallel job, no grant request needed)
- **GitHub service connection** `github-semgrep-try`, so Azure Pipelines can read this GitHub repo
- **Pipeline 1**, `semgrep-try`: this repo's own [`azure-pipelines.yml`](../azure-pipelines.yml) runs test → security scan (enforce) → release behind an approval
- **Azure Repos repo** `Dime`, imported from GitHub. **Pipeline 2**, `Dime`: consumes the shared template from GitHub, the way an app team would
- **Branch policy** on Dime's `main`: the scan is required build validation, plus a reviewer
- **Environments** `template-release` and `dime-release`, each with you as the required approver

Time: about 30–40 minutes. Every name below is one the YAML already expects. Use them exactly.

---

## 0. Before you start (Mac terminal)

```bash
python3 --version   # needs 3.11+; if not: brew install python
git --version
java -version       # any 17+; only needed when a scanned repo ships mvnw
```

The scanners (Semgrep, Syft, Grype, gitleaks) need nothing from you. The pipeline installs pinned, checksum-verified copies on the first run.

## 1. Create the organization (in Chrome, not the Claude app's pane)

1. Open **https://aex.dev.azure.com/signup/** and sign in with the Microsoft account that will own the `tejpol` org (not a BCI account).
   - If you also get "looping logins" in Chrome: open https://portal.azure.com, search the top bar for **Azure DevOps organizations**, and click **My Azure DevOps Organizations**.
   - Still stuck: try a Chrome Incognito window, or allow third-party cookies for `dev.azure.com` and `visualstudio.com` (Settings → Privacy → Third-party cookies → Sites allowed).
2. **Create new organization**. Name: `tejalgoyal2` (if taken, `tejalgoyal2-devsecops`; tell me which). Region: **Canada Central**. Solve the captcha and **Continue**.
3. It may then ask you to create a project. Skip that until step 2.

## 2. Create the project (done: `tejpol` / `semgrep`, private)

**+ New project** → name `semgrep`, Visibility **Private**, Version control **Git** → **Create**.

Leave **Organization settings → Policies → Third-party application access via OAuth** **Off**. That setting is about outside apps reaching *into* Azure DevOps. The GitHub service connection in step 4 is the other direction, and doesn't need it.

## 3. Agent pool and the agent on your Mac

**3a. The pool**

1. **Organization settings** → **Agent pools** (under Pipelines) → **Add pool**.
2. Pool type: **Self-hosted**. Name: `local-mac`. Tick **Grant access permission to all pipelines**. **Create**.

**3b. A short-lived token, only to register the agent**

1. Top right, the person-with-gear icon (**User settings**) → **Personal access tokens** → **+ New Token**.
2. Fill it in:
   - Name: `local-mac-agent-registration`
   - Organization: `tejpol`
   - Expiration: **Custom → 7 days**
   - Scopes: **Custom defined** → **Show all scopes** → **Agent Pools: Read & manage** (only that)
3. **Create**, and copy the token. It's shown once. Don't paste it in chat, a file or the repo.

**3c. Download and configure the agent**

1. **Organization settings** → **Agent pools** → `local-mac` → **New agent** → **macOS** tab → **Download** (the ARM64 package).
2. In Terminal:

```bash
mkdir -p ~/azagent && cd ~/azagent
tar zxf ~/Downloads/vsts-agent-osx-arm64-*.tar.gz
xattr -dr com.apple.quarantine ~/azagent
./config.sh
```

Answer the prompts:

| Prompt | Answer |
|---|---|
| Accept the Team Explorer Everywhere license? | `N` (not needed) |
| Server URL | `https://dev.azure.com/<your-org-name>` |
| Authentication type | press Enter (PAT) |
| Personal access token | paste the token from 3b |
| Agent pool | `local-mac` |
| Agent name | `tejal-mac` |
| Work folder | press Enter (`_work`) |

Then start it, and leave this Terminal tab open while you work:

```bash
./run.sh
```

It should say **Listening for Jobs**. In the browser, **Agent pools → local-mac → Agents** shows `tejal-mac` as **Online**.

3. Revoke the token now (**User settings → Personal access tokens → Revoke**). The agent keeps its own credential and doesn't need it again.

(Optional, to keep it running after a reboot: `./svc.sh install && ./svc.sh start` instead of `./run.sh`.)

## 4. GitHub service connection

1. Open the `semgrep` project → bottom-left **Project settings** → **Service connections** (under Pipelines) → **Create service connection** → **GitHub** → **Next**.
2. Authentication: **Grant authorization**. OAuth configuration: **AzurePipelines**. **Authorize**, then approve the GitHub pop-up as tejalgoyal2.
3. Service connection name: `github-semgrep-try` (exactly this; the Dime pipeline refers to it).
4. Tick **Grant access permission to all pipelines**. **Save**.

## 5. Install the SARIF viewer (free)

**Organization settings** → **Extensions** → **Browse marketplace** → search **SARIF SAST Scans Tab** (publisher Microsoft DevLabs) → **Get it free** → select `tejpol` → **Install**. Nothing else to configure: any run that publishes an artifact named `CodeAnalysisLogs` containing `*.sarif` files gets a **Scans** tab on its run page. The template publishes that artifact, so the tab appears on the first run that reaches the scan.

## 6. Environments with approvals

For each of `template-release` and `dime-release`:

1. **Pipelines** → **Environments** → **New environment**. Name as above, Resource **None**, **Create**.
2. In the environment: **⋯** (top right) → **Approvals and checks** → **+** → **Approvals** → **Next**.
3. Approvers: Tejal Goyal (the account that owns `tejpol`). Instructions: `Check the security-report artifact before releasing.` Timeout: 1 day. **Create**.

## 7. Pipeline 1: semgrep-try (from GitHub)

1. **Pipelines** → **New pipeline** (or **Create Pipeline**) → **GitHub (YAML)**.
2. If GitHub asks to install the **Azure Pipelines** app: choose **Only select repositories** → `semgrep-try` → **Approve & install**.
3. Select `tejalgoyal2/semgrep-try` → **Existing Azure Pipelines YAML file** → Branch `main`, Path `/azure-pipelines.yml` → **Continue** → **Run**.
4. Expected:
   - **Test** passes.
   - **SecurityScan** passes. Its run page has an **Extensions** tab (the summary) and a **Scans** tab (SARIF).
   - **Release** waits with **"1 approval needs your review"**. Click **Review → Approve**. It publishes the `semgrep-try-release` bundle.
5. **⋯ → Rename/move**: name it `semgrep-try`.

If a job sits in **Queued**, the agent isn't running: go back to the `./run.sh` tab.

If a job fails with **"Pipeline does not have permissions to use the referenced pool(s) local-mac"**:
1. **Project settings** (bottom left of `semgrep`) → **Agent pools** (under Pipelines) → `local-mac` → **Security** tab.
2. Under **Pipeline permissions**, click **+** and pick the pipeline (`tejalgoyal2.semgrep-try`, or `semgrep-try` if renamed).
3. Re-run the failed run: **Rerun failed jobs**, or **Run new**.

Do the same for `Dime` in step 8. Keep it per pipeline, and don't choose **Open access**: per-pipeline access is the least-privilege setting, and the one to describe in an interview.

## 8. Dime in Azure Repos, with Pipeline 2

**8a. Import the repo**

**Repos** → repo dropdown at the top → **Import repository** → Repository type **Git**, Clone URL `https://github.com/tejalgoyal2/Dime.git`, Name `Dime` → **Import**.

**8b. Add three files on `main` in the web editor**

For each file, use **Repos → Files** (repo `Dime`) → **⋯ → New → File**, enter the path, paste the content and **Commit**. Copy the content from GitHub:

| Path in Dime | Copy from |
|---|---|
| `azure-pipelines.yml` | [examples/dime-azure/azure-pipelines.yml](../examples/dime-azure/azure-pipelines.yml) |
| `.security/risk-acceptance.toml` | [examples/dime-azure/.security/risk-acceptance.toml](../examples/dime-azure/.security/risk-acceptance.toml) |
| `.security/baseline.json` | [examples/dime-azure/.security/baseline.json](../examples/dime-azure/.security/baseline.json) |

(Raw view on GitHub, select all, copy.)

**8c. Create the pipeline**

**Pipelines** → **New pipeline** → **Azure Repos Git** → `Dime` → **Existing Azure Pipelines YAML file** → `/azure-pipelines.yml` → **Run**. Rename it to `Dime`.

- If it says the pipeline needs permission to the `github-semgrep-try` connection or the `local-mac` pool: **View → Permit → Permit**.
- Expected: **SecurityScan** passes (Dime's 5 false positives are covered by the risk file). **Release** waits for your approval on `dime-release`.

## 9. Branch policy on Dime's main

**Repos** → **Branches** → hover `main` → **⋯** → **Branch policies**:

1. **Require a minimum number of reviewers**: **On**, minimum **1**.
   - Tick **Allow requestors to approve their own changes**, since you're the only person in the org. Say so in an interview: in a real team this box stays off.
   - **When new changes are pushed**: **Reset all approval votes**.
2. **Build Validation** → **+**:
   - Build pipeline: `Dime`
   - Trigger: **Automatic**
   - Policy requirement: **Required**
   - Build expiration: **Immediately when main is updated**
   - Display name: `Security scan`
   - **Save**

## 10. The demo that proves it

1. **Repos → Branches → New branch**: `demo/admin-export` from `main`.
2. On that branch, **New → File** `app/api/admin-export/route.ts`. Paste [examples/dime-azure/demo-bad-route.ts](../examples/dime-azure/demo-bad-route.ts) and commit.
3. **Create a pull request** into `main`.
4. Expected: **Security scan** runs automatically and **fails**. The summary's **Blocking** table lists `client-bundled-secret-env` (a service-role key behind a `NEXT_PUBLIC_` prefix, so it would ship to every browser). Two warnings show as well: `route-handler-missing-auth` and `error-detail-leak`. **Complete** is greyed out.
5. Abandon the PR, or delete the file on the branch and watch it go green. Screenshot both states for interviews.

## 11. Make the proof visible (the project itself is private)

Nobody outside the org can open a private project, so publish evidence where people can see it:

1. **The scan's checks on GitHub.** The `semgrep-try` pipeline builds a GitHub repo, so Azure Pipelines posts each run as a check on the GitHub commit. Anyone can see the Azure Pipelines check on any commit at github.com/tejalgoyal2/semgrep-try/commits, and I can verify it from here.
2. **A status badge.** **Project settings → Pipelines → Settings** → turn **Disable anonymous access to badges** **Off**. Then **Pipelines → semgrep-try → ⋯ → Status badge** → copy the Markdown and send it to me. I'll add it to the README.
3. **Screenshots.** Take each of these and drop them in this chat:
   - **Agent pools → local-mac → Agents** (Online)
   - Dime's **Branch policies** page
   - the `dime-release` **Approvals and checks** page
   - the failed demo PR from step 10, with the Blocking table visible
   - a semgrep-try run waiting on the approval

   I'll crop them, check that no email, token or URL with an ID is visible, and commit them under `docs/azure-devops/`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Job stuck in **Queued** | agent not running: `cd ~/azagent && ./run.sh` |
| `python3: command not found` on the agent | stop the agent, `brew install python`, then `./env.sh` (re-captures PATH), then `./run.sh` |
| "No hosted parallelism has been purchased or granted" | a job is asking for a Microsoft-hosted agent. Every job here uses `local-mac`, so check the YAML on that branch. (Microsoft-hosted jobs in a new org need a free-grant request at aka.ms/azpipelines-parallelism-request, which takes days. The self-hosted agent avoids that.) |
| `Could not find a service connection named github-semgrep-try` | step 4 name typo, or click **Permit** on the run page |
| Install step fails on macOS with a checksum mismatch | don't bypass it. Tell me the tool name |
