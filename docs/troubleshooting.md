---
title: Troubleshooting
description: Resolve common repository, sign-in, model, scanner, and report problems.
---

# Troubleshooting

:::info At a glance
- **What it's for:** Fixes for the most common problems, organized by what you see.
- **Who it's for:** Anyone whose step did not work.
- **Before you start:** The exact error message, and which profile, repository and provider you selected.
:::

Start with the job's status and error message. Check which profile, repository, and provider were selected before retrying an action.

## I cannot select a repository

On the desktop, select a local folder containing the repository. On the web, connect a source provider and check out a repository into the hosted workspace; the browser cannot open a folder on your laptop.

For private repositories, confirm that the saved source connection has access to the intended organization and repository. See [Use the Workbench](workbench.md#source-code-managers).

## Company sign-in fails, or my settings look different

Confirm the intended organization, provider identity, and signed-in profile in the top bar. Your personal, company, and desktop profiles have separate settings. Company access requires an invitation from an administrator; a matching email domain does not enroll you automatically.

See [Profiles and saved settings](profiles.md). Do not create a second provider identity to recover settings from the first.

If you were invited but cannot open the organization:

- "This invitation is no longer valid" means the link was used, revoked or expired (after 7 days). Ask your administrator to send a new one.
- "An administrator of this organization needs to confirm this account" means the email of the account you signed in with is not the invited address, is missing, or is not verified, or the invitation is for the Administrator role. Ask an administrator to approve it under **Pending invitations**.
- If the invitation email did not arrive, check your spam folder, then ask the administrator to choose **Resend**.

## A clone or checkout is refused, or stops

A runtime scan of a workspace copies its files, so the reasons about disk space apply to it too.

- **Two are running already:** wait until one has finished.
- **The disk is almost full:** free some space on the computer, then try again. On a shared server, ask its administrator.
- **Your storage on the server is full:** copies of repositories that nobody uses were removed already. Under **Recent workspaces**, choose **Delete this copy** for a kept one whose changes you do not need, and delete reports you no longer need. An administrator of the server can [allow more storage](web-app.md#build-and-start).
- **The size of your storage could not be read:** try again. A repository with paths that are too long for the server is refused with this too, and what was cloned is removed.

## The files of a workspace cannot be fetched again

Threatlint removes [its copy of a repository](workbench.md#copies-of-repositories) after a review and fetches the same commit again when it is needed. The reports and findings stay, whatever happens to the files.

- **The commit is no longer on its server:** the branch was rewritten or deleted. Clone or check out the repository again; that makes a new workspace.
- **Its source is not connected:** connect it again under **Settings → Integrations**, then repeat what you did. A connection that you entered for one session ends with the Workbench.
- **Another organization is open:** open the one that the message names, then start again.
- **The collected files of a \*-Shell review were removed:** start that review again.
- **Threatlint cannot tell where they came from:** clone the repository again as a new workspace.

## A model review cannot start

Open **Settings → General** and read the card marked **In use**, or the one with a warning:

- **Needs your key** or **Needs your sign-in**: a typed key is kept for one session only. Enter it again, sign in again, or use the organization's model.
- **Reviews cannot run**: the service refused the organization's key or model, or the key is missing or could not be read. An administrator fixes it under **Settings → Integrations**. Until then, use a model of your own.
- **… has not chosen a model**: an administrator has not chosen an organization model yet. Set up your own.
- **… does not allow its model on the web yet**: an administrator allows it under **Settings → Integrations** with **Also use it on the web**, or under **Settings → General** with **Allow it on the web**. Until then, use a model of your own in the web app.
- **… cannot allow its model on the web yet**: the team library needs [migration 0011](../deploy/supabase/README.md#the-organizations-model-in-the-web-app-migration-0011) from its owner.
- **Your access to … has to be confirmed first**, when you use or change a connection of the organization: your role was given by an administrator who is not confirmed, made higher, or given before the team library was updated, or you were invited by username and signed in to the web app before the desktop app. An administrator [confirms it](shared-library.md#see-and-change-the-members) under **Settings → Access**.
- **Sign in again to continue**, in the web app: your sign-in is more than 8 hours old or has expired, or the server was restarted since. Choose **Sign in with GitHub** and allow pop-ups for the site. What you asked for is then done; until then nothing is changed. If it is asked again at once, the window signed in another GitHub account: choose the one you use here. See [Changes in the web app](shared-library.md#changes-in-the-web-app).
- **… cannot choose a model yet**: the team library needs [migration 0009](../deploy/supabase/README.md#the-organizations-model-migration-0009) from its owner.

Threatlint never switches to another model or key by itself. For your own model, also check the model identifier and any required region. Source-provider login and model-provider login can be separate steps. For a CLI-backed provider, confirm its executable is available to the app and its own authentication is complete.

You can still run supported source scans without a model. See [Model providers](model-providers.md).

## The latest models are missing

If a new model is not in the list, or a review with it fails to start, update the provider's command-line app (CLI) first. An older CLI does not know newer models.

For **Claude Code**, in a terminal:

```bash
claude --version
claude update
```

Claude Opus 5.6 and Sonnet 5.6 need Claude Code 2.1.354 or later. For **Codex**, update the Codex CLI the way you installed it.

Then open **Settings → General**, choose **Change** under **My own model**, and choose **Load models** again (Codex and Foundry have no list). If the model is still not listed:

- Update Threatlint. Its list of Claude Code models comes with each release.
- Type the exact ID in **Model ID** under **More options** (Bedrock and Foundry show the field at once), such as `claude-opus-5-6`. You do not have to wait for the list.
- Check that your account or plan includes the model.

In the web version, the CLI is part of the server. Ask your administrator to rebuild it from the current Threatlint web image.

## Semgrep is unavailable on the desktop

Install Semgrep using the supported setup, confirm `semgrep --version` works, then restart Threatlint so it receives the updated PATH. See [Semgrep on Windows desktop](security-scanner.md#semgrep-on-windows-desktop).

Semgrep Community Edition source scans do not require a Semgrep login. If one engine completes while the overall job is **partial**, inspect the coverage summary for unavailable or unsupported engines. Partial coverage does not mean every configured scanner ran.

## GitHub Actions uses Semgrep Community instead of Pro

Read the notice or warning of the run's Semgrep step (**Choose the Semgrep engine** or **Install Semgrep Pro when a token is stored**):

- **No `SEMGREP_APP_TOKEN` secret is available:** store it as a repository secret, not a variable. Pull requests from forks and from Dependabot never get it.
- **The Pro engine could not be installed:** the token is stored, but it is wrong or expired, or its Semgrep organization has no Pro access.

See [Semgrep Pro](github-actions.md#included-workflows).

## The desktop app will not open

The installers are not yet signed, so the first launch needs one confirmation. On macOS, open **System Settings → Privacy & Security** and choose **Open Anyway**; if macOS says the app is damaged, run `xattr -dr com.apple.quarantine /Applications/Threatlint.app`. On Windows, choose **More info → Run anyway**. On Linux, make the AppImage executable and install FUSE 2 if asked. Full steps are in [Install the desktop app](setup.md#install-the-desktop-app).

## I have never used a terminal

Use the web app or desktop app; neither needs one. If a guide asks you to run a command, the [guided setup](start-here.md#step-2c-install-the-command-line-cli) shows how to open a terminal and what each install step should print.

## `threatlint: command not found`

The virtual environment is not active in this terminal. Run `cd threatlint`, then `source .venv/bin/activate` (macOS/Linux) or `.\.venv\Scripts\Activate.ps1` (Windows), and try again. See [Install Threatlint](setup.md).

## The MobSF card says not applicable or unavailable

**Not applicable** means the repository is not detected as an Android or iOS app; the card says which file is missing. **Unavailable** means mobsfscan is not installed: run `python3 -m pip install mobsfscan`, then restart Threatlint. See [Scan mobile apps with MobSF](mobsf.md).

## A binary is refused, or its scan is partial

**Scan a binary** reads ELF, PE and Mach-O files and ZIP-based packages of up to 100 MB, judged by their content and not by their name. **Partial** means a part was left out, for example a packed file or a package inside a package; the coverage notes say which. Files of a package that are no binaries do not make a scan partial. A partial scan is still saved: its report is in **Findings** and its findings are posted. If saving failed, the scan page says why and shows **Retry**. The binary itself is never stored. On the hosted web app, "This server is not set up for binary uploads yet." means that the web server in front of it lacks its block for binary uploads; its operator applies [Binary uploads](web-vps-deployment.md#binary-uploads). See [Scan a compiled binary](binary-analysis.md#troubleshooting).

## The OWASP ABAP scan fails

Point `--scanner` at the folder that contains the scanner's `main.py`, and install its requirements into the Python you use (`--python`). See [OWASP ABAP Code Scanner](integrations/owasp-abap.md#troubleshooting).

## Gemini says the key is missing

Set `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) to a Google AI Studio key in the terminal or environment Threatlint starts from, or paste the key in **Settings → General** (**My API key**, **Google Gemini**). See [Model providers](model-providers.md).

## A scan returned no findings

Check the selected repository, revision, rules, file scope, and engine status. An empty or partial result is not proof that the code is secure. Read [Scan source code](security-scanner.md) and record any coverage limits with the report.

## A report has no PDF download

Some paths save Markdown first or require an explicit conversion step. Open the saved report and follow [Convert an existing report](reports.md#convert-an-existing-report). Keep the original report if conversion fails.

## A tracker update failed or has an uncertain result

Check the destination connection and provider status before retrying. If ticket creation is uncertain, look for its Threatlint reference in the provider and import the existing ticket. See [Manage connections and tickets](integrations.md#recover-an-uncertain-ticket-creation).

## Saved state cannot be read

Keep the original files and error message. Do not delete a profile to clear a read error. Ask your administrator to recover a trusted backup or investigate the state directory. For self-hosted deployments, use the [self-hosting reference](web-app.md).
