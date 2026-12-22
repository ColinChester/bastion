# Bastion

Bastion is an autonomous security agent system for a single Mac. When it's finished, an
orchestrator agent will triage what the sensors see, contain threats on its own, and ask
for approval on the phone before doing anything destructive.

**Where it is now:** Phases 0–3 are complete and running on my Mac. Sensors and
detections feed an orchestrator and three agents ([evaluation](docs/phase2-eval.md): 45
of 46 correct). Bastion pauses a program, quarantines a file or disables a launch item on
its own, and asks for a passkey approval before anything permanent
([docs/phase3.md](docs/phase3.md)). The 14-day shadow period is over and automatic
containment is switched on. Phase 4, moving the orchestrator to a cloud VM, is waiting
on cloud capacity.

- **Sensor layer** (`bastiond`, below): records what happens on the Mac and raises
  detections.
- **Agent layer** ([docs/phase2.md](docs/phase2.md)): a LangGraph orchestrator (Warden)
  routes each detection to a domain agent (Sentry for execution, Anchor for persistence,
  Tide for network). The agent investigates with read-only tools and returns a structured
  verdict, which you read on an incident page or get as a push.
- **Action layer** ([docs/phase3.md](docs/phase3.md)): a gateway checks each proposed
  action against [Cedar policies](policy/bastion.cedar) and signs it; the executor in
  bastiond verifies, re-checks the target, and acts or waits for your passkey. Every step
  lands in a hash-chained audit log and every containment can be undone.

```
osquery (Endpoint Security) ─┐
Santa (Monitor mode) ────────┼─▶ bastiond: normalize to OCSF ─▶ redact ─▶ SQLite ─▶ Sigma + first-seen ─▶ detections
unified log (sudo, LuLu…) ───┘                                                                         └─▶ daily push (ntfy)
LuLu · BlockBlock · KnockKnock: Objective-See tools, installed alongside
```

## Results so far

<!-- DRAFT: Colin to confirm each figure before publishing. -->

| Measure | Result | Source |
| --- | --- | --- |
| Detections firing on the real Mac | 16 of 16, with harmless decoys | [trigger test](docs/phase1-review.md#true-positives-trigger-test) |
| Shadow week | 843,296 events in 11 days; every alert reviewed, no real threats, each benign pattern filtered with a regression test | [Phase 1 review](docs/phase1-review.md) |
| Agent verdicts on the labeled set | 45 of 46 correct, 0 missed threats, 0 false alarms, $0.69 | [Phase 2 evaluation](docs/phase2-eval.md) |
| Synthetic attack and benign cases, real API | 51 of 51 | [prompt evaluation](docs/prompt-eval.md) |
| Unit and integration tests | 310 passing, no macOS needed | `pytest` |

Not measured yet: MITRE ATT&CK coverage with Atomic Red Team and false positives per day
since tuning. Both are part of Phase 5.

## What's here

- **bastiond**: a small Python daemon. It tails the osquery and Santa logs (checkpointed,
  rotation-safe) and the unified log. Every event is mapped to
  [OCSF](https://schema.ocsf.io) and has secrets redacted *before* it's stored.
- **Detections**:
  - 15 [Sigma](https://sigmahq.io) rules for macOS tradecraft (persistence, credential
    access, defense evasion, fake password prompts…), each with true-positive and
    benign-twin tests.
  - Stateful first-seen analytics (new binary, new egress, new listener) with a 14-day
    learning window.
  - A correlation for `curl | sh` typed into Terminal.
  - See [docs/detections.md](docs/detections.md).
- **Posture audit** (`bastion posture`):
  - System: FileVault, SIP, Gatekeeper, firewall, updates, sharing services, listeners,
    background items and TCC grants.
  - Developer exposure: plaintext secrets in dotfiles, unencrypted SSH keys, browser
    extensions, npm install scripts.
  - AI coding-agent settings (Claude Code, Codex, MCP servers).
- **Triage helper** (`bastion whoowns PATH`): answers "what created this folder?" using
  launchd, receipts, open handles and code signatures.
- **Setup**: one script installs and configures osquery, Santa, the Objective-See tools and
  bastiond as LaunchDaemons. Package signatures are verified before install.

## Quick start (macOS 15+, Apple silicon, Homebrew)

```bash
git clone https://github.com/ColinChester/bastion.git ~/git/bastion
cd ~/git/bastion
./scripts/bootstrap.sh            # add --dry-run to print every command first
```

The script stops for the approvals only you can give (Santa profile, system extensions,
Full Disk Access). [docs/setup-checklist.md](docs/setup-checklist.md) walks through them.

## Commands

Commands that read Bastion's data or config need `sudo`, because that folder is root-only.

| Command | What it does |
| --- | --- |
| `sudo bastion status` | heartbeat, sensor freshness, 24 h event and detection counts |
| `sudo bastion doctor` | sensor health, with the exact fix for anything wrong |
| `sudo bastion posture [--quick] [--out DIR]` | posture audit to Markdown and JSON |
| `sudo bastion whoowns PATH` | ownership triage for a file or folder |
| `sudo bastion report [--days 7] [--out FILE]` | false-positive review sheet, grouped by rule |
| `sudo bastion test-push` | send a test notification |
| `sudo bastion detections [--since EPOCH]` | detections since a time (`--json` for scripts) |
| `./scripts/test-triggers.sh` | fire every detection once with harmless decoys and check it was recorded |
| `./scripts/bootstrap.sh --update` | reinstall and restart Bastion after a `git pull` |
| `./scripts/setup-phase2.sh` | set up the agent layer (containers, edge API, pushes) |
| `./scripts/setup-phase3.sh` | set up actions and approvals (starts in shadow mode) |
| `sudo bastion autonomy [on\|off]` | show or switch automatic containment |
| `sudo bastion passkey enroll` | register a phone or Mac passkey for approvals |
| `sudo bastion actions` / `approvals` | what Bastion did or would have done; what's waiting |
| `sudo bastion approve\|deny\|undo ID` | decide or undo from the terminal (the console needs a passkey for all three) |
| `sudo bastion audit --verify` | check the action log hasn't been altered |
| `bastion console [--open]` | print the web console's address (Approvals, passkey enrollment); no sudo needed |
| `bastion rules [--dir rules]` | load and validate the Sigma rules |
| `bastion replay {osquery,santa,unified_log} FILE` | run recorded logs through the pipeline into a scratch DB |

## Privacy

- Secrets are redacted before anything is written to disk.
- Process environment variables aren't collected.
- Raw events stay on the Mac in `/Library/Application Support/Bastion` (root-only; events
  14 days, detections 90).
- **What leaves the Mac:** when the agent layer is on, each detection and the results of
  the read-only queries an agent makes about it (process trees, file activity, binary
  history, already redacted) are sent to Anthropic's API for analysis. Traces stay in a
  local Phoenix container.
- Push notifications contain rule titles and counts only, never paths or command lines.
  Phase 2 and later use a self-hosted ntfy server reached over Tailscale; the Phase 1
  daily push defaults to the public ntfy.sh server.

## How I built this

<!-- DRAFT: Colin to rewrite in his own words; this is a starting point. -->

I designed Bastion and made its decisions; most of the code was written with Claude Code
as a pair programmer, which the commit history shows. My part:

- **Scope and threat model:** one personal Mac, with credential theft from developer and
  AI tooling and trojanized downloads as the main risks.
- **Autonomy model:** reversible containment runs on its own, anything permanent needs a
  passkey, and credentials and system settings stay manual.
- **Architecture:** a root daemon that is the only thing allowed to change the system, a
  signing gateway with Cedar policies between the models and the Mac, and typed, read-only
  queries for the agents.
- **Stack choices:** LangGraph after comparing frameworks, Claude Haiku for triage and
  Sonnet for review after comparing vendors, Phoenix for tracing, OrbStack for containers,
  a $25 a month budget.
- **Testing and review:** I ran the shadow week, labeled every alert, ran the trigger
  tests and evaluations on my Mac, and decided what to fix after each review.

I can walk through any file in this repo and explain why it works the way it does.

## Development

```bash
uv venv && uv pip install -e '.[dev]'
.venv/bin/pytest -q && .venv/bin/ruff check .
```

Tests run anywhere, with no macOS needed: sensors are replaced by recorded log lines, and
system commands by a fake runner.

## Roadmap

| Phase | Scope |
| --- | --- |
| 0–1 ✅ | Sensors, OCSF pipeline, redaction, Sigma rules, posture audit, shadow week ([review](docs/phase1-review.md)) |
| 2 ✅ | LangGraph orchestrator and three core agents, self-hosted ntfy, daily digest, tracing, read-only incident page |
| 3 ✅ | Action gateway with Cedar policies, signed commands, passkey approvals, undo and audit log; automatic containment on after the 14-day shadow period ([details](docs/phase3.md)) |
| 4 | Move to an Oracle Cloud VM over Tailscale, NATS JetStream, dead-man's switch, remaining agents |
| 5 | Validation with Atomic Red Team and prompt-injection tests, metrics, demo |

How it all fits together is in [docs/architecture.md](docs/architecture.md), and the original plan in [docs/plan.md](docs/plan.md). Design choices so far are recorded in [docs/decisions.md](docs/decisions.md), the Phase 1 shadow-week review in
[docs/phase1-review.md](docs/phase1-review.md), and every
problem hit so far, with its cause and fix, in [docs/issues-log.md](docs/issues-log.md).

## Licence

[MIT](LICENSE)
