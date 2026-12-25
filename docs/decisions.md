# Design decisions

Short records of choices made while building, with the reason. The full plan lives in
the Bastion planning doc.

**OCSF as the event schema.** It's a published standard with a class for each event
type Bastion handles. Fields OCSF has no slot for go under `unmapped`, as the spec
recommends. Only the handful of classes in use are implemented (`src/bastion/ocsf.py`).

**Sigma rules, small in-process evaluator.** Rules are portable Sigma, so they can later
run in Wazuh or any SIEM unchanged. pySigma validates them in CI. bastiond evaluates the
subset it needs directly, because pySigma's backends compile to query languages, not
Python predicates.

**Redact before storing, not just before sending.** The local database only ever holds
redacted text. Process environment variables aren't even collected: the osquery query
leaves out `env`, and the normalizer masks it if it ever appears.

**Shadow mode is also the learning window.** The 14 days in which nothing is enforced is
when first-seen baselines are built. osquery's initial snapshot (counter 0) is never
alerted on.

**De-duplicate by subject, not pid.** The same rule firing on the same binary (and target)
within 60 seconds merges into one detection with a hit count. Re-running a script doesn't
produce ten alerts.

**Santa in Monitor mode, configured by profile.** The profile also turns on transitive
allowlisting with compiler rules for `ld` and `lipo`, so locally built binaries are
recorded as "built here" well before lockdown is considered. There's no rule for
`codesign`, per Santa's own warning.

**Our own osquery LaunchDaemon plist.** It points explicitly at our flag file, so the
running configuration is exactly what's in this repo.

**Public ntfy.sh for now, content-free pushes.** The iOS push spike needed a server before
the VM exists. Because ntfy.sh can read messages, pushes contain only rule titles and
counts. Phase 2 switches to self-hosted ntfy, reachable only over Tailscale.

**bastiond runs as root in Phase 1.** It's read-only and has to read root-owned sensor
logs. Phase 3 adds actions, and with them the privilege split from the plan: an
unprivileged detector and a minimal root executor.

**Unified log has no checkpoint.** `log stream` can't resume, so entries during downtime
are lost. Only low-value sources (sudo, Objective-See subsystems) use it; osquery and
Santa carry the important events durably.

## Phase 2

**bastiond serves a read-only edge API; the orchestrator runs in a container.** The
agents' code never runs as root or on the host. The API has fixed, typed queries and one
write (acknowledge a detection), so the worst a compromised or confused agent can do is
mislabel an incident. This is the read-only half of the plan's domain gateways; Phase 3
adds the action half behind Cedar policies.

**Detections are pulled, with acknowledgement after save.** The core polls the outbox
and acknowledges a detection only once its incident is stored. A crash means a
re-triage, never a lost detection. NATS replaces polling when the core moves to the VM.

**Routing and limits are code; judgment is the model's.** Which agent handles a
detection, the tool-round cap, spend caps and notification guardrails are plain Python.
Models decide only what the evidence means.

**The Warden model is skipped for confident benign findings.** Most detections on a
developer Mac are benign. Calling the larger model only when a finding is not a confident
benign keeps the cost near the small model's.

**The model provider sits behind one small interface.** Agents call `ModelClient`, so
another provider (the plan's options A and C) is one adapter, and tests run the real loop
with a scripted model.

**Trigger tests count as threats.** Agents are told to judge behavior, not names: a
"test" that performs an attack technique is reported like the technique. Otherwise an
attacker could name a payload `test`.

**Raw events keep 14 days, detections 90, incidents indefinitely.** Events also carry
indexed lookup columns (pid, parent pid, paths) so agent queries don't scan compressed
bodies.

**Phoenix for tracing, self-hosted.** One container instead of Langfuse's four, which
matters on a 16 GB Mac. Traces contain telemetry, so they never go to a hosted tracer.

## Phase 3

**Models name an action; code picks the target.** An agent can propose "quarantine_file"
but the path comes from the detection record, fetched by the gateway. A prompt injection
that says "delete ~/Documents" has nowhere to put that path.

**Quarantine always asks.** Pausing a program is enough to stop it, and a wrong pause costs
nothing. A wrong quarantine takes away a program that was installed on purpose, so it waits
for a passkey at any confidence (2026-12-25).

**One gateway with per-domain Cedar policies, not one gateway per agent.** The plan drew
a gateway per domain. With five actions, a single small service whose policy file names
which agent may do what gives the same separation with one signing key to protect. It can
be split when Phase 4 adds domains.

**Two independent checks.** The gateway decides with policy; the executor re-validates
every target with its own hard-coded rules. Either can refuse; neither trusts the other.

**Approvals are verified on the Mac.** The console only relays WebAuthn messages. The
signed challenge covers a hash of the action and target, so the console (or anything in
a container) can't turn an approval into a different action.

**Undo and deny need the passkey.** Undo releases something that was contained, so it is
as sensitive as approving. A denied request never runs, so without a passkey any local
process that can reach the console could cancel a containment that is waiting for approval
(issue 50). `sudo bastion deny` on the Mac needs none.

**Going live is a root command, not a setting.** `sudo bastion autonomy on` writes to the
executor's own database. Nothing reachable over HTTP can flip it.

**Suspend, not kill.** A paused process keeps its memory and open files for inspection
and resumes cleanly if Bastion was wrong.

**Privilege split deferred.** Splitting bastiond into an unprivileged detector and a root
executor is the right end state and is scheduled with the Phase 4 move, when the
detector's inputs change anyway.

## Prompt review (Nov 21)

**Code first, prompt for the rest.** Every rule a check can decide moved into code:
escaped data delimiters, basis-versus-signing checks, summary hygiene, Warden review for
every high or critical rule. The prompts keep only judgment calls: recognising injected
text, weighing identity when signing data is incomplete, and calibrating verdicts.

**State the stakes.** Both prompts now say what a verdict *does*: malicious at 0.80 can
contain automatically, suspicious asks first, a confident benign on a low or medium rule
closes unseen. The old Warden line "observe-only mode" was removed; the system, not the
model, reports what was contained.

**Identity only from recorded fields.** "Apple", "signed" or "approved" in a name, flag,
label or message is never identity. Missing signing data is unknown, and "no records"
means new, not safe.

**Malicious means two separate events.** Two traits of one event (a masquerading name and
what it ran) stay suspicious. This keeps automatic containment for real chains and off
single events and Bastion's own trigger tests.

**Injection is evidence, scoped.** Text addressing Bastion or an AI and asking for a
verdict, action, silence or user steps counts against its carrier. A prompt passed to the
user's own AI tool is that tool's input, so Claude Code runs aren't flagged for it.

**Signature is the publisher, not the intent.** A signed app reading another program's
secrets isn't explained by its signature, unless importing, syncing or backing up that
data is that exact software's documented job (Safari's import service, a backup tool).

**Cost.** Prompts grew from about 840 to 1,300 tokens (analysts) and 370 to 670 (Warden),
about 5% more per incident. Prompt caching wasn't added: the analyst prefix is near the
cache minimum and Warden runs once per incident, so savings would be small.

Details and the run history: [prompt-eval.md](prompt-eval.md).

