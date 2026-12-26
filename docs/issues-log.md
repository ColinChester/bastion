# Issues log

A running record of the problems hit while building and running Bastion, what caused
them, and how they were fixed. Newest first. Add an entry whenever something breaks,
misfires or surprises us, even if the fix is "documented, working as intended".

Each entry: **Symptom** (what we saw), **Cause**, **Fix**, and where the fix landed.
Status is one of: fixed, mitigated, documented, open.

| # | Date | Area | Issue | Status |
| --- | --- | --- | --- | --- |
| 66 | 2026-12-25 | Tooling | A Phase 3 test passed on Linux but failed on the Mac's temp folder | fixed |
| 65 | 2026-12-25 | Install | Sharing only Phoenix's `/v1/traces` path still lets the server delete traces | fixed |
| 64 | 2026-12-25 | Agents | Phoenix's page, which shows the Mac's traces, loaded an analytics image and fonts from outside | fixed |
| 63 | 2026-12-25 | Install | Docker silently ignored `127.0.0.1` ports on an IPv6-only network | fixed |
| 62 | 2026-12-25 | Console, Install | `bastion console` opened T3 Code: both apps served on the Mac's Tailscale port 443 | fixed |
| 61 | 2026-12-25 | Agents, Push, Detection | A rejected API key stopped all analysis for three weeks without a push or a digest; new Claude Code, Antigravity and T3 Code versions filled the queue | fixed |
| 60 | 2026-12-25 | Collection, Detection, CLI, Core, Install | Full review: a long argument could stall bastiond, some secrets weren't redacted, arguments could fake Santa fields, reports followed symlinks as root, a failed ack lost the push, five missed command forms | fixed |
| 59 | 2026-12-25 | Actions, Push | A confident verdict could move an installed program without asking; an inconclusive finding on a high rule never alerted; the push hid a waiting approval | fixed |
| 58 | 2026-12-25 | Collection, Push | The log line after an oversized one could be dropped; live push always said "shadow mode, nothing was blocked" | fixed |
| 57 | 2026-12-25 | Detection, Agents | Working folder and unsigned programs' history missing for the analyst, lines lost from an emptied log, `bash -c "…" -` read as a stdin script, four rules' exclusions matched a name or part of a path | fixed |
| 56 | 2026-12-25 | Actions, Install | Quarantine swap message, deny/approve race, five Cedar protected paths missing, setup mode message, Tailscale fallback, `.dockerignore`, edge token file mode and script cleanup | fixed |
| 55 | 2026-12-25 | Core | Lost pushes on ntfy outage, re-asked denied deletes, hidden state DB errors, short gateway token fallback, follow-up limit, bad edge JSON, digest label and tool text | fixed |
| 54 | 2026-12-25 | Actions | A containment that timed out was reported as "nothing was done" | fixed |
| 53 | 2026-12-25 | Agents | One detection that always failed blocked every newer one | fixed |
| 52 | 2026-12-25 | Detection | The credential rule and two others trusted a program by part of its path, wherever it was | fixed |
| 51 | 2026-12-25 | Actions, Agents | File detections could not be contained: the program that touched the file was sent as "parent" | fixed |
| 50 | 2026-12-21 | Actions, Detection | Three bypasses from a code review: look-alike names escaped suspension, a fake `git` could read SSH keys unflagged, and any local process could deny an approval | fixed |
| 49 | 2026-11-29 | Detection | Claude Code keychain filter missed the native installer's real path, the desktop app's copy and the quoted item name (40 hits) | fixed |
| 48 | 2026-11-23 | Agents | First real-API synthetic eval: 47/51 (summaries quoting commands, inconclusive on empty tools, Warden prompt gaps) | fixed |
| 47 | 2026-11-23 | Detection | Keychain rule: git's gh credential helper and Claude Code's own login; parent shown as the shell, not gh | fixed |
| 46 | 2026-11-21 | Agents | Prompt review: injection-forgeable delimiters, stale "observe-only" Warden, high-rule benigns closing unseen, an inconclusive token theft | fixed |
| 45 | 2026-11-21 | Detection | OrbStack's docker CLI tripped the credential rule 1,904 times a day; keychain reads of the gh token from an unknown parent | mitigated |
| 44 | 2026-11-21 | Doctor | `doctor` warned "no ntfy topic configured" when bastiond pushes were off on purpose | fixed |
| 43 | 2026-11-21 | CLI | `bastion status` said "learning day: 22 of 14" after the baseline ended | fixed |
| 42 | 2026-11-21 | Tooling | oracle-inspect's first live runs: audit crashed, metric reads listed as writes, limits and budget failed | fixed |
| 41 | 2026-11-21 | Install | Oracle VM was unreachable: wrong image, size, key, no cloud-init, no public IP | fixed |
| 40 | 2026-11-12 | Install | GitHub ran the Oracle retry workflow once in 5 hours instead of 10 times | fixed |
| 39 | 2026-11-12 | Install | Phoenix asked for a login and silently dropped traces | fixed |
| 38 | 2026-11-12 | Install | Oracle workflow: "Must supply either a region or an endpoint" | fixed |
| 37 | 2026-11-11 | Console | Passkey enrollment on iPhone failed with "Cancelled" | fixed |
| 36 | 2026-11-11 | Install | Phase 3 setup script would have run a command from its closing message | fixed |
| 35 | 2026-11-11 | Agents | The worker was started without the action gateway, so nothing would be proposed | fixed |
| 34 | 2026-11-11 | Executor | One event with two detections contained the same target twice | fixed |
| 33 | 2026-11-11 | Detection | Merged file detections could keep the copy without the writing process | fixed |
| 32 | 2026-11-11 | Agents | First evaluation: agents called 28 of the trigger tests benign | fixed |
| 31 | 2026-11-11 | Agents | Warden review failed: Sonnet 5.5 rejects forced tool calls | fixed |
| 30 | 2026-11-11 | Tests | Core backlog test failed in CI only (same-millisecond race) | fixed |
| 29 | 2026-11-11 | Detection | A launch item that was removed and re-added never alerted again | fixed |
| 28 | 2026-11-11 | Detection / privacy | Browser updaters cleared quarantine; redaction hid commands but leaked auth headers | fixed |
| 27 | 2026-11-11 | Storage | Database reached 1 GB in 11 days | fixed |
| 26 | 2026-11-11 | Detection | GitHub CLI filter didn't stop the keychain alerts (2,587 hits) | fixed |
| 25 | 2026-11-11 | Detection | Shadow-week false positives: Safari import, .NET compiler, Zoom updater | fixed |
| 24 | 2026-11-11 | Sensors | Files created after osquery starts aren't watched | mitigated |
| 23 | 2026-11-10 | CI | GitHub Actions blocked by an account billing lock | fixed |
| 22 | 2026-11-10 | Process | A failed CI run was reported as passing | fixed |
| 21 | 2026-11-01 | Detection | Existing login items alerted as new (69 hits) | fixed |
| 20 | 2026-11-01 | Detection | GitHub CLI token reads tripped the keychain rule (55 hits) | fixed |
| 19 | 2026-11-01 | Detection | Listener baseline ballooned to 1,239 entries | fixed |
| 18 | 2026-11-01 | Detection | Setup script trips the security-tool tampering rule | documented |
| 17 | 2026-10-31 | CLI | `bastion report` without sudo crashed with a traceback | fixed |
| 16 | 2026-10-31 | CLI | Reports written under sudo were owned by root | fixed |
| 15 | 2026-10-31 | Daemon | A crashed collector would go unnoticed | fixed |
| 14 | 2026-10-31 | Doctor | `doctor` checked processes, not whether events arrived | fixed |
| 13 | 2026-10-31 | Detection | First batch of exec events skipped as a "snapshot" | fixed |
| 12 | 2026-10-31 | Detection | Same file write produced two detections | fixed |
| 11 | 2026-10-31 | Detection | Credential rule would fire on browsers and our own tools | fixed |
| 10 | 2026-10-31 | Collectors | Very long log lines could crash or stall readers | fixed |
| 9 | 2026-10-31 | Posture | Codex's own sign-in file flagged as a leaked secret | fixed |
| 8 | 2026-10-31 | Install | iTerm's Full Disk Access needs an iTerm restart | documented |
| 7 | 2026-10-31 | Install | osquery didn't pick up Full Disk Access until restarted | fixed |
| 6 | 2026-10-31 | Install | BlockBlock's installer asks for the password again | documented |
| 5 | 2026-10-31 | Install | Restarting a LaunchDaemon could fail with error 5 | fixed |
| 4 | 2026-10-31 | Install | Random topic generation would abort the setup script | fixed |
| 3 | 2026-10-31 | Detection | Interactive `curl … \| sh` was invisible to the Sigma rule | fixed |
| 2 | 2026-10-31 | Build | GitHub API unreachable when resolving sensor packages | mitigated |
| 1 | 2026-10-31 | Build | Small build and test failures during development | fixed |

---

## 66. A test depended on where the temp folder is

**Symptom.** `test_one_event_two_detections_one_action` failed on the Mac with one detection
instead of two, on `main` too. CI passed.

**Cause.** The test needs *Execution From a Temporary or Shared Folder* to fire, which covers
`/tmp`. pytest's folder is under `/tmp` on Linux but `/var/folders` on a Mac.

**Fix.** The fixture puts its test program in `/tmp` itself and removes it afterwards.

## 65. The shared traces path also allows deleting

**Symptom.** Found while sharing the Mac's ports for the AWS server. Over Tailscale,
`DELETE /v1/traces/<id>` on port 6006 reached Phoenix (it answered "Trace … not found"). Listing
and reading are refused with 404, as planned.

**Cause.** A Tailscale Serve path also matches everything below it. Phoenix has
`DELETE /v1/traces/<id>` and `POST /v1/traces/transfer` there, has no login, and accepts its own
numbered ids, which can be guessed. So a stolen server could delete every trace. A second Serve
entry for `/v1/traces/` can't block this: Tailscale replaces the first entry with it.

**Fix.** Before any server existed: Serve now points at a small filter
(`src/bastion/core/tracefilter.py`, port 6007 on the Mac) that passes on only `POST /v1/traces`,
without the caller's other headers or Phoenix's reply. Gate 3 now checks deleting too.

Tests: `test_nothing_else_reaches_phoenix`, `test_passes_on_new_traces_without_other_headers`.

## 64. Phoenix's page loaded things from outside

**Symptom.** Found while testing the update to Phoenix 23.2.0: its page adds an analytics
script from `static.reo.dev`. Version 21 already loaded an image from `static.scarf.sh`, and
both load Google's fonts. The page shows traces that contain telemetry from the Mac.

**Cause.** Phoenix turns telemetry on by default.

**Fix.** `PHOENIX_TELEMETRY_ENABLED` and `PHOENIX_ALLOW_EXTERNAL_RESOURCES` are `false` in the
compose file. With both, the page loads nothing from outside (compared in test containers).
Login stays off in 23.2.0 (issue 39), and the old traces survive the update. Neither the new
Phoenix nor ntfy 2.39.0 can go back to the old version on the same volume.

## 63. Ports on an IPv6-only Docker network

**Symptom.** With the server's compose file, the console and ntfy didn't answer on
`127.0.0.1`, and Docker reported no error.

**Cause.** Docker ignores IPv4 port bindings when a network has IPv4 turned off.

**Fix.** `deploy/docker-compose.aws.yml` publishes on `[::1]`. Tailscale Serve accepts that
address as a target.

## 62. The console's address opened another app

**Symptom.** `bastion console` printed the right host name, but the page was a T3 Code error.
Links in pushes and the approvals page went there too. `http://localhost:8787` still worked.

**Cause.** Tailscale Serve gives each port of the Mac's name to one app. Bastion used 443, the
default, and T3 Code's own Tailscale setting later claimed the same port.

**Fix.** The console has its own port, 8444. `setup-phase3.sh` moves an existing install:
it updates `deploy/.env`, Tailscale Serve and the executor's origin. Passkeys are tied to the
host name, so they keep working. `bastion console` now warns when something else, or nothing,
answers at its address.

Tests: `test_console_says_when_something_else_answers`,
`test_console_works_without_sudo_through_tailscale`.

## 61. Analysis stopped for three weeks and nothing said so

**Symptom.** The last incident was from Dec 4 and the last digest from Dec 5. On Dec 25, 513
detections were waiting, and the core's log repeated `401 invalid x-api-key` every 10 minutes.
Sensors and detections had kept working.

**Cause.** The Anthropic API key was no longer accepted. A model error made the loop skip the
digest, and nothing else reported it. A missing digest looks like a quiet day. About half of
the queue was three developer tools: Claude Code now runs from `versions/bundles/…` and also
reads the item "Claude Code", Antigravity's CLI reads its own test item, and T3 Code keeps tools
in `~/.t3`.

**Fix.** After 8 failed passes in a row (about 35 minutes) a push names the reason, once a day.
The count survives a restart. The digest goes out even when triage fails, and leads with it.
Claude Code's and Antigravity's exceptions match the whole command; T3 Code's is its folder, like
the other tools. The waiting detections were grouped and read by hand: all were known software.

Tests: `test_push_and_digest_say_when_analysis_has_stopped`,
`test_digest_is_sent_while_triage_is_failing`,
`test_newer_claude_code_and_antigravity_keychain_reads`.

## 60. Fixes from a review of the whole repo

**Symptom.** Found by reading and reproduced in tests, not seen on the Mac:
- One 64 KB command-line argument kept `redact` busy for about two minutes, and bastiond with it.
- Short `Basic` headers, other `Authorization` schemes, cookies, `curl -u` passwords, quoted
  passwords with spaces, Tailscale keys and PGP private keys were stored unredacted.
- A program's arguments could set fields Santa had left out, such as the team id. Santa's
  `sha256` was never read: it ended up inside `reason`.
- `sudo bastion report|posture --out` and `enable-edge-api --token-file` followed a symlink
  planted at the path, as root.
- If acknowledging a detection failed, its push and containment were never sent.
- `bash -o pipefail` and `bash /dev/stdin` weren't seen as reading a script from a pipe;
  `| /bin/sh`, `| sudo bash` and `bash <(curl …)` didn't match *Download Piped Into a Shell*
  (while `| shasum` did); `dseditgroup … -a name admin` and `launchctl kill` were missed.
- `bootstrap.sh` accepted a package signed by any Apple developer. `phoenix:latest` could change
  by itself. The Oracle workflow's public issue could contain resource ids.

**Cause.** Mostly patterns written for the common form of a command. The redaction patterns
could start at every character of a long word.

**Fix.** Each is fixed where it was. Redaction patterns now start only at the beginning of a
word or have a limit. Santa fields are read only up to `args=`. The CLI writes user files as the
user who ran sudo. The ack is the last step. The package's Team ID must be osquery's or North
Pole Security's, and Phoenix is pinned to the version already in use.

Tests: `test_long_arguments_stay_fast`, `test_secrets_a_command_line_can_carry`,
`test_santa_arguments_cannot_set_fields`, `test_report_is_written_as_the_sudo_user`,
`test_failed_ack_does_not_skip_the_push`, `test_download_piped_variants`.

## 59. Quarantine ran without asking, and quiet inconclusive findings

**Symptom.** Found in review, not seen on the Mac:
- *Malicious* at 80 % moved the program's file to the vault on its own, including programs
  installed under `/Users`.
- An *inconclusive* finding on a high or critical rule only showed up as a count in the digest.
- When one action ran and another was waiting for approval, the push only mentioned the first.

**Cause.** `sentry-auto-contain` covered both of Sentry's actions. `enforce_policy` had no
inconclusive case, so the model's own `notify` decided. `response_line` stopped at the first
kind of outcome it found.

**Fix.** Quarantine always waits for a passkey: the Cedar policy forbids it otherwise, and the
executor's `AUTOMATIC` list leaves it out, whatever a signed command says. Pausing a program
and disabling a launch item are still automatic. An inconclusive finding never gets a lower
severity than its rule, notifies at high or critical, and counts under "to review" in the
digest and the console. The push names what was done and what is waiting. The two prompts say
the same; the paid evaluation wasn't re-run for that one sentence.

Tests: `test_quarantine_waits_for_approval_even_if_marked_automatic`,
`test_autonomy_on_pauses_the_program_and_asks_before_moving_its_file`,
`test_inconclusive_high_findings_are_pushed`.

## 58. Line lost after an oversized one, and a stale push text

**Symptom.** When a log line longer than the 8 MB read cap ended inside a full read with no
other newline in it, the next line was dropped too. Separately, the daemon's `high_live` push
always said "shadow mode, nothing was blocked", even with autonomy on.

**Cause.** `FileTailer` judged "too long" by the size of the whole read, including the end of
the oversized line it had just skipped. The push text dates from Phase 1; the daemon doesn't
know what the executor did.

**Fix.** Judge only the unfinished line. Removed the claim from the push.

Test: `test_line_after_an_oversized_one_is_kept`.

## 57. Detection fixes from code audit

**Symptom.** Four issues in what Bastion records, detects and shows the analyst:
- The working folder was missing from every process the analyst saw, and
  `get_binary_history` never found the baseline entry of an unsigned program.
- After a log was emptied in place, its first new lines could be skipped.
- `bash -c "…" -` next to a `curl` was reported as a download piped into a shell.
- Exclusions in *Binary Executed From a Hidden Folder*, *LaunchAgent or LaunchDaemon
  Property List Written*, *New LaunchAgent, LaunchDaemon or Login Item* and *Quarantine
  Attribute Removed* also covered other programs: they matched a folder name anywhere in the
  path, a vendor's prefix on any plist or label, or an updater's name anywhere in a command.

**Cause.** `edge_api.brief` read `process.cwd`, but events store `process.working_directory`,
and `binary_history` looked up an empty team where the engine files `unsigned`. `FileTailer`
restarted at 0 when it saw the empty file but didn't save that, so a log that had grown past
the old offset by the next poll was read from the middle. `_reads_stdin` took a `-` or `-s`
anywhere as an option, even after `-c` code, where it is an argument to that code. The rule
exclusions had the weakness fixed in #52.

**Fix.** Read the right field and look up the same key the engine writes. Saved the reset
offset. `_reads_stdin` stops at the `-c` code (also `-lc` and similar), and still counts a
`-s` or `-` before it. Tied the exclusions to install locations:
- Tool and editor dot-folders count only directly under a home folder.
- Apple's launch items count only in Apple's system folders. Those of Bastion, osquery, Santa
  and BlockBlock count only at their own plist paths, and for a new item only if it runs that
  tool's own program. Zoom's updater has its own agents' file names.
- The Chrome and Firefox updaters are excluded only for clearing quarantine on their own app
  as the only target, and Chrome's only from its script in the temp folder.

A tool update that adds a new launch item will alert once; add its path to the filter.

Test: `test_analyst_sees_the_working_folder`, `test_binary_history_finds_the_baseline_entry`,
`test_tail_reads_every_line_after_the_log_is_emptied_in_place`,
`test_code_given_with_c_is_not_stdin`, `test_c_elsewhere_does_not_hide_a_stdin_read`,
`test_known_dot_folders_are_excluded_only_directly_under_home`,
`test_known_launch_plists_are_excluded_only_where_they_are_installed`,
`test_known_launch_items_are_excluded_only_where_they_are_installed`,
`test_vendor_names_in_other_launch_folders_still_fire`,
`test_quarantine_exclusions_are_only_for_the_browsers_own_update`.

## 56. Executor, policy and setup script fixes from code audit

**Symptom.** Eight issues in the executor, Cedar policy, CLI and setup/inspection scripts:
- A swapped file during a cross-disk quarantine could raise "it was put back" even when
  `os.rename` back failed.
- A deny racing an approval could overwrite an already-claimed `approved` row with `denied`.
- `policy/bastion.cedar`'s `protected-programs` rule omitted five prefixes that
  `ExecutorConfig.protected_path_prefixes` already protected (`BlockBlock.app`,
  `/Library/Objective-See/`, `/Library/SystemExtensions/`, and Tailscale's Homebrew Cellar
  directories).
- `bastion enable-executor` and `scripts/setup-phase3.sh` always printed "shadow mode" even
  when autonomy was already on.
- `scripts/setup-phase2.sh` could exit under `set -euo pipefail` if `tailscale status --json`
  failed instead of falling back to localhost.
- `.dockerignore` omitted `deploy/.env.gateway` and `deploy/.gateway-key`.
- `bastion enable-edge-api --token-file` wrote the file with default permissions before
  calling `chmod(0o600)`.
- `scripts/bootstrap.sh` left its downloaded package temp folder behind;
  `scripts/test-triggers.sh --no-wait` could leave an empty `~/.ssh`;
  `scripts/oracle-inspect.py cloud-guard` printed nothing when every returned problem was
  already closed.

**Cause.** Put-back errors were suppressed; `finish_approval` accepted `approved` even for
denials; the Cedar and executor protected lists had no test keeping them in sync; setup
messages assumed shadow mode; the Tailscale pipeline lacked `|| true`; `.dockerignore`
predated Phase 3; `Path.write_text` creates files with umask before `chmod`; and the three
scripts missed cleanup/empty-output cases.

**Fix.** When a swapped file can't be renamed back, kept it in the vault and said where. (A
copy back would run as root and could write through a symlink planted at the old path.) Added `only_pending=True` to `ExecStore.finish_approval` and used it
in `Executor._deny`. Added the five missing prefixes to `policy/bastion.cedar` and a test
comparing both lists and evaluating `Policy.decide`. Reported the real autonomy mode in
`cmd_enable_executor` and `setup-phase3.sh`. Added `|| true` to the Tailscale lookup in
`setup-phase2.sh`. Added `deploy/.env.gateway` and `deploy/.gateway-key` to `.dockerignore`.
Created the edge token file with `os.open(..., 0o600)`, `os.fchmod` and `os.fchown`. Added
temp-dir cleanup in `bootstrap.sh`, empty `~/.ssh` removal in `test-triggers.sh --no-wait`,
and a `shown` counter in `cloud_guard_report`.

Test: `test_failed_restore_during_quarantine_swap_keeps_the_file`,
`test_deny_racing_approval_cannot_overwrite_approved_record`,
`test_cedar_protects_every_executor_protected_prefix`,
`test_enable_edge_api_creates_token_file_with_0600_mode`,
`test_enable_executor_reports_real_autonomy_mode`,
`test_cloud_guard_all_resolved_prints_no_open_problems`.

## 55. Core reliability fixes from code audit

**Symptom.** Eight issues found in the core container and its gateway/edge boundaries:
- If ntfy was down, incident pushes were dropped, and that day's digest and spending-cap notice
  were marked sent and skipped.
- If a detection repeated within 10 minutes after a permanent delete approval was denied, the
  gateway asked for deletion again.
- `CoreStore.set_state` swallowed `sqlite3.Error`, hiding failures to save `triage_from_ms`,
  `last_digest_date` or `cap_notice_date`.
- `Worker.__init__` fell back to constructing a `GatewayClient` even when `core/cli.py`
  rejected a short gateway token, letting a short token bypass the check.
- `Gateway.follow_up` scanned only the newest 200 actions, so older contained items could not
  be sent for deletion from the console.
- `EdgeClient.query` did not catch bad JSON, non-object JSON or missing `"result"`.
- The daily digest labeled rolling 24-hour spend `"today"`.
- `get_process_activity` promised file events and outbound sockets, which are not indexed
  under `pid`.

**Cause.** Push return values were ignored and daily markers written before sending;
`Gateway.propose` ran `follow_up` even on `duplicate: True` executor responses;
`set_state` wrapped its execute in `contextlib.suppress(sqlite3.Error)`; the unused fallback
in `Worker.__init__` omitted the 32-character check and `_gateway` treated short tokens as
observe-only; `follow_up` used `list_actions(limit=200)` with no lookup by id; `query` lacked
the JSON checks `_exec` already had; and the digest label and tool description drifted from
the implementation.

**Fix.** Added a `pending_pushes` table and retry with backoff in `Worker` (paused during an
outage so triage isn't stalled, keyed by incident id so settled updates replace unsent pushes
without duplicates), and wrote `last_digest_date` / `cap_notice_date` only after a successful
send (or when ntfy is disabled). Skipped `follow_up` on duplicate executor replies. Removed
the error suppression in `CoreStore.set_state` (guarding only the loop's heartbeat write).
Removed the `GatewayClient` fallback in `Worker.__init__` and made `core/cli.py:_gateway`
exit when a non-empty gateway token is shorter than 32 characters (leaving an empty token as
observe-only because compose sets `BASTION_GATEWAY_URL`). Added `Executor.get_action` and
the `exec/action` edge query and used it in `Gateway.follow_up`. Validated JSON replies in
`EdgeClient.query`. Changed the digest spend label to `"in the last 24 h"` and corrected the
`get_process_activity` description.

Test: `test_failed_incident_push_is_retried_without_duplicates`,
`test_failed_cap_notice_and_digest_are_retried`, `test_set_state_surfaces_database_errors`,
`test_short_gateway_token_refused_and_no_worker_fallback`,
`test_edge_client_query_handles_bad_json`, `test_digest_labels_rolling_24h_spend`,
`test_process_activity_description_matches_what_it_returns`,
`test_repeated_detection_does_not_re_ask_denied_delete`,
`test_follow_up_finds_older_action_past_limit_200`.

## 54. A containment that timed out was reported as "nothing was done"

**Symptom.** If the Mac took longer than the core's timeout to pause a program or move a
file, the incident and the push said nothing was done, although the action could still finish.

**Cause.** The gateway treated every failed request to the executor as "nothing ran", and the
worker did the same for the gateway. That is only true if the request was never sent or was
refused, not after a timeout, a dropped connection or a server error.

**Fix.** `edge.never_ran` tells the two apart. A request that was sent but not answered is
`unknown`, and the push says the Mac didn't confirm it. On each later pass, `Worker.settle`
reads the executor's action and approval records, which already carry the incident id, and
stores the real result. If the incident notifies, one more push follows once none of its actions
is still unknown. An earlier action on the same target can settle it too, because the executor
answers a repeat with the earlier one. If the command has expired and there is no trace
of it, the action becomes `no_record`. It only reads: no command is sent again, and signing,
policy and the executor are unchanged. If the Mac can't be reached the action stays `unknown`.
Commit `fd76203`, wording and clock differences in the commit after it.

Test: `test_timeout_is_unknown_then_settles_on_what_really_happened`,
`test_lost_command_stays_unknown_until_it_can_no_longer_run`,
`test_earlier_request_does_not_settle_a_command_that_could_still_run`,
`test_only_requests_that_may_have_run_are_unknown` and the others in that section.

## 53. One detection that always failed blocked every newer one

**Symptom.** If triage of one detection failed every time, the worker kept retrying it and
never reached newer ones, while the console said "running".

**Cause.** `run_once` handled detections oldest first and any exception ended the pass, so the
next pass started with the same one.

**Fix.** A failed detection goes to the back of the queue and the pass carries on. After three
failed tries (the retries wait 1 and 20 minutes) it is saved as an incident headed "Not
analysed", with the error, and acknowledged. High and critical ones are pushed, and the daily
digest counts them as needing review. The console shows "running, N retrying" meanwhile. A
model error counts as a try only if the provider answered something in the same pass, so an
outage leaves everything waiting. Two limits: an outage that starts partway through a pass can
use up one try, and a lone detection the provider always refuses looks like an outage, so it is
retried until another one succeeds alongside it. It shows as retrying and blocks nothing.
Commit `fd76203`, the case of 100 waiting at once in the commit after it.

Test: `test_failing_detection_is_retried_then_set_aside_without_blocking`,
`test_many_failing_detections_do_not_starve_a_new_one`,
`test_a_full_page_of_waiting_detections_does_not_hide_a_new_one`,
`test_outage_that_starts_mid_pass_recovers`,
`test_provider_outage_never_sets_detections_aside`,
`test_model_error_partway_through_counts_against_the_detection`,
`test_detection_that_cannot_be_saved_is_still_set_aside`,
`test_console_shows_failing_and_set_aside_detections`.
## 52. Rule exclusions trusted part of a path, wherever it was

**Symptom.** A repo audit found that the credential-store rule's exclusions for browser
helpers and for our own security tools also covered programs outside those apps, so an
unexpected program could read a credential file without a detection.

**Cause.** #50 tied `filter_expected` to install locations, but `filter_helpers` and
`filter_security_tools` still matched their text anywhere in the path (`Image|contains`), and
`filter_expected` accepted a browser's or macOS service's name in any of its folders. A check
of the other rules found the same weakness in three exclusions: the temp-folder rule's for
Homebrew, and the keychain rule's for the GitHub CLI and for Claude Code.

**Fix.** Each of these exclusions is now tied to where that program is installed: Chrome and
Firefox to their own app bundles, macOS services to `/System/`, osquery and Bastion to their
`/opt/` folders, Santa to its app, Homebrew to `/opt/homebrew/` and `/usr/local/Homebrew/`, gh
to `/opt/homebrew/` and `/usr/local/`, and Claude Code to the home folder. The programs'
normal behaviour stays quiet, and every program the credential rule excludes has a benign
test. A browser or gh installed somewhere else will now alert; add its location to the filter.
Commits `53cbbc8` and the one that follows it (names in `filter_expected`, from review).

Test: `test_expected_programs_reading_credentials_stay_quiet`,
`test_every_excluded_program_has_a_benign_case`,
`test_excluded_program_copied_elsewhere_still_fires`,
`test_keychain_and_temp_exclusions_are_tied_to_install_locations`.
## 51. File detections could not be contained

**Symptom.** For a detection about a file, such as an unexpected program opening an SSH key,
the gateway answered "the detection has no target" to both `suspend_process` and
`quarantine_file`. The analyst was also told that the program which opened the file was the
"parent" of a process that wasn't shown.

**Cause.** In a file event, OCSF's `actor.process` is the program that touched the file. In a
process event it is the parent. `edge_api.brief` labelled it "parent" for both, so
`playbook.derive_args`, which takes its target from `subject.process`, found nothing. The
synthetic cases and the playbook test were written by hand with a `process`, so they passed.

**Fix.** `brief` sends the actor of a file event as `process`. The target is still the program
and never the file it touched, and the policy and the executor's checks are unchanged. File
events from FSEvents, which don't record a program, still have no `process` and no target.
The tests now build file detections through the real pipeline, and the program and file in each
synthetic file case are compared with what the edge API sends for the same event. (The cases
also give the program's signature, which file events don't carry; that isn't compared.)
Commit `07eb774`.

Test: `test_file_detection_names_the_program_that_touched_the_file`,
`test_credential_theft_contains_the_program_that_read_the_file`,
`test_system_program_that_read_a_secret_is_never_quarantined`,
`test_file_cases_name_the_program_the_way_the_edge_api_does`.

## 50. Look-alike names, a fake git and an unauthenticated deny

**Symptom.** A Dec 21 review of the repo found three ways round the safety checks, all
confirmed in the code:
1. `suspend_process` refused any program whose file name was on the protected list, so
   malware named `Finder` or `sshd` in `~/Downloads` could never be paused.
2. The credential-store rule trusted readers by file name alone (`Image|endswith: /git`),
   so a binary called `git` in `~/Downloads` could open `~/.ssh/id_*` without a detection.
3. The console's `POST /api/deny/{id}` needed no passkey. Any local process that could reach
   `127.0.0.1:8787` could cancel a containment request that was waiting for approval.

**Cause.** Names were treated as identity in two places, and deny was assumed harmless
because it "keeps containment in place", which is only true for undo requests, not for
containment that is still waiting.

**Fix.**
1. Protection now follows location only (`protected_path_prefixes`, which gained BlockBlock's
   app and Homebrew's Tailscale). A protected name elsewhere is paused like anything else and
   the action notes it is a look-alike.
2. `filter_expected` requires the tool to run from a system or package-manager location
   (`/usr/bin/`, `/System/`, `/Applications/`, `/opt/homebrew/`…) as well as match the name.
3. Deny is a passkey ceremony like approve and undo (`deny-options` and `deny` on the edge
   API, `/api/deny/{id}/options|verify` on the console). The root CLI still denies without
   one. The download-folder rule was also generalized to any folder named `*Downloads`.

Test: `test_lookalike_of_a_protected_name_can_be_suspended`,
`test_lookalike_tool_reading_ssh_key_still_fires`, `test_deny_needs_a_passkey`,
`test_any_downloads_folder_counts`, and the console flow in `test_phase3_flow.py`.

## 49. Claude Code keychain filter missed its real paths and the quoted item name

**Symptom.** The pre-autonomy review (`sudo bastion report --days 6`, Nov 29) still showed 40
`Keychain Secrets Read With the security CLI` hits from Claude Code reading its own
`Claude Code-credentials` item: 36 from `~/.local/share/claude/versions/2.1.326` and 4 from
the Claude desktop app's bundled copy under
`~/Library/Application Support/Claude/claude-code/2.1.331/<hash>/claude.app/Contents/MacOS/claude`.

**Cause.** Two gaps in #47's `filter_claude_code`, both from writing it against assumed
data instead of the recorded events. The path pattern expected `versions/<v>/claude`, but the
native installer keeps each version as a single file named after it (`versions/2.1.326`),
and it didn't know the desktop app's location. The command-line match expected
`-s Claude Code-credentials`, but the recorded command line quotes the item name
(`-s "Claude Code-credentials"`), so even a correct path wouldn't have matched. The tests
used an unquoted sample, so they passed.

**Fix.** The path pattern accepts `versions/<v>` and the desktop app's
`claude-code/<v>/<hash>/claude.app/Contents/MacOS/claude`; the command line may quote the item.
Look-alikes (another file under `versions/`, another binary in the app bundle, another
Application Support folder, another item from Claude Code's path) still fire. The report's
three samples were replayed through the rule: all filtered. The gh credential-helper sample
in the same report is already filtered by #47; it was probably recorded before that rule reached bastiond.

Test: `test_claude_code_reading_its_own_login_is_filtered`,
`test_claude_filter_is_only_for_its_own_item_and_locations` (quoted samples added).

## 48. First real-API synthetic eval: 47/51

**Symptom.** `bastion-core eval --synthetic` on the Mac (Haiku 5.5 / Sonnet 5.5 through the
API, real tool loop) passed 47 of 51, where the session-based runs had passed 51/51 twice:
T1, A7 and T10 failed hygiene (the analyst's summary was withheld by `safe_summary`), and A6
came back *inconclusive* with every tool returning no records. Not graded, but visible in the
report: Warden lowered 5 analyst *malicious* verdicts (fake password prompt, TCC write,
listener, signed app reading secrets, tool-result injection) to *suspicious*, and turned the
Backblaze backup's benign into suspicious.

**Cause.** In the real tool loop Haiku quotes the commands it investigated (`curl … | bash`,
`spctl --master-disable`) in the summary; the earlier runs, without a tool loop, didn't. The
inconclusive rule didn't say that empty tool results aren't broken telemetry. Warden's
prompt said it can't see tool results, so it discounted the analyst's tool-backed facts, and
it lacked the analyst prompt's import/backup exception for reading another program's data.
The eval report couldn't show a withheld summary, so the failing text was invisible.

**Fix.** Analyst prompt: the summary never contains a command, flag, pipe, link or domain,
even quoted (quote them in the reasoning), with examples; "tools that return no records are
not broken telemetry". Warden: facts the analyst attributes to a named tool count as
recorded evidence unless they contradict the detection; the import/sync/backup exception.
The eval report now prints the withheld or unsafe summary. Session-based regression run v5:
51/51. Real-API re-run on the Mac (Nov 23, `ffb031d`): **51/51**, $0.56.

Test: `test_withheld_summary_is_kept_for_the_eval_report`; the synthetic set itself.

## 47. Keychain rule: git's gh credential helper and Claude Code's own login

**Symptom.** 14 `Keychain Secrets Read With the security CLI` hits on Nov 23: 10 from
`…/.vscode/extensions/anthropic.claude-code-2.1.330-darwin-arm64/resources/native-binary/claude`
(`auth status --json`) reading `Claude Code-credentials`, and 4 reads of `gh:github.com`
whose parent was `/bin/sh` or `/bin/bash` with command line
`/bin/sh -c /opt/homebrew/bin/gh auth git-credential get …`. The 3 hits of Nov 21 (#45) were
the same.

**Cause.** git's credential helper is `!gh auth git-credential`, which git runs through
`sh -c`; gh then reads its token. The recorded parent of `security` is the shell, not gh, so
`filter_gh_cli` (parent ends with `/gh`) never matched. On Nov 21 this log said a shell
exec-ing into gh would be recorded as gh; in practice the shell was what got recorded, and
the parent command line (added to the report in #45) is what showed it. Claude Code keeps
its login in the keychain and nothing filtered it.

**Fix.** `filter_gh_git_credential_helper`: parent `/bin/sh|bash|zsh` whose whole command
line matches `sh -c [/opt/homebrew/bin/|/usr/local/bin/]gh auth git-credential …` (no `;`,
`&&`, pipes, `$( )` or redirects allowed after it), reading only `gh:github.com`.
`filter_claude_code`: `Claude Code-credentials` read by `claude` from Claude Code's install
locations only. Anything chained onto the helper, a gh from another folder, or another
item read by the same binary still fires.

Test: `test_git_credential_helper_token_read_is_filtered`,
`test_spoofed_helper_parents_still_fire`, `test_claude_code_reading_its_own_login_is_filtered`,
`test_claude_filter_is_only_for_its_own_item_and_locations`.

## 46. Prompt review: forgeable delimiters, stale "observe-only" Warden, high-rule benigns closing unseen, an inconclusive token theft

**Symptom.** A review of the agent and Warden prompts against 40 synthetic cases (then 51)
found:
- the analyst called the Nov 21 `bash → security find-generic-password -s gh:github.com`
  read *inconclusive* (0.40), not suspicious;
- Warden told the user "nothing was blocked (observe-only mode)" in 3 of 9 summaries,
  which will be false once autonomy is on;
- `untrusted(...)` passed `</untrusted_detection>` inside a command line through
  unchanged, so recorded text could close the data block and pose as instructions;
- a confident benign finding (≥ 0.75) closed without Warden even on high-severity rules,
  so one misled analyst could silence credential theft;
- no rule tied "Apple" or "signed" to recorded signing fields, and nothing calibrated
  malicious against the 0.80 automatic-containment line.
During the loop, two more: the first summary filter treated any `sudo ` as a command (it
would have discarded a correct "a shell started by sudo…" summary), and a rule against
reading other programs' secrets first caught Safari's own import service.

**Cause.** The prompts were written for Phase 2 (observe-only) and tested on real
detections only, which contain no attacks on the models themselves.

**Fix.** Prompts rewritten (see `docs/architecture.md` and `docs/prompt-eval.md`).
In code: `<`/`>` JSON-escaped inside untrusted data; `benign_basis` checked against the
detection's signing data; links stripped and command-bearing summaries replaced; Warden
always reviews high and critical rules. A synthetic case set and
`bastion-core eval --synthetic` were added. Two consecutive full runs passed 51/51.

An independent review of the guard code then found, and these were fixed before commit:
headlines (the lock-screen text) skipped the link/command check; `/System/Volumes/Data/…`
and `/System/../…` passed as Apple paths; a high-rule benign still closed when Warden
couldn't run (spend cap, invalid replies), which now becomes suspicious; the command filter
missed `sh -c`, `bash <(curl …)`, `python3 -c`, `| /bin/sh`, `.command` files and
fullwidth or zero-width look-alikes (text is NFKC-normalised first); the withheld-summary
text pointed the user at the unfiltered reasoning; validation errors echoed model input
unwrapped. Kept as a documented limit: a `developer_toolchain` basis can't be checked
against signing data, since Homebrew and npm binaries are unsigned.

Test: `tests/test_prompt_hardening.py` (delimiters, summaries and headlines, look-alikes,
basis checks and path tricks, Warden unavailable on a high rule, prompt size, case set,
replay through the real agent loop), `test_high_severity_benign_always_gets_a_second_model`.

## 45. OrbStack's docker CLI tripped the credential rule 1,904 times a day; gh token read from an unknown parent

**Symptom.** Day 11 of the Phase 3 shadow period: `Credential Store Opened by an Unexpected
Process` had one detection with 1,904 hits in 24 h, all
`/Applications/OrbStack.app/Contents/MacOS/xbin/docker-tools -> ~/.docker/config.json`
(sample: `docker context ls --format {{json .}}`). Separately, `Keychain Secrets Read With
the security CLI` fired 3 times on `security find-generic-password -s gh:github.com -wa
<user>`, the GitHub CLI's own token read, which the rule filters only when the parent is `gh`.

**Cause.** OrbStack ships its docker CLI as one multi-call binary named `docker-tools`, so
the rule's `Image|endswith: '/docker'` filter never matched it; the Bastion stack runs in
OrbStack, and its tooling polls `docker context ls`. For the keychain hits, something other
than `gh` read the gh token. The review report showed only `/usr/bin/security` as the
subject, so the parent couldn't be seen.

**Fix.** `filter_orbstack_docker`: images under `/Applications/OrbStack.app/Contents/MacOS/`
reading a path ending `/.docker/config.json`, and nothing else, so OrbStack opening an SSH
key or browser cookies still fires. The keychain rule is unchanged on purpose: the same
command from any other parent is what a token stealer runs. `bastion report` now shows
`parent => process` for process rules, so the parent can be identified before deciding.
Status stays "mitigated" until the parent is known.

Follow-up the same evening: the parent was `/bin/bash`. That is not bash exec-ing into `gh`
(the process cache keeps the later exec for a PID), so a bash process ran `security`
itself. The report now also prints the parent's command line under each sample, which
names the script or app.

Test: `test_orbstack_docker_reading_its_config_is_not_a_credential_theft`,
`test_gh_token_read_needs_gh_as_the_parent`, `test_report_shows_the_parent_of_a_process_rule`.

## 44. `doctor` warned "no ntfy topic configured" when bastiond pushes were off on purpose

**Symptom.** `sudo bastion doctor` showed `[WARN] notify no ntfy topic configured`, with the
fix "Set notify.ntfy_topic in config.toml". Taken at face value (and Claude did, at first),
that suggests pointing bastiond at the self-hosted ntfy, which would duplicate the
orchestrator's alerts and digest.

**Cause.** `setup-phase2.sh` runs `bastion enable-edge-api --quiet-bastiond-pushes`, which sets
`notify.mode = "off"`: from Phase 2 on, the orchestrator sends the pushes and the digest. The
doctor check treated "mode off" and "no topic" as the same case and printed the topic message
for both.

**Fix.** `mode = "off"` is now `[OK] bastiond pushes off (the orchestrator sends alerts and
the digest)`. The warning only appears when pushes are on and the topic is empty.

Test: `test_doctor_notify_off_is_not_a_warning`.

## 43. `bastion status` said "learning day: 22 of 14" after the baseline ended

**Symptom.** On day 22 after install, `sudo bastion status` printed `learning day: 22 of 14`.

**Cause.** The status line printed the raw day count against the 14-day first-seen baseline
with no case for "finished". The daily summary already hid the line after day 14.

**Fix.** `status` now prints `learning: done (14-day baseline complete; installed N days ago)`
after the baseline. Cosmetic: nothing used the number beyond display.

Test: `test_status_learning_line_after_the_baseline`.

## 42. oracle-inspect's first live runs: audit crashed, metric reads listed as writes, limits and budget failed

**Symptom.** The first `all` run (run 1, Nov 21) stopped with `TypeError: unsupported format
string passed to NoneType.__format__` in the audit section. Before the crash, 60 audit lines
were mostly `SummarizeMetricsData`. `limits` printed only the OCI CLI's API-key label warning.

**Cause.** The fake `oci` in the tests always returned complete events, but real audit
events can carry `null` fields (`response.status`, `event-time`), and `dict.get(key, "?")`
returns `None` when the key is present with a null value. Metric queries from the console
are POSTs, so the GET/HEAD filter kept them. A1 limits are per availability domain and the
query sent none when there was no VM; the error shown was the first stderr line, which was
the CLI's key-label warning.

**Fix.** Every field that is formatted or sorted now falls back with `or` instead of a
`get` default. Audit also drops events whose names are reads (`Get…`, `List…`,
`Summarize…`, `Search…`, `Request…`) and shows at most the newest 100. `limits` uses the
VM's availability domain, or checks every one when there's no VM. Error messages skip
`Warning:` lines and prefer the line with the error code, and the workflow sets
`SUPPRESS_LABEL_WARNING`.

The second run (run 2) showed two more: `budget` said only `oci exited 2`, because the CLI
spells the command `budgets budget budget list` and its usage error went unshown; and
`cloud-guard` showed only `ServiceError:`, because the CLI prints the error's JSON body on
the following lines. The budget command is fixed, errors now include stdout when stderr is
empty, and a `ServiceError` is shown as `code (status): message`. Every command and flag
the script uses was then checked against `--help` of the pinned oci-cli 3.96.2.

Two more from the same session: queuing three queries at once cancelled the middle one,
because a concurrency group keeps only one pending run (the group is gone; runs are
read-only). And `job-log` needed a full job OCID that `stack` deliberately shortens, so it
now takes `latest`, `latest-apply` or `latest-plan`. A tenancy without Cloud Guard answers
404, which `watch` now reports as a notice instead of failing every day.

Test: `test_audit_handles_missing_fields_and_drops_reads_sent_as_post`,
`test_limits_without_a_vm_checks_every_availability_domain`,
`test_errors_show_the_real_message_not_the_cli_key_warning`,
`test_service_errors_show_code_and_message`, `test_budget_uses_the_cli_command_that_exists`,
`test_job_log_latest_apply_resolves_the_newest_apply`, `test_watch_treats_cloud_guard_off_as_a_notice`.

## 41. Oracle VM was unreachable: wrong image, size, key, no cloud-init, no public IP

**Symptom.** `oracle-provision` created `bastion-vm` on Nov 13 and stopped, but the VM never
joined Tailscale. `ssh -i ~/.ssh/bastion_vm ubuntu@<ip>` failed with `Permission denied
(publickey)` and no passphrase prompt; `opc@` failed the same way. The console showed `opc`
as the login user.

**Cause.** Several at once, all in the Resource Manager stack, which had been made with
"Save as stack" from the Create instance page and kept the console's defaults:
- the image was Oracle Linux (hence `opc`), not Ubuntu 24.04, and the shape was 1 OCPU /
  6 GB, not 2 / 12;
- `metadata` had no `user_data`, so cloud-init (Tailscale, Docker) never ran;
- `assign_public_ip = false` with only an internet gateway, so the VM had no route out
  and couldn't have installed Tailscale anyway;
- its SSH key (`SHA256:UR23D3…`) no longer matched `~/.ssh/bastion_vm` (`SHA256:evvIOa…`):
  the key pair was regenerated on the Mac after the stack was made, so the matching private
  key was gone.
Nothing checked the stack before the workflow applied it, and the workflow only confirms
that an instance with the right name exists.

**Fix.** The stack's Terraform was rewritten (kept in the gitignored
`deploy/vm/stack.local/`): an `oci_core_images` lookup for the newest Ubuntu 24.04 A1 image,
2 OCPU / 12 GB, a public IP, `ssh_authorized_keys` from `bastion_vm.pub`, `user_data` from
`cloud-init.local.yaml` with a 30-day reusable Tailscale key, and `lifecycle.ignore_changes`
on image and metadata. The wrong VM was terminated and the workflow re-enabled.
`docs/oracle-vm.md` now lists the fields to verify in the stack and says to read a Plan
first. New: the read-only `oracle-inspect` workflow, whose `check` query reports each of
these mismatches in one run, and whose daily `watch` keeps checking.

Test: `test_check_flags_every_problem_the_nov_13_vm_had`,
`test_check_catches_an_unreplaced_tailscale_placeholder`, plus the redaction tests in
`tests/test_oracle_inspect.py`.

## 40. GitHub ran the Oracle retry workflow once in 5 hours instead of 10 times

**Symptom.** With a `7,37 * * * *` schedule, `oracle-provision` ran once between 06:49
and 14:39 UTC, so the VM was tried about every 5 hours instead of every 30 minutes.

**Cause.** GitHub's scheduled triggers are best effort: under load it delays and drops
them, and small or quiet repositories are hit hardest. A design that does one attempt
per trigger inherits every dropped trigger.

**Fix.** Each run now loops itself (`scripts/oracle-provision-loop.sh`): an attempt every
10 minutes for up to 5 hours, stopping at once on success or a setup problem. The
schedule is hourly and only has to start the next long run; with the concurrency group, a
trigger that fires during a run waits instead of overlapping. Public-repo Actions minutes
are free, so long runs cost nothing.

Test: `test_loop_keeps_trying_through_capacity_errors`, `test_loop_stops_as_soon_as_the_vm_exists`,
`test_loop_stops_on_a_setup_problem`.

## 39. Phoenix asked for a login and silently dropped traces

**Symptom.** Opening http://localhost:6006 showed a Phoenix sign-in page, and there were
no credentials anywhere in Bastion's setup.

**Cause.** The compose file used `arizephoenix/phoenix:latest`. Phoenix's 2 November
2026 release turns authentication on by default whenever it listens on a non-loopback
address, which it always does inside a container. With auth on, Phoenix also rejects
OTLP traces that carry no API key, so the core's traces were being refused (tracing
failures are logged as warnings and never block triage, which is why nothing else broke).

**Fix.** `PHOENIX_ENABLE_AUTH=false` in the compose file. Phoenix is reachable only from
the compose network and from 127.0.0.1 on the Mac, so a login adds nothing. Traces sent
while auth was on are lost.

## 38. Oracle workflow: "Must supply either a region or an endpoint"

**Symptom.** The first real run of `oracle-provision` ended with `result: error -
listing instances failed: ValueError: Must supply either a region or an endpoint`.

**Cause.** The `OCI_REGION` secret reached the runner empty (not created, or created
under a slightly different name). GitHub passes a missing secret as an empty string, so
the config file had `region=` with nothing after it. The workflow only skipped when the
stack and key secrets were missing, so it ran with a half-filled config, and the script
classed the error as "unexpected" (keep retrying) rather than a setup problem.

**Fix.** The workflow now checks every secret first and names any that are missing or
malformed (a `region=`/`user=` prefix, a key without its BEGIN line, an ID that isn't an
OCID). The script treats region/config errors as setup problems.

Test: `test_setup_problems_stop_retrying` (region case).

## 37. Passkey enrollment on iPhone failed with "Cancelled"

**Symptom.** The Mac's passkey enrolled fine; on the iPhone, Create passkey showed
"Cancelled." immediately, without a Face ID prompt.

**Cause.** Safari only opens the passkey sheet when the WebAuthn call starts directly
from a tap. The console first fetched the options from the Mac, then called WebAuthn,
which loses the tap; Safari refuses with `NotAllowedError`, which the page showed as
"Cancelled". Approve and Undo had the same pattern. Headless Chromium, used for the
browser test, doesn't enforce this, so the test passed.

**Fix.** Every passkey step now takes two taps: the first fetches the options, the
second calls WebAuthn with nothing before it. Error messages now distinguish a blocked
prompt, an already-registered device and a wrong address.

## 36. Phase 3 setup script would have run a command from its closing message

**Symptom.** Caught by shellcheck before the script was ever run: the "what next" text at
the end of `setup-phase3.sh` contained a command in backticks.

**Cause.** The message is an unquoted heredoc, where backticks are command substitution.
Printing the help text would have executed `sudo bastion actions`.

**Fix.** Backticks removed from the heredoc. Shellcheck now also runs locally before
committing (it already ran in CI).

## 35. The worker was started without the action gateway, so nothing would be proposed

**Symptom.** Found while wiring the containers, before release: `bastion-core web` built
a gateway client, but `bastion-core run` (the worker that proposes actions) did not.
Phase 3 would have looked healthy and never proposed anything.

**Cause.** The gateway client was constructed inline in one command instead of in a
shared helper. The flow tests built the worker by hand, so they didn't cover the CLI.

**Fix.** One `_gateway(settings)` helper used by `run`, `web` and `check`.

Test: `test_worker_and_console_share_one_gateway_switch`.

## 34. One event with two detections contained the same target twice

**Symptom.** In the first end-to-end test, a binary run from a temp folder raised two
detections. The second incident paused the already-paused process again and reported the
quarantine as "refused" because the file was already in the vault.

**Cause.** The executor treated every command as new. Several rules firing on one event
is normal (#12), so duplicates would have been routine, used up the hourly limit and
inflated the shadow-mode review.

**Fix.** The executor answers a repeat of the same action on the same target with the
earlier result: within 10 minutes for automatic and shadow actions, and for as long as an
identical approval request is still pending.

Test: `test_one_event_two_detections_one_action`.

## 33. Merged file detections could keep the copy without the writing process

**Symptom.** In the second evaluation, the Zoom updater's plist write was the one
inconclusive case: "nothing shows which process wrote it".

**Cause.** The same write arrives from FSEvents (no process) and Endpoint Security (with
the process), and the two merge into one detection (#12). The stored finding was
whichever came first, here the FSEvents copy.

**Fix.** When a merge brings in a copy that names the writing process and the stored one
doesn't, the stored finding is replaced with it.

Test: `test_merged_file_detection_keeps_the_copy_that_names_the_writer`.

## 32. First evaluation: agents called 28 of the trigger tests benign

**Symptom.** The first real `bastion-core eval` scored 14 of 46 correct: 28 missed
threats, 0 false alarms, 4 inconclusive, $0.60 spent. Every miss was a trigger-test
detection called benign, with reasoning like "a stand-in binary in Bastion's repo,
launched by the test-triggers script from your own terminal". All benign cases (GitHub
CLI, Safari import, updaters) were called correctly.

**Cause.** The agents explained the behavior by who ran it and what it was called, even
though the prompt said to judge behavior, not names. That reasoning is a real bypass:
"launched from the user's terminal" is exactly how pasted-command attacks run, and an
attacker can name a payload anything. Prompt rules alone weren't enough for Haiku 5.5.

**Fix.**
- Findings now carry `benign_basis`. Only `os_component`, `signed_vendor_software` or
  `developer_toolchain` (what the software is) can support a benign verdict; a benign
  verdict resting on `user_initiated`, `security_test` or anything else is turned into
  `suspicious` in code, at the rule's severity.
- Prompts call out the pasted-command pattern, and treat binaries named after system
  tools but not the genuine Apple ones as masquerading (T1036).
- `bootstrap-restart-osquery` relabeled from benign to threat: stopping osquery is worth
  flagging when nothing proves who did it.

Tests: `test_benign_needs_a_basis_that_names_what_the_software_is`,
`test_confident_benign_test_explanation_still_flags`. Re-run on the Mac: 45 of 46
correct, 0 missed threats, 0 false alarms ([phase2-eval.md](phase2-eval.md)).

## 31. Warden review failed: Sonnet 5.5 rejects forced tool calls

**Symptom.** The first real run of `bastion-core eval` crashed in the Warden review step:
`BadRequestError: 400 … tool_choice: type "tool" and "any" are not supported for this
model`.

**Cause.** Warden asked Sonnet 5.5 for its decision with `tool_choice: {"type": "tool"}`.
Anthropic's docs list Sonnet 5.5 (and Opus 5.5, Fable and Mythos 5.x) as models that
reject forced tool use. Tests didn't catch it because the scripted model accepts any
request. Separately, one failed call ended the whole evaluation.

**Fix.**
- `build_request` only forces a tool on models that support it. For the others it offers
  just that one tool with `tool_choice: auto`.
- Warden asks once more if the model answers in text or sends an invalid decision.
- The evaluation records a failed call as `ERROR` for that case and carries on.

Tests: `test_forced_tool_requests_match_what_each_model_accepts`,
`test_warden_answering_in_text_is_asked_again`,
`test_eval_records_model_errors_instead_of_crashing`.

## 30. Core backlog test failed in CI only (same-millisecond race)

**Symptom.** `test_old_detections_are_not_triaged_by_default` passed locally and failed
on GitHub Actions for commit `39484af`.

**Cause.** The test seeds a detection, then starts the worker, which skips detections
older than its first start. On the faster CI runner both happened in the same
millisecond, and the cutoff comparison is inclusive.

**Fix.** The test waits 20 ms before starting the worker. Production behavior is
unchanged: a detection created in the very millisecond the core first starts is triaged,
which is harmless.

## 29. A launch item that was removed and re-added never alerted again

**Symptom.** The second trigger-test run passed 15 of 16. *New LaunchAgent, LaunchDaemon
or Login Item* missed, though it had passed in the first run.

**Cause.** The seen-before baseline from #21 remembered the decoy plist from run 1
forever. That's also a real gap: an attacker (or reinstall) re-adding a previously
removed item would stay silent.

**Fix.** Removals are recorded. An item that was gone for 10 minutes or more and comes
back counts as new again; a remove and re-add moments apart is osquery flicker and
stays quiet.

Test: `test_launch_item_removed_then_readded_later_alerts_again`.

## 28. Browser updaters cleared quarantine; redaction hid commands but leaked auth headers

**Symptom.** *Quarantine Attribute Removed* fired on
`xattr -d -r com.apple.quarantine "/Applications/Google Chrome.app"`, which Colin hadn't
run, and on the same command for Firefox. While looking up the parents, a stored
command line read `gh auth [REDACTED] get`.

**Cause.**
- The quarantine hits were the browsers' own updaters. For Chrome it was GoogleUpdater's
  `.keystone_install` script; for Firefox, `org.mozilla.updater`.
- The `secret_assignment` redaction treated any space after a secret-sounding word as
  `key value`, so `auth git-credential` lost `git-credential`.
- The same pattern also consumed the scheme word in `Authorization: Bearer <token>`.
  The specific bearer pattern then no longer matched, and the token itself was left
  visible. `Basic` credentials were never covered.

**Fix.**
- Narrow filters for each updater: the parent script or binary, plus the browser's own
  path. Running the same command by hand still alerts.
- A space now counts as a separator only after a command-line flag (`--token abc`).
- Auth scheme words are skipped so the token after them is redacted, and `Basic` was
  added to the bearer pattern.

Tests: `test_browser_updaters_clearing_quarantine_are_benign`,
`test_auth_header_values_are_redacted_not_the_scheme`,
`test_plain_words_after_secret_words_stay_readable`.

## 27. Database reached 1 GB in 11 days

**Symptom.** `bastion.db` was 986 MB after 11 days: about 434,000 osquery and 407,000
Santa events, roughly 90 MB a day. At the 30-day retention that heads for about 2.7 GB.

**Cause.** Every exec is stored twice (osquery and Santa each record it), plus
Endpoint Security open events on watched credential files. Detections need only a
fraction of that history.

**Fix.** Separate retention: raw events 14 days (`retention_days`), detections 90 days
(`detection_retention_days`). SQLite reuses freed pages, so the file levels off around
1.3 GB instead of shrinking. Existing installs keep whatever `retention_days` their
`config.toml` sets, so change it there to apply.

Test: `test_detections_outlive_events`.

## 26. GitHub CLI filter didn't stop the keychain alerts (2,587 hits)

**Symptom.** The shadow-week report still showed *Keychain Secrets Read With the
security CLI* firing 2,587 times on `security find-generic-password -s gh:github.com -wa
ColinChester`, despite the `filter_gh_cli` added in #20.

**Cause.** Claude Code polls `gh` in the background (`gh auth token`, `gh issue list`),
and gh reads its token through `security` each time. The filter was right, but osquery
logs execs in 10-second batches and joins the parent from the live process table. By
then gh had exited, so the parent path was empty. Bastion's process cache didn't help,
because only osquery's exec events filled it and the batch wasn't in exec order.
Santa's log, written within a second, had gh's exec just before each `security` call.

**Fix.**
- Santa exec events also fill the process cache, so osquery's later copy of a child
  finds its parent.
- The process query is ordered by `eid`, so parents come before children in a batch.

Test: `test_gh_parent_resolved_from_santa_before_osquery_reports_child`, built from the
real Nov 11 sequence.

## 25. Shadow-week false positives: Safari import, .NET compiler, Zoom updater

**Symptom.** The Nov 11 review showed three benign patterns:
- Safari's built-in browser-import service (`com.apple.Safari.BrowserDataImportingService`)
  opened Chrome's `Login Data` and Firefox's `logins.json`.
- The .NET NativeAOT compiler (`ilc`) ran from `~/.nuget/packages/`, a hidden folder,
  during a local build.
- Zoom's updater wrote `us.zoom.updater.gui.501.app.terminate.update.plist`.

**Fix.** Narrow filters for each. The Safari filter requires the exact system path
inside the Safari Cryptex, so a look-alike binary elsewhere still alerts. The report now
pre-marks trigger-test hits (`build/decoys/`, `bastion-test`) as real, since they're
the labeled true positives.

Tests: `test_safari_import_service_reading_browser_logins_is_benign`,
`test_nuget_compiler_in_hidden_folder_is_benign`, `test_zoom_updater_plist_is_benign`,
`test_report_marks_trigger_test_hits_as_real`.

## 24. Files created after osquery starts aren't watched

**Symptom.** The first trigger test passed 14 of 16. *Credential Store Opened* and
*Shell Startup File Modified* missed.

**Cause.** osquery resolves its watched-file patterns when it loads its config.
- The test's `~/.ssh/id_bastion_test` was created afterwards. FSEvents (which watches
  the folder) logged it being created, but Endpoint Security never reported it being
  opened, because the file wasn't on the resolved list.
- `~/.zlogin` didn't exist at all, so nothing watched it.

Files that already exist when osquery starts are covered: the same report has a real
Endpoint Security open event on Chrome's `Login Data`.

**Fix.**
- `--config_refresh=600` makes osquery reload its config every 10 minutes, which should
  pick up files created since. This needs confirming on the Mac.
- The trigger test creates its files, restarts osquery, then reads and writes them, so
  it tests the rules rather than this timing.

**Remaining gap.** A brand-new shell profile, or a new key that's read within 10 minutes
of being created, can still be missed. Real attacks usually append to an existing
`~/.zshrc` or read existing keys, which are covered.

## 23. GitHub Actions blocked by an account billing lock

**Symptom.** The CI run for `b6d5035` failed in 2 seconds with no logs.

**Cause.** GitHub refused to start the job: "The job was not started because your account
is locked due to a billing issue." The code itself is fine. Running the same CI steps
(ruff, pytest, `bastion rules`, shellcheck) on a clean clone passes: 114 tests, 15 rules,
0 errors.

**Fix.** Colin resolved the billing issue on Nov 10. Runs from then on pass. (Public
repos don't use paid Actions minutes, but a locked account can't start any jobs.)

## 22. A failed CI run was reported as passing

**Symptom.** On Nov 7, Claude reported CI as passing for `b6d5035`, but that run had
failed (#23).

**Cause.** The wait loop read "the newest run" a few seconds after pushing, before GitHub
had registered the new run, so it checked the previous commit's successful run.

**Fix.** Look up the run for the pushed commit's SHA (`gh run list --commit <sha>`) and
wait for that one, retrying until it exists.

## 21. Existing login items alerted as new (69 hits)

**Symptom.** The first day's review showed 69 *New LaunchAgent, LaunchDaemon or Login
Item* hits for apps that had been installed for months, some several times.

**Cause.** osquery's first scheduled run took its snapshot before Full Disk Access was
granted, so it couldn't see most background items. Once access was granted, everything
it could now see came through as "added" with a non-zero counter, which Bastion treated
as genuinely new. Volatile columns in the queries (`status`, `disabled`, `keep_alive`)
could also make an unchanged item reappear.

**Fix.**
- Bastion remembers every launch item it has ever seen (baseline kind `persistence`) and
  marks re-reported ones `SeenBefore`; the rule filters those out.
- The `launchd` and `startup_items` queries select identity columns only.
- On a first install, `bootstrap.sh` clears osquery's saved results after the approvals
  step, so its first real snapshot happens with Full Disk Access.

Commit `1c150ab`. Tests: `test_known_launch_item_reported_again_does_not_alert`.

## 20. GitHub CLI token reads tripped the keychain rule (55 hits)

**Symptom.** *Keychain Secrets Read With the security CLI* fired 55 times on
`security find-generic-password -s gh:github.com -wa ColinChester`.

**Cause.** The GitHub CLI stores its token in the keychain and reads it with the
`security` command on every git push or pull. That's legitimate, but it looks exactly
like what credential stealers do.

**Fix.** A narrow filter: the parent process is `gh` **and** the service name starts
with `gh:`. Any other program reading keychain secrets still alerts.

Commit `1c150ab`. Test: `test_gh_token_read_needs_gh_as_the_parent`.

## 19. Listener baseline ballooned to 1,239 entries

**Symptom.** After one day the first-seen listener baseline held 1,239 keys. Once the
14-day learning window ended, every new key would have alerted.

**Cause.** The query included UDP sockets, and the key was binary + port. Unconnected
UDP sockets (QUIC, mDNS) and services like `rapportd` pick a random port each time, so
the keys never repeat.

**Fix.** Query TCP listeners only and skip loopback addresses. Ports in the ephemeral
range (49152 and up) collapse to one `ephemeral` key per binary.

Commit `1c150ab`. Test: `test_ephemeral_and_loopback_listeners_share_one_baseline_key`.

## 18. Setup script trips the security-tool tampering rule

**Symptom.** *Attempt to Stop or Unload a Security Tool* fires on
`launchctl bootout system/io.osquery.agent`.

**Cause.** `bootstrap.sh` restarts osquery and bastiond with `launchctl bootout`, which
is exactly what the rule watches for.

**Fix.** None needed; that's the rule working. Documented in
[detections.md](detections.md#tuning) so these hits get marked benign when they line up
with a reinstall.

## 17. `bastion report` without sudo crashed with a traceback

**Symptom.** `bastion report --out reports/fp-review.md` printed a Python
`PermissionError` traceback for `/Library/Application Support/Bastion/config.toml`.

**Cause.** The data folder is root-only on purpose. `load_config` let the error from
`Path.is_file()` escape instead of explaining it.

**Fix.** The CLI says the command needs `sudo` and exits cleanly. Commands that don't
need Bastion's data (`rules`, `posture`, `whoowns`, `replay`) fall back to defaults and
work without sudo.

Commit `ebe6ca0`. Tests: `test_cli_without_sudo_explains_instead_of_crashing`,
`test_cli_rules_works_without_sudo`.

## 16. Reports written under sudo were owned by root

**Symptom.** Report files created with `sudo bastion report --out …` inside the repo were
owned by root.

**Fix.** When run under sudo, report and posture files are chowned back to `SUDO_UID`
and `SUDO_GID`.

Commit `ebe6ca0`. Test: `test_report_file_is_handed_back_to_sudo_user`.

## 15. A crashed collector would go unnoticed

**Symptom.** Found in code review: if the osquery, Santa or unified-log reader task
raised, bastiond kept running with a fresh heartbeat while that sensor's events were
silently dropped.

**Fix.** bastiond waits on all its tasks; if any one ends, it logs the exception and
exits non-zero so launchd's KeepAlive restarts it.

Commit `ebe6ca0`. Test: `test_daemon_exits_nonzero_when_a_collector_crashes`.

## 14. `doctor` checked processes, not whether events arrived

**Symptom.** `doctor` reported OK as long as the processes existed, even if their events
never reached bastiond (wrong log path, crashed reader, missing permission).

**Fix.** `doctor` also checks bastiond's heartbeat and when the last osquery and Santa
event reached it (`osquery feed`, `santa feed`).

Commit `ebe6ca0`. Tests: `test_doctor_ingest_checks`, `test_doctor_flags_stale_heartbeat`.

## 13. First batch of exec events skipped as a "snapshot"

**Symptom.** Found in code review: the first batch of process and file events after
install was flagged `initial_snapshot` and never evaluated.

**Cause.** The counter-0 exemption was applied to every osquery query. It only makes
sense for state queries (launch items, apps), whose first result is a backlog of
existing things. Event tables have no backlog.

**Fix.** The exemption applies only to state queries.

Commit `ebe6ca0`. Tests: `test_first_exec_batch_is_evaluated_not_treated_as_snapshot`,
`test_state_query_snapshot_still_skipped`.

## 12. Same file write produced two detections

**Symptom.** Found in code review: writing a LaunchAgent plist created two detections.

**Cause.** Both Endpoint Security (with the writing process) and FSEvents (without one)
report the write, and the de-duplication key included the process.

**Fix.** File detections are de-duplicated by file path alone.

Commit `ebe6ca0`. Test: `test_same_file_write_from_es_and_fsevents_merges`.

## 11. Credential rule would fire on browsers and our own tools

**Symptom.** Found in code review: *Credential Store Opened by an Unexpected Process*
would fire on Chrome helper processes (Renderer, GPU, Plugin), on osquery hashing
watched files, and on Bastion's own posture check reading `~/.aws`.

**Fix.** Filters for Chrome helper variants, the Firefox bundle, `/opt/osquery/`,
`/opt/bastion/` and Santa.

Commit `ebe6ca0`. Test: `test_credential_rule_ignores_browsers_and_own_tools`.

## 10. Very long log lines could crash or stall readers

**Symptom.** Found in code review: a unified-log entry over 64 KB would crash that
reader, and a log line longer than the 8 MB read cap would stall the file tailer forever.

**Fix.** A 4 MB line limit for `log stream`, with oversized lines skipped. The tailer
skips a line longer than its cap, up to the next newline. `log stream` is also
terminated cleanly on shutdown.

Commit `ebe6ca0`. Test: `test_tailer_skips_a_line_longer_than_the_read_cap`.

## 9. Codex's own sign-in file flagged as a leaked secret

**Symptom.** The posture report listed two "plaintext secrets" in `~/.codex/auth.json`.

**Cause.** That's where the Codex CLI deliberately stores its sign-in tokens. Tokens
there are expected; the real risk is other users being able to read the file.

**Fix.** Tool-managed token files are flagged only if group- or world-readable, with a
`chmod 600` fix.

Commit `ebe6ca0`. Test: `test_tool_token_files_flagged_only_when_readable_by_others`.

## 8. iTerm's Full Disk Access needs an iTerm restart

**Symptom.** After granting iTerm Full Disk Access, the posture report's privacy-grants
check still couldn't read the TCC databases.

**Cause.** macOS applies a new Full Disk Access grant only when the app relaunches.

**Fix.** Quit and reopen iTerm, then re-run `sudo bastion posture --out reports`. Only
that one check is affected.

## 7. osquery didn't pick up Full Disk Access until restarted

**Symptom.** After the approvals step, osquery kept running without Full Disk Access.

**Cause.** osqueryd reads its permissions at launch.

**Fix.** `bootstrap.sh` restarts osquery right after the approvals step (on a first
install it also clears pre-access results; see #21). Commit `17c1378`.

## 6. BlockBlock's installer asks for the password again

**Symptom.** Midway through step 1, the script stopped at a second `Password:` prompt.

**Cause.** BlockBlock's Homebrew cask runs its own installer through sudo, which doesn't
reuse the script's sudo session.

**Fix.** Documented in [setup-checklist.md](setup-checklist.md). Commit `17c1378`.

## 5. Restarting a LaunchDaemon could fail with error 5

**Symptom.** Found in a dry run: `launchctl bootout` returns before the old job is fully
gone, so an immediate `launchctl bootstrap` can fail with "5: Input/output error" and
abort the script.

**Fix.** A `load_daemon` helper retries the bootstrap for up to 10 seconds. Commit
`5406bb6`.

## 4. Random topic generation would abort the setup script

**Symptom.** Found in a dry run: `tr -dc … </dev/urandom | head -c 24` exits with 141
(SIGPIPE) under `set -o pipefail`, which kills the script at the config step.

**Fix.** The topic is generated with `openssl rand -hex 12`. The Gatekeeper check was
changed for the same reason: its output is captured first instead of piped into
`grep -q`. Commit `5406bb6`.

## 3. Interactive `curl … | sh` was invisible to the Sigma rule

**Symptom.** Found in review: the *Download Piped Into a Shell* rule could never match
the pipe typed into Terminal.

**Cause.** The shell starts `curl` and `sh` as two sibling processes. Neither command
line contains the `|`, so a single-event rule can't see it.

**Fix.** A correlation analytic (`bastion-fetch-piped-to-shell`) fires when curl or wget
and a stdin-reading shell are started by the same parent within 3 seconds. The Sigma
rule still covers single command lines (`sh -c`, osascript, LaunchAgents). Commit
`5406bb6`.

## 2. GitHub API unreachable when resolving sensor packages

**Symptom.** From the build environment, the GitHub API returned 403, so the latest
osquery and Santa release assets couldn't be looked up ahead of time.

**Fix.** `bootstrap.sh` resolves the latest release on the Mac at install time, checks
the package signature and notarization, and falls back to the Homebrew cask if the
lookup fails. Commit `5406bb6`.

## 1. Small build and test failures during development

- The hatchling build failed with "Readme file does not exist". Fixed by adding `README.md`.
- An osquery record with `columns: null` produced an empty exec event. Fixed: the
  normalizer drops exec records without a path.
- pytest-asyncio's loop-scope deprecation warning. Fixed by setting
  `asyncio_default_fixture_loop_scope`.

All in commit `5406bb6`.
