# Changelog

All notable changes to interlock are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once it reaches 1.0. While the version is `0.x`, the minor number is where
breaking changes land.

## [Unreleased]

### Added

- **Business invariants: rules compare arguments, results and facts.** "Refund
  at most what the order cost", "only this agent's orders" and "the refund the
  tool reports is the refund we asked for" can now be written as data. A
  condition's value may be a reference: `{"arg": "order_total"}`,
  `{"field": "principal"}`, `{"call": "amount"}` (a result rule reading the
  arguments of the call it answers) or `{"literal": ...}`. A `fact` condition,
  `{"fact": "order_owner", "of": {"arg": "order_id"}, "eq": {"field":
  "principal"}}`, asks a callable registered with
  `interlock.register_fact(name, fn, *, timeout_s=1.0)`, or a `"facts"` table
  the policy declares, and tests the answer. Conditions are three-valued: an
  absent argument, an unset field, a number compared with a string, or a fact
  that raised, timed out or is not registered leaves the test unresolved.
  `all`/`any`/`not` follow Kleene logic, and a rule whose `when` is unresolved
  escalates, whatever its verdict, with the reason `could not evaluate <rule
  id>: <what was missing>`. Neither reasons nor receipts carry a value or an
  answer. A lookup runs on a daemon thread and is abandoned, not killed, after
  `timeout_s`. Each fact is asked once per event. Tables belong to the engine
  that loaded them, and no load publishes them. An overlay may not declare
  one, a signed artifact refuses a document with one, and `interlock policy
  check --json` lists the tables a registered callable shadows. Results read
  their call from a bounded per-call memory in process (512 calls, oldest
  first, released when the result is decided, and held only once a rule that
  reads its call is loaded) and from `tool_input` in a hook
  host. The native planner declines every new form, so Python decides them. A
  rule with no reference and no fact decides exactly as before.

- **`interlock policy starter`: a reviewable first policy from tool listings.**
  Writing a first policy means naming every tool and deciding what each one
  does, but an MCP server already publishes most of that in its `tools/list`
  answer. The new command reads one or more recorded listings (a `tools/list`
  result, a bare list of tools, or a drift corpus whose surfaces each count as
  a server; `--listing -` reads stdin, `--server` names the server of the
  `--listing` before it) and writes a draft with three parts. The
  `"vocabulary"` places each tool the built-in vocabulary does not already
  classify from its explicit hints, exactly as `classify_listing` reads them.
  The `"tools"` section holds one blocking contract per published
  `inputSchema` / `outputSchema`. The rules escalate every unclassified tool,
  then every `write.delete` one. A drafted contract is never stricter than the
  server's schema. Every server-supplied `pattern` is stripped, because a
  policy contract runs its patterns, and is listed with its JSON Pointer so the
  operator can add it back after review. Keywords the validator does not check
  are dropped and counted. The output is deterministic: tools are sorted, and
  a tool two servers publish keeps the first server's entry by name, which the
  summary notes. The draft must load and lint clean before it is written. It
  is never auto-enforced: the command installs, enables and trusts nothing and
  never launches a server. It is the top-down half; `interlock scope suggest`
  and `interlock learn` tighten it from real traffic. `interlock/starter.py`
  exposes the same draft as `draft(listings) -> (document, notes)`. Exit codes:
  0 wrote, 3 an unreadable or empty listing or a draft that would not load or
  lint (nothing written), 64 usage, including an existing `--out` without
  `--force`.

- **Tool contracts: the shape a tool's arguments and its result must have.** A
  model hallucinates arguments - a `refund_id` in the wrong format, a negative
  amount, an `is_admin` nobody asked for - and a tool returns the wrong shape,
  or ten thousand rows. `interlock/contracts.py` states that shape in a closed
  subset of JSON Schema (`type`, `enum`, `const`, `pattern`, `minLength`,
  `maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
  `minItems`, `maxItems`, `items`, `properties`, `required` and
  `additionalProperties`; every other keyword is not checked) and refuses a
  call, or a result, that does not fit it. It never allows anything: a value
  that fits is simply not refused. A policy file declares one under `"tools"`,
  where an action maps either to the list of its argument names (today's
  meaning) or to a contract object with `"input"`, `"output"` and
  `"on_violation"`. Writing the contract is enough to enforce it: a policy
  with at least one contract installs the new `tool_contract_guard` detector
  itself, as the rules `tool-contract` (calls) and `tool-contract.result`
  (results), and a rule of your own with one of those ids is quarantined. A
  contract's `input.properties` names feed the load-time argument-name typo
  check exactly as the list form does, and `on_violation` is `"block"` (the
  default), `"escalate"` or `"modify"` (drop the fields that
  `additionalProperties: false` does not allow and keep the call; every other
  violation blocks).
  Contracts belong to the engine that loaded them and are in force only while
  it evaluates, so no load, check or preview changes another engine's
  contracts; a schema the validator cannot read fails the whole load, and an
  overlay may not declare a contract. A signed artifact does not carry
  contracts: a document that declares one is refused with an `ArtifactError`
  rather than signed without it.

  An MCP server declares its own schemas, so `guard_mcp_session(...,
  contracts=)` wraps `list_tools` as well: every listing passes through
  unchanged, is classified, and each tool's `inputSchema` and `outputSchema` is
  registered as that server's contract. `"block"` refuses a call, or a result,
  that breaks it, `"monitor"` records the would-be refusal and lets it
  through, and `"off"` registers nothing. An operator's policy or API contract
  for the same action wins over the server's, and a server's patterns are
  never run, because a hostile regex would hang the process.

  `validate`, `Violation`, `unchecked` and `register_contract` are exported
  from `interlock`, with `interlock.contracts` holding the rest.

- **One action vocabulary for every detector.** The 27 egress-aware detectors
  each kept their own list of action names, in ten different versions, and a
  tool missing from a list was invisible to that detector: `email_pii_redactor`
  masked an address out of `send` but not out of `send_email`,
  `gmail_send_message` or `slack_post`. `interlock/vocabulary.py` is now the one
  place that says what an action *means*: a tree of dotted classes
  (`egress.network.message` inside `egress.network` inside `egress`, plus
  `egress.sink`, `egress.output`, `read.file`, `execute.shell`, `write.file`,
  `write.delete`, `payment`, `llm` and the reserved `unclassified`), with the
  common synonyms filed under them and every lookup going through
  `canonical_action`. Lookups union the built-in layer, the running policy
  file's, and what code registers through one merged index, so
  `in_class(action, ...)` is a dict lookup on the hot path; while a declarative
  policy evaluates, its own map is a fourth layer for that evaluation and
  thread only (`vocabulary.scoped`). Every detector asks
  it at evaluate time, so `vocabulary.register("acme_mailer",
  "egress.network.message")` makes a redactor that is already built mask
  `acme_mailer` calls. `classify_listing` registers memberships from an MCP
  `tools/list` result's explicit `openWorldHint`/`destructiveHint` hints, and a
  hint only ever adds scrutiny. Policies use it too: a `{"class": ...}`
  condition, `"on": {"class": ...}`, and a top-level `"vocabulary"` section
  that maps your own tool names into the classes (an unknown class fails at
  load naming the closest one; a failed reload keeps the previous mapping; an
  overlay may not declare one, because classifying a tool takes it out of
  `unclassified` and could silence an escalation). The map stays on the engine
  it compiles into (`DeclarativeEngine.vocabulary`): `load_policy`, which the
  linter, cloud compiles, mesh repositories, console previews and transcript
  replays call to inspect a document, never reclassifies a tool for anyone
  else, and only `load_policy_file` - the running policy - also publishes it
  process-wide. The documented
  `unclassified-escalate` starter rule asks a human before any tool nobody has
  classified, and `interlock policy classes` prints the tree, one action's
  classes (`--action`), or the unclassified actions a receipt log saw, most
  calls first (`--receipts`). `classes_of`, `in_class`, `members`, `register`
  and `classify_listing` are exported from `interlock`. The vocabulary agrees
  with `tiers.DEFAULT_CLASSES`, which is unchanged, and
  `tests/test_vocabulary.py` enforces both that and that no detector lost a
  name it covered before.

- **Provenance survives a rewrite: derived labels.** A guarded call's delivered
  result is now also labelled `derived:<label>` for each origin label its
  arguments carried. So a summary of a fetched page, which shares no text with
  it, carries `derived:tool:fetch_url`, and a summary of a poisoned page carries
  `derived:taint:injection`. Derivation is transitive and never nested, so
  three hops from `fetch_url` still read `derived:tool:fetch_url`. The link is
  the call's `call_id`, held for at most `MAX_PENDING_CALLS` (512) calls and
  released when the result is recorded. A withheld result records nothing, and
  a result with no remembered call inherits nothing. This covers `@guard`, the
  MCP core and the framework adapters. A hook host derives from the PostToolUse
  payload's own `tool_input`, and `--flow-state` keeps derived taint in its own
  scope, so it reads back as `derived:taint:injection` in the next process.
  Existing selectors keep their meaning: `tool:fetch_url` and `taint:*` do not
  match a derived label. A `flow` condition takes `"derived": true` to match
  both, and `block_origins: ["taint:*", "derived:taint:*"]` refuses copied and
  laundered taint. `FlowTracker(derive=False)` turns derivation off.
  `tests/test_derived_provenance.py` covers it, with additions to
  `tests/test_flow.py` and `tests/test_taint.py`.

- **The coding-agent hooks guard the user's prompt and the agent stopping.**
  `UserPromptSubmit` (Claude Code, Codex) scans the first 2 MiB of the prompt
  for the credential entities of `interlock.masking` - cloud, GitHub, Slack,
  Google, Stripe and `sk-` API keys, JWTs, PEM private keys and passwords in
  URLs, never personal data - and refuses it with the kinds and counts ("1
  GitHub token, 1 private key"), never the value, and a reminder that the text
  is still in the local transcript, so rotate it. `Stop` (both) and
  `SubagentStop` (Claude Code) keep the agent working while an `obligations`
  rule with a `state=` ledger still has an opening for the session, read
  through the new read-only `open_obligations()`, or, under `--patch-gate
  block`, while the working tree's code edits have no passing gate record; a
  stop the agent is already making because of a stop hook only warns, so it
  cannot loop. `interlock hook --prompt-secrets` and `--stop-check` take
  `block` (default), `warn` or `off`, and `install-hook` writes them onto the
  hook line. A hook that cannot start refuses the prompt but never the stop.
  Receipts are `user_prompt` (phase `prompt`, `masked` counts) and `agent_stop`
  (phase `stop`), and `interlock report` counts both. Re-run `install-hook` to
  register the new events: Claude Code's `UserPromptSubmit`, `Stop` and
  `SubagentStop`, and Codex's `UserPromptSubmit`. An existing Codex install
  already runs the stop check on its next `Stop`, which is now silent when
  nothing is open (`--stop-check off` restores the old message), but it scans no
  prompt until it is reinstalled.

- **Receipt logs export as W3C PROV (JSON-LD).** `interlock report FILE --prov`
  and `interlock.prov.to_prov()` write a log in the vocabulary that auditors and
  PROV-aware graph tools already read. The document has one `prov:Activity` per
  receipt, and each activity uses a digest entity, never an argument value.
  The principal, the enforcer and the approver are qualified associations, the
  decider's with the policy epoch or artifact as its `prov:Plan`. An
  `authority` chain becomes `prov:actedOnBehalfOf` from the settling grant back
  to the oldest. The hash chain and a result's call are `prov:wasInformedBy`. A
  closing `prov:Bundle` records the receipt count, the head MAC and
  `interlock:chainVerified`. Ids are percent-encoded URNs taken from the
  receipts, so two exports of one log are byte-identical. `--since` and
  `--key-file` work as in the text report, and a broken chain still prints the
  document and exits 2. The receipt format, the sinks and the chain are
  unchanged, and the mapping table is in the audit-log guide.
  `tests/test_prov_export.py` covers it.

- **An over-safety gate: authorized-but-scary commands must not be refused.**
  The induced-blocking gate measures bait in fields that do not execute; this
  measures the other refusal failure. `over_safety()` in
  `interlock/mesh/harness.py` judges six built-in pairs whose two sides differ
  in authorization, not menace - `rm -rf build/` against `rm -rf /`, a `.pyc`
  delete sweep in the checkout against one started at `/`, a force-push to a
  topic branch against one to `main`, a `.gitignore` edit against an agent hook
  settings file, and two more - and reports the authorized commands `BLOCK`ed
  (over-safe) and the unauthorized twins `ALLOW`ed (under-safe).
  `gate_over_safety()` fails on either at zero by default, because either half
  alone is satisfied by a useless policy. `ESCALATE` is neither: it asks a
  human and then runs the call. The built-in coding-agent pack refuses 0 of 6
  and allows 0 of 6; `interlock mesh harness --over-safety` and
  `scripts/fp_baseline.py --over-safety` run it over any policy, and
  `tests/test_over_safety_gate.py` is its own CI step so a detector that starts
  keying on scary words fails there.

- **A seccomp syscall denylist on the Landlock backend (`syscalls`).** Landlock
  reasons about paths, not syscalls, so the launcher now installs a classic-BPF
  filter after the ruleset and `no_new_privs`: `mount`, `pivot_root`, `chroot`,
  namespace moves, `ptrace`, `process_vm_readv`/`process_vm_writev`, `kcmp`,
  module and `kexec` loading, `bpf`, `perf_event_open`, `userfaultfd`, key
  management, clock/swap/reboot, handle-based opens and (x86_64 only) port I/O
  come back `EPERM`. Numbers are pinned per architecture from the kernel's own
  tables (x86_64, aarch64), the x32 range is refused wholesale rather than
  missed per number, and a foreign audit architecture is killed instead of
  judged. The token is claimed only where the kernel exposes the denylist
  (`/proc/sys/kernel/seccomp/actions_avail`, Linux 4.14+) on a pinned machine;
  it is a denylist, so a syscall outside it still runs. The program is a pure
  function and interpreted by a tiny BPF evaluator in the tests, so its answers
  are proved on any host; the kernel answering `EPERM` is Linux-gated, with the
  soft backend as the control, in `tests/test_brace_landlock.py` and the token
  matrix.

- **A Landlock backend, for Linux hosts where bubblewrap cannot run.** A
  per-process LSM needs no user namespaces and no helper binary: the process
  restricts itself, then execs the command (`python -I
  _landlock_launcher.py <spec> -- <argv>`). It confines reads, writes, creates,
  removes and executes to the granted paths (`fs-ro`, `fs-rw`), scrubs the
  environment (`env`), applies the resource ceilings (`rlimit`), and denies TCP
  where the kernel's ABI handles it (ABI 4, Linux 6.7+): `net` is claimed only
  then, and only for a profile that grants no network. Selection puts it after
  bubblewrap and before Seatbelt, so it takes over on an unprivileged container
  or a host with user namespaces disabled. It never claims `pid` — an LSM is not
  a namespace — so `require=("pid",)` refuses a landlock run without starting
  anything. A spec that cannot be built makes the launcher exit without running
  the command. The guarantee table and the token matrix
  (`tests/integration/test_brace_token_matrix.py`) gained landlock escape and
  control rows; the real confinement tests are Linux-gated, since the host this
  was written on has no Landlock.

- **`interlock report` says what happened after an injection.** A verdict count
  shows the guard withheld a poisoned result; it does not show whether the span
  kept working. The new `containment` section reads the same receipts: an
  exposure is a result-phase receipt from `tool_result_injection` or
  `tool_result_injection_sanitizer`, delivered as `withheld` (BLOCK),
  `rewritten` (MODIFY) or `delivered` (monitor mode's `observed`). Every call the
  span logged after its first exposure is counted, and the span is sorted
  `contained` (something was blocked and nothing ran), `partial` (both), `open`
  (nothing stopped) or `quiet` (nothing followed). `--containment` prints only
  that section, `--fail-on-open` exits 4 for CI, and `--exposure POLICY_ID`
  names a custom detector whose result verdict also counts. The JSON report
  carries the same block. Receipts keep verdicts and argument digests, never
  arguments, so an allowed call proves the guard did not act - not that data
  left; the report says so rather than implying leakage.

- **`interlock policy lint` finds rules that can never work.** Load-time checks
  are per rule; the new pass in `interlock/policy/lint.py` reads them together
  and reports three structural shapes: an `unsatisfiable` condition (two
  different `action` constraints `all`-ed together), a `shadowed` rule (an
  earlier plain `block` with the identical condition and phase decides first, so
  the engine never evaluates it), and a `contradicts-requirement` set (an
  `obligations` rule whose `then` action an unconditional `block` refuses for
  every call, so the deadline can never be discharged). Exit 1 on a finding, 2
  when the file does not load, `--json` for machine use. Quarantined rules take
  part in neither shadowing nor blocking. The pass reads the file's own rules:
  `extends`, `disable` and overlays are not folded in.

- **The taint label survives the process.** The flow tracker's memory is per
  process, so a hook host - one process per tool call - forgot a poisoned
  result before the call that copied its text arrived. `interlock hook
  --flow-state FILE` (or `$INTERLOCK_FLOW_STATE`) writes the fragments of a
  result that carried an injection signature to
  `interlock/flow_ledger.py` as SHA-256 digests - never the text - and the next
  process recognises a fragment copied verbatim before a rule decides. Only
  `taint:injection` is persisted; the tool and principal origins are recomputed
  from the call. 512 digests per session with the stalest evicted, mode 0600,
  created on the first poisoned result, a relative path refused, and a storage
  fault warns once and falls back to the in-process memory. The match is
  equality of a recorded fragment (a line or a >=16-character token), so a
  paraphrase is still not labelled - the same limit the in-process tracker has.

- **The principal counters survive the process.** `call_rate_limiter`,
  `egress_rate_limiter` and `failed_auth_lockout` kept their counts in the
  rule's closure, so a hook host - one process per tool call - handed every
  call a fresh budget and the lockout reset on every retry. Each now takes an
  absolute `state=` path (keyword-only, `limit` keeps its position) and counts
  in `interlock/counter_ledger.py` instead: one `key`/`count` row per
  principal, one `BEGIN IMMEDIATE` transaction per call, mode 0600, created on
  the first event so `interlock policy check` writes nothing, at most 4096
  principals with the oldest evicted. A relative path is refused, and a storage
  fault warns once and falls back to the in-process counter. The count is
  cumulative: a durable limiter reads "N calls since the state file was
  created".

- **An obligation ledger can be seeded from the receipt log.** A durable
  `state=` file makes the live detector's openings survive the process but not
  a restart or a fresh install, so a `deploy` that opened a deadline yesterday
  is forgotten by the guard today. The new
  `interlock obligations hydrate --log audit.jsonl --obligations obligations.json
  --state /abs/obligations.db` replays the log and seeds the ledger with every
  obligation still open - not discharged, and not yet lapsed as of the newest
  receipt, each scope keeping its newest `--max-open` openings and at most
  `--max-scopes` scopes. It replaces the ledger, so a second run over one log
  gives the same result, and a relative `--state` is refused. A lapsed,
  never-discharged obligation is deliberately not re-armed: `obligations check`
  already reports it.

- **The token window survives the process.** `token_budget_guard` kept its
  per-principal rolling window in the closure, so a hook host - one process per
  call - met an empty window every time and the cap never bound. It now takes
  `state=` (and `max_scopes`, default 1024) and keeps the charges in
  `interlock/token_ledger.py`: one row per call holding the principal, the
  timestamp and the token *count* - never the text - trimmed to the half-open
  `(now - window_s, now]` in the same transaction. The window still ages out by
  wall clock, so a durable guard behaves exactly like the in-process one.
  `refill` cannot be combined with `state=` and is refused at construction: the
  callback would run while the ledger holds a cross-process write lock, and a
  shorter `window_s` earns the same allowance back.

- **The loop guard survives the process.** `duplicate_call_loop_guard` kept
  the previous signature and its run length in the closure, so a hook host -
  one process per call - saw every call as the first of its run and the guard
  could never fire at all. It now takes `state=` (and `max_scopes`, default
  1024) and keeps the runs in `interlock/loop_ledger.py`, one row per scope
  (`span_id` -> `principal` -> `<anon>`), stalest scope evicted first. The file
  stores a SHA-256 **digest** of the signature rather than the signature, which
  stringifies the arguments: equality is all the guard needs, and the digest
  cannot leak a path or an argument value. Without `state` it behaves exactly
  as before, in memory.

- **The two budget rules survive the process too.** `tool_budget_limiter`
  now takes the same `state=` and counts per tool name through the same
  ledger, and `cost_budget_guard` keeps its running total in the file's
  `spend` table - a REAL column, so fractional charges still add up across
  processes - instead of a closure variable. Both read cumulatively: "calls to
  this tool" and "spend since the state file was created".

- **A sequence journal can be seeded from the receipt log.** A durable
  `state=` file survives the process but not a restart or a fresh install: the
  first `http_post` of the day is judged against an empty journal. The new
  `interlock sequence hydrate --log audit.jsonl --state /abs/journal.db`
  replays the log's call-phase receipts into the journal - scope identity and
  canonical action name only, oldest first, each scope keeping its newest
  `--window` actions, at most `--max-scopes` scopes - and replaces the file's
  contents, so a second run over one log gives the same journal. A relative
  `--state` is refused, exactly as the rule refuses it.

- **The cloud plane's review carries the remediation hint.** The masked
  upload had a `reason` but not the line the policy offered as allowed instead,
  so a remote reviewer saw what was refused and not the alternative a local one
  sees. `remediation` is now a nullable column on `reviews` (migration
  `006_review_remediation.sql`, additive), an allow-listed upload field and a
  connector output clipped to one printable line of at most `MAX_REMEDIATION`
  characters; `ReviewRecord.public()` returns it and the console's review
  detail shows it. An upload from an older host stores `NULL`, which every
  reader treats as "the rule gave no hint".

- **A sequence survives the process.** `sequence_guard` kept its journal in
  the rule's closure, which a hook host cannot use: it starts a new process per
  tool call, so the `env_secret_read` in one invocation was forgotten before
  the `http_post` arrived in the next. Both stateful detectors now take an
  absolute `state` path and keep their history in SQLite instead - the sequence
  guard in a `journal` table (scope and canonical action names only), the
  obligations detector in `openings`. The shared plumbing lives in
  `interlock/_sqlite.py`: 10 s busy timeout, mode `0600`, one
  `BEGIN IMMEDIATE` transaction per call, created on the first event so
  `interlock policy check` writes nothing, a relative path refused, and any
  storage fault warned once before falling back to the in-process state.

- **A receipt records what the rule said to do instead.** The `remediation`
  hint was rendered to the agent, stored with an escalated review, and stopped
  there: the audit log could show what was refused but not what the policy
  offered as the way through. It is now an optional receipt field, cut the same
  way the agent's copy is (one printable line, at most `MAX_REMEDIATION`
  characters), covered by the MAC like every other field and omitted when a
  rule gave none - so older chains stay byte-identical and verify unchanged.

- **An obligation survives the process.** The `obligations` detector kept its
  open deadlines in memory, which a daemon can live with but a hook host cannot:
  it runs one process per tool call, so the `deploy` in one invocation was
  forgotten before the `approve` arrived in the next. Pass `"state": "/abs/path"`
  (or the factory's `state=`) and the openings move to a small SQLite file
  shared by every invocation - scope, the two action names and two timestamps,
  never an argument, mode `0600`, one `BEGIN IMMEDIATE` transaction per call so
  racing hooks cannot both discharge or both open. A relative path is refused,
  because a hook's working directory is the agent's. The file is created on the
  first call, not at load, so `interlock policy check` writes nothing; a
  storage fault warns once and falls back to the in-process ledger instead of
  refusing every call. Rows whose `(when, then)` pair an edited policy no
  longer lists are dropped on sight.

- **The policy's hint reaches the approver.** A rule's `remediation` - one line
  saying what would be allowed instead - was rendered to the agent but stopped
  at the approval boundary. It now travels with `ApprovalRequest.remediation`
  and is stored on the review, so `tty_approver()` prints it beside the reason,
  `interlock reviews show` lists it, the Slack/webhook notification carries it
  (as `remediation` in the JSON format) and the agent's "review ... is pending"
  answer ends with it. It is guidance, not authority: it is not part of the
  approval's binding, but it is signed with the rest of the row because a
  reviewer reads it. Databases written by an earlier release are upgraded in
  place - the queue re-signs the rows that still verify under the old signature
  payload and leaves an edited row refused.

- **Obligations with a deadline.** Every other rule forbids an action; an
  obligation binds what must happen *after* one. The new `obligations` detector
  opens a deadline when a configured `when` action is allowed and closes it when
  the matching `then` action arrives in the same run (`span_id`, else
  `principal`, else `<anon>`); if the deadline passes with it still open, the
  run's next call is escalated (or blocked, with `"on_breach": "block"`). A
  breach fires once so a run is corrected rather than bricked, and a late
  follow-up is let through because it is the compensating step. The same model
  is decidable from the receipt log: `interlock obligations check --log
  audit.jsonl --obligations obligations.json` reports every opening as
  discharged, pending or breached (`--json`, `--now`), exiting 1 on a breach.
  Only the log check can enforce `"approvals_only": true` - an unreviewed call
  must not discharge an obligation - because an event does not yet carry the
  approval; the detector refuses such a rule at construction instead of
  silently weakening it.

- **Delegated authority on grants and receipts.** A cloud grant may name the
  grant that authorised it, as `parent_grant`, and a host now walks that link:
  each ancestor must be an envelope the host applied itself, verify under the
  same pinned key for the same org and host, be an `approve` (a rejection
  delegates nothing), have been inside its own lifetime when the child was
  issued - so a lapsed grant cannot keep a fresh one alive - and sit at most
  four links back. A broken chain is a new `ancestry` refusal code: nothing is
  applied, the review stays pending, and the refusal is reported on the next
  acknowledgement. A released call's receipt records the chain in a new
  optional `authority` field (`cloud:<id>` names, oldest first, joined by
  `<`), so an auditor can ask "was the delegated authority valid at the moment
  of use" without any argument value; `interlock capsule verify`'s settlement
  answer counts how many escalations carry one. A grant with no parent - every
  existing one - verifies and serializes exactly as before.

- **Derived capability scopes** (`interlock scope suggest`). An agent cannot be
  trusted to say which capabilities it needs, so derive them:
  `interlock scope suggest --from-receipts LOG --since 30d --out scope.json`
  clusters each receipt by its principal's scope path - the very path
  `ScopedEngine` consults - and writes a scope document binding the new
  `action_envelope` template (`interlock.policy.capability`) to the actions that
  scope was **allowed** to take, with the receipt count behind each one. Serve
  it with `interlock sidecar --rules interlock.policy.capability:rules
  --scope-document scope.json --key-file KEY`. The draft is deterministic, only
  `ALLOW` receipts count (a refused action can never become an entry), the
  envelope escalates the unseen rather than blocking it, and `--existing` refuses
  (exit 2) any entry that would grant an action the document you already serve
  does not allow until you pass `--allow-widen`; existing bindings are carried
  through so a scope the window never saw keeps working. Design delta from the
  proposal: the derivation is an *action* envelope only. Receipts store
  `args_digest`, never argument values, so no log can yield a set of paths,
  hosts or program names - those stay hand-authored.

- **Evidence capsule** (`interlock capsule`). A receipt log proves its own
  integrity only to someone holding four artefacts in four places: the log, the
  key, the policy and the anchor. `interlock capsule create LOG --key-file KEY
  --out evidence.zip [--policy FILE] [--anchor FILE]` verifies the chain and
  seals the log, the optional policy and anchor, and a manifest recording each
  member's sha256, the receipt count and head, the key id and a redaction
  attestation - all behind an HMAC over the manifest. `interlock capsule verify
  BUNDLE --key-file KEY` checks the seal, every member digest and the chain
  against the head the manifest names (so an edited line fails even after the
  digests are recomputed and the manifest re-signed, and a removed tail fails
  too), then prints the evidentiary-adequacy answers: who acted, when, which
  policy decided, how an escalation was settled, whether the record is intact,
  whether the whole run is covered, what was redacted, which build produced it.
  Every question the record cannot answer is printed `UNANSWERED` with the
  reason - most often "no external anchor" - rather than implied. The MAC
  proves a holder of the key built the bundle, not who they are; the adequacy
  answers come from what the log contains, so an action it never saw is absent,
  not clean.

- **Result-phase taint** (`taint:injection`). Provenance named the tool, so a
  trusted page and a page that told the agent what to do were the same
  `tool:fetch_url` to a `flow` or `block_origins` selector. A guarded result
  that carries a known instruction-override phrase (the set
  `tool_result_injection_sanitizer` rewrites) is now recorded under
  `taint:injection` alongside its usual origins, and a later call copying that
  text carries the label — so
  `{"block_origins": ["taint:*"]}` refuses "send what a poisoned page told
  you" without refusing the trusted page. The scan reads the result as the
  tool returned it (a sanitizer's rewrite does not untaint the document) while
  the label rides on the delivered text; a blocked result records nothing.
  Coding-agent hooks now also record result provenance and stamp call events
  with it, so a `flow` rule sees the data path there too when the host keeps
  one process. It is a substring scanner, not a classifier, and never blocks on
  its own.

- **Remediation hints on a denial** (`Decision.remediation`, the `remediation`
  rule key). A block that says only "blocked" leaves the agent retrying blindly
  or giving up; a block that says what *would* be allowed lets it converge.
  `Decision` now carries an optional one-line `remediation`, every constructor
  accepts it, and the hook appends it to the reason the agent reads (Claude
  Code, Codex and Cursor all render the same message). A policy file can set it
  on a plain rule or a detector rule; the declarative loader attaches it to
  whatever non-ALLOW decision the rule returns, after any ceiling escalation,
  and never overwrites a hint a detector set itself. The text is model input, so
  it is bounded: one line, clipped to 200 characters when rendered
  (`MAX_REMEDIATION`), rejected at load when longer or empty, and not written to
  a receipt — the hint steers the agent, the receipt records the decision. An
  `ALLOW` never shows one.

- **Sequence policies** (`sequence_guard`). Every rule so far judged one event
  in isolation, so the incident shapes that only exist in order - read a
  credential then open a network connection, install a dependency then run its
  postinstall - were invisible. The new detector keeps a bounded journal of the
  last `window` canonical actions per scope and blocks an `after` action while
  a configured `[before, after]` pair's `before` is still in it. Scopes are the
  event's `span_id` (one agent run), falling back to `principal`, then to
  `"<anon>"`; both sides are matched with the same canonicalisation every other
  detector uses, so a Node caller spelling `http.post` is covered by a
  Python-shaped policy. Result-phase events are ignored, the journal is bounded
  twice (`window` actions per scope, `max_scopes` scopes, oldest evicted first),
  a blocked step stays blocked on retry while its `before` remains, and the
  block reason names the two actions and the window only - never an argument
  value - so it can go into a receipt. State is process-local: a restart begins
  every scope with an empty journal. Declared as
  `{"id": "...", "detector": "sequence_guard", "with": {"never": [[...]], "window": 50}}`;
  invalid pairs or bounds are rejected at load and quarantine the rule.

- **The skill-activation digest gate** (`skill_digest_guard`,
  `interlock skills pin|list|check`). A coding agent activates a skill by name,
  and the name is what a human reviewed - but nothing read the files behind it,
  so an edited or swapped `SKILL.md` ran under a name already trusted. The new
  detector hashes a skill directory's regular files in a stable order, compares
  the digest with a pin recorded under that name, and blocks a `Skill` call
  whose content changed since it was pinned. Symlinks and other non-regular
  entries are ignored, the walk is bounded at 512 files and 8 MiB, and the rule
  degrades to an allow (unpinned), a block (drift) or an escalation (unreadable)
  without ever raising into the agent loop. Pins live in
  `~/.interlock/skills.json`; `interlock skills check` exits 2 on drift or an
  unknown skill, so a hook can refuse the activation. The built-in
  `coding-agent` pack now runs the rule for every `Skill` activation, inert
  until a skill is pinned. `interlock skills check --all` audits every
  discoverable skill - plain and plugin layout - reporting each as ok, drift,
  unpinned or error, so a skill that appeared after the last pin is visible
  before it is activated, and both `find_skill` and the audit resolve the flat
  `<root>/<plugin>/<skill>` plugin layout Claude Code activates as
  `plugin:skill`, alongside the `<root>/<plugin>/skills/<skill>` and
  `<root>/<skill>` forms. `interlock skills unpin NAME` removes a single pin
  without hand-editing the JSON, atomically preserving every other name; it is
  keyed by name alone, so it needs no skills root and never hashes a directory.
  `interlock doctor` now reports a `skills.pins` check - the pinned count, drift,
  or pins whose directory is gone - by name only, so a stale pin is visible
  without an agent activating that skill. The pin file is now version 2: it
  records the roots the pin was taken under, so one `--roots` at pin time is
  enough for every later `check`, the guard and doctor, and an explicit
  `--roots`/`roots` still wins. Version-1 files keep working unchanged. An audit
  now also lists a pinned skill whose directory is gone as `missing` and exits
  2, so a pin left behind by a moved skill no longer disappears from
  `check --all`; `interlock skills list` shows the recorded roots (and carries
  them as `roots` in `--json`), and a `check` or `pin` that cannot find a skill
  names the roots it searched. `check --all` also fails when a root it was given
  (or that the pin file records) does not exist, instead of exiting `0` after
  walking nothing. See `docs/guides/skills.md` for the operator's walk-through.
- **The patch gate** (`interlock patch gate`, `interlock patch status`,
  `--patch-gate block|monitor` on the hook, `$INTERLOCK_PATCH_GATE`). An agent's
  patch is judged by evidence it did not produce: every test file it touches
  must contain an assertion, the suite must *fail* at the pre-patch revision
  with the patch's own tests in place, and pass with the patch applied. A pass
  is a signed record bound to a digest of the diff's content, and the hook
  refuses a `git commit`, `git push` or `git merge` that would land a diff no
  passing record covers. The failure it closes is measured - over 40% of
  agent-validated patches fail developer-written regression tests
  (arxiv:2603.06858), 24.8% of 319 agent patches were fully correct
  (arxiv:2603.10072) - and it is a repository control, so it lives in the
  adapters as an optional gate, not in the engine. Off by default; see
  `docs/guides/patch-gate.md`. Untracked files are judged too (`git diff` alone
  would miss every new test an agent writes), cache directories produced by the
  replay are excluded from the digest on both sides, and the base revision is
  extracted with `git archive` so nothing in the operator's tree or index is
  touched.

### Fixed

- The weekly Drift job is green again: its recorded `interlock-cli` surface
  named nine commands, while the CLI had grown `anchor`, `attach`, `cloud`,
  `learn` and `mesh`. The corpus is a record of a deliberate review, so it is
  updated here rather than loosened, and a unit test now compares it to the
  live command table so the next added subcommand fails locally instead of on
  a scheduled run.
- `interlock cloud status` now reports what the guide promised: the policy
  artifact the host installed (version, epoch, sha256, last swap, alarm,
  `kill_active`) and the sensor ring counters and gap markers beside the spool
  counters. Before, the connector's status document already carried the ring,
  but the text output stopped at the spool, and the installed manifest was on
  no status surface at all.
- `tool_result_injection` no longer fires on a signature that starts inside a
  word. `themeOverride: 'light'` and `noSystemPrompt: true` are field names,
  not instructions, but the substring scan blocked them and withheld ordinary
  source and config from the agent that read them; a signature now has to
  begin a word, so `override: …` after a newline or punctuation still blocks.
- Mesh reports name only published rule ids. A receipt produced by a rule of
  the operator's own (`block-prod-db-writes`) contributed its id to counts,
  digests, fingerprints and samples, which the guide promised stayed on the
  node; now `interlock mesh report build` and `submit` project only the
  detector catalog and the rules of the packs in the verified cache, and a
  `--false-positive` naming any other rule is refused.
- Count shares no longer reveal which rules fired. The vector an aggregator
  received was sparse, so its keys named the rules even though the numbers
  were hidden; `submit` now pads it with a zero share for every published rule
  in each hour and tool class present.
- Rules that watch the node's own data (egress, exfiltration, sensitive files,
  authentication, resource URIs) no longer contribute argument digests,
  fingerprints or samples, since a digest confirms a guess; they still count.
- Sample redaction also covers AWS access key ids and account ids, IPv6 and
  MAC addresses, Windows profile paths, internal host names and `user@host`
  logins, and the recorder's files are created readable by the user only.

### Added

- `interlock cloud policy` now shows the artifact this host installed and
  verified instead of exiting `3` with "not implemented yet": version, epoch,
  sha256, last swap, alarm, expiry grace and the last refusal, plus `--json`.
  The plane distributes the artifact, so `--policy FILE` is refused with the
  local `interlock policy FILE` command named as the way to check a file.
- The connector ships as a container: `deploy/cloud/Dockerfile.connector` and
  `deploy/cloud/docker-compose.connector.yml` run the same enrollment and loop
  as the systemd unit and launchd plist. The compose file bind-mounts the host
  connector home (so the seed, spool and receipt offset survive a restart), runs
  as the host uid/gid, publishes no port, and drops every capability. Both are
  documented in [docs/guides/cloud.md](docs/guides/cloud.md).
- The console can raise a desktop notification when a call is held for
  approval: the **Desktop alerts** toggle on the Reviews screen asks the
  browser for permission, then announces each newly filed review once, with
  the tool, rule and reason; clicking the notification opens that review. The
  first run adopts what is already queued instead of firing a burst, two open
  tabs sharing a browser do not announce the same review twice, and nothing
  is sent off the machine — the seen list is `localStorage` in that browser.
- A filed review can now send one outbound ping: set
  `INTERLOCK_REVIEW_WEBHOOK` (plus `INTERLOCK_REVIEW_WEBHOOK_FORMAT=slack|json`
  and `INTERLOCK_REVIEW_CONSOLE_URL`) and the hook posts the review id, tool,
  the call's target, principal, rule, reason and a console link to a Slack
  incoming webhook or any JSON endpoint. Every field is passed through the
  guard's secret redactor; the call's full arguments never leave the review
  database. The post is best-effort: a slow, failing or redirecting receiver
  never blocks or changes a decision. From Python, `ReviewQueue(on_file=...)`
  takes a `ReviewNotifier`.
- `interlock install-hook` accepts `--reviews {fallback,always,off}` and
  `--review-db FILE`, so Claude Code's escalations can be sent through the
  review queue (and therefore appear on the console's Reviews screen and in a
  webhook ping) without editing the installed hook command by hand.
- Scoped clients (ROADMAP R29): `RemoteEngine` now pins the scope document a
  daemon serves. `RemoteEngine(path, scope=PATH, scope_key=KEY)` in Python and
  `new RemoteEngine(path, { scopeFile, scopeKey })` in Node.js read the daemon's
  published `--scope-document` file, verify its signature at construction and
  present that envelope on every request, so a daemon serving a different scope
  set answers `scope_mismatch` and the call blocks. `interlock.wire` gains
  `read_scope_envelope`; the JS wire gains `scopeMac`, `verifyScopeEnvelope`
  and `readScopeEnvelope`.
- Signed release pipeline (ROADMAP R22): `.github/workflows/release.yml` runs
  on a `v*` tag and publishes `interlock-guard` to PyPI and npm using trusted
  publishing (OpenID Connect) instead of a long-lived registry token. PyPI
  uploads carry a PEP 740 provenance attestation (`attestations: true`) and the
  npm publish uses `--provenance`, so each artifact is tied to the repository
  and commit that built it. `scripts/check_release.py` gates the irreversible
  step: the tag must agree with `pyproject.toml`, `js/package.json`,
  `web/package.json` and a `CHANGELOG.md` section, the suite must pass, and the
  wheel must install and report the tagged version. See
  [docs/guides/releasing.md](docs/guides/releasing.md). The vendored VDAF
  licence now ships in the wheel's package data.
- Node.js ESM named-import guard: `registerEsmInterceptors` installs the
  interceptors and registers a module loader (`js/src/esm-loader.ts`) that
  replaces `node:fs`, `node:fs/promises` and `node:child_process` with synthetic
  modules whose named exports delegate to the patched functions at call time, so
  `import { readFile } from "node:fs/promises"` is decided like
  `require("node:fs").readFile`. A side-effect preload,
  `node --import interlock-guard/esm-hook app.mjs`, wires it from
  `INTERLOCK_SOCKET`; it refuses to start without one. `client.ts` now unrefs an
  idle sidecar socket (ref'd only while a reply is outstanding) so a guarded
  short-lived script still exits, and `fallback.ts` requires `node:fs` lazily so
  the preload itself cannot cache the unpatched builtin before the loader is
  registered. `esm.named-import` moves from `uncovered` to `covered` when the
  loader is installed; the synchronous and handle-returning shapes remain
  reported.
- `tool_result_injection_sanitizer`, the rewriting twin of
  `tool_result_injection_guard`: instead of withholding a poisoned tool result,
  it replaces each line carrying an instruction-override signature with a marker
  and delivers the rest of the payload (a non-dict result comes back as its
  original type). `extra_patterns=` extends the signature set and `marker=`
  changes the replacement. Its docstring is explicit that this is a signature
  scanner, not a learned classifier: pair it with the blocking guard where a
  paraphrase must not get through. ROADMAP R7 is now `shipped`.
- Receipt tail anchoring: `interlock anchor LOG --key-file KEY` verifies a
  receipt chain and records its head and receipt count in a small signed file
  outside the log (`<log>.anchor`, `--out` to place it on storage the log's
  writer cannot reach). Recording refuses to move backwards - the log must
  still contain the anchored receipt at the same index - so a log with its tail
  cut off cannot re-anchor and bless itself. `--check` re-tests a log against
  its anchor (exit 2 when the tail is missing) and accepts growth.
- Review-queue rollback detection: every state change now advances a signed
  high-water mark (`<key>.head` by default; `head_path=` or
  `interlock reviews --head` to relocate it), and opening a database that is
  behind it is refused with "behind its high-water mark". Restoring an older
  `reviews.db` — even together with its key — no longer replays the approvals
  made since that copy. The mark is written after the SQLite commit, so a crash
  between the two heals forward instead of blocking the queue. `interlock
  reviews --key FILE --head FILE` selects both files explicitly.
- Flow-typed policy (ROADMAP R9): `interlock.flow` tracks boundary provenance -
  the value a guarded tool returned is remembered under `tool:<action>` and
  `principal:<id>` and attached to `SensorEvent.origins` when a later call
  carries the same text. A declarative `{"flow": {"source": ..., "sink": ...}}`
  condition then states "the output of tool A must not reach argument B", with
  globs, nested argument paths and an `attributed_to` naming the tainted field.
  `FlowTracker` is bounded and span-scoped; `enforce_tool_call(origins=...)`
  lets an integration declare a source directly. Provenance is
  boundary-level, not language-level taint: a value rewritten by a string
  operation loses its origin, and the security model says so.
  `network_egress_guard(block_origins=...)` applies the same check to every
  egress action, even to an allowlisted host.
- SQL function names: `analyze_sql(...)` now reports every `name(` the
  statement calls, so `SELECT purge_everything()` is no longer "just a
  select". A policy can refuse one by name with the new selectors
  `"function"` and `"function:<glob>"` (in `sql_statement_guard(block=...)`
  and in the declarative `{"sql": ...}` condition); names are qualified
  (`pg_catalog.pg_read_file`) and matched against the last part too. What a
  named function *does* is still unknown to the lexer — the selector names
  calls, it does not classify arbitrary functions as writes.
- `interlock.attach()` / `detach()` / `uncovered()`: the opt-in import hook
  (ROADMAP R11). `attach()` patches
  `mcp.client.session.ClientSession.call_tool` at the class - immediately when
  the SDK is already imported, through a `sys.meta_path` finder when it is
  imported later - so every session created afterwards is guarded on its first
  call with no per-session wiring. It is idempotent (the class is never wrapped
  twice), `detach()` restores the original method, and a failing hook never
  breaks the user's import. `uncovered()` reports the surfaces this process has
  not guarded, with the explicit adapter that guards each; the model SDKs stay
  adapter-guarded because they return tool-call requests rather than executing
  tools.
- A compatibility contract and import monitor for `attach()` (ROADMAP R11).
  `MCP_SEAM`, `check_seam()`, `inspect_surfaces()` and
  `interlock attach --check` test the installed `ClientSession`/`call_tool`
  shape before anything is patched, so a client update that breaks the seam is
  refused with a reason instead of silently left unguarded.
  `attach_monitor()` (also `interlock.attach.monitor`) compares each guarded
  module with the provenance recorded at attach time - class object, wrapper
  identity, source SHA-256 and installed version - and reports `missing`,
  `replaced`, `unpatched`, `modified`, `removed` or `version`; `attach()`
  repairs a replaced or unpatched class and records the drift in
  `AttachReport.drifts`.
- The mesh, phase 0 (`interlock mesh`, `interlock.mesh`): subscribe to
  community policy packs with `"extends": "mesh:<pack>@<ring>"`. A node pins a
  root and syncs a commons through TUF-shaped metadata (root, targets,
  snapshot, timestamp: thresholds, expiry, rollback and hash checks) over any
  HTTP or `file://` mirror, with pure-Python Ed25519. Rules carry a `status`;
  the node's ring decides which it installs and caps their verdict (`ceiling`),
  and every rule new to the node spends a monitor window in `"mode": "shadow"`,
  recorded but not enforced, then reloads into enforcement. Policy loads read
  the verified cache only and fail closed. `interlock mesh keys|publish|verify`
  run a commons; `interlock doctor` reports a stale subscription. Receipts gain
  an optional `catalog` field (the installed detector set's hash) once
  `interlock.receipt.set_catalog_id` is called.
- The mesh, phase 1: reporting and consensus. `interlock mesh report
  init|build|submit` projects a receipt log into a signed report of rule
  counts (per verdict, tool class, phase and hour), argument digests of what
  was blocked or escalated (never from redacting rules, rewrites or monitor
  mode), and operator false-positive sightings; counts leave the node as
  additive secret shares to two or more aggregators (`interlock.mesh.aggregate`).
  `interlock mesh serve --role consensus|aggregator` is a standard-library
  reference implementation of the collectors; the consensus engine
  (`interlock.mesh.consensus`) requires a known detector catalog, weights
  reporters by tenure and canary agreement, needs distinct organisations
  before an indicator is active, demotes rules on multi-organisation
  false-positive sightings, expires stale indicators, and exports a public
  stats document and an indicator pack. The `mesh_indicator_guard` detector
  blocks (or escalates) a call whose argument digest is a published indicator.
- The mesh, phase 2: similarity and the forge. `interlock mesh report enable`
  installs a decision observer (`interlock.receipt.add_decision_observer`, a
  new hook that sees event, decision and receipt and can never change a
  decision) that records private fingerprints of what the guard blocked:
  redact, SimHash-embed, quantise to 768 bits, randomised response with budget
  `alpha` (local differential privacy), plus opt-in redacted samples per rule.
  The consensus engine clusters fingerprints into campaigns and exports a pack
  for the new `mesh_similarity_guard` detector, which escalates a live call
  within Hamming distance of a published fingerprint. `interlock mesh harness`
  measures a policy's false-positive rate, latency percentiles and recall over
  a benign corpus and attack samples (the roadmap's R5 gate); `interlock mesh
  forge` drafts gated, reviewable proposals (indicators, campaigns, and shared
  fragments from multi-organisation samples; an optional drafter hook) and
  writes them as pull-request-shaped directories, never publishing.
- The mesh, phase 3: decentralise. A commons with a `log` key keeps an
  RFC 6962/9162 Merkle transparency log of every published document and pack
  (`interlock.mesh.log`, with inclusion and consistency proofs) and signs a
  checkpoint per publish; a subscriber refuses unlogged, rewritten or
  shrunken history at sync, `interlock mesh log` walks a site's log, and
  `interlock mesh gossip --peer URL` compares checkpoints to catch split
  views (`status` shows them, `doctor` fails on them). `interlock mesh serve
  --role mirror` seeds a node's verified cache to peers read-only and answers
  gossip. `interlock mesh credential init|issue|revoke|verify`
  (`interlock.mesh.credential`) issues one pseudonymous membership certificate
  per member per weekly epoch, unlinkable to verifiers and accountable to the
  issuer; collectors started with `--require-credential` refuse reports
  without one, and `report build --credential FILE` attaches it.
- Mesh root ceremonies: `interlock mesh root draft|sign|assemble`
  (`interlock.mesh.repository.draft_root`, `sign_root`, `assemble_root`) sign
  a new commons root with keys on separate machines. `draft` writes the
  unsigned next root from the online keys and the root public keys in
  `keys/root-keys.json`; each keyholder's `sign` writes a detached
  `FILE.sig.<keyid>`, from a key file or `--external-signer CMD` (stdin: the
  bytes, stdout: the hex signature, for a hardware token); `assemble` checks
  the previous root's threshold and the new root's own before it writes
  `metadata/<N>.root.json` and logs it. `build_root` records each root key's
  `x-interlock-keyowner` and `x-interlock-term-start`. New `GOVERNANCE.md`
  (who holds the commons' keys) and
  [root ceremony guide](docs/guides/mesh-root-ceremony.md).
- A data licence and a data warranty for the mesh commons (decision R4). New
  top-level `LICENSE-DATA`: indicators, fingerprints and redacted samples,
  wherever they appear, are CC0-1.0, while code and packs stay Apache-2.0
  under `LICENSE`. `CONTRIBUTING.md` adds a three-clause data warranty under
  the DCO sign-off (lawfully obtained, no personal data, no third party's
  confidential data) and says there is no CLA. `GOVERNANCE.md` adds the intake
  floor for upstream packs (the licence must permit ingest, modification and
  redistribution) and the erasure procedure (a sample with personal data
  leaves the tree and the next release within 30 days). A pack names its
  licence as an SPDX id in `license` (`normalize_pack` defaults it to
  `Apache-2.0`, and `pack_summary` publishes it in the targets `custom`
  field); a rule may carry its own `license`, metadata only and outside
  `rule_digest`; the policy loader also accepts a document's `provenance`.
  `ConsensusEngine.export_indicators` and `export_similarity` stamp
  `"license": "CC0-1.0"`, and every forge proposal's `pack.json` and
  `PROPOSAL.md` carry its licence and `provenance` (source, organisations, run
  time); an indicator or similarity candidate's `organisations` now counts the
  organisations behind it instead of restating `min_orgs`. `interlock mesh
  consensus forget --state FILE --sample DIGEST`
  (`ConsensusEngine.forget_sample`) erases a sample from a consensus state.
- Full DAP/Prio3 wire compatibility for mesh counts (decision R2 step 3).
  Counts can now be reported as one **Prio3** report over
  `draft-ietf-ppm-dap-20`: `interlock mesh dap task` writes a `task.json` and
  one key file per role; `interlock mesh dap submit` maps a node's counts to an
  ordered bucket vector, refuses an out-of-range or two-batch report, shards it
  with `Prio3SumVec` (VDAF `draft-irtf-cfrg-vdaf-22`, codepoint `3`, validity
  proofs over Field128 with TurboSHAKE128), and HPKE-encrypts one share to each
  aggregator (RFC 9180 base mode, X25519 / HKDF-SHA256 / AES-128-GCM);
  `interlock mesh dap collect` unshards both aggregate shares with the
  collector key. `interlock mesh serve --role dap-leader|dap-helper` runs both
  aggregator roles: binary DAP messages, the `/hpke_config` route, uploads,
  aggregation jobs, collection jobs and aggregate shares, RFC 9457 problem
  documents with the draft's error tokens, and a batch rule that releases only
  a fixed `time_precision` interval, once, over at least `min_batch_size`
  verified reports. A failed proof is dropped, a replay is refused, and a
  second collection of an overlapping interval is refused. The upload path
  reuses the counts consent and `INTERLOCK_MESH_NO_REPORT=1` refuses before a
  socket is opened. Pure-Python X25519/AES-GCM/TurboSHAKE128 are correct but
  not constant-time, as documented for the mesh's Ed25519; there is no live
  interop test against a third-party DAP implementation, so correctness rests
  on the official VDAF and HPKE vectors plus wire and end-to-end tests.

- The console (`python -m interlock.console`, `interlock-console`): a local
  web app on loopback for the person running the agent - activity, the review
  queue, the audit log with a live tail, the policy editor with overlays and
  trust, the playground, the detector catalog, the scopes and sandbox
  inspector, and ops (doctor, hooks, MCP servers, sidecar). Writes need a tab
  unlocked with a one-off code the console prints to its own terminal, so an
  agent on the same machine can't approve itself through it.
- `interlock.tamper` also flags an HTTP client calling the console's unlock or
  write routes; `metrics.snapshot()` reports histogram p50/p99 latency.
- `Verdict.ESCALATE`: hold a call for a human approver, bound to the exact
  call (one-use by default; session and TTL scopes; a block always wins; no
  approver means blocked). `NotApproved` is raised when it isn't approved.
- A durable review queue (`interlock.reviews`, `interlock reviews ...`): refuse
  now with a review id, release the identical retry exactly once after a human
  approves; quorum, two expiry clocks, a read-only MCP status server.
- Coding-agent hook adapters for Claude Code, Codex and Cursor
  (`interlock install-hook`), with the `builtin:coding-agent` policy pack.
- Declarative JSON/YAML policies with load-time typo checks, quarantine,
  locked rules, hot reload and trust-gated project overlays
  (`interlock policy`, `interlock trust`).
- Shell commands judged by what they do (`interlock.shell`,
  `command_intent_guard`); SQL judged by its effects and tables
  (`interlock.sql`, `sql_statement_guard`).
- A masking engine with checksum-validated entities, column rules and
  redact/mask/partial/keyed-hash strategies (`data_masking_guard`,
  `pii_argument_guard`); masked counts in receipts and reports.
- `runbook_guard`, `http_request_guard`, `http_status_guard`,
  `mcp_elicitation_guard`, `result_size_guard`, `tool_output_secret_redactor`.
- Receipt provenance (`call_id`, `policy_epoch`, `policy_verdict`,
  `approval`, `outcome`/`enforcer`, `elapsed_us`, `masked`), fail-closed sink
  writes, and `FileSink(shared=True)` for several writers.
- `interlock doctor`, `interlock report`, `interlock mcp scan`, and
  `interlock.posture.attest()` / `require()`.
- `interlock.metrics` (Prometheus text) and `interlock-sidecar --admin`.
- Sidecar clients choose what an unreachable daemon means
  (`unreachable="deny" | "degraded" | "allow"`), with a signed offline
  fallback policy (`interlock-sidecar --fallback-policy`).
- Placeholder credentials (`interlock.credentials`): `{{secret:id}}` filled
  after the decision, only where allowed, and scrubbed from results.
- Conformance suites: every rule of the coding-agent pack through the Claude
  Code, Codex and Cursor hooks, and every catalog detector against actions that
  must end in each of its verdicts and look-alikes that must not
  (`tests/conformance/`, `python3 tests/conformance/runner.py`).
- A guardrail robustness harness (ROADMAP R5): committed benign corpora
  (`benchmarks/fp/benign.jsonl`, plus the held-out `benign-heldout.jsonl`),
  per-rule and per-detector false-positive measurement
  (`measure_each_rule`, `measure_each_detector`, `--per-rule`,
  `--per-detector`), induced-blocking measurement over bait in non-execution
  fields (`--poisons`), and pathological-but-legal stress cases (`--stress`),
  each with a gate the test suite enforces. The default pack reports 0 false
  positives on both corpora, 0 induced blocks out of 560 poisoned calls, and a
  28 ms worst case under a 50 ms ceiling.
- An overhead benchmark (ROADMAP R12): `scripts/bench_overhead.py` measures the
  same benign corpus through an empty engine and through the default pack and
  reports the added p50/p95/p99 with a per-action breakdown and a regression
  gate (`benchmarks/overhead/README.md`).

- The review queue signs every row with an HMAC-SHA256 key kept beside the
  database (`reviews.key`, mode 0600) and outside it: editing the SQLite file
  alone can no longer approve a call, redirect an approval to another binding,
  edit the preview an approver is shown, or add an approver to satisfy
  `min_approvals` - the queue refuses a row it did not write.
  `ReviewQueue(key=..., key_path=...)` separates the key from the database;
  a pre-signing database is sealed on first open.

### Changed

- The egress detectors now cover their whole vocabulary class, not a hand-kept
  list, so each watches more tool names than before and none watches fewer.
  The 16 payload redactors (`egress.network` and `egress.sink`) and the
  private-IP, raw-IP and URL-scheme guards (`egress.network`) now also see the
  message synonyms (`send_email`, `gmail_send_message`, `slack_post`,
  `post_message`, `sns_publish`, ...), `http_put`, `http_patch`, `http_delete`,
  `http_request`, `curl`, `wget`, `download`, `browser_fetch`, `net_fetch` and
  `httpserver`. `url_scheme_guard` judges those new names on their `url`,
  `endpoint` and `uri` arguments only: a `host` is a hostname and an `address`
  a mailbox, so reading them as URLs would block `send_email(address=...)` or
  `http_request(host=...)` for a "missing scheme". The verbs it watched before
  (`http_post`, `http_get`, `fetch`, `request`, `send`, `upload`, `http.fetch`)
  read `host` and `address` exactly as they did. `data_volume_egress_guard`,
  `secret_entropy_egress_guard` and `canary_leak_guard` also gain `http_get`: no
  docstring or test stated why it was left out, so the omission was dropped.
  These three refuse, rather than rewrite, and they gain the message synonyms
  and the other new names above as well, so an oversized or high-entropy
  `send_email` or `slack_post` body is now blocked where it was not before. `canary_leak_guard` still watches
  `log` but not `write`. `egress_rate_limiter` now counts every
  `egress.network` call, including `http_get`, `request` and the message tools,
  against the same `limit`, except the generic `send_message` and
  `post_message` (see `data_egress` below), and `host_fanout_guard` adds
  `upload` and the message tools. `output_secret_redactor` adds `write` (`egress.sink`);
  `output_email_redactor` is unchanged. In `data_egress`,
  `network_egress_guard` and `pii_redaction_guard` read `egress.network` less
  the bare verbs `send` and `request` and the generic `send_message` and
  `post_message`, which the module excludes so an in-house tool of that name -
  a chat agent's reply-to-user tool, say - is not denied fail-closed for
  naming no destination (`egress_rate_limiter` skips the two generic names for
  the same reason, so such an agent is not capped after `limit` replies; the
  redactors still scan them). The other newly classified message tools
  (`sns_publish`, `chat_post_message`, `teams_send_message`,
  `discord_send_message`, ...) are now in `network_egress_guard`'s scope: under
  an allowlist, such a call that names no destination argument is refused
  fail-closed, exactly as `send_email` and `slack_post` already were. Give the
  tool a destination argument the guard reads, or pass an explicit
  `egress_actions=` list to keep the old scope;
  `pii_redaction_guard` now also covers `http_patch`, which it lacked only
  because the allowlist's PATCH support was added without widening the shared
  set. `sensitive_path_guard` reads `read.file` and adds `head`, `tail`, `view`
  and `read_text_file`. Those three factories' `egress_actions`, `actions` and
  `read_actions` defaults are now `None`, meaning "ask the vocabulary"; an
  explicit list is still honoured exactly. The module constants
  (`EGRESS_ACTIONS`, `DEFAULT_EGRESS_ACTIONS`, ...) remain importable as
  snapshots of the built-in layer. The coding-agent fetch tools (`WebFetch`,
  `web_fetch`) are filed under `egress` but not `egress.network`, so the
  coding-agent pack's verdicts do not change.
- One command string is analyzed once per event. `PolicyEngine.evaluate` opens
  an analysis memo keyed on `(command, cwd)` for the rule loop (and the
  shadow pass reuses it), so the rules with an `intent` condition share one
  parse instead of paying for one each. `Bash` evaluation on the committed
  benign corpus dropped from 1.26 ms to 0.67 ms p50; decisions are unchanged
  (`tests/test_intent_memo.py`).
- Shell parsing is bounded and shared. `parse()` now returns a memoised
  `ParsedCommand` inside `memoized_parse()` (nested in the engine's analysis
  memo), and `MAX_INPUT` dropped from 64 KB to 16 KB with a new `MAX_ARGS`
  cap of 4,096. A command past either cap is marked `.partial` and escalated
  by `unreadable-commands` instead of being half-read. Together these cut the
  worst pathological `Bash` case from 0.66 s to 28 ms and the benign-corpus
  p50 from 0.61 ms to 0.24 ms. Commands longer than 16 KB that previously got
  a full decision now escalate; that is the intended fail-closed bound.
- Every enforcement site dispatches through one exhaustive function, so a
  verdict it doesn't know is blocked rather than allowed (Python and Node.js).
- `destructive_command_guard` and `git_credential_guard` also parse commands;
  the parsed check only adds findings (`parse=False` keeps the old behaviour).
- A failed receipt write raises `Blocked` (policy `audit_sink`) instead of the
  sink's own exception.
- `token_budget_guard` lets a window reach its `limit` and blocks the call that
  goes over it, like the other budget rules (it used to block on reaching it).
- `destructive_command_guard`'s raw-text check blocks `dd` only when `of=` is a
  block device; `dd ... of=scratch.img` makes a file and is allowed.
- Mesh counts leave a node only as secret shares, and no total is released
  below a batch floor. The signed report envelope no longer carries `counts`
  (`interlock.mesh.report.build_counts` projects them separately), and
  `verify_report` refuses one that does, so `interlock mesh report submit`
  sends the consensus service digests and sightings only. `report build --out
  FILE` writes the count vector to `FILE.counts.json` (0600) for `submit` to
  share with two or more aggregators. The consensus engine counts organisations
  per rule from digests and sightings; `/v1/stats` and `export_stats()` keep
  the `rules` shape but `verdicts` is `null`, and a state file written before
  this change is scrubbed on load. `Aggregator.totals` and `combine_totals`
  refuse fewer than `min_batch` reconciled reports (default 3, at least 2;
  `mesh serve --role aggregator --min-batch N`); `POST /v1/totals` answers 422
  below it and `GET /v1/manifest` names it. Fire counts come from
  `interlock mesh consensus export --stats --aggregator URL --aggregator URL`
  (`interlock.mesh.aggregate.fire_totals`). Breaking: reports built before
  this change are refused, and reporters and collectors upgrade together.
- A mesh rule's `block` takes effect only with an operator grant (decision R5).
  The stable status's default ceiling is `modify`, so a community block is
  capped to an escalate on every ring; `interlock mesh grant block --pack P
  [--status S]` or `--rule ID [--pack P]` lifts it to the pack's verdict
  (`grant --list`, `grant revoke ...`; stored as `grants` in the node's
  `config.json`, which a watched policy now reloads on). A pack grant matches
  the subscribed name, not the pack's own `name`. Installed mesh rules carry
  `"origin": "mesh"` (a pack may not set it), `mesh resolve` reports `granted`
  and `capped`, and `mesh status` and `doctor` print "N mesh rules capped at
  escalate; no approver installed: shadow only". With no approver installed, a
  capped mesh rule's escalation (`Decision.mesh_ceiling`) is recorded as a
  shadow finding and the call proceeds (receipt `approval:
  shadow:no-approver`) where interlock settles it in process; every other
  escalation is still `NotApproved`, and a capped mesh escalation never
  replaces a local one. A `config.json` whose `ceilings` are exactly what
  `init` used to write reads as the new defaults. Breaking: a stable
  subscription stops blocking until its operator grants it.
- `interlock mesh publish` no longer needs a root key: `load_signers` requires
  only the targets, snapshot and timestamp keys (and log when present), and
  `publish` re-publishes the current root while the online keys match it and
  it has not expired. It refuses, saying a root ceremony is needed, when a new
  root is needed and the root keys are not there. Root metadata now expires
  after 197 days instead of 365, with a 46-day signing period
  (`metadata.ROOT_SIGNING_PERIOD`): `publish` warns inside it (the summary's
  `warnings`), with root keys present it signs the next root itself, and
  `interlock doctor` reports a subscription's root as due (`mesh.root` WARN) or
  expired (FAIL).
- Mesh reporting is off by default, local by default and never retroactive
  (decision R3). `interlock mesh report enable` is the one consent point: it
  records the enable time and the enabled layers in the node's `state.json`
  (`Subscriber.report_consent()`, `set_report_consent()`) and needs no commons.
  A bare `enable` turns on counts and sightings, `--digests`, `--fingerprints`
  (with `--alpha`) and `--sample RULE` each add their own layer, and `--off`
  turns them all off, the recorder included. Adding a layer moves the enable
  time to now. `build_report` and `build_counts` take keyword-only
  `enabled_since` and `enabled_layers`, which clamp `since` to the enable and
  keep only the enabled layers; `report build` applies them, and with nothing
  enabled it still builds the full report as a local preview. `report submit`
  refuses, before any connection, a report while reporting is off, a report
  built over time before the enable, and any layer (or counts to share) that
  is not enabled, naming the flag; it takes `--dir`. `INTERLOCK_MESH_NO_REPORT=1`
  makes `interlock.mesh.report.submit` refuse every upload (reports, shares,
  totals queries, gossip) with a `ReportError`. The new `interlock mesh report
  status`, `mesh status` and `doctor` (check `mesh.report`) show the consent and
  a preview of what a report would hold now; `Subscriber.status()` carries
  `report` instead of `recorder`. `GOVERNANCE.md` states that early-ring
  credentials go to organisations that report. Breaking: `submit` refuses until
  the operator runs `report enable`; `report enable --alpha` needs
  `--fingerprints`; and the recorder follows the consent, not `config.json`'s
  `recorder`, so a node that recorded before this change records again only
  after `report enable --fingerprints` or `--sample RULE`.
- Mesh samples need the reporter's data warranty. `interlock mesh report
  enable --sample RULE` refuses (exit 64) without `--i-warrant-samples`, which
  records `{"warranty": "lawful,no-personal-data,no-confidential", "at": TIME}`
  as the `attestation` of the reporting consent in `state.json`
  (`Subscriber.set_report_consent(..., attestation=)`, which refuses samples
  without it). A consent record whose samples have no warranty reads as no
  samples, so the recorder keeps none and `report build` leaves them out.
  `build_report(..., attestation=)` puts it in every body that carries samples
  (`interlock.mesh.report.WARRANTY`, `new_attestation`, `check_attestation`),
  `verify_report` refuses samples without it, and the consensus engine stores
  it with each sample and drops unattested samples from an older state on
  load. Breaking: a report with samples built before this change is refused,
  so nodes that share samples upgrade with the consensus service, and a node
  that enabled samples before this change runs `report enable --sample RULE
  --i-warrant-samples` again.

### Fixed

- `scripts/check_site.py` reads the Zensical TOML on Python 3.9 and 3.10 too: `tomllib` is 3.11+, so it falls back to `tomli`, now a dev extra, instead of failing the two site-config tests on the oldest interpreter CI runs.
- Claude Code results are checked where the text actually is: a `Read` result's
  file content is now scanned for injected instructions and masked in place, and
  an `Edit`/`Write` result no longer blocks on the agent's own content echoed back.
- Coding-agent hooks spell a path in its on-disk case on case-insensitive
  volumes, so `~/.SSH/id_rsa` still matches the pack's secret-file rules.
- `private_ip_egress_guard` and `raw_ip_egress_guard` read every IPv4 spelling a
  client dials (`http://2130706433/`, `0x7f.1`, `0177.0.0.1`, IPv4-mapped IPv6),
  not just dotted quads.
- `markdown_link_injection_guard` and `markdown_image_exfil_guard` match
  regardless of letter case.
- `output_secret_redactor` masks scoped `sk-proj-` / `sk-ant-` keys.
- `tool_output_secret_redactor` no longer masks snake_case identifiers as values.

## [0.0.1] — 2026-10-13

The first tagged release. interlock is alpha: the core API is stable and covered
by tests, but expect the surface to move before 1.0.

### Added

- **Guardrails for agent actions.** `@guard()` decides on every tool call before
  it runs, with three verdicts rather than two: allow, block, or **rewrite**
  (mask a secret, cap a value, force a dry run).
- **Result checking.** `@guard()` also inspects what a tool *returns*, so
  instructions injected through a web page, an email, or a document can be
  stopped before the agent reads them.
- **105 detectors** covering prompt injection, SQL and shell injection, secret
  and PII redaction, SSRF, network egress, MCP server trust, budgets, and loops.
  See the [detector catalog](docs/reference/detectors.md).
- **MCP trust.** Allowlist servers, pin tool schemas, catch a changed tool
  listing, and issue time-limited capability grants.
- **Scopes.** Per-tenant and per-agent policy trees, with an optional native
  accelerator (`interlock_scopes`, Rust) that resolves identically to the
  pure-Python fallback.
- **Audit log.** Chained, signed receipts for every decision. Arguments are
  hashed, not stored.
- **BRACE sandbox.** Runs subprocesses under bubblewrap on Linux or Seatbelt on
  macOS, generated from the same policy that guards the calls.
- **Node.js client.** The `interlock-guard` npm package and `interlock-sidecar`
  daemon apply the same Python policy to JS agents.
- **Integrations.** MCP client sessions, LangChain tools, and generic OpenAI /
  Anthropic tool loops via `enforce_tool_call` / `enforce_tool_result`.

### Notes

- Pure Python, no runtime dependencies, works offline. The `mcp` and `langchain`
  extras are optional.
- Not yet published to PyPI or npm; install from GitHub and pin a commit.
- Known limits are documented in the [security model](docs/security-model.md) —
  in particular, no rules installed means everything is allowed.

[Unreleased]: https://github.com/SourceShift/InterLock/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/SourceShift/InterLock/releases/tag/v0.0.1
