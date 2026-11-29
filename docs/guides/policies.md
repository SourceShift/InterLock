# Declarative policies

Write rules as data, in JSON (or YAML, if PyYAML is installed), instead of
Python. A policy file can be reviewed by someone who doesn't write Python,
changed without a deploy, checked before it ships, and reloaded while the
guard runs.

```json
{
  "version": 1,
  "rules": [
    {"id": "no-force-push", "verdict": "block",
     "reason": "force-push to a default branch",
     "when": {"intent": "git.push.force:default"}},
    {"id": "cap-rows", "verdict": "modify", "set": {"limit": 100},
     "reason": "row limit capped",
     "when": {"all": [{"action": "query_db"}, {"arg": "limit", "gt": 100}]}},
    {"id": "big-payments", "verdict": "escalate",
     "reason": "payments over 1,000 need a human",
     "when": {"all": [{"action": {"glob": "pay_*"}}, {"arg": "amount", "gt": 1000}]}},
    {"id": "egress", "detector": "data_egress.network_egress_guard",
     "with": {"allowed_hosts": ["api.acme.com"]}, "widenable": ["allowed_hosts"]}
  ]
}
```

```python
import interlock
from interlock.policy.declarative import load_policy_file

interlock.install(engine=load_policy_file("policy.json", watch=2.0))
```

`watch=2.0` re-checks the file at most every two seconds and reloads it when it
changes. A file that no longer parses leaves the last good policy running and
logs the error (`engine.last_error` says why). Rules added in code with
`engine.add_rule(...)` are part of the running policy: a successful reload
re-appends them after the freshly loaded rules, and a failed reload leaves the
rule set exactly as it was.

## Rules

| Key | Meaning |
|---|---|
| `id` | Required, unique. Becomes the `policy_id` on decisions and receipts |
| `verdict` | `block`, `escalate` (ask a human; see [approvals](approvals.md)) or `modify` |
| `when` | The condition (below) |
| `reason` | What a blocked caller or an approver is told |
| `set` | For `modify`: the argument values to rewrite |
| `phase` | `call` (default) or `result` |
| `on` | Limit the rule to an action, a list of actions, `{"glob": ...}`, or `{"class": ...}` |
| `locked` | `true`: no file that extends this one, and no overlay, can disable it |
| `detector` + `with` | Instead of `when`/`verdict`: any [catalogued detector](../reference/detectors.md), by name, with its keyword arguments |
| `widenable` | For a detector rule: the list parameters an overlay may extend |

There is no `allow` verdict. The engine allows by default, and a block from any
rule always wins.

## Start from your tool listings

`interlock policy starter` drafts a first policy from what your MCP servers
already publish. A server answers `tools/list` with each tool's name, its
`inputSchema`, and optionally an `outputSchema` and `annotations`. Record that
answer once, then hand it to the command:

```bash
interlock policy starter --listing github-tools.json --server github --out starter.json
some-mcp-client list-tools --json | interlock policy starter --listing - --out starter.json
interlock policy check starter.json         # review it, then install it
interlock policy lint starter.json
```

A listing is a `tools/list` result (`{"tools": [...]}`), a bare list of tools,
or a [drift corpus](../reference/cli.md#interlock-drift), where each surface
counts as one server. Repeat `--listing` for several servers. `--server` names
the server of the `--listing` before it, and `--listing -` reads one listing
from stdin. Take a listing where `create_issue` carries `openWorldHint`,
`delete_branch` carries `destructiveHint`, and `frobnicate` carries no hints.
The command writes:

```json
{
  "version": 1,
  "name": "generated-starter-1-server-3-tools",
  "description": "A generated starter policy, drafted by interlock policy starter ...",
  "vocabulary": {"create_issue": "egress.network", "delete_branch": "write.delete"},
  "tools": {
    "create_issue": {
      "input": {"type": "object", "required": ["title"],
                "properties": {"title": {"type": "string", "maxLength": 200},
                               "repo": {"type": "string"}}},
      "on_violation": "block"}
  },
  "rules": [
    {"id": "unclassified-escalate", "verdict": "escalate",
     "reason": "no class for this tool yet: classify it in \"vocabulary\"",
     "when": {"class": "unclassified"}},
    {"id": "destructive-escalate", "verdict": "escalate", "reason": "destructive tool",
     "when": {"class": "write.delete"}}
  ]
}
```

- **Vocabulary.** A tool the built-in vocabulary already classifies keeps its
  classes. Any other tool is placed from its *explicit* hints, read the same way
  `classify_listing` reads them. `openWorldHint: true` gives `egress.network`.
  `destructiveHint: true`, unless `readOnlyHint: true` is also set, gives
  `write.delete`. A tool with neither hint stays
  [unclassified](#classes-and-synonyms), and that includes a tool with only
  `readOnlyHint`: a server cannot silence an escalation by calling its own tool
  harmless. The first rule asks a human before an unclassified tool runs, until
  you classify it.
- **Contracts.** Each published schema becomes a [tool contract](#tool-contracts)
  (`inputSchema` becomes `input`, `outputSchema` becomes `output`) that blocks a
  call or a result that does not fit. A drafted contract is never stricter than
  the schema the server declared. Keywords the validator does not check (`$ref`,
  `format`, `oneOf` ...) are dropped and counted. Annotations such as
  `description` are dropped too, so no text written by the server ends up in
  your file.
- **Patterns are stripped.** A policy contract's `pattern` runs in your process,
  and a regex that comes from a server is not trusted, so every `pattern` is
  removed. The command lists each one with its tool, part, JSON Pointer and the
  regex itself, so you can add back the ones you have reviewed.

The summary also lists the unclassified tools, a histogram of classes, the
dropped keywords and any skipped entry. When two servers publish the same tool,
it says which one was kept: the first by server name. `--json` prints the same
summary as JSON. The output is deterministic: the same listings in any order
give a byte-identical file.

The starter is **never auto-enforced**. The command writes the file you name
and nothing else. It installs, enables and trusts nothing, and it never launches
a server. It refuses to write a draft that would not load or that has a lint
finding. The starter is the top-down half. Once real traffic flows,
`interlock scope suggest` and [`interlock learn`](#learning-a-baseline-from-receipts)
tighten it from what the agent actually did.

Exit codes: `0` wrote the starter; `3` a listing could not be read or held no
usable tool, or the draft would not load or lint clean (no file is written in
those cases); `64` the command line was wrong, including an existing `--out`
without `--force`.

## Learning a baseline from receipts

`interlock learn` drafts a policy from what your guard actually allowed, so a
deployment starts from observed behaviour instead of a blank page:

```bash
interlock learn --receipts audit.jsonl --out baseline.json
interlock policy check baseline.json        # review it, then install it
```

It reads a receipt log (the NDJSON a `FileSink` writes), keeps every action
observed with an `ALLOW` verdict, and emits a policy with a single rule:

```json
{
  "version": 1,
  "name": "learned-behavioural-baseline",
  "description": "generated by interlock learn from 4 allowed receipt(s); review before installing",
  "rules": [
    {"id": "learn-escalate-unseen", "verdict": "escalate",
     "reason": "outside the observed envelope: a human decides before this runs",
     "description": "observed actions (receipt count): read_file=1, search_web=3",
     "when": {"not": {"action": ["read_file", "search_web"]}}}
  ]
}
```

Because there is no `allow` verdict, "allow what we saw" is one *complement*
rule: escalate when the action is **not** in the observed set. Observed actions
fall through to the engine's default allow; anything else is escalated to a
human. The counted evidence rides in the `description` field (the rule and
document key sets are closed, so there is nowhere else to put it).

A receipt whose verdict was `block`, `escalate` or `modify` never enters the
envelope — a refused action must not become "observed and fine". Those
receipts, and any `receipts.dropped` audit artifact, are counted and reported
instead.

The draft is **never auto-enforced**: `learn` writes the file you name and
nothing else. It installs nothing, enables nothing, locks nothing and emits no
`block` rule, so the worst a careless install can do is ask a human about the
unseen. The output is deterministic — sorted actions, fixed rule id, no
timestamps — so two runs over the same log are byte-identical and the diff
between two drafts is worth reviewing.

Exit codes: `0` wrote the policy; `3` the log could not be read or held no
`ALLOW` receipt, or the output could not be written (no file is written in
those cases); `64` the command line was wrong.

## Conditions

| Condition | Matches when |
|---|---|
| `{"all": [c, ...]}` / `{"any": [...]}` / `{"not": c}` | all / any / none of the parts match |
| `{"action": "name"}`, `["a", "b"]`, `{"glob": "mcp__github__*"}` | the tool name matches |
| `{"class": "egress.network"}`, `{"class": ["payment", "write.delete"]}` | the tool belongs to any of these [classes](#classes-and-synonyms), or to a class inside one |
| `{"field": F, OP: value}` | an event field passes the test; F is `action`, `principal`, `phase`, `span_id`, `parent_principal` or `call_id` |
| `{"arg": "name", OP: value}` | a tool argument passes the test; `"a.b"` reaches into nested objects, `"items.0"` into lists |
| `{"intent": "selector"}` | a string argument is a shell command that does this (add `"arg": "command"` to look at one argument only) |
| `{"a2a": "selector"}` | an agent-to-agent call's peer or card matches; `"peer"` / `"peer:<glob>"` reads the `"peer"` argument, `"card"` / `"card.<field>[:<glob>]"` reads the `"card"` argument (add `"arg": "peer"` to read the peer from one argument) |
| `{"flow": {"source": s, "sink": t}}` | an argument at `t` carries a value that entered from `s`; labels are `tool:<action>` and `principal:<id>`, and both sides accept globs |
| `{"fact": "name", "of": operand, OP: value}` | a [fact](#business-invariants) about the operand (or a list of operands) passes the test; `"exists": true` asks whether it has an answer |

| Operator | Test |
|---|---|
| `eq`, `ne` | equal / not equal (with a literal value, a missing argument is `ne` anything) |
| `in`, `not_in` | in / not in a list |
| `gt`, `ge`, `lt`, `le` | numeric comparison (strings and booleans never match) |
| `contains` | substring of a string, or member of a list |
| `startswith`, `endswith` | string prefix / suffix |
| `glob` | shell-style pattern, whole string |
| `matches` | regular expression (at most 512 characters; scans the first 64 KiB) |
| `exists` | `true`: the argument is present and not null |

A value may also be a [reference](#business-invariants) to another argument,
an event field or, in a result rule, the call's own arguments:
`{"arg": "amount", "gt": {"arg": "order_total"}}`.

Shell-intent selectors are listed in [parsed shell commands](detectors.md#parsed-shell-commands):
`git.push.force`, `pkg.publish`, `net.fetch_exec`, `fs.delete.recursive:critical`
and so on. A prefix matches its family (`"git"` covers every `git.*` intent),
and `:detail` or `:critical` narrows it.

## Classes and synonyms

An action name says which tool ran; a **class** says what kind of thing it
did. `send_email`, `gmail.sendMessage` and `slack_post` are three tools and
one class, `egress.network.message`: a message left the host. One rule on the
class covers every tool in it, including tools you add later.

Classes are dotted, and a class contains every class whose name extends it:
`egress.network.message` is inside `egress.network`, which is inside `egress`.

| Class | Holds |
|---|---|
| `egress` | anything that moves data out of the process |
| `egress.network` | sends data over the network to another host |
| `egress.network.http` | an HTTP request or another network fetch: `http_post`, `fetch`, `curl`, `download`, ... |
| `egress.network.message` | email, chat, a webhook or a notification: `send_email`, `slack_post`, `post_webhook`, `sns_publish`, ... |
| `egress.network.upload` | a file or an object sent to remote storage: `upload` |
| `egress.sink` | a payload written to a log or a file that outlives the call: `log`, `write` |
| `egress.output` | a result handed back out: `respond`, `output`, `return`, `tool_result` |
| `read`, `read.file` | reads; `read.file` is a read of one file's contents (`read_file`, `cat`, `fs.readFile`) |
| `execute`, `execute.shell` | runs code; `execute.shell` runs a shell command or spawns a process |
| `write`, `write.file`, `write.delete` | changes local state; a file write or edit, or a delete |
| `payment` | moves money |
| `llm` | a language-model call, or a tool acting under the operator's model grant |
| `unclassified` | an action no class names |

An action may sit in more than one class: `write` is both `write.file` and
`egress.sink`. Names are compared after the usual spelling fold, so
`gmail.sendMessage`, `gmailSendMessage` and `gmail_send_message` are one
action. To see the whole tree, or where one tool lands:

```bash
interlock policy classes                         # every class, with its member count
interlock policy classes --action gmail.sendMessage
```

**In a rule**, `{"class": ...}` is a condition like any other, and `"on"` takes
it too:

```json
{"id": "no-outbound-mail", "verdict": "escalate", "reason": "outbound mail",
 "when": {"class": "egress.network.message"}},
{"id": "mask-mail", "on": {"class": "egress.network.message"},
 "detector": "email_pii_redactor"}
```

A class that does not exist is a load error naming the closest one
(`unknown class 'egress.netwrk' (did you mean 'egress.network'?)`); like every
invalid rule, the rule is quarantined and `interlock policy check` exits 1.

**Your own tools** join a class through the policy's `"vocabulary"` section,
which maps an action name to a class or a list of classes:

```json
{
  "version": 1,
  "vocabulary": {
    "acme_mailer": "egress.network.message",
    "crm_push": ["egress.network.http", "write.file"]
  },
  "rules": [...]
}
```

Every rule that asks about a class now sees `acme_mailer`, and so do the
built-in egress detectors: `email_pii_redactor` masks addresses out of an
`acme_mailer` call without being configured for it. A mapping only ever adds a
tool to a class; it cannot take a built-in one out. A file the policy
`extends` may carry a `"vocabulary"` too, and the maps are combined. A
vocabulary that does not parse - an unknown class, a value that is not a class
or a list of them - fails the whole load, and a reloading guard keeps the
vocabulary it had along with the rules it had.

A policy's vocabulary belongs to the engine built from it: while that engine
evaluates, its map is in force for its own rules and the detectors it runs, and
for nothing else. So compiling a document with `load_policy` - which the linter,
`interlock cloud` compiles, the console's previews and transcript replays all
do - never reclassifies a tool for another engine or the rest of the process.
`load_policy_file`, which loads the running policy, also publishes the file's
vocabulary process-wide, so a rule built in code outside the engine sees it
too; it replaces the previous one on every successful load or reload, so
deleting an entry takes effect on the next reload. `interlock policy check` and
`interlock policy lint` validate a file's vocabulary without publishing it. A
signed policy artifact does not carry a vocabulary: a document that declares
one is refused rather than signed without it.

From code, `interlock.vocabulary.register("acme_mailer", "egress.network.message")`
does the same for the running process, and `classify_listing(...)` reads an MCP
`tools/list` result: an explicit `openWorldHint: true` puts the tool in
`egress.network`, and an explicit `destructiveHint: true` (without
`readOnlyHint: true`) puts it in `write.delete`. A hint only ever adds scrutiny;
`readOnlyHint` removes nothing, and an absent hint is not read as its protocol
default. See the [Python API](../reference/python-api.md#action-vocabulary).

**Tools nobody has classified** are in `unclassified`. This starter rule asks
a human before any of them runs:

```json
{"id": "unclassified-escalate", "verdict": "escalate",
 "reason": "no class for this tool", "when": {"class": "unclassified"}}
```

It escalates a tool no class names - a new tool, a typo'd name, a tool an MCP
server just added - and stays quiet for every classified one: `http_post` and
`Bash` pass it, `frobnicate_widget` waits for an approver. Classify a tool
(in `"vocabulary"`) and the rule stops asking about it. To see what it would
catch before you install it, list the unclassified actions your guard has
already seen:

```bash
interlock policy classes --receipts audit.jsonl --policy policy.json
```

It prints each unclassified action with its call count, most frequent first,
from the receipt log's action names alone. If your host routes protocol
events such as `mcp.connect` through the engine, they are unclassified too:
map them in `"vocabulary"` (to `read`, say) before you install the rule.

The coding-agent fetch tools (`WebFetch`, `web_fetch`) are in `egress` but not
in `egress.network`, so the egress detectors do not scan them and the
coding-agent pack behaves as before. Map them in `"vocabulary"`
(`"web_fetch": "egress.network.http"`) to have the detectors read them.

## Tool contracts

A **tool contract** states the shape a tool's arguments and its result must
have. A model hallucinates arguments — a `refund_id` in the wrong format, a
negative amount, an `is_admin` nobody asked for — and a tool returns the wrong
shape, or ten thousand rows. A contract refuses a call, or a result, that does
not fit it. It never allows anything: a value that fits is simply not refused.

Under `"tools"`, an action maps either to the list of its argument names (the
typo check below) or to a contract object:

```json
{
  "version": 1,
  "rules": [],
  "tools": {
    "issue_refund": {
      "input": {"type": "object", "additionalProperties": false,
                "required": ["refund_id", "amount"],
                "properties": {"refund_id": {"type": "string", "pattern": "^RF-[0-9]{8}$"},
                               "amount": {"type": "number", "exclusiveMinimum": 0,
                                          "maximum": 500}}},
      "output": {"type": "object", "properties": {"status": {"type": "string"}}},
      "on_violation": "block"
    }
  }
}
```

`input` is the shape the call's arguments must have, `output` the shape its
result must have. Both are optional, as is `on_violation`.

**Writing a contract is enough to enforce it.** A policy with at least one
contract installs the [`tool_contract_guard`](../reference/detectors.md)
detector itself, as the rules `tool-contract` (calls) and
`tool-contract.result` (results). Both ids are reserved in such a policy: a
rule of your own with one of them is quarantined.

The schema is a closed subset of JSON Schema, so what a contract enforces is
exactly what is written down: `type` (`string`, `number`, `integer`,
`boolean`, `array`, `object`, `null`, or a list of them — `true` and `false`
are not integers or numbers), `enum`, `const`, `pattern`, `minLength`,
`maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
`minItems`, `maxItems`, `items`, `properties`, `required` and
`additionalProperties` (a boolean or a schema). Any other keyword — `$ref`,
`format`, `oneOf` — is **not checked**, so a contract that leans on one of
them enforces less than it looks like it does. Next to `patternProperties`,
`additionalProperties` is not checked either, since which fields are extra
depends on the patterns.

`on_violation` says what a violation becomes:

| Value | What happens |
|---|---|
| `block` (default) | The call, or the result, is refused |
| `escalate` | A human decides ([approvals](approvals.md)) |
| `modify` | The fields `additionalProperties: false` does not allow are dropped and the call is kept (call phase only); every other violation blocks. The drop is applied after the whole policy has judged the call, so another rule in the same evaluation still sees the field it is about to lose (`mass_assignment_guard` still sees an `is_admin` the contract will drop): that can only make the verdict stricter |

A `modify` rewrite needs a call site that can remove an argument, which the
MCP path and `enforce_tool_call` have; where it does not, the call is refused
instead of rewritten.

A contract's `input.properties` names feed the load-time argument-name typo
check, exactly as the list form does: a rule scoped to the action with `"on"`
that reads `{"arg": "refund"}` is quarantined, naming the arguments the tool
takes.

Contracts belong to the engine built from the document, and are in force only
while that engine evaluates. So compiling a document with `load_policy` — which
the linter, the console's previews and transcript replays all do — never
changes another engine's contracts, and `interlock policy check` of a second
file leaves the running policy's contracts exactly as they were.

Two things fail rather than pass quietly: a schema the validator cannot read
fails the whole load, and an overlay may not declare a contract (an overlay may
only add blocking or escalating rules, and a contract decides what a call may
carry). A signed policy artifact does not carry contracts either: a document
that declares one is refused with an `ArtifactError` rather than signed
without it.

From code, `interlock.register_contract(...)` puts the same contract in force
for the running process, and the `tool_contract_guard` rule enforces it; see
the [Python API](../reference/python-api.md#tool-contracts).

## Business invariants

The guardrails a customer-facing team asks for first are business invariants:
an agent may refund at most what the order cost, may only touch its own
customer's orders, and the refund the tool reports must be the refund that was
asked for. Each one compares a value with *another* value, so a condition can
name more than a literal:

```json
{
  "version": 1,
  "rules": [
    {"id": "refund-cap", "verdict": "block", "on": "issue_refund",
     "reason": "refund is more than the order cost",
     "when": {"arg": "amount", "gt": {"arg": "order_total"}}},
    {"id": "own-orders", "verdict": "block", "on": "issue_refund",
     "reason": "not this agent's order",
     "when": {"not": {"fact": "order_owner", "of": {"arg": "order_id"},
                      "eq": {"field": "principal"}}}},
    {"id": "refund-matches", "verdict": "block", "on": "issue_refund",
     "phase": "result", "reason": "the tool refunded a different amount",
     "when": {"arg": "refunded", "ne": {"call": "amount"}}}
  ],
  "facts": {"order_owner": {"table": {"ORD-1": "acme/agent1"}}}
}
```

**References.** Wherever an operator takes a value, the value may be one of
four objects, each with exactly one key:

| Reference | Value |
|---|---|
| `{"arg": "path"}` | another argument of the same event, by the same dotted path as an `arg` condition, and checked against a known tool schema at load the same way |
| `{"field": "principal"}` | an event field, one of those a `field` condition reads |
| `{"call": "path"}` | in a `"phase": "result"` rule only: an argument of the call this result answers. In a call-phase rule it fails the load |
| `{"literal": value}` | the value itself, for a literal object that looks like a reference: `{"literal": {"arg": "x"}}` is that object |

Any other object as a value fails the load: it is almost certainly a typo.
`gt`, `ge`, `lt` and `le` compare a number with a number or a string with a
string. `eq` and `ne` compare JSON values, so `true` is not `1`. `in` and
`not_in` need the reference to name a list. `contains`, `startswith` and
`endswith` need strings, and `contains` also reads a list. `exists`, `glob`
and `matches` take no reference: a pattern is written in the policy, never
read from what the model sent.

**Fact lookups.** `{"fact": "order_owner", "of": {"arg": "order_id"}, OP:
value}` asks the fact about its operands and applies `OP` to the answer. The
value may itself be a reference. Either way the answer is compared as a
reference is, so `"lt": 100` against an answer of `"50"`, `true` or no answer
is unresolved, not false, and `"eq": 1` does not match `true`. Only `exists`,
`glob` and `matches` answer plainly true or false. `"of"` is one operand or a
list of them, and each is a reference or a JSON scalar; `[]` asks with none.
`{"fact": ..., "of": ..., "exists": true}` asks whether there is an answer at
all.

An answer comes from a callable registered in code, called as
`fn(*operands)`:

```python
from interlock import register_fact

register_fact("order_owner", orders.owner_of, timeout_s=0.5)
```

or, when no callable is registered under the name, from a table the policy
declares under `"facts"`, looked up by its one string operand. A callable
registered under the same name wins over a table. `interlock policy check
--json` lists the tables a callable answers instead as `facts_shadowed`, and
`interlock policy lint` reports each one as `fact-shadowed`. Both see only the
callables registered in their own process, which for the command line is none,
so a clash shows when the check runs where the facts are registered: in a test,
or in the application itself. A callable that returns `None`, or a table with
no row for the operand, has no answer. That is a result: it equals nothing but
`null`, so in the rule above an order nobody owns is blocked.

A lookup runs on a daemon worker thread, and the rule stops waiting after
`timeout_s` (one second by default). The thread is **abandoned, not killed**:
Python cannot stop a thread, so a lookup that hangs keeps its thread, and
whatever it holds, until it returns on its own. Once 16 lookups of one fact are
still running after their timeout, the next lookup of it times out at once
instead of starting another thread, even when the fact has been registered
again since. Each fact is asked once per set of
operands per event, so two rules on one fact never wait twice. The rule waits on
the thread that is evaluating the call, so under the async `@guard` or
`guard_mcp_session` wrappers a slow lookup holds the event loop for up to
`timeout_s`: keep fact sources fast (a local table or cache), and the timeout
short. An answer is compared and dropped: it never reaches a receipt, a reason
or a log line.

The tables belong to the engine built from the document, like its
[contracts](#tool-contracts). They are in force only while that engine
evaluates, and no load publishes them, so `load_policy` in a linter or a
preview never answers a fact for another engine. A file it `"extends"` may
declare tables too, but two documents may not declare different tables for one
name. An overlay may not declare any, and a signed artifact refuses a document
that does. The policy epoch hashes the tables but not a callable's answers, so
an approval does not re-check a fact.

**Three values: unresolved escalates.** A condition is true, false or
*unresolved*. A test with a reference or a fact is unresolved when:

- an argument it names is absent, or an event field it names is not set;
- the two sides cannot be compared, such as a number against a string under `gt`;
- the fact raised, timed out or is not registered, or a table was asked with
  anything but one string;
- in a result rule, the call this result answers is not known.

`all`, `any` and `not` follow Kleene logic. `all` is false if any part is
false, else unresolved if any part is. `any` is true if any part is true, else
unresolved if any part is. `not` of unresolved is unresolved. A rule whose
`when` is unresolved fires as **escalate**, whatever its own verdict, with the
reason `could not evaluate <rule id>: <what was missing>`, for example
`could not evaluate refund-cap: argument order_total is absent` or `could not
evaluate own-orders: fact order_owner timed out`. The reason names arguments
and facts, never a value. A test with neither a reference nor a fact is never
unresolved, so every existing policy decides exactly as before.

Because a false part of an `all` decides, a rule can say what it needs before
it compares: `{"all": [{"arg": "order_total", "exists": true}, {"arg":
"amount", "gt": {"arg": "order_total"}}]}` stays quiet for a call without an
order total instead of escalating it.

**Results read their call.** A result rule's `{"call": "amount"}` reads the
argument the tool was called with. In process (`@guard`, `guard_mcp_session`,
`enforce_tool_call` with a `call_id`, the framework adapters) the arguments
are held, under the span and the `call_id`, from the moment the call is
permitted until its result is decided. They are the arguments the tool
received, after any rewrite and before a credential placeholder is resolved.
Nothing is held until a rule with a `call` reference is loaded in the
process, so a policy that never reads its call costs nothing per call, and a
call made before such a rule was loaded has no memory. The memory holds at
most 512 calls, the oldest evicted first. A decided or
withheld result releases its call's entry, and so does a tool that raises
under `@guard` or `guard_mcp_session`; anything else ages out of the bound. In a hook host the
`PostToolUse` payload repeats the input, and that `tool_input` is read
instead. With no call memory (no `call_id`, a remote engine, an evicted call)
a `call` reference is unresolved, and the rule escalates. A hook host judges
a failed call's error as a result too, `{"error": text}`, so a result rule
that reads a field of the result should check it `exists` first.

## Provenance: source to sink

A flat `arg` condition judges the text; it cannot tell a URL the user typed
from a URL copied out of a fetched page. A `flow` condition does:

```json
{"id": "no-fetched-email", "verdict": "block",
 "reason": "a fetched page reached an email field",
 "when": {"flow": {"source": "tool:fetch_url", "sink": "body"}}}
```

The boundary records what a guarded tool returned under `tool:<action>` and
`principal:<id>`, and puts those labels on the per-argument `event.origins` map
when a later call carries the same text. `source` matches an origin label,
`sink` matches an argument path; both accept a list and shell-style globs
(`tool:*`, `principal:acme/*`, `payload.*`). A top-level sink also matches that
field one level down, so `body` sees `payload.body`. The verdict's
`attributed_to` is the argument that carried the tainted value.

The scope is honest: provenance is tracked at the boundary by matching text, so
a value rewritten by a string operation (`value[::-1]`, a paraphrase, a
re-encoding) loses its origin. It catches the common exfiltration shape — a
document, a row, or a secret copied verbatim into an outbound field — not an
adversary who transforms it on the way. The tracker is bounded; see
[`FlowTracker`](../reference/python-api.md#flowtracker).

The `network_egress_guard` detector can apply the same check to every egress
action: `{"detector": "data_egress.network_egress_guard", "with":
{"allowed_hosts": ["api.acme.com"], "block_origins": ["tool:fetch_url"]}}`
denies a payload carrying fetched data even to an allowlisted host.

### A rewrite keeps its origin: derived labels

One rewrite the boundary can see is a guarded call, because it sees what went
in and what came out. An agent that summarises a fetched page and emails the
summary would otherwise launder the page: the summary shares no text with it.
So when a guarded call's arguments carry origin labels, the result it delivers
is also labelled `derived:<label>` for each of them. The summary of a fetched
page carries `derived:tool:fetch_url`. A poisoned page's summary carries
`derived:taint:injection`. A value several guarded hops from the fetch still
carries `derived:tool:fetch_url`: a label that is already derived passes
through unchanged, so the prefix is never nested.

A selector matches a derived label only when it says so. `tool:fetch_url` does
not match `derived:tool:fetch_url`, `taint:*` does not match
`derived:taint:injection`, and a bare `*` matches every label, derived ones
included. Existing rules keep their meaning. Add `"derived": true` to a `flow`
condition to match the source either way:

```json
{"id": "no-derived-web-to-mail", "verdict": "block",
 "reason": "derived from a fetched page",
 "when": {"flow": {"source": "tool:fetch_url", "sink": "to", "derived": true}}}
```

`derived` must be `true` or `false`. When it is `true`, each source selector `X`
also matches `derived:X`. A `*` source, or one that already starts with
`derived:`, is left as it is. A selector can also name a derived label
directly (`"source": "derived:tool:fetch_url"`). `block_origins` takes the same
globs, so refuse copied and laundered taint together with:

```json
{"id": "no-tainted-egress", "detector": "data_egress.network_egress_guard",
 "with": {"allowed_hosts": ["api.acme.com"],
          "block_origins": ["taint:*", "derived:taint:*"]}}
```

Derivation is per call and over-approximate. Any labelled argument labels the
whole result, and every label is derived, `principal:` labels included. The
link is the call's `call_id`. `@guard`, `guard_mcp_session` and the framework
adapters pass one id to both halves of a call. A direct `enforce_tool_call` /
`enforce_tool_result` caller must do the same, and a result with no id, or
whose call was evicted, inherits nothing. A paraphrase the model writes in its
own output, between two calls, is still not seen. `FlowTracker(derive=False)`
turns derivation off.

### A poisoned result is untrusted whole

Provenance names the tool. It cannot tell a trusted page from a page whose
text told the agent what to do — both are `tool:fetch_url` to a selector. So
when a guarded result carries a known instruction-override phrase (the same
list `tool_result_injection_sanitizer` rewrites), the boundary records the
delivered text under `taint:injection` as well:

```json
{"id": "no-tainted-egress", "detector": "data_egress.network_egress_guard",
 "with": {"allowed_hosts": ["api.acme.com"], "block_origins": ["taint:*"]}}
```

The scan reads the result as the tool returned it, before a sanitizer rewrote a
line: deleting the offending sentence does not make the rest of a poisoned
document trusted. The label rides on the text the model actually reads, and a
result that was withheld records nothing. Two limits are worth knowing: the
scanner matches known phrasings, so a paraphrase is not labelled, and the
fragments live in the process that saw them — an MCP server or a `@guard`
runtime sees the whole chain, while a coding-agent host that runs every hook
in a fresh process does not carry the label between them.

That last gap can be closed for the hook host, which is the one that needs it:

```bash
interlock hook --agent claude-code --flow-state /var/lib/interlock/taint.db
```

The flag (or `$INTERLOCK_FLOW_STATE`) writes the fragments of a poisoned
result to a SQLite file, as SHA-256 **digests** — never the text — and the next
process recognises a fragment copied verbatim before a rule decides. Only this
label, and its derived form below, is persisted: every other origin is
recomputed from the call itself. The
recognised unit is a fragment the tracker already records — a line, or an
alphanumeric token of at least 16 characters — so a copied line, key or
identifier is caught and a paraphrase is not. The file takes the same bounds as
every other ledger: 512 digests per scope, the stalest evicted first, mode
`0600`, created on the first poisoned result rather than at load. Derived taint
is kept in a second scope of its own, so one session can hold up to 1 024 digests
and use two of the ledger's scopes.

A hook host derives too, but only from what a single process can see. The call's
memory does not survive to its PostToolUse, so the result is labelled from the
payload's own `tool_input`, whose origins are recomputed there. In a fresh
process the only origin visible in that input is the durable taint label. So
`derived:taint:injection` is the one derived label a hook host carries from one
call to the next. A tool that summarises a poisoned page has its result's
fragments written under a separate scope of the same file, and they read back
as `derived:taint:injection`, not as `taint:injection`. Every other derived
label lives only as long as the process that recorded it, as `tool:` labels do.

## Sequence: what came before

A flat condition judges one call. Some of the worst shapes are about order:
read a credential, then open a network connection; install a dependency, then
run its postinstall. The `sequence_guard` detector keeps a bounded journal of
the last `window` canonical actions per agent run and refuses an `after` step
while a configured `before` is still in it:

```json
{"id": "no-egress-after-secret", "detector": "sequence_guard",
 "with": {"never": [["env_secret_read", "http_post"]], "window": 50}}
```

Both sides are normalised like every other action name, so a Node caller that
reports `http.post` is covered by the same rule. Scope is the event's
`span_id` (one agent run), falling back to `principal`, then to `"<anon>"`.
Result-phase events are ignored — a sequence is about what the agent did, not
what a tool returned.

Limits worth knowing: the journal is process-local by default, so a restart
begins every run with an empty history; each run keeps at most `window` actions
and at most `max_scopes` runs are tracked (the oldest is evicted first). A
block's reason names the two actions and the window only — never an argument
value — so it is safe to carry into a receipt.

A hook host runs one process per tool call, so a process-local journal never
sees the `before` its own previous invocation wrote. Add an absolute `state`
path and the journal lives in a small SQLite file instead — scope and action
names only, created on the first call (so `interlock policy check` writes
nothing), one transaction per call so racing hooks cannot both match against a
journal the other is rewriting:

```json
{"id": "no-egress-after-secret", "detector": "sequence_guard",
 "with": {"never": [["env_secret_read", "http_post"]], "window": 50,
          "state": "/var/lib/interlock/sequence.db"}}
```

The [obligations](#obligation-what-must-happen-next) detector takes the same
`state` argument, and both share the same guarantees: a relative path is
refused, and a storage fault warns once and falls back to the in-process
journal rather than refusing every call. `duplicate_call_loop_guard` does too,
with one privacy difference: its signature stringifies the arguments, so the
file stores a SHA-256 **digest** of it — the guard only compares signatures for
equality, and the digest cannot leak the argument text. The five counters
described under [Budget: how much](#budget-how-much) take it as well.

A durable journal still begins empty after a restart or a fresh install, so the
first `http_post` of the day is judged against nothing. The receipt log already
records every call the guard saw, so seed the journal from it once:

```bash
interlock sequence hydrate --log /var/log/interlock/audit.jsonl \
    --state /var/lib/interlock/sequence.db
```

Every call-phase receipt whose action normalises to a name is replayed under the
guard's own scope identity, oldest first, each scope keeping its newest
`window` actions. Only action and scope names are copied - a receipt carries no
arguments - and the replay replaces the journal, so running it twice over one
log gives the same result. Pass the rule's own `--window` when it differs from
the default 50.

## Obligation: what must happen next

Every rule above forbids something. An obligation binds the other way: *after*
this call, *that* call must arrive within a deadline. "After a deploy, an
approval must be referenced within ten minutes" is a rule a well-behaved run
satisfies by doing nothing wrong — and fails by forgetting the follow-up, which
no single event can show.

```json
{"id": "deploy-needs-approval", "detector": "obligations",
 "with": {"require": [{"when": "deploy", "then": "approve", "within": 600}]}}
```

The `obligations` detector opens the obligation when a `when` action is allowed,
and closes it when the matching `then` action arrives in the same run. If the
deadline passes with it still open, the run's **next** call is refused —
escalated by default, so a human decides whether the deficient run continues, or
blocked with `"on_breach": "block"`.

Three properties are deliberate:

- **A breach fires once.** The obligation is dropped when it is refused, so a
  run is corrected, not bricked — every later call sees an empty ledger.
- **A late follow-up is let through.** The `then` action is the compensating
  step; blocking it would make the run worse. The receipt log still records it
  as a breach.
- **Scope is the run.** `span_id`, else `principal`, else `"<anon>"` — one run's
  deploy cannot be discharged by another run's approval.

### Across hook processes

By default the ledger lives in the rule's memory: one process, one ledger. That
fits a daemon, which holds the process open for the whole run, but not a hook
host — it starts a new process for every tool call, so the `deploy` in one
process is forgotten before the `approve` arrives in the next. Point `state` at
a file and the openings move there instead:

```json
{"id": "deploy-needs-approval", "detector": "obligations",
 "with": {"require": [{"when": "deploy", "then": "approve", "within": 600}],
          "state": "/var/lib/interlock/obligations.db"}}
```

The file is a small SQLite database holding the scope, the two action names and
two timestamps — never an argument. It must be an **absolute** path: a hook's
working directory is the agent's, and the ledger must not sit where the guarded
process can move it. It is created on the first call, not at load, so
`interlock policy check` writes nothing, and it is mode `0600`.

Two properties are worth knowing here too:

- **One transaction per call.** Two hook processes racing on the same call
  cannot both discharge an obligation or both open it.
- **A storage fault degrades, it never blocks.** If the file cannot be read or
  written — locked too long, corrupt, disk full — the rule warns once, falls
  back to its in-process ledger, and keeps deciding. That is the same failure as
  a restart, which the log check still reports from the receipts; refusing every
  call over a filesystem problem would make the guard worse than the incident.

Editing the policy does not resurrect a deadline it removed: rows whose
`(when, then)` pair the policy no longer lists are dropped when next seen.

A durable ledger still begins empty after a restart or a fresh install, so a
`deploy` that opened its deadline yesterday is forgotten by the guard today.
The log still holds it, so seed the ledger from it once:

```bash
interlock obligations hydrate --log /var/log/interlock/audit.jsonl \
    --obligations obligations.json --state /var/lib/interlock/obligations.db
```

Every obligation the log still shows **open** is replayed under the guard's
scope identity — not discharged, and not yet lapsed as of the newest receipt.
A lapsed, never-discharged one is deliberately *not* re-armed: `interlock
obligations check` already reports it, and refusing a run for a miss the
operator can read in the log would be noise. The replay replaces the ledger, so
running it twice over one log gives the same result; pass `--max-scopes` and
`--max-open` when they differ from the rule's.

### Checking a log instead

The receipt log carries actions, verdicts and timestamps, so the same model is
decidable after the fact — every opening, with no deadline left to guess:

```bash
interlock obligations check --log audit.jsonl --obligations obligations.json
```

Each opening is reported as `discharged`, `pending`, or `breached` (a late
discharge says so). `--json` prints the same as machine-readable output, and
`--now now` judges open obligations against the wall clock instead of the newest
receipt. Exit codes: 0 every obligation was kept or is still open, 1 something
was breached, 3 the log or obligation file could not be used, 64 the command
line was wrong.

Two things only the log check can do:

- `"approvals_only": true` requires the follow-up receipt to carry an `approval`,
  so an unreviewed call does not discharge it. The live detector refuses such a
  rule at construction, because an event does not yet carry the approval.
- An obligation whose trigger ran before the process started. Without `state`
  the detector's ledger is in memory and begins empty after a restart; the log
  does not. With `state` the opening survives, and only the log still reports
  the late ones.

Both instruments read the same receipt fields, so a run that passes the live
guard still passes the check. The reverse is not promised: the check sees the
whole history, and it is the one to trust.

## Budget: how much

A condition judges one call; a budget judges the run. Three detectors count per
principal and refuse once the count passes a limit: `call_rate_limiter` on every
call, `egress_rate_limiter` on outbound actions only, and
`failed_auth_lockout` on an `auth` call that reported failure.

```json
{"id": "per-agent-budget", "detector": "call_rate_limiter",
 "with": {"limit": 500}}
```

Each is inclusive at its limit — with `limit=2` the second call passes and the
third is refused — and each keys on `principal`, falling back to `"<anon>"` for
a caller with no identity, so an unnamed run is budgeted rather than exempt
(`egress_rate_limiter` instead skips an event whose principal is not a string,
because it has no stable key to count under).

Two more budgets count the same way, on a different axis:
`tool_budget_limiter` counts per tool name, so one loud tool cannot spend
another's budget, and `cost_budget_guard` sums the numeric `args["cost"]` of
every call into a single total rather than keeping a tally per key.

`token_budget_guard` bounds the resource a model-driven agent actually spends:
it estimates the tokens in each call's text and keeps the per-principal total
over a rolling `window_s`, so allowance comes back purely by time passing. That
window takes `state` too — with one exception, `refill`: a refill callback is
invoked while the rule holds its lock, and a durable ledger would hold a
*process-wide* write lock while calling it, blocking every other hook, so the
pair is refused at construction. Reach for a shorter `window_s` instead.

All six take the same `state` argument as the sequence and obligation ledgers,
with the same guarantees: an absolute path to a small SQLite file, created on
the first call, one transaction per call, and a storage fault that warns once
and falls back to memory. What it stores is one key and one number per
principal or tool name (`cost_budget_guard` keeps the same file with a single
total under one key, charged in fractional amounts; `token_budget_guard` keeps
one timed charge per call — the count and the timestamp, never the text).

Two things read differently once the count is durable:

- **The five counters and the cost total are cumulative, not a window.**
  Nothing decays and nothing ages out, so `limit` reads as "N calls since the
  state file was created" — which is what a hook host needs, since a fresh
  process per call would otherwise hand every call a fresh budget. Deleting the
  file resets the budget. `token_budget_guard` is the exception: its charges
  carry timestamps and age out of `window_s` by wall clock, so a durable window
  behaves exactly like the in-process one.
- **The file is bounded.** At most 4096 keys are tracked, the oldest dropped
  first, so an agent that mints a new identity per call cannot grow the file
  without limit — and an evicted key starts again at zero. The token window
  additionally keeps at most 4096 charges per principal, the oldest dropped.

## Mistakes fail at load, not in production

A rule that loads cleanly but can never fire is the worst kind. So:

- An unknown key, field or operator is an error that names the valid choices and
  the likely one you meant (`'equals'` → `eq`, `'principle'` → `principal`).
- For actions with a known argument schema, a misspelled argument is an error
  too: `{"on": "Bash", "when": {"arg": "cmd", ...}}` reports
  "Bash has no argument 'cmd' (did you mean 'command'?)". The coding-agent tools
  are known out of the box; declare your own with a `"tools"` section:
  `"tools": {"query_db": ["sql", "limit"]}`.
- An invalid rule is **quarantined**: skipped, logged, and listed in
  `engine.quarantined` with the reason. The rest of the file still loads.

```bash
interlock policy check policy.json
```

prints the rules, the locked ones and anything quarantined, and exits 1 if any
rule was skipped, so you can run it in CI.

Load-time checks are per rule. A rule set can still be self-defeating as a
whole, so a second pass reads the rules together:

```bash
interlock policy lint policy.json
```

It reports three shapes, each with a reason you can check by hand:

- **`unsatisfiable`** — the condition can never match, e.g. `{"all":
  [{"action": "deploy"}, {"action": "approve"}]}` asks one call to be two
  actions. A glob (`{"action": {"glob": "ap*"}}`) is not guessed at, so it
  never produces this finding.
- **`shadowed`** — an earlier plain `block` rule has the identical condition
  and phase, so the engine returns before this rule is ever evaluated. Not
  automatically a bug, but a rule that can never fire should be a known one.
- **`contradicts-requirement`** — a rule set that requires an action and
  blocks it. An `obligations` rule whose `then` action is refused for every
  call by an unconditional `block` can never be discharged, so every run that
  opens the obligation is eventually refused.

It exits 1 on any finding and 2 when the file does not load. The pass reads the
file's own rules: `extends`, `disable` and overlays are not folded in — lint an
overlay on its own to check it.

## Building on another policy

```json
{"version": 1, "extends": "builtin:coding-agent", "disable": ["privilege"],
 "rules": [...]}
```

`extends` takes a built-in pack (`builtin:coding-agent`) or a path relative to
this file. `disable` removes inherited rules by id. A `locked` rule can't be
disabled; the attempt is listed in `quarantined` and the rule stays. A
`"vocabulary"` in the file you extend is combined with this file's own.

## Project overlays

An overlay is a policy file a project carries (`.interlock/policy.json`, found
by walking up from the working directory to the git root). It's written by
whoever controls the repository, which may be the agent itself. So:

- **It is ignored until a human trusts it**, by content hash:
  `interlock trust add`. Editing the file revokes trust until it's re-approved.
- **It can only tighten.** An overlay may add rules that `block` or `escalate`,
  and extend lists that the base marks `widenable`:

  ```json
  {"widen": {"egress": {"allowed_hosts": ["staging.acme.com"]}},
   "rules": [{"id": "no-prod-env", "verdict": "block",
              "when": {"arg": "env", "eq": "prod"}}]}
  ```

  It can't add a `modify` rule, a rule with `"set"`, or any detector rule: a
  rewrite runs before the rules it would otherwise have to pass, so an overlay
  could rewrite the very argument a locked rule inspects. It also can't
  `disable` anything, replace a base rule's id, lock a rule, or widen a list the
  base didn't mark widenable. An overlay that tries is ignored whole.
- **It can't classify a tool.** An overlay with a `"vocabulary"` is ignored
  whole: putting a tool in a class takes it out of `unclassified`, which could
  silence an `unclassified-escalate` rule, and an overlay may only tighten.
  Map tools in the base policy. An overlay may still add a rule that uses a
  `class` condition.
- **It can't answer a fact.** An overlay with a `"facts"` table is ignored
  whole: a table answer decides whether a rule fires, so it could turn a block
  into an allow. An overlay may still add a rule with a `fact` condition.
- **Its `tools` entries are local.** An overlay may declare a new action so its
  own rules' argument names type-check, but it may not redefine an action the
  base declares with a different argument list, and no schema it registers
  outlives the load: the next `load_policy` sees exactly the map it saw before.

```python
from interlock.policy.declarative import load_policy_file
from interlock.policy.trust import TrustStore, find_overlay

overlay = find_overlay(".")
engine = load_policy_file("policy.json", overlays=[overlay] if overlay else [],
                          trust=TrustStore())
```

Applied and ignored overlays are recorded as `policy.overlay` receipts.
`engine.overlays` lists each one with its status. The trust file
(`~/.interlock/trusted.json`) must be somewhere the agent can't write.

## The policy epoch

`engine.epoch` is a hash of the effective policy documents. It is stable across
processes for the same files, it changes when they change, and it's stamped on
every receipt. Approvals are bound to it, so a policy change invalidates them.

## Native evaluation (opt-in)

When the optional [`rust/`](https://github.com/SourceShift/InterLock/blob/main/rust/README.md)
module is installed and `INTERLOCK_NATIVE=1` is set, a policy that the native
planner can express **in full** is evaluated in Rust instead of CPython. The
decision is the same, including `policy_id`, `reason`, and `attributed_to`; the
native path exists to lower per-call cost, not to change policy.

A policy is either fully native or fully Python. Four stateless detectors have a
Rust port and are native when used without parameters:
`ansi_escape_output_guard`, `crlf_header_injection_guard`,
`download_extension_guard`, and `code_eval_exec_guard`. Any other detector, a
detector with `with` parameters, a `modify`/`set` rule, an `on`/`when` form
outside the plain condition language, a [reference or a `fact`
condition](#business-invariants), a `"facts"` table, an overlay, a `disable`
list, a shadow rule, or a mesh ceiling makes the planner decline the whole
policy, so the two engines can never disagree about which rule applies. One
rule that compares two arguments therefore keeps the whole policy on Python. A failure during native
evaluation also falls back to the Python engine for that event. Policies below
eight rules (override with `INTERLOCK_NATIVE_MIN_RULES`) stay on the Python
engine because crossing the JSON boundary would cost more than the evaluation it
saves.

The default pack is intentionally not native-eligible: its parameterised
detectors and rewrites keep it on Python. To see what the fast path saves,
`scripts/bench_overhead.py` runs a native-eligible policy
(`benchmarks/overhead/native-policy.json`) through both engines on the same
corpus and reports the per-action speed-up beside the normal overhead gate.

The same engine has a C ABI (`il_eval_plan`, `il_abi_version`) in a separate
`rust/ffi` library for non-Python processes; `scripts/check_native_abi.sh`
builds it and runs an in-tree C caller. It is not needed for normal use.

## Safety of the evaluator

Policy files are data, and the evaluator treats them as untrusted:

- No `eval`, no imports, no attribute access. `arg` paths index dicts and lists
  only, so `"__class__"` is just a missing key.
- Detectors are looked up in the detector package by name. Nothing else can be
  imported.
- An exception while evaluating a rule blocks the call; it never allows it.
- A comparison that cannot be made, or a fact that cannot be asked, escalates
  the call; it never allows it. A fact is a name the operator registered in
  code: nothing in a policy file names Python code.
- One compiled policy is safe to evaluate from many threads.
