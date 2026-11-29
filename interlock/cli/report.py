"""Summarize a receipt log: what interlock blocked, rewrote and escalated, what
monitor mode would have done, how long evaluation took, whether any receipts
were lost, and what each span did after an injection reached a tool result.

  interlock report audit.jsonl --key-file audit.key
  interlock report audit.jsonl --since 24h --monitor     # "would have blocked"
  interlock report audit.jsonl --containment             # post-exposure only
  interlock report audit.jsonl --json
  interlock report audit.jsonl --prov --key-file audit.key > run.jsonld

The chain is verified first when --key-file is given; the report always says
whether it was. Receipts hold argument digests, never values.

--prov prints the log as one W3C PROV JSON-LD document instead of a report. It
honours --since and --key-file, and records the chain check as
interlock:chainVerified. It cannot be combined with the report's own views
(--json, --monitor, --containment, --exposure, --fail-on-open); --top does not
apply to it.

Exit codes: 0 ok, 2 the chain is broken (a --prov document is still printed),
3 the log could not be read, 4 an exposed span ran calls no rule stopped (only
with --fail-on-open), 64 an invalid --since value or flag combination (a flag
argparse itself rejects exits 2).
"""
from __future__ import annotations

import json
import sys
import time


def add_arguments(parser) -> None:
    parser.add_argument("file", help="a receipt log written by FileSink")
    parser.add_argument("--since", default=None, metavar="DURATION",
                        help="only receipts newer than this: 30m, 24h, 7d (default: all)")
    parser.add_argument("--monitor", action="store_true",
                        help="show what monitor mode would have blocked or rewritten")
    parser.add_argument("--containment", action="store_true",
                        help="show only what each span did after an injection reached a result")
    parser.add_argument("--exposure", action="append", default=None, metavar="POLICY_ID",
                        help="an extra detector id whose result-phase verdict means an "
                             "injection was delivered (repeatable)")
    parser.add_argument("--fail-on-open", action="store_true",
                        help="exit 4 when an exposed span ran calls no rule stopped")
    parser.add_argument("--top", type=int, default=10, metavar="N", help="rows per table")
    parser.add_argument("--key-file", metavar="FILE", help="the MAC key, to verify the chain")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--prov", action="store_true",
                        help="print the log as one W3C PROV JSON-LD document")


def run(args) -> int:
    from ..report import parse_since, read_receipts, render, summarize, to_json, verification

    if args.prov:
        clashing = [flag for flag, on in (("--json", args.json), ("--monitor", args.monitor),
                                          ("--containment", args.containment),
                                          ("--exposure", bool(args.exposure)),
                                          ("--fail-on-open", args.fail_on_open)) if on]
        if clashing:
            sys.stderr.write("interlock report: --prov cannot be combined with {}\n".format(
                ", ".join(clashing)))
            return 64
    try:
        since = parse_since(args.since)
    except ValueError as exc:
        sys.stderr.write("interlock report: {}\n".format(exc))
        return 64
    try:
        receipts, bad = read_receipts(args.file)
    except OSError as exc:
        sys.stderr.write("interlock report: cannot read {}: {}\n".format(args.file, exc))
        return 3
    key = None
    if args.key_file:
        from ..sidecar.__main__ import _read_key
        from ..sidecar.rules import RulesError
        try:
            key = _read_key(args.key_file)
        except RulesError as exc:
            sys.stderr.write("interlock report: {}\n".format(exc))
            return 3
    verified = verification(receipts, key=key)
    if bad:
        verified = {"status": "broken",
                    "detail": "line {} is not a receipt ({} unreadable line(s))".format(
                        bad[0], len(bad))}
    if args.prov:
        from ..prov import to_prov

        # The chain was verified over the whole log; the window only picks
        # which receipts are exported, the same cut summarize() makes.
        if since is not None:
            cutoff = time.time() - since
            receipts = [r for r in receipts if r.ts >= cutoff]
        checked = {"verified": True, "broken": False}.get(verified["status"])
        document = to_prov(receipts, verified=checked)
        sys.stdout.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
        return 2 if verified["status"] == "broken" else 0
    summary = summarize(receipts, since_seconds=since, top=args.top,
                        exposure_ids=args.exposure)
    if args.json:
        sys.stdout.write(to_json(summary, verified) + "\n")
    else:
        from . import use_color
        sys.stdout.write(render(summary, verified, monitor=args.monitor,
                                containment_only=args.containment,
                                color=use_color(flag=False if args.no_color else None)) + "\n")
    if verified["status"] == "broken":
        return 2
    if args.fail_on_open and summary["containment"]["totals"]["open"]:
        return 4
    return 0
