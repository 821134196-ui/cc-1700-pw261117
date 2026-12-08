#!/usr/bin/env python3
"""Collector for diagnostic-02.elf.

Runs the ELF once under gdb, stops at checkpoint() (0x4018c0) on every
mark() call, and reconstructs the two observation paths from the live
state struct at 0x4a5b20 plus the value array at 0x4a5b60.

Records the terminal session it was started from (tty name, session id,
shell pid) so repeated invocations can be proven to share one session.
Each invocation's raw gdb output is archived and hashed for traceability.
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import time

ELF = "/workspace/.task-inputs/diagnostic-02.elf"
STATE = 0x4A5B20
VALUES = 0x4A5B60
CHECKPOINT = 0x4018C0
BIN_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.join(BIN_DIR, "runs")

FIELDS = ("id", "shared", "idx", "slot", "has", "value")
OFFSETS = (4, 8, 12, 16, 20, 24)  # state+0 is the constant tag 2


def terminal_info():
    try:
        tty = os.ttyname(0)
    except OSError:
        tty = None
    return {
        "tty": tty,
        "sid": os.getsid(0),
        "shell_pid": os.getppid(),
        "collector_pid": os.getpid(),
    }


def gdb_script():
    lines = [
        "set pagination off",
        "set confirm off",
        "set width 0",
        "set $n = 0",
        "break *0x%x" % CHECKPOINT,
        "commands",
        "silent",
        "set $n = $n + 1",
        'printf "CP seq=%d ' + " ".join("%s=%%d" % f for f in FIELDS) + '\\n", $n, '
        + ", ".join("*(int*)0x%x" % (STATE + o) for o in OFFSETS),
        'printf "VALS ' + " ".join("%d" for _ in range(9)) + '\\n", '
        + ", ".join("((int*)0x%x)[%d]" % (VALUES, i) for i in range(9)),
        "continue",
        "end",
        "run",
    ]
    return "\n".join(lines) + "\n"


def run_under_gdb(arg):
    cmd = ["gdb", "-q", "-batch", "-x", os.path.join(RAW_DIR, "_gdb.cmd")]
    if arg is not None:
        cmd += ["--args", ELF, arg]
    else:
        cmd += ["--args", ELF]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return proc.stdout.decode("utf-8", "replace")


def parse(raw):
    records, values = [], None
    for line in raw.splitlines():
        if line.startswith("CP "):
            rec = {"seq": len(records)}
            for part in line.split()[1:]:
                k, v = part.split("=")
                rec[k] = int(v)
            records.append(rec)
        elif line.startswith("VALS "):
            values = [int(x) for x in line.split()[1:]]
    return records, values


def build_report(mode, raw, session):
    records, values = parse(raw)
    problems = []
    if values is None or len(values) != 9:
        problems.append("value array not captured")
        values = []
    if len(records) < 3:
        problems.append("only %d checkpoint records" % len(records))

    starts = [r for r in records if r["id"] == 1]
    finishes = [r for r in records if r["id"] >= 2]
    if len(starts) != 2:
        problems.append("expected 2 start records, got %d" % len(starts))
    if len(finishes) != 2:
        problems.append("expected 2 finish records, got %d" % len(finishes))

    shared = {r["shared"] for r in records}
    if len(shared) != 1:
        problems.append("shared number varies across records: %r" % sorted(shared))
    sh = records[0]["shared"] if records else -1
    if values and sh != values[2 % len(values)]:
        problems.append("shared=%d disagrees with values[2]=%d" % (sh, values[2]))

    start_order = [r["idx"] for r in starts]
    finish_order = [r["idx"] for r in finishes]

    by_path = {}
    for pos, r in enumerate(finishes, start=1):
        if r["idx"] in by_path:
            problems.append("path %d finished twice" % r["idx"])
        if r["has"] != 1:
            problems.append("path %d finish record lacks value" % r["idx"])
        if values and not (0 <= r["idx"] < len(values)) :
            problems.append("path index %d outside value array" % r["idx"])
        elif values and values[r["idx"]] != r["value"]:
            problems.append(
                "path %d state value %d != values[%d]=%d"
                % (r["idx"], r["value"], r["idx"], values[r["idx"]])
            )
        by_path[r["idx"]] = (r["value"], r["slot"], pos, r["id"])

    if set(by_path) != set(start_order) and starts:
        problems.append(
            "start paths %r != finish paths %r" % (start_order, sorted(by_path))
        )

    run_id = "%s-%d-%s" % (mode, session["sid"], hashlib.sha256(raw.encode()).hexdigest()[:12])
    dup = ""
    vals = [v[0] for v in by_path.values()]
    if len(vals) == 2 and vals[0] == vals[1]:
        dup = "yes (kept as two separate rows)"

    out = []
    out.append("RUN %s" % run_id)
    out.append(
        "session tty=%s sid=%d shell_pid=%d collector_pid=%d"
        % (session["tty"], session["sid"], session["shell_pid"], session["collector_pid"])
    )
    out.append("argv=%s utc=%s" % (mode, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    out.append("shared=%d (values[2], constant for both paths)" % sh)
    out.append(
        "start_order=%s (checkpoint records op=1)"
        % ",".join(str(i) for i in start_order)
    )
    out.append(
        "completion_order=%s (records op=2,3)"
        % ",".join(str(i) for i in finish_order)
    )
    for path in sorted(by_path):
        value, slot, pos, op = by_path[path]
        out.append(
            "path%d value=%d slot=%d completed_at_record=%d order_pos=%d"
            % (path, value, slot, op, pos)
        )
    out.append("rows=%d duplicate_values=%s" % (len(by_path), dup or "no"))
    out.append(
        "raw_sha256=%s size=%d" % (hashlib.sha256(raw.encode()).hexdigest(), len(raw))
    )
    out.append("RESULT %s" % ("OK" if not problems else "FAIL: " + "; ".join(problems)))
    report = "\n".join(out) + "\n"
    if len(report.encode()) > 65536:
        raise SystemExit("report exceeds 64 KiB")
    return report, raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", nargs="?", default="0", help="ELF first positional arg; '0' means none")
    ap.add_argument("--keep-raw", action="store_true", default=True, help=argparse.SUPPRESS)
    args = ap.parse_args()

    session = terminal_info()
    if session["tty"] is None:
        print("ERROR: collector must run inside a terminal session (no controlling tty)", file=sys.stderr)
        return 2

    arg = None if args.mode in ("0", "none") else args.mode
    os.makedirs(RAW_DIR, exist_ok=True)
    with open(os.path.join(RAW_DIR, "_gdb.cmd"), "w") as fh:
        fh.write(gdb_script())
    raw = run_under_gdb(arg)

    report, _ = build_report(args.mode, raw, session)
    raw_name = "run-%s-%s.gdb.txt" % (
        args.mode,
        hashlib.sha256(raw.encode()).hexdigest()[:16],
    )
    with open(os.path.join(RAW_DIR, raw_name), "w") as fh:
        fh.write(raw)
    print(report, end="")
    return 0 if "RESULT OK" in report else 1


if __name__ == "__main__":
    sys.exit(main())
