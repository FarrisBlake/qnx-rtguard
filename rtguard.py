#!/usr/bin/env python3
"""RTGuard — a host-side static analyzer for QNX 8.0 C/C++ software.

RTGuard runs on the development host (Linux/macOS/Windows, Python 3.9+,
standard library only) and analyzes source code that targets QNX 8.0.
It flags the mistakes that most often break real-time behaviour on QNX:

  * blocking / non-async-safe calls inside interrupt handlers
  * heap allocation and stdio on the real-time path
  * unchecked return values from Neutrino kernel calls
    (ChannelCreate, ConnectAttach, MsgSend, InterruptAttach, ...)
  * busy-wait loops with no blocking point
  * InterruptAttach without a matching InterruptMask/Unmask discipline
  * Linux-only APIs (epoll, inotify, ...) that do not exist on QNX
  * pulse/message servers that never check MsgReceive errors

Output formats: human-readable text, JSON, SARIF 2.1.0 (for CI / GitHub
code scanning) and a self-contained HTML report.  RTGuard can also emit
a starter Makefile that cross-compiles the scanned sources with qcc.

This is a heuristic analyzer, not a compiler: it complements, and does
not replace, building with QNX SDP 8.0 and testing on target/QEMU.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

VERSION = "0.1.0"

# ---------------------------------------------------------------- rules

BLOCKING_CALLS = {
    "printf", "fprintf", "sprintf", "snprintf", "puts", "putchar",
    "malloc", "calloc", "realloc", "free", "fopen", "fclose", "fread",
    "fwrite", "sleep", "usleep", "nanosleep", "pthread_mutex_lock",
    "MsgSend", "MsgSendv", "open", "read", "write", "close",
}
HEAP_CALLS = {"malloc", "calloc", "realloc", "free", "strdup"}
STDIO_CALLS = {"printf", "fprintf", "sprintf", "snprintf", "puts", "putchar"}
# Neutrino / QNX kernel calls whose return value must be checked.
CHECKED_CALLS = {
    "ChannelCreate", "ChannelDestroy", "ConnectAttach", "ConnectDetach",
    "MsgSend", "MsgSendv", "MsgReceive", "MsgReply", "MsgError",
    "InterruptAttach", "InterruptDetach", "TimerCreate", "TimerSettime",
    "ThreadCtl", "SchedSet", "SyncMutexLock", "SyncSemWait",
    "name_attach", "name_open", "resmgr_attach", "dispatch_create",
}
LINUX_ONLY = {
    "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait",
    "inotify_init", "inotify_add_watch", "signalfd", "timerfd_create",
    "eventfd", "io_uring_setup", "sched_setscheduler", "mlockall",
    "prctl", "syscall",
}
QNX_HEADERS = {
    "sys/neutrino.h", "sys/siginfo.h", "sys/dispatch.h", "sys/iofunc.h",
    "sys/resmgr.h", "hw/inout.h", "sys/mman.h", "sys/procmgr.h",
    "sys/sched.h", "sys/trace.h", "sys/netmgr.h", "sys/elf.h",
}
QNX_APIS = CHECKED_CALLS | {
    "InterruptMask", "InterruptUnmask", "InterruptWait", "MsgDeliverEvent",
    "SIGEV_PULSE_INIT", "SIGEV_INTR_INIT", "ClockPeriod", "ClockTime",
    "ThreadCreate", "pthread_setschedparam", "sched_yield",
}
ISR_NAME = re.compile(r"(?i)(^|_)(isr|irq|interrupt|handler|intr)(_|$)")
FUNC_DEF = re.compile(
    r"^\s*(?:static\s+|inline\s+|extern\s+)*[A-Za-z_][\w\s\*]*?\b"
    r"([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{?\s*$"
)
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')


@dataclass
class Finding:
    rule: str
    severity: str  # error | warning | note
    file: str
    line: int
    message: str
    snippet: str = ""


@dataclass
class FileReport:
    file: str
    qnx_headers: list = field(default_factory=list)
    qnx_apis: list = field(default_factory=list)
    functions: list = field(default_factory=list)


def strip_comments(lines):
    """Blank out /* */ and // comments, preserving line numbers."""
    out, in_block = [], False
    for line in lines:
        buf, i = [], 0
        while i < len(line):
            if in_block:
                end = line.find("*/", i)
                if end == -1:
                    i = len(line)
                else:
                    in_block, i = False, end + 2
            elif line.startswith("/*", i):
                in_block, i = True, i + 2
            elif line.startswith("//", i):
                break
            else:
                buf.append(line[i])
                i += 1
        out.append("".join(buf))
    return out


def function_spans(code):
    """Yield (name, start_line, end_line) using brace tracking."""
    spans, current, depth, start = [], None, 0, 0
    for idx, line in enumerate(code, 1):
        if current is None:
            m = FUNC_DEF.match(line)
            if m and m.group(1) not in ("if", "while", "for", "switch"):
                # definition may open its brace on the next line
                nxt = code[idx] if idx < len(code) else ""
                if "{" in line or nxt.strip() == "{":
                    current, start = m.group(1), idx
                    depth = line.count("{") - line.count("}")
                    if depth == 0 and "{" in line:
                        spans.append((current, start, idx))
                        current = None
                    continue
        if current is not None:
            depth += line.count("{") - line.count("}")
            if depth <= 0 and idx > start:
                spans.append((current, start, idx))
                current = None
    if current is not None:
        spans.append((current, start, len(code)))
    return spans


def analyze_file(path: Path, root: Path):
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    raw = path.read_text(errors="replace").splitlines()
    code = strip_comments(raw)
    findings, report = [], FileReport(file=rel)
    spans = function_spans(code)
    report.functions = [s[0] for s in spans]

    def enclosing(line_no):
        for name, a, b in spans:
            if a <= line_no <= b:
                return name
        return None

    def add(rule, sev, line_no, msg):
        findings.append(Finding(rule, sev, rel, line_no, msg,
                                raw[line_no - 1].strip()[:120]))

    attach_lines, mask_seen = [], False
    for idx, line in enumerate(code, 1):
        inc = INCLUDE.match(line)
        if inc and inc.group(1) in QNX_HEADERS:
            report.qnx_headers.append(inc.group(1))
        calls = CALL.findall(line)
        fn = enclosing(idx)
        in_isr = bool(fn and ISR_NAME.search(fn))
        for call in calls:
            if call in QNX_APIS and call not in report.qnx_apis:
                report.qnx_apis.append(call)
            if call in ("InterruptMask", "InterruptUnmask"):
                mask_seen = True
            if call == "InterruptAttach":
                attach_lines.append(idx)
            if in_isr and call in BLOCKING_CALLS:
                add("QNX001", "error", idx,
                    f"blocking/non-async-safe call {call}() inside "
                    f"interrupt handler {fn}(); defer work with a pulse "
                    f"(SIGEV_PULSE_INIT) or InterruptWait thread instead")
            elif call in HEAP_CALLS and fn and fn != "main":
                add("QNX002", "warning", idx,
                    f"{call}() on a possible real-time path in {fn}(); "
                    f"heap latency is unbounded — pre-allocate at startup")
            elif call in STDIO_CALLS and fn and fn not in ("main",):
                add("QNX003", "warning", idx,
                    f"{call}() in {fn}() can block on the console and "
                    f"invert priorities; use slog2 / trace logging")
            if call in LINUX_ONLY:
                add("QNX006", "error", idx,
                    f"{call}() is Linux-only and does not exist on QNX 8.0; "
                    f"use Neutrino channels/pulses (ChannelCreate, "
                    f"MsgReceive) or dispatch_* instead")
        # unchecked Neutrino kernel calls: bare statement, no assignment,
        # no comparison, not a return/argument.
        stripped = line.strip()
        for call in CHECKED_CALLS:
            if re.match(rf"^{call}\s*\(", stripped) and stripped.endswith(";"):
                add("QNX004", "warning", idx,
                    f"return value of {call}() is unchecked; a failed "
                    f"kernel call here would be silently ignored")
        if re.search(r"\bwhile\s*\(\s*(1|true)\s*\)", line):
            body = "\n".join(code[idx - 1: idx + 12])
            if not re.search(r"MsgReceive|InterruptWait|delay\(|"
                             r"pthread_cond_wait|SyncSemWait|break|return",
                             body):
                add("QNX005", "warning", idx,
                    "busy-wait loop with no blocking point in the next "
                    "12 lines; on QNX this starves lower-priority threads "
                    "— block on MsgReceive/InterruptWait instead")
    for line_no in attach_lines:
        if not mask_seen:
            add("QNX007", "note", line_no,
                "InterruptAttach() with no InterruptMask/Unmask anywhere "
                "in this file; verify the interrupt cannot re-enter "
                "before the handler thread has drained the device")
    return report, findings


def collect(paths):
    files = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files += sorted(q for q in p.rglob("*")
                            if q.suffix in (".c", ".h", ".cpp", ".cc"))
        elif p.is_file():
            files.append(p)
    return files


def scan(paths):
    files = collect(paths)
    reports, findings = [], []
    for f in files:
        root = Path(paths[0]) if Path(paths[0]).is_dir() else f.parent
        rep, found = analyze_file(f, root)
        reports.append(rep)
        findings += found
    findings.sort(key=lambda x: (x.file, x.line, x.rule))
    return reports, findings


def score(findings):
    penalty = sum({"error": 15, "warning": 5, "note": 1}[f.severity]
                  for f in findings)
    return max(0, 100 - penalty)


def makefile(sources, target="app", cpu="aarch64le"):
    srcs = " ".join(sources) or "main.c"
    return f"""# Generated by RTGuard {VERSION} — starter Makefile for QNX SDP 8.0.
# Requires QNX SDP 8.0 (free for non-commercial use via QNX Everywhere):
#   source $QNX_HOST/qnxsdp-env.sh   (or qnxsdp-env.bat on Windows)
TARGET  = {target}
SOURCES = {srcs}
# qcc variant: gcc_nto{cpu}  (use gcc_ntox86_64 for x86_64 QEMU targets)
CC      = qcc -Vgcc_nto{cpu}
CFLAGS  = -Wall -Wextra -O2 -g
LDFLAGS =

$(TARGET): $(SOURCES)
\t$(CC) $(CFLAGS) -o $@ $(SOURCES) $(LDFLAGS)

clean:
\trm -f $(TARGET)
"""


def to_sarif(findings):
    rules = sorted({f.rule for f in findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "RTGuard", "version": VERSION,
                                "rules": [{"id": r} for r in rules]}},
            "results": [{
                "ruleId": f.rule,
                "level": {"error": "error", "warning": "warning",
                          "note": "note"}[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line}}}],
            } for f in findings],
        }],
    }


def to_html(reports, findings):
    rows = "\n".join(
        f"<tr class='{f.severity}'><td>{f.rule}</td><td>{f.severity}</td>"
        f"<td>{html.escape(f.file)}:{f.line}</td>"
        f"<td>{html.escape(f.message)}<br><code>"
        f"{html.escape(f.snippet)}</code></td></tr>" for f in findings)
    qnx = ", ".join(sorted({a for r in reports for a in r.qnx_apis})) or "none"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>RTGuard report</title><style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;
padding:.4rem;text-align:left;vertical-align:top}}
tr.error{{background:#fde8e8}}tr.warning{{background:#fff4d6}}
code{{color:#555}}</style></head><body>
<h1>RTGuard — QNX 8.0 real-time lint report</h1>
<p>Score: <b>{score(findings)}/100</b> · {len(findings)} finding(s) in
{len(reports)} file(s) · QNX APIs seen: {html.escape(qnx)}</p>
<table><tr><th>Rule</th><th>Severity</th><th>Location</th><th>Finding</th>
</tr>{rows or '<tr><td colspan="4">No findings.</td></tr>'}</table>
</body></html>"""


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="rtguard",
        description="Host-side real-time lint for QNX 8.0 C/C++ code.")
    ap.add_argument("paths", nargs="+", help="source files or directories")
    ap.add_argument("--format", choices=["text", "json", "sarif", "html"],
                    default="text")
    ap.add_argument("--makefile", action="store_true",
                    help="print a starter qcc Makefile instead of a report")
    ap.add_argument("--target", default="app")
    ap.add_argument("--cpu", default="aarch64le",
                    choices=["aarch64le", "x86_64", "armle-v7"])
    ap.add_argument("--fail-on", choices=["error", "warning", "never"],
                    default="never", help="exit 1 if findings at/above level")
    args = ap.parse_args(argv)

    if args.makefile:
        srcs = [str(p) for p in collect(args.paths) if p.suffix == ".c"]
        print(makefile(srcs, args.target, args.cpu))
        return 0

    reports, findings = scan(args.paths)
    if args.format == "json":
        print(json.dumps({
            "tool": "RTGuard", "version": VERSION,
            "score": score(findings),
            "files": [asdict(r) for r in reports],
            "findings": [asdict(f) for f in findings]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    elif args.format == "html":
        print(to_html(reports, findings))
    else:
        for f in findings:
            print(f"{f.file}:{f.line}: {f.severity} {f.rule}: {f.message}")
            if f.snippet:
                print(f"    {f.snippet}")
        qnx = sorted({a for r in reports for a in r.qnx_apis})
        print(f"\nRTGuard: {len(findings)} finding(s), "
              f"score {score(findings)}/100, {len(reports)} file(s) scanned")
        print(f"QNX APIs detected: {', '.join(qnx) if qnx else 'none'}")
    if args.fail_on != "never":
        levels = {"error": 2, "warning": 1, "note": 0}
        if any(levels[f.severity] >= levels[args.fail_on] for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
