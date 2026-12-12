# RTGuard — real-time lint for QNX 8.0 code

RTGuard is a **host-side developer tool** for people writing software that
targets **QNX 8.0** (QNX Everywhere). It runs on your development machine
(Linux / macOS / Windows, Python 3.9+, standard library only — nothing to
install) and statically analyzes your QNX C/C++ sources for the mistakes
that most often destroy real-time behaviour, *before* you cross-compile
with `qcc` and discover them on target.

## Why

QNX gives you precise control over scheduling, interrupts and message
passing — which also means a single `printf` in an interrupt handler, a
`malloc` on the control path, or an unchecked `ChannelCreate` can silently
break the timing guarantees you chose QNX for. General-purpose linters
don't know Neutrino semantics; RTGuard encodes them as rules.

## Rules

| Rule | Severity | What it catches |
|------|----------|-----------------|
| QNX001 | error | Blocking / non-async-safe calls (`printf`, `malloc`, `MsgSend`, file I/O, …) inside an interrupt handler — defer work via a pulse (`SIGEV_PULSE_INIT`) or an `InterruptWait` thread |
| QNX002 | warning | Heap allocation (`malloc`/`free`/…) outside `main`, i.e. on a possible real-time path |
| QNX003 | warning | stdio outside `main` — can block on the console and invert priorities; use `slog2`/trace |
| QNX004 | warning | Unchecked return value from a Neutrino kernel call (`ChannelCreate`, `ConnectAttach`, `MsgSend`, `MsgReceive`, `InterruptAttach`, `TimerCreate`, `name_attach`, …) |
| QNX005 | warning | Busy-wait `while (1)` loop with no blocking point (`MsgReceive`, `InterruptWait`, `delay`, …) |
| QNX006 | error | Linux-only APIs that don't exist on QNX (`epoll_*`, `inotify_*`, `signalfd`, `io_uring`, …) with the QNX alternative named |
| QNX007 | note | `InterruptAttach` with no `InterruptMask`/`InterruptUnmask` anywhere in the file |

Every finding names the QNX-correct alternative, and the report lists the
QNX headers/APIs detected in your code so reviewers can see the connection
to QNX 8.0 at a glance. A 0–100 score summarizes the scan.

## Quick start

```sh
# Scan a file or a whole tree (text report)
python3 rtguard.py examples/

# The bundled good example — a Neutrino message server — scores 100/100:
python3 rtguard.py examples/sensor_server.c

# The deliberately broken driver gets flagged rule by rule:
python3 rtguard.py examples/broken_driver.c

# Machine-readable output for CI
python3 rtguard.py src/ --format json
python3 rtguard.py src/ --format sarif > rtguard.sarif   # GitHub code scanning
python3 rtguard.py src/ --format html  > report.html
python3 rtguard.py src/ --fail-on error                  # exit 1 in CI
```

## Starter Makefile for qcc

RTGuard can also emit a starter Makefile that cross-compiles the scanned
sources with the QNX SDP 8.0 compiler driver:

```sh
python3 rtguard.py examples/sensor_server.c --makefile \
    --target sensor_server --cpu aarch64le > Makefile
# then, with QNX SDP 8.0 installed (free for non-commercial use):
#   source $QNX_HOST/qnxsdp-env.sh && make
```

`--cpu` accepts `aarch64le`, `x86_64` (QEMU) and `armle-v7`.

## Examples

- `examples/sensor_server.c` — a small, correct QNX 8.0 message server:
  `ChannelCreate` + `SIGEV_PULSE_INIT` + `InterruptAttach` with an
  async-safe ISR, blocking in `MsgReceive`, every kernel call checked.
  RTGuard: **0 findings, 100/100**.
- `examples/broken_driver.c` — the same ideas done wrong: heap + stdio +
  blocking `MsgSend` in an ISR, a busy-wait loop, `epoll` on QNX, and
  unchecked kernel calls. RTGuard: **10 findings, 4/100**.

## Tests

```sh
python3 -m unittest discover -s tests -v   # 7 tests, all passing
```

## Honest limitations

RTGuard is a heuristic analyzer (brace tracking + call-site rules), not a
compiler front end. It does not expand macros, follow pointers, or prove
timing. It is meant to catch the common, expensive mistakes early and to
teach the QNX idiom at the point of error — building with QNX SDP 8.0 and
testing on target/QEMU remains essential.

## License

MIT — see `LICENSE`.
