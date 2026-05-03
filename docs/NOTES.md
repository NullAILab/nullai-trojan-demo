# Architecture Notes — Trojan Application Builder

## Why injectable dependencies everywhere

Every function that touches the OS uses optional keyword arguments for the
OS call (e.g. `hostname_fn`, `cpu_count_fn`, `now_fn`).  Tests pass lambdas
returning controlled values — no monkeypatching of builtins required.

This pattern is borrowed from functional programming: pure functions are
deterministic and trivially testable; side effects are pushed to the boundary.

## Fernet key lifecycle

A fresh key is generated each time `calculator.py` starts.  The key is printed
to stdout so the operator (in the isolated lab) can configure the receiver.
In a real trojan, the key would be hard-coded or derived from a secret
negotiated during a first-run handshake.  Hard-coding is deliberately avoided
here so the tool cannot be trivially repurposed.

## PayloadThread is daemon=True

`threading.Thread(daemon=True)` means the background thread dies automatically
when the main (GUI) thread exits.  The user closing the calculator window
terminates the payload immediately — no orphaned processes.

## Anti-analysis: why imperfect by design

The heuristics in `antianalysis.py` are intentionally simple — they match
the level shown in introductory malware-analysis literature.  Real malware
uses more sophisticated techniques (CPUID checks, timing attacks, RDTSC delta
measurements).  The simplified version is sufficient for learning without
enabling production-grade sandbox evasion.

## send() injection pattern

`beacon.send()` accepts an optional `http_post_fn` parameter.  When this is
provided (by tests), the real urllib.request code is never called.  This
avoids needing a mock HTTP server in tests and keeps the test suite fast and
network-free.

## eval() in the calculator

The calculator uses `eval(expr, {"__builtins__": {}})` with a sandboxed
builtins dict.  This prevents arbitrary code execution via the calculator UI
while keeping the implementation simple.  A production calculator would use
a proper expression parser.
