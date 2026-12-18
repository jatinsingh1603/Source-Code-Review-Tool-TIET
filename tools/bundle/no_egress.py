"""Run the ``codekavach`` CLI with every non-loopback connection refused and named.

The network-less CI job (``airgapped`` in ``ci.yml``) runs the installed bundle inside a container
started with ``--network none``. The kernel already refuses every connection there; this wrapper
makes the failure readable. An audit hook sees each ``socket.getaddrinfo``, ``socket.connect`` and
``socket.sendto`` before it happens, refuses any that leaves the machine, and the run then ends
with exit status 3 and one line per address on standard error, even when the code that tried the
connection caught the error::

    python -I tools/bundle/no_egress.py --offline scan fixtures/kavachbank --provider replay

The arguments are passed to ``codekavach`` unchanged. Loopback and Unix sockets stay allowed.
"""

from __future__ import annotations

import atexit
import os
import sys
import threading

EXIT_EGRESS = 3
_LOOPBACK = frozenset({"localhost", "::1", "0:0:0:0:0:0:0:1", ""})
_LOCK = threading.Lock()
_ATTEMPTS: list[str] = []


class EgressRefusedError(ConnectionError):
    """A connection to a non-loopback address was attempted."""


def host_of(event: str, args: tuple[object, ...]) -> str | None:
    """The ``host:port`` an audited socket event aims at, or ``None`` when it stays local."""
    if event == "socket.getaddrinfo":
        host, port = (*args, None, None)[:2]
    elif event in {"socket.connect", "socket.sendto"}:
        address = args[1] if len(args) > 1 else None
        if not isinstance(address, tuple) or not address:
            return None  # an AF_UNIX path or a socket pair
        host, port = address[0], address[1] if len(address) > 1 else None
    else:
        return None
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str) or host in _LOOPBACK or host.startswith("127."):
        return None
    return f"{host}:{port}" if port is not None else host


def _audit(event: str, args: tuple[object, ...]) -> None:
    if not event.startswith("socket."):
        return
    target = host_of(event, args)
    if target is None:
        return
    with _LOCK:
        if target not in _ATTEMPTS:
            _ATTEMPTS.append(target)
    raise EgressRefusedError(f"air-gapped run: connection attempt to {target}")


def attempts() -> tuple[str, ...]:
    """The addresses refused so far, in order of first attempt."""
    with _LOCK:
        return tuple(_ATTEMPTS)


def _report() -> None:
    found = attempts()
    if found:
        for target in found:
            sys.stderr.write(f"air-gapped run: connection attempt to {target}\n")
        sys.stderr.flush()
        os._exit(EXIT_EGRESS)


def main(argv: list[str]) -> int:
    """Install the guard, then run the CLI with ``argv``."""
    sys.addaudithook(_audit)
    atexit.register(_report)
    from codekavach.cli.app import main as cli_main  # noqa: PLC0415 - after the hook is in place

    sys.argv = ["codekavach", *argv]
    try:
        result = cli_main()
    except SystemExit as stop:
        code = stop.code
        result = code if isinstance(code, int) else (0 if code is None else 1)
    _report()
    return int(result or 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
