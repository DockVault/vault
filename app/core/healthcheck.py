"""The web container's healthcheck, run as a program:

    python -B -m app.core.healthcheck        exit 0 = healthy, 1 = not

It asks the running app's own /health and fails when either:

* /health does not answer 2xx -- the app is down, or its schema is incomplete (the one state /health
  answers non-2xx for); or
* /health says the SFTP half that runs in THIS container has stopped (``sftp`` is one of
  SFTP_DOWN, which the app reads from the SFTP heartbeat). In the combined profile the web and SFTP
  halves share one container, so a hung SFTP server makes the container unhealthy -- as it already
  makes ``vault-sftp`` unhealthy in the split profile.

Every other /health state still passes, as it did before: a database or Redis outage is reported as
``degraded`` in the body, and restarting the container would not fix it. ``external`` (split: SFTP
is another container's) and ``disabled`` (a web-only vault) are healthy by definition.

Standard library only, and little of it: it runs in the vault's container twice a minute, beside whatever the vault is
doing just then, and a client for the web of the library's own would double the memory it takes. So it asks over a plain
connection, and loads TLS only where this container serves it.
"""
import json
import os
import socket
import sys
import time

# The /health values meaning "SFTP was meant to run in this container and is not serving": the
# half never beat at all, or its heartbeat went stale. The ONE list: /health's degraded summary
# reads it too.
SFTP_DOWN = ("unreachable", "unresponsive")

ANSWERS_WITHIN = 8.0                        # seconds for all of it: to connect, to agree on TLS, to read to the end
_MOST_BYTES = 64 * 1024                     # of an answer; /health's is a few hundred


def where() -> tuple:
    """Whether this container serves https, and the port it serves on."""
    https = os.getenv("API_USE_HTTPS", "false").strip().lower() == "true"
    return https, int(os.getenv("API_PORT", "8000").strip() or "8000")


def _left(until: float) -> float:
    """The seconds left. A socket's own limit is for one step, and a server that sends a byte now and then would keep
    within it for ever."""
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError("no whole answer in time")
    return left


def _connected(port: int, until: float) -> socket.socket:
    """A connection to this container's own server, on whichever address of localhost it listens."""
    refused = OSError("localhost has no address")
    for family, kind, protocol, _, address in socket.getaddrinfo("localhost", port, type=socket.SOCK_STREAM):
        line = None
        try:
            line = socket.socket(family, kind, protocol)
            line.settimeout(_left(until))
            line.connect(address)
            return line
        except OSError as why:
            refused = why
            if line is not None:
                line.close()
    raise refused


def ask(https: bool, port: int) -> tuple:
    """The status and the body of the app's own answer to GET /health."""
    until = time.monotonic() + ANSWERS_WITHIN
    line = _connected(port, until)
    try:
        if https:
            import ssl
            line.settimeout(_left(until))
            # A self-check against localhost: the certificate is for the public name, not "localhost".
            line = ssl._create_unverified_context().wrap_socket(line, server_hostname="localhost")
        line.settimeout(_left(until))
        # HTTP/1.0: the answer is what comes until the server closes the connection.
        line.sendall(f"GET /health HTTP/1.0\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
        answer = b""
        while len(answer) <= _MOST_BYTES:
            line.settimeout(_left(until))
            part = line.recv(8192)
            if not part:
                break
            answer += part
    finally:
        line.close()
    head, _, body = answer.partition(b"\r\n\r\n")
    return int(head.split(None, 2)[1]), body


def main(ask=ask) -> int:
    try:
        status, body = ask(*where())
        if not 200 <= status < 300:
            return 1
        body = json.loads(body.decode("utf-8"))
    except Exception:  # noqa: BLE001 -- unreachable, late, cut short, unreadable: all mean not healthy
        return 1
    if isinstance(body, dict) and body.get("sftp") in SFTP_DOWN:
        return 1
    return 0


if __name__ == "__main__":
    from app.core import host_process
    host_process.goes_first()
    sys.exit(main())
