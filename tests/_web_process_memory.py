"""The shell loop that samples the web process's own memory inside the API container.

The container's memory counts every process in it: the SFTP server, the administration, and the health check
that Docker starts every few seconds, a fresh Python interpreter each time. A test that bounds what the web
process allocates for one request must not count those, or one health check in its window fails it. This loop
reads the anonymous resident memory (``RssAnon``: the heap, not files) of each process started as
``-m app.api.api_server``, ten times a second, and prints the sum in bytes.

It prints ``pid:<its own pid>`` first, so the caller can stop it inside the container; ``nopid`` (and ends) when
no web process runs; and ``gone:<pid>`` (and ends) when a web process it was reading has ended, so a restart
during a measurement is reported rather than read as memory given back. It always takes at least one sample.

A process's command line in /proc separates its arguments with NUL bytes, and the image's grep (BusyBox) stops a
line at the first of them, so it would see only "python". The loop turns them into spaces with tr and matches
the whole line, as tests/test_live_sockets_live.py does. It looks for the module after "-m ", which the loop's own
command line (sh -c with this text, and the subshells it forks) never holds, since there the name stands in a
variable; the loop's own pid is left out as well.
"""


def script(proc="/proc", seconds=600):
    """The loop's shell text; ``proc`` and ``seconds`` are for the offline test, which runs it on a made-up
    process table for a moment."""
    return (
        f"echo pid:$$; end=$(( $(date +%s) + {seconds} )); "
        "name=app.api.api_server; pids=; "
        f"for d in {proc}/[0-9]*; do p=${{d##*/}}; [ \"$p\" = \"$$\" ] && continue; "
        "c=$(tr '\\000' ' ' < $d/cmdline 2>/dev/null); "
        'case "$c" in *" -m $name"*) pids="$pids $p";; esac; done; '
        '[ -n "$pids" ] || { echo nopid; exit 0; }; '
        "while :; do t=0; "
        f"for p in $pids; do v=$(awk '/^RssAnon:/{{print $2}}' {proc}/$p/status 2>/dev/null); "
        '[ -n "$v" ] || { echo gone:$p; exit 0; }; t=$((t + v)); done; '
        "echo $((t * 1024)); [ $(date +%s) -lt $end ] || break; sleep 0.1; done"
    )
