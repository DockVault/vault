"""Safe in-vault rendering of Markdown, HTML, and source files for the file preview.

This is the security spine of the "Render" preview toggle, the sibling of
:mod:`app.core.email_sanitize`. It renders a Standard-vault text file to HTML for display inside a
**fully sandboxed, CSP-locked iframe** in the browser. Three independent controls stack, so a miss in
any one is not sufficient on its own:

  1. **Allowlist sanitization (this module).** Markdown/Pygments output, and a raw ``.html`` file's
     body, are always passed back through :func:`sanitize_preview_html` (an ``nh3`` ammonia binding).
     Unknown tags/attributes are dropped, ``<script>``/``<style>``/``<iframe>``/``<object>``/... and
     their CONTENT are discarded, event handlers and ``javascript:`` URLs are stripped.
  2. **A locked ``<meta>`` CSP** baked into the returned document: ``default-src 'none'`` (no scripts,
     no fetch, no fonts, no frames), ``img-src data:`` (inline data-URI images only -- NO external
     image loads, so a rendered file cannot phone home or leak the reader's IP), ``style-src
     'unsafe-inline'`` (for the trusted stylesheet this module emits), ``base-uri``/``form-action``
     ``'none'``.
  3. The caller renders the document in an ``<iframe sandbox="" srcdoc=...>`` -- an empty sandbox, so
     scripts never execute and the frame has an opaque origin, even for content the sanitizer somehow
     let through.

Only the file BODY is untrusted and sanitized; the surrounding document (the ``<meta>`` CSP and the
``<style>`` block, including the Pygments stylesheet) is generated here and appended AFTER
sanitization, so it is trusted by construction. What renders depends only on ``nh3``, ``markdown``,
``Pygments`` and the standard library, so it runs with no application or database imports; the server's half
takes a turn among the password hashes (below), and imports those as it does.

A render has a time limit (:func:`render_preview_document_within_limit`). Some files within the size cap take
the parsers minutes (many links or images in one Markdown file, for one), and a thread cannot be stopped in
Python: a few such previews held every worker thread. So the render runs in a process of its own, started from
this file, which is killed at :data:`PREVIEW_RENDER_TIME_LIMIT_SECONDS`; the preview then answers as one that is
not available. The process also ends itself a little after the limit, so none outlives a server that went away.
At most one render runs for each CPU the server may use (:func:`render_places`), so a render's time limit measures
its own work, not its share of CPUs that many renders compete for; more renders wait for a place, at most
:data:`PREVIEW_RENDER_WAIT_LIMIT_SECONDS`, and then answer the same.

A render's process takes 36 MiB, and so it takes one of the turns of the password hashes (app/core/hash_slots.py),
which are counted from the memory the vault may use: on a vault of 448 MiB with an office at work, a render beside a
hash got the web server ended by the system. There are never more renders at once than turns, so on a vault with one
turn a person who signs in waits for one render at most before each hash.
"""

from __future__ import annotations

import html as _html
import json
import logging
import math
import os
import subprocess
import sys
import threading
import time
from typing import Optional, Tuple

import nh3

_log = logging.getLogger(__name__)

# ------------------------------------------------------------------------------------------------
# Allowlist (preview-specific -- distinct from the email allowlist)
# ------------------------------------------------------------------------------------------------

#: Tags allowed in rendered preview output. Structural + formatting + tables + links + images, plus
#: the ``<pre>``/``<span>``/``<div>`` that Markdown fenced code and Pygments highlighting emit.
PREVIEW_ALLOWED_TAGS: set[str] = {
    "p", "br", "hr", "span", "div",
    "strong", "b", "em", "i", "u", "s", "del", "ins", "mark", "sub", "sup", "small",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "ul", "ol", "li", "dl", "dt", "dd",
    "blockquote", "pre", "code", "kbd", "samp", "var",
    "a", "img",
    "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "colgroup", "col",
}

#: Per-tag attribute allowlist. ``class`` is permitted only on the elements Pygments/Markdown tag
#: with token classes (``span``/``pre``/``code``/``div``/``table``/``td``): a class name is an inert
#: string that only selects one of the TRUSTED rules this module emits -- it can carry no behaviour.
#: ``img`` may carry ``src`` (the CSP restricts it to ``data:`` -- external image loads are refused,
#: see module docstring), plus ``alt``/dimensions. No ``style``, ``id``, ``on*`` or ``srcset``.
PREVIEW_ALLOWED_ATTRIBUTES: dict[str, set[str]] = {
    "a": {"href", "title"},
    "img": {"src", "alt", "width", "height"},
    "span": {"class"},
    "pre": {"class"},
    "code": {"class"},
    "div": {"class"},
    "table": {"class"},
    "td": {"class", "colspan", "rowspan"},
    "th": {"class", "colspan", "rowspan", "scope"},
    "col": {"span"},
    "colgroup": {"span"},
}

#: URL schemes allowed on any surviving URL attribute. ``data:`` is permitted for INLINE images only
#: (the CSP's ``img-src data:`` is what actually gates it); a ``data:``/``javascript:`` link is
#: additionally inert because the whole frame runs with an EMPTY sandbox (no script execution).
PREVIEW_URL_SCHEMES: set[str] = {"http", "https", "mailto", "data"}

#: Tags whose CONTENT is discarded entirely, so a stripped ``<script>`` cannot leave its body behind
#: as visible text, and an unknown-but-dangerous container cannot smuggle content through.
PREVIEW_CLEAN_CONTENT_TAGS: set[str] = {
    "script", "style", "title", "noscript", "template", "iframe", "object", "embed",
    "applet", "form", "svg", "math", "link", "meta", "base",
}

#: Hard ceiling on input rendered, independent of the endpoint's own file-size gate. Rendering is for
#: readable text, not multi-megabyte blobs; a larger input is truncated with a visible note.
MAX_PREVIEW_CHARS: int = 512 * 1024

#: Content-Security-Policy embedded in the returned document. No script/fetch/font/frame of any kind;
#: inline styles for the trusted stylesheet below; images only from inline ``data:`` URIs.
_PREVIEW_CSP: str = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)

#: Trusted base stylesheet for the iframe document (readable typography; wraps long lines; adapts to
#: the reader's colour scheme). Emitted verbatim into a ``<style>`` AFTER sanitization.
_BASE_CSS: str = """
:root{color-scheme:light dark}
html,body{margin:0}
body.dv-preview{padding:16px;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1f2937;background:#ffffff;word-wrap:break-word;overflow-wrap:anywhere}
@media (prefers-color-scheme:dark){body.dv-preview{color:#e5e7eb;background:#0f172a}}
.dv-preview a{color:#2563eb}
@media (prefers-color-scheme:dark){.dv-preview a{color:#60a5fa}}
.dv-preview img{max-width:100%;height:auto}
.dv-preview pre{white-space:pre-wrap;word-break:break-word;padding:12px;border-radius:6px;background:#f3f4f6;overflow-x:auto}
@media (prefers-color-scheme:dark){.dv-preview pre{background:#1e293b}}
.dv-preview code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:0.92em}
.dv-preview :not(pre)>code{background:#f3f4f6;padding:1px 4px;border-radius:4px}
@media (prefers-color-scheme:dark){.dv-preview :not(pre)>code{background:#1e293b}}
.dv-preview table{border-collapse:collapse}
.dv-preview th,.dv-preview td{border:1px solid #d1d5db;padding:4px 8px}
@media (prefers-color-scheme:dark){.dv-preview th,.dv-preview td{border-color:#334155}}
.dv-preview blockquote{margin:0 0 0 0;padding:0 12px;border-left:3px solid #d1d5db;color:#6b7280}
"""

# Extensions that select each render path. Kept small and explicit.
_MARKDOWN_EXTS = {"md", "markdown", "mkd", "mdown"}
_HTML_EXTS = {"html", "htm", "xhtml"}
# Everything else with a recognised source extension goes to the highlighter; the lexer is chosen by
# filename with a graceful fallback, so this set only decides WHETHER to highlight, not how.
_CODE_EXTS = {
    "py", "pyw", "js", "mjs", "cjs", "ts", "tsx", "jsx", "css", "scss", "less", "json", "jsonc",
    "xml", "yml", "yaml", "toml", "ini", "cfg", "conf", "sh", "bash", "zsh", "ps1", "bat",
    "c", "h", "cpp", "cc", "hpp", "cs", "java", "kt", "go", "rs", "rb", "php", "pl", "lua",
    "sql", "r", "swift", "scala", "clj", "ex", "exs", "erl", "hs", "dockerfile", "makefile",
    "diff", "patch", "csv", "tsv", "properties", "gradle", "vue", "svelte", "proto", "graphql",
}


def _detect_kind(filename: str, override: Optional[str]) -> str:
    if override in ("markdown", "html", "code", "text"):
        return override
    ext = (filename.rsplit(".", 1)[-1] if "." in filename else "").lower()
    base = filename.lower()
    if ext in _MARKDOWN_EXTS:
        return "markdown"
    if ext in _HTML_EXTS:
        return "html"
    if ext in _CODE_EXTS or base in ("dockerfile", "makefile"):
        return "code"
    return "text"


def _attribute_filter(tag: str, attr: str, value: str) -> Optional[str]:
    """Per-tag, per-attribute final gate (nh3 calls this for each surviving attribute).

    Splits the ``data:`` scheme by element so ``data:`` reaches ONLY ``<img src>`` (inline images),
    never a link: a ``data:text/html`` link, once clicked, would open a document that does NOT inherit
    this frame's ``<meta>`` CSP (only the sandbox), so an image inside it could still be fetched
    externally. Links are narrowed to real web/mail URLs; an ``<img>`` keeps only a ``data:`` src (any
    external src is dropped, so the tag shows its alt text -- the CSP ``img-src data:`` is the belt).
    """
    v = value.strip().lower()
    if tag == "a" and attr == "href":
        return value if v.startswith(("http://", "https://", "mailto:")) else None
    if attr == "src":
        return value if v.startswith("data:") else None
    return value


def sanitize_preview_html(raw: Optional[str]) -> str:
    """Allowlist-sanitize rendered HTML for display in the sandboxed preview iframe.

    Idempotent. Drops every tag/attribute not on the preview allowlist, discards the CONTENT of
    active-content tags, strips comments, forces ``rel`` on links, and applies
    :func:`_attribute_filter` for the per-tag ``data:`` split. This is the authoritative control; the
    CSP and the empty iframe sandbox are defence-in-depth on top of it.
    """
    if not raw:
        return ""
    return nh3.clean(
        raw,
        tags=PREVIEW_ALLOWED_TAGS,
        attributes=PREVIEW_ALLOWED_ATTRIBUTES,
        url_schemes=PREVIEW_URL_SCHEMES,
        clean_content_tags=PREVIEW_CLEAN_CONTENT_TAGS,
        link_rel="noopener noreferrer nofollow",
        strip_comments=True,
        attribute_filter=_attribute_filter,
    )


def _truncated(text: str) -> Tuple[str, bool]:
    if len(text) > MAX_PREVIEW_CHARS:
        return text[:MAX_PREVIEW_CHARS], True
    return text, False


def _render_markdown_body(text: str) -> str:
    import markdown  # imported lazily so a stripped-down build without the dep fails only here
    # Base extensions only: fenced code, tables, sane lists. No extension that executes or embeds.
    # markdown passes raw HTML through by default -- which is exactly why the output is sanitized.
    rendered = markdown.markdown(
        text, extensions=["fenced_code", "tables", "sane_lists"], output_format="html",
    )
    return sanitize_preview_html(rendered)


def _render_code_body(text: str, filename: str) -> Tuple[str, str]:
    """Return ``(sanitized_highlighted_html, trusted_pygments_css)``."""
    from pygments import highlight
    from pygments.formatters import HtmlFormatter
    from pygments.lexers import TextLexer, get_lexer_for_filename, guess_lexer
    from pygments.util import ClassNotFound

    lexer = None
    try:
        lexer = get_lexer_for_filename(filename, stripnl=False)
    except (ClassNotFound, Exception):
        lexer = None
    if lexer is None:
        try:
            lexer = guess_lexer(text)
        except (ClassNotFound, Exception):
            lexer = TextLexer()
    formatter = HtmlFormatter(nowrap=False, cssclass="highlight", wrapcode=True)
    body = highlight(text, lexer, formatter)
    # Pygments emits only <div class="highlight"><pre><span class="..">; sanitize anyway so a
    # pathological lexer output can never carry anything but allowlisted tags/classes.
    css = HtmlFormatter(cssclass="highlight").get_style_defs(".highlight")
    return sanitize_preview_html(body), css


def _render_text_body(text: str) -> str:
    # Escaped plain text in a <pre>; the escape means even this fallback path emits no live markup.
    return "<pre>" + _html.escape(text, quote=False) + "</pre>"


def _build_document(body_html: str, extra_css: str, *, truncated: bool) -> str:
    note = ""
    if truncated:
        note = ('<p style="opacity:.7;font-style:italic">Preview truncated -- '
                'download the file to see all of it.</p>')
    return (
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{_PREVIEW_CSP}\">"
        f"<style>{_BASE_CSS}{extra_css}</style></head>"
        f"<body class=\"dv-preview\">{note}{body_html}</body></html>"
    )


def render_preview_document(
    text: str, filename: str, kind: Optional[str] = None
) -> Tuple[str, str]:
    """Render ``text`` (the plaintext of a file named ``filename``) to a complete, self-contained,
    CSP-locked HTML document for the sandboxed preview iframe.

    Returns ``(document_html, resolved_kind)`` where ``resolved_kind`` is one of
    ``markdown``/``html``/``code``/``text``. ``kind`` may force a path; otherwise it is chosen from
    the filename. Never raises on ordinary input (a render/highlight failure degrades to escaped
    plain text).
    """
    resolved = _detect_kind(filename or "", kind)
    text = text or ""
    text, truncated = _truncated(text)
    extra_css = ""
    try:
        if resolved == "markdown":
            body = _render_markdown_body(text)
        elif resolved == "html":
            body = sanitize_preview_html(text)
        elif resolved == "code":
            body, extra_css = _render_code_body(text, filename or "file.txt")
        else:
            body = _render_text_body(text)
    except Exception:
        # Any renderer failure falls back to safe escaped text rather than surfacing an error or,
        # worse, unsanitized output.
        body = _render_text_body(text)
        extra_css = ""
        resolved = "text"
    return _build_document(body, extra_css, truncated=truncated), resolved


# ------------------------------------------------------------------------------------------------
# The time limit: each render in a process of its own, killed at the limit
# ------------------------------------------------------------------------------------------------

#: How long one preview render may take, in seconds, from starting its process to its answer. A plain Markdown
#: file at the size cap renders in about a second; at the limit the render's process is killed and the preview
#: answers :data:`PREVIEW_NOT_AVAILABLE`.
PREVIEW_RENDER_TIME_LIMIT_SECONDS: float = 5.0

#: How long a render waits, in seconds, for a place among the renders that run at once (one for each CPU the server
#: may use, :func:`render_places`) before the preview answers :data:`PREVIEW_NOT_AVAILABLE`. The wait does not count
#: against the render's time limit, which starts with its process: a request waits at most this and the time limit.
PREVIEW_RENDER_WAIT_LIMIT_SECONDS: float = 5.0

#: What a preview that is not rendered answers, in the words of the other rendered previews that are not available.
PREVIEW_NOT_AVAILABLE: str = "Rendered preview is not available for this file."

#: Where the system shows this process's control group, whose ``cpu.max`` (or ``cpu/cpu.cfs_quota_us`` and
#: ``cpu/cpu.cfs_period_us`` in the first version) holds a container's CPU quota.
_CGROUP_ROOT: str = "/sys/fs/cgroup"

#: How much longer than its time limit a render process lets itself run before it ends itself: by the wall clock,
#: and where the system has resource limits by its CPU time too. The server kills it at the limit; this ends one
#: whose server went away or stopped waiting.
_OWN_LIMIT_GRACE_SECONDS: float = 5.0

#: The exit code of a render process that ended itself at its own limit.
_OWN_LIMIT_EXIT_CODE: int = 3

#: The argument that starts this file as a render process.
_RENDER_PROCESS_FLAG: str = "--render-one-preview"

#: The environment variables a render process keeps: what an interpreter may need to start. The server's own
#: environment carries its secrets (database and mail passwords, keys); a process that parses a file needs none.
_RENDER_PROCESS_ENVIRONMENT: Tuple[str, ...] = ("PATH", "SYSTEMROOT", "LD_LIBRARY_PATH")

_KINDS: Tuple[str, ...] = ("markdown", "html", "code", "text")


class PreviewNotAvailable(Exception):
    """The render did not finish within its time limit, or its process failed: the preview is not available."""

    def __init__(self) -> None:
        super().__init__(PREVIEW_NOT_AVAILABLE)


def _render_process_command(time_limit: float) -> list:
    """The interpreter that runs this server, isolated (``-I``: no ``PYTHON*`` variables, no user site, nothing of
    the current directory on the path; ``-B``: no bytecode written), running this file as one render process that
    ends itself ``_OWN_LIMIT_GRACE_SECONDS`` after ``time_limit``."""
    own_limit = float(time_limit) + _OWN_LIMIT_GRACE_SECONDS
    return [sys.executable, "-I", "-B", os.path.abspath(__file__), _RENDER_PROCESS_FLAG, repr(own_limit)]


def _render_process_environment() -> dict:
    return {name: os.environ[name] for name in _RENDER_PROCESS_ENVIRONMENT if name in os.environ}


def _start_render_process(command: list) -> subprocess.Popen:
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=_render_process_environment())


def _end(process: subprocess.Popen) -> None:
    """Kill a render process and wait for it: its CPU work stops, and it is left neither running nor unreaped."""
    process.kill()
    process.communicate()


def _cgroup_cpu_quota(root: str) -> Optional[int]:
    """The CPU quota of the control group under ``root``, in whole CPUs rounded up, or None when it has none or
    it cannot be read. A container started with a CPU limit (``cpus: 2.0`` in the compose files) has one; the
    interpreter's CPU count does not see it and counts every CPU of the host."""
    try:
        with open(os.path.join(root, "cpu.max"), encoding="ascii") as limits:
            quota, period = limits.read().split()[:2]
        if quota == "max":
            return None
        quota_us, period_us = int(quota), int(period)
    except (OSError, ValueError):
        try:
            with open(os.path.join(root, "cpu", "cpu.cfs_quota_us"), encoding="ascii") as quota_file:
                quota_us = int(quota_file.read())
            with open(os.path.join(root, "cpu", "cpu.cfs_period_us"), encoding="ascii") as period_file:
                period_us = int(period_file.read())
        except (OSError, ValueError):
            return None
    if quota_us <= 0 or period_us <= 0:
        return None
    return max(1, math.ceil(quota_us / period_us))


def render_places(cgroup_root: Optional[str] = None) -> int:
    """How many renders run at once: one for each CPU this server may use, by its CPU affinity and, in a container
    with a CPU limit, by that limit. Each render then has a CPU to itself, so its time limit measures its own work:
    with more render processes than CPUs they shared them, and ordinary files that render well within the limit
    alone passed it. More renders wait for a place, at most :data:`PREVIEW_RENDER_WAIT_LIMIT_SECONDS`."""
    count_cpus = getattr(os, "process_cpu_count", os.cpu_count)
    count = count_cpus() or 1
    quota = _cgroup_cpu_quota(_CGROUP_ROOT if cgroup_root is None else cgroup_root)
    if quota is not None:
        count = min(count, quota)
    return max(1, count)


def _hash_turns():
    from app.core import hash_slots      # not at the top: the render's process starts from this file, without the app
    return hash_slots


#: The places among the renders that run at once (:func:`render_places`), made at the first render.
_places: Optional[threading.BoundedSemaphore] = None
_places_lock = threading.Lock()


def _render_places() -> threading.BoundedSemaphore:
    global _places
    if _places is None:
        with _places_lock:
            if _places is None:
                _places = threading.BoundedSemaphore(min(render_places(), _hash_turns().turns().count))
    return _places


def render_preview_document_within_limit(
    text: str, filename: str, kind: Optional[str] = None, *, time_limit: Optional[float] = None,
    wait_limit: Optional[float] = None,
) -> Tuple[str, str]:
    """:func:`render_preview_document`, run in a process of its own that is killed at the time limit.

    Returns what :func:`render_preview_document` returns for the same arguments, byte for byte. Raises
    :class:`PreviewNotAvailable` when the render does not finish within ``time_limit`` seconds
    (:data:`PREVIEW_RENDER_TIME_LIMIT_SECONDS` when not given), when it finds no place among the renders that run
    at once and then no turn among the password hashes within ``wait_limit`` seconds together
    (:data:`PREVIEW_RENDER_WAIT_LIMIT_SECONDS` when not given), or when its process cannot start or fails; that is
    logged once, without the file's content or its name. It holds the calling thread until the answer or the limits,
    whichever is first, waiting (not computing): an async caller runs it in a worker thread, and that thread is
    free again within the wait limit and the time limit.
    """
    limit = PREVIEW_RENDER_TIME_LIMIT_SECONDS if time_limit is None else float(time_limit)
    wait = PREVIEW_RENDER_WAIT_LIMIT_SECONDS if wait_limit is None else float(wait_limit)
    text = text or ""
    resolved = _detect_kind(filename or "", kind)
    # One character past the cap is all the render process needs to truncate exactly as a render here would, and
    # it keeps the rest of a larger file off the pipe.
    request = json.dumps({"text": text[:MAX_PREVIEW_CHARS + 1], "filename": filename, "kind": kind})
    places, hashes, give_up = _render_places(), _hash_turns(), time.monotonic() + wait
    if not places.acquire(timeout=wait):
        _log.warning("A preview render found no free place within %g s: the %s preview was answered as not "
                     "available", wait, resolved)
        raise PreviewNotAvailable()
    try:
        with hashes.turn(max(0.0, give_up - time.monotonic())):
            return _render_in_a_process_of_its_own(request, limit, resolved, len(text))
    except hashes.Busy:
        _log.warning("A preview render found no free turn among the password hashes within %g s: the %s preview was "
                     "answered as not available", wait, resolved)
        raise PreviewNotAvailable() from None
    finally:
        places.release()


def _render_in_a_process_of_its_own(request: str, limit: float, resolved: str, characters: int) -> Tuple[str, str]:
    """One render in a process of its own, killed at ``limit``; the process is ended and waited for before this
    returns or raises, so the caller's place is free only once its process is gone."""
    from app.core import host_process     # not at the top: the process it starts begins from this file
    try:
        process = _start_render_process(_render_process_command(limit))
    except (OSError, ValueError) as exc:
        _log.warning("A preview render process could not start (%s): the %s preview was answered as not available",
                     type(exc).__name__, resolved)
        raise PreviewNotAvailable() from None
    # Said for it, since it runs without the app: when memory runs out this render ends, and not the vault.
    host_process.goes_first(f"/proc/{process.pid}/oom_score_adj")
    try:
        output, _ = process.communicate(request.encode("ascii"), timeout=limit)
    except subprocess.TimeoutExpired:
        _end(process)
        _log.warning("A preview render was stopped at its time limit of %g s (%s, %d characters): it was answered "
                     "as not available", limit, resolved, characters)
        raise PreviewNotAvailable() from None
    except BaseException:
        _end(process)
        raise
    if process.returncode != 0:
        _log.warning("A preview render process ended with exit code %s: the %s preview was answered as not "
                     "available", process.returncode, resolved)
        raise PreviewNotAvailable()
    try:
        answer = json.loads(output)
        document, answered_kind = answer["html"], answer["kind"]
        if not isinstance(document, str) or answered_kind not in _KINDS:
            raise ValueError("an answer of the wrong shape")
    except (ValueError, KeyError, TypeError) as exc:
        _log.warning("A preview render process gave an answer that could not be read (%s): the %s preview was "
                     "answered as not available", type(exc).__name__, resolved)
        raise PreviewNotAvailable() from None
    return document, answered_kind


def _end_self_at(own_limit: float) -> threading.Timer:
    """Make this render process end itself ``own_limit`` seconds from now: a timer by the wall clock, and where the
    system has resource limits a limit on its CPU time too, which the kernel enforces even while one long parser
    call holds the interpreter. Returns the timer, to be cancelled once the answer is written."""
    timer = threading.Timer(own_limit, os._exit, args=(_OWN_LIMIT_EXIT_CODE,))
    timer.daemon = True
    timer.start()
    try:
        import resource
    except ImportError:  # no resource limits here (Windows): the timer is the limit
        return timer
    seconds = max(1, math.ceil(own_limit))
    try:
        _soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
        if hard == resource.RLIM_INFINITY or hard > seconds:
            resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds + 1))
    except (ValueError, OSError):
        pass
    return timer


def _render_one_preview(own_limit: float) -> int:
    """A render process: one request in on stdin, its answer out on stdout, then exit."""
    timer = _end_self_at(own_limit)
    request = json.loads(sys.stdin.buffer.read())
    document, resolved = render_preview_document(request["text"], request["filename"], request["kind"])
    sys.stdout.buffer.write(json.dumps({"html": document, "kind": resolved}).encode("ascii"))
    sys.stdout.buffer.flush()
    timer.cancel()
    return 0


if __name__ == "__main__" and sys.argv[1:2] == [_RENDER_PROCESS_FLAG]:
    sys.exit(_render_one_preview(float(sys.argv[2])))
