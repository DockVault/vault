# Resource budgets

What a deployment costs while transferring files, measured rather than estimated, and what that
means for how much memory to give it.

Produced by `scripts/measure_transfer_budget.py`. Re-run it after any change to the transfer path.

---

## Which size for whom

Measured with 0.41.0 on two processor cores, the business of 100 on four, each alone on the server. "Opens at once" is
the first minute: so many pages open within three seconds, in a vault that holds the data of a hundred people and has
the memory we advise, and the time is the longest that anything on one of them had to wait, in the slowest of six
tries. When they all come back at once after a restart, it is up to ten seconds more: the vault needs about seven to
start. "Works for a while" is a size that held for the time in the row: nothing was restarted. "We advise" is what to
give, with room for a busier day. The first number of a size is the limit of the vault's container (`VAULT_MEMORY`
in `.env`), the second the memory of everything together: the vault, its database and Redis.

| For | What went on | Opens at once | Works for a while | We advise | A server with |
|---|---|---|---|---|---|
| One person | the same as a family | as a family | as a family | 400 / 552 MiB | 1 GB |
| A family | 5 people with a phone and a laptop each: photos, long videos, a public link; no SFTP | 10 pages: 4 s | 336 / 488 MiB, 15 minutes | 400 / 552 MiB | 1 GB |
| A team of five | the same, and a program that copies files by SFTP | 10 pages: 4 s | 448 / 600 MiB, 15 minutes | 512 / 728 MiB | 1 GB |
| An office of 25 | 25 people at work, 25 more open pages, a program that copies both ways by SFTP without a pause | 50 pages: 22 s | 512 / 787 MiB, 15 minutes, twice | 512 MiB / 1 GiB | 2 GB |
| An office with very busy hours | the hour described below | 100 pages: 55 s | 640 / 954 MiB, 21 minutes | 768 MiB / 1.3 GiB | 2 GB |
| A business of 100 | 100 people who all work without a pause, 100 more open pages, copies both ways by SFTP | 100 pages: 49 s | 1 GiB / 1.3 GiB, 18 minutes, three times | 1 GiB / 2 GiB, four cores | 4 GB |
| An enterprise | not measured | | | 4 GiB for the vault, as the shipped compose files give it | |

- **A hundred people who are all busy at once** fit in this memory, but not well, on two cores or on four. What they
  wait for is their two long lists. The chats came half of the time only after more than 30 seconds, "Shared with me"
  after more than 50. About half of these lists were answered "busy", which the page asks again by itself, and of
  "Shared with me" one in six to almost one in three had not come after a minute. The rest took one to three seconds
  half of the time. A hundred people of whom a few work at a time are nearer to the office: there the chats took about
  one second and "Shared with me" one to three.
- **More cores help less than one would think.** The web server is one process, and its work on requests stays at about
  one core however many there are. With four cores instead of two the hundred had about an eighth more answers in the
  same time, and waited as long for their two long lists. The vault may use two unless `.env` says otherwise: four are
  `VAULT_CPUS=4`.
- **The family and the team of five also work on one processor core**, with the database and Redis on that same core.
  Measured for ten minutes each, with the memory we advise: nothing was stopped or refused for want of room, and a
  sign-in took 0.19 seconds instead of 0.14. A page's own requests came within 0.6 seconds for the family and 1.5 for
  the team. What takes longer is several large transfers at once: while the team's program copied both ways by SFTP, a
  video of 700 MB went up in 163 seconds, on two cores in 51.
- In the first three rows the database had 128 MiB and Redis 24. With SFTP the database came to 122 of its 128, so
  there we advise 192. In the other rows the two were not held to a size, and what they needed at most is counted.
- `python dockvault.py memory` writes a row into `.env` (`VAULT_MEMORY`, `VAULT_DB_MEMORY`, `VAULT_CACHE_MEMORY`). The
  database and the cache get what is left of the second number: 384 and 128 MiB for the office, 448 and 128 for its
  busy hours, 768 and 256 for the hundred. These were not measured as limits, only as enough for what was used. With
  SFTP in a container of its own (`COMPOSE_PROFILES=split`) that one gets the vault's figure as well
  (`VAULT_SFTP_MEMORY`), and with the administration on demand the vault gets 144 MiB more.
- It also writes how many processor cores the vault may use, `VAULT_CPUS`: four for the hundred, otherwise the two of
  the compose files, and never more than the server has. Docker does not start a container that may use more, so a server
  with one core needs `VAULT_CPUS=1`. The SFTP server in a container of its own has `VAULT_SFTP_CPUS`, one core.
  A backup restored on a server with fewer cores gets the figure of that server, and the restore says so.
- From 396 MiB on, or 510 with the SFTP server, the check of a password also waits until its own memory is free (Signing
  in, below). A smaller vault can meet a full moment without that room.
- A vault takes ten sign-ins a minute from one address. Where 25 people or more come from one address, as from one
  office, raise `RATE_LIMIT_API_AUTH`. In the runs of the hundred, 25 signed in within a minute, from 11 addresses.
- A folder with 34,000 files took about 20 seconds to open in the office's runs, and up to a minute at the worst moment.
- For an enterprise, start with that and look at what your vault takes with your own work.
- The relay for calls takes 24 MiB more, and the administration's own process about 140 MiB in the vault's container
  while it runs on demand.

---

## How this is measured

Memory is read from the container's own cgroup in a tight loop — roughly a thousand samples per
run — and **page cache is subtracted**, so the figures are anonymous memory: what the process
actually allocated. That matters here more than usual. On a stack that has moved a few gigabytes,
cache reaches 2.5 GB while allocated memory sits under 200 MB; a figure that included it would be
meaningless.

Each figure is the **rise from the same run's own resting reading**, not a difference against a
baseline taken earlier. Python does not return freed memory to the operating system promptly, so a
container that has already done work reads higher at rest than a later run's peak — comparing
across runs produced a negative cost, which is how this was noticed.

---

## The measurement

One transfer at a time, so the cost belongs to one half:

| Case | File | Peak rise | Against file size |
|---|---|---|---|
| Upload, 5 MB chunks | 128 MB | 22.7 MB | **0.18×** |
| Upload, one chunk for the whole file | 128 MB | 23.5 MB | **0.18×** |
| Download | 128 MB | 15.2 MB | **0.12×** |
| Download | 512 MB | 13.5 MB | **0.03×** |
| Download, zero-knowledge | 128 MB | 15.1 MB | **0.12×** |
| Download, zero-knowledge | 512 MB | 15.7 MB | **0.03×** |

## What it says

**Neither half of an HTTP transfer scales with the file any more.** The four download rows are the
load-bearing ones:
quadrupling the file did not raise the cost, which is what a fixed window looks like once
run-to-run spread is accounted for. The figure to carry forward is a constant of roughly 15 MB,
not a multiple of anything.

**Zero-knowledge vaults are measured separately, and they had to be.** They share the download
endpoint but not the reader: the blob is the client's ciphertext stored verbatim, so there is
nothing to decrypt and it is served in fixed windows rather than records. A figure taken against a
standard vault says nothing about that path, and a budget run that only covered standard vaults
would have passed while this one still cost twice the file. It does not — it costs the same
constant.

That is a change. The first version of this table put a 128 MB download at **267.9 MB — 2.09×**,
the largest number here by a wide margin. The reader decrypted record by record, correctly, then
accumulated every piece in a list and joined them, so at the join both the list and the joined copy
existed and one stayed resident for the whole response — including while a slow client read it.
Records are now decrypted one at a time and released as they are sent.

**Upload costs the same whatever the client does with it.** 22.7 MB in 5 MB pieces, 23.5 MB as a
single 128 MB chunk. That is the point of the two upload rows: they are the same workload described
differently by the client, and the server now charges the same for both.

It did not, until this was measured. The first run of this table put the single-chunk case at
**273.7 MB — 2.14×, the same as a download.** The handler bounded the request body by *how much of
the file was left* rather than by the chunk size the client declared, then accumulated it and copied
it. That declared size was echoed back at session start and never persisted or enforced, so a client
decided how much memory the server spent on it, and at the default 1 GB maximum file size a
single-chunk request cost roughly 2 GB. The body now goes to the staged chunk file as it arrives,
with its digest taken in passing; nothing larger than one piece of the stream is held.

That moves a cost rather than removing it, and the moved cost is worth stating: a request that is
going to be refused for being too large is now partly on disk before it can be measured, where
before it was in memory. The bound is the same either way — what remains of the session's declared
size, which is disk that session was already approved to buffer — and the partial file is removed
when the refusal is raised. What it is *not* is visible: staged files are skipped by the directory
accounting, so a refused body in flight appears in no total. That matters for how many transfers a
deployment admits at once, which is a separate piece of work.

The download reader now yields each record as it is decrypted, and the stored checksum is computed
as the bytes pass rather than over a reassembled copy — verifying it the old way would have put the
whole file straight back in memory and given back everything the streaming saved.

## SFTP

SFTP used to be the most expensive read in the system, and the only one whose cost was tied to how
long a client left a handle **open** rather than to the length of a transfer. Opening a 96 MB file
and reading 4 KB of it added **100.2 MB**, held until the handle closed — so a client that opened a
large file and walked away held all of it.

| SFTP, 96 MB file | Rise while the handle is open |
|---|---|
| Open, read 4 KB — **before** | 100.2 MB |
| Open, read 4 KB — **after** | **1.0 MB** |
| …then seek 50 MB in and read again | **2.2 MB** |

Closing returns to the resting figure exactly. The reader answers ranges out of the index the
format walk already builds and keeps the last two decrypted records, so what is resident is the
index plus **one or two record-sizes** — not the file, and not a function of how far a client
seeks.

**That figure depends on how the file was written, and the writers do not agree.** The resumable
and SFTP upload paths write 1 MiB records; the direct multipart upload writes 5 MiB ones. Measured
on the same 12 MB file: **1.0 MB per handle when it was written in 1 MiB records, 5.2 MB when it
was written in 5 MiB ones**, doubling to 10.2 MB for a read that straddles a boundary. Twenty such
handles cost 201 MB. The ceiling is two records, and a record may be up to 8 MiB, so size for
**2 × the largest record a writer produces, per concurrent handle** — not for the 1.0 MB headline.

A single read is answered in at most 1 MiB regardless of what the client asks for, so no one
request can re-materialise a file. Nothing caps how many handles may be open at once.

**One format is exempt.** Legacy Fernet blobs still read whole, because their plaintext record
lengths are not derivable from the framing — padding hides up to sixteen bytes per token, so an
index cannot be built without decrypting everything anyway. No writer produces that format, so the
exposure shrinks as those files are replaced and cannot grow.

**SFTP uploads stream by default; a buffered upload's staging is RAM.** A streaming upload
(`SFTP_STREAMING_UPLOAD=true`, the default) is encrypted and persisted as it arrives and is never
staged, so it adds nothing here. With streaming turned off, each upload is written to a staging
directory and pushed through the encryption pipeline at close. The compose files back that directory
with a size-capped tmpfs (`SFTP_STAGING_TMPFS_MB`, default 512 MiB) so the plaintext never reaches
the persistent disk — the trade is that the buffer is resident memory while the upload is in
flight, and a buffered upload cannot exceed the tmpfs, which therefore also caps the buffered SFTP
upload size. The tmpfs is a single shared cap across
concurrent uploads, so it adds at most `SFTP_STAGING_TMPFS_MB` to the container's ceiling regardless
of how many run at once; size the container (`VAULT_MEMORY`, or `VAULT_SFTP_MEMORY` where SFTP has its own) above the
resting figure plus that. An upload that fills
the tmpfs fails cleanly and is discarded rather than persisted truncated — but keep
`SFTP_STAGING_TMPFS_MB` **well** below that: sized at or above it, filling the tmpfs trips the
container's memory limit (an OOM process kill) instead of the clean ENOSPC the discard path relies on.

## Both halves at once

The table above is one transfer at a time, which isolates the cost of each half. This is the case
a deployment actually meets: a sustained upload and a sustained download together, on a four-core
host with 4 GB of memory.

| Payload each way | Wall | Simultaneous peak | CPU |
|---|---|---|---|
| 128 MB | 5.0 s | **234.0 MB** | 8.1 s |
| 512 MB | 22.5 s | **291.2 MB** | 40.3 s |

Read the **simultaneous peak**, not the sum of the per-service peaks. The sum is an upper bound
over figures that need not coincide -- 243.7 MB and 304.8 MB here -- while this is what the machine
has to hold at once.

Quadrupling both transfers moved the peak by 57 MB, which is the same fixed-window behaviour the
single-transfer rows show, and it leaves the whole stack inside the 500 MB target with room that is
not marginal.

The CPU splits the way the work does: of the 40.3 seconds at 512 MB, the API accounts for 19.4 and
the database, cache and SFTP service for about 7 each.

### These figures replace an earlier set, and the reason is worth keeping

An earlier run of exactly this workload reported 18.0 s and 74.4 s wall, and 257 s of CPU. Those
numbers were wrong, and not by a little.

The memory sampler was a shell loop with no sleep, injected into each container, and killing
`docker exec` does not kill what it started -- so a sampler survived every round and accumulated.
Nine were found on one host. The stack idled at roughly 100% CPU per container before the sleep
was added and about 31% after, so the measurements were taken on a machine the instrument had
loaded, and the CPU column was largely the instrument measuring itself. Four services with very
different jobs reporting CPU within 2% of each other is what gave it away.

**Memory was not affected** -- a sampler costs about a megabyte -- so the single-transfer table
above stands. Wall time and CPU were, and are re-measured here on a quiet host with the sampler
bounded and reaped.

The general lesson, recorded because it will apply to the next harness as well: an instrument that
can outlive its run will, and one that costs a core per container will change the thing it is
measuring. Both are cheap to prevent and invisible afterwards.

## What an upload costs the browser

Everything above measures containers. This measures the tab, because the claim made for the
zero-knowledge upload path is about the client: encrypting from a sliced file rather than a
whole-file buffer was supposed to stop the browser holding three copies.

Chromium, resident memory sampled continuously and split **by process role**, each arm in a fresh
browser, and each arm's payload built *before* the baseline is taken so what is reported is the
cost of the operation rather than the cost of having a file to operate on.

| payload | arm | renderer (the tab) | browser process |
|---|---|---|---|
| 64 MiB | whole-file path | 306.3% | — |
| 128 MiB | whole-file path | 303.8% | — |
| 64 MiB | **shipped path** | 57.1 MiB | 78.3 MiB |
| 128 MiB | **shipped path** | 66.6 MiB | 162.0 MiB |
| 256 MiB | **shipped path** | 61.0 MiB | 275.8 MiB |

**The whole-file path really did cost three copies**, and all of them in the renderer — 306% and
304% of payload at two sizes, which is as close to exactly 3x as this instrument resolves.

**The shipped path's renderer cost does not scale with the file.** 57, 67, 61 MiB across a
four-fold range of payload. A copy would have tracked the payload and reached ~230 MiB at the top
row; it stays near 60 MiB. What scales instead is the **browser process**, at roughly one copy
(1.22x, 1.27x, 1.08x) — the accumulated ciphertext living as Blob parts in the blob store, which is
exactly where `encryptBlobV2` says it hands them.

So the honest figure is: **about one copy of the file in the browser process, plus a bounded
working set of roughly 60 MiB in the renderer.** Two earlier statements of this were both wrong in
the same direction — "peak memory is a chunk rather than three times the file" (the original scope
line) and "peak JS heap is one chunk, total roughly one copy" (its first correction). The renderer
working set is not one chunk; it is ~60 MiB of live heap, decoder buffers and not-yet-collected
slices. It is simply **bounded**, which is the property that matters.

**Why bounded-in-the-renderer is the win, and not merely a smaller number.** The renderer is the
process an operating system kills first, and the one the mobile ceilings are about. The download
sink measured in `vault-download-sink-and-policy.md` moved a file *into* the renderer and was
withdrawn for it. The upload writer moves the file *out* of the renderer and into the blob store.
Same architecture, opposite direction, and only one of them is an improvement.

### Reading these numbers safely

The control arm holds one copy of the payload deliberately and must read ~100% in the renderer. It
read 110.6%, 105.3% and 101.2% at 64, 128 and 256 MiB — converging as the fixed overhead amortises.
An arm that does not calibrate is not evidence, and four memory probes in this project read
plausibly and wrongly before one did.

These are **resident set** figures, so they include garbage not yet collected. That is deliberate:
RSS is what an out-of-memory killer counts. A live-heap number would be smaller and less relevant.

Reproduce with `scripts/measure_browser_upload_memory.py --base-url <url> --payload-mb 128`.

## What a deployment needs

Measured across the whole stack during a 128 MB download of an earlier release, with page cache excluded.

| | At rest | Rise during a transfer |
|---|---|---|
| API | 126 MB | 23 MB |
| Database | 37 MB | 8 MB |
| SFTP | 85 MB | 4 MB |
| Redis | 11 MB | 4 MB |
| **Total** | **~260 MB** | **~40 MB** |

What a transfer adds does not depend on the size of the file.

The vault has grown since. Measured with 0.41.0, on two
processor cores and without the file cache, its container rests at 203 to 208 MiB with the web server alone and at
315 to 322 MiB with the SFTP server beside it, and the administration's own process takes about 140 MiB more while
it runs on demand. Transfers cost less than the table says: sixteen
downloads at once added about 75 MiB in all, four uploads about 60 MiB. **Give a vault with the SFTP server 512 MiB
or more** (Signing in, below).

**Concurrency is now enforced, not merely described.** `MAX_CONCURRENT_TRANSFERS` (16 by default)
caps how many transfers are carried at once, counting downloads, upload assembly, copies of files
and folders and moves of files to another vault together (a move within one vault copies no bytes
and is not counted). Arrivals beyond it wait — a burst is normal traffic — and are
only turned away once the queue (`MAX_QUEUED_TRANSFERS`, 32) is also full or the wait
(`TRANSFER_QUEUE_WAIT_SECONDS`, 20) expires. A refusal is a `503` with `Retry-After`, deliberately
distinct from a failure, so a client can tell "come back shortly" from "this file is broken".

**One account leaves room for another.** Somebody alone uses every slot that is free. Where somebody
else has the web app open or transfers too, or did in the last ten minutes, the last quarter of the
slots (4 at the default ceiling, at least one, none at a ceiling of 1) goes only to an account that
holds none, or no more than its even part of them: 8 each for two accounts, 5 for three. A slot that
comes free goes to the one of those waiting that holds the fewest, not to the one that asked first.
Whoever is held back waits like any transfer, and gets a free slot at the end of the wait if nobody
came for it. The `503` says "Too many of your transfers are running" to somebody whose own transfers
are what is in the way. An account that has no transfer here also finds a place to wait when
another's requests fill the queue. Public links have no account: a transfer over one counts under the
address it comes from (grouped as the vault records an address, an IPv6 one by its /64; an address that
cannot be told apart stands in for all without one), and all of them together stay out of the last quarter
the accounts keep. Of the places links may use, the last quarter again (at least one, none where there is
only one such place) goes only to an address that holds none, so one address cannot take them all while
others wait and another visitor always finds one unless as many addresses came first. A freed place goes to
the waiting address that holds the fewest. The waiting room keeps its own last quarter (at least one) for an
address that does not wait there yet, so one address cannot fill the room against everyone else. Whoever
comes while somebody alone uses every place waits for the first one that comes free.

**One account's copies hold at most a quarter of the slots.** A copy, a move to another vault and a
folder copy can last long. So one account holds at most a quarter of the ceiling with them (at least one: 4 at the
default ceiling). One more waits for one of the account's own to end, in a waiting room of the
account's own, as large as the deployment's, so it takes no place in the deployment's room either. It
is turned away once that room is full or the wait expires, with a `429` and `Retry-After`: the
deployment may have slots free, and the account's own copies are what it waits for. The Activity
page's "Now" panel and the metrics count those waiting copies with the waiting transfers.

**A transfer also holds a database connection while it runs.** Upload assembly, a copy and a move
run in threads of their own, each on its request's connection, and a download holds one while it
streams; a transfer waiting for a slot holds none. Once a
download, a preview, a copy, a move to another vault or a folder copy that waited has its slot, what
let it in is asked again (by a copy, in the thread it runs in): the session, the account, a temporary
credential's scope, each vault's access and its password (a changed password refuses it), the item's
row and, for a copy or a move, whether a same-name file may be replaced, so a sign-out or a change
made during the wait applies to it (a session renewed with "Stay signed in" during the wait still
stands); a public link's download asks its link's gates again. A move
within one vault copies no bytes and takes no slot. The API's connection pool is
therefore sized from the ceiling: one connection for each transfer the two ceilings admit (this one
and the upload links' quarter of it), 8 for sign-ins, and 10 more: 38 at the default ceiling, never
fewer than 30. A request waits for one only in
a thread; on the event loop it is answered busy at once (see Signing in, below).

Those 10 are for everything else together, which the pool does not count: the requests the server
answers meanwhile, its synchronous routes (run up to 40 at once, each holding a connection while
it runs: the activity search and export, the compliance cases' reads, file contents and exports),
the mail it sends
without the request waiting for it (one thread per mail, each holding a connection while it sends;
nothing bounds how many) and its background work (maintenance, owner notices, two settings
refreshers, the record of when each vault was last opened). Ten is enough while those need no more
than ten at once; a burst of them makes the next request wait for a connection, as before.

The SFTP server keeps a pool of its own, of 30 connections whatever the ceiling (SFTP transfers are
not on it). PostgreSQL accepts 100 connections unless it is told otherwise, and keeps 3 of them
(`superuser_reserved_connections`) for superusers: the role the shipped compose files create is a
superuser and may open all 100, while a role that is not one, as on a database of your own, opens 97
(fewer if the role has a connection limit of its own). The two pools hold at most 68 connections at
the default ceiling, 96 at a ceiling of 39 and 98 at 40 (each step of the ceiling adds one
connection, each fourth step one more). So a ceiling above 39, or above 42 for a superuser, needs
PostgreSQL's `max_connections` raised as well, leaving room for a backup or an administrator's
`psql` beside the pools. The web server checks this at start and says so in its log, with the
highest ceiling that fits, when the pools may open more than the role may.

**Open SFTP handles
are not counted by this ceiling** — they are not transfers, they are held state, they are bounded
separately by two record-sizes each, and SFTP runs as its own process, so an in-process ceiling
could not cover them in any case.

**What the ceiling does not cover.** A multipart upload's body is received and spooled by the web
framework before the endpoint runs, so those bytes arrive whether or not the deployment has a slot
free — the ceiling governs the encryption work that follows, not the receive. Each part is spooled
to a temporary file above 1 MB (under `/tmp`, a tmpfs in the shipped compose files), and a limit of
its own holds what all of them take together (see Request bodies below). The resumable path the
browser uses does not have this property: its chunks
are written straight to disk by the application itself.

**What the ceiling costs.** A slot is held for as long as its transfer takes, and a
transfer has no deadline. The rule above keeps room for other accounts. A proxy in front of the
deployment that enforces a response timeout ends a download nobody reads.

**A download does not outlive its session.** Somebody who signs out, or whose account is switched off
or deleted, has a download that is still being read end within about 15 seconds: the server asks
every 15 seconds while it sends, in one short query. "Stay signed in" is no end: it puts a new session
in the old one's place, and the download goes on with that one. Where the client has stopped reading,
nothing is sent.

**A rendered preview has a time limit of 5 seconds.** Rendering a Markdown, HTML or source file for
the preview's Render view runs in a short-lived Python process of its own, started for that one
render. A plain Markdown file at the renderer's 512 KiB cap renders in about a second, but some
files within the cap take the parser far longer, and a render in a thread of the server cannot be
stopped. So the process is killed at the limit, the worker is free again, and the preview answers `400`
"Rendered preview is not available for this file." (the raw text stays on the page); the server's
log says so once, without the file's content or name. A render process gets none of the server's
environment, and ends itself 5 seconds after its limit should the server go away.

At most one render runs for each CPU the server may use: its CPU affinity, and in a container with a
CPU limit that limit (`VAULT_CPUS`, two without a line in `.env`: two renders at once), in each server process.
More renders than CPUs would share them, and ordinary files that render well within the limit alone
would pass it. A render beyond that waits for a place, at most 5 seconds, and
then answers `503`, that the vault is busy, with the time to come back: the page asks again by itself while the
preview is open. Its time limit starts with its own process, so a preview request waits at most 10 seconds in all. A vault's previews also hold a transfer slot while they wait and render.

**No swap.** The compose files give the web server, the SFTP server and the cache as much memory and swap together
(`memswap_limit`) as memory, which means no swap: what they hold in memory, keys and opened files among it, could be
written to the server's disk otherwise. `VAULT_MEMORY`, `VAULT_SFTP_MEMORY` and `VAULT_CACHE_MEMORY` in `.env` set both.
A compose file of your own that raises only `mem_limit` would keep the container from starting, because Docker wants
the second figure at least as large: `dockvault.py` names the file and the lines before it stops anything.

## Signing in

A password is checked with Argon2id (time cost 3, 64 MiB of memory, parallelism 4), and so is a new one hashed: each
takes 64 MiB while it runs, a fraction of a second, on top of the vault at rest: 203 to 208 MiB with the web server
alone in its container, 315 to 322 MiB with the SFTP server beside it.

Before the rule below the vault ran up to 8 hashes at once whatever its memory, so on a small server people who signed
in at the same moment could need more than its container has. The system ends a process that passes its container's
limit, and then nobody got in.

**So password hashes take turns, as many at once as the memory the vault may use leaves room for.** The vault reads
what it may use as it starts, sets aside what it takes at rest (204 MiB, and 114 MiB more where the SFTP server runs
in the same container, and 144 MiB more where the administration runs on demand) and 128 MiB for its other work, and
lets one hash run for each 64 MiB of what is left: at least one, at most eight. Each server reads it as it starts: the
web server, the SFTP server and the
administration on demand. What it may use is its container's limit (cgroup v2 `memory.max`, or v1's
`memory.limit_in_bytes`) where that is at most the host's memory. With no limit, or one larger than the host's
memory, the host's memory is shared with the database, the cache and the system, so it is what the host had free as
the vault started (`MemAvailable` in `/proc/meminfo`) plus what the vault used then (its cgroup's memory less the
file cache). That is the shipped setup on a small server: its compose files give the web server's container a 4 GiB
limit, so on a server with less memory the vault counts what was free. A server of 512 MiB where the vault found 230
MiB free and used 110 MiB as it started counts 340 MiB, one hash at once, not the two of a container limited to 512
MiB (the rule's arithmetic, not a measurement on such a server). There is no setting: give the container more memory
and it takes more turns. The start's log says the figure, how it was found and the turns, for example `Password
hashes: 1 at once for the 336 MiB this vault may use, counted from its container's limit`.

| Hashes at once | Web server alone | With the SFTP server in the container |
|---|---|---|
| 1 | up to 459 MiB | up to 573 MiB |
| 2 | from 460 MiB | from 574 MiB |
| 4 | from 588 MiB | from 702 MiB |
| 8 | from 844 MiB | from 958 MiB |

The memory counted is the container's own limit, or what was free and the vault's own use as above.

**A password hash also waits until its memory is free.** The turns are counted for a vault that has 128 MiB of other
work, and one may have more just then. So before a hash runs, the vault reads what its container uses, and the hash
waits while less than 72 MiB are left for it: its own 64, and 8 for what others take while it runs. The file cache
does not count as used, as the system drops it when memory is needed, except for parts of files that have yet to be
written to the disk or are being written: at the container's limit the system does not wait for those. A hash waits at
most 10 seconds, for its turn and its memory together, and is then refused as busy: the sign-in page says so, and asks
again by itself a few times. While somebody has waited for a second, downloads over a public link that have taken
nothing for a minute give their place up, and the log says, at most every ten minutes, that the container is full.
Should it stay full, one hash begins all the same once none has for five minutes, and the log says so: the vault may
restart then, but nobody is kept out until somebody restarts it. What the host has free is not asked: a small server
beside its database often has little, and makes room. This holds where the container has a limit of its own of at least
396 MiB, or 510 MiB with the SFTP server in it. In a smaller one a busy vault might never have that much free, and
nobody could sign in, so there a hash runs as soon as it has its turn.

**A vault needs about 284 MiB to sign people in, and about 398 MiB with the SFTP server in its container**: itself at
rest, one hash, and 16 MiB for what a sign-in takes beside it. In less, signing in may get its web server ended. People
are let in all the same, as nobody could sign in otherwise. With the SFTP server and 384 MiB, 4 of 20 vaults that had
just started lost their web server when 25 people signed in at once and did nothing else; with 352 MiB one was ended at
the first sign-in. Without the SFTP server, a vault limited to 240 MiB could not sign its administrator in, and its web
server was ended 28 times in five minutes. Then the start's line ends `... 336 MiB this vault may use, less than the
about 398 MiB a vault needs to sign people in, counted from its container's limit. A sign-in may get the web server
ended by the system`, and each busy line for a hash says the same, so an operator sees why.

**The administration on demand** (`ADMIN_SURFACE=on_demand`) is a process of its own in the same container. Measured,
it takes about 150 MiB at rest, 64 MiB more while somebody signs in there, and up to 32 MiB more for the first pages an
administrator opens and an export of the log. Opened where that did not fit, it did harm: in 384 MiB without the SFTP
server the vault's web server was ended and the container restarted, and in 512 MiB with it the administration was
ended at its first sign-in. So `admin start` first looks whether 248 MiB are free, for up to ten seconds, and starts
nothing if they are not; `--anyway` starts it all the same. It counts the SFTP server's memory from the vault's start,
also in the first seconds, when that server has not taken it yet. So it needs a container of at least 452 MiB, and of
566 MiB with the SFTP server; in practice about 460 and 570. Where it can be opened and the container has less, the
start's line says so: `...
512 MiB this vault may use, less than the about 566 MiB it needs with the administration on demand open`.

It also takes turns away, since its memory is set aside also while it is closed. With the SFTP server and the
administration on demand a vault of 1 GiB checks six passwords at once, not eight; eight again from 1102 MiB.

**Up to 0.40.0 the SFTP server was not counted**, so with it a vault of 512 MiB let more hashes run at once than fit.
Measured since on two processor cores, no swap, on vaults that had just started, each person trying again until they
were in:

| 512 MiB, with the SFTP server | Restarts | The last one in after | Peak |
|---|---|---|---|
| 1 person | none | 0.1 s | 383 MiB |
| 4 people at once | none | 0.4 s | 383 MiB |
| 25 people at once | none | 3 to 6 s | 384 MiB |

In 448 MiB with the SFTP server the same 25 were in after 3 to 6 seconds, and nothing was restarted, also with files,
logos and long notes sent at the same time (the table under Request bodies). **384 MiB leaves nothing beside a password
check**: as said above, a crowd that signs in may restart it, and so may a file or a logo sent meanwhile. In 4 GiB
it is as fast as before (25 people in 3.2 and 3.0 seconds).

**So give a vault with the SFTP server 512 MiB or more.** 448 MiB carried the work of people, and nothing was
restarted, in two measurements. One was an office of 25 for six hours, 150,633 requests on the web and over SFTP, with
at most 359 MiB in use that cannot be given back. The other was half an hour of heavier work on two processor cores:
about 1,050 requests a minute, with 1,860 sign-ins and 540 over SFTP, 3,190 small files, 270 files of 20 to 90 MB
stored and deleted, 400 long notes and 580 previews. More people or larger files at once may need more. But a command
that is run on the host beside a busy vault (`python dockvault.py accounts` and the others that work in its container)
needs up to 160 MiB of its own for a moment, and looks first whether that is free. With SFTP and 25 people at work, 10
of 10 such commands went through in 640 MiB; in 512 and in 448 MiB, 10 of 10 found too little and did nothing. On a
quiet vault of 512 MiB they go through. And 448 MiB have 64 places for connections where 512 have 137 (Connections,
below), so a crowd that opens the page at once waits longer.

What it does not yet do is count everything at once. An ordinary office stays within the limit: 25 people at work, 25
more open pages and a program that copied files both ways by SFTP held in 512 MiB, and 39 MiB were left at the worst
moment. A very busy hour is more: over a hundred people connected, some of them at work and three in a call, visitors who
download large files from public links the whole time, a program that copies hundreds of files by SFTP, a large upload,
the export of a folder and a sign-in every 15 seconds. For that 512 MiB are too little: the vault can restart in the
middle of it, and is back within about ten seconds. In 640 MiB it passed, with 31 MiB left at the worst moment, and many
of the visitors were told to try again a little later. So where hours like this are usual, give the vault 768 MiB:
there 96 were left.

Every place the vault hashes or checks a password takes a turn (`app/core/hash_slots.py`): sign-ins on the web and
over SFTP, a device's credential, temporary credentials and their passcodes, vault passwords, a file's own password,
link and receiver passwords, recovery codes, new accounts and changed passwords, and the stand-in hashes made at the
start. The web server and the SFTP server of one container share the turns (a lock file each, in the container's
temporary folder, made for the vault's user alone). In the split layout (`COMPOSE_PROFILES=split`) they run in
containers of their own and would each count the same free memory of the host, so the SFTP server takes one turn at
a time unless its container's own limit, at most the host's memory, counts more; in the one-container vault it then
takes only the first of the web server's turns, which the web server takes last.

- A rendered preview (a Markdown, HTML or source file) takes a turn as well: it runs in a process of its own, of about
  36 MiB. In 448 MiB with the SFTP server, an hour of heavy work by 25 people got the web server ended once, by a
  preview beside a sign-in over SFTP. There are never more previews rendered at once than turns, so with one turn
  a sign-in waits for one preview at most before each check, at most 5 seconds and mostly well under one.
- A route that always hashes takes its turn before anything else of the request, before a database connection:
  waiting for one holds no connection, no transaction and no thread, at most 10 seconds. These are a sign-in, a
  device's credential, a temporary credential, the step-up, a change of one's own password or address, the start of a
  verified address change, setting up an authenticator and its recovery codes, a first passkey, a device's grant of a
  vault and a change of a vault's password. Those for signed-in people look at the
  request's token first, so one the vault never signed takes no turn. A change of one's own settings that gives no
  password takes none, and a route that finds it has nothing to hash (a first factor set up after a provider's
  sign-in) gives its turn back at once. A sign-in gives its turn back when its password's check ends: what follows
  is database work. A route that hashes again after it has spent something keeps its turn to its end: the step-up
  after a recovery or authenticator code, a password change after a step-up's receipt, the ten recovery codes after
  an authenticator's code.
- A signed-in person who sets a password for something they make or manage (an administrator who adds an account or
  sets somebody's password, a new vault with a password, a link or an upload link with a PIN or a password) takes the
  turn before anything else too, and waits as long as a sign-in: in a line of their own, at most 15 seconds, from which
  one at a time joins the line of the turns, where it waits at most 10. So thirty accounts added at once put at most one
  of them in front of a sign-in; those that do not get through in their time read "busy" and can be sent again.
- No hash is made while a row or a lock of the database is held (but the first administrator's, at the first start,
  before anybody is served): somebody else may wait for that lock, one who holds the turn this hash waits for among
  them. A password nobody knows (an account that signs in only through a provider, one
  whose password was taken back at a promotion or an unlink) is stored as random bytes in the form of a hash, so
  making it needs no turn; no password matches it, and a check against it costs what every check costs.
- What a sign-in or a step-up spends, it finishes in the thread that spent it: the check of a password, of a
  temporary credential or of a code, and all that follows it (the session, the token, the step-up's receipt, the
  audit row) run in one thread, where a database connection is waited for (see below). So a spent code or credential
  is not followed by a busy answer for want of a turn, or of a connection on the event loop. It can still be when a
  thread waits the pool's whole 30 seconds for a connection, and after a step-up's receipt is spent on another route
  with Redis down and every connection taken.
- Every other check runs in a thread of the hashes' own (8 threads) and waits there at most 10 seconds for a turn.
  At most 8 such checks run or wait there at once, because each holds a database connection: they take theirs from the
  ten the pool keeps for everything but transfers and sign-ins. One more waits in line for a place, first
  come first served, at most 5 seconds and with no thread, and is then answered busy, before anything is checked. The
  check with which a request into a vault begins (a listing, a preview, each chunk of an upload) gives its connection
  back before it waits in line. The others keep theirs, so at most 2 of them wait there and one more is busy at once;
  and 2 of the 8 places are only for them, so that people uploading into vaults with a password do not fill the line
  in front of, say, a stranger who gives an upload link's password.
  The web page sends an upload's requests and a vault's reads again after a busy answer, when it asks to, four times
  at most. A request that holds its turn already has threads of its own (8) and is not
  counted among them. These are opening a vault with its password or a temporary credential's passcode, a file's own
  password, checking a link's or receiver's password, a reset link, signing up, accepting an invitation and the second
  step of a sign-in. No password hash runs on the event loop, so other requests are answered meanwhile.
- With no turn within the wait, no place for a sign-in or no thread, the answer is `503` with `Retry-After: 5`, in the sign-in's words on a sign-in
  ("Signing in is busy right now. Try again in a moment.", which the sign-in page shows) and in the vault's
  elsewhere ("The vault is busy with this right now. Try again in a moment."). That answer also comes through a
  route that turns any error into a `500`: a `500` made of a wait that ran out is answered busy.
- A password check that got no turn is busy, never a wrong password: nothing was checked, and nothing is counted
  against the account. An SFTP sign-in that got none is refused, as SFTP has no busy answer, and the log says why;
  the vault does not count it, but an SFTP client may count it as a wrong password. SFTP takes its turn before its
  own rate limit and lockout checks, so an attempt they refuse has also waited for a turn.
- A sign-in takes its hash turn before its account's turn (a lock in the database that one sign-in of an account
  holds at a time, waited for up to 20 seconds): taking the account's first would need a database connection before
  the hash turn, and a sign-in waiting for its hash turn holds none. So sign-ins at one account at the same moment
  each hold a hash turn while they wait for the account's, and other sign-ins wait meanwhile; the limit on sign-ins
  from one address bounds how long one address can keep that up.
- **Turns are given in the order they were asked for.** Those that wait in one server, requests and threads, stand in
  one line, so a stream of vault passwords never keeps a sign-in behind those that came after it. Between the servers
  of one container there is no such line: one that has taken the same turn four times running, others of its own
  waiting, leaves it free for 25 ms, whether or not another server wants it, and another server that waits looks every 20 ms. The times in the table below are
  those of that run, not a promise. A turn carries one hash at a time as the vault uses it; threads that copied one
  request's context at once would share it, and nothing in the vault does that.

Measured on a vault that runs no SFTP server, limited to 336 MiB (the database 128 MiB, Redis 24 MiB, no swap), with
people signing in through the API at the same moment (each trying
again after a busy answer's `Retry-After`, or two seconds after a refused connection, for up to four minutes), then
loading six of a dashboard's requests. These are API clients, not browsers: a browser also loads the web app's files.

| At once | Signed in | All in within | Peak |
|---|---|---|---|
| 4 | all | 0.6 s | 265 MiB |
| 8 | all | 1.1 s | 268 MiB |
| 25 | all | 3.4 s | 270 MiB |

This vault ran no SFTP server and rested at 199-202 MiB; nothing was ended, the container never met its limit and never
restarted, and no sign-in or request was answered busy. One at a time, a sign-in took about 0.14 s on that host; on a
slower one a burst waits longer, and a sign-in that waited 10 seconds is answered busy: the sign-in page says so, and
the person tries again.

The same vault in 512 MiB, where four hashes then ran at once, had 4, 8 and 25 people in within 0.7, 1.5 and 3.9 seconds.
It was no faster than one at a time: one hash already uses several of the processor's cores.

**A request on the event loop never waits for a database connection.** A connection goes back to the pool when the
request holding it ends, on the event loop, and waiting there would keep those requests from ending. So one that finds
no connection free is answered `503` with `Retry-After` at once (`LoopSafeQueuePool` in `app/core/database.py`), and a
thread still waits up to the pool's timeout. An answer goes out without one: the connection is back before its first
byte (`give_back` in `app/core/request_end.py`; an answer that is made while it is sent sees to its own). The log says
so in one line every 10 seconds for each cause, with how many more were answered busy since the last.

"On the event loop" is the web server's own, recorded as it begins to serve: a loop a thread runs for itself, and
every thread, waits for a connection as before. Being busy at once has a cost: an asynchronous route that commits
and then asks for a connection again can find none free and answer busy, with what it committed kept (as when a
statement's wait for a lock runs out). A sign-in, its second step and a step-up, whose checks commit what they
spend, therefore finish in the thread that checked (see above), where a connection is waited for.

**A connection that carried a long value is not kept.** PostgreSQL's client library keeps the room for the longest
statement a connection sent and the longest row it read for as long as the connection is open, and the pool keeps ten
open. Long notes left the web server larger until its next start, which on a small server is the memory of a password
check. Now a connection that carried a value over 256 KiB, to the database or from it, is closed as it is given back, and the next request opens a new
one. With 24 notes of 5.7 MB stored and 25 people signing in, ten times one after the other, the vault stood at 310 MiB
before and at 314 after. What can be so long: a note and a link to one, a picture for a mail (up to 5 MiB), and an
archived part of the audit log. A mail template of its full million characters is noted as it is saved and not as it is
read: ten of those leave about 20 MiB.

Threads still wait for connections, bounded by the pool's timeout. Synchronous routes run on the event loop's shared
threads (40), and one may wait there up to the pool's 30 seconds for a connection held by an asynchronous request
that is itself waiting for one of those threads; that wait ends at the pool's timeout, with the busy answer, and frees
its thread (`tests/test_pool_never_waits_on_the_loop.py` pins the thread's wait at the pool's timeout). A password
hash never waits behind them: its threads are its own (8), and there it waits only for a turn, at most 10 seconds,
with its request's connection held meanwhile.

**A long list of files or shares is made in parts, off the event loop.** The files of a folder and the shares somebody
gave or was given are read, their names opened and the answer written row by row, some 0.1 to 0.2 ms each. A list of
more than 100 rows, or of more than 256 KB of names, is made in parts of at most 500 rows (`app/core/long_lists.py`),
each in a thread, on a database session of its own and under a place in the memory that long notes and large files
share, and the event loop answers the others meanwhile. In every part what let the request in is asked again. The rows
of a part are read by their ids alone. Only the text is kept until the last part is there: the answer is the same as
before, with the same ETag, which is known only then.

The list is that of one moment, though its parts are read one after the other. The last step looks at all its rows once
more in one transaction (`REPEATABLE READ`), and reads there what was added, changed, moved or replaced since its
part was made, by the version PostgreSQL keeps of each row. So a file that a backup program replaces meanwhile is in the
list, and no database connection is held in a wait. What stands beside a row, as the name of who changed a file, is of
the moment its part was read.

One part is made at a time, and of one account one alone stands in the line for it. A part is mostly work, and the
server's threads share one processor, so several at once would bring no more lists and keep everybody's short questions
waiting. The next ones stand ready with their place in memory: with the part that is made two in a vault that may use
512 MiB, four from 1 GiB on, and none beside it in a smaller vault. One of them is begun when the event loop has come
round once since the last part was made, so whatever waited for it has had its turn, or after three seconds. One that
stands ready holds no database connection, and is told "busy" where the part that is made takes longer than 20 seconds
more. How long a list is is asked first, in a line of its own for two such questions at once (one in a vault that may
use less than 512 MiB), so that nobody waits for lists that are made only to have theirs counted.

What is made and not yet taken is counted as for the lists of notes: of the answers above 4 MB one at a time is made
and sent, beside smaller ones up to 16 MB together. Who waits 20 seconds for that room, for the turn to have a part
made or for a place in memory is told "busy" (503 with Retry-After, reason `busy`). Meanwhile no database connection is
held and no list of rows, and the page asks again and keeps what it shows. One such list takes longer than if it were
made at once, up to twice as long: every part asks again what let the request in, and the others are answered in
between.

The list of the vaults somebody reaches is made the same way where it is long, by the number of the vaults and the bytes
of their names and descriptions, the sealed ones too. Its vaults come in the same order each time, the oldest first, so
that an unchanged list is recognised by its ETag. A right that is given or taken away while the list is made counts for
all of it.

The folder a public link is of is such a list too, for whoever has the link, without an account
(`POST /public-links/{token}/redeem`). It is counted for the link and the address together: many can sit behind one
address, and one of them does not keep a link's other visitors out. The visitors of all links together have half of
the 16 MB, one answer above 4 MB at a time (beside one of somebody signed in where the memory allows both) and the
place of one account in the lines, so whoever is signed in waits for one of them at most. Their longest list is half as
long as that of somebody signed in; a longer one is answered 413 with the reason `too_long`. The use of the link is
spent once the whole list is there, before its first byte: an answer "busy" or "too long" and a visitor who leaves
meanwhile cost the link nothing. A download needs no list, and the link's page asks for it without one
(`"listing": false`).

The text of a note link is counted there as well, for whoever has the link (`POST /note-links/{token}/redeem`,
`app/core/opened_note.py`): up to 8 KB, as it is stored, it is answered where it is asked for, and a longer one is made
in a thread under a place in memory and counted, as what it takes in the answer, until its reader has it. The view is
spent once the text is there, so an answer "busy" costs the link nothing, and the link's page asks again by itself. In
the line for that room at most 32 visitors of all links wait. One more goes at once where it fits; else the last of the
link and address that has the most is told "busy", and no other. A text so long that this vault never has the memory for
it is answered 413 with the reason `too_long`.

The page does not ask for the open folder again while its last question waits, and after an answer that took long it
leaves the same folder alone for ten times as long.

**The other lists that one person can make long are made in one go, off the event loop**
(`app/core/made_aside.py`): public links, upload links, temporary credentials, conversations and one with many people,
the people of a vault, SSH keys, who has claimed a share, and contacts. A short one is answered as before. A longer one
is made in one step in a thread, on a database session of its own, which asks again what let the request in and reads
the list in one transaction. Its rows are read some at a time and written as they come, so it takes the memory of its
text and of a few rows; the people of a vault and of a chat are read at once, as plain rows, under a place in memory
of that size. These lists take the same turns as the parts of the lists above, their text is counted with theirs (a
person named in a list of chats as 256 bytes, any other row as 1 KB and its long texts), and one that waits too long for
its turn or for room is told "busy" in the same words, and the page asks again. A list made in one go keeps its turn,
and one database connection, until it is made, so another long list waits that long.

**When the system ends a server for lack of memory,** the one-container vault's log says so:
`app.api.api_server was stopped by the system (signal 9), most likely for lack of memory: this container may use 336
MiB; stopping the container`. Where the host has less memory than the container's limit, the line says both, for
example `this container may use 4096 MiB; the host has 512 MiB`: the host's memory ran out, not the limit. Docker's
out-of-memory flag stays false then (the web server is not the container's first process), so this line is the
trace; Docker starts the container again (`restart: unless-stopped`) and its restart count shows how often.

## The page itself

The web app is about 5.7 MB of pages, scripts and styles, and nearly all of it is loaded with the sign-in page. The
image holds a gzip copy of each such file, made when the image is built, and a browser that takes gzip is sent the copy:
114 files, about 5.7 MB plain and 1.5 MB as copies. The copies make the image 1.5 MB larger to download.

A first visit over a line of 1 Mbit/s with 200 ms there and back, two rounds in each browser, measured when the files
were 5.5 MB:

| | Bytes received | Page complete |
|---|---|---|
| Plain | 5.5 MB | 44 to 45 s |
| Compressed | 1.5 to 1.6 MB | 13 s |

Signing in after that took about 2 s and 0.1 MB either way.

On a reload the browser asks for each of the scripts and styles it has kept, and is told that it is still the same.
On that line this takes 4 s and 0.13 MB, most of it the page itself and the headers. Before, everything was loaded again
at every visit.

- **Nothing is compressed while a request waits.** A copy is sent as a file is, so it costs the processor and the memory
  no more than the plain file does, and there is less of it to send.
- **The start takes the hash of every file and compares every copy with its file**, which takes about 0.1 s. A copy that
  does not hold exactly what its file holds is not used, and the log names it. A file that changed since the start is
  sent plain, with a new hash.
- **A vault run from its source has no copies** and sends the plain files.
- **Answers that hold anybody's data are never compressed**, whatever their size.

## Waiting for a lock

Two requests that change the same thing take turns: the second waits for the database lock the first holds, for up to
5 seconds, and is answered `503` ("The vault is busy with this right now") when that runs out. A request that had
already done something a second try would do again is answered `500` instead: a vault's password that is changed
already, an upload with a file stored already, an upload whose parts are gone, a share whose download is spent. A
wait longer than 10 ms pauses only the request that waits; the web server answers everybody else meanwhile
(`app/core/lock_wait.py`). Each request that waits holds a database connection, so at most a third of the web
server's connections wait so at once (12 of the 38 at the default `MAX_CONCURRENT_TRANSFERS`), and fewer when
transfers and sign-ins hold most of them: five are left for the others. One more is given up after 50 ms and
answered `503`: "try again". A request that has saved something is never given up, however many wait, because it
would end half done.

`PAUSE_ON_LOCK_WAIT=false` in `.env`, and a new start of the web container, turns the pause off. Try it only to find out
whether the pause is behind a problem you see, and report it if it is. Turn the pause on again afterwards.

## Request bodies

The web framework reads a JSON body whole and parses it on the event loop, and reads a multipart
form whole, before any of the route's own code runs, so before it knows who is calling. Every body
is therefore bounded as it arrives, whether or not it declared a length, and a body past its limit
is answered `413` without the rest being read (`app/core/body_limit.py`):

| Routes | Limit |
|---|---|
| Sign-in, second factor, signup, invitation and reset acceptance, forgot-password, the public note, file and upload link endpoints, device sync | 64 KiB |
| Every other route, unless listed below | 1 MiB, signed in only |
| A resumable chunk, signed in or through an upload link | 64 MiB (the chunk size cap) |
| A file sent to an upload link from a terminal (`POST /u/{token}`) | 1 GiB, plus 64 KiB for the form; written to disk in pieces as it arrives, after the link is checked |
| A person's own photo (`PUT /account/photo`) | 256 KiB, signed in only |
| A note, an email template | 8 MiB, signed in only |
| Sealing zero-knowledge names | 4 MiB, signed in only |
| A logo or favicon; an email image | 3 MiB; 6 MiB, signed in only |
| A multipart file upload | the single-request upload cap (`MAX_SINGLE_REQUEST_UPLOAD_MB`, 64 MiB by default), or the largest file the deployment accepts when that is smaller (`MAX_FILE_SIZE_MB`, lowered by the administrators' maximum file size), plus 1 MiB for the form, signed in only |

"Signed in only" means the larger limit needs a session that is signed in right now: the token is
signed and unexpired, and the session, the account and any temporary credential behind it pass the
checks the route's own authentication makes (`app/core/live_session.py`). Anyone else meets the
64 KiB limit on every route but the two an upload link opens (a chunk, and a file from a terminal,
each read only once the link is checked): a caller with no token is held to it, and a token whose session has ended
(signed out or revoked, a deactivated account or one an administrator locked, a temporary credential
switched off, finished or past its time) is answered `401` before any of its body is read. A body
that declares no more than 64 KiB goes in without the check. Measured: a 20 MB chunked
body to `/auth/login` is refused in 0.2 s and the API's memory rises by under 2 MiB; 48 MiB of chunked
multipart with a token for a session that does not exist is answered
`401` with nothing read; 1 MiB of JSON to `/groups` with no token is refused at 64 KiB.

The check costs one lookup per session every 5 seconds, and only for a body over 64 KiB: measured in
the container, about 5 ms when the database is asked (a Redis read and two small queries, off the
event loop) and about 50 µs when the answer is kept.

**A body has a minute to come.** One of up to 64 KiB, which anyone may send, is read into memory without a question. One
that is not whole after 60 seconds is answered `408`. All that are on their way together hold at most 16 MiB: when there
is more, the oldest is ended first. Requests to the health check count toward the request limits, except a `GET` or
`HEAD`. A longer body waits its turn for memory, as follows.

A signed-in multipart upload is still received whole before the handler runs. Its parts are spooled
to `/tmp`, which the shipped compose files mount as a tmpfs, so until the handler has read them they
are held in memory, before the route has checked that the caller may upload to that vault at all.
So its body is held to a cap of its own, `MAX_SINGLE_REQUEST_UPLOAD_MB` (64 MiB by default), or to
the largest file the deployment accepts right now when that is smaller (the file-size ceiling,
lowered by the administrators' setting, read once every 5 seconds and again as soon as the setting
is saved), plus 1 MiB for the form. The file-size ceiling alone is no bound on memory: it is 10 GB by
default, more than the whole container is given. A batch larger than the cap, and any large file, goes through the
resumable path, whose chunks are checked before they are read. The web app (also the copy inside
the desktop app) and the upload-link page always use that path,
whatever the file's size, so no shipped client sends a multipart file upload at all; the cap only
meets a script that sends one, which is answered `413` with a pointer to the resumable uploader. The
default matches the resumable chunk cap, so no single request to a vault carries more than a chunk may.
A file sent to an upload link from a terminal is the exception: one request of up to 1 GiB, which is
never held in memory or in `/tmp` whole but written to the upload's own place on disk as it arrives.
Raise the cap only for a script of your own that needs it; `0` turns it off, leaving the file-size
ceiling alone.

**What such requests hold together is bounded too** (`app/core/forms_in_memory.py`). They were bounded one by one
only, and several at once could need more than a small vault has. Now each takes a place before its body is read:

- Files over 8 MiB take together at most what the vault has beyond itself at rest, 28 MiB that it grows by as it
  works, and its password hashes (Signing in, above), and one gets its place only while that much memory, and 80 MiB
  more (one hash, and 16 MiB for everything else), is free at that moment. So in 512 MiB with the SFTP server one 60
  MB file is received at a time, in 1 GiB two, in 4 GiB about forty.
- What a request takes beside its body is counted as it was measured, by its size and kind: for a file 2 MiB and two
  and a half times its body, at most 16 MiB; for an email image, which goes into the database in one piece, 2 MiB and
  ten times its body; for a long text, which is parsed whole, 4 MiB and five times.
- **A large one always leaves those 80 MiB**, also when it is alone: it takes seconds or minutes to come, and somebody
  may sign in meanwhile.
- **Small ones go in beside large ones.** A body of up to 8 MiB stands in a line of its own, and one that takes at
  most 8 MiB in all (a logo) needs no more than its own room. In 384 MiB with the SFTP server a logo of 100 KB was
  stored in 0.1 seconds, and beside a file on its way in at most 0.7. In a vault that small a larger one, up to 8 MiB,
  goes in after a second in which nobody signs in, since a password check and such a file do not both fit there. Once
  a larger one has waited five seconds, an account whose last turn was after that of the one that waits holds its next
  smaller ones back, until that one is in or their own wait ends, so that a stream of them does not keep it out.
- One that does not fit yet waits, its body unread, at most 20 seconds. The next is the one whose account holds no
  place, or held one the longest ago, so nobody keeps the others out by sending file after file. After the wait it is
  answered `503` with `Retry-After: 5`: "The server has no room for another file sent this way right now. Nothing was
  stored. Try again in a few seconds." At most 64 wait in a line, 16 of one account; one more is answered so at once.
  But somebody who comes to a full line takes the last place of the account that has the most in it, and that one is
  answered so: a few accounts cannot keep the others out. A script that sends more than 16 at once has to send some of
  them again: of 200 files of 10 MiB sent at once by one account to a vault of 4 GiB, 123 were stored.
- One that would not fit with everything here given back stands behind the others. At the end of its wait it is
  answered `413` with the size that would fit, or `503` while a password is being checked, or if it would have fitted
  a moment before.
- One that can never fit is refused at once with `413`, the limit and the reason: "This server's memory has room for
  no more in one request." The size counts the whole request, its form included. That limit is below the cap on a small
  server alone:

  | The vault's container | Largest file in one request, at most |
  |---|---|
  | 384 MiB, with the SFTP server | 8 MiB |
  | 448 MiB, with the SFTP server | 22 MiB |
  | 336 MiB, without it | 24 MiB |

  It is never below 8 MiB. A vault that has worked for a while, or that has other work just then, may name a smaller
  one: with the SFTP server and the administration open, one of 600 MiB named 39 to 44 MiB. Larger files go in parts,
  with the resumable uploader (`POST /vaults/{vault_id}/uploads`), as the web page and the desktop app send every file;
  over SFTP; or through an upload link. None of these has this limit.
- **Long texts take a place too**: a note, an email template or any other body over 64 KiB that is read whole. They wait
  their turn, 16 of one account at most.
- A file that declares no length counts as the largest it may be. Where that does not fit it gets the room there is at
  the end of its wait, unless a file over 8 MiB is on its way then, and is cut there: with `413`, or with `503` if
  others were there, since it may get more another time. A text without a length takes its place once more than 64 KiB
  of it came.
- **A body of which nothing came for 60 seconds is answered `408` and makes room, whoever waits, also nobody.** Its
  sender may be gone without a word (a laptop put to sleep, a line cut), and would keep its own account out.
- While somebody else waits, a body that comes slower than 64 KiB a second over its last ten seconds, once it has had
  30 seconds, is answered `408` and makes room. Somebody who had a turn after the slow one's last does not end it: two
  people on slow lines who try again at once would end each other in turn, and neither would store anything. While
  anybody waits, no body takes longer than its length needs at that speed, and 30 seconds. With nobody waiting it may
  take its time. Only the seconds in which the server waits for the sender count, not those in which it is busy
  itself. The figure is low on purpose: a home line often sends 1 Mbit/s, about 120 KiB a second, and such a person
  must not lose their upload because somebody else came. The price: where there is room for one such file at a time, a
  slow sender can hold that room for up to 17 minutes, and others who send whole files are told meanwhile that the
  server is busy. The web page, resumable uploads and upload links are not affected. Give the vault more memory if you
  see this often.
- Files that come over SFTP with streaming turned off (`SFTP_STREAMING_UPLOAD=false`, not the default) are not counted
  here: they take up to `SFTP_STAGING_TMPFS_MB` of the same memory.

Where the memory cannot be read nothing is held back, and where `/tmp` is not in memory no file is; email images and
long texts are. The files are never written to the server's disk to save memory: they come unencrypted.

Measured with the SFTP server on two cores, on a computer that was busy with other work too: how long until the last
was in or stored, and the most memory the vault took, each the highest of three runs. The files were of 60 MB in 512
MiB, and of 20 MB in 448 MiB, where 60 MB are too large for one request. Nothing was restarted, and nobody was turned
away for good:

| At the same moment | In 448 MiB | In 512 MiB |
|---|---|---|
| 25 people sign in | 5.0 s, 387 MiB | 3.1 s, 388 MiB |
| 25 people sign in while logos are sent | 4.3 s, 392 MiB | 6.1 s, 385 MiB |
| 24 notes of 5.7 MB | 11 s, 358 MiB | 10 s, 390 MiB |
| 4 files | 3.2 s, 357 MiB | 4.2 s, 399 MiB |
| 12 files | 7.0 s, 364 MiB | 16 s, 401 MiB |
| 4 files, and 25 people sign in | files 4.4 s, people 3.9 s, 421 MiB | files 6.3 s, people 3.1 s, 462 MiB |

While that computer was busier, the same took up to twice as long, and the most was 470 MiB in 512. In 4 GiB four and
twelve files of 60 MB took as long as before.

**Long lists of notes go out in parts.** A person's notes, the notes sent to them and their note links are answered
whole, but a list with more than 256 KiB of text, or more than 1,000 rows, is read, decrypted and sent 512 KiB at a
time, the next part when the client has taken the last. One part is made at a time, and takes a place as above for that
moment only, however slowly its client reads. What waits for the clients is counted apart, as long as it is in the
answer: 16 MiB together, 4 MiB and three lists for one account; one larger answer counts as 4 MiB, one such at a time.
A list that waits 20 seconds for its room or its turn is answered `503` with the reason `busy`. A client that takes
nothing for a minute loses the connection, and a slow one that goes on taking does not. Only if somebody else waits for
room do those give way that have taken less than 64 KiB a second for half a minute, or so little of an answer above 4
MiB that it would not be through in a minute: the slowest first, and no more of them than it takes.

The other two forms the framework writes to `/tmp`, a brand's logo and an email image, take places among the small
ones. A file sent to an upload link with `curl` does not go through `/tmp`: it is read as it arrives and stored in
pieces. Four files of 300 MB at once through one link took the same vault to 355 MiB.

## Connections

Before a request can be judged its connection has to be held, and anyone who reaches the port can open one. So the
server has a number of places for connections, by the memory its container may use (`app/core/request_guard.py`):

| Memory limit | Places | One address, at most | While little memory is free: all, one address |
|---|---|---|---|
| 448 MiB | 64 | 48 | 64, 24 |
| 512 MiB | 137 | 103 | 137, 24 |
| 600 MiB | 278 | 209 | 176, 24 |
| 768 MiB | 547 | 411 | 137, 24 |
| 1 GiB | 956 | 717 | 240, 24 |
| 4 GiB | 4,096 | 3,072 | 4,096, 24 |

- **A browser that opens the page uses six,** for as long as it loads and up to about two minutes longer, unless
  somebody waits. An open page's live connection counts for a quarter of a place.
- **Who finds no place waits for one,** up to 1,024 connections and for a minute at most; that costs about 7 KiB each.
  So when many people open the page at once, all of them get it, later. Room is made by ending connections that sent
  nothing, that stopped half way, or that have nothing more to do.
- **A connection keeps its place until its last answer was taken,** or nothing of it for a minute, also when the server
  has closed it: until then the system holds that answer. Where a connection is ended for another, it is dropped at once.
- **Little memory is free** when the password checks that may still begin (each takes 64 MiB, and more of them may run
  at once in a larger container) might not fit. That is why the last column is not in step with the others. Somewhat
  before that the system is told to hold no more than 128 KiB each way for a connection, where it may hold 4 MiB
  otherwise; a transfer over a long line is slower while that lasts, and an upload that begins while others wait for a
  place takes a second or two longer to come to its speed.
- **New connections are taken two at a time.** The library under the web server takes one each time its work comes
  round, and while the server has much to do a round takes tenths of a second. What came on a connection of its own, as
  a sign-in or the container's question whether the vault is up, then waited behind every other new connection, several
  seconds at times. So the server listens twice on the same port. More would gain nothing measurable, and make those
  wait who are connected already. How many may be open at once is unchanged.
- **The container's own question whether the vault is up** always finds a place, so a vault that is full is not reported
  as unhealthy. Only a proxy that shares the container's network and keeps four connections open takes those places: then
  the question waits like any other.
- **More memory is the way to more people at once.** Neither the places nor the wait has a setting.
- **How many can open the page in a minute is the processor's to say.** One process answers all of a vault's web
  requests, and the page with its files costs it 0.35 to 0.4 seconds of work for somebody whose browser has none of
  them yet. So about 150 people a minute can open it before they begin to wait, on a server like the one measured. Of
  200 within a minute all got it, half of them after 14 to 21 seconds. A faster processor raises that, memory does not.

- **From one address 150 people a minute can open it at once complete.** The page is a file, and like its scripts and
  styles it is not counted. What it asks as it opens, before a sign-in, is counted by address in
  `RATE_LIMIT_API_POLL` (600 requests, four for each opening: the vault's name and colours, what serves it, what it
  offers and how one signs in here), apart from the hundred a minute of all other requests without a sign-in. For
  whoever comes after them the page opens too, and asks again when the minute is over, spread over 20 seconds.
  Measured with 512 MB: 600 openings of the page in a minute take 3 seconds of one processor, 600 loads of its largest
  script 5, and 600 answers to one of the four questions 1.4 to 2.6. Asked for as fast as eight connections can, the
  page costs 3.2 ms of processor time each time and the script 6.7, and somebody signed in opened a vault in 85 to
  112 ms instead of 51. The vault used 312 MB at most. A page leaves a line in the vault's log, which is cut to size,
  as every request does, and nothing in the database or in Redis: 100,000 of them, with as many different links,
  changed neither.

A request's head has bounds too: 32 KiB and 128 lines for its first line and headers together, over which the answer is
`431`. It must be whole within 30 seconds, and a TLS handshake within 60, or within 10 while somebody waits for a place
and nobody idle is left to give theirs. An answer whose reader takes nothing for 30 seconds, or less than 1 KiB a
second, gives its place up when somebody waits for one, and not before; from an address that holds half of all places
it is 5 seconds, and 2 while little memory is free. So does an upload of which nothing comes for 10 seconds, or less
than 1 KiB a second: in the web page "Resume" goes on from the part that was cut. An answer waits in the server's
memory in pieces of 256 KiB, whatever the size of the file. An upload is encrypted and written 64 KiB at a time, however
fast or slowly it comes, and what it holds meanwhile is part of what its place counts.
While more than half of all places are taken, or little memory is free, the system holds no more than 128 KiB for a
connection each way: one upload or download over a long line is slower then.

The log says when somebody has waited for a second or was turned away, and then once a minute how many had to wait, for
how long, and whose connections were ended for them. That all places are taken by itself is no trouble and is not
said: idle connections give way at once.

**Behind a reverse proxy, name it in `TRUSTED_PROXIES`.** Every connection comes from the proxy's address, and without
that setting it is one address like any other: all people together get what one may have. With it the proxy's connections
are not counted by address, and the limit for each person is the proxy's to set
([the hardening checklist](guides/hardening.md#the-checklist)).

## WebSocket messages

The page's live socket (`/ws/monitor`) is opened by anyone and learns who is calling from its first
message, so its messages are bounded too (`app/core/websocket_guard.py`):

- the server takes a message of at most 16 KiB and offers no per-message compression;
- the application closes the socket with 1009 on any message over 4 KiB, before parsing it (the page
  sends one message, its sign-in, well under 1 KiB);
- one address may open `RATE_LIMIT_WS_CONNECT` sockets (120 by default) per
  `RATE_LIMIT_WS_CONNECT_WINDOW` seconds (60), an IPv6 address counted as its /64; the HTTP rate
  limiter never sees a socket. A refused connect is closed before it opens, and the page polls until
  it reconnects;
- one account holds at most ten live sockets per server process (each of its temporary credentials
  has ten of its own, and all of its temporary credentials together at most twenty;
  `app/core/monitor_feed.py`). A socket past its number is told why and closed with code 4429, and
  the page tries again after a minute. A page that opens a new line because the old one gives no
  answer names the old one in its first message (at most eight, each a random name the page gave it):
  the server closes that one first and the new one takes its place in the ten, so a slow network
  does not use up an account's ten with lines that nobody hears any more;
- a socket that sends no first message is closed after 15 seconds, and a page in front of somebody
  asks once every 30 seconds whether its line still stands: one short message and one short answer;
- all the live sockets of a server process share one Redis subscription, on one connection of its own
  (the server's Redis commands never share it), read by one task on the event loop with no thread
  (`app/core/live_feed.py`, `database.live_feed_redis`). Each socket is sent its own frames from a
  queue of 256: a client that falls that far behind is closed with code 1013 and comes back, rather
  than slowing the others or growing without bound. When Redis goes away the sockets stay open and
  receive nothing until the subscription is made again (after half a second, doubling to ten); a
  socket that would receive frames and opens meanwhile is refused, as before. Once the subscription
  stands again, each socket that stayed open is sent one catch-up frame, which carries nothing: the
  page fetches again what lost frames would have refreshed (the bell, an open Notes list or Users
  page, the notice banners, and the Activity page reads on from its newest row), once, at a random
  moment within ten seconds, so the tabs of one server do not ask together. The sockets are not
  closed for it, so they do not all make their handshakes again at once; a socket opened after the
  subscription stands is sent none. A temporary credential's socket receives no
  frame, the catch-up included, so it waits for no subscription;
- every five seconds one check asks after the session of every open socket of the process: one
  statement for all their sessions, temporary credentials and accounts, and one MGET for the
  denylist, in a thread of its own, never the event loop's default pool. A signed-out, revoked or
  suspended session closes its socket within five seconds and the time of one check. The Activity
  right of a socket that has it is asked again at the same check, once for each account, after
  those closes; a right that cannot be asked is no right, for that account only. The check also
  closes a socket whose token has ended by the wall clock (the timer set as it opened runs on the
  event loop's clock, which does not count a host's sleep). The administration's monitoring
  metrics report the open sockets, how many of them receive frames and what the subscription is
  doing (`liveSockets`, `liveSocketsReceiving`, `liveFeed`) for the process that answers them only:
  with the administration served on demand, that is the administration's own process, not the web
  server's;
- the page waits before it tries again after any other close: one to two seconds first, twice as
  long each time after, at most a minute, at a random point of each range, and from the shortest
  again once a socket stayed open half a minute. A tab tries at most six times in a minute.

Measured on the shared subscription, offline, one process, sessions in SQLite: 500 signed-in
sockets open and each receives its own frames over one Redis connection, with one statement per
check.

Measured: a 15 MiB first message is closed with 1009 in 0.1 s on its header, the API's
memory rises by 0.4 MiB and `/health` keeps answering within 0.07 s.

## Calls

What calls cost the server, measured with `scripts/measure_call_budget.py` before 0.40.0's release, on its calls and
group calls: real calls between browsers (Chromium with a fake camera and microphone, a browser context for each
person, two people to a browser, the page's own buttons), against a stack from `deploy/docker-compose.secure.yml` and
`deploy/docker-compose.call-relay.yml` (web and SFTP in one container). Memory is read as above, from each container's
cgroup with page cache left out, as a rise from the same run's resting reading, the run's people signed in with their
pages open; a MB here is a MiB, as in the limits. Before each set of runs, a known allocation inside the vault's and
the relay's containers read back at 92 to 109% (the relay's 3 MB allocation twice read a fifth too high and read right
when measured again), and two seconds of work in the vault at 102 to 106%; a set whose control missed was not used.
Every figure comes from two runs; where they differ, both are given.

**What a call is to the server.** Sound and picture go from browser to browser, encrypted by the browsers. The vault
rings, passes each side's setup messages and keeps the call's state, and each page tells it every 15 seconds that it is
still there. The relay forwards packets only for browsers that cannot reach each other, and for every call while "Hide
network addresses in calls" is on. While a relay is set up, every call holds some of its ports, relayed or not.

### What a call costs the server

At rest, with the people of a run signed in, the four containers take 274 to 334 MB: the vault 207 to 253, the
database 52 to 69, Redis 7 to 8, the relay 8 to 11. The vault rises by 11 MB in a quiet minute and falls back.

**The vault keeps nothing measurable for a call.** Its highest rise during every run below, calls connecting
included, was at most 11.9 MB, the size of its quiet minute; while the calls were held it sat at its resting level or
below. So the vault's column is left out of the table. The database rises by a few MB while calls connect (most when
six people join one call) and gives it back.

| Calls at once | Database, highest rise | Relay, highest rise | Relay ports | Through the relay, each way |
|---|---|---|---|---|
| 5 two-person, sound, direct | +2.8 / +5.3 MB | +2.4 / +2.5 MB | 2 a call | none |
| 10 two-person, sound, direct (within 512 MiB) | +3.0 / +5.4 MB | +1.5 / +3.4 MB | 2.4 / 2.8 a call | none |
| 10 two-person, camera, direct (within 512 MiB) | +5.4 / +6.1 MB | +1.3 / +3.2 MB | 2.4 / 2.6 a call | none |
| 25 two-person, sound, direct | +2.9 / +5.5 MB | +2.7 / +5.1 MB | 2.7 / 3.0 a call | none |
| 10 two-person, sound, relayed | +3.4 / +6.9 MB | +2.0 / +2.2 MB | 4 a call | 1.26 Mbit/s, 126 kbit/s a call |
| 25 two-person, sound, relayed | +3.7 / +4.3 MB | +4.2 / +4.6 MB | 4 a call | not a figure (below) |
| 10 two-person, camera, relayed | +4.6 / +5.9 MB | +2.3 MB | 4 a call | not a figure (below) |
| 2 two-person, camera, relayed, random pixels | +3.2 / +4.5 MB | +2.5 / +3.6 MB | 4 a call | 3.13 / 3.14 Mbit/s a call |
| A call of 3, sound, relayed | +3.2 / +3.5 MB | +1.6 / +2.1 MB | 12 | 377 / 378 kbit/s |
| A call of 3, camera, relayed, random pixels | +2.5 / +7.5 MB | +1.9 / +2.5 MB | 12 | 1.99 Mbit/s |
| A call of 6, sound, direct | +11.1 / +13.3 MB | +3.4 / +3.6 MB | 60 | none |
| A call of 6, camera, direct | +11.7 / +17.8 MB | +3.4 MB | 60 | none |
| A call of 6, sound, relayed | +12.2 / +15.3 MB | +3.6 / +3.8 MB | 60 | 1.89 Mbit/s |
| A call of 6, camera, relayed | +5.3 / +14.4 MB | +3.6 MB | 60 | 5.90 / 5.93 Mbit/s |

"Through the relay" is what it received from the browsers, and sent on, a second: the browsers' own count of what
they sent through it, which coturn's counters matched within 0.1 to 6%. Two rows ran while the test server was too busy
for their bandwidth to be a figure; their memory and ports are. Ten relayed camera calls ran at a load of 59 to 71, and
their picture went from 1280 by 720 down to 240 by 135 and to a few frames a second. The 25 relayed calls with sound
needed fifty browsers, which loaded the test server's eight cores to 195 to 236, and the sound they sent fell from 24 to
18 kbit/s. Twenty-five calls with cameras were not run, for that reason.

Calls placed and ended over and over (five pairs, 60 calls a minute for two minutes, each caller at the vault's limit
of 12 calls a minute) raised the vault by 11.2 MB at most, the size of its quiet minute, and took 14 to 20% of one
core; 5 or 6 of each run's 125 calls did not ring within 45 seconds (the cause was not traced).

**Processor.** Ringing and connecting is a burst of one to seven seconds: the vault at 18 to 64% of one core and the
database at 4 to 15% while two-person calls connect, 41 to 81% and 13 to 27% while six people join one call. Held calls
cost the vault about 0.3% of one core each, direct or relayed. The relay takes 1 to 3% of one core for each Mbit/s of
camera calls it carries (the most for a group call's smaller streams, which make more packets per Mbit/s) and about
6% for each Mbit/s of sound: 8% for ten relayed calls with sound.

**Relay ports.** A relayed two-person call holds 4 of the relay's ports, a direct one 2 or 3, a call of n people
n x (n - 1) x 2 relayed or not (12 for three, 60 for six), every device here on one network. A device with two
networks takes twice its share.

### What each browser sends

The server does not carry a group call: each person sends their sound and picture to every other person. A group call
is limited by each person's upload, not by the server.

| Call | Sent by each browser | With what the network adds |
|---|---|---|
| Two people, sound | 24 kbit/s | 45 kbit/s |
| Two people, camera, random pixels | 1.44 to 1.53 Mbit/s | 1.51 to 1.60 Mbit/s |
| 3 people, sound | 48 kbit/s | 90 kbit/s |
| 3 people, camera | 286 to 303 kbit/s | 343 to 359 kbit/s |
| 3 people, camera, random pixels | 551 kbit/s | 613 kbit/s |
| 6 people, sound | 121 kbit/s | 227 kbit/s |
| 6 people, camera | 715 to 757 kbit/s | 856 to 899 kbit/s |

Chromium's fake microphone is a tone and its fake camera a plain moving picture, both cheaper to send than a person in
a room. The rows with random pixels use a camera file of random pixels instead, which no encoder can shrink, so the
browser sends all the page allows. In a group call that is 250 kbit/s of picture to each other person, as the page
sets: a six-person call with cameras would take about 1.5 Mbit/s of each person's upload (derived from the call of
three), close to what a phone on a weak network has.

In a two-person call the page allows 1.5 Mbit/s of picture from a computer, and with random pixels every browser used
it all. The page then sends a smaller picture (320 by 180 or 480 by 270, 9 or 10 frames a second), because pixels no
encoder can shrink need far more than that at full size; a person in a room needs much less.

### Within 512 MiB

The vault measured here ran no SFTP server: with one it does not fit in 336 MiB (Signing in, above).

With the four containers held to 512 MiB together (vault 336, database 128, Redis 24, relay 24), ten
two-person calls with sound and ten with cameras directly, five of each through the relay and a six-person camera call
through the relay all ran, twice each, with no container killed or restarted. The four took 314 MB together at most.

People signing in at the same moment fit too. Each sign-in holds 64 MiB for its password hash while it runs, and the
vault lets as many run at once as its memory leaves room for (Signing in, above): one at a time in these 336 MiB. The
others wait their turn:

| Signing in at the same moment | Vault, highest rise | Database, highest rise | The four, highest | What happened |
|---|---|---|---|---|
| 25, no limit | +204 / +347 MB | +100 / +74 MB | 500 / 664 MB | all in: in 10 seconds in one run; in the other, five were asked again and all were in after 62 seconds |
| 2, within 512 MiB | +64 / +65 MB | +5 / +13 MB | 332 / 345 MB | both in, in 0.9 seconds |
| 4, within 512 MiB | +56 / +65 MB | +12 / +21 MB | 351 / 355 MB | all in, in 1.4 and 1.5 seconds |
| 8, within 512 MiB | +55 / +56 MB | +30 / +41 MB | 363 / 365 MB | all in, in 3.0 and 3.2 seconds |
| 25, within 512 MiB | +62 / +67 MB | +66 / +74 MB | 428 / 429 MB | all in, in 10.9 and 11.2 seconds |

Within 512 MiB nobody was refused, nothing was killed or restarted, and the vault's highest reading was 298 of its
336 MiB. The database met its limit of 128 MiB in some runs and gave back page cache, nothing more.

A vault that keeps no addresses (`KEEP_NO_ADDRESSES=true`) needs about 50 KiB more in each of its processes: two keys
of 32 bytes, and the thread that hands them out or asks for them. Measured over 20,000 addresses, 40 to 52 KiB in three
runs. The cache holds as many counts as before, each under a code of 38 characters in place of the address, and what is
counted under a key that is gone ends with its own time.

### What this means for a small server

For a server of 0.5 GB with a 100 Mbit/s uplink running the vault, its database, Redis and the relay:

- **Calls fit in 512 MiB, and so do people signing in together.** Calls are not what fills the memory. Sign-ins take
  turns, so a burst takes longer, not more memory: 25 people at once were all in within about 11 seconds here, on eight
  cores. With fewer cores it takes longer, and a sign-in that waited 10 seconds for its turn is answered busy and
  tried again.
- **Direct calls:** nothing on the server runs out first. Each holds 2 or 3 of the relay's ports while a relay is
  set up, so the default 200 ports hold about 70 at once; widen the range for more.
- **Relayed calls with sound:** the ports run out first: 4 a call, 50 at once on the default 200, using 6.3 Mbit/s
  each way and about 40% of one core for the relay. Widen the port range for more.
- **Relayed calls with cameras:** at the page's full picture (3.1 Mbit/s each way a call, measured) the uplink runs
  out first, at about 30 calls (derived). Two such calls took the relay 3 to 4% of one core, so about half a core for
  those 30 (derived). Cameras that show a person in a room send less, and then the ports run out first, at 50 calls.
- **Group calls:** 60 ports for six people, relayed or not, so three six-person calls at once on the default 200.
- **The processor** carries the vault's side easily: one core is far more than the ringing and the held calls need.

### Group calls through a media server

With a media server beside the vault (or one elsewhere) a group call may have up to 50 people. Sound and pictures go
to the media server. What the vault does for such a call is its list of people and its secrets: every time somebody
comes or goes, one browser makes a new secret for the call, the vault passes it on to each person, and each person's
browser says that it holds it. So the vault's work grows with the people in the call **and** with how often somebody
comes or goes, not with how long they talk.

**The processor is the limit, not the memory.** Measured with the vault's web container held to one core and 448 MiB,
with clients that send every request of a call and a real media server, on two busy servers (three runs on each):

| People, all joining within | Until everybody hears everybody, after the last one joined | After one person left | The vault's core: while they join / during the call |
|---|---|---|---|
| 25, 5 s | 0.6 to 5.9 s | 0.1 to 0.3 s | 72 to 87 % / 3 to 4 % |
| 25, 60 s | 0.4 to 0.8 s | 0.1 to 0.4 s | 15 to 20 % / 6 to 8 % |
| 50, 60 s | 2.0 to 2.5 s | 0.4 to 1.0 s | 33 to 52 % / 6 to 17 % |
| 50, 5 s | 9 to 35 s | 0.3 to 10 s | 76 to 99 % |

The web container stayed below 200 MB in all of these runs. The media server's own needs come on top.

- **Up to 25 people** fit on a server with one core, also when all come at the same moment.
- **For 50**, give the vault a core that other programs do not use, and a disk of its own or a quick one. People who
  come within a minute are no trouble. When all 50 come within seconds, it can take half a minute until everybody
  hears everybody, and other pages of the vault answer more slowly meanwhile. A second core helps the database and
  the media server; the web process uses one.
- **The disk counts too.** Each change to the list of a call is on the disk before anybody is told of it. On a disk
  that many programs write to at the same moment, one such write can take a tenth of a second. With a database made
  that slow on purpose, 25 people joining within a minute noticed nothing, and with 50 it once took 16 s until
  everybody heard everybody (1.7 and 2.3 s the other times). `pg_test_fsync` in the database's container shows what
  yours takes.

### What was not measured

- **A group call through a media server with real browsers in this number**: the clients above send what a browser
  sends to the vault, and no sound. Nor the vault, its database and the media server together on one single core.
- **Swap.** The test server has none, so a container over its limit was killed, never swapped. A server sold as
  0.5 GB keeps some of it for its own system; the 512 MiB here was for the four containers alone.
- **Real devices and networks.** Every browser ran on one host over its loopback, on one network: no loss, delay or
  address translation, and no phones (the page sends at most 0.8 Mbit/s of picture from a phone).
- **More than 25 calls at once**, 25 calls with cameras, and sign-ins at once with calls already running.
- **What two real cameras send.** The picture here was a file of random pixels, or Chromium's plain moving one.

To run it: `python scripts/measure_call_budget.py --help` (it needs the stack, Playwright's Chromium, and access to the
host's cgroups and Docker).

## On the 500 MB target

**Reached, and no longer dependent on file size — on either protocol.** With the vault's container at 336 MiB it is
reached without the SFTP server only: with it the vault needs about 398 MiB to sign people in, and its container is
best given 512 MiB for itself. An idle
SFTP handle costs one or two records rather than the file. Size the SFTP side by concurrent handles
times two record-sizes, as above, and remember that nothing enforces either count. The default `MAX_FILE_SIZE_MB` of 10240 no
longer implies a multi-gigabyte peak, so the API container runs with less than its 4 GB. More memory still
gives more: more people sign in at once, and more connections find a place.

Two numbers moved. Download: **267.9 MB for a 128 MB file, now 15.2 MB — and 13.5 MB for a file
four times larger.** An open SFTP handle: **100.2 MB for a 96 MB file, now 1.0 MB** — with the caveat above about the writer's record size.

Calls fit too (Calls, above), and so do people signing in at the same moment: each holds 64 MiB while its password is
checked, and they take turns. With 512 MiB for all four containers and no SFTP server they went one at a time, and 25 at
once were all in within about 11 seconds.

**Nothing here was tuned to reach the target.** The instruction was to report the honest floor, and
the floor moved because the code did.

## Reproducing

```
python scripts/measure_transfer_budget.py \
    --base-url http://127.0.0.1:PORT \
    --admin-user admin --admin-pass ... \
    --containers <api> <db> <redis> <sftp> \
    --sizes 128 --mode download
```

`--mode upload|download|both` attributes the cost to one half; `--chunk-mb 0` makes the client
declare the whole file as one chunk, which is the impolite case above.

The harness refuses to report rather than reporting something misleading. It fails if a transfer
errors, if a download does not return what was uploaded, if it recorded fewer transfers than it
started, or if any container yielded too few samples to call anything a peak. Every one of those
is a state an earlier version printed a confident table for.

## Reminders of events

Once a minute one process looks which events begin so soon that somebody wants to be told. The notices are spread over
the minute on purpose, 50 people at a time with two seconds between, and have threads of their own. So where 500 people
are reminded of events in the same minute, the last of them hears within half a minute, if their push services answer.

**A reminder is told at one place at least, and nowhere twice.** What a person is to be told is written down first, and
with it that nobody knows yet that they were told. That second mark goes once a page in front of the person has shown
the reminder, and it is put aside right before the first of their devices is sent to. As long as it stands, the look of
each minute offers the reminder again to the person's pages and devices, with the words that are right by then: for an
hour after its moment, and no later than five minutes after the event has begun. Where a device's push service did not
take the notice the mark comes back, and that device is asked again, but no device that has got it. What a page has
shown to somebody it does not show a second time, also after it was loaded anew. What stood there while nobody was at
the page does not count as told: it is shown again once they are back. A web server that ends goes on telling people for
a few seconds, and one that starts waits 65 seconds before its first look, so that the pages it had are back by then.

A reminder is lost where

- a web server is killed after it put the mark aside and before the push service answered: this concerns those whose
  device is being asked at that moment. Sending first and putting the mark aside afterwards would tell people twice
  after that. A server that is stopped in order brings the mark back, and only that one device is not asked again;
- a device's push service did not take the notice, and the database cannot be reached for the next quarter of a minute:
  the mark then stays aside. It is tried four times to bring it back;
- the push service did not take it for the person's only device at any look of all that time, or asked the vault to wait
  longer for that device (429) than there was time. A look asks each device once at most;
- the person's only device had no turn in all that time, because very many devices whose events begin as soon or sooner
  did not answer in those same minutes. A device that did not take its last reminder comes after the others, so this
  concerns above all those that failed for the first time, and people whose own device failed a little before;
- the web server was stopped before the person's device had its turn, and the first look after the next start came more
  than five minutes after the event had begun;
- no web server ran at the moment it was due, nor in the hour after it, or the event began more than five minutes
  before the next look;
- in all that time no page was in front of the person, and none of their devices gets notices or could be reached;
- the notice went out to the person's only device, no answer came back, and the device did not get it. It is not sent
  again, as the device may well have it; a page in front of the person still shows it;
- one time of a series gets words or people of its own more than two minutes after the reminder's moment, and nobody
  had been told by then. It is an event of its own from then on, and what was due before it was made is not told;
- an event has so many times that more than four of one person's fall into one hour: between two notices of one event
  that are equally long before it lie 15 minutes. What is held back comes after them, but no later than an hour after
  its moment and never once its time has begun;
- somebody has not answered: they are told of an event once, whatever number of times it has.

A device says a reminder twice only where

- the cache was emptied between two tries, as the cache keeps which devices have got it;
- the vault did not hear from a page on that device, at two looks, that it had shown it;
- another device of the person has still to get it: a page they come to on this one is offered it as well;
- somebody comes to a page on that device in the very seconds in which the reminder goes out: the page shows it, and the
  notice is on its way already.

## When people are busy

Whoever looks for a time asks for at most 50 people and 14 days, and one such question is worked on at a time in a
process. Of the events one organiser made, at most 500 times in those days are read for one person: with 40,000 times
from one organiser in each of the 50 calendars a question takes 0.03 seconds. Where there are more, the answer is "busy"
for the whole of those days if the events are the person's own, and "maybe" if somebody else put them there; what the
others invited them to is read as always. Several organisers who fill the same 50 calendars up to that number each add
about 0.1 seconds.

With 200 people who have 2,000 events each (a database of 1.4 GB), on a vault in 512 MiB, one question about two weeks
took 0.05 seconds for one person, 0.2 for 20 people and 1.0 for 50. A month of one person's was listed in 0.05 seconds
and 50 of its events were read in 0.05. The container held 427 MiB at most.

## Bringing in a calendar file

The browser saves the events of a file in requests of 20, at most 30 a minute for one person, and rests after each for as
long as it took. The server works on one such request at a time. On a vault in 512 MiB one person's 2,000 events came in
within 190 seconds, and so did those of three people at once. A sign-in meanwhile took 142 and 168 ms (half of them) and
380 and 242 ms (95 of 100), against 241 and 337 ms before anybody brought anything in. The container held 253 MiB at
most, against 251.
