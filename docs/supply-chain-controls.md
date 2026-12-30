# Supply-chain controls

This document separates controls enforced by this repository from controls that exist only in
GitHub repository settings. The hosted-settings audit below was performed read-only on
2026-07-24 against the public `DockVault/vault` repository. It does not treat a source file as
proof of a hosted setting.

## Enforced in source

- The Alpine Python runtime and the Postgres and Redis Compose sidecars use reviewed, immutable
  multi-architecture manifest-list digests. Their readable tags remain beside the digests so
  Dependabot can propose reviewed updates.
  The Python runtime's tag names its Alpine release (`python:3.14-alpine3.24`), so a newer Alpine is a
  reviewed move of its own: when `python:3.14-alpine` moved to Alpine 3.25, its BusyBox 1.38.0-r9 carried
  three High findings with no fix, which the build's `apk upgrade` could not replace.
- `requirements.txt` is the human-edited direct production input.
  `requirements.lock` is generated on Python 3.14 with fully resolved versions and package
  hashes. CI removes the existing output before regenerating it, rejects byte drift, installs it
  with `--require-hashes`, runs `pip check`, and audits it without dependency resolution. The
  Dockerfile installs the same lock with hash enforcement. The release gate refuses a release whose lock has
  no passed audit from the last 24 hours (`.github/scripts/dependency_audit.py` makes and records one). An audit
  that left a package out, or whose database gave no answer, is no passed audit. The two other lock files are not
  audited, because nothing they name enters the image: `tests/requirements-test.lock` holds the test tools, and
  `package-lock.json` the TypeScript compiler that checks the npm packages' types. A test
  (`tests/test_dependency_audit.py`) fails when there is another lock file, or another npm package.
- No step on a release's way passes a failure over unsaid. `tests/test_release_failures_are_heeded.py` reads every
  workflow and script a release run uses for `|| true`, `set +e`, a pipe without `pipefail`, `continue-on-error`, and an
  `if:` that lets a job or a step run after a failed one. The places where one is meant stand there with their reason.
- The web app's library for post-quantum keys, ML-KEM and SHA-3, is built from pinned npm packages by
  `scripts/vendor_noble.py` and committed; nothing is fetched at build time or by the page from another host.
  `docs/third-party/noble/vendor.json` names each package's version and integrity value, the bundler's, and the hash of
  what was built. A copy of a library in the source is in no lock file, so nothing would say that a version of it has an
  advisory: the same audit asks the OSV database about each version in every `docs/third-party/*/vendor.json`, whichever
  there are, and the release gate wants an answer for each such file of the release, with the lock's. A library's folder
  without that file fails the audit. That database says nothing of a package that does not exist either, so the npm
  registry has to have each version with the integrity value named there, and a version known to have an advisory has to
  be reported in the same run: one of the package itself where there is one. The audit names the packages of which no
  release ever had an advisory, as that cannot be shown for them. The bill of materials names the packages from their
  `package.json` files beside it. Those keep a package's name, version, licence and origin, not the lists of tools its
  authors build and test it with: none of these is in the vault, and a reader of the lists would report their advisories.
- The browser's part of LiveKit, for group calls through a media server, is the file LiveKit released, with a comment of
  licences before it. `scripts/vendor_livekit.py` takes it from the pinned npm packages, and with `--check` it makes the
  file again and compares it with the committed one. `docs/third-party/livekit/vendor.json` names the packages the
  release holds code of, their versions and integrity values, and the audit above asks about each.
- A release builds the already-tested commit into a throwaway registry on the build machine, before
  any registry authentication. The images that build needs, the emulator for arm64, BuildKit and that
  registry, are named by digest in `release.yml`. It reads the digests of the index and of each platform's image once,
  and names every image after that by digest, never by tag: an SPDX JSON SBOM is made of each
  platform's image and each is scanned. Only a passing image leaves that job, as an OCI layout, and
  the job that may write to the registry pushes exactly that index, and only when its digest is the
  one the signed list of web files names. The release tag `:vX.Y.Z` and each moving tag the release gate names must
  resolve to the scanned digest: `:vX.Y` for the newest release of a line, and `:latest` only for
  the highest version released, so a patch release of an older line never moves it. A moving tag is
  refused if what it holds now is a higher version. GitHub attestations bind build provenance and
  the SBOM to that digest. The live refs of `main`, every `release/X.Y` branch and every version
  tag are force-fetched and the gate is run again immediately before registry authentication; a
  release whose GitHub Release already exists is not published again.
- The web pages carry their own code's hashes. Every script and stylesheet a page loads from the
  vault's own `/static/` has a Subresource Integrity attribute (`integrity="sha384-..."`), so the
  browser runs or applies it only when its bytes match, and the pages' Content-Security-Policy says
  workers come from the vault's own files only (`worker-src 'self'`; the one worker is the download
  sink's service worker). `scripts/sri.py` writes the hashes; `tests/test_sri.py` fails while one is
  stale or missing, and `tests/test_csp_workers.py` lists every worker the app starts.
- A release lists its web files. Before it authenticates to the registry it builds
  `dockvault-vX.Y.Z-webfiles.json` (every file under `/static/` with its SHA-384, each page's scripts and
  stylesheets, the scripts a page may add later, and the Content-Security-Policy the pages must carry) from each platform's own image, not
  from the checkout, refuses the release if the two platforms differ, and signs it with
  `WEB_FILES_SIGNING_KEY` (ECDSA P-384, SHA-384), a secret of the GitHub environment `web-files-signing`,
  which accepts release tags only. GitHub gives such a secret to the whole job that names the
  environment, so signing is a job of its own, `sign-web-files`: no other job names the environment, and
  it runs nothing but GitHub's pinned checkout and artifact actions, a check that the list is this
  release's, the writer of the status file, and the signer, which refuses a key `security/web-files-keys.json` does not list. That file
  lists release key A and the maintainer's offline backup key B, which only replaces or revokes A. The release
  attests the list, attaches it with its signature, and names both in the release text. The signature says which
  bytes a release has, not that they are good: a build made to put other code in the image gets a list of that
  code, validly signed.
  `.github/scripts/web_manifest.py` builds it and `.github/scripts/sign_web_manifest.py` signs it.
- A release states which releases are not secure. The signing job writes `dockvault-verify-status.json`
  (`.github/scripts/status_file.py`) from the tagged commit's upgrade matrix, after the download of the list, so
  that nothing another job wrote can take its place, and signs it with the same key. The release attests it and
  attaches it with its signature. The release key cannot revoke a key with it: the extension takes a
  revocation only from backup key B (`tests/test_status_file.py`, `tests/test_release_web_files.py`).
- The list also states three things a checker may hold the vault to. `"documents": "listed-only"`: the
  server sends no HTML document but the listed pages (`tests/test_documents_listed_only.py`).
  `"sri": "required"`: each script and stylesheet element of a listed page carries the listed hash of its
  file, and the release refuses to write the list otherwise. `"sinks"`: the address prefix that only the
  page's own service worker answers, with a download's bytes; the server answers 404 there.
- Release OCI metadata includes the public source URL, semantic version, tested revision, and
  `AGPL-3.0-only` license identifier.
- Dependabot covers the production and test Python manifests, the Dockerfile, both Compose
  variants under `deploy/`, and GitHub Actions. Each older line that is still supported
  (`lines` in `docs/upgrade-matrix.json`) has its own entries aimed at its `release/X.Y` branch,
  limited to what a patch release may carry: patch updates of the Python packages and the base
  image, patch and minor updates of the Compose images, and the pinned actions. A test holds these
  entries to `lines`.
- Older lines stay checked after they stop being the newest. `.github/workflows/maintenance-lines.yml`
  reads the supported lines from the matrix. Nightly it runs the full suite and the setup scenarios
  on each older line's `release/X.Y` branch. Weekly it pulls the published `:vX.Y` image of every
  supported line, the newest included, and scans it with the release policy and that release's own
  reviewed VEX, so a new finding in an image people already run is seen within a week. A line drops
  out by itself when its date passes.

## Scanner and backport policy

The release gate fails for every unexcepted vulnerability at `high` or `critical` severity,
whether or not the feed advertises a fix. There is no blanket `only-fixed` bypass or global Grype
ignore file.

The same policy runs before a release reaches `main`: the Tests workflow builds the image for the
commit under test and scans it with the release gate's rules on every run that is not a pull request
— pushes to `main`, a manual run on a release candidate, and the release's own call. A finding
published after the last release, with no fix yet, therefore fails the candidate's Tests run and is
decided (remediated, or reviewed into the VEX below) before the release's advisories are public. On
a pull request the image-scan workflow blocks only on findings that have a fix, the ones a
dependency bump can resolve.

The database and cache images the setup files pin are built upstream, so the scan of the vault's
image never sees them. `.github/workflows/pinned-images-scan.yml` scans every image a file under
`deploy/` pins by digest (the vault's own image line is left to the scan above) with the same Grype
version, on `linux/amd64` and `linux/arm64`. It fails on every Critical finding and on every High
finding that has a fixed version, since a newer build of the same image can carry the fix; a High
finding with no fixed version is reported and passes. `security/pinned-images-allowlist.json` lets
findings in one image pass for at most 90 days, each entry with its reason. An entry names either one
finding (`id`), in one package of the image when it names that too (`id` and `package`, so the same finding in
another package still fails), or one package inside one file of the image (`package` and `path`, together), for the
Go standard library built into one binary, which is one package with many findings. That second kind
covers a finding of the package only when every file Grype names for it (`artifact.locations[].path`
in its report) is that path, so the same library in another binary, or a finding Grype names no file
for, still fails. An ended entry fails the check until it is removed or renewed after a new review,
and an entry dated after the day of the check is refused. From 14 days before an entry ends the check
warns of it, in the job summary and in the output, and passes or fails as it would without the warning.
Every High and Critical finding is listed in the job summary with the files Grype names for it, with any
finding not scored yet that has a fixed version, and a scan that cannot be made fails the job with the
reason. Grype runs with an empty configuration file of the check's own, so
no grype configuration on the machine can make it drop a finding. It runs on a manual Tests run on a
release candidate, on every push to `main` or a `release/X.Y` branch, on a pull request that changes
those files, and weekly. A release's own call of the Tests workflow skips it on purpose: the result
depends on the day's vulnerability database and on the entries' end dates, not on the commit, so on a
tag a re-run of an unchanged release could fail after its number is spent. The release is checked by
its candidate's run instead.

Check a pinned image locally with the Grype version the workflow pins, not a newer one: a newer
Grype reports far fewer findings in the Go standard library built into a binary. Grype 0.121.2
matches that library by its CPE only when `match.golang.always-use-cpe-for-stdlib` is set, and it
drops a finding of the Go vulnerability database when the binary does not contain the affected
functions. For the gosu binary of the database image (Go 1.24.6), the pinned Grype reports 6 Critical
and 81 High findings, and Grype 0.121.2, with its defaults, reports none.

A manual Tests run on a release candidate, and the release's own call, also run the Fast workflow's
lanes: Python on Windows and Ubuntu with only the test lock installed. Every other lane layers the
production lock on top, so a test that imports a package only the production lock carries passes
there and fails only here. Pull requests and pushes to `main` run the Fast workflow on their own.

The Tests workflow runs the suite in lanes: strict collection and the offline tests in the preflight
job, and the tests that need a stack in shards, each on a disposable stack built from the commit
under test. A last job joins every lane's JUnit report and fails unless each collected test is in
exactly one of them, by name, and then applies the result audit (no failure, the collected count,
the skip ceiling). The same job checks that the tests of every test file changed since the last
release tag ran in their lanes, the Windows lane included whenever the Fast lanes are part of the
run. A release's call succeeds only when every shard, the configuration scenarios and that job
have. `tests/README.md` describes the lanes.

The same runs, and every pull request, also run the proxy matrix
(`.github/scripts/proxy_matrix.py`): the candidate image behind real nginx (plain and TLS), two nginx
in a chain, HAProxy with `option forwardfor`, and an nginx inside the API's own network namespace,
under each `TRUSTED_PROXIES` / `TRUST_ALL_PROXIES` setting, with clients at fixed addresses on a
private Docker network. It checks the client address the audit log records, that a reset link
follows no request (relative with no public address, on `ALLOWED_HOSTS`'s address whatever `X-Forwarded-Proto` says), and that a client cannot spend another client's sign-in allowance by typing its
address. It also signs in as the web app's page does and reads the session cookie of the answer: Secure
with the `__Host-` prefix behind a TLS proxy the vault trusts or under an address `ALLOWED_HOSTS` gives
with `https://`, plain behind a proxy nobody named, and HttpOnly, `SameSite=Strict` and host-only in
every case, with no token in the answer's body. It sends a file to an upload link with the real curl
through nginx as it comes, nginx with the two lines of the [guide to links from a
terminal](guides/links-from-a-terminal.md), HAProxy, and an nginx with a password of its own, and
compares what curl was told and what the vault stored with what the guide says. With the API also
published on the Docker host's loopback, it checks the connections Docker relays through the
network's gateway (a client on the host, over IPv4 and IPv6, and an nginx on the
host): a range that contains the gateway does not trust it, the token `gateway` does, and the web
process says at start what to change. An IPv6 check is reported as skipped where the Docker host
relays no IPv6 loopback. Run it locally with `python3 .github/scripts/proxy_matrix.py --image <image>`; it removes
everything it created when it ends.

Every run of the Tests workflow also asks the other browser engines whether the vault's encryption works in them
(`.github/workflows/browser-engines.yml`): the page's key files make an account key, lock and unlock it, and share a
vault's key, in Chromium, Firefox and WebKit, in the builds the pinned Playwright names. The suite's other browser
tests run in Chromium alone, and browsers do not treat a private key alike: releases 0.38.1 to 0.40.0 refused every
zero-knowledge vault in WebKit on Linux, and no run said so. An engine that is missing or was skipped fails the run.

Playwright's WebKit is not Safari, which runs on Apple's own cryptography, so a second job asks the Safari of a Mac.
`tests/crypto_engine_page.py` writes a page and the answer it must give, worked out in Python;
`.github/scripts/ask_safari.py` opens the page in Safari through safaridriver and compares the two member by member.
A difference, no answer, or a Safari that did not start twice in a row fails the run, each with its own words.

The image runs the base image's standard library unmodified, but for one module it removes
(`sqlite3`'s `_sqlite3`, below): nothing in it is replaced or added. Releases up to 0.33.3 copied
`Lib/tarfile.py` and `Lib/html/parser.py` over it from a reviewed CPython 3.14 snapshot, checked by
hash during the build. Python 3.14.8, the base from 0.33.4, carries newer fixes in `tarfile.py` than
that snapshot, so the copy would have replaced the file with an older one, undoing a fix without any
scanner noticing (a scanner reads the Python version, not the file). The copy was retired with the
move to 3.14.8. A future patch to the standard library must check the base image's own file hash
before it overwrites anything, so that a base which has moved on fails the build instead of being
undone. The Docker build removes pip after the locked dependency installation. The image starts and
reports its health without a shell: its entrypoint, its default command and its health check are
Python programs, declared in exec form. `tests/test_image_contract.py` holds both, in the Dockerfile
and in the running image: no shell form, nothing that puts pip back, no pip in the image, and nothing
there that the build removes.

No SQLite in the image. The vault keeps its data in PostgreSQL, and nothing that runs in the image
(the application, its locked dependencies, the commands `dockvault.py` runs in the container) imports
Python's `sqlite3`. The base image installs Alpine's `sqlite-libs` only for that module: its
`.python-rundeps` virtual package, which holds Python's own run-time libraries, lists
`libsqlite3.so.0`. In November 2026 four High findings were published against that library
(CVE-2026-119586, CVE-2026-119374, CVE-2026-119379, CVE-2026-119373) with no fixed package for the
base's Alpine branch, so the build now declares `.python-rundeps` again without that one entry
(`apk add --no-network`: nothing is fetched), apk removes `sqlite-libs`, and the build deletes the
`_sqlite3` module that needed it. `import sqlite3` then fails as it does on a Python built without
SQLite (`No module named '_sqlite3'`), rather than on a library that is missing. The build imports the
modules that load every other library `.python-rundeps` lists, and stops if the base no longer lists
`libsqlite3.so.0` there, so a changed base is looked at again rather than guessed at.
`tests/test_image_without_sqlite.py` checks the running image: no `sqlite-libs`, no library file, the
module absent rather than broken, and every other extension module of the standard library loading
(but `_tkinter`, which the base ships without the Tk library it needs).

The reviewed OpenVEX template, `security/vex.openvex.json`, holds the findings the maintainers have
reviewed as not affecting the image, each with its justification. It holds two statements now, for
BusyBox's finding `CVE-2026-157324` in Alpine's `busybox`, `busybox-binsh` and `ssl_client` 1.37.0-r35 and
for OpenSSL's finding `CVE-2026-120664` in Alpine's `libssl3` and `libcrypto3` 3.5.10-r0 (their paragraphs
are below). Nineteen statements were removed once they were bound to package versions the image no longer
contained: the four of December 2026, for BusyBox's findings `CVE-2026-38754`, `CVE-2026-38753`,
`CVE-2026-38755` and `CVE-2026-124747` in Alpine's `busybox`, `busybox-binsh` and `ssl_client` 1.37.0-r32
on arm64, which nothing in the image reached (no shell runs on input anyone else supplies, the vault runs
no awk and nothing runs wget), removed when Alpine built the fixed 1.37.0-r35 for arm64 as well and
published only with 0.39.1; one for `CVE-2026-119170`, a regression in Python 3.14.10 in how the
`hashlib` module enforces the algorithms OpenSSL allows in FIPS mode, which could not run in the image (it
ships no FIPS provider and nothing enables FIPS mode), removed when the base image moved to Python 3.14.11,
which fixes it; three findings in
Python's standard library, bound to Python 3.14.7, whose release already carries their fixes; one in
Alpine's `zlib` 1.3.2-r0, which the build's `apk upgrade` replaces with the fixed 1.3.2-r1; the five
findings of OpenSSL's advisory of 10 November 2026 (`CVE-2026-88822`, `CVE-2026-88823`,
`CVE-2026-95691`, `CVE-2026-95692` and `CVE-2026-107496`, all rated Low by OpenSSL), bound to
Alpine's `libssl3` and `libcrypto3` 3.5.9-r0, which the build's `apk upgrade` replaces with the
patched 3.5.9-r1; and five of the seven findings of OpenSSL's advisories of 17 and 24 November 2026
(`CVE-2026-107494`, `CVE-2026-124709`, `CVE-2026-121482`, `CVE-2026-84786` and `CVE-2026-107493`,
all rated Low by OpenSSL), bound to Alpine's `libssl3` and `libcrypto3` 3.5.9-r1, which the build's
`apk upgrade` replaces with OpenSSL 3.5.10 (3.5.10-r0), the release that fixes all seven. The other
two, `CVE-2026-35190` and `CVE-2026-84785` (also rated Low by OpenSSL), never had a statement: the
scan did not report either as High, so neither stopped a release. The first four suppressed nothing. The five statements of 10 November were published only with 0.35.1; the images
of 0.33.9, 0.34.4 and 0.35.0 carry 3.5.9-r0 without them. The five of 17 and 24 November were
published only with 0.36.0; the images of 0.33.10, 0.34.5 and 0.35.2 carry 3.5.9-r1 without them.
Before the local scan, the workflow renders the template
for the tested source revision, the versioned image reference, and the local image content ID.
After push, it renders the release asset again for the exact registry manifest digest. Every
statement must contain both the immutable OCI digest PURL and the versioned image reference, and
the renderer refuses one that does not. Any exception requires a source-reviewed template change.

The GitHub Release publishes the rendered VEX beside the SBOMs only when the template holds at least
one statement. OpenVEX requires a document to hold at least one, so a release with no reviewed
exception has no VEX to publish: the renderer writes no file and the release attaches none, and the
release is refused before it is created if any file it does list is missing. The scans still apply
the document they render for the image they scan; with no statement it suppresses nothing, and it is
never published. While the template holds the statements below, a release attaches its VEX.

Each statement names the exact package versions it was reviewed for, so an image that has moved on
(a newer base image, or a newer Alpine package from the build's `apk upgrade`) is no longer covered
by it. The image scan checks this before it scans: it writes the image's SPDX SBOM and
`.github/scripts/check_vex_sbom.py` compares every versioned subcomponent in the template with the
packages the SBOM lists, ignoring purl qualifiers but one: a subcomponent that names an architecture
(`?arch=aarch64`) is checked only against an image of it, and is listed as not checked against an
image whose packages of that name all name another architecture. A version the image no
longer contains fails the scan, pull requests and release candidates alike, with the statement's
finding and the version the image has instead. The statement then lives in three places: the
template, its entry in `tests/test_supply_chain_contract.py`, and its paragraph in this document. It is removed
from all three, or, if the new version is still affected and the reasoning still holds, reviewed
again and its version changed in all three.

That scan builds the amd64 image alone. The release workflow runs the same check against both
platforms' SBOMs before it scans either image, and refuses besides a statement bound to an architecture
neither image has. A practice run of it fails there, before the tag is made. The run of a tag prints the
same as warnings and goes on: a statement the images have moved past hides nothing from the scans, and a
tag that is made cannot be moved.

The statement for `CVE-2026-157324`, of 30 December 2026, is about BusyBox's web server, httpd: a request
can set the variable `HTTP_PROXY` of the CGI script it reaches through a `Proxy` header. The finding names
BusyBox 1.31.0 through 1.38.0, no fixed version is known, and a scanner reports it for every BusyBox of
those versions, with the web server or without it. The image has none. Alpine builds httpd into a package
of its own, `busybox-extras`, which the image does not install, and builds the BusyBox the image carries
without it. That was looked at in the image built for each platform: `busybox --list` does not name httpd,
`busybox httpd` answers "applet not found", the program file does not contain the word, and no file or link
is named httpd. BusyBox's inetd and tcpsvd, which could start one, are not in it either, and the entrypoint,
the launcher, the health check and the preview renderer start only Python. So the finding is reviewed with
the `vulnerable_code_not_present` justification. The statement binds `busybox`, `busybox-binsh` and
`ssl_client` 1.37.0-r35 with `?arch=x86_64` and `?arch=aarch64`, and is published from 0.42.1. It ends when
the image is built with a BusyBox that Alpine has fixed, or when the vulnerability database no longer names
this one.

The statement for `CVE-2026-120664`, of the same day, is about OpenSSL's check of a certificate chain. A
certificate whose RFC 3779 address extension is invalid and lists one address family many times can make
the check take up to about a minute, but only in a program whose verify callback accepts the errors OpenSSL
reports. OpenSSL rates it Low (its advisory of 22 December 2026) and schedules the fix, 3.5.11, for 26
January 2027; the vulnerability database rates it High. In the image, Alpine's `libssl3` and `libcrypto3`
3.5.10-r0 check certificates for Python's ssl module, for apk and for BusyBox's `ssl_client`. Python 3.14.11
gives every TLS context one callback of its own, which hands an error back as it came, also where
`verify_mode` is `CERT_NONE`, and it has no way to set another. That was asked of the callback itself in the
image built for each platform. The vault runs neither apk nor `ssl_client`, which only BusyBox's wget
starts, and nothing runs that. So the finding is reviewed with the `vulnerable_code_not_in_execute_path`
justification. The statement binds `libssl3` and `libcrypto3` 3.5.10-r0 with `?arch=x86_64` and
`?arch=aarch64`, and is published from 0.42.1. It ends when the image is built with an OpenSSL that has the
fix.

### Base-package patching: a deliberate reproducibility exception

The Dockerfile's first build step is `RUN apk --no-cache upgrade`, which patches the base Alpine OS
packages to the versions the Alpine security repository serves at build time. It is the **one
unpinned network install** in the image, and it is deliberate. Docker Hub rebuilds the pinned base
digest more slowly than Alpine publishes security fixes, so the digest can still carry a base package
(e.g. `libcrypto3`/`libssl3`) with a fixed HIGH CVE installed — which the release scan
(`grype --fail-on high`, run before publication) rejects. Upgrading here pulls the patched packages
at build time; `--no-cache` keeps the apk index out of the layer, and the base digest stays pinned so
the starting point is still reproducible.

The trade-off is that the image is no longer byte-for-byte reproducible from source alone: the same
commit can pull a newer base package next week. This is accepted in favour of always shipping the
patched base. Pinning specific apk versions instead is **not** the safer choice here — Alpine repos
keep only the latest version of each package, so a version pin breaks the build the moment it is
superseded, and it would narrow patching to the named packages only (a future CVE in another base
package would fail the release scan with nothing patching it). What the image actually installed is
recorded in the per-release SPDX SBOM and bound to the pushed digest by attestation, so the shipped
content is auditable after the fact. `tests/test_supply_chain_contract.py` asserts this `apk` line is
the **only** unpinned install in the Dockerfile, so the exception stays one line and a second one
cannot be added quietly; any change to it is a reviewed source change. The SQLite removal's `apk`
calls (above) fetch nothing: they read the installed database or run with `--no-network`, and the
same test holds them word for word.

## Hosted settings evidence

| Control | Evidence on 2026-07-24 | Status |
| --- | --- | --- |
| Private vulnerability reporting | The public repository endpoint returned `enabled: true`. | Verified enabled |
| Main branch rules | The public ruleset endpoint returned one active default-branch ruleset. It prevents deletion and non-fast-forward updates. | Verified, limited |
| Required status checks | The public main ruleset contains no required-status-check rule. The classic branch-protection endpoint required authenticated API access, so no second layer could be proven. | Not proven; do not rely on it |
| Tag protection | The public ruleset inventory contains no tag-targeting ruleset, and the legacy tag-protection endpoint returned no configuration. | Not present in public evidence |
| CodeQL/default code scanning | No CodeQL workflow existed at the time. One has since been added in source (`.github/workflows/codeql.yml`): it runs on pull requests and pushes to `main` and each `release/X.Y` branch, and weekly. Whether its results are required before a merge is a hosted setting this audit did not cover. | Workflow in source; enforcement not proven |
| Secret scanning | The setting is not represented in source and its state was unavailable through the connected repository API. | Not proven |
| Secret-scanning push protection | The setting is not represented in source and its state was unavailable through the connected repository API. | Not proven |
| Dependabot alerts and security updates | Dependabot and dependency-graph workflows are active, but alert/security-update settings required authenticated API access. | Partially evidenced; setting not proven |

Before relying on GitHub as an enforcement boundary, a repository administrator must confirm the
unproven settings in **Settings → Code security** and add reviewed required-check and tag rules.
The release workflow remains fail-closed on its own test gates, but that does not substitute for
protecting `main` and release tags from unrelated writes.
