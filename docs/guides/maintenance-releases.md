# Maintenance releases

Which release lines are supported, and until when, is set by [SECURITY.md](../../.github/SECURITY.md):
until 1.0, only the newest release is supported: when a new release ships, earlier ones receive no more fixes from
that day. Longer support periods start after 1.0. This guide says what that means for an install, and how the maintainers release a fix on a line that
is no longer the newest, where SECURITY.md promises one, as they did for the 0.33 and 0.34 lines.

## Release lines

A release line is every release that shares a major and minor version: 0.33.0, 0.33.1 and 0.33.2 are
the 0.33 line.

- The newest line is released from `main`.
- Once a newer minor release exists (0.34.0, say), a fix that SECURITY.md promises to the older line
  comes from a branch named `release/0.33`. It is cut from the newest 0.33 release tag and holds only
  that line's fixes. Before 0.34.0 exists, a 0.33 patch release comes from `main` like any other
  release.
- A release candidate is pushed as `candidate/X.Y.Z`. Candidates get the full test run on demand;
  pushes to `main` and to `release/X.Y` branches run the merge checks automatically.
- While a line is supported, its `release/X.Y` branch gets the full test run and the setup scenarios
  every night, and its published `:vX.Y` image is scanned every week
  (`.github/workflows/maintenance-lines.yml`, reading `lines` in `docs/upgrade-matrix.json`).
  Dependabot proposes patch updates against the branch.

## Image tags

| Tag | Names | Moves |
|---|---|---|
| `ghcr.io/dockvault/vault:vX.Y.Z` | one release | never |
| `ghcr.io/dockvault/vault:vX.Y` | the newest release of line X.Y | to each new patch release of that line |
| `ghcr.io/dockvault/vault:latest` | the highest version released | to each release that is higher than every other |

A patch release of an older line moves its `:vX.Y` tag only. It never moves `:latest`, and GitHub's
"latest release" stays on the highest version too. Before any tag moves, the release workflow checks
the version the tag holds now and refuses to move it backwards.

## For an install on an older line

- `dockvault.py update` lists the published releases and what each move involves, from the upgrade
  matrix (`docs/upgrade-matrix.json`). It names your release line, until when it is supported,
  and its newest published release, with what that release fixes in yours. A patch release
  on your own line is normally the smallest move that fixes a vulnerability, and the tool points to
  it before a release on another line; moving to the newer line works too, and the matrix says
  whether that move needs a backup or cannot be undone. A move is described from the target
  release's matrix, or, for a patch release made after the target, from your release's own.
- To have `docker compose pull` follow your line, set `DOCKVAULT_IMAGE=ghcr.io/dockvault/vault:vX.Y`
  in `.env`. To choose each release yourself, set the exact `:vX.Y.Z`.
- Going back to an older release is protected from 0.33.1 on: an image refuses to start on data a
  newer release has changed in a way it cannot read, and its log says how to undo the change with
  the newer release. 0.33.0 and earlier do not check, so going back to them is not protected
  (see "Database migrations" in the README).

## For maintainers: releasing

### The list of web files and its key

Every release attaches `dockvault-vX.Y.Z-webfiles.json`, the vault's web files with their SHA-384
hashes, built from each platform's image, and its signature `dockvault-vX.Y.Z-webfiles.json.sig`. The
DockVault Verify browser extension checks a vault's pages against it. The list names the image by its
digest, and the release publishes no other image. It signs the list with
`WEB_FILES_SIGNING_KEY`, an ECDSA P-384 private key in PEM, and only with a key whose public part is
in `security/web-files-keys.json` (the same list the extension's build carries). Without the key,
with a key of another kind, or with a key that file does not list, the release stops before it logs
in to the registry: nothing is published, and no release goes out with an unsigned list.

Who holds which key:

- **Key A** signs every release, with no step by anyone. It is a secret of the repository's GitHub
  environment `web-files-signing`, which accepts release tags only: a job that names the environment
  from a branch, or from any other ref, does not start. GitHub gives the key to the whole job that
  names the environment, so one job of the release names it, `sign-web-files`, which holds nothing but
  GitHub's own pinned checkout and artifact actions and the signer; the jobs that build, scan and
  publish the image run apart and cannot read it. A tag runs the workflow files of the commit it
  names, so whoever may push a release tag may use the key: that is limited by the repository's tag
  rules, not by these files. The key was made in memory and never shown.
- **Key B** is the maintainer's backup key, kept offline and used only to replace or revoke key A. It is
  listed second in `security/web-files-keys.json`, and the extension carries it from its first version
  (0.1.0). The extension takes a list signed with B only once a status file signed with B has revoked
  key A. A new backup key must be built into a published extension version before anything is signed with it.

To make a key: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out key.pem`; its
entry for the file is `{"keyid": "<hex SHA-256 of the DER public key>", "spki": "<that DER, base64>",
"note": "..."}` (`openssl pkey -in key.pem -pubout -outform DER` gives the DER).

### The status file

Every release also attaches `dockvault-verify-status.json` and its signature
`dockvault-verify-status.json.sig`, made by the same job with the same key. It names every release the
upgrade matrix marks `"secure": false`, so that the extension can warn about a vault that runs one. There
is nothing to fill in: keep the matrix right, as the release gate asks anyway.

- **A release found not secure later is named by the next release's file**, not by an edited one. So a
  security problem is announced by releasing its fix.
- **The fix has to be released from `main` too.** The extension does not go back to a lower number, so a
  patch of an older line (0.38.3 after 0.39.1) tells it nothing, whatever its file names. Where only an older
  line needs the fix, the next release from `main` is the first whose file names the older releases.
- **Its number is the release's version** (0.39.1 is 39001), and the extension never goes back to a lower
  one. Running the same release again writes the same bytes: its time is the tagged commit's.
- **It never revokes a key.** If key A is stolen, the maintainer writes a status file that names A in
  `revoked_keys` and signs it offline with key B. The extension takes B's word over A's, whatever the
  numbers, and for good. No workflow and no repository secret can do that.

**If key A is revoked**, the lists it signed count for nothing, and a published release cannot be given
another signature. So in the same sitting the maintainer also signs, with key B, the list of every release in
use, exactly as its release has it. Key B vouches for a list for good, and whoever took key A may also have replaced
a release's files or moved its tag, so check each one first, while online:

- download it from its release (`gh release download vX.Y.Z -p 'dockvault-v*-webfiles.json' -D verify/lists`);
- write down its `source_revision`, the commit the release was made from, and see that it is one you released:
  `git fetch origin && git merge-base --is-ancestor COMMIT origin/main && echo yes` (`origin/release/X.Y` for a
  release of an older line), and `git log -1 --format=%s COMMIT` names that version. Judge by that history, not by the
  tag, which can be moved, to a later commit of the branch too;
- see that the release workflow made this very file from that commit. This fails for a file put in its place:

  ```bash
  gh attestation verify verify/lists/dockvault-vX.Y.Z-webfiles.json --repo DockVault/vault \
      --signer-workflow DockVault/vault/.github/workflows/release.yml \
      --source-ref refs/tags/vX.Y.Z --source-digest COMMIT
  ```

- leave out any release you did not make, and any made after the key could have been taken: whoever holds key A
  could have published one, with an attestation of its own.

Then take a clone of the repository, with those lists in `verify/lists` and key B as an unencrypted PEM file, to a
computer that is offline. Check out the commit you wrote down for the highest release you kept, by its id and never by
its tag (`git checkout --detach COMMIT`), and never one left out: its scripts run beside key B. Each tag in that clone
must name the commit you wrote down (`git rev-parse 'vX.Y.Z^{commit}'`). The first part below checks each list
against its name, its tag and this release, and stops at the first that does not fit:

```bash
set -euo pipefail
ls verify/lists/*-webfiles.json     # stops here while there is no list
for file in verify/lists/*-webfiles.json; do
  python3 - "$file" "$(cat VERSION)" <<'CHECK'
import json, pathlib, subprocess, sys
path, newest = pathlib.Path(sys.argv[1]), sys.argv[2]
doc = json.loads(path.read_text(encoding="utf-8"))
number = lambda version: [int(part) for part in version.split(".")]
tag, version = str(doc.get("tag")), str(doc.get("version"))
if tag != "v" + version or path.name != f"dockvault-{tag}-webfiles.json":
    sys.exit(f"{path.name}: it is the list of {tag} ({version})")
if number(version) > number(newest):
    sys.exit(f"{path.name}: newer than this commit, {newest}")
found = subprocess.run(["git", "rev-parse", "--verify", "--quiet", tag + "^{commit}"], capture_output=True, text=True)
commit = found.stdout.strip()
if found.returncode:
    sys.exit(f"{path.name}: this clone has no tag {tag}")
if doc.get("source_revision") != commit:
    sys.exit(f"{path.name}: made from {doc.get('source_revision')}, not from {tag}, {commit}")
print(f"{path.name}: {commit}")
CHECK
done
A=$(python3 -c 'import json; print(json.load(open("security/web-files-keys.json"))[0]["keyid"])')
python3 .github/scripts/status_file.py docs/upgrade-matrix.json --version "$(cat VERSION)" \
    --issued-at "$(TZ=UTC git show -s --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD)" --revoke "$A" --output verify/status.json
for file in verify/lists/*-webfiles.json verify/status.json; do
  WEB_FILES_SIGNING_KEY="$(cat /path/to/key-b.pem)" \
    python3 .github/scripts/sign_web_manifest.py "$file" --output "$file.sig"
done
```

Running it again, to add a list for example, writes the same `verify/status.json`: its time is the commit's, as a
release's own is. The key is read from its file for each signature, so it is neither typed nor left in the shell.
The maintainer then carries `verify/` to a clone of `main` and commits it there, for the documentation site to serve:

- `verify/lists/dockvault-vX.Y.Z-webfiles.json` and `.json.sig`, one pair for each release;
- `verify/status.json` and `verify/status.json.sig`, the status file that revokes key A.

All of it in one commit, or the lists first: a vault whose release has no list signed with B shows "Cannot
check", or "Changed" if it was verified before.

Until an extension version with a new release key is out:

- **Every later release from `main` needs both files from B**: its list, and a new `verify/status.json` made as
  above, at its commit, which still revokes key A. The extension no longer reads what key A signs, so without the
  second it does not learn of a release found not secure. One status file for each release: B's files may not
  repeat a number either.
- **A later release of an older line needs only its list from B**. Check it as above, add it to `verify/lists` in the
  same offline clone, with the release's tag, and run the commands above again at the same commit, the one the last
  `verify/status.json` was made at. They check the list before they sign it, and write the same status file. Never
  run them at the older line's commit: its number is lower, and its matrix may lack what `main`'s says.
- **Sign and commit them as soon as the release is published.** Until then, vaults that update to it show "Cannot
  check".
- **Leave key A where it is**, in the environment and in `security/web-files-keys.json`. What it signs counts for
  nothing, and without it the release workflow stops before it publishes.

### The images that build a release

`release.yml` names the arm64 emulator, BuildKit and the staging registry by digest, with the tag beside it
(the registry's is the comment after its digest).
Dependabot does not read those lines. Whoever does a release's dependency refresh moves them too: read the
project's release notes, take the digest of the newest stable tag (`docker buildx imagetools inspect <image>:<tag>`),
then practise the release.

### Practising a release

The release workflow can be started by hand on a branch that holds the release's commit, before anything
is tagged:

```
gh workflow run release.yml --ref <branch>
```

It takes no inputs. It goes through a release's own steps and publishes nothing: the release gate, as if
the commit were on `main` and tagged; the build for both platforms, the SBOMs and the scans; the list of
web files and the status file, signed with a key made for the run and thrown away; and the copy of the
scanned image, by the release's own commands, to a registry that ends with the run. It has no access to
the signing key or the image registry, and does not hold up a release.

- `VERSION` and the upgrade matrix must already be the release's, and the commit must contain all of
  `main`. Otherwise the run stops at its first job and says why.
- It does not run the test suites: start `tests.yml` and `setup-matrix.yml` on the same commit. `tests.yml` also asks
  Firefox, WebKit and Apple's Safari whether the vault's encryption works in them (its job `browser-engines`).
- Where the repository variable `NPM_PACKAGES` is set, it also builds, packs and tests the two npm packages (the job
  `packages`), and stages nothing at npm. Without the variable it leaves them out, as a release does.
- What only a release can show is left: the signing environment, the login to the image registry, the
  attestations and the GitHub Release.
- It practises a release from `main`, not one from a maintenance branch.

### What the release gate accepts

The release workflow runs `.github/scripts/release_gate.py` on the tagged commit, again just before
it logs in to the registry, and refuses to publish unless:

- the tag is an **annotated** tag (`git tag -a vX.Y.Z -m "vX.Y.Z"`), whose own time decides which
  releases this one's matrix must already know about. Check with `git cat-file -t vX.Y.Z`, which
  must print `tag`, before pushing it: a lightweight tag cannot be released and, once version tags
  are protected, cannot be replaced either;
- the tagged commit is on `main` and the version is above every other release, except a release
  already tagged on top of this commit (two releases cut the same day); **or**
- the tagged commit is on `release/X.Y` for its own line, a newer minor release has already been
  released from `main`, the version is above every other release of its line, and the branch starts
  at a released X.Y tag on `main`;
- the upgrade matrix declares this release and every release tagged before it;
- the release's `requirements.lock` and the packages of its bundled web libraries (every
  `docs/third-party/*/vendor.json`) passed a dependency audit in the last 24 hours. Before you tag, make one in
  the checkout the gate runs in: `python .github/scripts/dependency_audit.py`, with `tests/requirements-test.lock`
  installed. It runs pip-audit and writes what it asked, when, the hash of each of these files and the result to
  `.dependency-audit.json`, which the gate reads. It passes only when every pinned package was looked up and has no
  advisory, and when the same question about an old release of Jinja2 does find that one's advisories: a database that
  answers nothing is no pass. The release run makes its own in its first job, before any test starts. An advisory the
  audit reports is fixed by moving the pin before anything is tagged: a tag that is pushed cannot be moved, and its
  run fails. When this gate is run again more than 24 hours later, it needs a new audit
  ([When a release run fails](#when-a-release-run-fails));
- no GitHub Release exists yet for the tag (see [When a release run fails](#when-a-release-run-fails)).

A release on a line past its support date is published with a warning, not refused: a serious fix
may still be worth shipping late.

The gate also decides what the release moves: `:vX.Y` when it is the newest release of its line,
`:latest` and GitHub's "latest release" when it is the highest release of all, and which earlier
release its notes compare against. A release from a `release/X.Y` branch says so in the first line
of its notes. The release page's text is `docs/release-notes/X.Y.Z.md` of the tagged commit, or the
matrix's `notes` for the release where that file is missing; a practice run shows it in its summary.
A file longer than 60,000 characters is shown in part: what stands before its first heading, "In short",
"Before you upgrade" and "Going back", which it must then have, and a link to the whole file at the tag.
What readers must see on the page itself belongs in one of these. A text above 120,000 characters is
refused by the validation job, since GitHub's page would lose its end; the offline tests refuse it earlier.

### When a release run fails

Run the failed jobs again, and only those: `gh run rerun <run id> --failed`. The jobs that passed keep
what they made for 30 days (the scanned image, its SBOMs, the signed list), so the re-run publishes the
same image. Never move or delete the tag.

- **The gate refused because the dependency audit is more than 24 hours old:** run all jobs again,
  `gh run rerun <run id>` without `--failed`. The audit is a job that passed, so a re-run of the failed
  jobs does not repeat it, and the gate would refuse each time. Nothing is published at that point.
- **It failed before the image was copied to the registry:** nothing is published. Fix the cause when it
  is outside the repository (a registry or scanner that did not answer) and run it again; a cause in the
  tagged commit itself needs the next version.
- **It failed after the copy:** the image is published with no list of web files, SBOM or release page. A
  vault that already runs it shows "Cannot check" in the browser extension, because there is no signed
  list for its release, until the re-run completes. So run it again at once.
- **It failed while the GitHub Release was being made** and left a draft: the re-run stops at the draft
  and says so. Delete the draft, then run it again; only a draft may be deleted.

- **Only `packages` or `publish-packages` failed:** the vault is released, and only the npm packages are missing. Run
  the failed jobs again. When `packages` stops at the authors of a change, no re-run helps: it says what to do, and the
  packages come with the next version ([Shared packages](../design/shared-packages.md)).
- **The run waits at `publish-packages`:** it asks for your approval of the environment `npm-packages`. The next
  release waits until you approve or reject it ([At each release](../design/shared-packages.md#at-each-release)).

Never delete a published release. Where the repository's releases are immutable, its files cannot be
replaced and no release can be made again for its tag, so a published release that is wrong is followed
by the next patch version.

### Two releases the same day, before the older line has a branch

Tag the older release first and wait until its release run has finished publishing: its GitHub
Release exists, and `:vX.Y` and `:latest` resolve to its digest. Only then tag the newer release.
If the older release's run fails, [run it again](#when-a-release-run-fails) before tagging the newer one. Tagged the
other way round, or before the older run finishes, the older release leaves `:latest` on the
release before it until the newer one publishes.

### A fix on several lines

1. Prepare a candidate for each line the fix affects that receives security fixes (SECURITY.md):
   the newest line from `main`, any older line as `candidate/X.Y.N` from its `release/X.Y` branch.
   Run the full test run on every candidate.
2. Tag the older lines first. Their matrix is `main`'s plus their own new entry, the edge into it
   and an edge from it up to the newest release, without the advisory, and their notes say that a
   security fix is included and that its details are published with the newest line's release the
   same day. The validator requires that way up: every release that is not end-of-life must reach
   the newest one.
3. Tag the newest line last, within hours. Its release commit adds the advisory once, complete, with
   the fix on every line and the older releases' entries. Each older release's edge into a release
   the fix leaves affected becomes an edge to the newest line's fix: the validator refuses an edge
   that brings a fixed vulnerability back. Such an edge skips releases, so it must be at least as
   cautious as the route it replaces (the edge into the newest line from the older one, then that
   line up to the fix): a backup if any step needs one, irreversible if any step is, every step's
   conditions, and no release an upgrade must land on in between. `main` moves forward with it.
4. Bring each older branch's matrix back in line with `main`'s:

   ```bash
   git show origin/main:docs/upgrade-matrix.json > /tmp/main.json
   python3 .github/scripts/matrix_sync.py sync --main /tmp/main.json --branch docs/upgrade-matrix.json
   python3 .github/scripts/matrix_sync.py check /tmp/main.json docs/upgrade-matrix.json
   ```

A fix that only an older line needs (and that the browser extension therefore learns of only from the next release of
`main`: see [the status file](#the-status-file)) is followed, within the hour, by a commit to `main` that
changes nothing but the matrix: the documentation site, the in-app check and `dockvault.py` read
`main`'s matrix, so the release is not described anywhere until it lands there.

```bash
git show origin/release/X.Y:docs/upgrade-matrix.json > /tmp/line.json
python3 .github/scripts/matrix_sync.py sync --main docs/upgrade-matrix.json \
    --branch /tmp/line.json --output docs/upgrade-matrix.json
```

A release commit that adds references also shortens the old ones, after every other matrix edit:
`python3 .github/scripts/matrix_sync.py compact docs/upgrade-matrix.json`.

### After each release

Check, without logging in to the registry:

- `:vX.Y.Z`, `:vX.Y` and, for the highest release, `:latest` resolve to the digest the workflow
  scanned, and the image's version label and `VERSION` name the release;
- the release assets are attached: an SPDX SBOM for each platform, `upgrade.json`, which equals the
  matrix of the tagged commit, a VEX document only when the release holds a reviewed exception
  (see [supply-chain controls](../supply-chain-controls.md)), and the list of web files with its
  signature, which the release text names;
- GitHub's "latest release" is the highest version;
- `main`'s matrix declares every released tag, including this one;
- the upgrades page of the documentation site lists the new release, its edges and its advisories.
