#!/usr/bin/env bash
# For a practice run of the release workflow (release.yml started by hand), and nothing else.
#
#   practice_release.sh <file for the step's outputs>
#
# A release is a tag on main. A practice run comes before both, so this makes them in this checkout
# alone: an annotated tag for the version in VERSION, and origin/main moved to this commit, as it will
# be. The release gate then runs as it is, on what the release will be. Nothing is pushed, and the next
# fetch takes both away again, so it runs after the last one and just before the gate.
set -euo pipefail

if [ "${GITHUB_EVENT_NAME:-}" != workflow_dispatch ]; then
  echo "::error::this is not a practice run"
  exit 1
fi
tag="v$(cat VERSION)"
if git rev-parse --quiet --verify "refs/tags/${tag}" >/dev/null; then
  echo "::error::${tag} is already tagged. Practise on a commit whose VERSION is the next release."
  exit 1
fi
if ! git merge-base --is-ancestor refs/remotes/origin/main HEAD; then
  echo "::error::origin/main holds commits this one does not, so main could not be moved to it. Bring them in first."
  exit 1
fi
git -c user.name="Practice run" -c user.email="practice@example.invalid" \
  tag --annotate --no-sign --message "practice run, never pushed" "$tag" HEAD
git update-ref refs/remotes/origin/main HEAD
echo "ref=refs/tags/${tag}" >> "$1"
