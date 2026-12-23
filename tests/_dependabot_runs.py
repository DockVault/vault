"""The condition of the workflow jobs that Dependabot's own runs leave out (tests/test_dependabot_runs.py asks it for
each kind of run). It is false on a pull request only: a skipped job counts as passed, and a release publishes when
every job has passed."""

DEPENDABOTS = "github.event_name == 'pull_request' && github.triggering_actor == 'dependabot[bot]'"
NOT_DEPENDABOTS = "github.event_name != 'pull_request' || github.triggering_actor != 'dependabot[bot]'"
