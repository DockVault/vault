"""The upgrade matrix as a release saw it before an advisory fixed later was added: for the release conditions modules
(tests/_release_conditions_*.py), whose before_the_release takes a later release out of the matrix of today."""

# The release from which the matrix's check asks an insecure release to name what is wrong with it
# (.github/scripts/upgrade_matrix.py, _VULN_LISTED_FROM).
LISTED_FROM = "0.28.0"


def _version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def without_later_advisories(matrix: dict, floor: str) -> None:
    """Take out of ``matrix``, in place, every advisory fixed in ``floor`` or later and each release's reference to it.
    A release from LISTED_FROM on that is left with no reference is secure again: the matrix's check let it be insecure
    only while it named what is wrong with it, so that is what it was before the advisory. A release before LISTED_FROM
    keeps what it says."""
    gone = {slug for slug, advisory in matrix.get("advisories", {}).items()
            if advisory.get("fixed_in") is not None and _version_key(advisory["fixed_in"]) >= _version_key(floor)}
    for slug in gone:
        del matrix["advisories"][slug]
    for version, entry in matrix["versions"].items():
        listed = entry.get("vulnerabilities")
        if not listed or not any(ref.get("advisory") in gone for ref in listed):
            continue
        kept = [ref for ref in listed if ref.get("advisory") not in gone]
        if kept:
            entry["vulnerabilities"] = kept
            continue
        del entry["vulnerabilities"]
        if _version_key(version) >= _version_key(LISTED_FROM):
            entry["support"] = dict(entry["support"], secure=True)
