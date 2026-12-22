"""What an earlier release leaves behind when a deployment goes back to it for a while and then forward again.

0.40.0 knows neither the columns nor the tables 0.41.0 added, so it does not clear them where 0.41.0 would:

- an invitation it accepts or revokes keeps the full name and phone number written into it, which go nowhere then and
  outlive the account;
- an SFTP switch it turns on keeps the mark that an administrator had turned it off (app/core/sftp_switches.py);
- a person it adds to a group chat keeps their invitation to it (app/core/group_invites.py).

settle() puts these right at every start, in one transaction: a few statements that write only the rows concerned,
on the tables of accounts and invitations, and none where there is nothing to do.
"""
from __future__ import annotations


def _clear_details_of_ended_invitations(db) -> int:
    from sqlalchemy import or_
    from app.core.models import AccountInvitation as Invitation
    return db.query(Invitation).filter(
        or_(Invitation.full_name.isnot(None), Invitation.phone.isnot(None)),
        or_(Invitation.accepted_at.isnot(None), Invitation.revoked_at.isnot(None))).update(
            {Invitation.full_name: None, Invitation.phone: None}, synchronize_session=False)


def settle(db) -> list:
    """Put right what an earlier release left, and commit. Returns a line for each thing done, none where there was
    nothing to do."""
    from app.core import group_invites, sftp_switches
    done = ((_clear_details_of_ended_invitations(db), "Cleared the name and phone number kept in {} ended invitation(s)"),
            (sftp_switches.clear_while_on(db), "Cleared the mark of an administrator on {} SFTP switch(es) that are on"),
            (group_invites.clear_answered_by_an_earlier_release(db),
             "Deleted {} group invitation(s) of people who are in the group"))
    db.commit()
    return [line.format(count) for count, line in done if count]
