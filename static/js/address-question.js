/**
 * "Is this your email address?": asked of an administrator to whose address the vault sends no link to choose a
 * password, until they have shown that it is theirs (app/core/unproven_address.py; GET /users/me says so under
 * ``email_waits``).
 *
 * Asked once after a sign-in, in the banner for notices (static/js/notice-banner.js), where people can have a link
 * for a new password mailed and the vault can send the code. Either answer ends the asking
 * (PUT /users/me/email/question); the same stands under Your account, Profile, until the address is confirmed. It
 * blocks nothing.
 *
 * AddressQuestion.afterSignIn()  a session has just begun on this page, or the page was loaded again.
 * AddressQuestion.draw(user)     the lines under the address in Your account, for the account as the server holds it.
 * AddressQuestion.reset()        the session ended.
 */
window.AddressQuestion = (function () {
    'use strict';

    const BANNER = 'address-question';
    let turn = 0;

    const day = (at) => new Date(at).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
    const banner = () => window.NoticeBanner;
    const box = () => document.getElementById('us-email-waits');

    // What the vault does with the address, in one sentence.
    function links(waits) {
        return (waits.from ? 'From ' + day(waits.from) + ' on, ' : 'Until you confirm it, ')
            + 'the vault sends no link for a new password there' + (waits.from ? ' until you have confirmed it.' : '.');
    }

    function changed(waits) {
        return waits.changed_at ? ' You changed it yourself on ' + day(waits.changed_at) + '.' : '';
    }

    const answered = () => apiRequest('/users/me/email/question', { method: 'PUT', silent: true });

    async function afterSignIn() {
        turn += 1;
        const mine = turn;
        if (!banner() || !currentUser || (currentUser.held_role || currentUser.role) !== 'admin') return;
        let me;
        try { me = await apiRequest('/users/me', { silent: true }); } catch (_) { return; }
        const waits = me && me.email_waits;
        if (mine !== turn || !waits || !waits.ask) return;
        banner().show({
            id: BANNER,
            text: 'Is ' + me.email + ' your email address?' + changed(waits) + ' ' + links(waits),
            linkText: 'Yes, confirm it',
            readText: 'Not now',
            onOpen: () => {
                banner().hide(BANNER);
                answered().catch(() => {});
                openUserSettingsModal('profile');
            },
            onRead: answered,
        });
    }

    function draw(user) {
        const place = box();
        if (!place) return;
        const waits = user && user.email_waits;
        // Left as it is while a code is awaited there: the window reads the account again as it opens.
        if (waits && place.dataset.address === user.email) return;
        place.replaceChildren();
        place.hidden = !waits;
        delete place.dataset.address;
        if (!waits) return;
        place.dataset.address = user.email;
        const said = document.createElement('p');
        said.className = 'form-help';
        said.textContent = 'Not confirmed yet.' + changed(waits) + ' ' + links(waits)
            + (waits.can_send ? ' If it is not yours, change it.'
                : ' This vault sends no email, so it cannot send you a code. Another administrator can confirm it.');
        place.appendChild(said);
        if (!waits.can_send || !window.Sso) return;
        place.append(...Sso.codeByEmail(user.email, 'us-email-waits', () => {
            draw(null);
            if (banner()) banner().hide(BANNER);
        }));
    }

    function reset() {
        turn += 1;
        if (banner()) banner().hide(BANNER);
        draw(null);
    }

    return { afterSignIn, draw, reset };
})();
