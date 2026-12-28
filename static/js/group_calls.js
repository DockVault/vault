/*
 * Group calls (app/core/group_calls.py): audio and video calls among the people of a group conversation or a room's
 * channel, up to six at once.
 *
 * Each browser connects to each other one (a mesh), over WebRTC, or through the call relay where two cannot reach each
 * other; never through the vault's server. The server keeps who is in the call (each person's tab) and passes the setup
 * messages from one participant's tab to another's.
 *
 * Every call is encrypted from browser to browser (static/js/group_call_crypto.js), and a page that cannot do that is in
 * none and says why. A call has a mesh (call.mesh: its connections and their keys) and what is said about it (call.sign,
 * static/js/group_call_sign.js).
 *
 * - A group conversation shows a bar above its messages: start a call, or, while one goes on, a card with how many
 *   are in it and Join. The card can be put away (x) and comes back with the next call.
 * - The person who joins offers a connection to each person already in the call; the others answer. So for each two
 *   people exactly one side offers, and nobody's offers cross.
 * - A reload or a second window moves the person's place to the new tab; the others drop the old connection and take
 *   the new one's offer.
 * - Leaving (or closing the tab) closes every connection at once, so the relay frees what it held for them.
 * - A connection that drops (the network changed) is set up again with new network addresses after DISCONNECTED_MS.
 * - A pair that cannot connect (the side that offers has tried again MAX_RETRIES times; the side that answers has
 *   had no new offer for GIVE_UP_MS) says so on that person's tile, with a button that starts the pair over: a new
 *   connection from this side, which the other side takes in place of its own.
 * - Each connection a page makes has a number, higher than any before it, sent with each of its setup messages: an
 *   offer from a connection the other side has already closed (it crossed another offer on the way) is not applied,
 *   and one from a newer connection replaces the old one.
 *
 * Pictures are small (320x180 at 15 frames a second, at most about 250 kbit/s to each other person), as each browser
 * sends its picture once to each other person.
 *
 * One person at a time shows a screen (the server keeps who, once the browser has asked which screen; someone whose
 * page knows another person shows one is told at once). Share is said at once in the tab's word that it is there
 * (POST /chat/group-calls/{id}/alive), and Stop in the next one: the page stops capturing at once, and the server lets
 * the turn go within 15 s. So no request tells a screen shown from the tab's other words: not its path, its status
 * (a refusal comes in the answer) or its length (every word carries the same fields, padded to one length), and the
 * vault writes no line for them. The words come every 10 to 15 s, at a time drawn at random each time, counted from
 * the tab's last word, so a Share does not stand apart from a fixed beat either. It takes the camera's place
 * on each connection's picture line, so nothing is negotiated again and nobody sends both; at most 1280 wide, 5 frames
 * a second and about 500 kbit/s to each other person, marked as detail so text stays sharp. Every connection carries a
 * picture line from the start, open both ways while pictures are allowed, so someone who joined with sound only sees a
 * screen shown, and can show one.
 *
 * How each connection is doing (static/js/call_quality.js) is read every few seconds, in this browser only (nothing
 * is sent to the server or logged): each person's tile shows good, fair or poor, this person is told in plain words
 * when their own side struggles, and a connection whose upload or processor cannot keep up gets a smaller, slower
 * camera picture (a screen shown only a slower one) until it is good again.
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    const DEVICE = (() => {
        const a = new Uint8Array(12);
        crypto.getRandomValues(a);
        return Array.from(a, (b) => ('0' + b.toString(16)).slice(-2)).join('');
    })();
    const MAX_VIDEO_BITRATE = 250000;
    // A screen shown: sent once to each other person, so kept small (text stays sharp: it is marked as detail).
    const SCREEN_BITRATE = 500000;
    const SCREEN_FPS = 5;
    const SCREEN_WIDTH = 1280;
    // A picture fills its tile only when its shape (width over height) and the tile's differ by at most this
    // factor: filling then cuts away no more than two fifths of the picture (fitTile).
    const FILL_MOST = 5 / 3;
    // How long a replaced connection is given to free its relay allocations before the new one gathers its own.
    const RELEASE_MS = 1200;
    // A connection not up this long after an offer is offered again (the same offer while nobody has answered it, else
    // one with new network addresses), at most this many times in a row; a connection that comes up starts the count
    // again.
    const CONNECT_MS = 20000;
    const MAX_RETRIES = 3;
    // How often one offer is said again as it is, before one with new addresses takes its place.
    const SAID_AGAIN = 2;
    // A connection that dropped (the network changed: Wi-Fi to mobile, a cable pulled) and is still down after this
    // long is set up again with new network addresses by the side that offers, without waiting for the browser to
    // call it failed (about half a minute).
    const DISCONNECTED_MS = 4000;
    // The side that answers gives a pair up after this long without connecting or a new offer (the side that offers
    // offers again within two CONNECT_MS while it has retries left).
    const GIVE_UP_MS = 3 * CONNECT_MS;
    // Frames that arrive for the call this tab is joining, before the join's answer gives its id.
    const QUEUE_MAX = 200;
    // The waiting view (call_waiting.js). A place outside the call is given up just before the vault ends it, whether
    // this tab can go in is looked at so often, and one the vault did not hear is said again after this.
    const OUTSIDE_MS = 58000;
    const READY_LOOK_MS = 25;
    const ENTER_AGAIN_MS = 1000;
    // In the call, with its secret: the call is shown once sound of somebody has opened, or after this long; between
    // the browsers once everybody is heard, or after so long.
    const SOUND_MS = 3000;
    const PEOPLE_MS = 20000;
    // Somebody who is not heard yet has a tile after this long.
    const UNHEARD_MS = 3000;

    // The number of the last connection this page made (each setup message carries its connection's).
    let connections = 0;

    const G = {
        call: null,                 // the group call this tab is in
        bars: new Map(),            // bar node -> conversation id
        dismissed: new Set(),       // call ids whose card was put away
        cards: new Map(),           // conversation id -> {call} as last read
        asks: 0,                    // the number of the last question for a card
        told: new Map(),            // conversation id -> the question its card stands as told by
        config: null,
        endings: new Map(),         // calls this tab left, which the vault has not heard yet: id -> the repeated leave
        vaultAhead: null,           // how far the vault's clock is ahead of this page's (ms), as best known
        vaultReadings: [],          // the readings it is known from: { at: this page's steady clock, ahead }
        clockWindowMs: 120000,      // how long a reading counts
    };

    // ------------------------------------------------------------------ small helpers

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function icon(name) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon');
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function roundButton(cls, iconName, label, onClick) {
        const b = el('button', 'call-btn ' + (cls || ''));
        b.type = 'button';
        b.title = label;
        b.setAttribute('aria-label', label);
        b.appendChild(icon(iconName));
        if (onClick) b.addEventListener('click', onClick);
        return b;
    }

    function smallButton(cls, text, iconName, onClick) {
        const b = el('button', cls);
        b.type = 'button';
        if (iconName) b.appendChild(icon(iconName));
        if (text) b.appendChild(el('span', null, text));
        if (onClick) b.addEventListener('click', onClick);
        return b;
    }

    function api(path, options) {
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    function post(path, body) {
        return api(path, { method: 'POST', body: JSON.stringify(body || {}) });
    }

    function me() { return (typeof currentUser !== 'undefined' && currentUser) ? String(currentUser.id) : ''; }

    function toast(text, kind) { if (typeof showToast === 'function') showToast(text, kind || 'info'); }

    function chatSetting(name) {
        const S = window.Chat && window.Chat._state;
        const s = S && S.config && S.config.settings;
        return !!(s && s[name]);
    }

    function conversation(id) {
        const S = window.Chat && window.Chat._state;
        return (S && S.byId && S.byId.get(String(id))) || null;
    }

    function memberOf(conversationId, userId) {
        const c = conversation(conversationId);
        return (c && (c.members || []).find((x) => String(x.id) === String(userId))) || null;
    }

    function nameOf(conversationId, userId) {
        // The names are those on the call's list, for they are what people check.
        const call = G.call;
        const sealed = call && call.mesh && call.conversationId === String(conversationId);
        const listed = sealed && call.mesh.nameOf(String(userId));
        if (listed) return listed;
        const p = memberOf(conversationId, userId);
        return (p && p.username) || 'Someone';
    }

    function initials(name) {
        const parts = String(name || '?').split(/[\s._@-]+/).filter(Boolean);
        return ((parts[0] || '?')[0] + (parts[1] ? parts[1][0] : '')).toUpperCase();
    }

    // The vault's clock: each call record it sends says what its clock read as it was written. A record takes a moment
    // to arrive, so the largest difference seen is the closest to the true one: the largest of the readings of the
    // last two minutes (clockWindowMs), by this page's own steady clock, and at least the latest. Older readings are
    // let go, so a clock stepped since (the vault's set back, or this device's set forward) counts no more once the
    // page has read it again for that long; a call reads it at each of its records.
    function vaultMs(iso) {
        const d = !iso ? null : (typeof parseServerTime === 'function' ? parseServerTime(iso) : new Date(iso));
        const ms = d ? d.getTime() : NaN;
        return Number.isFinite(ms) ? ms : null;
    }

    function noteVault(call, info) {
        if (!info) return;
        const now = vaultMs(info.now);
        if (now !== null) {
            const at = performance.now();
            G.vaultReadings.push({ at, ahead: now - Date.now() });
            const last = G.vaultReadings.length - 1;
            G.vaultReadings = G.vaultReadings.filter((r, i) => i === last || at - r.at <= G.clockWindowMs);
            G.vaultAhead = Math.max(...G.vaultReadings.map((r) => r.ahead));
        }
        const begun = vaultMs(info.created_at);
        if (call && begun !== null && String(info.id) === String(call.id)) call.begunAt = begun;
    }

    // When the call began, on this page's clock: when the vault noted it begun, the same moment for everyone in it
    // whatever their own clocks say; until that is known, when this page joined.
    function startOf(call) {
        return call.begunAt != null && G.vaultAhead !== null ? call.begunAt - G.vaultAhead : call.startedAt;
    }

    function clock(seconds) {
        const s = Math.max(0, Math.floor(seconds));
        const m = Math.floor(s / 60);
        const r = s % 60;
        const h = Math.floor(m / 60);
        const two = (n) => (n < 10 ? '0' : '') + n;
        return h ? `${h}:${two(m % 60)}:${two(r)}` : `${m}:${two(r)}`;
    }

    async function loadConfig() {
        if (G.config && Date.now() - G.config._at < 5 * 60 * 1000) return G.config;
        const C = window.Calls;
        const read = await (C && C.configJustRead ? C.configJustRead() : api('/chat/calls/config'));
        const cfg = { ...read, _at: Date.now() };
        G.config = cfg;
        return cfg;
    }

    // The settings read again now (a call begun, a retry, a refusal): an administrator may have changed one since.
    // The last ones stay until the new ones are in (a connection made meanwhile reads them), and on a failed read.
    async function freshConfig(ask) {
        try {
            const N = window.CallConnection;
            const path = '/chat/calls/config';
            const cfg = await (ask ? ask(path) : N.within(N.ASK_MS, (signal) => api(path, { signal })));
            cfg._at = Date.now();
            G.config = cfg;
            return cfg;
        } catch (_) { return G.config || {}; }
    }

    // ------------------------------------------------------------------ the bar above a group conversation

    function attach(bar, conversationId) {
        if (!bar) return;
        if (!conversationId) { G.bars.delete(bar); bar.hidden = true; bar.replaceChildren(); return; }
        G.bars.set(bar, String(conversationId));
        renderBar(bar);
        refreshCard(String(conversationId));
    }

    function detach(bar) { G.bars.delete(bar); }

    function offered(conversationId) {
        const c = conversation(conversationId);
        return !!(c && c.kind === 'group' && chatSetting('group_calls') && chatSetting('calls'));
    }

    async function refreshCard(conversationId) {
        if (!offered(conversationId)) { G.cards.delete(conversationId); renderBars(conversationId); return; }
        // Asked at each change, and the answers do not come in that order: an older one would put a call that ended back.
        G.asks += 1;
        const asked = G.asks;
        const newest = () => {
            if (asked < (G.told.get(conversationId) || 0)) return false;
            G.told.set(conversationId, asked);
            return true;
        };
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(conversationId)}/group-call`);
            if (!newest()) return;
            if (out && out.call) G.cards.set(conversationId, out.call);
            else G.cards.delete(conversationId);
            if (out && out.call && G.call && G.call.outside) whoIsIn(G.call, out.call);
        } catch (e) {
            // Only by the vault's own word. Where it could not be reached (a Join lost on its way asks again here), the
            // call goes on for all this page knows, and its card with Join stays.
            if (e && e.status >= 400 && e.status < 500 && e.status !== 429 && newest()) G.cards.delete(conversationId);
        }
        renderBars(conversationId);
    }

    // While this tab has a call, nothing new makes a sound in any tab, and the person is taken to be at the page
    // (static/js/live.js).
    function tellLive() { if (window.Live) window.Live.inCall('group', !!G.call, !!G.call); }

    function renderBars(conversationId) {
        tellLive();
        G.bars.forEach((cid, bar) => { if (!conversationId || cid === conversationId) renderBar(bar); });
    }

    function renderBar(bar) {
        if (window.Follow && Follow.hold(bar, () => renderBar(bar))) return;
        const cid = G.bars.get(bar);
        bar.replaceChildren();
        if (!cid || !offered(cid)) { bar.hidden = true; return; }
        const card = G.cards.get(cid);
        const mine = G.call && G.call.conversationId === cid;
        bar.hidden = false;
        bar.className = 'group-call-bar';
        if (card && !mine && G.dismissed.has(card.id)) {
            // Put away: a quiet way back in.
            const back = smallButton('group-call-quiet', `Group call · ${card.people.length} in it`, 'users',
                () => { G.dismissed.delete(card.id); renderBars(cid); });
            back.title = 'Show the call';
            bar.appendChild(back);
            return;
        }
        if (card || mine) {
            const box = el('div', 'group-call-card');
            box.setAttribute('role', 'status');
            const ic = el('span', 'group-call-card-icon');
            ic.appendChild(icon(card && card.kind === 'video' ? 'video' : 'phone'));
            const words = el('div', 'group-call-card-words');
            const count = card ? card.people.length : (G.call ? G.call.people.size + 1 : 1);
            const coming = mine && !!G.call.wait;
            const title = el('div', 'group-call-card-title', coming ? 'You are joining this group call'
                : mine ? 'You are in this group call' : 'A group call is going on');
            title.appendChild(previewMark());
            words.appendChild(title);
            const names = card ? card.people.map((p) => (String(p.user_id) === me() ? 'You' : nameOf(cid, p.user_id))) : [];
            words.appendChild(el('div', 'group-call-card-sub',
                `${count} of ${(card && card.max_people) || 6}` + (names.length ? ' · ' + names.join(', ') : '')));
            box.append(ic, words);
            const acts = el('div', 'group-call-card-actions');
            if (mine) {
                if (!coming) acts.appendChild(smallButton('btn btn-sm btn-secondary', 'Open', 'maximize', () => expand()));
                acts.appendChild(smallButton('btn btn-sm btn-danger', 'Leave', 'phone-off', () => leave()));
            } else {
                const full = card.people.length >= (card.max_people || 6);
                const join = (kind) => smallButton('btn btn-sm ' + (kind === 'video' ? 'btn-secondary' : 'btn-primary'),
                    kind === 'video' ? 'Join with video' : 'Join', kind === 'video' ? 'video' : 'phone',
                    () => joinCall(cid, card, kind));
                const a = join('audio');
                a.disabled = full;
                acts.appendChild(a);
                if (!G.config || G.config.video !== false) {
                    const v = join('video');
                    v.disabled = full;
                    acts.appendChild(v);
                }
                if (full) acts.appendChild(el('span', 'group-call-card-full', 'Full'));
                const close = smallButton('chat-tool group-call-dismiss', null, 'x', () => { G.dismissed.add(card.id); renderBars(cid); });
                close.title = 'Put away';
                close.setAttribute('aria-label', 'Put away the call card');
                acts.appendChild(close);
            }
            box.appendChild(acts);
            bar.appendChild(box);
            return;
        }
        const start = el('div', 'group-call-start');
        start.appendChild(smallButton('btn btn-sm btn-secondary group-call-start-btn', 'Start a group call', 'phone',
            () => startCall(cid, 'audio')));
        if (!G.config || G.config.video !== false) {
            start.appendChild(smallButton('btn btn-sm btn-ghost group-call-start-btn', 'With video', 'video',
                () => startCall(cid, 'video')));
        }
        start.appendChild(previewMark());
        bar.appendChild(start);
    }

    // Group calls are a preview: said beside the start buttons and on the card.
    function previewMark() {
        const m = el('span', 'group-call-preview', 'Preview');
        m.title = 'Group calls are a preview. Without a media server, up to 6 people can take part.';
        return m;
    }

    // ------------------------------------------------------------------ media

    // The camera, asked for at about 180 lines (a tile is small): on a phone or tablet by height only, in no shape
    // (asked for a wide picture, a phone held upright cuts its upright one to a wide one, which looks zoomed in);
    // elsewhere a wide picture, as webcams give.
    function cameraAsk(more) {
        const touch = !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
        const size = touch ? { height: { ideal: 180 } } : { width: { ideal: 320 }, height: { ideal: 180 } };
        return Object.assign(size, more || {});
    }

    async function getMedia(video) {
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            throw new Error('This browser cannot make calls here. Calls need a secure (https) address.');
        }
        const audio = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
        try {
            return await navigator.mediaDevices.getUserMedia({
                audio,
                video: video ? cameraAsk({ frameRate: { ideal: 15, max: 15 } }) : false,
            });
        } catch (e) {
            if (video && e && (e.name === 'NotFoundError' || e.name === 'OverconstrainedError')) {
                toast('No camera was found: you join with sound only.', 'info');
                return getMedia(false);
            }
            if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) {
                // The camera refused (the microphone may still be allowed): join with sound only.
                if (video) {
                    let sound;
                    try { sound = await getMedia(false); } catch (_) {
                        throw new Error('The browser was not allowed to use your microphone or camera. Allow them in the address bar and try again.');
                    }
                    toast('The browser was not allowed to use your camera: you join with sound only.', 'info');
                    return sound;
                }
                throw new Error('The browser was not allowed to use your microphone. Allow it in the address bar and try again.');
            }
            if (video) {
                // The camera would not open (another app is using it: NotReadableError, AbortError): join with sound
                // only, if the microphone opens.
                const sound = await getMedia(false);
                toast('Your camera could not be opened (another app may be using it): you join with sound only.', 'info');
                return sound;
            }
            if (e && e.name === 'NotFoundError') throw new Error('No microphone was found.');
            throw new Error('The microphone could not be opened.');
        }
    }

    function stopStream(stream) {
        if (stream) stream.getTracks().forEach((t) => { try { t.stop(); } catch (_) { /* gone */ } });
    }

    // A microphone or camera unplugged (or taken by another program) during the call. The microphone: another one,
    // if the browser has one, takes its place on every connection; else the others see this side muted. The camera:
    // the picture stops. Each time the page says so. (A track this page stops itself fires nothing.)
    function watchDevice(call, track) {
        track.addEventListener('ended', () => deviceGone(call, track));
        ['mute', 'unmute'].forEach((e) => track.addEventListener(e, () => { if (G.call === call) sendState(call); }));
    }

    async function deviceGone(call, track) {
        if (G.call !== call || !call.local.getTracks().includes(track)) return;
        call.local.removeTrack(track);
        if (track.kind === 'video') {
            swapPicture(call);
            call.camOn = false;
            if (call.camBtn) call.camBtn.hidden = true;
            sendState(call);
            render(call);
            toast('Your camera was disconnected: the call goes on with sound.', 'info');
            return;
        }
        sendState(call);
        const fresh = await anotherMic(call);
        if (G.call !== call) return;
        if (fresh) {
            toast('Your microphone was disconnected: the call goes on with another one.', 'info');
        } else {
            call.muted = true;
            toast('Your microphone was disconnected, and the browser has no other one. Once one is back, press Unmute.',
                'error');
        }
        speak(call);
        sendState(call);
        if (call.mesh) call.mesh.sends();
        render(call);
    }

    // The browser's microphone, taken into the call, or null. Muted as the call is: a new one is never open on its own.
    async function anotherMic(call) {
        if (call.micOpening) return null;
        call.micOpening = true;
        let fresh = null;
        try {
            const s = await navigator.mediaDevices.getUserMedia({
                audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
            fresh = s.getAudioTracks()[0] || null;
        } catch (_) { fresh = null; } finally { call.micOpening = false; }
        if (G.call !== call) { if (fresh) fresh.stop(); return null; }
        if (!fresh) return null;
        fresh.enabled = !call.muted;
        call.local.addTrack(fresh);
        watchDevice(call, fresh);
        return fresh;
    }

    // The call's microphone (or none) on the sound line of every connection. The line is open both ways also while
    // nothing is on it, so a microphone that comes later is heard at once, by those met meanwhile too.
    function speak(call) {
        if (call.mesh) { call.mesh.sends(); return; }
        const mic = call.local.getAudioTracks()[0] || null;
        call.people.forEach((peer) => {
            const t = lineOf(peer, 'audio');
            if (t && t.sender.track !== mic) t.sender.replaceTrack(mic).catch(() => {});
        });
    }

    // A picture is allowed while video calls or showing a screen are on (the server refuses one with both off).
    function pictureAllowed(cfg) {
        const c = cfg || G.config || {};
        return c.video !== false || c.screen_share !== false;
    }

    // Whether this browser can show a screen: phones have no getDisplayMedia (they watch one shown).
    function canShowScreen() {
        return !!(navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === 'function');
    }

    // Whether a screen shown would reach everyone: each connection's picture line was agreed able to send. With video
    // and showing a screen both off when a connection was made, its line only receives (the server refuses one that
    // sends), and turned on later, nothing negotiates it again; nor does a connection coming back after a moment's
    // drop, so one not connected just now counts too. Only a connection not agreed yet is left out, as it is agreed
    // as pictures are allowed now; unless this side offered it, and offered a line that only receives (made while
    // pictures were off): its answer, and the offers made again on the way, keep it so.
    const SCREEN_TOO_LATE = 'Showing a screen was turned on after this call began: leave and join again to show one.';
    function linesCanSend(call) {
        return Array.from(call.people.values()).every((peer) => {
            const t = pictureLine(peer);
            const offeredReceiving = !!t && peer.offerer && (t.direction === 'recvonly' || t.direction === 'inactive');
            if (!t || !t.currentDirection) return !peer.connected && !offeredReceiving;
            return t.currentDirection === 'sendrecv' || t.currentDirection === 'sendonly';
        });
    }

    // Whether a session description sends a picture: an open video line that sends (as the server reads it).
    function sendsPicture(sdp) {
        let video = false, open = false, dir = null, sending = false;
        const close = () => { if (video && open && (dir === null || dir === 'sendrecv' || dir === 'sendonly')) sending = true; };
        String(sdp || '').split(/\r?\n/).forEach((raw) => {
            const line = raw.trim();
            if (line.startsWith('m=')) {
                close();
                const parts = line.slice(2).split(/\s+/);
                video = parts[0] === 'video';
                open = parts[1] !== '0';
                dir = null;
            } else if (line === 'a=bundle-only') {
                open = true;
            } else if (/^a=(sendrecv|sendonly|recvonly|inactive)$/.test(line)) {
                dir = line.slice(2);
            }
        });
        close();
        return sending;
    }

    // Video calls, or showing a screen, turned off during the call (``cfg``: the settings as read again). Video off:
    // the camera stops, and a screen shown goes on. Both off: the screen stops too, and no connection sends a picture
    // any more (the server refuses a setup message that would). The call goes on with sound.
    function stopPictures(call, cfg) {
        if (G.call !== call) return;
        const c = cfg || G.config || {};
        const pictures = pictureAllowed(c);
        if (!pictures && call.sharing) stopScreen(call, 'Showing a screen was turned off on this vault.');
        if (!pictures) {
            call.people.forEach((peer) => {
                const t = pictureLine(peer);
                if (!t) return;
                if (t.sender.track && !call.mesh) t.sender.replaceTrack(null).catch(() => {});
                t.direction = 'recvonly';
            });
            if (call.mesh) call.mesh.sends();
        }
        const cams = c.video === false ? call.local.getVideoTracks() : [];
        if (!cams.length) return;
        cams.forEach((t) => { try { t.stop(); } catch (_) { /* gone */ } call.local.removeTrack(t); });
        call.camOn = false;
        if (call.camBtn) call.camBtn.hidden = true;
        if (pictures) swapPicture(call);
        sendState(call);
        render(call);
        toast('Video calls were turned off on this vault: the call goes on with sound.', 'info');
    }

    // ------------------------------------------------------------------ joining and leaving

    async function startCall(conversationId, kind, as) {
        // Starting where a call goes on joins it: that call's id, when the card knows it.
        const known = (G.cards.get(String(conversationId)) || {}).id || null;
        const path = `/chat/conversations/${encodeURIComponent(conversationId)}/group-call`;
        return enter(conversationId, kind, (keys) => press(path, { kind, device: DEVICE, ...keys }), known, as);
    }

    // A group call's start rang as a notice on this device (static/js/push.js): joining it, on this device or another
    // of the person's, or learning that it has ended, closes that notice.
    function closeNotice(id) {
        if (id && window.Push && typeof window.Push.closeCall === 'function') {
            try { window.Push.closeCall(id); } catch (_) { /* nothing shown */ }
        }
    }

    // Given up when it hangs (CallConnection.within): the person is told, and can press again.
    function press(path, body) {
        const N = window.CallConnection;
        return N.within(N.PRESS_MS, (signal) => api(path, { method: 'POST', body: JSON.stringify(body), signal }));
    }

    async function joinCall(conversationId, card, kind) {
        return enter(conversationId, kind, (keys) => press(`/chat/group-calls/${encodeURIComponent(card.id)}/join`,
            { device: DEVICE, ...keys }), card.id);
    }

    // ------------------------------------------------------------------ the call's encryption

    // What this page does for the connections of ``call`` (static/js/group_call_crypto.js), which decide who
    // is connected to, with which keys, and what goes out.
    function sealedPage(call) {
        const own = (peer) => G.call === call && call.people.get(peer.userId) === peer;
        return {
            me: me(), device: DEVICE,
            readList: () => call.line.ask(`/chat/group-calls/${encodeURIComponent(call.id)}/keys?device=${DEVICE}`),
            make: (person, device, offers, certificate) => addPeer(call, person, device, offers, certificate),
            // Mostly to make the pair anew: what is known of them stays, so one who is muted is not shown speaking until
            // their page says so again. It goes when they do (onLeft), or come from another tab (onJoined).
            drop: (person, peer) => {
                const known = call.known.get(person);
                if (own(peer)) releasePeer(call, person); else closePeer(peer);
                if (known) call.known.set(person, known);
            },
            // A closed connection frees what the relay held for it before the next one asks for its own.
            rests: (person) => RELEASE_MS - (Date.now() - (call.released.get(person) || 0)),
            send: (peer, data) => send(call, peer, data),
            lines(peer) {
                peer.pc.addTransceiver('audio', { direction: 'sendrecv', streams: [call.voice] });
                peer.pc.addTransceiver('video', pictureAllowed()
                    ? { direction: 'sendrecv', streams: [call.local], sendEncodings: [pictureLimits(call)] }
                    : { direction: 'recvonly' });
            },
            async open(peer, sdp) {
                await readPictures(call, sdp);
                for (const t of peer.pc.getTransceivers()) {
                    const picture = t.receiver.track.kind === 'video';
                    if (t.sender.setStreams) t.sender.setStreams(picture ? call.local : call.voice);
                    const ends = picture && !pictureAllowed();
                    if (ends && /^send/.test(t.currentDirection || '')) await peer.link.empties('video');
                    t.direction = ends ? 'recvonly' : 'sendrecv';
                }
            },
            outgoing: () => ({
                audio: call.local.getAudioTracks()[0] || null, video: outgoingPicture(call),
                shows: call.sharing && call.screen ? 'screen' : 'camera',
            }),
            isOn: (track) => (track.kind === 'audio' ? !call.muted
                : call.camOn || !call.local.getVideoTracks().includes(track)),
            sending(peer) {
                const t = own(peer) && pictureLine(peer);
                if (t && outgoingPicture(call)) limitPicture(call, t.sender, peer);
            },
            offered(peer) { peer.offeredAt = Date.now(); watchConnect(call, peer); },
            answered(peer) { if (!peer.connected) watchAnswered(call, peer); },
            // Not into a network that is gone: again as the app's socket opens.
            again: (peer) => { if (!call.lost || call.line.ready()) newAddresses(call, peer); },
            // The offer nobody has answered, as it is; a new one when it was said often enough.
            saysAgain: (peer) => {
                if (!sayAgain(call, peer) && (!call.lost || call.line.ready())) newAddresses(call, peer);
            },
            asks: () => { alive(call); },
            // What a media room needs of this page (static/js/media_room.js).
            room() {
                const path = `/chat/group-calls/${encodeURIComponent(call.id)}`;
                const ask = (to, body) => call.line.ask(path + to,
                    { method: 'POST', body: JSON.stringify({ device: DEVICE, ...body }) });
                return {
                    // The passage names the session as the app's own socket does: by its id, never by its token.
                    where: () => ({
                        url: `${window.location.origin.replace(/^http/, 'ws')}${path}/media`,
                        token: `${sessionIdOf(authToken)}.${DEVICE}`,
                    }),
                    limits() {
                        const { maxBitrate, maxFramerate } = pictureLimits(call);
                        return { maxBitrate, maxFramerate };
                    },
                    sending: (sender) => limitPicture(call, sender),
                    keys: (data) => ask('/keys', { data }).catch((e) => {
                        throw Object.assign(new Error('not taken'), { status: e && e.status, wait: e && e.retryAfterMs });
                    }),
                    silent: () => ask('/media/silent'),
                };
            },
            changed() {
                if (G.call !== call || call.outside) return;
                looksIn(call);
                // A call that goes through the media server from the start never has a direct connection come up, and
                // one that never reaches that server has to say so.
                if (call.mesh.way) watchLink(call);
                call.sign.stands(call.mesh.each, call.mesh.whole);
                render(call);
                dock(call);
            },
            listed() {
                call.sign.listed(call.mesh.shown());
                notYet(call, call.mesh.each);
                call.wasListed = true;
            },
            stop: (why) => stopFor(call, why),
        };
    }

    // The worker is loaded and tried, and this tab's keys made, before the microphone is asked for. What goes with the
    // start or join, or null: then there is no use going on, and it was said why.
    async function openSealed(call, known) {
        const { CallCrypto, GroupCallCrypto, GroupCallSign } = window;
        try {
            call.mesh = await GroupCallCrypto.Mesh.open(sealedPage(call));
            const keys = await call.mesh.speaks(known);
            if (!keys) throw new Error('no keys');
            call.sign = new GroupCallSign.People((data) => post(`/chat/group-calls/${encodeURIComponent(call.id)}/keys`,
                { device: DEVICE, data }), () => joinAgain(call));
            call.sign.ready(call.mesh.tab, () => call.mesh.settled());
            return keys;
        } catch (e) {
            if (G.call === call) toast(e instanceof CallCrypto.CannotCall ? e.message : CallCrypto.NO_FILE, 'error');
            return null;
        }
    }

    // Out of the call and in again, with new keys: this page's own are of no use any more.
    async function joinAgain(call) {
        if (G.call !== call) return;
        const as = asWas(call);
        await leave();
        startCall(call.conversationId, call.kind, as);
    }

    // How somebody was in the call. Joining it again never turns on a microphone or a camera they had turned off. Ended
    // before the browser had given either, it is as they came into it.
    const asWas = (call) => (call.local ? { muted: call.muted, camOn: call.camOn } : call.as);

    function dropKeys(call) {
        if (call.wait) call.wait.close();
        call.wait = null;
        if (call.mesh) call.mesh.close();
        if (call.sign) call.sign.close();
    }

    // Nothing goes out any more, and the page says why until that is read.
    function stopFor(call, why) {
        if (G.call !== call) return;
        const as = asWas(call);
        leave();
        document.body.appendChild(window.GroupCallSign.ended(why,
            () => startCall(call.conversationId, call.kind, as)));
    }

    // ------------------------------------------------------------------ the way into a call

    // What the person sees until they are in and hear the others (static/js/call_waiting.js).
    function waits(call, picture) {
        const title = (conversation(call.conversationId) || {}).title || 'Group call';
        call.wait = new window.CallWaiting.View({
            title, initials: initials('You'), mute: () => toggleMute(call), camera: () => toggleCam(call),
            leave: () => leave(), again: () => joinAgain(call), goIn: () => goesIn(call),
        });
        call.wait.shows({ local: null, muted: call.muted, camOn: false, picture });
        whoIsIn(call, G.cards.get(call.conversationId));
    }

    function whoIsIn(call, info) {
        const others = ((info && info.people) || []).map((p) => String(p.user_id)).filter((id) => id !== me());
        if (call.wait) call.wait.people(others.map((id) => nameOf(call.conversationId, id)));
    }

    // Outside the call: the vault has kept a place, which hears nothing and is on nobody's list. Once the way to the
    // media server stands this tab says that it is ready, and is in. The vault's answer, as to a join; null when this
    // attempt is over.
    async function outside(call, info) {
        call.outside = true;
        call.wait.to('connects');
        whoIsIn(call, info);
        call.mesh.waits(info);
        const until = performance.now() + OUTSIDE_MS;
        const rest = (ms) => new Promise((go) => { setTimeout(go, ms); });
        for (;;) {
            await rest(READY_LOOK_MS);
            if (G.call !== call) return null;
            if (performance.now() >= until) { notIn(call, 'late', call.wait.trouble); return null; }
            if (!call.mesh.ready) continue;
            // What came before is in the answer's list.
            call.queue.length = call.moves.length = 0;
            call.entering = true;
            try {
                const out = await call.line.ask(`/chat/group-calls/${encodeURIComponent(call.id)}/enter`,
                    { method: 'POST', body: JSON.stringify({ device: DEVICE }) });
                if (G.call !== call) return null;
                call.outside = false;
                return out;
            } catch (e) {
                if (G.call !== call) return null;
                const again = !e || !e.status || e.status >= 500 || e.status === 429;
                if (!again) { notIn(call, 'refused', e.message); return null; }
                await rest(ENTER_AGAIN_MS);
            } finally { call.entering = false; }
        }
    }

    // It came to nothing: nothing is open any more, and the page says why until that is read.
    function notIn(call, why, text) {
        if (G.call !== call) return;
        const as = asWas(call);
        finish(call);
        document.body.appendChild(window.GroupCallSign.ended(why,
            () => startCall(call.conversationId, call.kind, as), text));
        refreshCard(call.conversationId);
    }

    // Something of theirs has opened here; or they are connected, and muted or without a microphone.
    const opened = (one) => one.connected && !!one.peer && !!one.peer.shows.audio;
    const heardOf = (one) => opened(one) || (one.connected && !!one.peer && !one.peer.state.mic);

    // In the call and not shown it yet: whether it is time to.
    function looksIn(call) {
        const { wait, mesh } = call;
        if (G.call !== call || !wait || call.outside || !mesh || !call.wasListed) return;
        const { each } = mesh;
        // Between browsers: with whom something is wrong there is nothing to wait for, and their tile says what.
        const missing = each.filter((one) => !heardOf(one) && (mesh.way || !one.wrong));
        if (missing.length && mesh.way && mesh.way !== 'moves') {
            wait.to(mesh.holds ? 'sound' : 'secret');
            if (!mesh.holds || (wait.lasts < SOUND_MS && !each.some(opened))) return;
        } else if (missing.length) {
            wait.to('people', missing.map((one) => one.shown));
            if (wait.lasts < PEOPLE_MS) return;
        }
        goesIn(call);
    }

    // The call itself, in place of the waiting view.
    function goesIn(call) {
        if (G.call !== call || !call.wait || !call.root) return;
        const focus = call.wait.root.contains(document.activeElement);
        call.wait.close();
        call.wait = null;
        call.root.hidden = false;
        if (focus) call.leaveBtn.focus();
        renderBars(call.conversationId);
        render(call);
        dock(call);
    }

    // Who is on the list and not heard yet has no tile, for a while: { came, connecting }, the people who came after
    // this person, and those who were there before.
    function notYet(call, each) {
        const now = performance.now();
        const not = { came: [], connecting: [] };
        call.due = Infinity;
        each.forEach((one) => {
            const seen = call.seen.get(one.name) || { at: now, before: !call.wasListed, shown: false };
            call.seen.set(one.name, seen);
            seen.shown = seen.shown || heardOf(one) || !!one.wrong || now - seen.at >= UNHEARD_MS;
            if (seen.shown) return;
            not[seen.before ? 'connecting' : 'came'].push(one);
            call.due = Math.min(call.due, seen.at + UNHEARD_MS);
        });
        return not;
    }

    // "Ben is joining": who waits outside, and who is on the list (``people``) and not heard yet.
    function sayComing(call, not, people) {
        const { listed } = window.CallWaiting;
        const names = not.came.map((one) => one.shown);
        call.joining.forEach((id) => {
            if (!people.has(id)) names.push(nameOf(call.conversationId, id));
        });
        const words = [];
        if (names.length) words.push(`${listed(names)} ${names.length === 1 ? 'is' : 'are'} joining`);
        if (not.connecting.length) words.push(`Connecting to ${listed(not.connecting.map((one) => one.shown))}`);
        const text = words.join(' · ');
        if (call.comingNode.textContent !== text) call.comingNode.textContent = text;
    }

    // ``known``: the id of the call joined, when known before the answer (a tab closed while the join is on its way
    // still says it leaves). ``as``: how they were in the call they join again (asWas).
    async function enter(conversationId, kind, request, known, as) {
        if (G.call) { toast('You are in a group call already.'); expand(); return; }
        if (window.Calls && window.Calls.inCall && window.Calls.inCall()) { toast('You are in a call already.'); return; }
        // The settings read now, not those of the last minutes: an administrator may have just hidden network
        // addresses in calls, and the call begins with that. The last ones stay only when the read fails (none: the
        // call is not begun).
        const cfg = await freshConfig();
        // Join pressed again (or another call begun) while the settings were read: the attempt begun first goes on,
        // and this one goes no further. Both would set up the call, and the connections of the one replaced would be
        // left open, held by nothing.
        if (G.call) return;
        if (window.Calls && window.Calls.inCall && window.Calls.inCall()) { toast('You are in a call already.'); return; }
        if (!cfg.available) { toast(cfg.reason || 'Calls are not available.', 'error'); return; }
        // A page that cannot encrypt a call makes none, and takes part in none.
        const why = window.CallCrypto ? window.CallCrypto.lacks()
            : 'Calls cannot start: a file is missing. Tell your administrator.';
        if (why) { toast(why, 'error'); return; }
        const before = document.getElementById('group-call-ended');
        if (before) before.remove();
        const wantVideo = kind === 'video' && cfg.video !== false;
        // The same call joined from its card: muted as they were in it. The camera is what the button pressed says.
        if (!as && known && G.was && G.was.id === String(known)) as = { muted: G.was.muted, camOn: true };
        const call = {
            id: null, conversationId: String(conversationId), kind, people: new Map(), local: null, as: as || null,
            muted: !!as && as.muted,
            camOn: false, ice: cfg.ice_servers || [], timers: [], startedAt: Date.now(), view: 'full', root: null,
            tiles: new Map(), selfTile: null, gen: Math.random(), released: new Map(), early: new Map(),
            queue: [], queueFull: false, warned: false, moves: [], sharing: false, screen: null, screenBusy: false,
            // By person: what their page last said of their microphone and picture, how often the connection to them
            // was made anew (renewalsOf), and their setup messages, dealt with one after another (onSignal).
            known: new Map(), renewals: new Map(), turns: new Map(),
            pendingScreen: null, wordTimer: null, wordEvery: 15000, line: window.CallConnection.line(api),
            // The last screen someone else stopped showing ({ userId, at }, from their page), and who shows one by the
            // vault's last answer to this tab ({ userId, at }): the vault lets a turn go with the sharer's next word.
            screenEnded: null, vaultSharer: null,
            // The calls of this conversation told as ended while the answer was on its way.
            ended: new Set(),
            // When the last connection with another person went down (linked).
            lastLinked: 0,
            // Network addresses hidden when the call began, or since (the answers to the join and to each word that
            // the tab is there say so): every connection of this call made from then on goes through the relay,
            // whatever the settings read later say (or while they are read again).
            relayOnly: !!cfg.relay_only,
            // The stream the voice goes out in to everyone, apart from the picture's (local). A browser keeps the
            // sound and the picture of one stream in step: on a slow upload the picture waits to be sent, and the
            // voice waited with it, late by as long. In a call the voice comes first; the picture may show a moment
            // after it.
            voice: new MediaStream(),
            // The connections with their keys, and what is said about them.
            mesh: null, sign: null,
            // The waiting view while it stands; whether this tab waits outside, and its word that it is ready is on its
            // way; who else waits outside; since when each on the list is there, and whether they have a tile.
            wait: null, outside: false, entering: false, joining: new Set(), seen: new Map(), wasListed: false,
            due: Infinity,
        };
        G.call = call;
        waits(call, wantVideo);
        renderBars(call.conversationId);           // Leave, at once: the browser may take a while to ask
        const keys = await openSealed(call, known);
        if (!keys || G.call !== call) {
            dropKeys(call);
            if (G.call === call) G.call = null;
            renderBars(call.conversationId);
            return;
        }
        if (call.wait) call.wait.to('asks');
        try {
            call.local = await getMedia(wantVideo);
        } catch (e) {
            dropKeys(call);
            if (G.call === call) G.call = null;
            toast(e.message, 'error');
            renderBars(call.conversationId);
            return;
        }
        // Left (or another call begun) while the browser asked for the microphone: this attempt goes no further.
        if (G.call !== call) { dropKeys(call); stopStream(call.local); return; }
        call.camOn = call.local.getVideoTracks().length > 0 && (!as || as.camOn);
        call.local.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
        call.local.getVideoTracks().forEach((t) => { t.enabled = call.camOn; });
        call.local.getTracks().forEach((t) => watchDevice(call, t));
        renderBars(call.conversationId);
        if (call.wait) call.wait.to('begins');
        render(call);
        let out;
        // A leave of this conversation's call that the vault has not heard yet would take this join's place away again:
        // heard first, or given up (this tab's place is then the one it had).
        const left = Array.from(G.endings.values()).filter((end) => end.conversationId === call.conversationId);
        if (left.length) {
            await soon(left, 3000);
            left.forEach((end) => end.stop());
            if (G.call !== call) { stopStream(call.local); return; }
        }
        try {
            call.asked = known || null;
            out = await request(call.wait ? { ...keys, waits: true } : keys);
        } catch (e) {
            dropKeys(call);
            if (G.call === call) G.call = null;
            tellLive();
            stopStream(call.local);
            const lost = !e || !e.status;
            toast(lost ? `The vault could not be reached, so the call was not ${known ? 'joined' : 'started'}.`
                : e.message || 'The call could not be joined.', 'error');
            // It may have got there and only its answer not: the place it took would stand empty until it goes silent.
            if (lost && known) sayLeft(known, call.conversationId);
            refreshCard(call.conversationId);
            return;
        }
        if (G.call !== call) {
            // Given up while the join was on its way: its place is left. Not when this tab has begun another attempt
            // in the same conversation meanwhile: the place is this tab's, that attempt holds it, and the leave would
            // end it.
            const again = G.call && G.call.conversationId === call.conversationId;
            if (out && out.call && !again) sayLeft(out.call.id, call.conversationId);
            dropKeys(call);
            stopStream(call.local);
            return;
        }
        call.id = out.call.id;
        closeNotice(call.id);          // taken now: until the join had got there, the notice was a way into the call
        noteVault(call, out.call);
        // A vault that does not know this kind of call leaves it out of its answer: it would be one without keys.
        if ((out.call.media || {}).v !== window.CallCrypto.VERSION) {
            toast(window.CallCrypto.OLD_PAGE, 'error');
            leave();
            return;
        }
        // Ended while the answer was on its way (a room's channel deleted meanwhile ends the call started in it, and
        // its end can be told before the start's answer comes): closed now, not when the first alive request finds
        // the call gone.
        if (call.ended.has(String(call.id))) {
            finish(call);
            G.cards.delete(call.conversationId);
            refreshCard(call.conversationId);
            return;
        }
        if (out.relay_only) call.relayOnly = true;
        relayGiven(call, out);
        G.dismissed.delete(call.id);
        call.wordEvery = (out.call.alive_seconds || 15) * 1000;
        nextWord(call);
        if (out.call.you_wait) {
            out = await outside(call, out.call);
            if (!out) return;
            noteVault(call, out.call);
            if (out.relay_only) call.relayOnly = true;
            relayGiven(call, out);
        }
        call.calling = out.call.people.length === 1 && String(out.call.started_by) === me();
        buildStage(call);
        // The one who joins offers to each person on the call's list.
        call.mesh.begin(out.call, out.list);
        call.moves.splice(0).forEach((ev) => {
            if (ev.call_id === call.id && ev.call_event === 'joined') onJoined(ev);
        });
        // Read often, written only when it changes: each person sees a new second within a tenth of one.
        call.timers.push(setInterval(() => tick(call), 100));
        if (window.CallQuality) call.timers.push(setInterval(() => quality(call), window.CallQuality.INTERVAL_MS));
        G.cards.set(call.conversationId, out.call);
        renderBars(call.conversationId);
        render(call);
        // What came for this call while the join was on its way (an offer from someone who joined just after).
        call.queue.splice(0).forEach((ev) => { if (ev.call_id === call.id) dispatch(ev); });
    }

    // This tab's leaving, said until the vault has heard it (CallConnection.insist): else the others keep its place,
    // and whoever shows a screen from it, until it goes silent.
    function sayLeft(id, conversationId) {
        const key = String(id);
        if (G.endings.has(key)) return G.endings.get(key);
        const end = window.CallConnection.insist((signal) => api(`/chat/group-calls/${encodeURIComponent(key)}/leave`,
            { method: 'POST', body: JSON.stringify({ device: DEVICE }), signal }));
        end.conversationId = conversationId;
        G.endings.set(key, end);
        end.answered.then(() => { if (G.endings.get(key) === end) G.endings.delete(key); });
        return end;
    }

    // Until each of these leaves is answered, or this long.
    function soon(leaves, ms) {
        return Promise.race([Promise.all(leaves.map((end) => end.answered)),
            new Promise((go) => { setTimeout(go, ms); })]);
    }

    async function leave(why) {
        const call = G.call;
        if (!call) return;
        finish(call);
        // Left while the join is on its way: the place it takes is left too (a call just started has no id yet).
        const id = call.id || call.asked;
        if (id) {
            const end = sayLeft(id, call.conversationId);
            await soon([end], 4000);
        }
        if (why) toast(why, 'info');
        refreshCard(call.conversationId);
    }

    function finish(call) {
        if (G.call !== call) return;
        dropKeys(call);
        G.call = null;
        if (call.id) G.was = { id: String(call.id), muted: call.muted };
        call.timers.forEach((t) => { clearInterval(t); clearTimeout(t); });
        if (call.unwatch) call.unwatch();
        if (call.lostPanel) call.lostPanel.remove();
        if (window.CallDock) window.CallDock.clear('group');
        clearTimeout(call.wordTimer);
        // Closing each connection now lets the relay free what it holds for it at once.
        call.people.forEach((peer) => closePeer(peer));
        call.people.clear();
        stopStream(call.local);
        stopStream(call.screen);          // a screen shown ends with the call (the server ends it with the place)
        stopStream(call.pendingScreen);   // and one chosen whose begin is still on its way
        call.screen = null;
        call.pendingScreen = null;
        call.sharing = false;
        if (call.tileSizes) call.tileSizes.disconnect();
        call.tileSizes = null;
        if (call.root) call.root.remove();
        call.root = null;
        renderBars(call.conversationId);
    }

    // The tab is closing: close the connections (the relay frees its ports) and tell the server, so the others drop
    // this tab at once rather than when it goes silent.
    // A page the browser keeps to go back to (``persisted``) ends the call on the page too: shown again, it has no
    // call over closed connections, and no microphone or camera left on.
    window.addEventListener('pagehide', (e) => {
        const call = G.call;
        // Closed while the join is on its way: its place, once taken, is left too (a call just started has no id
        // here yet, and its place ends when it goes silent). And the calls left before, not heard of yet.
        const over = new Set(G.endings.keys());
        if (call && (call.id || call.asked)) {
            over.add(String(call.id || call.asked));
            call.people.forEach((peer) => closePeer(peer));
        }
        over.forEach((id) => {
            if (typeof API_BASE === 'undefined' || typeof authToken === 'undefined' || !authToken) return;
            try {
                fetch(`${API_BASE}/chat/group-calls/${encodeURIComponent(id)}/leave`, {
                    method: 'POST', keepalive: true,
                    headers: { 'Content-Type': 'application/json', ...authHeaders(authToken) },
                    body: JSON.stringify({ device: DEVICE }),
                });
            } catch (_) { /* the server ends the place when it goes silent */ }
        });
        if (call && e && e.persisted) finish(call);
    });

    // The tab's next word that it is there: two thirds of the vault's period (15 s) to all of it after this tab's
    // last word, at a time drawn at random each time. Set again after every word the tab sends (a Share, the page's
    // own catch-up), so no word stands apart from a fixed beat that a reverse proxy's log of request times would show.
    function nextWord(call) {
        clearTimeout(call.wordTimer);
        call.wordTimer = null;
        if (G.call !== call) return;
        const every = call.wordEvery || 15000;
        const draw = crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296;
        const say = () => {
            // Not over a network that is gone (CallConnection.line): said as soon as the socket opens.
            if (call.lost && !call.line.ready()) nextWord(call);
            else alive(call);
        };
        call.wordTimer = setTimeout(say, every * 2 / 3 + draw * every / 3);
    }

    // Who shows a screen by the vault's answer: an id, or null. Nobody is said as the nil id, as long as any id, so an
    // answer's size does not say whether someone shows one.
    const NOBODY = '00000000-0000-0000-0000-000000000000';
    function sharerOf(c) {
        return c && c.sharing && String(c.sharing) !== NOBODY ? String(c.sharing) : null;
    }

    // Every word carries the same fields, padded with spaces (which JSON lets through) to one length, so its size does
    // not tell a Share, or a tab showing its screen, from any other word.
    const WORD_LENGTH = 96;
    function wordBody(sharing, screen) {
        const text = JSON.stringify({ device: DEVICE, sharing, screen });
        return text + ' '.repeat(Math.max(0, WORD_LENGTH - text.length));
    }

    // The tab's word that it is there, every 10 to 15 s (nextWord). ``screen`` 'begin': a press of Share, said with it
    // at once (a Stop rides in the next word, which says the tab shows none). Returns the vault's answer (null without
    // one); with ``screen``, a failure on the way is thrown.
    async function alive(call, screen) {
        if (G.call !== call || !call.id) return null;
        let out;
        const asked = Date.now();
        nextWord(call);
        try {
            // Whether this tab shows its screen: a Stop is said here, and said again by each word after it. Not while
            // Share is pressed (the browser asking which screen, then the begin on its way): said then and noted after
            // the begin, "none" would end the share the vault has just noted (and the page would ask again).
            const sharing = screen || call.screenBusy || call.screenPending ? null : !!call.sharing;
            // A press of Share is not said again by itself, so it is not given up for being slow either.
            out = await (screen ? api : call.line.ask)(`/chat/group-calls/${encodeURIComponent(call.id)}/alive`,
                { method: 'POST', body: wordBody(sharing, screen || null) });
        } catch (e) {
            if (G.call !== call) return null;               // another word learnt it first
            if (e && (e.status === 404 || e.status === 403)) {
                // Turned off (403) or no longer a member (404, taken out already): leave, so the call ends with the
                // last one rather than staying open with nobody in it. Leaving is allowed while group calls are off.
                if (e.status === 403) post(`/chat/group-calls/${encodeURIComponent(call.id)}/leave`, { device: DEVICE }).catch(() => {});
                finish(call);
                toast('You are no longer in the group call.', 'info');
                refreshCard(call.conversationId);
                return null;
            }
            if (screen) throw e;
            return null;
        }
        if (G.call !== call || !out || !out.call) return out || null;
        noteVault(call, out.call);
        if (call.relay && Date.now() >= call.relay.half) newRelay(call);
        if (out.relay_only) call.relayOnly = true;      // hidden during the call: the next connections use the relay
        // Showing a screen turned off during the call: the screen shown stops, and the button goes.
        if (G.config && typeof out.screen_share === 'boolean') G.config.screen_share = out.screen_share;
        if (out.screen_share === false && call.sharing) stopScreen(call, 'Showing a screen was turned off on this vault.');
        else if (out.screen_share === false) render(call);
        const c = out.call;
        // The answer to a word from outside the call: it may come after this tab went in.
        if (call.outside || c.you_wait) {
            if (c.state !== 'active') notIn(call, 'gone');
            else if (c.you_wait || call.entering) whoIsIn(call, c);
            else notIn(call, 'late', call.wait.trouble);
            return out;
        }
        if (Array.isArray(c.joining)) call.joining = new Set(c.joining.map(String));
        const sharer = sharerOf(c);
        call.vaultSharer = { userId: sharer, at: asked };
        // Someone else shows a screen, by the vault's record, while this tab shows one: one at a time, so this one
        // stops. The record shows none (a word of this tab's that it showed none, sent just before it began, came
        // after): this tab asks again.
        if (call.sharing && sharer && sharer !== me()) stopScreen(call, 'Someone else is showing their screen now.');
        else if (!screen && call.sharing && !sharer && out.screen_share !== false) {
            alive(call, 'begin').then((again) => {
                const no = again && again.screen_refused;
                if (G.call === call && call.sharing && no && no.why === 'taken') stopScreen(call, no.detail);
            }).catch(() => { /* asked again with the next word */ });
        }
        if (c.state !== 'active') { finish(call); toast('The group call ended.', 'info'); return out; }
        const mine = (c.people || []).find((p) => String(p.user_id) === me());
        if (!mine || mine.device !== DEVICE) {
            finish(call);
            toast(mine ? 'The group call moved to another window.' : 'You are no longer in the group call.', 'info');
            refreshCard(call.conversationId);
            return out;
        }
        // Drop a connection to anyone no longer in the call (a missed frame).
        const inCall = new Map((c.people || []).map((p) => [String(p.user_id), p.device]));
        // (A connection made after the question was sent is newer than the answer: it stays.)
        if (call.mesh) call.mesh.word(c);
        else Array.from(call.people.entries()).forEach(([uid, peer]) => {
            if (inCall.get(uid) !== peer.device && peer.createdAt < asked) releasePeer(call, uid);
        });
        G.cards.set(call.conversationId, c);
        render(call);
        renderBars(call.conversationId);
        return out;
    }

    // ------------------------------------------------------------------ the connections

    // The relay's credential ends after a while, and a connection made late in a long call needs one that holds: asked
    // for anew at half its time (alive), for new addresses of the connections in use too.
    function relayGiven(call, out) {
        if (Array.isArray(out.ice_servers) && out.ice_servers.length) call.ice = out.ice_servers;
        const ms = (out.ice_seconds || 0) * 1000;
        call.relay = ms ? { half: Date.now() + ms / 2 } : null;
    }

    async function newRelay(call) {
        if (call.relayAsked) return;
        call.relayAsked = true;
        try {
            const out = await call.line.ask(`/chat/group-calls/${encodeURIComponent(call.id)}/ice`);
            if (G.call !== call || !out) return;
            relayGiven(call, out);
            call.people.forEach(({ pc }) => {
                try {
                    pc.setConfiguration(Object.assign({}, pc.getConfiguration(), { iceServers: call.ice }));
                } catch (_) { /* closed */ }
            });
        } catch (_) { /* asked again */ } finally { call.relayAsked = false; }
    }

    // What the picture line of each connection may carry: the camera's small picture, or a screen shown.
    // (``peer``: the connection, lowered while its upload or processor cannot keep up; none for a new one.)
    function pictureLimits(call, peer) {
        const track = call.sharing && call.screen ? call.screen.getVideoTracks()[0] : null;
        let base = { maxBitrate: MAX_VIDEO_BITRATE, maxFramerate: 15, scaleResolutionDownBy: 1 };
        if (track) {
            const width = (track.getSettings && track.getSettings().width) || SCREEN_WIDTH;
            base = { maxBitrate: SCREEN_BITRATE, maxFramerate: SCREEN_FPS, scaleResolutionDownBy: Math.max(1, width / SCREEN_WIDTH) };
        }
        const step = peer && peer.quality ? peer.quality.step : 0;
        return step && window.CallQuality ? window.CallQuality.lowered(track ? 'screen' : 'camera', step, base) : base;
    }

    function limitPicture(call, sender, peer) {
        try {
            const p = sender.getParameters();
            const want = pictureLimits(call, peer);
            p.encodings = (p.encodings && p.encodings.length ? p.encodings : [{}]).map((x) => Object.assign(x, want));
            sender.setParameters(p).catch(() => {});
        } catch (_) { /* the browser's own limits apply */ }
    }

    // The sound or the picture line of a connection (one of each, made with it).
    function lineOf(peer, kind) {
        return peer.pc.getTransceivers().find((t) => t.receiver && t.receiver.track && t.receiver.track.kind === kind
            && !t.stopped && t.currentDirection !== 'stopped') || null;
    }

    function pictureLine(peer) { return lineOf(peer, 'video'); }

    // What this page sends on the picture line: the screen it shows, else its camera while video calls are on.
    function outgoingPicture(call) {
        if (call.sharing && call.screen) return call.screen.getVideoTracks()[0] || null;
        return (G.config || {}).video !== false ? (call.local.getVideoTracks()[0] || null) : null;
    }

    // The picture each connection sends changed (a screen shown or stopped, the camera gone): the line stays, only
    // what goes on it changes (no new negotiation).
    function swapPicture(call) {
        if (call.mesh) { call.mesh.sends(); return; }
        const track = outgoingPicture(call);
        call.people.forEach((peer) => {
            const t = pictureLine(peer);
            if (!t) return;
            const set = t.sender.track === track ? Promise.resolve() : t.sender.replaceTrack(track);
            set.then(() => limitPicture(call, t.sender, peer)).catch(() => {});
        });
    }

    // The answering side: its microphone and its picture (camera or screen) go on the lines of the offer it has just
    // applied, of every offer. The sound line is open both ways also without a microphone (speak). The picture line
    // is open both ways while pictures are allowed, even with nothing on it yet: a screen shown later, or by someone
    // who joined with sound only, then needs no new negotiation.
    async function attachLocal(call, peer) {
        const mic = call.local.getAudioTracks()[0] || null;
        const pic = outgoingPicture(call);
        const pictures = pictureAllowed();
        for (const t of peer.pc.getTransceivers()) {
            const kind = t.receiver && t.receiver.track && t.receiver.track.kind;
            const track = kind === 'audio' ? mic : (kind === 'video' ? (pictures ? pic : null) : null);
            if (!kind || t.stopped || t.currentDirection === 'stopped') continue;
            if (t.sender.track !== track) await window.CallConnection.of(peer.pc, t.sender.replaceTrack(track));
            if (typeof t.sender.setStreams === 'function') {
                try { t.sender.setStreams(kind === 'audio' ? call.voice : call.local); } catch (_) { /* older browser */ }
            }
            t.direction = kind === 'audio' || pictures ? 'sendrecv' : 'recvonly';
            if (kind === 'video' && pictures) limitPicture(call, t.sender, peer);
        }
    }

    // ``certificate``: the one the connection's keys are bound to. The browser makes no connection without it, so
    // there is none whose frames would go out as they are. Its lines, and what goes on them and comes from them, are
    // the keys' side's (sealedPage).
    function addPeer(call, userId, device, offerer, certificate) {
        const old = call.people.get(userId);
        if (old) { closePeer(old); call.people.delete(userId); }
        const cfg = G.config || {};
        const pc = new RTCPeerConnection({
            // With the second word Chromium sends nothing at all on a line that does not go through the worker
            // (static/js/calls.js makePeer).
            certificates: [certificate],
            encodedInsertableStreams: true,
            iceServers: call.ice || [],
            iceTransportPolicy: cfg.relay_only || call.relayOnly ? 'relay' : 'all',
            bundlePolicy: 'max-bundle',
            rtcpMuxPolicy: 'require',
        });
        const peer = {
            userId, device, pc, dc: null, stream: new MediaStream(), pending: [], chain: Promise.resolve(),
            // What is known of a person stays with them: one who is muted is not shown speaking on a new connection.
            state: call.known.get(userId) || { mic: true, cam: false, screen: false },
            connected: false, retries: 0, offerer: false, outbox: [],
            createdAt: Date.now(), gen: ++connections, remoteGen: null, unreachable: false,
            // What arrives on it (checkLinks), whether nothing does now, and the number of the last offer made again.
            // ``said``: how often that offer was said again since.
            flow: null, quiet: false, unheard: false, tries: 0, said: 0,
            // Whether it stands in the place of one that was up (follows), and the last of theirs before it.
            again: false, over: null,
            // Whether the app's socket was opened anew for this person's silence (checkLinks).
            reopened: false,
            overTimer: null, flushTimer: null, connectTimer: null, giveUpTimer: null, dropTimer: null, quality: null,
        };
        peer.dc = pc.createDataChannel('state', { negotiated: true, id: 0 });
        peer.dc.onopen = () => sendState(call, peer);
        peer.dc.onmessage = (e) => {
            const msg = window.CallConnection.word(e.target, e.data);
            // Any word is a sign of life, the answer to this page's own question before all.
            if (msg && peer.flow) peer.flow.came(performance.now());
            if (msg && msg.t === 'state') {
                const was = peer.state.screen;
                peer.state = { mic: !!msg.mic, cam: !!msg.cam, screen: !!msg.screen };
                call.known.set(userId, peer.state);
                if (was && !peer.state.screen) call.screenEnded = { userId: peer.userId, at: Date.now() };
                render(call);
            }
        };
        // The candidates found in the same moment go together (one request for many), as a mesh finds many.
        // They wait for the message that has the number of their connection.
        peer.flush = () => {
            while (!peer.waits && peer.outbox.length) {
                send(call, peer, { type: 'candidates', candidates: peer.outbox.splice(0, 30) });
            }
        };
        pc.onicecandidate = (e) => {
            if (!e.candidate) return;
            const c = e.candidate.toJSON();
            const said = window.CallConnection.ranked(pc, c.candidate || '', c.usernameFragment);
            peer.outbox.push({
                candidate: said,
                sdpMid: c.sdpMid == null ? null : c.sdpMid,
                sdpMLineIndex: c.sdpMLineIndex == null ? null : c.sdpMLineIndex,
            });
            if (!peer.flushTimer) {
                peer.flushTimer = setTimeout(() => {
                    peer.flushTimer = null;
                    peer.flush();
                }, 200);
            }
        };
        pc.ontrack = (e) => {
            if (certificate) return;          // played once a frame of it opened
            if (!peer.stream.getTracks().includes(e.track)) peer.stream.addTrack(e.track);
            e.track.onunmute = () => render(call);
            e.track.onmute = () => render(call);
            render(call);
        };
        pc.onconnectionstatechange = () => {
            const s = pc.connectionState;
            if (peer.connected && s !== 'connected') call.lastLinked = Date.now();   // linked() counts from here
            peer.connected = s === 'connected';
            if (s === 'connected') {
                peer.retries = 0;
                peer.waitedOnce = false;
                peer.unreachable = false;
                clearTimeout(peer.connectTimer);
                peer.connectTimer = null;
                clearTimeout(peer.giveUpTimer);
                peer.giveUpTimer = null;
            }
            if (call.mesh) call.mesh.moved(peer);
            if (s !== 'disconnected' && peer.dropTimer) { clearTimeout(peer.dropTimer); peer.dropTimer = null; }
            if (s === 'disconnected' && peer.offerer && !peer.dropTimer) {
                peer.dropTimer = setTimeout(() => {
                    peer.dropTimer = null;
                    if (G.call !== call || call.people.get(peer.userId) !== peer) return;
                    if (pc.connectionState === 'disconnected') retry(call, peer);
                }, DISCONNECTED_MS);
            }
            if (s === 'failed') retry(call, peer);
            if (s === 'connected') watchLink(call);
            if (call.mesh && G.call === call) call.sign.stands(call.mesh.each, call.mesh.whole);
            render(call);
        };
        // The side that offers adds the sound and picture lines; the side that answers puts its own sound and picture
        // on the lines the offer brings (attachLocal, after the offer is applied). Lines added before the offer would
        // be left out of the answer, and nothing would go back to the one who offered.
        if (offerer) peer.offerer = true;
        if (offerer && !certificate) {
            const mic = call.local.getAudioTracks()[0];
            // Open both ways also with no microphone left (unplugged, and the browser has no other one): speak.
            pc.addTransceiver(mic || 'audio', { direction: 'sendrecv', streams: [call.voice] });
            // A picture line open both ways while pictures are allowed (video calls or showing a screen on: the
            // server refuses an offer that sends one while both are off), with the camera or the screen shown on it,
            // or nothing yet.
            const pic = outgoingPicture(call);
            if (pictureAllowed()) {
                pc.addTransceiver(pic || 'video', { direction: 'sendrecv', streams: [call.local], sendEncodings: [pictureLimits(call)] });
            } else {
                pc.addTransceiver('video', { direction: 'recvonly' });
            }
        }
        const early = call.early.get(userId + '|' + device);
        if (early) { peer.pending.push(...early); call.early.delete(userId + '|' + device); }
        call.people.set(userId, peer);
        render(call);
        return peer;
    }

    function releasePeer(call, userId) {
        const peer = call.people.get(userId);
        if (!peer) return;
        closePeer(peer);
        call.people.delete(userId);
        call.known.delete(userId);
        call.released.set(userId, Date.now());
        render(call);
    }

    function closePeer(peer) {
        if (peer.connected && G.call) G.call.lastLinked = Date.now();   // a connection closed while it was up
        if (peer.link) peer.link.close();
        if (peer.flushTimer) { clearTimeout(peer.flushTimer); peer.flushTimer = null; }
        if (peer.overTimer) { clearTimeout(peer.overTimer); peer.overTimer = null; }
        if (peer.connectTimer) { clearTimeout(peer.connectTimer); peer.connectTimer = null; }
        if (peer.giveUpTimer) { clearTimeout(peer.giveUpTimer); peer.giveUpTimer = null; }
        if (peer.dropTimer) { clearTimeout(peer.dropTimer); peer.dropTimer = null; }
        try { if (peer.dc) peer.dc.close(); } catch (_) { /* closed */ }
        if (peer.pc) window.CallConnection.shut(peer.pc);
    }

    function send(call, peer, data) {
        peer.chain = peer.chain.then(() => {
            if (G.call !== call || call.people.get(peer.userId) !== peer) return null;
            const body = { device: DEVICE, to_user: peer.userId, to_device: peer.device,
                data: Object.assign({}, data, { gen: peer.gen }) };
            const sent = call.line.ask(`/chat/group-calls/${encodeURIComponent(call.id)}/signal`,
                { method: 'POST', body: JSON.stringify(body) }).catch((e) => {
                // An offer or answer refused: video calls may have been turned off since the settings were read.
                if (e && e.status === 403 && (data.type === 'offer' || data.type === 'answer')) {
                    pictureRefused(call, peer, data.type, e);
                    return;
                }
                // Refused by the vault's rules (not a lost request, which a retry covers): say so, once a call.
                if (e && e.status === 403 && !call.warned) {
                    call.warned = true;
                    toast((e && e.message) || 'The vault refused part of the call setup.', 'error');
                }
            });
            // In order, but never held up for long: a request on a network that went away can hang for minutes.
            return Promise.race([sent, new Promise((go) => { call.timers.push(setTimeout(go, 4000)); })]);
        });
        return peer.chain;
    }

    // An offer or answer refused (403). Video calls turned off meanwhile: the pictures stop, and an offer is made
    // again at once, without one (an answer cannot be: the other side's next offer is answered without one). Refused
    // for another reason: say so, once a call.
    async function pictureRefused(call, peer, type, e) {
        const cfg = await freshConfig();
        if (G.call !== call) return;
        if (pictureAllowed(cfg)) {
            if (!call.warned) {
                call.warned = true;
                toast((e && e.message) || 'The vault refused part of the call setup.', 'error');
            }
            return;
        }
        stopPictures(call, cfg);
        if (type !== 'offer' || !peer.offerer || peer.offeredWithoutPicture || call.people.get(peer.userId) !== peer) return;
        peer.offeredWithoutPicture = true;
        peer.said = 0;
        if (call.mesh) { peer.tries += 1; call.mesh.offersAgain(peer, peer.tries); return; }
        try {
            const o = await peer.pc.createOffer();
            await peer.pc.setLocalDescription(o);
            await send(call, peer, { type: 'offer', sdp: ownText(peer) });
        } catch (_) { /* the next retry offers again */ }
    }

    function sendState(call, peer) {
        const list = peer ? [peer] : Array.from(call.people.values());
        // The microphone as it is: unplugged, or kept by the device for something else, it gives no sound.
        const live = !!call.local && call.local.getAudioTracks().some((t) => t.readyState === 'live' && !t.muted);
        const text = JSON.stringify({ t: 'state', mic: !call.muted && live, cam: call.camOn, screen: !!call.sharing });
        list.forEach((p) => {
            if (p.dc && p.dc.readyState === 'open') {
                try { p.dc.send(text); } catch (_) { /* closed */ }
            }
        });
    }

    async function offer(call, peer) {
        peer.offerer = true;
        peer.offeredAt = Date.now();
        // Numbered as every later one is: an answer to it that comes after another offer went is not taken for that
        // one's, which would leave the two sides with addresses that do not fit.
        peer.tries += 1;
        const n = peer.tries;
        try {
            const o = await peer.pc.createOffer();
            await peer.pc.setLocalDescription(o);
            await send(call, peer, { type: 'offer', sdp: ownText(peer), try: n });
        } catch (_) { /* offered again below */ }
        watchConnect(call, peer);
    }

    // This side's text, its addresses with the ranks that the other side is to have (static/js/call_connection.js).
    function ownText(peer) {
        return window.CallConnection.ranked(peer.pc, peer.pc.localDescription.sdp);
    }

    // The side that offers sees the connection through: not up within CONNECT_MS (an offer or answer lost, or no
    // route found), or failed later (a network change), it offers again, at most MAX_RETRIES times in a row: the same
    // offer while no answer has come (sayAgain), else one with new addresses. The answering side never offers: it
    // answers each offer that comes.
    function watchConnect(call, peer) {
        if (peer.connectTimer) clearTimeout(peer.connectTimer);
        peer.connectTimer = setTimeout(() => {
            peer.connectTimer = null;
            if (G.call !== call || call.people.get(peer.userId) !== peer) return;
            const s = peer.pc.connectionState;
            if (s === 'connected') return;
            // Answered and still finding its way (a slow relay path): one more period before starting over. An
            // offer never answered is not waited on twice.
            if (s === 'connecting' && peer.pc.signalingState === 'stable' && !peer.waitedOnce) {
                peer.waitedOnce = true;
                watchConnect(call, peer);
                return;
            }
            peer.waitedOnce = false;
            if (!sayAgain(call, peer)) retry(call, peer);
        }, CONNECT_MS);
    }

    function retry(call, peer) {
        if (G.call !== call || call.people.get(peer.userId) !== peer) return;
        // Its own encryption has ended: with new addresses it says "connected" again, and carries nothing. Whichever
        // side sees it starts the pair over (startOver). While no answer can reach this page, it is left to checkLinks.
        if (ended(peer.pc)) {
            if (window.CallConnection.online() && window.dockvaultSocketState === 'open') startOver(call, peer);
            return;
        }
        if (!peer.offerer) return;
        // An offer made for this drop is still on its way, unanswered and recent: the browser saying the same drop
        // again (disconnected, then failed) is not a new try, so one drop uses one try, not all of them. While this
        // device's own network is gone, the tries are checkLinks's (anew), which count from none each time.
        if (peer.offeredAt && Date.now() - peer.offeredAt < CONNECT_MS && peer.pc.signalingState === 'have-local-offer') {
            if (!peer.connectTimer) watchConnect(call, peer);
            return;
        }
        if (peer.retries >= MAX_RETRIES) {
            // Tried enough: the tile says so, with a button to start the pair over.
            if (!peer.connected) { peer.unreachable = true; render(call); }
            return;
        }
        peer.retries += 1;
        peer.offeredAt = Date.now();
        peer.said = 0;
        peer.tries += 1;
        const n = peer.tries;
        (async () => {
            // The settings read again first: an offer with a picture, once video calls were turned off, is refused.
            // Not while this device's own connection is lost, where the reading may hang: a refused offer reads them.
            const cfg = call.lost ? G.config || {} : await freshConfig(call.line.ask);
            // Made again meanwhile (this one's reading of the settings hung on a network that is gone): left to that.
            if (G.call !== call || call.people.get(peer.userId) !== peer || peer.tries !== n) return;
            if (cfg.video === false || !pictureAllowed(cfg)) stopPictures(call, cfg);
            if (call.mesh) { await call.mesh.offersAgain(peer, n); return; }
            const o = await peer.pc.createOffer({ iceRestart: true });
            await peer.pc.setLocalDescription(o);
            await send(call, peer, { type: 'offer', sdp: ownText(peer), try: n });
        })().catch(() => {});
        watchConnect(call, peer);
    }

    // An offer that nobody has answered: it, or its answer, may be late as well as lost. Said again as it is, with the
    // same number and addresses (and those found since), the first answer that comes is right, whichever of the two it
    // was made for. A new one in its place leaves the answers to the last one unread, and where they take longer than
    // the time between two offers, no pair ever comes up. False where that is not the thing to do: it was said
    // SAID_AGAIN times or this was the last try, it was answered, or this device's own network went, and its addresses
    // with it. The try counts also where nothing goes out, the pair having moved on meanwhile.
    function sayAgain(call, peer) {
        if (!peer.offerer || call.lost || peer.said >= SAID_AGAIN || peer.retries >= MAX_RETRIES) return false;
        if (peer.pc.signalingState !== 'have-local-offer') return false;
        peer.said += 1;
        peer.retries += 1;
        peer.offeredAt = Date.now();
        peer.chain = Promise.resolve();      // what hangs before it is not waited for
        if (call.mesh) call.mesh.saysAgain(peer);
        else send(call, peer, { type: 'offer', sdp: ownText(peer), try: peer.tries });
        watchConnect(call, peer);
        return true;
    }

    // The side that answers: a pair not connected GIVE_UP_MS after the last offer is given up (the tile says so).
    function watchAnswered(call, peer) {
        if (peer.giveUpTimer) clearTimeout(peer.giveUpTimer);
        peer.giveUpTimer = setTimeout(() => {
            peer.giveUpTimer = null;
            if (G.call !== call || call.people.get(peer.userId) !== peer || peer.connected) return;
            peer.unreachable = true;
            render(call);
        }, GIVE_UP_MS);
    }

    function renewalsOf(call, userId) {
        const N = window.CallConnection;
        if (!call.renewals.has(userId)) call.renewals.set(userId, N.renewals(N.RENEW_MOST));
        return call.renewals.get(userId);
    }

    // A connection that has ended by itself: another one takes its place, as soon as the last ones leave time for it.
    // Tried enough, the tile says so.
    function startOver(call, peer) {
        if (peer.pc.signalingState === 'closed') return;        // about to be made again (reconnect)
        // One that has been up: its other side replaces it, and counts (group_call_crypto.js).
        if (call.mesh && peer.met) { call.mesh.moved(peer); return; }
        const wait = renewalsOf(call, peer.userId).due(performance.now());
        if (!wait) { reconnect(call, peer.userId); return; }
        if (!isFinite(wait)) {
            if (!peer.unreachable) { peer.unreachable = true; render(call); }
            return;
        }
        if (peer.overTimer) return;
        peer.overTimer = setTimeout(() => {
            peer.overTimer = null;
            if (G.call === call && call.people.get(peer.userId) === peer && ended(peer.pc)) startOver(call, peer);
        }, wait + 50);
    }

    // The button on the tile of someone this page cannot reach.
    function tryAgain(call, userId) {
        renewalsOf(call, userId).again();
        reconnect(call, userId);
    }

    // This side starts the pair over with a new connection, which offers (the other side takes it in place of its own,
    // given up or not).
    function reconnect(call, userId) {
        if (G.call === call && call.mesh) {
            renewalsOf(call, userId).made(performance.now());
            call.mesh.tryAgain(userId);
            return;
        }
        const old = call.people.get(userId);
        if (G.call !== call || !old) return;
        renewalsOf(call, userId).made(performance.now());
        old.failed = ended(old.pc);
        closePeer(old);
        old.unreachable = false;
        old.connected = false;
        render(call);
        // The closed connection frees what the relay held for it first.
        call.timers.push(setTimeout(() => {
            if (G.call !== call || call.people.get(userId) !== old) return;     // they started over meanwhile
            offer(call, follows(addPeer(call, userId, old.device, true), old));
        }, RELEASE_MS));
    }

    // An offer that sends no picture, while this side would send one: video calls and showing a screen may have been
    // turned off since the settings were read (the server would refuse the answer). Read them again first.
    async function readPictures(call, sdp) {
        if (!pictureAllowed() || sendsPicture(sdp)) return;
        const cfg = await freshConfig();
        if (G.call === call && (cfg.video === false || !pictureAllowed(cfg))) stopPictures(call, cfg);
    }

    // A connection in the place of one that was up, or ended as it came up: tended from the start like one that is
    // (checkLinks), and what still comes from their connection of before is known.
    function follows(peer, old) {
        if (old.flow || old.failed) Object.assign(peer, { again: true, over: old.remoteGen, anewAt: Date.now() });
        return peer;
    }

    // One person's setup messages, one after another: two offers that come close together would each find the other's
    // half-made. A step that waits for a connection closed meanwhile ends with it (CallConnection.of).
    function onSignal(ev) {
        const call = G.call;
        // Until the join is answered there is no call, and a message that names none is for nobody.
        if (!call || !call.id || ev.call_id !== call.id || ev.to_device !== DEVICE) return Promise.resolve();
        if (call.mesh) { call.mesh.signal(ev); return Promise.resolve(); }
        const from = String(ev.actor_id || '');
        const turn = (call.turns.get(from) || Promise.resolve())
            .then(() => (G.call === call ? hear(call, from, ev) : null)).catch(() => {});
        call.turns.set(from, turn);
        return turn;
    }

    async function hear(call, from, ev) {
        const { of } = window.CallConnection;
        const data = ev.signal || {};
        // Which of their connections this comes from (none from an older page).
        const gen = Number.isInteger(data.gen) ? data.gen : null;
        let peer = call.people.get(from);
        const stale = () => gen !== null && ((peer.remoteGen !== null && gen < peer.remoteGen)
            || (peer.over !== null && gen <= peer.over));
        // Their side still tries the connection that this one replaced: they have not heard of this one yet.
        const unheard = () => peer.again && peer.offerer && !peer.connected;
        let old = null;
        if (data.type === 'offer') {
            if (peer && peer.device !== ev.device) { releasePeer(call, from); peer = null; }
            // New addresses for the connection this side has just closed to start over: no other one can take them, as
            // Firefox stays with the encryption it began with. This side's own offer is on its way (reconnect).
            if (peer && peer.pc.signalingState === 'closed' && gen !== null && peer.remoteGen !== null
                && gen <= peer.remoteGen) return;
            // This side's connection is closed (started over) or given up: theirs is taken, whatever state it is in.
            if (peer && (peer.unreachable || peer.pc.signalingState === 'closed')) {
                closePeer(peer);
                call.people.delete(from);
                call.released.set(from, Date.now());
                peer = null;
            }
            if (peer && gen !== null && (peer.remoteGen !== null || peer.over !== null)) {
                // From a connection of theirs older than the one this side is paired with: they closed it (it lost
                // when two offers crossed, and was on its way meanwhile). Applied, it would cut the pair off.
                if (stale()) { if (unheard()) offerAgain(call, peer); return; }
                // From a newer connection of theirs (they started over): this side's goes, and a new one answers. Also
                // with an offer of this side's under way: it was for the connection they closed.
                if (peer.remoteGen !== null && gen > peer.remoteGen) {
                    // Too soon after the last ones: left, and taken when they offer it again.
                    const made = renewalsOf(call, from);
                    if (made.due(performance.now(), true) > 0) return;
                    made.made(performance.now());
                    old = peer;
                    closePeer(peer);
                    call.people.delete(from);
                    call.released.set(from, Date.now());
                    peer = null;
                }
            }
            if (peer && peer.pc.signalingState === 'have-local-offer') {
                // Both sides offered at once. Both apply the same rule, so exactly one offer stands: the one from
                // the larger user id. This side's stands: theirs is dropped, and they answer this one. Theirs
                // stands: this side's connection goes, and a new one answers theirs.
                if (me() > from) return;
                closePeer(peer);
                call.people.delete(from);
                peer = null;
            }
            if (!peer) {
                // A connection to that person was just closed (a reload, another window): its relay allocations are
                // freed first, so the new connection's fit in the relay's quota for this person.
                const wait = RELEASE_MS - (Date.now() - (call.released.get(from) || 0));
                if (wait > 0) {
                    await new Promise((r) => setTimeout(r, wait));
                    if (G.call !== call) return;
                    peer = call.people.get(from);
                    if (peer && peer.device !== ev.device) return;     // a newer window of theirs came meanwhile
                }
                if (!peer) peer = addPeer(call, from, ev.device, false);
                if (old) follows(peer, old);
            }
            // New addresses for a connection that has ended on this side: not answered (startOver).
            if (ended(peer.pc)) { startOver(call, peer); return; }
            if (gen !== null) peer.remoteGen = gen;
            peer.asked = false;
            await of(peer.pc, readPictures(call, data.sdp)).catch(() => {});
            if (G.call !== call) return;
            const { pc } = peer;
            try {
                await of(pc, pc.setRemoteDescription({ type: 'offer', sdp: data.sdp }));
                await attachLocal(call, peer);
                for (const c of peer.pending.splice(0)) {
                    try { await of(pc, pc.addIceCandidate(c)); } catch (_) { /* stale */ }
                }
                const a = await of(pc, pc.createAnswer());
                await of(pc, pc.setLocalDescription(a));
                send(call, peer, Object.assign({ type: 'answer', sdp: ownText(peer) },
                    data.try ? { try: data.try } : null));
                if (!peer.offerer && !peer.connected) watchAnswered(call, peer);
            } catch (_) { /* the offerer restarts */ }
            return;
        }
        if (!peer || peer.device !== ev.device) {
            if (data.type === 'candidate' || data.type === 'candidates') {
                const key = from + '|' + ev.device;
                const kept = call.early.get(key) || [];
                const list = data.type === 'candidates' ? (data.candidates || []) : [data.candidate];
                list.forEach((c) => { if (c && kept.length < 60) kept.push(c); });
                call.early.set(key, kept);
            }
            return;
        }
        if (stale()) {                          // from a connection of theirs already closed
            if (data.type === 'restart' && unheard()) offerAgain(call, peer);
            return;
        }
        if (data.type === 'restart') {
            newAddresses(call, peer);
        } else if (data.type === 'answer') {
            // An answer to an offer replaced since: its addresses do not fit the one that stands.
            if (data.try && data.try !== peer.tries) return;
            try {
                await of(peer.pc, peer.pc.setRemoteDescription({ type: 'answer', sdp: data.sdp }));
                if (gen !== null) peer.remoteGen = gen;
                for (const c of peer.pending.splice(0)) {
                    try { await of(peer.pc, peer.pc.addIceCandidate(c)); } catch (_) { /* stale */ }
                }
            } catch (_) { /* a late answer */ }
        } else if (data.type === 'candidate' || data.type === 'candidates') {
            const list = data.type === 'candidates' ? (data.candidates || []) : [data.candidate];
            for (const c of list) {
                if (!c) continue;
                if (!peer.pc.remoteDescription) { peer.pending.push(c); continue; }
                try { await of(peer.pc, peer.pc.addIceCandidate(c)); } catch (_) { /* stale */ }
            }
        }
    }

    // The side that answers lost this connection: new addresses, now.
    function newAddresses(call, peer) {
        if (peer.offerer) offerAgain(call, peer);
    }

    // A change to the call's list, a step of its check, or a message about its secret.
    function onKeys(ev) {
        const call = G.call;
        if (!call || !call.mesh || ev.call_id !== call.id || (ev.to_device && ev.to_device !== DEVICE)) return;
        if (ev.call_event === 'change') call.mesh.change(ev.about_keys);
        else if (ev.call_event === 'check') call.sign.hear(ev.about_keys);
        else call.mesh.about(ev.call_event, ev.about_keys);
    }

    // Somebody waits outside the call this tab is in, or no more.
    function onWaiting(ev) {
        const call = G.call;
        if (!call || ev.call_id !== call.id || !ev.actor_id) return;
        call.joining[ev.waits ? 'add' : 'delete'](String(ev.actor_id));
        render(call);
    }

    function onJoined(ev) {
        if (String(ev.actor_id) === me()) closeNotice(ev.call_id);
        const call = G.call;
        if (call && ev.call_id === call.id) call.joining.delete(String(ev.actor_id));
        if (call && ev.call_id === call.id && String(ev.actor_id) !== me() && ev.device) {
            // The newcomer offers; this side waits for that offer. A reload moved their place: the old connection goes.
            const old = call.people.get(String(ev.actor_id));
            if (!old || old.device !== ev.device) call.known.delete(String(ev.actor_id));
            if (call.mesh) call.mesh.joined(String(ev.actor_id), ev.device);
            else if (old && old.device !== ev.device) releasePeer(call, String(ev.actor_id));
        }
        if (call && ev.call_id === call.id && String(ev.actor_id) === me() && ev.device && ev.device !== DEVICE) {
            finish(call);
            toast('The group call moved to another window.', 'info');
        }
        refreshCard(String(ev.conversation_id));
    }

    function onLeft(ev) {
        const call = G.call;
        if (call && ev.call_id === call.id && ev.actor_id) {
            const uid = String(ev.actor_id);
            const peer = call.people.get(uid);
            if (call.mesh) call.mesh.left(uid, ev.device);
            else if (peer && (!ev.device || peer.device === ev.device)) releasePeer(call, uid);
            if (!call.people.has(uid)) call.known.delete(uid);
        }
        refreshCard(String(ev.conversation_id));
    }

    function onEnded(ev) {
        closeNotice(ev.call_id);
        const call = G.call;
        if (call && ev.call_id === call.id) { if (call.outside) notIn(call, 'gone'); else finish(call); }
        G.cards.delete(String(ev.conversation_id));
        G.dismissed.delete(ev.call_id);
        refreshCard(String(ev.conversation_id));
    }

    // ------------------------------------------------------------------ the connection lost (call_connection.js)

    // This device's own network gone is shown over the whole call; one other person's, on their tile. It is this
    // device's when it says it is offline, or when nothing arrives from anyone (from the only other person: when the
    // app's own socket is down or the vault leaves this page unanswered too, else it may as well be theirs).
    function watchLink(call) {
        const N = window.CallConnection;
        if (!N || call.unwatch) return;
        const all = (what) => Array.from(call.people.values()).forEach(what);
        call.unwatch = N.watch({
            lost: () => { if (G.call === call) lose(call); },
            back: () => {
                if (G.call !== call) return;
                call.line.back(performance.now());
                if (call.mesh) call.mesh.networkBack();
                all((peer) => {
                    renewalsOf(call, peer.userId).again();        // it is known why the last ones ended
                    peer.anewAt = 0;
                    anew(call, peer);
                });
                alive(call);          // at once: the vault may have heard nothing from this tab for long by now
            },
            doubt: () => { call.line.closed(); },
            // An answer or a request sent while the socket was down never came: asked again.
            socket: () => {
                if (G.call !== call) return;
                call.line.opened();
                if (call.lost) alive(call);
                all((peer) => {
                    // Also with the sound back already.
                    if (call.lost ? !heard(peer) : !!peer.flow && (waitsForAnswer(peer) || !heard(peer))) {
                        peer.anewAt = 0;
                        anew(call, peer);
                    }
                });
            },
        });
        call.timers.push(setInterval(() => { checkLinks(call); }, N.POLL_MS));
    }

    function ended(pc) {
        return pc.getSenders().some((s) => !!s.transport && s.transport.state === 'failed');
    }

    function heard(peer) {
        return !!peer.flow && peer.flow.silent(performance.now()) < window.CallConnection.STALL_MS && peer.connected;
    }

    // Whether this side's last offer to ``peer``, or its last request for one, is still without an answer.
    function waitsForAnswer(peer) {
        return peer.offerer ? peer.pc.signalingState === 'have-local-offer' : !!peer.asked;
    }

    // Through a media server there is one connection, which LiveKit's client and media_room.js bring back; the vault
    // decides whether the call goes on without that server.
    function checkServer(call) {
        const N = window.CallConnection;
        const lost = !N.online() || call.mesh.lost;
        if (lost && !call.lost) lose(call);
        else if (!lost && call.lost && call.mesh.way === 'on') {
            call.lost = false;
            window.Sounds.cue('back');
            alive(call);
        } else if (call.lost && performance.now() - Math.max(call.lostAt, call.mesh.goneAt) >= N.GIVE_UP_MS) {
            // Not while the vault says that it is the media server that is gone: the call waits for it.
            toast('The call ended: the connection was lost.', 'error');
            leave();
            return;
        }
        call.sign.stands(call.mesh.each, call.mesh.whole);
        if (served(call)) call.lastLinked = Date.now();          // linked() counts from here
        showLost(call);
        dock(call);
    }

    // Whether this tab is in touch with somebody through the media server.
    const served = (call) => !!call.mesh && call.mesh.way === 'on' && call.mesh.each.some((one) => one.connected);

    async function checkLinks(call) {
        const N = window.CallConnection;
        if (G.call !== call || call.checking) return;
        if (call.mesh && ![null, 'moves'].includes(call.mesh.way)) { checkServer(call); return; }
        call.checking = true;
        try {
            const met = [];
            for (const peer of Array.from(call.people.values())) {
                if (!peer.connected && !peer.flow && !peer.again) {
                    // Never seen up: its tile says so. One that has ended will not come up either (retry).
                    if (ended(peer.pc)) retry(call, peer);
                    continue;
                }
                if (!peer.flow) {
                    peer.flow = N.flow(() => {
                        if (peer.dc && peer.dc.readyState === 'open') {
                            try { peer.dc.send(JSON.stringify({ t: 'ping' })); } catch (_) { /* closed */ }
                        }
                    });
                }
                let report = null;
                // One closed while it is read may never answer.
                const late = new Promise((r) => { setTimeout(r, 2000); });
                try { report = await Promise.race([peer.pc.getStats(), late]); } catch (_) { /* closed */ }
                if (G.call !== call) return;
                const read = performance.now();
                if (report) peer.flow.note(report, read);
                if (call.people.get(peer.userId) !== peer) continue;
                met.push(peer);
                renewalsOf(call, peer.userId).stands(read, heard(peer));
                // A connection can be up and carry no sound: said, or two people sit before tiles that look whole.
                const unheard = peer.flow.unheard(read, heard(peer) && !call.lost && peer.state.mic) >= N.SOUND_MS;
                if (unheard !== peer.unheard) { peer.unheard = unheard; render(call); }
            }
            const silent = met.length > 0 && !met.some(heard);
            const socketDown = window.dockvaultSocketState !== 'open';
            const now = performance.now();
            if (!call.lost) {
                if (!N.online() || (silent && (met.length > 1 || socketDown || call.line.deaf(now)))) lose(call);
            } else if (N.online() && met.some((p) => heard(p) && p.flow.cameSince(call.lostAt))) {
                call.lost = false;
                window.Sounds.cue('back');
                alive(call);
            } else if (N.online() && !met.length && !socketDown) {
                call.lost = false;                                  // everyone left meanwhile
            } else if (now - call.lostAt >= N.GIVE_UP_MS && !met.some(heard)) {
                if (N.online() && met.length === 1 && !socketDown && !call.line.deaf(now)) {
                    call.lost = false;                              // the vault is reached: it is the other person's
                } else {
                    // Given up: the microphone and camera are not left open for a call that nobody hears.
                    toast('The call ended: the connection was lost.', 'error');
                    leave();
                    return;
                }
            } else if (N.online() && now - call.triedAt >= N.UNANSWERED_MS) {
                call.triedAt = now;
                if (call.line.fresh(now)) met.forEach((peer) => {        // else as soon as the socket opens (watchLink)
                    const wait = waitsForAnswer(peer) ? N.UNANSWERED_MS : N.UNCONNECTED_MS;
                    if (!heard(peer) && Date.now() - (peer.anewAt || 0) >= wait) anew(call, peer);
                });
            }
            // One person nothing comes from: set up again without waiting for the browser to notice. Not everyone at
            // once over this device's own lost connection: that is seen to above.
            met.forEach((peer) => {
                const quiet = !heard(peer);
                // The connection's own encryption has ended, which no new address brings back (Firefox ends it within
                // a second or so of either side's network going): this side starts the pair over.
                if (N.online() && !socketDown && ended(peer.pc)) { startOver(call, peer); return; }
                // Asked for once, and again while no answer comes: either may have gone over the network that went.
                // Also when the new addresses were answered and did not connect: they may be those of the network
                // before. Not while no answer can reach this page: that is seen to as the socket opens.
                const asked = waitsForAnswer(peer);
                const again = !socketDown
                    && Date.now() - (peer.anewAt || 0) >= (asked ? N.UNANSWERED_MS : N.UNCONNECTED_MS);
                if (quiet && (!peer.quiet || again) && N.online() && !call.lost) {
                    if (peer.quiet && asked && !peer.reopened) {
                        // No answer: the app's socket may only look open, on a network that is gone, also while someone
                        // else is still heard. Opened anew, once, and asked again as it opens (watchLink).
                        Object.assign(peer, { reopened: true, anewAt: Date.now() });
                        call.line.back(now);
                    } else if (peer.quiet && asked && sayAgain(call, peer)) {
                        peer.anewAt = Date.now();
                    } else anew(call, peer);
                }
                if (!quiet) peer.reopened = false;
                if (quiet !== peer.quiet) { peer.quiet = quiet; render(call); }
            });
            showLost(call);
        } finally {
            call.checking = false;
        }
    }

    // New network addresses for one person's connection, now: offered by the side that offers, asked for by the other.
    function anew(call, peer) {
        const now = Date.now();
        if (peer.pc.signalingState === 'closed') return;        // about to be made again (reconnect)
        if (peer.anewAt && now - peer.anewAt < 1000) return;
        peer.anewAt = now;
        peer.chain = Promise.resolve();      // what is on its way over a network that is gone is not waited for
        if (!peer.offerer) { peer.asked = true; send(call, peer, { type: 'restart' }); return; }
        peer.offeredAt = 0;
        peer.retries = 0;
        retry(call, peer);
    }

    // They ask for an offer, or show that they never got this side's last one: another one, now. One that has only just
    // gone may have been lost just before their socket opened, and is said again if it is not answered at once.
    function offerAgain(call, peer) {
        const last = Math.max(peer.anewAt || 0, peer.offeredAt || 0);
        if (Date.now() - last >= 250) {
            peer.anewAt = 0;
            anew(call, peer);
            return;
        }
        const n = peer.tries;
        call.timers.push(setTimeout(() => {
            if (G.call !== call || call.people.get(peer.userId) !== peer) return;
            if (peer.tries !== n || !waitsForAnswer(peer)) return;
            peer.anewAt = 0;
            anew(call, peer);
        }, 500));
    }

    function lose(call) {
        if (call.lost) return;
        call.lost = true;
        call.lostAt = performance.now();
        call.triedAt = -Infinity;                // the first try is due at once
        call.line.lost();
        window.Sounds.cue('lost');
        showLost(call);
    }

    function showLost(call) {
        if (!call.lostPanel) return;
        call.stage.toggleAttribute('data-lost', !!call.lost);
        if (call.lost) call.lostPanel.show((performance.now() - call.lostAt) / 1000);
        else call.lostPanel.hide();
        dock(call);
    }

    // The call made small: a tab at the edge of a touch screen, a window to drag with a mouse (call_dock.js). The tab
    // of a group has its name's initials, and the crossed microphone is this person's own.
    function dock(call) {
        const K = window.CallDock;
        if (!K || !call.stage) return;
        if (call.view !== 'mini') { K.clear('group'); return; }
        const name = (conversation(call.conversationId) || {}).title || 'Group call';
        K.show('group', call.stage, {
            name, initials: initials(name), own: true, muted: !!call.muted, lost: !!call.lost,
            trouble: call.sign ? call.sign.warning : '',
            time: call.lost && call.lostPanel ? call.lostPanel.time() : '', open: expand,
        });
    }

    // ------------------------------------------------------------------ the stage

    // How each connection is doing, read in this browser only (nothing goes to the server, nothing is logged): each
    // person's sign, what this person is told about their own side, and how far what goes on each connection's picture
    // line is lowered while that connection's upload or processor cannot keep up (then raised again).
    async function quality(call) {
        const Q = window.CallQuality;
        if (!Q || G.call !== call || call.reading) return;
        call.reading = true;
        try {
            const seen = [];
            for (const peer of Array.from(call.people.values())) {
                if (!peer.connected) continue;
                let report = null;
                try { report = await peer.pc.getStats(); } catch (_) { continue; }
                if (G.call !== call || call.people.get(peer.userId) !== peer) continue;
                const step = peer.quality ? peer.quality.step : 0;
                // The rate this connection's picture line may carry at its step: held back by that alone, it is not
                // held back by the connection.
                peer.quality = Q.follow(peer.quality, report, pictureLimits(call, peer).maxBitrate || null);
                if (peer.quality.step !== step) {
                    const t = pictureLine(peer);
                    if (t && t.sender.track) limitPicture(call, t.sender, peer);
                }
                seen.push({ shown: peer.quality.shown, limited: peer.quality.strained });
            }
            if (G.call !== call) return;
            const sending = { screen: !!(call.sharing && call.screen), camera: !!outgoingPicture(call) && !call.sharing && call.camOn };
            const hint = Q.hint(seen, sending);
            // Said once as it changes (the region is read out politely), not again at each reading.
            if (call.hintNode && call.hintNode.textContent !== hint) call.hintNode.textContent = hint;
            render(call);
        } finally {
            call.reading = false;
        }
    }

    function buildStage(call) {
        const root = el('div', 'call-root group-call-root');
        root.id = 'group-call-root';
        root.hidden = !!call.wait;             // until the others are heard (looksIn)
        const stage = el('div', 'call-stage group-call-stage');
        stage.setAttribute('aria-label', 'Group call');
        const top = el('div', 'call-top');
        const who = el('div', 'call-top-who');
        call.titleNode = el('div', 'call-top-name', 'Group call');
        call.statusNode = el('div', 'call-top-status', '0:00');
        // Who is on the way in: a quiet word, no tile yet.
        call.comingNode = el('div', 'group-call-coming');
        call.comingNode.setAttribute('role', 'status');
        call.comingNode.setAttribute('aria-live', 'polite');
        who.append(call.titleNode, call.statusNode, call.comingNode);
        call.sizeBtn = roundButton('is-ghost', 'minimize', '', () => { if (call.view === 'mini') expand(); else shrinkStage(); });
        top.append(who, call.sizeBtn);
        call.grid = el('div', 'group-call-grid');
        // A tile's size changes with the window, the number of people, a screen shown and the small window: each
        // picture is fitted again.
        if (typeof ResizeObserver === 'function') {
            call.tileSizes = new ResizeObserver(() => call.tiles.forEach((t, key) => { if (key !== 'self') fitTile(t); }));
        }
        const main = el('div', 'call-main group-call-main');
        main.appendChild(call.grid);
        const controls = el('div', 'call-controls');
        call.micBtn = roundButton('', 'mic', 'Mute', () => toggleMute(call));
        call.camBtn = roundButton('', 'video', 'Turn the camera off', () => toggleCam(call));
        if (!call.local.getVideoTracks().length) call.camBtn.hidden = true;
        // Showing a screen: where the browser can (not on a phone) and while the vault allows it.
        call.screenBtn = roundButton('', 'monitor', 'Show your screen', () => toggleScreen(call));
        call.screenBtn.setAttribute('aria-pressed', 'false');
        call.screenBtn.hidden = !canShowScreen() || (G.config || {}).screen_share === false;
        const hang = roundButton('is-danger is-wide', 'phone-off', 'Leave the call', () => leave());
        // What this person is told about their own side of the call (empty while there is nothing to say).
        call.hintNode = el('div', 'call-hint');
        call.hintNode.setAttribute('role', 'status');
        call.hintNode.setAttribute('aria-live', 'polite');
        controls.append(call.hintNode, call.micBtn, call.camBtn, call.screenBtn, hang);
        stage.append(top, call.sign.node, main, controls);
        stage.classList.add('is-sealed');
        if (window.CallConnection) {
            call.lostPanel = window.CallConnection.lostPanel();
            stage.append(call.lostPanel.node);
        }
        stage.tabIndex = -1;
        stage.addEventListener('keydown', (e) => {
            if (call.view === 'full' && window.CallDock) window.CallDock.goesRound(e, stage);
            if (e.key !== 'Escape') return;
            e.preventDefault();
            if (!call.sign || !call.sign.shut()) shrinkStage();     // the numbers of a check go first
        });
        root.appendChild(stage);
        document.body.appendChild(root);
        call.root = root;
        call.stage = stage;
        sized(call);
        call.selfTile = makeTile(call, me(), true);
        if (call.sign) call.sign.dressOwn(call.selfTile.tile);
        call.leaveBtn = hang;
        if (!call.wait) hang.focus();
    }

    // The call as it now is: the whole window, where the keyboard stays in it, or a small one beside the page.
    function sized(call) {
        const small = call.view === 'mini';
        call.stage.classList.toggle('is-mini', small);
        call.stage.setAttribute('role', small ? 'region' : 'dialog');
        if (small) call.stage.removeAttribute('aria-modal'); else call.stage.setAttribute('aria-modal', 'true');
        const says = small ? 'Open the call' : 'Make the call small';
        call.sizeBtn.title = says;
        call.sizeBtn.setAttribute('aria-label', says);
        call.sizeBtn.replaceChildren(icon(small ? 'maximize' : 'minimize'));
        dock(call);
    }

    function shrinkStage() {
        const call = G.call;
        if (!call || !call.stage) return;
        call.view = 'mini';
        sized(call);
        renderBars(call.conversationId);
    }

    function expand() {
        const call = G.call;
        if (!call || !call.stage) return;
        call.view = 'full';
        sized(call);
        // Opened from the tab or from the chat, the keyboard is still outside it.
        if (!call.stage.contains(document.activeElement)) call.stage.focus({ preventScroll: true });
    }

    // Whether a person's picture fills its tile (cover) or is shown whole in it (contain): it fills it when the two
    // have about the same shape, both wide or both upright and filling cuts away no more than two fifths of the
    // picture, and is shown whole when they differ (an upright picture in a wide tile, or a wide one in an upright
    // tile, filled, would be cut to its middle and look zoomed in; so would an upright phone's picture in a tile about
    // as wide as it is high, as two people's tiles side by side on a laptop are). Once the tile is tapped, the picture
    // is shown whole until it is tapped again. A screen shown is always shown whole.
    // The tile's button does the same by keyboard, and is there while a press changes something.
    function fitTile(t) {
        const v = t.video, box = t.tile, whole = box.classList.contains('is-whole');
        const pw = v.videoWidth, ph = v.videoHeight, tw = box.clientWidth, th = box.clientHeight;
        const alike = !!(pw && ph && tw && th) && !box.classList.contains('is-screen') && (pw >= ph) === (tw >= th)
            && Math.max(pw / ph, tw / th) / Math.min(pw / ph, tw / th) <= FILL_MOST;
        box.classList.toggle('is-fill', alike && !whole);
        if (!t.look) return;
        const none = v.hidden || !alike;
        if (none && document.activeElement === t.look) keepKeys(box);
        t.look.hidden = none;
        const says = whole ? 'fill the tile again' : 'show the whole picture';
        if (t.look.dataset.says !== says) {
            t.look.dataset.says = says;
            t.look.setAttribute('aria-label', `${t.look.dataset.who}: ${says}`);
        }
        const tip = none ? '' : `Tap to ${says}`;
        if (box.title !== tip) box.title = tip;
    }

    // What has the keyboard is about to go: the call keeps it, not the page behind it.
    function keepKeys(tile) {
        const stage = tile.closest('.group-call-stage');
        if (stage) stage.focus({ preventScroll: true });
    }

    function makeTile(call, userId, self) {
        const tile = el('div', 'group-call-tile' + (self ? ' is-self' : ''));
        tile.dataset.user = userId;
        const video = el('video', 'group-call-video');
        video.autoplay = true;
        video.playsInline = true;
        video.muted = true;               // the sound plays from its own element
        const avatar = el('div', 'call-avatar group-call-avatar');
        avatar.appendChild(el('span', null, initials(self ? 'You' : nameOf(call.conversationId, userId))));
        if (window.ProfilePhoto) window.ProfilePhoto.onto(avatar, memberOf(call.conversationId, userId));
        const cap = el('div', 'group-call-cap');
        const name = el('span', 'group-call-name', self ? 'You' : nameOf(call.conversationId, userId));
        const mic = el('span', 'group-call-mic');
        mic.appendChild(icon('mic-off'));
        mic.hidden = true;
        const weak = el('span', 'group-call-weak', 'Connecting');
        weak.hidden = true;
        const shown = el('span', 'group-call-shown');
        shown.appendChild(icon('monitor'));
        shown.appendChild(el('span', null, self ? 'Your screen' : 'Screen'));
        shown.hidden = true;
        cap.append(name, mic, shown, weak);
        // How the connection with them is doing: bars and a word, once connected.
        let signal = null;
        if (!self && window.CallQuality) {
            signal = window.CallQuality.mark('good', nameOf(call.conversationId, userId));
            signal.hidden = true;
            cap.appendChild(signal);
        }
        // For the keyboard: a press on the tile itself goes to the tile, which a hand moves the small window by.
        let look = null;
        if (!self) {
            look = el('button', 'group-call-look');
            look.type = 'button';
            look.dataset.who = nameOf(call.conversationId, userId);
            look.hidden = true;
        }
        tile.append(video, avatar, ...(look ? [look] : []), cap);
        // The pair cannot connect: said plainly, with one button that tries that pair again.
        let note = null;
        if (!self) {
            const who = nameOf(call.conversationId, userId);
            note = el('div', 'group-call-unreachable');
            note.setAttribute('role', 'status');
            note.appendChild(el('span', null, `Can't reach ${who}. Try again, or leave the call and join again.`));
            const again = smallButton('btn btn-sm btn-secondary group-call-again', 'Try again', null,
                () => tryAgain(call, userId));
            again.setAttribute('aria-label', `Try again to reach ${who}`);
            note.appendChild(again);
            note.hidden = true;
            tile.appendChild(note);
        }
        let audio = null;
        if (!self) {
            audio = el('audio', 'group-call-audio');
            audio.autoplay = true;
            tile.appendChild(audio);
        }
        call.grid.appendChild(tile);
        const t = { tile, video, avatar, mic, weak, audio, note, shown, signal, look };
        if (self) {
            video.srcObject = call.local;
            video.classList.add('is-mirror');
        } else {
            // A picture fills its tile when the two have about the same shape, and is shown whole when they differ
            // (fitTile); a tap shows it whole, or fills it again.
            video.addEventListener('resize', () => fitTile(t));
            video.addEventListener('loadedmetadata', () => fitTile(t));
            tile.addEventListener('click', (e) => {
                if (e.target.closest('button:not(.group-call-look), .group-call-check')) return;
                tile.classList.toggle('is-whole');
                fitTile(t);
            });
            if (call.tileSizes) call.tileSizes.observe(tile);
        }
        call.tiles.set(self ? 'self' : userId, t);
        return t;
    }

    // Drawn anew only when it is another one: a press on the button began on it.
    function drawIcon(button, name) {
        if (button.dataset.icon === name) return;
        button.dataset.icon = name;
        button.replaceChildren(icon(name));
    }

    function render(call) {
        if (call && call.wait && call.local) {
            call.wait.shows({ local: call.local, muted: call.muted || !call.local.getAudioTracks().length,
                camOn: call.camOn, picture: call.local.getVideoTracks().length > 0 });
        }
        if (!call || !call.grid) return;
        // One tile per person in the call, besides one's own. A tile taken away is no longer watched for its size.
        // Everybody on the call's list, connected or not.
        const each = call.mesh ? new Map(call.mesh.each.map((one) => [one.person, one])) : null;
        const people = each ? window.GroupCallSign.shownAs(each) : call.people;
        if (each) {
            const not = notYet(call, call.mesh.each);
            sayComing(call, not, people);
            [...not.came, ...not.connecting].forEach((one) => people.delete(one.person));
        }
        call.tiles.forEach((t, key) => {
            if (key === 'self' || people.has(key)) return;
            if (call.tileSizes) call.tileSizes.unobserve(t.tile);
            if (t.tile.contains(document.activeElement)) keepKeys(t.tile);
            t.tile.remove();
            call.tiles.delete(key);
        });
        people.forEach((peer, uid) => {
            let t = call.tiles.get(uid);
            if (!t) t = makeTile(call, uid, false);
            if (t.video.srcObject !== peer.stream) t.video.srcObject = peer.stream;
            if (t.audio && t.audio.srcObject !== peer.stream) t.audio.srcObject = peer.stream;
            const v = peer.stream && peer.stream.getVideoTracks().find((x) => x.readyState === 'live' && !x.muted);
            const showPicture = !!v && (peer.state.cam || peer.state.screen);
            t.video.hidden = !showPicture;
            t.avatar.hidden = showPicture;
            // A screen shown: its tile first, across the call, the whole screen in view.
            const screen = !!v && peer.state.screen && (!each || peer.shows.video === 'screen');
            t.tile.classList.toggle('is-screen', screen);
            fitTile(t);
            t.shown.hidden = !screen;
            t.tile.setAttribute('aria-label', screen ? `${nameOf(call.conversationId, uid)} is showing their screen` : nameOf(call.conversationId, uid));
            t.mic.hidden = peer.state.mic;
            const silent = peer.connected && !peer.quiet && peer.unheard;
            const word = silent ? 'No sound comes' : 'Connecting';
            if (t.weak.textContent !== word) t.weak.textContent = word;
            t.weak.hidden = (peer.connected && !peer.quiet && !silent) || peer.unreachable;
            t.note.hidden = !peer.unreachable;
            if (t.signal) {
                // Through a media server there is one connection for all, and nothing is known of theirs.
                t.signal.hidden = !!peer.served || !peer.connected || peer.quiet || silent || !!call.lost;
                window.CallQuality.setMark(t.signal, peer.quality ? peer.quality.shown : 'good', nameOf(call.conversationId, uid));
            }
            t.tile.classList.toggle('is-connected', peer.connected);
            if (each) call.sign.dress(t, each.get(uid));
        });
        const self = call.tiles.get('self');
        if (self) {
            // While this page shows its screen, its own tile shows what the others see.
            const showing = !!(call.sharing && call.screen);
            const source = showing ? call.screen : call.local;
            if (self.video.srcObject !== source) self.video.srcObject = source;
            self.video.classList.toggle('is-mirror', !showing);
            self.tile.classList.toggle('is-showing', showing);
            self.shown.hidden = !showing;
            const camLive = call.camOn && call.local.getVideoTracks().some((x) => x.enabled && x.readyState === 'live');
            self.video.hidden = !(camLive || showing);
            self.avatar.hidden = camLive || showing;
            self.mic.hidden = !call.muted;
        }
        const n = people.size + 1;
        call.grid.dataset.count = String(n);
        if (call.titleNode) {
            const c = conversation(call.conversationId);
            call.titleNode.textContent = `${(c && c.title) || 'Group call'} · ${n} ${n === 1 ? 'person' : 'people'}`;
        }
        if (call.micBtn) {
            // No microphone left: the others are told so, and Unmute looks for one again (toggleMute).
            const none = !call.local || call.local.getAudioTracks().length === 0;
            call.micBtn.disabled = !call.local;
            call.micBtn.classList.toggle('is-off', call.muted || none);
            drawIcon(call.micBtn, call.muted || none ? 'mic-off' : 'mic');
            call.micBtn.title = call.muted || none ? 'Unmute' : 'Mute';
            call.micBtn.setAttribute('aria-label', call.micBtn.title);
            call.micBtn.setAttribute('aria-pressed', String(call.muted || none));
        }
        if (call.camBtn) {
            call.camBtn.classList.toggle('is-off', !call.camOn);
            drawIcon(call.camBtn, call.camOn ? 'video' : 'video-off');
            call.camBtn.title = call.camOn ? 'Turn the camera off' : 'Turn the camera on';
            call.camBtn.setAttribute('aria-label', call.camBtn.title);
        }
        if (call.screenBtn) {
            call.screenBtn.hidden = !call.sharing && (!canShowScreen() || (G.config || {}).screen_share === false);
            call.screenBtn.classList.toggle('is-active', !!call.sharing);
            call.screenBtn.title = call.sharing ? 'Stop showing your screen' : 'Show your screen';
            call.screenBtn.setAttribute('aria-label', call.screenBtn.title);
            call.screenBtn.setAttribute('aria-pressed', String(!!call.sharing));
        }
    }

    function tick(call) {
        if (G.call !== call || !call.statusNode) return;
        looksIn(call);
        if (performance.now() >= call.due) render(call);
        if (call.calling && call.mesh.all.length > 1) call.calling = false;
        const text = call.calling ? 'Calling' : clock((Date.now() - startOf(call)) / 1000);
        if (call.statusNode.textContent !== text) call.statusNode.textContent = text;
    }

    async function toggleMute(call) {
        if (!call.local) return;
        if (!call.local.getAudioTracks().length) {
            // Pressed to speak, with none here so far: one plugged in since is taken.
            const fresh = await anotherMic(call);
            if (G.call !== call || (!fresh && call.micOpening)) return;
            if (!fresh) { toast('The browser finds no microphone.', 'info'); return; }
            call.muted = true;
            speak(call);
        }
        call.muted = !call.muted;
        call.local.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
        if (call.mesh) call.mesh.turned();
        sendState(call);
        render(call);
        dock(call);
    }

    // ------------------------------------------------------------------ showing a screen

    // One press at a time: a second press while the vault or the browser asks would start a second capture.
    async function toggleScreen(call) {
        if (G.call !== call || !call.id || call.screenBusy) return;
        call.screenBusy = true;
        try {
            if (call.sharing) await stopScreen(call);
            else await startScreen(call);
        } finally { call.screenBusy = false; }
    }

    async function startScreen(call) {
        if (!canShowScreen()) { toast('This browser cannot show a screen.', 'info'); return; }
        if (!linesCanSend(call)) { toast(SCREEN_TOO_LATE, 'info'); return; }
        // Someone else shows theirs (their page said so): told at once, never asked which screen.
        const other = Array.from(call.people.values()).concat(call.mesh ? call.mesh.each.map((one) => one.peer) : [])
            .find((p) => p && p.state.screen);
        if (other) {
            toast(`${nameOf(call.conversationId, other.userId)} is showing their screen. One person at a time can show a screen in a group call.`, 'info');
            return;
        }
        // Someone stopped showing theirs a moment ago (their page said so): the vault lets their turn go with their
        // next word, within 15 s, and refuses a begin until then. So this one waits, unless an answer since says the
        // vault no longer has them showing one.
        const ended = call.screenEnded;
        const known = call.vaultSharer;
        if (ended && Date.now() - ended.at < (call.wordEvery || 15000) + 2000
            && !(known && known.at > ended.at && known.userId !== ended.userId)) {
            toast(`${nameOf(call.conversationId, ended.userId)} stopped showing their screen a moment ago. You can show yours in a few seconds.`, 'info');
            return;
        }
        // The browser asks which screen at once, within the press (browsers ask only then); the vault after, as it
        // keeps who shows one.
        let stream = null;
        try {
            stream = await navigator.mediaDevices.getDisplayMedia({
                video: { width: { max: SCREEN_WIDTH }, height: { max: SCREEN_WIDTH }, frameRate: { max: SCREEN_FPS } },
                audio: false,
            });
        } catch (_) { return; }                         // the person chose nothing
        const track = stream.getVideoTracks()[0];
        if (G.call !== call || !track) { stopStream(stream); return; }
        try { track.contentHint = 'detail'; } catch (_) { /* not supported: the browser's own choice */ }
        // Kept on the call while the begin is on its way, so leaving (or a page the browser keeps) stops capturing it
        // there and then rather than when the vault answers.
        call.screenPending = true;
        call.pendingScreen = stream;
        let out = null;
        try {
            out = await alive(call, 'begin');
        } catch (e) {
            stopStream(stream);
            if (G.call === call) toast((e && e.status && e.message) || 'Your screen could not be shown.', 'error');
            return;
        } finally {
            call.screenPending = false;
            if (call.pendingScreen === stream) call.pendingScreen = null;
        }
        // Refused (someone else shows theirs, turned off, too many of late), or no answer (the call left meanwhile).
        const no = out ? out.screen_refused : null;
        if (!out || no) {
            stopStream(stream);
            if (G.call === call && no) toast(no.detail || 'Your screen could not be shown.', no.why === 'taken' || no.why === 'gone' ? 'info' : 'error');
            return;
        }
        // Left meanwhile (the place, and its share, ended with it), or stopped from the browser's own bar already: the
        // tab's next word says it shows none.
        if (G.call !== call || track.readyState === 'ended') {
            stopStream(stream);
            return;
        }
        // The browser's own Stop (its bar, or the window shown closed) ends the share as the button does.
        track.addEventListener('ended', () => { if (G.call === call && call.screen === stream) stopScreen(call); });
        call.screen = stream;
        call.sharing = true;
        swapPicture(call);
        sendState(call);
        render(call);
    }

    // Stop showing the screen: capturing stops at once, the camera (or nothing) goes back on each connection, and the
    // others' pages are told over the connections. The vault learns it from the tab's next word that it is there,
    // within 15 s, which says it shows none (each word after says it again); meanwhile its turn is still this tab's.
    // No request of its own: its time would tell a Stop from the tab's other words. ``why``: said to the person, when
    // the page stopped it itself.
    async function stopScreen(call, why) {
        if (!call.sharing && !call.screen) return;
        const stream = call.screen;
        call.screen = null;
        call.sharing = false;
        stopStream(stream);
        if (G.call !== call) return;
        swapPicture(call);
        sendState(call);
        render(call);
        if (why) toast(why, 'info');
    }

    function toggleCam(call) {
        const cam = call.local.getVideoTracks()[0];
        if (!cam) return;
        call.camOn = !call.camOn;
        cam.enabled = call.camOn;
        if (call.mesh) call.mesh.turned();
        sendState(call);
        render(call);
    }

    // ------------------------------------------------------------------ the socket

    window.addEventListener('dockvault:group-call', (e) => {
        const ev = e.detail || {};
        const call = G.call;
        // Joining, its answer not here yet. A setup message to this tab is kept until the answer gives the call's
        // id (an offer from someone who joined just after arrives first). A tab's leaving and joining told to the
        // people in the call (this tab's join has taken its place) are kept to be read against the answer's list:
        // a leave told after the list was read is newer than it. A call's end is kept too: the answer for a call
        // that ended meanwhile closes at once. Nothing else is replayed over the answer (it would close a fresh
        // connection, or this tab itself); a change after the answer comes as an offer or through alive.
        const outsideOf = !!call && call.outside && ev.call_id === call.id && ev.call_event !== 'ended';
        if (outsideOf && ['joined', 'left', 'waiting'].includes(ev.call_event)) refreshCard(call.conversationId);
        if (call && (outsideOf || (call.id === null && String(ev.conversation_id) === call.conversationId))) {
            if (ev.call_event === 'ended' && ev.call_id) {
                if (call.ended.size < QUEUE_MAX) call.ended.add(String(ev.call_id));
                return;
            }
            if ((ev.call_event === 'left' || ev.call_event === 'joined') && ev.device && String(ev.actor_id) !== me()) {
                if (call.moves.length >= QUEUE_MAX) call.moves.shift();
                call.moves.push(ev);
                return;
            }
            const kept = ev.call_event === 'signal' ? ev.to_device === DEVICE
                : KEY_EVENTS.has(ev.call_event);
            if (!kept) return;
            // Full: the oldest go (the newest are the ones still current), and the console says so once a call.
            if (call.queue.length >= QUEUE_MAX) {
                call.queue.shift();
                if (!call.queueFull) {
                    call.queueFull = true;
                    console.warn('Group call: too many setup messages came while joining; the oldest were dropped.');
                }
            }
            call.queue.push(ev);
            return;
        }
        dispatch(ev);
    });

    // About a call's encryption: its list, the check, and on the way through a media server the call's secret.
    const KEY_EVENTS = new Set(['change', 'check', 'pair', 'secret', 'step', 'held']);

    function dispatch(ev) {
        if (ev.call_event === 'signal') onSignal(ev);
        else if (ev.call_event === 'joined' || ev.call_event === 'started') onJoined(ev);
        else if (ev.call_event === 'waiting') onWaiting(ev);
        else if (ev.call_event === 'left') onLeft(ev);
        else if (ev.call_event === 'ended') onEnded(ev);
        else if (KEY_EVENTS.has(ev.call_event)) onKeys(ev);
    }

    function catchUp() {
        loadConfig().catch(() => {});
        const seen = new Set(G.bars.values());
        seen.forEach((cid) => refreshCard(cid));
        if (!G.call) return;
        alive(G.call);
        // Who fell out of step while the socket was down was told on it only, and the number says nothing of it.
        // (Whoever waits outside has no list yet.)
        if (G.call.id && G.call.mesh && G.call.mesh.list) G.call.mesh.list.readNow();
    }

    window.addEventListener('dockvault:catch-up', catchUp);
    window.addEventListener('dockvault:socket', (e) => {
        if (!e.detail || e.detail.state !== 'open' || e.detail.kept) return;
        setTimeout(() => { if (me()) catchUp(); }, 1500 + (e.detail.spread || 0));
    });
    window.addEventListener('dockvault:signed-in', () => { G.config = null; loadConfig().catch(() => {}); });

    // How long a group call still links this tab to someone once its last connection with another person went down:
    // a connection being set up again after a network change, someone reloading or joining again.
    const LINK_GRACE_MS = 20000;

    // Whether this tab's group call links it to someone now, read by static/js/session-watch.js, which keeps the
    // person signed in meanwhile: the tab has its place in the call, and a connection with at least one other person
    // is up now, or was until LINK_GRACE_MS ago. Alone in the call, or with nobody reached, it does not: an unattended
    // tab left in a call of one is signed out as any other.
    function linked() {
        const call = G.call;
        if (!call || !call.id) return false;
        for (const peer of call.people.values()) {
            if (peer.pc && peer.pc.connectionState === 'connected') return true;
        }
        if (served(call)) return true;
        return !!call.lastLinked && Date.now() - call.lastLinked < LINK_GRACE_MS;
    }

    // Leaves a call at a sign-out. Returns the leave's request (null with no call), so the sign-out sends its own
    // once the vault has answered it: sent after, the leave would be refused with the session, and the others would
    // keep this tab until its place goes silent.
    function reset() {
        const leaving = G.call ? leave() : (G.endings.size ? soon(Array.from(G.endings.values()), 4000) : null);
        // Not said on with the session of whoever signs in next.
        if (leaving) leaving.then(() => G.endings.forEach((end) => end.stop()));
        G.cards.clear();
        G.told.clear();
        G.dismissed.clear();
        G.config = null;
        G.was = null;
        return leaving;
    }

    window.GroupCalls = {
        attach,
        detach,
        reset,
        // Leaves the call this tab has its place in, and nothing else (static/js/session-watch.js, just before a
        // session whose renewal was refused ends); the leave's request, or null with no call.
        end: () => (G.call ? leave() : null),
        inCall: () => !!G.call,
        // In a group call this tab has its place in, with someone else connected to it (linked).
        connected: linked,
        // For the page tests only: script of this page's own origin can read them, as it can read everything else.
        _state: G,
        _device: DEVICE,
    };
})();
