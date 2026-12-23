/*
 * Calls (app/core/calls.py): audio and video calls between the two people of a direct conversation.
 *
 * The sound, the picture and a shared screen go straight between the two browsers over WebRTC, encrypted by the
 * browsers, or through the deployment's call relay (TURN) when the two cannot reach each other directly; never
 * through the vault's server. The server rings the other person, passes the browsers' setup messages between the
 * two tabs of the call (POST /chat/calls/{id}/signal, and the socket's call frames), and keeps the call's record.
 *
 * - Window.Calls.start(conversationId, 'audio' | 'video') rings the other person from this tab.
 * - An incoming call shows a card in the corner of every page, with Decline, Accept and (for a video call) Accept
 *   with video; the other tabs of the same person stop ringing once one answers.
 * - A call fills the window (the stage), or shrinks to a small window in the corner that stays while the person moves
 *   around the app; it ends when either side hangs up, when the other side's browser goes away, or when the
 *   connection cannot be made again.
 *
 * Both sides negotiate one audio and one video channel from the start, so turning the camera on in an audio call
 * and showing a screen only swap what is sent (replaceTrack), with no renegotiation. Mute, camera and screen states
 * travel on a data channel between the two browsers.
 *
 * An encrypted call (static/js/call_crypto.js; made when this page has what its keys need) seals every frame in a
 * worker before the browser sends it, under a secret the two pages make through the vault without the vault learning
 * it. Such a call has a Seal (call.seal: the worker and this tab's keys) and a wire (call.wire: the one connection with
 * the worker on it), and its sign and check (call.sign, static/js/call_sign.js). Its rules:
 *
 * - The microphone and the pictures go on the connection through put() only, and only once the worker has the secret.
 * - The other side's texts are taken only after the keys module accepted what came with them, and only when they say
 *   what a call has. Else the call ends and says so.
 * - Each connection has its own certificate, its own numbers and its own halves of the secret. The caller begins it;
 *   the same connection on another network keeps all of them. When what arrives does not open, or an answer does not
 *   belong to what was offered, the caller begins a new one.
 *
 * How the connection is doing (static/js/call_quality.js) is read every few seconds, in this browser only (nothing is
 * sent to the server or logged): the call shows good, fair or poor, this person is told in plain words when their own
 * side struggles, and while their upload or processor cannot keep up the camera's picture is sent smaller and slower
 * (a screen shown only slower) until the connection is good again.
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

    const C = {
        config: null,
        call: null,            // the call this tab is in (or placing)
        incoming: new Map(),   // call id -> {info, node}
        over: new Set(),       // the ids of the last calls that ring no more, here or anywhere
        rang: new Set(),       // the ids of the last calls that rang here and that nobody has taken or declined here
        endings: new Map(),    // the calls this tab has left and the vault has not heard so yet: id -> the repeated end
        declined: new Map(),   // the calls declined here, the same way
        asks: 0,               // how often the vault was asked which calls there are (catchUp), and the last of the
        told: 0,               // questions whose answer was taken
        entering: null,        // while a page opened by a call's notice is not ready to take one (askFirst)
        early: [],             // call frames that came before this tab learnt its new call's id
        root: null,
        gen: 0,                // counts sign-outs: work begun for one person is dropped for the next
        focusBefore: null,     // where the focus was before the call filled the window
        lastOutside: null,     // the last element focused outside the call and its cards
        vaultAhead: null,      // how far the vault's clock is ahead of this page's (ms), as best known
        vaultReadings: [],     // the readings it is known from: { at: this page's steady clock, ahead }
        clockWindowMs: 120000, // how long a reading counts
    };

    // The focus a full-window call gives back: the last place focused outside the call (not the Accept button of
    // a card, which is gone by then).
    document.addEventListener('focusin', (e) => {
        const t = e.target;
        if (t && t.closest && !t.closest('#call-root, #call-incoming-stack')) C.lastOutside = t;
    });

    // ------------------------------------------------------------------ small helpers

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function icon(name, cls) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon ' + (cls || ''));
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

    function api(path, options) {
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    function post(path, body) {
        return api(path, { method: 'POST', body: JSON.stringify(body || {}) });
    }

    function me() { return (typeof currentUser !== 'undefined' && currentUser) ? String(currentUser.id) : ''; }

    function toast(text, kind) { if (typeof showToast === 'function') showToast(text, kind || 'info'); }

    function initials(name) {
        const parts = String(name || '?').split(/[\s._@-]+/).filter(Boolean);
        return ((parts[0] || '?')[0] + (parts[1] ? parts[1][0] : '')).toUpperCase();
    }

    function bigAvatar(person, cls) {
        const a = el('div', 'call-avatar ' + (cls || ''));
        a.appendChild(el('span', null, initials(person.username)));
        if (window.ProfilePhoto) window.ProfilePhoto.onto(a, person);
        return a;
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
            C.vaultReadings.push({ at, ahead: now - Date.now() });
            const last = C.vaultReadings.length - 1;
            C.vaultReadings = C.vaultReadings.filter((r, i) => i === last || at - r.at <= C.clockWindowMs);
            C.vaultAhead = Math.max(...C.vaultReadings.map((r) => r.ahead));
        }
        const answered = vaultMs(info.answered_at);
        if (call && answered !== null) call.answeredAt = answered;
    }

    // When the call began, on this page's clock: when the vault noted it answered, the same moment for both people
    // whatever their own clocks say; until that is known, when this page connected.
    function startOf(call) {
        return call.answeredAt !== null && C.vaultAhead !== null ? call.answeredAt - C.vaultAhead : call.startedAt;
    }

    function clock(seconds) {
        const s = Math.max(0, Math.floor(seconds));
        const h = Math.floor(s / 3600);
        const m = Math.floor((s % 3600) / 60);
        const r = s % 60;
        const two = (n) => (n < 10 ? '0' : '') + n;
        return h ? `${h}:${two(m)}:${two(r)}` : `${m}:${two(r)}`;
    }

    // ------------------------------------------------------------------ settings and people

    // A question, and a press the vault acts on: given up when they hang (CallConnection.within).
    function ask(path) {
        const N = window.CallConnection;
        return N.within(N.ASK_MS, (signal) => api(path, { signal }));
    }

    function press(path, body) {
        const N = window.CallConnection;
        return N.within(N.PRESS_MS, (signal) => api(path, { method: 'POST', body: JSON.stringify(body), signal }));
    }

    async function loadConfig(fresh) {
        if (!fresh && C.config && Date.now() - C.config._at < 10 * 60 * 1000) return C.config;
        return takeConfig(await ask('/chat/calls/config'));
    }

    // The settings at a sign-in and once the live connection is there, a moment later: one answer does for both, and
    // for the calls of groups (static/js/group_calls.js). A call asks again itself (settingsNow), and so does whatever
    // failed (catchUp).
    const JUST_READ_MS = 10 * 1000;
    let readingConfig = null;
    function configJustRead() {
        if (C.config && Date.now() - C.config._at < JUST_READ_MS) return Promise.resolve(C.config);
        if (!readingConfig || readingConfig.gen !== C.gen) {
            const asked = { gen: C.gen, answer: loadConfig(true) };
            const over = () => { if (readingConfig === asked) readingConfig = null; };
            asked.answer.then(over, over);
            readingConfig = asked;
        }
        return readingConfig.answer;
    }

    function takeConfig(cfg) {
        cfg._at = Date.now();
        C.config = cfg;
        window.Sounds.vaultDefault(cfg.sounds);
        return cfg;
    }

    // The settings as a call is placed or taken. Asked for too often in the last minute (all pages of one person count
    // together), those read before do: the vault was reached, and it holds the call to its settings itself.
    function settingsNow() {
        return loadConfig(true).catch((e) => { if (!C.config || !e || e.status !== 429) throw e; return C.config; });
    }

    async function conversation(id) {
        const S = window.Chat && window.Chat._state;
        const known = S && S.byId && S.byId.get(String(id));
        if (known) return known;
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(id)}`);
            return out.conversation || out;
        } catch (_) {
            return null;
        }
    }

    function otherOf(conv) {
        if (!conv) return { id: null, username: 'Someone' };
        const other = (conv.members || []).find((m) => String(m.id) !== me());
        return other || { id: null, username: conv.title || 'Someone' };
    }

    // ------------------------------------------------------------------ media

    // A phone or tablet (a touch screen as its pointer).
    function touchDevice() {
        return !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
    }

    // The camera, asked for at about 720 lines: on a phone or tablet by height only, in no shape (asked for a wide
    // picture, a phone held upright cuts its upright one to a wide one, which looks zoomed in on the other side);
    // elsewhere a wide picture, as webcams give.
    function cameraAsk(more) {
        const size = touchDevice() ? { height: { ideal: 720 } } : { width: { ideal: 1280 }, height: { ideal: 720 } };
        return Object.assign(size, more || {});
    }

    // A phone: a touch screen, and a small one (less than 600 points on its short side, where a tablet has more).
    function phoneDevice() {
        const s = window.screen;
        const short = s ? Math.min(s.width || 0, s.height || 0) : 0;
        return touchDevice() && (!short || short < 600);
    }

    // The most a camera's picture is sent at: from a phone 480 lines on its short side, 0.8 Mbit/s and 24 frames a
    // second; from other devices, a tablet too, 720 lines, 1.5 Mbit/s and 30 (the lower limits were measured on a
    // phone's upload). A picture sent at more fills a slow upload, and the voice waits behind it; at no more, it
    // leaves most uploads room to spare, and its size suits its bitrate, so the browser does not have to lower it on
    // its own (which the quality reading would take for an upload that cannot keep up). Each step the quality
    // reading lowers it goes from these.
    function cameraLimits(track) {
        const phone = phoneDevice();
        const set = track && track.getSettings ? track.getSettings() : {};
        const short = Math.min(set.width || 0, set.height || 0);
        const lines = phone ? 480 : 720;
        return {
            maxBitrate: phone ? 800000 : 1500000, maxFramerate: phone ? 24 : 30,
            scaleResolutionDownBy: short > lines ? short / lines : 1,
        };
    }

    async function getMedia(video) {
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            throw new Error('This browser cannot make calls here. Calls need a secure (https) address.');
        }
        const audio = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
        try {
            return await navigator.mediaDevices.getUserMedia({
                audio,
                video: video ? cameraAsk({ frameRate: { ideal: 30 } }) : false,
            });
        } catch (e) {
            if (video && e && (e.name === 'NotFoundError' || e.name === 'OverconstrainedError')) {
                toast('No camera was found: the call starts with sound only.', 'info');
                return getMedia(false);
            }
            if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) {
                throw new Error('The browser was not allowed to use your microphone' + (video ? ' or camera' : '')
                    + '. Allow it in the address bar and try again.');
            }
            if (e && e.name === 'NotFoundError') throw new Error('No microphone was found.');
            if (e && e.name === 'NotReadableError') throw new Error('Your microphone or camera is in use by another program.');
            throw new Error('The microphone could not be opened.');
        }
    }

    // A call that failed while it was being placed or taken: ended if it is still this page's call, else (another call
    // was taken meanwhile) only its own microphone and camera are stopped, and the other call goes on.
    function dropFailed(call) {
        if (C.call === call) finish('quiet');
        else stopStream(call.local);
    }

    function stopStream(stream) {
        if (stream) stream.getTracks().forEach((t) => { try { t.stop(); } catch (_) { /* gone */ } });
    }

    // ------------------------------------------------------------------ the call

    function newCall(o) {
        return Object.assign({
            id: null, conversationId: null, kind: 'audio', role: 'caller', peer: { username: 'Someone' },
            state: 'preparing', view: 'full', pc: null, dc: null, local: null, cam: null, screen: null,
            remote: new MediaStream(), remoteDevice: null, sendChain: Promise.resolve(), pendingLocal: [],
            pendingRemote: [], startedAt: 0, answeredAt: null, timers: [], muted: false, camOn: false, sharing: false,
            peerState: { mic: true, cam: false, screen: false }, restarted: false, ready: null,
            quality: null, offerSent: false,
            // The connection lost and made again (watchLink): whether it is lost now and since when, the number of
            // the last offer to connect anew, when one last went or came (or was asked for: ``asked``).
            reconnecting: false, lostAt: 0, link: null, tries: 0, replaced: 0, offeredAt: 0, asked: false,
            // The connection made anew (renew): the number of the first offer of the one in use, and of the other
            // side's last offer with its certificate, by which a new connection of theirs is known.
            madeWith: 0, heard: 0, theirs: '', renewNext: false, toldEnded: null, toldAt: -Infinity,
            // How often it was made anew, and one asked for that has to wait for it (renewals).
            renewals: window.CallConnection.renewals(Infinity), renewLater: null,
            // Setup messages are dealt with one after another (onSignal).
            turns: Promise.resolve(),
            // No sound comes from the other person, though their microphone is on (checkLink).
            unheard: false,
            // Network addresses hidden when the call began: also for a connection made later in it.
            relayOnly: false,
            line: window.CallConnection.line(api),
            // The stream the voice goes out in, apart from the picture's (local). A browser keeps the sound and the
            // picture of one stream in step: on a slow upload the picture waits to be sent, and the voice waited with
            // it, late by as long. In a call the voice comes first; the picture may show a moment after it.
            voice: new MediaStream(),
            // An encrypted call: its worker and keys, the connection the worker is on, what this tab has with the
            // other one, the other tab's public key, what each line shows by its seal, and what is told about it.
            seal: null, wire: null, pair: null, peerKey: null, shows: {}, sign: null,
        }, o);
    }

    function videoSender(call) {
        const t = call.pc && call.pc.getTransceivers().find((x) => x.receiver && x.receiver.track && x.receiver.track.kind === 'video');
        return t ? t.sender : null;
    }

    // Whether the picture line was agreed able to send. With video and showing a screen both off when the call began,
    // it only receives (the server refuses one that sends), and turned on later, nothing negotiates it again: a
    // screen put on it would reach nobody.
    function pictureLineSends(call) {
        const t = call.pc && call.pc.getTransceivers().find((x) => x.receiver && x.receiver.track && x.receiver.track.kind === 'video');
        // A connection just made anew has agreed to nothing yet: as it will be.
        const way = t && (t.currentDirection || t.direction);
        return way === 'sendrecv' || way === 'sendonly';
    }

    // What goes out on the line of sound or of pictures from now on: a track and what it shows, or null. Every track of
    // a call goes on through here; in an encrypted one it waits until the worker has the secret (Link.put).
    function put(call, kind, track, source) {
        if (call.seal) return call.wire ? call.wire.put(kind, track, source) : Promise.resolve();
        return putOn(call, kind === 'audio' ? audioSender : videoSender, track);
    }

    function audioSender(call) {
        const t = call.pc && call.pc.getTransceivers().find((x) => x.receiver && x.receiver.track && x.receiver.track.kind === 'audio');
        return t ? t.sender : null;
    }

    function sendSignal(call, data) {
        call.sendChain = call.sendChain.then(() => {
            if (C.call !== call || !call.id) return null;
            const path = `/chat/calls/${encodeURIComponent(call.id)}/signal`;
            const body = JSON.stringify({ device: DEVICE, data });
            const sent = call.line.ask(path, { method: 'POST', body }).catch((e) => {
                if (e && e.status === 409 && C.call === call) finish('ended');
            });
            // In order, but never held up for long: a request on a network that went away can hang for minutes.
            return Promise.race([sent, new Promise((go) => { later(call, go, 4000); })]);
        });
        return call.sendChain;
    }

    // Whether the microphone gives sound: not when it was unplugged, or while the device keeps it for something else.
    function micLive(call) {
        return !!call.local && call.local.getAudioTracks().some((t) => t.readyState === 'live' && !t.muted);
    }

    // The other side is told when the microphone goes, and when it is back.
    function watchMic(call, track) {
        const tell = () => { if (C.call === call) sendState(call); };
        if (track) ['ended', 'mute', 'unmute'].forEach((e) => track.addEventListener(e, tell));
    }

    function sendState(call) {
        if (call.dc && call.dc.readyState === 'open') {
            const state = { t: 'state', mic: !call.muted && micLive(call), cam: call.camOn, screen: call.sharing };
            try { call.dc.send(JSON.stringify(state)); } catch (_) { /* closed */ }
        }
    }

    // With video and screen sharing both off, no picture is offered or agreed to (the server refuses one that is).
    function pictureAllowed() {
        const cfg = C.config || {};
        return cfg.video !== false || cfg.screen_share !== false;
    }

    function makePeer(call, certificate) {
        const cfg = C.config || {};
        call.relayOnly = call.relayOnly || !!cfg.relay_only;
        const pc = new RTCPeerConnection({
            // An encrypted call has a certificate of its own. With the other word Chromium sends nothing at all on a line
            // without a transform; without it a transform that is missing or late would let frames out as they are, and
            // say nothing. Firefox does not know the word.
            ...(certificate ? { certificates: [certificate], encodedInsertableStreams: true } : null),
            // The relay's credential comes with the call (the start's answer, or asked for on answering).
            iceServers: call.ice || cfg.ice_servers || [],
            iceTransportPolicy: call.relayOnly ? 'relay' : 'all',
            bundlePolicy: 'max-bundle',
            rtcpMuxPolicy: 'require',
        });
        // Both sides make the same channel (negotiated), so neither waits for the other to open one.
        const dc = pc.createDataChannel('state', { negotiated: true, id: 0 });
        dc.onopen = () => { if (call.dc === dc) sendState(call); };
        dc.onmessage = (e) => {
            if (call.dc !== dc) return;
            const msg = window.CallConnection.word(e.target, e.data);
            // Any word is a sign of life, the answer to this page's own question before all.
            if (msg && call.link) call.link.flow.came(performance.now());
            if (msg && msg.t === 'state') {
                call.peerState = { mic: !!msg.mic, cam: !!msg.cam, screen: !!msg.screen };
                render();
            }
        };
        pc.onicecandidate = (e) => {
            if (!e.candidate || call.pc !== pc) return;
            const c = e.candidate.toJSON();
            const data = { type: 'candidate', candidate: { candidate: c.candidate || '', sdpMid: c.sdpMid == null ? null : c.sdpMid, sdpMLineIndex: c.sdpMLineIndex == null ? null : c.sdpMLineIndex } };
            if (call.seal) sendCandidate(call, data);
            else if (call.role === 'caller' && !call.offerSent) call.pendingLocal.push(data);
            else sendSignal(call, data);
        };
        pc.ontrack = (e) => {
            // In an encrypted call a track is played once a frame of it opened (playOpened).
            if (call.pc !== pc || call.seal) return;
            if (!call.remote.getTracks().includes(e.track)) call.remote.addTrack(e.track);
            e.track.onunmute = () => render();
            e.track.onmute = () => render();
            attachRemote(call);
        };
        pc.onconnectionstatechange = () => { if (call.pc === pc) onConnection(call); };
        return { pc, dc };
    }

    // The caller's two lines: the microphone, and what is shown (the screen, the camera, or nothing yet).
    function addLines(call) {
        const { pc } = call;
        pc.addTransceiver(call.local.getAudioTracks()[0], { direction: 'sendrecv', streams: [call.voice] });
        if (!pictureAllowed()) { pc.addTransceiver('video', { direction: 'recvonly' }); return; }
        pc.addTransceiver(shownTrack(call) || 'video', {
            direction: 'sendrecv', streams: [call.local], sendEncodings: [call.sharing ? {} : cameraLimits(call.cam)],
        });
    }

    function shownTrack(call) {
        return (call.sharing && call.screen && call.screen.getVideoTracks()[0]) || call.cam || null;
    }

    // Whether the connection's own encryption has ended, which no new address brings back: Firefox ends it within a
    // second or so of its network going, or of the other side's.
    function pcEnded(pc) {
        return pc.getSenders().some((s) => !!s.transport && s.transport.state === 'failed');
    }

    // Another connection in the place of one that ended, in the same call: the microphone, the camera and the screen go
    // on as they are, and nothing is asked again.
    function renew(call) {
        const { pc, dc } = call;
        Object.assign(call, makePeer(call));
        try { dc.close(); } catch (_) { /* closed */ }
        window.CallConnection.shut(pc);
        call.renewals.made(performance.now());
        Object.assign(call, { offerSent: false, pendingLocal: [], pendingRemote: [], quality: null });
        call.remote.getTracks().forEach((t) => call.remote.removeTrack(t));
        if (call.speech) { call.speech.stop(); call.speech = null; }
    }

    function onConnection(call) {
        if (C.call !== call) return;
        const s = call.pc.connectionState;
        showSign(call);
        if (s === 'connected') {
            window.Sounds.quiet();
            if (!call.startedAt) call.startedAt = Date.now();
            call.state = 'connected';
            watchLink(call);
            watchSpeech(call);
            adaptPicture(call);
        } else if (call.state === 'connected' && (s === 'disconnected' || s === 'failed')) {
            lose(call);
            // Lost already, and ended only now: not left to the next look.
            if (call.seal && pcEnded(call.pc)) tellEnded(call);
        } else if (s === 'failed') {
            // Never connected so far: once more with new addresses, then given up.
            if (call.role === 'caller' && !call.restarted) {
                call.restarted = true;
                restartIce(call);
            }
            later(call, () => { if (C.call === call && call.pc.connectionState === 'failed') hangUp('failed'); }, 15000);
        }
        render();
    }

    // ---- the connection lost, and made again (static/js/call_connection.js)

    // From the first time the call connects: looks twice a second whether anything arrives, and listens to what the
    // device says of its network.
    function watchLink(call) {
        const N = window.CallConnection;
        if (!N || call.link) return;
        call.link = {
            flow: N.flow(() => {
                if (call.dc && call.dc.readyState === 'open') {
                    try { call.dc.send(JSON.stringify({ t: 'ping' })); } catch (_) { /* closed */ }
                }
            }),
            doubtUntil: 0, reading: null,
        };
        call.unwatch = N.watch({
            lost: () => { if (C.call === call) lose(call); },
            // Back, or on another network: the old addresses are gone, so new ones are offered at once, lost or not.
            // The vault is told at once that this side is still there: it may have been silent for long by now.
            back: () => {
                if (C.call !== call) return;
                call.line.back(performance.now());
                call.renewals.again();                // it is known why the last ones ended
                Object.assign(call, { anew: 0, begunAt: 0 });
                offerAnew(call);
                sayHere(call);
            },
            doubt: () => {
                call.line.closed();
                call.link.doubtUntil = performance.now() + N.DOUBT_FOR_MS;
            },
            // The other side's setup messages come through the socket: what it sent before was missed.
            socket: () => {
                if (C.call !== call) return;
                call.line.opened();
                if (waitsForAnswer(call)) offerAnew(call);           // also with the sound back already
                else if (call.reconnecting) restartIce(call);
                if (call.reconnecting) sayHere(call);
            },
        });
        every(call, () => { checkLink(call); }, N.POLL_MS);
    }

    async function checkLink(call) {
        const N = window.CallConnection;
        const { link, pc } = call;
        // One reading at a time of each connection: one that was closed while it was read may never answer.
        if (C.call !== call || link.reading === pc) return;
        link.reading = pc;
        let report = null;
        try { report = await pc.getStats(); } catch (_) { /* closed */ }
        if (link.reading === pc) link.reading = null;
        if (C.call !== call || call.pc !== pc) return;
        const now = performance.now();
        if (report) link.flow.note(report, now);
        call.renewals.stands(now, !call.reconnecting);
        if (call.seal) standsSealed(call, now);
        // A connection can be up and carry no sound: said, or two people sit before a call that looks whole.
        const unheard = link.flow.unheard(now, !call.reconnecting && call.peerState.mic) >= N.SOUND_MS;
        if (unheard !== call.unheard) { call.unheard = unheard; render(); }
        if (!call.reconnecting) {
            const most = now < link.doubtUntil ? N.DOUBT_MS : N.STALL_MS;
            if (!N.online() || link.flow.silent(now) >= most) lose(call);
            return;
        }
        if (N.online() && call.pc.connectionState === 'connected' && link.flow.cameSince(call.lostAt)
            && link.flow.silent(now) < N.DOUBT_MS) {
            regain(call);
            return;
        }
        if (now - call.lostAt >= N.GIVE_UP_MS) {
            // Given up, unless the other side is still heard after all (a device that is wrong about its network).
            if (link.flow.silent(now) >= N.STALL_MS || call.pc.connectionState !== 'connected') hangUp('failed');
            return;
        }
        if (!N.online()) return;
        // At once, also when new addresses were offered just before: they do not help now. An encrypted call looks for
        // it each time (beginAnew has its own measure): when the way to the other side failed first, the connection had
        // said "failed" already and says nothing more.
        if (pcEnded(pc) && (call.seal || call.toldEnded !== pc)) {
            if (mayRenew(call, now)) tellEnded(call);            // else at a later look
            return;
        }
        const since = now - call.offeredAt;
        if (since >= (waitsForAnswer(call) ? N.UNANSWERED_MS : N.UNCONNECTED_MS)) {
            if (call.line.fresh(now)) offerAnew(call);           // else as soon as the socket opens (watchLink)
        }
    }

    // Whether the caller may make another connection now. The person called only asks for one.
    function mayRenew(call, now) { return call.role !== 'caller' || call.renewals.due(now) === 0; }

    // Whether this side's last offer, or its last request for one, is still without an answer.
    function waitsForAnswer(call) {
        return call.role === 'caller' ? call.pc.signalingState === 'have-local-offer' : call.asked;
    }

    function lose(call) {
        if (call.reconnecting || call.state !== 'connected') return;
        call.reconnecting = true;
        call.lostAt = performance.now();
        call.line.lost();
        window.Sounds.cue('lost');
        // One that has ended is told of also when an offer has only just gone: its addresses do not help.
        if (window.CallConnection.online()) {
            (pcEnded(call.pc) && mayRenew(call, performance.now()) ? tellEnded : restartIce)(call);
        }
        render();
    }

    function regain(call) {
        call.reconnecting = false;
        window.Sounds.cue('back');
        sayHere(call);
        render();
    }

    // Offered (or asked for) again now, without waiting for what was sent before: it may hang on a network that went.
    function offerAnew(call) {
        call.sendChain = Promise.resolve();
        call.offeredAt = 0;
        restartIce(call);
    }

    // The connection has ended on this side (pcEnded): the caller offers a new one, the person called asks for one.
    function tellEnded(call) {
        call.toldEnded = call.pc;
        call.toldAt = performance.now();
        if (call.seal) inTurn(call, () => (pcEnded(call.pc) ? beginAnew(call) : null));
        else offerAnew(call);
    }

    // New network addresses for the connection. Only the caller offers them, so two offers never cross; the person
    // called asks for them instead. Each offer has a number, which its answer gives back (onSignal). Where the
    // connection itself has ended (pcEnded), the caller offers a new one, and the person called says which one ended.
    async function restartIce(call) {
        const now = performance.now();
        if (call.offeredAt && now - call.offeredAt < 1000) return;      // just made
        // Another connection is needed, and it is too soon for one: made as soon as its time has come.
        if (call.role === 'caller' && (pcEnded(call.pc) || call.renewNext) && !mayRenew(call, now)) {
            renewSoon(call);
            return;
        }
        call.offeredAt = now;
        await freshRelay(call);
        if (C.call !== call) return;
        if (call.seal && pcEnded(call.pc)) { tellEnded(call); return; }
        // Of an encrypted call: that this side's new connection still waits for its first offer.
        const ended = call.seal ? !call.wire.theirs && call.heard > 0 : pcEnded(call.pc);
        if (call.role !== 'caller') {
            call.asked = true;
            sendSignal(call, ended ? { type: 'restart', ended: call.heard } : { type: 'restart' });
            return;
        }
        if (call.seal) { inTurn(call, () => offerSealed(call, true)); return; }
        try {
            call.tries += 1;
            const n = call.tries;
            if (ended || call.renewNext) {
                call.renewNext = false;
                call.madeWith = n;
                renew(call);
                addLines(call);
            }
            const { pc } = call;
            const N = window.CallConnection;
            const offer = await N.of(pc, pc.createOffer({ iceRestart: true }));
            await N.of(pc, pc.setLocalDescription(offer));
            if (call.pc !== pc) return;
            sendSignal(call, { type: 'offer', sdp: pc.localDescription.sdp, try: n });
            sendHeld(call);
            sayAgain(call, pc, n);
        } catch (_) { /* tried again (checkLink), or ended by the timer of a call that never connected */ }
    }

    // The connection asked for too soon after the last ones (renewals): made when its time has come.
    function renewSoon(call) {
        const wait = call.renewals.due(performance.now());
        if (call.renewLater || !isFinite(wait)) return;
        call.renewLater = later(call, () => {
            call.renewLater = null;
            if (C.call === call && (call.renewNext || pcEnded(call.pc))) offerAnew(call);
        }, wait + 50);
    }

    // An offer of a call that never connected yet, said again while no answer comes: it, or its answer, may have been
    // lost with either side's socket. The same offer, with the same number ``n``, so an answer to either of the two is
    // right. A call that was connected offers new addresses instead (checkLink).
    function sayAgain(call, pc, n) {
        if (call.state === 'connected') return;
        later(call, () => {
            if (C.call !== call || call.pc !== pc || call.tries !== n || call.state === 'connected'
                || pc.signalingState !== 'have-local-offer') return;
            call.sendChain = Promise.resolve();
            sendSignal(call, { type: 'offer', sdp: pc.localDescription.sdp, try: n });
            sayAgain(call, pc, n);
        }, window.CallConnection.UNANSWERED_MS);
    }

    // ---- the relay's credential, which ends after a while: a connection made late in a long call needs one that holds

    function relayGiven(call, out) {
        if (Array.isArray(out.ice_servers)) call.ice = out.ice_servers;
        const ms = (out.ice_seconds || 0) * 1000;
        const now = Date.now();
        call.relay = ms ? { half: now + ms / 2, ends: now + ms } : null;
    }

    // Asked for anew at half its time (keepAlive), and waited for only when it has ended (a laptop that slept).
    async function newRelay(call) {
        if (call.relayAsked) return;
        call.relayAsked = true;
        try {
            const out = await call.line.ask(`/chat/calls/${encodeURIComponent(call.id)}/ice`);
            if (C.call !== call || !out) return;
            relayGiven(call, out);
            // Also for new addresses of the connection in use.
            call.pc.setConfiguration(Object.assign({}, call.pc.getConfiguration(), { iceServers: call.ice }));
        } catch (_) { /* asked again */ } finally { call.relayAsked = false; }
    }

    async function freshRelay(call) {
        if (!call.relay || Date.now() < call.relay.ends - 10000) return;
        await Promise.race([newRelay(call), new Promise((go) => { later(call, go, 3000); })]);
    }

    // This side's addresses that were found before its offer had gone.
    function sendHeld(call) {
        call.offerSent = true;
        call.pendingLocal.splice(0).forEach((d) => sendSignal(call, d));
    }

    function later(call, fn, ms) {
        const t = setTimeout(fn, ms);
        call.timers.push(t);
        return t;
    }

    function every(call, fn, ms) {
        const t = setInterval(fn, ms);
        call.timers.push(t);
        return t;
    }

    // ---- placing a call

    async function start(conversationId, kind, { muted = false } = {}) {
        if (C.call) { toast('You are already in a call.'); if (C.call.view === 'mini') expand(); return; }
        let cfg;
        try {
            cfg = await settingsNow();
        } catch (e) {
            toast(e && e.status ? e.message || 'Calls are not available.'
                : 'The vault could not be reached, so the call was not started.', 'error');
            return;
        }
        if (!cfg.available) { toast(cfg.reason || 'Calls are not available.', 'error'); return; }
        const mode = window.CallCrypto.mode();
        if (mode === 'cannot') { toast(window.CallCrypto.UNSUPPORTED, 'error'); return; }
        if (kind === 'video' && !cfg.video) kind = 'audio';
        const conv = await conversation(conversationId);
        // Called again (or a call taken) while the settings were read: the call begun first goes on, and this one
        // goes no further. Both would be placed, and the connection of the one replaced would be left open.
        if (C.call) return;
        const call = newCall({ role: 'caller', conversationId: String(conversationId), kind, peer: otherOf(conv) });
        call.muted = muted;
        C.call = call;
        render();
        if (mode === 'sealed' && !await openSeal(call)) return;
        try {
            call.local = await getMedia(kind === 'video');
        } catch (e) {
            dropFailed(call);
            toast(e.message, 'error');
            return;
        }
        call.local.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
        watchMic(call, call.local.getAudioTracks()[0]);
        call.cam = call.local.getVideoTracks()[0] || null;
        call.camOn = !!call.cam;
        if (C.call !== call) { stopStream(call.local); return; }
        let out;
        // The call before, whose end the vault has not heard yet, stands in the way of this one.
        await ended(3000);
        try {
            out = await post(`/chat/conversations/${encodeURIComponent(conversationId)}/calls`,
                { kind, device: DEVICE, ...speaks(call) });
        } catch (e) {
            dropFailed(call);
            toast((e && e.message) || 'The call could not be started.', 'error');
            return;
        }
        if (C.call !== call) {
            // Left while the call was being placed: end it, so the other side does not ring (or wait) for nothing.
            if (out && out.call && out.call.state !== 'ended') {
                sayEnd(out.call.id);
            }
            return;
        }
        call.id = out.call.id;
        noteVault(call, out.call);
        if (!sameKind(call, out.call)) return;
        relayGiven(call, out);
        // A frame the other side's answer raised can come before this answer did.
        const early = C.early.splice(0).filter((ev) => ev.call_id === call.id);
        if (out.call.state === 'ended') {
            finish('quiet');
            toast(`${call.peer.username} is in another call.`, 'info');
            return;
        }
        call.state = 'ringing';
        // The connection is prepared while it rings, so it is made at once on an answer.
        call.ready = call.seal ? prepareSealed(call) : (async () => {
            const { pc } = Object.assign(call, makePeer(call));
            addLines(call);
            const offer = await pc.createOffer();
            await pc.setLocalDescription(offer);
        })();
        call.ready.catch(() => { if (C.call === call) hangUp('failed'); });
        window.Sounds.cue('outgoing');
        // Just past the server's ring time, so the server records it as missed (not cancelled).
        later(call, () => { if (C.call === call && call.state === 'ringing') hangUp('no-answer'); },
            ((cfg.ring_seconds || 45) + 1) * 1000);
        keepAlive(call);
        render();
        early.forEach(dispatch);
    }

    async function onAnswered(ev) {
        const call = C.call;
        if (!call || call.id !== ev.call_id) return;
        noteVault(call, ev);
        if (call.role === 'callee') {
            if (ev.device !== DEVICE) finish('elsewhere');
            return;
        }
        // Said twice (the event, and the call as the server answers it): a call is taken up once, or one that is
        // already connected would wait for its connection again and be given up.
        // A second key half would be made for the same connection too.
        if (call.state !== 'ringing') return;
        window.Sounds.quiet();
        call.state = 'connecting';
        call.remoteDevice = ev.device;
        connectWithin(call);
        render();
        try { await call.ready; } catch (_) { return; }
        if (C.call !== call) return;
        if (call.seal) { inTurn(call, () => meetThem(call, (ev.about_keys || {}).key)); return; }
        // ICE gathering kept the description current: send what it holds now, then the candidates held back.
        call.offerSent = true;
        // Numbered as every later one is: an answer to it that comes after another offer went is not taken for that
        // one's, which would leave the two sides with addresses that do not fit.
        call.tries = 1;
        sayAgain(call, call.pc, 1);
        await sendSignal(call, { type: 'offer', sdp: call.pc.localDescription.sdp, try: 1 });
        sendHeld(call);
    }

    // The socket's word that the call was answered can be lost (a moment without the socket): the call as the server
    // answers it then says so, and the call goes on as if the word had come.
    function answeredMeanwhile(call, info) {
        if (C.call === call && call.role === 'caller' && call.state === 'ringing' && info.state === 'active'
            && info.id === call.id && info.peer_device) {
            onAnswered({ call_id: call.id, device: info.peer_device, about_keys: { key: info.peer_key } });
        }
    }

    // ---- taking a call

    // The other tabs of this browser hear at once that a call was taken or declined here, or that it rings no more by
    // the server's word: that word comes over each tab's own line, a moment later, or not at all while that is down.
    // ``missed``: nobody answered it. And they hear that a call taken here rings on after all (ringAgain).
    const tabs = typeof BroadcastChannel === 'function' ? new BroadcastChannel('dockvault.calls') : null;
    if (tabs) {
        tabs.addEventListener('message', (event) => {
            const { over, back, missed } = event.data || {};
            if (typeof over === 'string') {
                if (missed === true) unanswered(over);
                dropIncoming(over);
            } else if (typeof back === 'string') {
                comeBack(back);
            }
        });
    }
    function tell(word) {
        try { if (tabs) tabs.postMessage(word); } catch (_) { /* the server tells them */ }
    }
    function tellTabs(id, missed) { tell({ over: String(id), missed: missed === true }); }

    // A call that rang here ended and nobody had answered it: nobody is at this page (static/js/live.js), so the line
    // the call leaves in its conversation is not taken for read, and the phone keeps its notice of it. Said before that
    // line is drawn, by whichever comes first: the call's end, or the line itself (static/js/chat.js).
    function unanswered(id) {
        if (C.rang.delete(String(id)) && window.Live) window.Live.nobody();
    }

    // Accept was pressed and did not reach the vault, where the call rings on: its card comes back, here and in the
    // other tabs, for as long as the vault says that it rings. A network that is gone is asked again, each time a
    // little later.
    const BACK_FIRST_MS = 1000;
    const BACK_MOST_MS = 16000;
    function ringAgain(id) {
        tell({ back: String(id) });
        comeBack(String(id));
    }
    async function comeBack(id) {
        const gen = C.gen;
        C.over.delete(id);
        for (let wait = BACK_FIRST_MS; !(await catchUp()) && wait <= BACK_MOST_MS; wait *= 2) {
            await new Promise((done) => { setTimeout(done, wait); });
            if (gen !== C.gen || C.over.has(id)) return;
        }
    }
    // What to say when Accept failed: the vault's own words, where it answered at all.
    function whyNotTaken(e, words) {
        if (!e || !e.status) return 'The vault could not be reached, so the call was not answered.';
        return e.message || words;
    }

    async function showIncoming(info, known) {
        if (C.incoming.has(info.id)) return;
        const gen = C.gen;
        const conv = known || await conversation(info.conversation_id);
        const peer = otherOf(conv);
        if (C.incoming.has(info.id) || gen !== C.gen) return;
        // Answered, declined or given up while its card was made: it never shows and never rings.
        if (C.over.has(String(info.id))) return;
        if (info.asked < C.told) return;            // from a question whose answer a later one has replaced (catchUp)
        const card = el('div', 'call-incoming');
        card.setAttribute('role', 'alertdialog');
        card.setAttribute('aria-label', `Incoming ${info.kind === 'video' ? 'video ' : ''}call from ${peer.username}`);
        card.dataset.callId = info.id;
        const top = el('div', 'call-incoming-top');
        top.appendChild(bigAvatar(peer, 'is-small is-ringing'));
        const words = el('div', 'call-incoming-words');
        words.appendChild(el('div', 'call-incoming-name', peer.username));
        const sub = el('div', 'call-incoming-sub');
        sub.appendChild(icon(info.kind === 'video' ? 'video' : 'phone', 'icon-xs'));
        sub.appendChild(document.createTextNode(info.kind === 'video' ? ' Incoming video call' : ' Incoming call'));
        words.appendChild(sub);
        top.appendChild(words);
        card.appendChild(top);
        const acts = el('div', 'call-incoming-actions');
        acts.appendChild(keyed(roundButton('is-danger', 'phone-off', 'Decline', () => decline(info.id)), 'decline'));
        if (info.kind === 'video' && C.config && C.config.video !== false) {
            acts.appendChild(keyed(roundButton('is-accept', 'video', 'Accept with video', () => accept(info.id, true)),
                'accept-video'));
        }
        acts.appendChild(keyed(roundButton('is-accept', 'phone', info.kind === 'video' ? 'Accept with audio only'
            : 'Accept', () => accept(info.id, false)), 'accept'));
        card.appendChild(acts);
        sayWhetherItCan(info.id, card, peer);
        stack().appendChild(card);
        requestAnimationFrame(() => card.classList.add('is-in'));
        C.incoming.set(info.id, { info: Object.assign({}, info, { peer }), node: card });
        overTheMessages();
        C.rang.add(String(info.id));
        if (C.rang.size > 50) C.rang.delete(C.rang.values().next().value);
        tellLive();
        flashTitle(`Call from ${peer.username}`);
        // It rings no longer than the server lets it.
        setTimeout(() => {
            if (C.incoming.has(info.id)) unanswered(info.id);
            dropIncoming(info.id);
        }, ((C.config && C.config.ring_seconds) || 45) * 1000 + 2000);
        // Focus is never moved to the card: a key pressed while typing must not answer a call (with the camera on).
        // The card is announced (alertdialog) and reached with the keyboard like any other part of the page.
    }

    function stack() {
        let s = document.getElementById('call-incoming-stack');
        if (!s) {
            s = el('div', 'call-incoming-stack');
            s.id = 'call-incoming-stack';
            document.body.appendChild(s);
        }
        return s;
    }

    // The card has the messages' place in the corner, and lies over them while it rings (static/css/calls.css).
    function overTheMessages() {
        const messages = document.getElementById('toast-container');
        if (messages) messages.classList.toggle('is-under-a-call', C.incoming.size > 0);
    }

    // The call's ringing notice on this device goes too (static/js/push.js): the person took the call in the page.
    function closeNotice(id) {
        if (window.Push && typeof window.Push.closeCall === 'function') {
            try { window.Push.closeCall(id); } catch (_) { /* nothing shown */ }
        }
    }

    function dropIncoming(id) {
        C.over.add(String(id));
        if (C.over.size > 50) C.over.delete(C.over.values().next().value);
        closeNotice(id);
        const r = C.incoming.get(id);
        if (!r) return;
        C.incoming.delete(id);
        overTheMessages();
        tellLive();
        r.node.classList.remove('is-in');
        setTimeout(() => r.node.remove(), 200);
        if (!C.incoming.size) flashTitle(null);
    }

    function flashTitle(text) { if (window.Live) window.Live.flash(text); }

    async function decline(id) {
        C.rang.delete(String(id));
        dropIncoming(id);
        tellTabs(id);
        await sayNo(id);
    }

    // That a call is declined, said until the vault has heard it: else it rings on for the caller.
    function sayNo(id) {
        const key = String(id);
        if (!C.declined.has(key)) {
            const no = window.CallConnection.insist((signal) => api(`/chat/calls/${encodeURIComponent(key)}/decline`,
                { method: 'POST', body: '{}', signal }));
            C.declined.set(key, no);
            no.answered.then(() => C.declined.delete(key));
        }
        return C.declined.get(key).answered;
    }

    async function accept(id, withVideo) {
        const r = C.incoming.get(id);
        if (!r) return;
        // The card goes first: a second press on it while the call below is hung up (a double click, or Accept with
        // video then Accept) finds none.
        C.rang.delete(String(id));
        dropIncoming(id);
        tellTabs(id);
        const first = C.call;
        window.Sounds.quiet();
        let cfg;
        try {
            cfg = await settingsNow();
        } catch (e) {
            toast(whyNotTaken(e, 'Calls are not available.'), 'error');
            ringAgain(id);
            return;
        }
        // Answering a second call hangs up the first, as a phone does: only now that the vault was reached, or a press
        // on a network that is gone would end the one call and not take the other.
        if (first && C.call === first) await hangUp('ended');
        // A call placed meanwhile, while the settings were read: that one goes on, and this one is declined rather
        // than left ringing (taken too, the connection of the one replaced would be left open). Never the call this
        // press answers, taken by another press of its own.
        if (C.call) {
            if (C.call.id !== id) sayNo(id);
            return;
        }
        const info = r.info;
        const call = newCall({ role: 'callee', id, conversationId: String(info.conversation_id), kind: info.kind, peer: info.peer, state: 'connecting' });
        C.call = call;
        render();
        const mode = window.CallCrypto.mode();
        if (mode === 'cannot') { finish('quiet'); toast(window.CallCrypto.UNSUPPORTED, 'error'); return; }
        if (mode === 'sealed' && !await openSeal(call)) return;
        try {
            call.local = await getMedia(!!withVideo && cfg.video !== false);
        } catch (e) {
            dropFailed(call);
            toast(e.message, 'error');
            sayNo(id);
            return;
        }
        watchMic(call, call.local.getAudioTracks()[0]);
        call.cam = call.local.getVideoTracks()[0] || null;
        call.camOn = !!call.cam;
        if (C.call !== call) { stopStream(call.local); return; }
        if (cfg.relay) {
            // The relay's credential comes only with a call; without it the call still tries directly.
            try { relayGiven(call, await ask(`/chat/calls/${encodeURIComponent(id)}/ice`)); } catch (_) { /* direct */ }
            if (C.call !== call) { stopStream(call.local); return; }
        }
        try {
            if (call.seal) await prepareSealed(call);
            else Object.assign(call, makePeer(call));
        } catch (e) {
            // The connection could not even be set up (a relay address the browser refuses): the call is declined,
            // not left "connecting" with the microphone open.
            dropFailed(call);
            toast('The call could not be set up on this browser.', 'error');
            sayNo(id);
            return;
        }
        if (C.entering) {
            // Answered while the page still opens (askFirst): the other side sets the connection up through the app's
            // socket, which has to be there.
            await C.entering;
            if (C.call !== call) { stopStream(call.local); return; }
        }
        if (C.call !== call) { stopStream(call.local); return; }
        let taken;
        try {
            taken = (await press(`/chat/calls/${encodeURIComponent(id)}/answer`,
                { device: DEVICE, ...speaks(call), ...(call.seal ? { key: call.seal.tab.publicKey } : null) })) || {};
            noteVault(call, taken.call);
        } catch (e) {
            dropFailed(call);
            toast(whyNotTaken(e, 'The call has ended.'), 'info');
            ringAgain(id);
            return;
        }
        if (C.call !== call || !sameKind(call, taken.call)) return;
        keepAlive(call);
        connectWithin(call);
        render();
    }

    // A call answered but not connected in this long (the other side's page went away before it sent its part, or
    // no network path was found) is ended, so neither side waits on a silent call with its microphone open.
    function connectWithin(call) {
        later(call, () => {
            if (C.call === call && call.state !== 'connected') hangUp('failed');
        }, 25000);
    }

    // ---- setup messages

    // One after another: two offers that come close together would each find the other's half-made. A step that waits
    // for a connection closed meanwhile ends with it (CallConnection.of).
    function onSignal(ev) {
        const call = C.call;
        if (!call || call.id !== ev.call_id || ev.to_device !== DEVICE || !call.pc) return Promise.resolve();
        if (call.seal) return inTurn(call, () => hearSealed(call, ev.signal || {}));
        call.turns = call.turns.then(() => (C.call === call ? hear(call, ev.signal || {}) : null));
        return call.turns;
    }

    async function hear(call, data) {
        const { of } = window.CallConnection;
        let { pc } = call;
        try {
            if (data.type === 'restart') {
                // Asked for by a side that did not get the last offer, unless that has only just gone. A connection
                // that ended there is replaced, once: asked again for one replaced since, the new one is offered again.
                // A call that never connected is offered anew only for one that ended.
                const ended = data.ended !== undefined && data.ended >= call.madeWith;
                if (call.role === 'caller' && (call.state === 'connected' || (call.restarted && ended))) {
                    call.renewNext = call.renewNext || ended;
                    if (call.renewNext || performance.now() - call.offeredAt >= 250) offerAnew(call);
                    else {
                        // It may have gone just before their socket opened: said again if it is not answered at once.
                        const n = call.tries;
                        later(call, () => {
                            if (C.call === call && call.tries === n && waitsForAnswer(call)) offerAnew(call);
                        }, 500);
                    }
                }
            } else if (data.type === 'offer') {
                // An offer made before the last one heard, which came late: the caller waits for no answer to it.
                if ((data.try || 0) < call.heard) return;
                // Another certificate than before is another connection of the other side's. Too soon after the last
                // ones it is left: offered again, it is taken then.
                const theirs = (/^a=fingerprint:(.*)$/m.exec(data.sdp) || ['', ''])[1].trim();
                const other = !!call.theirs && theirs !== call.theirs;
                if (other && call.renewals.due(performance.now(), true) > 0) return;
                call.heard = data.try || 0;
                if (other) { renew(call); pc = call.pc; }
                call.theirs = theirs;
                // New addresses for a connection that has ended here: the caller does not know, so they are told instead
                // of answered (now and then, should they be on an older page, which offers addresses again).
                if (pcEnded(pc) && performance.now() - call.toldAt >= window.CallConnection.UNANSWERED_MS) {
                    tellEnded(call);
                    return;
                }
                call.offeredAt = performance.now();
                call.asked = false;
                await of(pc, pc.setRemoteDescription({ type: 'offer', sdp: data.sdp }));
                if (call.role === 'callee') await attach(call, pc);
                await of(pc, pc.setLocalDescription(await of(pc, pc.createAnswer())));
                sendSignal(call, Object.assign({ type: 'answer', sdp: pc.localDescription.sdp },
                    data.try ? { try: data.try } : null));
                flushRemote(call);
            } else if (data.type === 'answer') {
                // An answer to an offer replaced since is left: its addresses do not fit the one that stands.
                if (pc.signalingState === 'have-local-offer' && (!data.try || data.try === call.tries)) {
                    await of(pc, pc.setRemoteDescription({ type: 'answer', sdp: data.sdp }));
                    flushRemote(call);
                }
            } else if (data.type === 'candidate' && data.candidate) {
                if (pc.remoteDescription) await of(pc, pc.addIceCandidate(data.candidate)).catch(() => {});
                else call.pendingRemote.push(data.candidate);
            }
        } catch (_) {
            // A call being connected again tries again (checkLink); one that never connected is over.
            if (C.call === call && call.pc === pc && call.state !== 'connected') hangUp('failed');
        }
    }

    // The person called puts their microphone and what they show on the lines of the offer: of every offer, as an
    // offer that takes the place of one not answered yet can bring other lines. What is there already stays. A muted
    // microphone is a track that gives silence, and goes on muted.
    async function attach(call, pc) {
        const { of } = window.CallConnection;
        for (const t of pc.getTransceivers()) {
            const kind = t.receiver && t.receiver.track && t.receiver.track.kind;
            const sound = kind === 'audio';
            if (!sound && !(kind === 'video' && pictureAllowed())) {
                if (kind === 'video') t.direction = 'recvonly';
                continue;
            }
            const track = sound ? call.local.getAudioTracks()[0] || null : shownTrack(call);
            if (t.sender.track !== track) await of(pc, t.sender.replaceTrack(track));
            if (t.sender.setStreams) t.sender.setStreams(sound ? call.voice : call.local);
            t.direction = 'sendrecv';
        }
    }

    function flushRemote(call) {
        const held = call.pendingRemote.splice(0);
        held.forEach((c) => call.pc.addIceCandidate(c).catch(() => {}));
    }

    // ---- an encrypted call

    // The worker, loaded and tried, before the microphone is asked for. False when there is no use going on.
    async function openSeal(call) {
        try {
            call.seal = await window.CallCrypto.Seal.make({
                opened: (wire, kind, source) => playOpened(call, wire, kind, source),
                deaf: (wire, times) => hearsNothing(call, wire, times),
                trouble: (why) => stopFor(call, why),
            });
        } catch (e) {
            dropFailed(call);
            toast(e instanceof window.CallCrypto.CannotCall ? e.message : window.CallCrypto.NO_FILE, 'error');
            return false;
        }
        call.sign = new window.CallSign.TwoPeople(call.peer.username);
        if (C.call === call) return true;
        call.seal.end();
        return false;
    }

    // What this page tells the vault it speaks.
    function speaks(call) { return call.seal ? { media: { v: window.CallCrypto.VERSION } } : null; }

    // Whether the vault made the kind of call this page asked for. A vault that does not know the kind leaves it out;
    // then there is no call, for it would be one without keys.
    function sameKind(call, info) {
        const v = info && info.media ? info.media.v : null;
        if (v === (call.seal ? window.CallCrypto.VERSION : null)) return true;
        toast(window.CallCrypto.OLD_PAGE, 'error');
        hangUp('quiet');
        return false;
    }

    // One step after another: a message about the keys is dealt with whole before the next one is looked at.
    function inTurn(call, step) {
        call.turns = call.turns.then(() => (C.call === call ? step() : null)).catch(() => {
            // A call being connected again tries again (checkLink); one that never connected is over.
            if (C.call === call && call.state !== 'connected') hangUp('failed');
        });
        return call.turns;
    }

    async function prepareSealed(call) {
        const tab = await call.seal.join(call.id);
        if (!tab) return;
        useWire(call, await newWire(call));
        if (call.role === 'caller') await firstLines(call, call.wire);
    }

    // A connection with a certificate of its own, not in use yet.
    async function newWire(call) {
        const { certificate, fingerprint } = await call.seal.certificate();
        const { pc, dc } = makePeer(call, certificate);
        // ``mine`` and ``theirs``: the number each side gave this connection. ``held``: candidates that wait.
        // ``asks``: this side's offers whose answer has not come yet.
        return Object.assign(call.seal.link(pc),
            { dc, fingerprint, mine: 0, theirs: 0, tried: 0, asks: 0, said: false, held: [] });
    }

    // The caller's side of a new connection: one line of sound and one of pictures, both empty, with the worker on.
    async function firstLines(call, wire) {
        wire.pc.addTransceiver('audio', { direction: 'sendrecv', streams: [call.voice] });
        if (pictureAllowed()) {
            wire.pc.addTransceiver('video',
                { direction: 'sendrecv', streams: [call.local], sendEncodings: [cameraLimits(call.cam)] });
        } else wire.pc.addTransceiver('video', { direction: 'recvonly' });
        if (!await wire.carry()) throw new Error('the lines of the call');
        await wire.pc.setLocalDescription(await wire.pc.createOffer());
        ownText(wire);
    }

    // What this browser says of itself has the certificate the keys are bound to; anything else is no use.
    function ownText(wire) {
        const { sdp } = wire.pc.localDescription;
        if (CallKeys.fingerprintIn(sdp) !== wire.fingerprint) throw new Error('another certificate');
        return sdp;
    }

    // The call goes over this connection from now on; the one before is closed.
    function useWire(call, wire) {
        const old = call.wire;
        Object.assign(call, { wire, pc: wire.pc, dc: wire.dc, shows: {} });
        if (old) {
            call.replaced += old.asks;
            dropWire(old);
            call.remote.getTracks().forEach((t) => call.remote.removeTrack(t));
            if (call.speech) { call.speech.stop(); call.speech = null; }
            call.quality = null;
            if (call.state === 'connected' && !call.reconnecting) {
                call.reconnecting = true;
                call.lostAt = performance.now();
            }
            call.offeredAt = performance.now();
        }
        const mic = call.local && call.local.getAudioTracks()[0];
        put(call, 'audio', mic, 'microphone');
        putPicture(call);
        showSign(call);
    }

    function dropWire(wire) {
        wire.close();
        try { wire.dc.close(); } catch (_) { /* closed */ }
        window.CallConnection.shut(wire.pc);
    }

    // Candidates carry the number of their connection, so one of a connection replaced since is not taken for another.
    // They wait until the offer or the answer that says the number has gone.
    function sendCandidate(call, data) {
        const { wire } = call;
        if (wire.said) sendSignal(call, { ...data, gen: wire.mine });
        else wire.held.push(data);
    }

    function saidNumber(call, wire) {
        wire.said = true;
        wire.held.splice(0).forEach((data) => sendSignal(call, { ...data, gen: wire.mine }));
    }

    // The answer came, with the other tab's public key: with it the caller seals its half and offers the connection.
    async function meetThem(call, key) {
        let theirs = key;
        if (!theirs) {
            const out = await call.line.ask(`/chat/calls/${encodeURIComponent(call.id)}/alive`,
                { method: 'POST', body: JSON.stringify({ device: DEVICE }) }).catch(() => null);
            theirs = out && out.call && out.call.peer_key;
            if (C.call !== call) return;
        }
        if (!theirs) { stopFor(call, 'no-keys'); return; }
        if (!await knows(call, theirs)) return;
        await offerHalf(call);
        await offerSealed(call, false);
        call.offerSent = true;
    }

    // The other tab's public key. It is the same one for the whole call.
    async function knows(call, key) {
        if (!call.pair) {
            const pair = await call.seal.tab.meet('direct', key);
            if (C.call !== call) return false;
            if (!pair) { stopFor(call, 'changed'); return false; }
            Object.assign(call, { pair, peerKey: key });
            const mine = typeof currentUser !== 'undefined' && currentUser ? currentUser.username : '';
            call.sign.ready({
                tab: call.seal.tab, me: { person: me(), shown: mine, name: call.seal.tab.name },
                peer: { person: String(call.peer.id), shown: call.peer.username, name: pair.name },
                post: (data) => post(`/chat/calls/${encodeURIComponent(call.id)}/keys`, { device: DEVICE, data }),
            });
        }
        if (key === call.peerKey) return true;
        stopFor(call, 'changed');
        return false;
    }

    // The caller's half of the secret of this connection, under a new number.
    async function offerHalf(call) {
        const { wire } = call;
        const half = await call.pair.offer(wire.fingerprint);
        if (!half) { stopFor(call, 'changed'); throw new Error('no key'); }
        wire.mine = half.number;
    }

    // The caller's text with its half: the same half for as long as the connection is the same, also ``anew``, with
    // new addresses for another network.
    async function offerSealed(call, anew) {
        const { wire } = call;
        if (!call.pair || !wire.mine || C.call !== call) return;
        const said = {};
        if (anew) {
            call.tries += 1;
            wire.tried = said.try = call.tries;
            await wire.pc.setLocalDescription(await wire.pc.createOffer({ iceRestart: true }));
        }
        const half = call.pair.again();
        if (!half || half.number !== wire.mine) return;
        call.offeredAt = performance.now();
        wire.asks += 1;
        const say = () => sendSignal(call, {
            type: 'offer', sdp: ownText(wire), gen: half.number, key: call.seal.tab.publicKey, half: half.half, ...said,
        });
        say();
        saidNumber(call, wire);
        saySealedAgain(call, wire, say);
    }

    // As sayAgain: the offer of a call that never connected yet, with the same half, number and addresses, while no
    // answer comes. Heard twice it is answered twice with the same half (call_keys.js).
    function saySealedAgain(call, wire, say) {
        if (call.state === 'connected') return;
        const n = wire.tried;
        later(call, () => inTurn(call, () => {
            if (call.wire !== wire || wire.tried !== n || call.state === 'connected'
                || wire.pc.signalingState !== 'have-local-offer') return;
            call.sendChain = Promise.resolve();
            say();
            saySealedAgain(call, wire, say);
        }), window.CallConnection.UNANSWERED_MS);
    }

    // A new connection with a new certificate, number and half. Only the caller makes one; the person called asks for
    // it, and says which one of the caller's ended (``heard``: its number), so that the caller makes one at once and
    // does not first offer new addresses for the old one. No more often than once in STEP_MS and MOST_ANEW times in a
    // row without one that worked: a vault that spoils every answer would else keep both browsers busy for nothing.
    // Another network is no such failure: the count begins again (watchLink).
    const STEP_MS = 4000;
    const MOST_ANEW = 5;

    async function beginAnew(call) {
        const now = performance.now();
        if (call.begunAt && now - call.begunAt < STEP_MS) {
            if (!call.waitsAnew) {
                const { wire } = call;
                call.waitsAnew = later(call, () => {
                    call.waitsAnew = null;
                    // Replaced meanwhile, because the network came back or the other side began: that one stands.
                    inTurn(call, () => (call.wire === wire ? beginAnew(call) : null));
                }, STEP_MS - (now - call.begunAt));
            }
            return;
        }
        call.begunAt = now;
        call.anew = (call.anew || 0) + 1;
        if (call.anew > MOST_ANEW) { stopFor(call, 'changed'); return; }
        // What was sent before may hang on a network that went.
        call.sendChain = Promise.resolve();
        await freshRelay(call);
        if (C.call !== call) return;
        const wire = await newWire(call);
        if (C.call !== call) return;
        if (call.role === 'callee') {
            call.heard = call.wire.theirs || call.heard;
            await call.pair.close();
            useWire(call, wire);
            call.asked = true;
            sendSignal(call, call.heard ? { type: 'restart', ended: call.heard } : { type: 'restart' });
            return;
        }
        useWire(call, wire);
        accepted(call);             // a new offer has its own time for something right to come
        await firstLines(call, wire);
        await offerHalf(call);
        await offerSealed(call, false);
    }

    // At each look: a connection that stood for a while was no failure, also when nobody has a microphone and so
    // nothing comes that could open (playOpened). One of which nothing opens stays one.
    function standsSealed(call, now) {
        const { wire } = call;
        if (call.reconnecting || !wire.flows || wire.opensNone) wire.since = 0;
        else if (!wire.since) wire.since = now;
        else if (now - wire.since >= STEP_MS) call.anew = 0;
    }

    // The person called asks: they did not get the last offer, or their connection ended, or opens nothing of what
    // comes. One replaced since is not replaced again: the offer of the new one is said again.
    async function askedAnew(call, ended) {
        const { wire } = call;
        if (call.role !== 'caller' || !call.offerSent) return;
        if (ended && ended >= wire.mine) { await beginAnew(call); return; }
        if (performance.now() - call.offeredAt >= 250) { offerAnew(call); return; }
        // It may have gone just before their socket opened: said again if it is not answered at once.
        const n = wire.tried;
        later(call, () => {
            if (C.call === call && call.wire === wire && wire.tried === n && waitsForAnswer(call)) offerAnew(call);
        }, 500);
    }

    // The other side's setup messages.
    async function hearSealed(call, data) {
        if (data.type === 'restart') { await askedAnew(call, data.ended); return; }
        if (data.type === 'candidate' && data.candidate) {
            const { wire } = call;
            if (data.gen === wire.theirs && wire.pc.remoteDescription) {
                await wire.pc.addIceCandidate(data.candidate).catch(() => {});
            } else if (data.gen >= wire.theirs && call.pendingRemote.length < 200) call.pendingRemote.push(data);
            return;
        }
        if (data.type !== (call.role === 'caller' ? 'answer' : 'offer')) return;
        if (!data.half || !data.gen || (data.type === 'offer' && !data.key)) { stopFor(call, 'no-keys'); return; }
        // Before the browser sees it, and before anything is made of the keys that came with it.
        if (!window.CallCrypto.fits(data.sdp)) { stopFor(call, 'changed'); return; }
        await (data.type === 'offer' ? takeOffer(call, data) : takeAnswer(call, data));
    }

    // Refused by the keys module: as if it had never come, so that nobody takes a running connection down with a half
    // they made up. But when nothing goes yet and nothing right comes either, the call does not wait in silence.
    const REFUSED_MS = 5000;

    function halfRefused(call, wire) {
        if (call.refusedTimer || wire.flows) return;
        call.refusedTimer = later(call, () => stopFor(call, 'changed'), REFUSED_MS);
    }

    function accepted(call) {
        clearTimeout(call.refusedTimer);
        call.refusedTimer = null;
    }

    async function takeOffer(call, data) {
        if (!await knows(call, data.key)) return;
        call.offeredAt = performance.now();
        // A connection of another number is another connection, with a certificate of its own.
        const other = call.wire.theirs && data.gen !== call.wire.theirs;
        // New addresses for a connection that has ended here: the caller does not know. They are told, not answered.
        if (!other && pcEnded(call.pc)) { await beginAnew(call); return; }
        if (other) await freshRelay(call);
        const wire = other ? await newWire(call) : call.wire;
        const heard = C.call === call && await call.pair.offered(
            { number: data.gen, half: data.half, sdp: data.sdp }, wire.fingerprint);
        if (!heard || C.call !== call || heard.result === 'old' || heard.result === 'refused') {
            if (other) dropWire(wire);
            if (heard && heard.result === 'refused') halfRefused(call, call.wire);
            return;
        }
        accepted(call);
        call.asked = false;
        if (other) useWire(call, wire);
        const { pc } = wire;
        await pc.setRemoteDescription({ type: 'offer', sdp: window.CallCrypto.taken(data.sdp) });
        if (!await wire.carry()) { stopFor(call, 'changed'); return; }
        for (const t of pc.getTransceivers()) {
            const picture = t.receiver.track.kind === 'video';
            if (t.sender.setStreams) t.sender.setStreams(picture ? call.local : call.voice);
            t.direction = picture && !pictureAllowed() ? 'recvonly' : 'sendrecv';
        }
        await pc.setLocalDescription(await pc.createAnswer());
        const sdp = ownText(wire);
        wire.theirs = data.gen;
        wire.mine = heard.answer.number;
        if (heard.secret && !await wire.unlock(heard.secret, call.pair.name)) { stopFor(call, 'worker'); return; }
        sendSignal(call, {
            type: 'answer', sdp, gen: heard.answer.number, half: heard.answer.half,
            ...(data.try ? { try: data.try } : null),
        });
        saidNumber(call, wire);
        await flows(call, wire);
    }

    async function takeAnswer(call, data) {
        const { wire } = call;
        if (!call.pair || !wire.mine) return;
        const heard = await call.pair.answered({ number: data.gen, half: data.half, sdp: data.sdp });
        if (C.call !== call || heard.result === 'old') return;
        if (heard.result === 'refused') {
            // On a slow network the answer to an offer comes after this side began anew, and fits no more: nobody
            // changed anything. One is left alone for each offer replaced before its answer came.
            if (['not opened', 'number'].includes(heard.why) && call.replaced > 0) { call.replaced -= 1; return; }
            // Another answer to what was offered once: the other side has begun anew, and this secret is not theirs.
            // The keys module says whether it is time for a new connection.
            if (heard.why !== 'answered') halfRefused(call, wire);
            else if (heard.startOver) await beginAnew(call);
            return;
        }
        accepted(call);
        wire.asks = Math.max(0, wire.asks - 1);
        if (heard.result === 'new') call.replaced = 0;
        wire.theirs = data.gen;
        if (heard.secret && !await wire.unlock(heard.secret, call.pair.name)) { stopFor(call, 'worker'); return; }
        // An answer to an offer replaced since is left: its addresses do not fit the one that stands.
        if (wire.pc.signalingState !== 'have-local-offer' || (data.try || 0) !== wire.tried) return;
        await wire.pc.setRemoteDescription({ type: 'answer', sdp: window.CallCrypto.taken(data.sdp) });
        await flows(call, wire);
    }

    // Both texts stand: the browsers agreed to what a call has, and the tracks go on.
    async function flows(call, wire) {
        if (!await wire.carry() || !wire.agreed()) { stopFor(call, 'changed'); return; }
        const held = call.pendingRemote.splice(0);
        for (const one of held) {
            if (one.gen === wire.theirs) wire.pc.addIceCandidate(one.candidate).catch(() => {});
            else if (one.gen > wire.theirs) call.pendingRemote.push(one);
        }
        await wire.flow();
        showSign(call);
    }

    // A line's first frame opened, or it shows something else now (a screen after a camera): by its seal, never by
    // what a message says. Only now does its track go to the player.
    function playOpened(call, wire, kind, source) {
        if (C.call !== call || call.wire !== wire) return;
        const { track } = wire.carried.get(kind).transceiver.receiver;
        call.shows[kind] = source;
        call.anew = 0;
        call.sign.has(null);
        if (!call.remote.getTracks().includes(track)) {
            call.remote.addTrack(track);
            track.onunmute = () => render();
            track.onmute = () => render();
        }
        if (call.state === 'connected') watchSpeech(call);
        render();
    }

    // Sound comes, and none of it opens: said after two seconds, and after four a new connection is made.
    function hearsNothing(call, wire, times) {
        if (C.call !== call || call.wire !== wire) return;
        wire.opensNone = times > 0;
        call.sign.has(times ? 'cannot-hear' : null);
        if (times === 2) inTurn(call, () => beginAnew(call));
    }

    function showSign(call) {
        if (!call.sign) return;
        const { wire } = call;
        // Connected once: only then has the other side taken this side's text, with the certificate the keys belong to.
        // It stays so over a gap of the same connection; a new one begins anew.
        if (wire && wire.pc.connectionState === 'connected') wire.met = true;
        const on = !!wire && wire.flows && !!wire.met && !wire.over;
        call.sign.stands(on ? 'encrypted' : ['connecting', 'connected'].includes(call.state) ? 'making' : 'none',
            call.state === 'connected' && !call.reconnecting);
    }

    // The call ends here and says why, until the person has read it.
    function stopFor(call, why) {
        if (C.call !== call) return;
        if (call.seal) call.seal.links.forEach((wire) => wire.quiet());
        hangUp(why);
    }

    const WHY_ENDED = {
        'no-keys': (name) => `${name}'s page sent no keys. Ask them to reload it, then call again.`,
        changed: (name) => `The connection to ${name} was changed on the way. Call again.`,
        worker: () => 'The call stopped on this device. Join again.',
        alarm: () => 'The call ended: something could have left this device without encryption. Call again.',
        'old-callee': (name) => `${name}'s page is from before the update. Ask them to reload it, then call again.`,
        'old-caller': () => 'This page is from before the update. Reload it, then call again.',
    };

    // A page that could take an encrypted call says at once whether this browser and its files can: the caller is told
    // when nobody who rings can. A browser that cannot offers no Accept.
    async function sayWhetherItCan(id, card, peer) {
        const { CallCrypto } = window;
        const mode = CallCrypto.mode();
        if (mode === 'plain') return;
        const why = mode === 'cannot' ? CallCrypto.UNSUPPORTED : await CallCrypto.whyNot();
        if (why) {
            card.querySelectorAll('.is-accept').forEach((b) => b.remove());
            card.appendChild(el('div', 'call-incoming-cannot', why !== CallCrypto.UNSUPPORTED ? why
                : `${peer.username} is calling. This browser can't take encrypted calls. Open DockVault in Chrome or `
                + 'Edge 141, Firefox 142 or Safari 15.4, or newer.'));
        }
        post(`/chat/calls/${encodeURIComponent(id)}/can-take`, { device: DEVICE, can: !why }).catch(() => {});
    }

    // While it rings: a window of the other person that can take the call counts more than any that cannot. A moment is
    // left for one that can to speak up.
    const CANNOT_MS = 2000;

    function onCanTake(ev) {
        const call = C.call;
        if (!call || call.id !== ev.call_id || !call.sign || call.state !== 'ringing') return;
        if ((ev.about_keys || {}).can) {
            call.someoneCan = true;
            call.sign.theyCannot(false);
        } else {
            later(call, () => {
                if (C.call === call && call.state === 'ringing' && !call.someoneCan) call.sign.theyCannot(true);
            }, CANNOT_MS);
        }
    }

    // ---- staying in and leaving

    // This side's word to the vault that it is still in the call: every alive_seconds, and at once when a lost
    // connection is back.
    async function sayHere(call) {
        if (C.call !== call || !call.id) return;
        try {
            const out = await call.line.ask(`/chat/calls/${encodeURIComponent(call.id)}/alive`,
                { method: 'POST', body: JSON.stringify({ device: DEVICE }) });
            if (C.call !== call || !out || !out.call) return;
            noteVault(call, out.call);
            if (out.call.state === 'ended') finish('ended');
            else answeredMeanwhile(call, out.call);
        } catch (e) {
            // 404: the call is gone; 403: calls were turned off (or this account may no longer use them).
            if (C.call === call && e && (e.status === 404 || e.status === 403)) finish('ended');
        }
    }

    function keepAlive(call) {
        const ms = Math.max(5, (C.config && C.config.alive_seconds) || 15) * 1000;
        every(call, () => {
            if (call.reconnecting && !call.line.ready()) return;
            sayHere(call);
            if (call.relay && Date.now() >= call.relay.half) newRelay(call);
        }, ms);
        // Read often, written only when it changes: each side shows a new second within a tenth of one.
        every(call, () => { if (C.call === call) tick(call); }, 100);
        every(call, () => { if (C.call === call) quality(call); }, (window.CallQuality && window.CallQuality.INTERVAL_MS) || 4000);
    }

    const LOST_FOR_GOOD = 'The call ended: the connection was lost.';
    const NOT_CONNECTED = 'The call could not be connected.';

    // The end of a call, said until the vault has heard it (CallConnection.insist): on a network that went, one request
    // is lost, and the other person sat on in the call with their microphone open, and could not be called again.
    function sayEnd(id, failed) {
        const key = String(id);
        if (C.endings.has(key)) return C.endings.get(key);
        const end = window.CallConnection.insist((signal) => api(`/chat/calls/${encodeURIComponent(key)}/end`,
            { method: 'POST', body: JSON.stringify({ device: DEVICE, failed: !!failed }), signal }));
        C.endings.set(key, end);
        end.answered.then(() => C.endings.delete(key));
        return end;
    }

    // Until every end is answered, or this long.
    function ended(ms) {
        const all = Promise.all(Array.from(C.endings.values(), (e) => e.answered));
        return C.endings.size ? Promise.race([all, new Promise((go) => { setTimeout(go, ms); })]) : Promise.resolve();
    }

    async function hangUp(why) {
        const call = C.call;
        if (!call) return;
        const id = call.id;
        if (why === 'failed') toast(call.state === 'connected' ? LOST_FOR_GOOD : NOT_CONNECTED, 'error');
        finish(why === 'no-answer' || why === 'quiet' || WHY_ENDED[why] ? why : 'hung-up');
        if (id) {
            sayEnd(id, why === 'failed');
            await ended(4000);
        }
        if (why === 'no-answer') toast(`${call.peer.username} did not answer.`, 'info');
    }

    // The tab is closing: close the connection now (the relay frees what it holds for it at once, as for a group
    // call), and tell the server, so the other side is not left waiting for the call to go silent. A page the browser
    // keeps to go back to (``persisted``) ends the call on the page too: shown again, it has no call over a closed
    // connection, and no microphone or camera left on.
    window.addEventListener('pagehide', (e) => {
        const call = C.call;
        // And of a call left before, whose end the vault has not heard yet.
        const over = new Set(C.endings.keys());
        if (call) {
            try { if (call.dc) call.dc.close(); } catch (_) { /* closed */ }
            if (call.pc) window.CallConnection.shut(call.pc);
            if (call.id) over.add(String(call.id));
        }
        over.forEach((id) => {
            if (typeof API_BASE === 'undefined' || typeof authToken === 'undefined' || !authToken) return;
            try {
                fetch(`${API_BASE}/chat/calls/${encodeURIComponent(id)}/end`, {
                    method: 'POST', keepalive: true,
                    headers: { 'Content-Type': 'application/json', ...authHeaders(authToken) },
                    body: JSON.stringify({ device: DEVICE }),
                });
            } catch (_) { /* the server ends it when it goes silent */ }
        });
        if (call && e && e.persisted) finish('quiet');
    });

    function finish(why) {
        const call = C.call;
        if (!call) return;
        C.call = null;
        tellLive();
        C.early = [];
        window.Sounds.quiet();
        call.timers.forEach((t) => { clearTimeout(t); clearInterval(t); });
        if (call.unwatch) call.unwatch();
        if (call.lostPanel) call.lostPanel.remove();
        dock(null);
        if (call.speech) call.speech.stop();
        if (call.sign) call.sign.close();
        if (call.seal) call.seal.end();
        try { if (call.dc) call.dc.close(); } catch (_) { /* closed */ }
        if (call.pc) window.CallConnection.shut(call.pc);
        stopStream(call.local);
        stopStream(call.screen);
        if (call.cam && call.local && !call.local.getTracks().includes(call.cam)) { try { call.cam.stop(); } catch (_) { /* gone */ } }
        if (C.hint) C.hint.textContent = '';
        if (why === 'elsewhere') toast('The call was answered in another window.', 'info');
        renderEnded(call, why);
    }

    function onEnded(ev) {
        const missed = ev.outcome === 'missed' || ev.outcome === 'cancelled';
        if (missed) unanswered(ev.call_id);
        dropIncoming(ev.call_id);
        tellTabs(ev.call_id, missed);
        [C.endings, C.declined].forEach((said) => {
            if (said.has(String(ev.call_id))) said.get(String(ev.call_id)).enough();
        });
        const call = C.call;
        if (!call || call.id !== ev.call_id) return;
        const by = String(ev.actor_id || '') !== me();
        // They answered, and one of the two pages is from before the update.
        const old = `old-${(ev.about_keys || {}).old}`;
        if (call.role === 'caller' && WHY_ENDED[old]) { finish(old); return; }
        finish('ended');
        if (by && call.role === 'caller' && call.state !== 'connected') {
            const words = { declined: `${call.peer.username} declined the call.`, busy: `${call.peer.username} is in another call.`, missed: `${call.peer.username} did not answer.` };
            toast(words[ev.outcome] || 'The call ended.', 'info');
        }
    }

    // ------------------------------------------------------------------ controls

    function toggleMic() {
        const call = C.call;
        if (!call || !call.local) return;
        call.muted = !call.muted;
        call.local.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
        sendState(call);
        render();
    }

    // A track on its line. On a connection closed meanwhile the browser may never answer, and the one in its place has
    // the call's own tracks from the start (addLines, attach), or is given this one now.
    async function putOn(call, line, track) {
        for (;;) {
            const { pc } = call;
            const sender = line(call);
            if (!sender || sender.track === track) return;
            try {
                await window.CallConnection.of(pc, sender.replaceTrack(track));
            } catch (e) { if (call.pc === pc) throw e; }
            if (call.pc === pc) return;
        }
    }

    // The picture this side shows, on its line: the screen, else the camera, or nothing.
    async function putPicture(call) {
        const source = call.sharing && call.screen ? 'screen' : 'camera';
        try { await put(call, 'video', shownTrack(call), source); } catch (_) { return; }
        adaptPicture(call);
    }

    async function toggleCam() {
        const call = C.call;
        // One change of the camera at a time: a second press while the camera opens would open a second one that
        // nothing would ever stop.
        if (!call || !call.pc || call.camBusy) return;
        call.camBusy = true;
        try { await switchCamera(call); } finally { call.camBusy = false; }
    }

    async function switchCamera(call) {
        if (call.camOn) {
            if (call.cam) { call.cam.stop(); call.local.removeTrack(call.cam); call.cam = null; }
            call.camOn = false;
            if (!call.sharing) await putPicture(call);
        } else {
            if (C.config && C.config.video === false) { toast('Video is turned off on this vault.', 'info'); return; }
            let stream;
            try {
                stream = await navigator.mediaDevices.getUserMedia({ video: cameraAsk(call.camDevice ? { deviceId: { exact: call.camDevice } } : null) });
            } catch (_) {
                toast('The camera could not be opened.', 'error');
                return;
            }
            if (C.call !== call || call.camOn) { stopStream(stream); return; }
            call.cam = stream.getVideoTracks()[0];
            call.local.addTrack(call.cam);
            call.camOn = true;
            if (!call.sharing) await putPicture(call);
        }
        sendState(call);
        render();
    }

    async function toggleScreen() {
        const call = C.call;
        // One choice of a screen at a time: a second press while the browser asks would start a second capture that
        // nothing would ever stop.
        if (!call || !call.pc || call.screenBusy) return;
        call.screenBusy = true;
        try { await switchScreen(call); } finally { call.screenBusy = false; }
    }

    async function switchScreen(call) {
        if (call.sharing) { await stopScreen(call); return; }
        if (C.config && C.config.screen_share === false) { toast('Showing a screen is turned off on this vault.', 'info'); return; }
        if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) { toast('This browser cannot show a screen.', 'info'); return; }
        if (!pictureLineSends(call)) {
            toast('Showing a screen was turned on after this call began: end the call and call again to show one.', 'info');
            return;
        }
        let stream;
        try {
            stream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: { ideal: 15 } }, audio: false });
        } catch (_) {
            return;   // the person chose nothing
        }
        if (C.call !== call || call.sharing) { stopStream(stream); return; }
        const track = stream.getVideoTracks()[0];
        try { track.contentHint = 'detail'; } catch (_) { /* not supported */ }
        track.onended = () => { if (C.call === call && call.sharing) stopScreen(call); };
        call.screen = stream;
        call.sharing = true;
        await putPicture(call);
        sendState(call);
        render();
    }

    async function stopScreen(call) {
        stopStream(call.screen);
        call.screen = null;
        call.sharing = false;
        await putPicture(call);
        sendState(call);
        render();
    }

    async function chooseDevices(anchor) {
        const call = C.call;
        if (!call) return;
        const old = document.getElementById('call-devices');
        if (old) { closeDevices(); return; }
        // One menu at a time: a second press while the devices are read does nothing.
        if (C.devicesOpening) return;
        C.devicesOpening = true;
        let list = [];
        try { list = await navigator.mediaDevices.enumerateDevices(); } catch (_) { /* none */ } finally { C.devicesOpening = false; }
        const box = el('div', 'call-devices');
        box.id = 'call-devices';
        box.setAttribute('role', 'dialog');
        box.setAttribute('aria-label', 'Call devices');
        const pick = (label, kind, current, onPick) => {
            const items = list.filter((d) => d.kind === kind);
            if (!items.length) return;
            const wrap = el('label', 'call-devices-row');
            wrap.appendChild(el('span', null, label));
            const sel = el('select', 'form-input');
            sel.dataset.key = 'device-' + kind;
            items.forEach((d, i) => {
                const o = el('option', null, d.label || `${label} ${i + 1}`);
                o.value = d.deviceId;
                if (d.deviceId === current) o.selected = true;
                sel.appendChild(o);
            });
            sel.addEventListener('change', () => onPick(sel.value));
            wrap.appendChild(sel);
            box.appendChild(wrap);
        };
        const micNow = call.local && call.local.getAudioTracks()[0];
        pick('Microphone', 'audioinput', micNow && micNow.getSettings().deviceId, (id) => switchMic(call, id));
        if (C.config && C.config.video !== false) {
            pick('Camera', 'videoinput', call.cam ? call.cam.getSettings().deviceId : call.camDevice, (id) => switchCam(call, id));
        }
        const out = document.getElementById('call-remote-audio');
        if (out && typeof out.setSinkId === 'function') {
            pick('Speaker', 'audiooutput', out.sinkId || 'default', (id) => { out.setSinkId(id).catch(() => toast('That speaker could not be used.', 'error')); });
        }
        if (!box.children.length) box.appendChild(el('div', 'call-devices-none', 'No devices to choose from.'));
        (anchor.closest('.call-controls') || document.body).appendChild(box);
        // A press outside closes it (its own button toggles it); the listener goes with the menu, however it goes.
        const close = (e) => {
            if (!box.isConnected) { document.removeEventListener('pointerdown', close, true); return; }
            const opener = document.querySelector('.call-btn[data-key="devices"]');
            if (!box.contains(e.target) && !(opener && opener.contains(e.target))) closeDevices();
        };
        box.closeListener = close;
        document.addEventListener('pointerdown', close, true);
        const first = box.querySelector('select');
        if (first) first.focus({ preventScroll: true });
    }

    function closeDevices() {
        const box = document.getElementById('call-devices');
        if (!box) return false;
        if (box.closeListener) document.removeEventListener('pointerdown', box.closeListener, true);
        const hadFocus = box.contains(document.activeElement);
        box.remove();
        const opener = document.querySelector('.call-btn[data-key="devices"]');
        if (hadFocus && opener) opener.focus({ preventScroll: true });
        return true;
    }

    // A device opened for a call that ended meanwhile, or that could not be put in, is closed again (or the
    // browser would keep recording).
    function dropUnused(call, s) {
        if (!s) return;
        const inUse = C.call === call && call.local && s.getTracks().some((t) => call.local.getTracks().includes(t));
        if (!inUse) stopStream(s);
    }

    async function switchMic(call, id) {
        let s = null;
        try {
            s = await navigator.mediaDevices.getUserMedia({ audio: { deviceId: { exact: id }, echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
            if (C.call !== call) { stopStream(s); return; }
            const track = s.getAudioTracks()[0];
            track.enabled = !call.muted;
            const old = call.local.getAudioTracks()[0];
            // The call's own first: a connection made anew meanwhile takes it from there.
            if (old) call.local.removeTrack(old);
            call.local.addTrack(track);
            try {
                await put(call, 'audio', track, 'microphone');
            } catch (e) {
                call.local.removeTrack(track);
                if (old) call.local.addTrack(old);
                throw e;
            }
            if (old) old.stop();
            if (C.call !== call) { track.stop(); return; }
            watchMic(call, track);
            sendState(call);
        } catch (_) {
            dropUnused(call, s);
            if (C.call === call) toast('That microphone could not be opened.', 'error');
        }
    }

    async function switchCam(call, id) {
        call.camDevice = id;
        if (!call.camOn) return;
        let s = null;
        try {
            s = await navigator.mediaDevices.getUserMedia({ video: cameraAsk({ deviceId: { exact: id } }) });
            if (C.call !== call || !call.camOn) { stopStream(s); return; }
            const track = s.getVideoTracks()[0];
            if (call.cam) { call.local.removeTrack(call.cam); call.cam.stop(); }
            call.cam = track;
            call.local.addTrack(track);
            if (!call.sharing) await putPicture(call);
            render();
        } catch (_) {
            dropUnused(call, s);
            if (C.call === call) toast('That camera could not be opened.', 'error');
        }
    }

    function shrink() { if (C.call) { C.call.view = 'mini'; render(); } }
    function expand() { if (C.call) { C.call.view = 'full'; render(); } }

    // ------------------------------------------------------------------ the picture

    function root() {
        if (!C.root) {
            C.root = el('div', 'call-root');
            C.root.id = 'call-root';
            document.body.appendChild(C.root);
        }
        return C.root;
    }

    function attachRemote(call) {
        ['call-remote-audio', 'call-remote-video'].forEach((id) => {
            const m = document.getElementById(id);
            if (!m) return;
            if (m.srcObject !== call.remote) m.srcObject = call.remote;
            if (m.paused) m.play().catch(() => {});
        });
    }

    function remoteHasVideo(call) {
        const t = call.remote.getVideoTracks()[0];
        return !!(t && !t.muted && t.readyState === 'live' && (call.peerState.cam || call.peerState.screen));
    }

    // Whether the picture is a screen: in an encrypted call by what its seal says, else by the other side's word.
    function theirScreen(call) {
        return call.peerState.screen && (!call.seal || call.shows.video === 'screen');
    }

    function statusText(call) {
        if (call.state === 'preparing') return 'Starting…';
        if (call.state === 'ringing') return 'Calling…';
        if (call.state === 'connecting') return 'Connecting…';
        return clock((Date.now() - startOf(call)) / 1000);
    }

    // The stage and the small window are drawn once per state change; the clock and the speech ring update in place.
    // While this tab has a call, or one rings here, nothing new makes a sound in any tab, and while it has one the
    // person is taken to be at the page. It rings while a call comes in and this tab has none of its own: in one tab of
    // the browser (all static/js/live.js).
    function tellLive() {
        if (!window.Live) return;
        window.Live.inCall('two', !!C.call || C.incoming.size > 0, !!C.call);
        window.Live.ring(C.incoming.size > 0 && !C.call);
    }

    function render() {
        const call = C.call;
        tellLive();
        const r = root();
        if (!call) { dock(null); r.replaceChildren(); r.className = 'call-root'; returnFocus(); return; }
        if (window.Follow && Follow.hold(r, render)) return;       // one of its buttons is being pressed
        // The control that had the focus keeps it through the redraw (each change of the call redraws it).
        // (The call itself, focused as it opened, has no key: it takes the focus again.)
        const focusedKey = r.contains(document.activeElement)
            ? ((document.activeElement.dataset && document.activeElement.dataset.key) || 'call') : null;
        const opening = call.view === 'full' && r.dataset.view !== 'full';
        if (opening) C.focusBefore = C.lastOutside;
        const closing = call.view !== 'full' && r.dataset.view === 'full';
        r.dataset.view = call.view;
        r.className = 'call-root is-' + call.view;
        const keepAudio = document.getElementById('call-remote-audio');
        const keepVideo = document.getElementById('call-remote-video');
        const keepSelf = document.getElementById('call-self-video');
        const devices = document.getElementById('call-devices');
        // The window already open in the same view is drawn again inside, not made anew: a new one opens with a fade
        // from nothing, and at each press of the microphone or camera the chat behind would show through.
        const kind = call.view === 'full' ? 'call-stage' : 'call-mini';
        const open = r.firstElementChild;
        const frame = open && open.className === kind ? open : el('div', kind);
        frame.replaceChildren();
        // A dialog while it fills the window (aria-modal, below), a part of the page while it is small.
        frame.setAttribute('role', call.view === 'full' ? 'dialog' : 'region');
        frame.setAttribute('aria-label', `Call with ${call.peer.username}`);
        if (!call.lostPanel && window.CallConnection) call.lostPanel = window.CallConnection.lostPanel();

        // The other person: their picture, or their initials with a ring that moves while they speak.
        const main = el('div', 'call-main');
        const audioEl = keepAudio || el('audio');
        audioEl.id = 'call-remote-audio';
        audioEl.autoplay = true;
        main.appendChild(audioEl);
        const video = keepVideo || el('video', 'call-remote-video');
        video.id = 'call-remote-video';
        video.autoplay = true;
        video.playsInline = true;
        video.muted = true;
        video.hidden = !remoteHasVideo(call);
        if (theirScreen(call)) video.classList.add('is-screen'); else video.classList.remove('is-screen');
        main.appendChild(video);
        if (video.hidden) {
            const who = el('div', 'call-who');
            const av = bigAvatar(call.peer, call.state === 'ringing' || call.state === 'preparing' ? 'is-ringing' : '');
            av.id = 'call-peer-avatar';
            who.appendChild(av);
            if (call.view === 'full') who.appendChild(el('div', 'call-who-name', call.peer.username));
            main.appendChild(who);
        }
        const badges = el('div', 'call-badges');
        if (!call.peerState.mic && call.state === 'connected') {
            const b = el('span', 'call-badge');
            b.appendChild(icon('mic-off', 'icon-xs'));
            b.appendChild(document.createTextNode(' Muted'));
            badges.appendChild(b);
        }
        if (theirScreen(call)) {
            const b = el('span', 'call-badge');
            b.appendChild(icon('monitor', 'icon-xs'));
            b.appendChild(document.createTextNode(` ${call.peer.username} is showing their screen`));
            badges.appendChild(b);
        }
        if (badges.children.length) main.appendChild(badges);

        // This person's own picture, small, in the corner.
        const showSelf = call.camOn || call.sharing;
        const self = keepSelf || el('video', 'call-self-video');
        self.id = 'call-self-video';
        self.autoplay = true;
        self.playsInline = true;
        self.muted = true;
        const selfSource = call.sharing && call.screen ? call.screen : call.local;
        if (self.srcObject !== selfSource) self.srcObject = selfSource || null;
        if (call.sharing) self.classList.add('is-screen'); else self.classList.remove('is-screen');
        const selfWrap = el('div', 'call-self');
        selfWrap.hidden = !showSelf;
        selfWrap.appendChild(self);
        if (call.view === 'full') main.appendChild(selfWrap);
        showSign(call);
        if (call.sign && call.view === 'full') main.appendChild(call.sign.full());
        frame.appendChild(main);

        // How the connection is doing, once connected and while it is not lost: bars and a word.
        const up = call.state === 'connected' && !call.reconnecting;
        const signal = up && call.unheard ? el('span', 'call-unheard', 'No sound comes')
            : !up || !window.CallQuality ? null
            : window.CallQuality.mark(call.quality ? call.quality.shown : 'good', call.peer.username);

        // The bar above (full view): who, how long, and the button that shrinks the call.
        if (call.view === 'full') {
            const bar = el('div', 'call-top');
            const who = el('div', 'call-top-who');
            who.appendChild(el('span', 'call-top-name', call.peer.username));
            const st = el('span', 'call-top-status', statusText(call));
            st.id = 'call-status';
            who.appendChild(st);
            if (signal) who.appendChild(signal);
            bar.appendChild(who);
            if (!call.sign) {
                const lock = el('span', 'call-top-secure');
                lock.id = 'call-sign';
                lock.dataset.state = 'plain';
                lock.appendChild(icon('lock', 'icon-xs'));
                lock.appendChild(document.createTextNode(' Encrypted between your browsers'));
                lock.title = 'Sound, picture and screen go between the two browsers, encrypted, and never through '
                    + 'the vault.';
                bar.appendChild(lock);
            }
            bar.appendChild(keyed(roundButton('is-ghost', 'minimize', 'Shrink the call', shrink), 'shrink'));
            frame.appendChild(bar);
        } else {
            const cap = el('div', 'call-mini-cap');
            cap.appendChild(el('span', 'call-mini-name', call.peer.username));
            const st = el('span', 'call-mini-status', statusText(call));
            st.id = 'call-status';
            cap.appendChild(st);
            if (signal) cap.appendChild(signal);
            frame.appendChild(cap);
            const warning = call.sign && call.sign.small();
            if (warning) frame.appendChild(warning);
        }

        // The controls, and above them what this person is told about their own side.
        const controls = el('div', 'call-controls');
        controls.appendChild(hintNode());
        const live = call.state !== 'preparing';
        const mic = roundButton(call.muted ? 'is-off' : '', call.muted ? 'mic-off' : 'mic', call.muted ? 'Unmute' : 'Mute', toggleMic);
        mic.setAttribute('aria-pressed', String(call.muted));
        mic.disabled = !call.local;
        controls.appendChild(keyed(mic, 'mic'));
        if (call.view === 'full') {
            if (!C.config || C.config.video !== false) {
                const cam = roundButton(call.camOn ? '' : 'is-off', call.camOn ? 'video' : 'video-off', call.camOn ? 'Turn camera off' : 'Turn camera on', toggleCam);
                cam.setAttribute('aria-pressed', String(!call.camOn));
                cam.disabled = !call.pc;
                controls.appendChild(keyed(cam, 'cam'));
            }
            if (!C.config || C.config.screen_share !== false) {
                const scr = roundButton(call.sharing ? 'is-active' : '', 'monitor', call.sharing ? 'Stop showing your screen' : 'Show your screen', toggleScreen);
                scr.setAttribute('aria-pressed', String(call.sharing));
                scr.disabled = call.state !== 'connected';
                controls.appendChild(keyed(scr, 'screen'));
            }
            const dev = roundButton('', 'settings', 'Microphone, camera and speaker', (e) => chooseDevices(e.currentTarget));
            dev.disabled = !live;
            controls.appendChild(keyed(dev, 'devices'));
        } else {
            controls.appendChild(keyed(roundButton('', 'maximize', 'Open the call', expand), 'expand'));
        }
        controls.appendChild(keyed(roundButton('is-danger is-wide', 'phone-off', call.state === 'ringing' ? 'Cancel' : 'Leave', () => hangUp('ended')), 'leave'));
        frame.appendChild(controls);
        if (call.lostPanel) {
            frame.toggleAttribute('data-lost', call.reconnecting);
            frame.append(call.lostPanel.node);
            showLost(call);
        }
        if (devices) {
            if (call.view === 'full') controls.appendChild(devices);
            else closeDevices();
        }
        if (call.view === 'full') {
            // The call fills the window: the keyboard stays in it (Tab goes round its buttons), and Escape shrinks it.
            frame.setAttribute('aria-modal', 'true');
            frame.tabIndex = -1;
            frame.addEventListener('keydown', stageKeys);
        }

        if (r.firstElementChild !== frame || r.childElementCount !== 1) r.replaceChildren(frame);
        const again = focusedKey && frame.querySelector(`[data-key="${focusedKey}"]`);
        // Shrinking gives the focus back to the page; otherwise a control keeps it, or the call takes it as it opens.
        if (closing && returnFocus()) { /* back on the page */ }
        else if (again && !again.disabled) again.focus({ preventScroll: true });
        else if ((focusedKey || opening) && call.view === 'full') frame.focus({ preventScroll: true });
        attachRemote(call);
        if (self.srcObject) self.play().catch(() => {});
        if (call.view === 'mini') frame.addEventListener('dblclick', miniDoubleClick);
        dock(call.view === 'mini' ? call : null, frame);
    }

    // The call made small: a tab at the edge of a touch screen, a window to drag with a mouse (call_dock.js).
    function dock(call, frame) {
        const K = window.CallDock;
        if (!K) return;
        if (!call) { K.clear('pair'); return; }
        K.show('pair', frame, {
            name: call.peer.username, initials: initials(call.peer.username),
            muted: call.state === 'connected' && !call.peerState.mic, lost: call.reconnecting,
            time: call.reconnecting && call.lostPanel ? call.lostPanel.time() : '', open: expand,
        });
    }

    // A double click on the small window (not on one of its buttons) opens the call.
    function miniDoubleClick(e) {
        if (!e.target.closest('button')) expand();
    }

    function closeCheck() { return !!(C.call && C.call.sign && C.call.sign.shut()); }

    function keyed(button, key) {
        button.dataset.key = key;
        return button;
    }

    function stageKeys(e) {
        if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            if (!closeDevices() && !closeCheck()) shrink();
            return;
        }
        if (e.key !== 'Tab') return;
        const items = Array.from(e.currentTarget.querySelectorAll('button:not([disabled]), select, [tabindex="0"]'))
            .filter((b) => b.offsetParent !== null);
        if (!items.length) { e.preventDefault(); return; }
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && (document.activeElement === first || document.activeElement === e.currentTarget)) {
            e.preventDefault(); last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault(); first.focus();
        }
    }

    // Where the focus was before the call filled the window, given back when it shrinks or ends.
    function returnFocus() {
        const to = C.focusBefore;
        C.focusBefore = null;
        if (!to || !to.isConnected || typeof to.focus !== 'function') return false;
        to.focus({ preventScroll: true });
        return document.activeElement === to;
    }

    // Over the whole call while its connection is lost, with the time since; gone once it is back.
    function showLost(call) {
        if (!call.lostPanel) return;
        const was = call.lostPanel.time();
        if (call.reconnecting) call.lostPanel.show((performance.now() - call.lostAt) / 1000);
        else call.lostPanel.hide();
        const frame = C.root && C.root.firstElementChild;
        if (call.view === 'mini' && call.lostPanel.time() !== was && frame) dock(call, frame);
    }

    function tick(call) {
        showLost(call);
        const st = document.getElementById('call-status');
        const text = statusText(call);
        if (st && st.textContent !== text) st.textContent = text;
    }

    function renderEnded(call, why) {
        const r = root();
        if (why === 'quiet' || why === 'elsewhere') { r.replaceChildren(); r.className = 'call-root'; r.dataset.view = ''; returnFocus(); return; }
        const card = el('div', 'call-ended');
        card.setAttribute('role', 'status');
        card.appendChild(bigAvatar(call.peer, 'is-small'));
        const t = el('div', 'call-ended-words');
        t.appendChild(el('div', 'call-ended-title', call.startedAt ? 'Call ended' : 'Call not connected'));
        if (call.startedAt) t.appendChild(el('div', 'call-ended-sub', `${call.peer.username} · ${clock((Date.now() - startOf(call)) / 1000)}`));
        else t.appendChild(el('div', 'call-ended-sub', call.peer.username));
        card.appendChild(t);
        const words = WHY_ENDED[why];
        if (words) {
            card.dataset.why = why;
            card.setAttribute('role', 'alert');
            const told = el('div', 'call-ended-why', words(call.peer.username));
            told.id = 'call-ended-why';
            t.appendChild(told);
            const acts = el('div', 'call-ended-actions');
            const away = () => { if (!C.call) { r.replaceChildren(); r.className = 'call-root'; } };
            const press = (id, label, fn) => {
                const b = el('button', 'call-check-btn', label);
                b.type = 'button';
                b.id = id;
                b.addEventListener('click', () => { away(); if (fn) fn(); });
                acts.appendChild(b);
            };
            if (why !== 'old-caller') {
                // What was off when the call ended stays off: who had muted themselves does not think of it now.
                const off = call.local && !call.camOn;
                press('call-ended-again', 'Call again',
                    () => start(call.conversationId, off ? 'audio' : call.kind, { muted: call.muted }));
            }
            press('call-ended-close', 'Close');
            t.appendChild(acts);
        }
        r.className = 'call-root is-ended';
        const hadFocus = r.contains(document.activeElement);
        r.dataset.view = '';
        r.replaceChildren(card);
        if (hadFocus || C.focusBefore) returnFocus();
        if (words) return;          // read first, then closed by the person
        setTimeout(() => { if (!C.call && r.firstChild === card) { card.classList.add('is-out'); setTimeout(() => { if (!C.call) r.replaceChildren(); }, 250); } }, 1800);
    }

    // The other person's voice moves the ring around their initials (no picture shown).
    function watchSpeech(call) {
        if (call.speech) return;
        const ctx = window.Sounds.context();
        const track = call.remote.getAudioTracks()[0];
        if (!ctx || !track) return;
        let source;
        try { source = ctx.createMediaStreamSource(new MediaStream([track])); } catch (_) { return; }
        const an = ctx.createAnalyser();
        an.fftSize = 512;
        source.connect(an);
        const buf = new Uint8Array(an.fftSize);
        let raf = 0;
        let level = 0;
        const loop = () => {
            raf = requestAnimationFrame(loop);
            an.getByteTimeDomainData(buf);
            let sum = 0;
            for (let i = 0; i < buf.length; i += 4) { const v = (buf[i] - 128) / 128; sum += v * v; }
            level = level * 0.8 + Math.sqrt(sum / (buf.length / 4)) * 0.2;
            const av = document.getElementById('call-peer-avatar');
            if (av) av.style.setProperty('--speech', Math.min(1, level * 8).toFixed(3));
        };
        loop();
        call.speech = { stop: () => { cancelAnimationFrame(raf); try { source.disconnect(); } catch (_) { /* gone */ } } };
    }

    // How the connection is doing, read in this browser only (nothing goes to the server, nothing is logged): the
    // other person's sign, what this person is told about their own side, and how far the picture sent is lowered
    // while this side's upload or processor cannot keep up (then raised again).
    async function quality(call) {
        const Q = window.CallQuality;
        const { pc } = call;
        if (!Q || !pc || call.state !== 'connected' || call.reading === pc) return;
        call.reading = pc;      // as in checkLink
        let report = null;
        try { report = await pc.getStats(); } catch (_) { /* closed */ }
        if (call.reading === pc) call.reading = null;
        if (!report || C.call !== call || call.pc !== pc) return;
        const before = call.quality;
        call.quality = Q.follow(before, report, pictureCap(call, before ? before.step : 0));
        if (call.quality.step !== (before ? before.step : 0)) adaptPicture(call);
        const hint = Q.hint([{ shown: call.quality.shown, limited: call.quality.strained }],
            { camera: call.camOn && !call.sharing, screen: call.sharing });
        // Said once as it changes (the region is read out politely), not again at each reading.
        if (hintNode().textContent !== hint) hintNode().textContent = hint;
        if (!before || before.shown !== call.quality.shown) render();
    }

    // The rate the picture sent may carry at a step, as adaptPicture sets it (bits a second), or null for a screen
    // shown, whose rate is the browser's own.
    function pictureCap(call, step) {
        const Q = window.CallQuality;
        if (!Q || call.sharing) return null;
        const s = videoSender(call);
        return Q.lowered('camera', step, cameraLimits(s ? s.track : null)).maxBitrate || null;
    }

    // The picture sent: a camera's within its limits (cameraLimits), a screen's as the browser sends it, each lowered
    // by the step the connection is at (a camera smaller and slower, a screen only slower). Under strain a camera's
    // picture gives way in size and frame rate both; a screen's keeps its size, so its text stays readable.
    function adaptPicture(call) {
        const Q = window.CallQuality;
        const s = videoSender(call);
        if (!s) return;
        const step = call.quality ? call.quality.step : 0;
        try {
            const p = s.getParameters();
            const base = call.sharing ? {} : cameraLimits(s.track);
            const want = Q ? Q.lowered(call.sharing ? 'screen' : 'camera', step, base) : base;
            p.degradationPreference = call.sharing ? 'maintain-resolution' : 'balanced';
            p.encodings = (p.encodings && p.encodings.length ? p.encodings : [{}]).map((x) => {
                delete x.maxFramerate;
                delete x.maxBitrate;
                x.scaleResolutionDownBy = 1;
                return Object.assign(x, want);
            });
            s.setParameters(p).catch(() => {});
        } catch (_) { /* the browser's own limits apply */ }
    }

    // What this person is told about their own side: one region, kept from one drawing of the call to the next, so it
    // is read out when what it says changes and not each time the call is drawn.
    function hintNode() {
        if (!C.hint) {
            C.hint = el('div', 'call-hint');
            C.hint.id = 'call-hint';
            C.hint.setAttribute('role', 'status');
            C.hint.setAttribute('aria-live', 'polite');
        }
        return C.hint;
    }

    // ------------------------------------------------------------------ the socket and sign-in

    window.addEventListener('dockvault:call', (e) => { dispatch(e.detail || {}); });

    function dispatch(ev) {
        if (C.call && !C.call.id && ev.call_event !== 'ring' && !C.incoming.has(ev.call_id)) {
            if (C.early.length < 50) C.early.push(ev);
            return;
        }
        if (ev.call_event === 'ring') {
            if (String(ev.actor_id) === me()) return;     // this person calling, from this or another tab
            showIncoming({ id: ev.call_id, conversation_id: ev.conversation_id, kind: ev.kind });
        } else if (ev.call_event === 'answered') {
            dropIncoming(ev.call_id);
            tellTabs(ev.call_id);
            onAnswered(ev);
        } else if (ev.call_event === 'ended') {
            onEnded(ev);
        } else if (ev.call_event === 'signal') {
            onSignal(ev);
        } else if (ev.call_event === 'can_take') {
            onCanTake(ev);
        } else if (ev.call_event === 'check') {
            const call = C.call;
            if (call && call.id === ev.call_id && ev.to_device === DEVICE && call.sign) call.sign.hear(ev.about_keys);
        }
    }

    // The vault's own word that it does not offer this; anything else says only that it could not be reached now.
    function refused(e) { return !!(e && e.status >= 400 && e.status < 500 && e.status !== 429); }

    // True once the vault has answered; false when it could not be reached. The settings read before do where only
    // they could not be read now: a call that rings is shown for the vault's word on the calls, not for theirs.
    // Of two asked close together the later one's answer stands: the other can be older, and would show a card for a
    // call answered since. A card it has made goes by the later one's word.
    async function catchUp(atSignIn) {
        C.asks += 1;
        const n = C.asks;
        try {
            await (atSignIn ? configJustRead() : loadConfig(true)).catch((e) => { if (refused(e) || !C.config) throw e; });
            if (!C.config.available) return true;
            const shown = Array.from(C.incoming.keys());
            const out = await ask('/chat/calls/live');
            if (n < C.told) return true;
            C.told = n;
            C.incoming.forEach((r, id) => { if (r.info.asked < n && !shown.includes(id)) shown.push(id); });
            // A card whose call rings no more: its end came while the page was away. Not one that came since the
            // question was sent.
            const rings = new Set((out.calls || []).filter((c) => c.state === 'ringing').map((c) => String(c.id)));
            shown.filter((id) => !rings.has(String(id))).forEach((id) => { dropIncoming(id); tellTabs(id); });
            await Promise.all((out.calls || []).map((c) => {
                if (C.call && C.call.id === c.id) answeredMeanwhile(C.call, c);
                return c.state === 'ringing' && c.you === 'callee'
                    ? showIncoming({ id: c.id, conversation_id: c.conversation_id, kind: c.kind, asked: n }) : null;
            }));
            return true;
        } catch (e) {
            return refused(e);
        }
    }

    // A page opened on a conversation (a call's notice opens one) asks for a call that rings there together with who is
    // signed in, before the preferences, the permissions, the chats and the vaults: on a phone those take a second and
    // more, one after another. Returns what shows the call, for app.js once the account is known, and null on any other
    // page. A refusal or no answer shows nothing here; catchUp asks again once the page is open.
    function askFirst() {
        const link = /^#chat=([0-9a-f-]{36})$/i.exec(location.hash);
        if (!link) return null;
        C.asks += 1;
        const n = C.asks;
        const get = (path) => fetch(`${API_BASE}${path}`, { headers: { ...authHeaders(authToken) } })
            .then((r) => (r.ok ? r.json() : null)).catch(() => null);
        const asked = Promise.all([get('/chat/calls/config'), get('/chat/calls/live'),
            get(`/chat/conversations/${link[1].toLowerCase()}`)]);
        C.entering = new Promise((entered) => {
            const opened = (e) => { if (e.detail && e.detail.state === 'open') entered(); };
            window.addEventListener('dockvault:socket', opened);
            window.addEventListener('dockvault:signed-in', () => { setTimeout(entered, 3000); }, { once: true });
            C.leaving = () => window.removeEventListener('dockvault:socket', opened);
        }).then(() => { C.leaving(); C.entering = null; });
        return async function show() {
            const gen = C.gen;
            const [cfg, out, conv] = await asked;
            if (gen !== C.gen || !me() || !cfg || !cfg.available || !out || !conv || n < C.told) return;
            C.told = n;
            takeConfig(cfg);
            const there = conv.conversation || conv;
            (out.calls || []).filter((c) => c.state === 'ringing' && c.you === 'callee'
                && String(c.conversation_id) === String(there.id)).forEach((c) => {
                showIncoming({ id: c.id, conversation_id: c.conversation_id, kind: c.kind, asked: n }, there);
            });
        };
    }

    window.addEventListener('dockvault:signed-in', () => { catchUp(true); });
    // A ring sent between the sign-in and the socket's subscription would be lost: once the socket opens (and has
    // had a moment to subscribe), the calls ringing now are asked again. Not on a line that was only late.
    window.addEventListener('dockvault:socket', (e) => {
        if (!e.detail || e.detail.state !== 'open' || e.detail.kept) return;
        setTimeout(() => { if (me()) catchUp(true); }, 1500 + (e.detail.spread || 0));
    });
    window.addEventListener('dockvault:catch-up', () => { catchUp(); });

    // Ends a call at a sign-out. Returns the end's request (null with no call), so the sign-out sends its own once
    // the vault has answered it: sent after, the end would be refused with the session, and the other side would wait
    // for the call to go silent.
    function reset() {
        C.gen += 1;
        const ending = C.call ? hangUp('ended') : (C.endings.size ? ended(4000) : null);
        // Not said on with the session of whoever signs in next.
        if (ending) ending.then(() => C.endings.forEach((end) => end.stop()));
        C.declined.forEach((no) => no.stop());
        Array.from(C.incoming.keys()).forEach(dropIncoming);
        C.over.clear();            // whoever signs in next is rung for a call that still rings
        C.rang.clear();
        C.config = null;
        C.focusBefore = null;
        C.lastOutside = null;
        return ending;
    }

    window.Calls = {
        configJustRead,
        start,
        reset,
        askFirst,
        // Ends the call this tab is in, and nothing else (static/js/session-watch.js, just before a session whose
        // renewal was refused ends); the end's request, or null with no call.
        end: () => (C.call ? hangUp('ended') : null),
        available: () => !!(C.config && C.config.available),
        config: () => C.config,
        loadConfig,
        inCall: () => !!C.call,
        unanswered,
        // In a call answered and connected (not while it rings, or before it first connects); read by
        // static/js/session-watch.js, which keeps the person signed in meanwhile.
        connected: () => !!(C.call && C.call.startedAt),
        _state: C,
        _device: DEVICE,
    };
})();
