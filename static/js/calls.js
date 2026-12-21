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
        early: [],             // call frames that came before this tab learnt its new call's id
        audio: null,           // the AudioContext, made on a first gesture
        tone: null,            // the tone playing (ring or ringback)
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

    async function loadConfig(fresh) {
        if (!fresh && C.config && Date.now() - C.config._at < 10 * 60 * 1000) return C.config;
        const cfg = await api('/chat/calls/config');
        cfg._at = Date.now();
        C.config = cfg;
        return cfg;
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

    // ------------------------------------------------------------------ tones (made here, no sound files)

    function audioContext() {
        if (!C.audio) {
            const AC = window.AudioContext || window.webkitAudioContext;
            if (!AC) return null;
            try { C.audio = new AC(); } catch (_) { return null; }
        }
        if (C.audio.state === 'suspended') C.audio.resume().catch(() => {});
        return C.audio;
    }

    // A page may only start sound after a gesture: the context is made (or woken) on the first one.
    ['pointerdown', 'keydown'].forEach((t) => window.addEventListener(t, () => { audioContext(); }, { capture: true, passive: true }));

    function note(ctx, at, freq, length, gain) {
        const osc = ctx.createOscillator();
        const g = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.value = freq;
        g.gain.setValueAtTime(0.0001, at);
        g.gain.exponentialRampToValueAtTime(gain, at + 0.02);
        g.gain.exponentialRampToValueAtTime(0.0001, at + length);
        osc.connect(g).connect(ctx.destination);
        osc.start(at);
        osc.stop(at + length + 0.05);
    }

    function playTone(kind) {
        stopTone();
        const ctx = audioContext();
        if (!ctx) return;
        const pattern = kind === 'ring'
            // Incoming: three rising notes, twice, every 2.6 s.
            ? { every: 2600, play: (t) => { [659.3, 830.6, 987.8, 659.3, 830.6, 987.8].forEach((f, i) => note(ctx, t + i * 0.16 + (i > 2 ? 0.18 : 0), f, 0.22, 0.07)); } }
            // Outgoing: a soft double tone every 4 s.
            : { every: 4000, play: (t) => { note(ctx, t, 440, 1.0, 0.035); note(ctx, t, 480, 1.0, 0.03); } };
        const run = () => pattern.play(ctx.currentTime + 0.02);
        run();
        C.tone = setInterval(run, pattern.every);
    }

    function stopTone() {
        if (C.tone) { clearInterval(C.tone); C.tone = null; }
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
            // The stream the voice goes out in, apart from the picture's (local). A browser keeps the sound and the
            // picture of one stream in step: on a slow upload the picture waits to be sent, and the voice waited with
            // it, late by as long. In a call the voice comes first; the picture may show a moment after it.
            voice: new MediaStream(),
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
        return !!t && (t.currentDirection === 'sendrecv' || t.currentDirection === 'sendonly');
    }

    function audioSender(call) {
        const t = call.pc && call.pc.getTransceivers().find((x) => x.receiver && x.receiver.track && x.receiver.track.kind === 'audio');
        return t ? t.sender : null;
    }

    function sendSignal(call, data) {
        call.sendChain = call.sendChain.then(() => {
            if (C.call !== call || !call.id) return null;
            return post(`/chat/calls/${encodeURIComponent(call.id)}/signal`, { device: DEVICE, data }).catch((e) => {
                if (e && e.status === 409) finish('ended');
            });
        });
        return call.sendChain;
    }

    function sendState(call) {
        if (call.dc && call.dc.readyState === 'open') {
            try { call.dc.send(JSON.stringify({ t: 'state', mic: !call.muted, cam: call.camOn, screen: call.sharing })); } catch (_) { /* closed */ }
        }
    }

    // With video and screen sharing both off, no picture is offered or agreed to (the server refuses one that is).
    function pictureAllowed() {
        const cfg = C.config || {};
        return cfg.video !== false || cfg.screen_share !== false;
    }

    function makePeer(call) {
        const cfg = C.config || {};
        const pc = new RTCPeerConnection({
            // The relay's credential comes with the call (the start's answer, or asked for on answering).
            iceServers: call.ice || cfg.ice_servers || [],
            iceTransportPolicy: cfg.relay_only ? 'relay' : 'all',
            bundlePolicy: 'max-bundle',
            rtcpMuxPolicy: 'require',
        });
        call.pc = pc;
        // Both sides make the same channel (negotiated), so neither waits for the other to open one.
        call.dc = pc.createDataChannel('state', { negotiated: true, id: 0 });
        call.dc.onopen = () => sendState(call);
        call.dc.onmessage = (e) => {
            let msg = null;
            try { msg = JSON.parse(e.data); } catch (_) { return; }
            if (msg && msg.t === 'state') {
                call.peerState = { mic: !!msg.mic, cam: !!msg.cam, screen: !!msg.screen };
                render();
            }
        };
        pc.onicecandidate = (e) => {
            if (!e.candidate) return;
            const c = e.candidate.toJSON();
            const data = { type: 'candidate', candidate: { candidate: c.candidate || '', sdpMid: c.sdpMid == null ? null : c.sdpMid, sdpMLineIndex: c.sdpMLineIndex == null ? null : c.sdpMLineIndex } };
            if (call.role === 'caller' && !call.offerSent) call.pendingLocal.push(data);
            else sendSignal(call, data);
        };
        pc.ontrack = (e) => {
            if (!call.remote.getTracks().includes(e.track)) call.remote.addTrack(e.track);
            e.track.onunmute = () => render();
            e.track.onmute = () => render();
            attachRemote(call);
        };
        pc.onconnectionstatechange = () => onConnection(call);
        return pc;
    }

    function onConnection(call) {
        if (C.call !== call) return;
        const s = call.pc.connectionState;
        if (s === 'connected') {
            stopTone();
            if (!call.startedAt) call.startedAt = Date.now();
            call.state = 'connected';
            call.reconnecting = false;
            watchSpeech(call);
            adaptPicture(call);
        } else if (s === 'disconnected') {
            call.reconnecting = true;
        } else if (s === 'failed') {
            call.reconnecting = true;
            if (call.role === 'caller' && !call.restarted) {
                call.restarted = true;
                restartIce(call);
            }
            later(call, () => { if (C.call === call && call.pc.connectionState === 'failed') hangUp('failed'); }, 15000);
        }
        render();
    }

    async function restartIce(call) {
        try {
            const offer = await call.pc.createOffer({ iceRestart: true });
            await call.pc.setLocalDescription(offer);
            sendSignal(call, { type: 'offer', sdp: call.pc.localDescription.sdp });
        } catch (_) { /* the end timer stands */ }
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

    async function start(conversationId, kind) {
        if (C.call) { toast('You are already in a call.'); if (C.call.view === 'mini') expand(); return; }
        let cfg;
        try { cfg = await loadConfig(true); } catch (e) { toast((e && e.message) || 'Calls are not available.', 'error'); return; }
        if (!cfg.available) { toast(cfg.reason || 'Calls are not available.', 'error'); return; }
        if (kind === 'video' && !cfg.video) kind = 'audio';
        const conv = await conversation(conversationId);
        // Called again (or a call taken) while the settings were read: the call begun first goes on, and this one
        // goes no further. Both would be placed, and the connection of the one replaced would be left open.
        if (C.call) return;
        const call = newCall({ role: 'caller', conversationId: String(conversationId), kind, peer: otherOf(conv) });
        C.call = call;
        render();
        try {
            call.local = await getMedia(kind === 'video');
        } catch (e) {
            dropFailed(call);
            toast(e.message, 'error');
            return;
        }
        call.cam = call.local.getVideoTracks()[0] || null;
        call.camOn = !!call.cam;
        if (C.call !== call) { stopStream(call.local); return; }
        let out;
        try {
            out = await post(`/chat/conversations/${encodeURIComponent(conversationId)}/calls`, { kind, device: DEVICE });
        } catch (e) {
            dropFailed(call);
            toast((e && e.message) || 'The call could not be started.', 'error');
            return;
        }
        if (C.call !== call) {
            // Left while the call was being placed: end it, so the other side does not ring (or wait) for nothing.
            if (out && out.call && out.call.state !== 'ended') {
                post(`/chat/calls/${encodeURIComponent(out.call.id)}/end`, { device: DEVICE }).catch(() => {});
            }
            return;
        }
        call.id = out.call.id;
        noteVault(call, out.call);
        if (Array.isArray(out.ice_servers)) call.ice = out.ice_servers;
        // A frame the other side's answer raised can come before this answer did.
        const early = C.early.splice(0).filter((ev) => ev.call_id === call.id);
        if (out.call.state === 'ended') {
            finish('quiet');
            toast(`${call.peer.username} is in another call.`, 'info');
            return;
        }
        call.state = 'ringing';
        // The connection is prepared while it rings, so it is made at once on an answer.
        call.ready = (async () => {
            const pc = makePeer(call);
            const mic = call.local.getAudioTracks()[0];
            pc.addTransceiver(mic, { direction: 'sendrecv', streams: [call.voice] });
            if (pictureAllowed()) {
                pc.addTransceiver(call.cam || 'video',
                    { direction: 'sendrecv', streams: [call.local], sendEncodings: [cameraLimits(call.cam)] });
            }
            else pc.addTransceiver('video', { direction: 'recvonly' });
            const offer = await pc.createOffer();
            await pc.setLocalDescription(offer);
        })();
        call.ready.catch(() => { if (C.call === call) hangUp('failed'); });
        playTone('ringback');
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
        stopTone();
        call.state = 'connecting';
        call.remoteDevice = ev.device;
        connectWithin(call);
        render();
        try { await call.ready; } catch (_) { return; }
        if (C.call !== call) return;
        // ICE gathering kept the description current: send what it holds now, then the candidates held back.
        call.offerSent = true;
        await sendSignal(call, { type: 'offer', sdp: call.pc.localDescription.sdp });
        const held = call.pendingLocal.splice(0);
        held.forEach((d) => sendSignal(call, d));
    }

    // The socket's word that the call was answered can be lost (a moment without the socket): the call as the server
    // answers it then says so, and the call goes on as if the word had come.
    function answeredMeanwhile(call, info) {
        if (C.call === call && call.role === 'caller' && call.state === 'ringing' && info.state === 'active'
            && info.id === call.id && info.peer_device) {
            onAnswered({ call_id: call.id, device: info.peer_device });
        }
    }

    // ---- taking a call

    async function showIncoming(info) {
        if (C.incoming.has(info.id)) return;
        const gen = C.gen;
        const conv = await conversation(info.conversation_id);
        const peer = otherOf(conv);
        if (C.incoming.has(info.id) || gen !== C.gen) return;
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
        acts.appendChild(roundButton('is-danger', 'phone-off', 'Decline', () => decline(info.id)));
        if (info.kind === 'video' && C.config && C.config.video !== false) {
            acts.appendChild(roundButton('is-accept', 'video', 'Accept with video', () => accept(info.id, true)));
        }
        acts.appendChild(roundButton('is-accept', 'phone', info.kind === 'video' ? 'Accept with audio only' : 'Accept', () => accept(info.id, false)));
        card.appendChild(acts);
        stack().appendChild(card);
        requestAnimationFrame(() => card.classList.add('is-in'));
        C.incoming.set(info.id, { info: Object.assign({}, info, { peer }), node: card });
        if (!C.call) playTone('ring');
        flashTitle(`Call from ${peer.username}`);
        // It rings no longer than the server lets it.
        setTimeout(() => dropIncoming(info.id), ((C.config && C.config.ring_seconds) || 45) * 1000 + 2000);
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

    // The call's ringing notice on this device goes too (static/js/push.js): the person took the call in the page.
    function closeNotice(id) {
        if (window.Push && typeof window.Push.closeCall === 'function') {
            try { window.Push.closeCall(id); } catch (_) { /* nothing shown */ }
        }
    }

    function dropIncoming(id) {
        closeNotice(id);
        const r = C.incoming.get(id);
        if (!r) return;
        C.incoming.delete(id);
        r.node.classList.remove('is-in');
        setTimeout(() => r.node.remove(), 200);
        if (!C.incoming.size && !(C.call && (C.call.state === 'ringing'))) stopTone();
        if (!C.incoming.size) flashTitle(null);
    }

    let titleTimer = null;
    let titleWas = null;
    function flashTitle(text) {
        clearInterval(titleTimer);
        titleTimer = null;
        if (titleWas != null) { document.title = titleWas; titleWas = null; }
        if (!text) return;
        titleWas = document.title;
        let on = false;
        titleTimer = setInterval(() => { on = !on; document.title = on ? text : titleWas; }, 1000);
    }

    async function decline(id) {
        dropIncoming(id);
        try { await post(`/chat/calls/${encodeURIComponent(id)}/decline`); } catch (_) { /* it ends by itself */ }
    }

    async function accept(id, withVideo) {
        const r = C.incoming.get(id);
        if (!r) return;
        // The card goes first: a second press on it while the call below is hung up (a double click, or Accept with
        // video then Accept) finds none.
        dropIncoming(id);
        if (C.call) {
            // Answering a second call hangs up the first, as a phone does.
            await hangUp('ended');
        }
        stopTone();
        let cfg;
        try { cfg = await loadConfig(true); } catch (e) { toast((e && e.message) || 'Calls are not available.', 'error'); return; }
        // A call placed meanwhile, while the settings were read: that one goes on, and this one is declined rather
        // than left ringing (taken too, the connection of the one replaced would be left open). Never the call this
        // press answers, taken by another press of its own.
        if (C.call) {
            if (C.call.id !== id) post(`/chat/calls/${encodeURIComponent(id)}/decline`).catch(() => {});
            return;
        }
        const info = r.info;
        const call = newCall({ role: 'callee', id, conversationId: String(info.conversation_id), kind: info.kind, peer: info.peer, state: 'connecting' });
        C.call = call;
        render();
        try {
            call.local = await getMedia(!!withVideo && cfg.video !== false);
        } catch (e) {
            dropFailed(call);
            toast(e.message, 'error');
            post(`/chat/calls/${encodeURIComponent(id)}/decline`).catch(() => {});
            return;
        }
        call.cam = call.local.getVideoTracks()[0] || null;
        call.camOn = !!call.cam;
        if (C.call !== call) { stopStream(call.local); return; }
        if (cfg.relay) {
            // The relay's credential comes only with a call; without it the call still tries directly.
            try { call.ice = (await api(`/chat/calls/${encodeURIComponent(id)}/ice`)).ice_servers; } catch (_) { /* direct */ }
            if (C.call !== call) { stopStream(call.local); return; }
        }
        try {
            makePeer(call);
        } catch (e) {
            // The connection could not even be set up (a relay address the browser refuses): the call is declined,
            // not left "connecting" with the microphone open.
            dropFailed(call);
            toast('The call could not be set up on this browser.', 'error');
            post(`/chat/calls/${encodeURIComponent(id)}/decline`).catch(() => {});
            return;
        }
        try {
            noteVault(call, ((await post(`/chat/calls/${encodeURIComponent(id)}/answer`, { device: DEVICE })) || {}).call);
        } catch (e) {
            dropFailed(call);
            toast((e && e.message) || 'The call has ended.', 'info');
            return;
        }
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

    async function onSignal(ev) {
        const call = C.call;
        if (!call || call.id !== ev.call_id || ev.to_device !== DEVICE || !call.pc) return;
        const data = ev.signal || {};
        try {
            if (data.type === 'offer') {
                await call.pc.setRemoteDescription({ type: 'offer', sdp: data.sdp });
                if (call.role === 'callee' && !call.attached) {
                    call.attached = true;
                    const mic = call.local.getAudioTracks()[0];
                    for (const t of call.pc.getTransceivers()) {
                        const k = t.receiver && t.receiver.track && t.receiver.track.kind;
                        if (k === 'audio') { await t.sender.replaceTrack(mic); t.sender.setStreams && t.sender.setStreams(call.voice); t.direction = 'sendrecv'; }
                        if (k === 'video' && pictureAllowed()) { await t.sender.replaceTrack(call.cam || null); t.sender.setStreams && t.sender.setStreams(call.local); t.direction = 'sendrecv'; }
                        if (k === 'video' && !pictureAllowed()) t.direction = 'recvonly';
                    }
                }
                const answer = await call.pc.createAnswer();
                await call.pc.setLocalDescription(answer);
                sendSignal(call, { type: 'answer', sdp: call.pc.localDescription.sdp });
                flushRemote(call);
            } else if (data.type === 'answer') {
                if (call.pc.signalingState === 'have-local-offer') {
                    await call.pc.setRemoteDescription({ type: 'answer', sdp: data.sdp });
                    flushRemote(call);
                }
            } else if (data.type === 'candidate' && data.candidate) {
                if (call.pc.remoteDescription) await call.pc.addIceCandidate(data.candidate).catch(() => {});
                else call.pendingRemote.push(data.candidate);
            }
        } catch (_) {
            if (C.call === call) hangUp('failed');
        }
    }

    function flushRemote(call) {
        const held = call.pendingRemote.splice(0);
        held.forEach((c) => call.pc.addIceCandidate(c).catch(() => {}));
    }

    // ---- staying in and leaving

    function keepAlive(call) {
        const ms = Math.max(5, (C.config && C.config.alive_seconds) || 15) * 1000;
        every(call, async () => {
            if (C.call !== call || !call.id) return;
            try {
                const out = await post(`/chat/calls/${encodeURIComponent(call.id)}/alive`, { device: DEVICE });
                if (out && out.call && C.call === call) noteVault(call, out.call);
                if (out && out.call && out.call.state === 'ended') finish('ended');
                else if (out && out.call) answeredMeanwhile(call, out.call);
            } catch (e) {
                // 404: the call is gone; 403: calls were turned off (or this account may no longer use them).
                if (e && (e.status === 404 || e.status === 403)) finish('ended');
            }
        }, ms);
        // Read often, written only when it changes: each side shows a new second within a tenth of one.
        every(call, () => { if (C.call === call) tick(call); }, 100);
        every(call, () => { if (C.call === call) quality(call); }, (window.CallQuality && window.CallQuality.INTERVAL_MS) || 4000);
    }

    async function hangUp(why) {
        const call = C.call;
        if (!call) return;
        const id = call.id;
        finish(why === 'no-answer' ? 'no-answer' : 'hung-up');
        if (id) {
            try {
                await post(`/chat/calls/${encodeURIComponent(id)}/end`, { device: DEVICE, failed: why === 'failed' });
            } catch (_) { /* it ends by itself */ }
        }
        if (why === 'failed') toast('The call could not be connected.', 'error');
        if (why === 'no-answer') toast(`${call.peer.username} did not answer.`, 'info');
    }

    // The tab is closing: close the connection now (the relay frees what it holds for it at once, as for a group
    // call), and tell the server, so the other side is not left waiting for the call to go silent. A page the browser
    // keeps to go back to (``persisted``) ends the call on the page too: shown again, it has no call over a closed
    // connection, and no microphone or camera left on.
    window.addEventListener('pagehide', (e) => {
        const call = C.call;
        if (!call) return;
        try { if (call.dc) call.dc.close(); } catch (_) { /* closed */ }
        try { if (call.pc) call.pc.close(); } catch (_) { /* closed */ }
        if (call.id && typeof API_BASE !== 'undefined' && typeof authToken !== 'undefined' && authToken) {
            try {
                fetch(`${API_BASE}/chat/calls/${encodeURIComponent(call.id)}/end`, {
                    method: 'POST', keepalive: true,
                    headers: { 'Content-Type': 'application/json', ...authHeaders(authToken) },
                    body: JSON.stringify({ device: DEVICE }),
                });
            } catch (_) { /* the server ends it when it goes silent */ }
        }
        if (e && e.persisted) finish('quiet');
    });

    function finish(why) {
        const call = C.call;
        if (!call) return;
        C.call = null;
        C.early = [];
        stopTone();
        call.timers.forEach((t) => { clearTimeout(t); clearInterval(t); });
        if (call.speech) call.speech.stop();
        try { if (call.dc) call.dc.close(); } catch (_) { /* closed */ }
        try { if (call.pc) call.pc.close(); } catch (_) { /* closed */ }
        stopStream(call.local);
        stopStream(call.screen);
        if (call.cam && call.local && !call.local.getTracks().includes(call.cam)) { try { call.cam.stop(); } catch (_) { /* gone */ } }
        if (C.hint) C.hint.textContent = '';
        if (why === 'elsewhere') toast('The call was answered in another window.', 'info');
        renderEnded(call, why);
        if (C.incoming.size) playTone('ring');
    }

    function onEnded(ev) {
        dropIncoming(ev.call_id);
        const call = C.call;
        if (!call || call.id !== ev.call_id) return;
        const by = String(ev.actor_id || '') !== me();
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
            if (!call.sharing) { const s = videoSender(call); if (s) await s.replaceTrack(null); }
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
            if (!call.sharing) { const s = videoSender(call); if (s) { await s.replaceTrack(call.cam); adaptPicture(call); } }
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
        const s = videoSender(call);
        if (s) { await s.replaceTrack(track); adaptPicture(call); }
        sendState(call);
        render();
    }

    async function stopScreen(call) {
        stopStream(call.screen);
        call.screen = null;
        call.sharing = false;
        const s = videoSender(call);
        if (s) { await s.replaceTrack(call.camOn ? call.cam : null); adaptPicture(call); }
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
            const sender = audioSender(call);
            if (sender) await sender.replaceTrack(track);
            if (old) { call.local.removeTrack(old); old.stop(); }
            call.local.addTrack(track);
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
            if (!call.sharing) {
                const sender = videoSender(call);
                if (sender) { await sender.replaceTrack(track); adaptPicture(call); }
            }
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

    function statusText(call) {
        if (call.state === 'preparing') return 'Starting…';
        if (call.state === 'ringing') return 'Calling…';
        if (call.state === 'connecting') return 'Connecting…';
        if (call.reconnecting) return 'Reconnecting…';
        return clock((Date.now() - startOf(call)) / 1000);
    }

    // The stage and the small window are drawn once per state change; the clock and the speech ring update in place.
    function render() {
        const call = C.call;
        const r = root();
        if (!call) { r.replaceChildren(); r.className = 'call-root'; returnFocus(); return; }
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
        frame.setAttribute('role', 'region');
        frame.setAttribute('aria-label', `Call with ${call.peer.username}`);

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
        if (call.peerState.screen) video.classList.add('is-screen'); else video.classList.remove('is-screen');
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
        if (call.peerState.screen) {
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
        frame.appendChild(main);

        // How the connection is doing, once connected: bars and a word.
        const signal = call.state === 'connected' && window.CallQuality
            ? window.CallQuality.mark(call.quality ? call.quality.shown : 'good', call.peer.username) : null;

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
            const lock = el('span', 'call-top-secure');
            lock.appendChild(icon('lock', 'icon-xs'));
            lock.appendChild(document.createTextNode(' Encrypted between your browsers'));
            lock.title = 'Sound, picture and screen go between the two browsers, encrypted, and never through the vault.';
            bar.appendChild(lock);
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
    }

    // A double click on the small window (not on one of its buttons) opens the call.
    function miniDoubleClick(e) {
        if (!e.target.closest('button')) expand();
    }

    function keyed(button, key) {
        button.dataset.key = key;
        return button;
    }

    function stageKeys(e) {
        if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); if (!closeDevices()) shrink(); return; }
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

    function tick(call) {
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
        r.className = 'call-root is-ended';
        const hadFocus = r.contains(document.activeElement);
        r.dataset.view = '';
        r.replaceChildren(card);
        if (hadFocus || C.focusBefore) returnFocus();
        setTimeout(() => { if (!C.call && r.firstChild === card) { card.classList.add('is-out'); setTimeout(() => { if (!C.call) r.replaceChildren(); }, 250); } }, 1800);
    }

    // The other person's voice moves the ring around their initials (no picture shown).
    function watchSpeech(call) {
        if (call.speech) return;
        const ctx = audioContext();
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
        if (!Q || !call.pc || call.state !== 'connected' || call.reading) return;
        call.reading = true;
        let report = null;
        try { report = await call.pc.getStats(); } catch (_) { /* closed */ } finally { call.reading = false; }
        if (!report || C.call !== call) return;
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
            onAnswered(ev);
        } else if (ev.call_event === 'ended') {
            onEnded(ev);
        } else if (ev.call_event === 'signal') {
            onSignal(ev);
        }
    }

    async function catchUp() {
        try {
            await loadConfig(true);
            if (!C.config.available) return;
            const out = await api('/chat/calls/live');
            (out.calls || []).forEach((c) => {
                if (c.state === 'ringing' && c.you === 'callee') showIncoming({ id: c.id, conversation_id: c.conversation_id, kind: c.kind });
                if (C.call && C.call.id === c.id) answeredMeanwhile(C.call, c);
            });
        } catch (_) { /* calls are not offered */ }
    }

    window.addEventListener('dockvault:signed-in', () => { catchUp(); });
    // A ring sent between the sign-in and the socket's subscription would be lost: once the socket opens (and has
    // had a moment to subscribe), the calls ringing now are asked again.
    window.addEventListener('dockvault:socket', (e) => {
        if (e.detail && e.detail.state === 'open') setTimeout(() => { if (me()) catchUp(); }, 1500);
    });
    window.addEventListener('dockvault:catch-up', () => { catchUp(); });

    // Ends a call at a sign-out. Returns the end's request (null with no call), so the sign-out sends its own once
    // the vault has answered it: sent after, the end would be refused with the session, and the other side would wait
    // for the call to go silent.
    function reset() {
        C.gen += 1;
        const ending = C.call ? hangUp('ended') : null;
        Array.from(C.incoming.keys()).forEach(dropIncoming);
        C.config = null;
        C.focusBefore = null;
        C.lastOutside = null;
        return ending;
    }

    window.Calls = {
        start,
        reset,
        // Ends the call this tab is in, and nothing else (static/js/session-watch.js, just before a session whose
        // renewal was refused ends); the end's request, or null with no call.
        end: () => (C.call ? hangUp('ended') : null),
        available: () => !!(C.config && C.config.available),
        config: () => C.config,
        loadConfig,
        inCall: () => !!C.call,
        // In a call answered and connected (not while it rings, or before it first connects); read by
        // static/js/session-watch.js, which keeps the person signed in meanwhile.
        connected: () => !!(C.call && C.call.startedAt),
        _state: C,
        _device: DEVICE,
    };
})();
