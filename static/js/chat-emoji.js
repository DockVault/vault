/*
 * The emoji picker of the chat's message box: a small fixed set in a few groups, the person's recent ones first
 * (kept in this browser). Nothing is fetched: the emoji are the system font's own.
 *
 *   ChatEmoji.open(anchor, onPick)   opens the panel beside `anchor`; onPick(emoji) for each one chosen.
 *   ChatEmoji.close()                closes it (also on Escape, on a press outside, and when its anchor goes).
 */
(function () {
    'use strict';

    const GROUPS = [
        ['Smileys', '😀 😃 😄 😁 😆 😅 😂 🙂 😉 😊 😇 🥰 😍 🤩 😘 😋 😜 🤔 🤨 😐 😑 😶 🙄 😏 😬 😌 😴 😷 🤒 🥳 😎 🤓 🧐 😕 😟 🙁 😮 😲 😳 🥺 😢 😭 😤 😠 😱 😓 🤗 🤭 🤫'],
        ['Gestures', '👍 👎 👌 ✌️ 🤞 🤝 👏 🙌 🙏 👋 🤙 💪 👀 🫡 🫶 ☝️ 👉 👈 👆 👇 ✋ 🤚 🖐️ ✍️'],
        ['Work', '✅ ☑️ ❌ ⚠️ ❗ ❓ 💡 📌 📎 📁 📂 📄 📝 📊 📈 📉 📅 🗓️ ⏰ ⏳ 🔒 🔓 🔑 🛡️ 📧 📞 💻 🖥️ 🖨️ ☕ 🚀 🎯 🏁 🔔 🔕 🔍'],
        ['Symbols', '❤️ 🧡 💛 💚 💙 💜 🖤 🤍 💯 ✨ ⭐ 🌟 🔥 🎉 🎊 🎁 🏆 🥇 ☀️ 🌙 ⛅ 🌧️ ❄️ 🌍 ➕ ➖ ✔️ ➡️ ⬅️ ⬆️ ⬇️ 🔄 🆗 🆕'],
    ].map(([name, list]) => [name, list.split(' ')]);

    const RECENT_KEY = 'dockvault.chat.emoji';
    const RECENT_MAX = 16;
    let panel = null;
    let cleanup = null;

    function recent() {
        try {
            const v = JSON.parse(localStorage.getItem(RECENT_KEY) || '[]');
            return Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x.length <= 16).slice(0, RECENT_MAX) : [];
        } catch (_) { return []; }
    }

    function remember(e) {
        const list = [e].concat(recent().filter((x) => x !== e)).slice(0, RECENT_MAX);
        try { localStorage.setItem(RECENT_KEY, JSON.stringify(list)); } catch (_) { /* storage blocked */ }
    }

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function close() {
        if (cleanup) cleanup();
        cleanup = null;
        if (panel) panel.remove();
        panel = null;
    }

    function open(anchor, onPick) {
        if (panel) { close(); return; }
        panel = el('div', 'chat-emoji');
        panel.setAttribute('role', 'dialog');
        panel.setAttribute('aria-label', 'Emoji');
        const grid = el('div', 'chat-emoji-body');
        const groups = recent().length ? [['Recent', recent()]].concat(GROUPS) : GROUPS;
        groups.forEach(([name, list]) => {
            grid.appendChild(el('div', 'chat-emoji-group', name));
            const row = el('div', 'chat-emoji-grid');
            row.setAttribute('role', 'group');
            row.setAttribute('aria-label', name);
            list.forEach((e) => {
                const b = el('button', 'chat-emoji-btn', e);
                b.type = 'button';
                b.setAttribute('aria-label', e);
                b.addEventListener('click', () => { remember(e); onPick(e); });
                row.appendChild(b);
            });
            grid.appendChild(row);
        });
        panel.appendChild(grid);
        // Beside the button, inside the message box's container: it moves and goes with it.
        const host = anchor.closest('.chat-composer') || document.body;
        host.appendChild(panel);
        const buttons = () => Array.from(panel.querySelectorAll('.chat-emoji-btn'));
        const onKey = (e) => {
            if (!panel) return;
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); anchor.focus(); return; }
            const all = buttons();
            const at = all.indexOf(document.activeElement);
            if (at < 0) return;
            const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 8, ArrowUp: -8 }[e.key];
            if (step) { e.preventDefault(); const to = all[Math.max(0, Math.min(all.length - 1, at + step))]; if (to) to.focus(); }
        };
        const onDown = (e) => {
            if (!panel || !anchor.isConnected) { close(); return; }
            if (!panel.contains(e.target) && !anchor.contains(e.target)) close();
        };
        panel.addEventListener('keydown', onKey);
        document.addEventListener('pointerdown', onDown, true);
        cleanup = () => document.removeEventListener('pointerdown', onDown, true);
        const first = buttons()[0];
        if (first) first.focus({ preventScroll: true });
    }

    window.ChatEmoji = { open, close, isOpen: () => !!panel };
})();
