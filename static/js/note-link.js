/* Anonymous public-note-link redemption page.
 *
 * Reads the token from /l/{token} and asks /note-links/{token}/redeem, with peek=true, whether the link
 * opens and with what; a peek spends nothing. A link with no secret then shows a "Show note" button,
 * and only its click redeems for real, spending one view and showing the note: a scanner or a link
 * preview that loads the page and runs its script uses nothing. A protected link answers the peek with
 * 401 {error:"secret_required", secret_kind}; the page prompts for the PIN/password and submits it,
 * which spends the view and shows the note, as it always has. Title/body are rendered with textContent
 * only (never innerHTML), so a note's contents can never inject markup or script. No inline handlers
 * (strict CSP: script-src 'self'); everything is wired with addEventListener. */
(function () {
  "use strict";

  function $(id) { return document.getElementById(id); }

  // token is the last path segment of /l/{token}
  var parts = window.location.pathname.split("/").filter(Boolean);
  var token = parts.length ? decodeURIComponent(parts[parts.length - 1]) : "";

  function show(id) { $(id).classList.remove("hidden"); }
  function hide(id) { $(id).classList.add("hidden"); }

  function notice(text) {
    hide("loading"); hide("secret-form"); hide("reveal"); hide("content");
    var n = $("notice");
    n.textContent = text;
    show("notice");
  }

  // The deployment's name in the header (the page kind stands under it), and the owner's message (text only)
  // where the page stands.
  function pageIdentity(data, messageId) {
    var brand = document.querySelector(".pp-name");
    if (brand && data && data.brand) { brand.textContent = data.brand; }
    var m = $(messageId);
    if (m) {
      if (data && data.message) { m.textContent = data.message; m.classList.remove("hidden"); }
      else { m.textContent = ""; m.classList.add("hidden"); }
    }
  }

  function renderContent(data) {
    hide("loading"); hide("secret-form"); hide("reveal"); hide("notice");
    pageIdentity(data, "owner-message");
    $("note-title").textContent = data.title || "Untitled note";
    $("note-body").textContent = data.body || "";
    show("content");
  }

  function offerReveal(data) {
    hide("loading"); hide("secret-form"); hide("content"); hide("notice");
    pageIdentity(data, "owner-message-reveal");
    $("reveal-error").classList.add("hidden");
    show("reveal");
  }

  function promptSecret(secretKind, errorText) {
    hide("loading"); hide("content"); hide("reveal"); hide("notice");
    var label = secretKind === "pin"
      ? "This note is protected. Enter the PIN to view it."
      : "This note is protected. Enter the password to view it.";
    $("secret-label").textContent = label;
    var input = $("secret-input");
    if (secretKind === "pin") {
      input.setAttribute("inputmode", "numeric");
      input.setAttribute("autocomplete", "one-time-code");
    }
    var err = $("secret-error");
    if (errorText) { err.textContent = errorText; err.classList.remove("hidden"); }
    else { err.classList.add("hidden"); }
    show("secret-form");
    input.focus();
  }

  function redeem(secret, peek) {
    var body = {};
    if (secret != null) { body.secret = secret; }
    if (peek) { body.peek = true; }
    return fetch("/note-links/" + encodeURIComponent(token) + "/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
  }

  // A vault that is busy answers 503 and when to ask again (Retry-After). Nothing was spent then, so the page asks
  // again by itself, each time later than the last; `waiting` is told at the first such answer. The last one is the
  // caller's. Few times: a link is not asked often from one address, and every try checks its password again.
  var BUSY_RETRIES = 3, BUSY_WAIT_MOST_SECONDS = 30;

  function redeemWhenFree(secret, peek, waiting, asked) {
    asked = asked || 0;
    return redeem(secret, peek).then(function (resp) {
      var wait = resp.status === 503 ? Number(resp.headers.get("Retry-After")) : 0;
      if (!(wait > 0) || wait > BUSY_WAIT_MOST_SECONDS || asked >= BUSY_RETRIES) { return resp; }
      if (!asked) { waiting(); }
      return new Promise(function (resolve) {
        setTimeout(resolve, wait * 1000 * (asked + 1) * (1 + Math.random() / 2));
      }).then(function () { return redeemWhenFree(secret, peek, waiting, asked + 1); });
    });
  }

  function stillComing() {
    $("loading").textContent = "The service is busy. This page opens as soon as it answers.";
  }

  // Opens the note from `btn`, which says that it waits while the service is busy.
  function openFrom(btn, secret, failed) {
    var words = btn.textContent;
    btn.disabled = true;
    hide("secret-error"); hide("reveal-error");
    redeemWhenFree(secret, false, function () { btn.textContent = "Waiting\u2026"; })
      .then(function (resp) {
        if (resp.status === 503) { failed("The service is busy. Please try again in a moment."); return; }
        return handle(resp);
      })
      .catch(function () { failed("Network error. Please try again."); })
      .then(function () { btn.disabled = false; btn.textContent = words; });
  }

  function failedAt(id) {
    return function (text) { $(id).textContent = text; show(id); };
  }

  // Some error details arrive as an object ({error, secret_kind}); FastAPI wraps them under "detail".
  function parseDetail(payload) {
    var d = payload && payload.detail;
    if (d && typeof d === "object") { return d; }
    return {};
  }

  function handle(resp) {
    if (resp.status === 200) {
      return resp.json().then(function (data) {
        // A peek's answer (no note in it) offers the button; a redeem's answer is the note.
        if (data && data.available === true && !("body" in data)) { offerReveal(data); return; }
        renderContent(data);
      });
    }
    if (resp.status === 401) {
      return resp.json().then(function (payload) {
        var d = parseDetail(payload);
        var kind = d.secret_kind || "password";
        if (d.error === "wrong_secret") {
          promptSecret(kind, kind === "pin" ? "That PIN is incorrect. Please try again." : "That password is incorrect. Please try again.");
        } else {
          promptSecret(kind, null);
        }
      });
    }
    if (resp.status === 429) {
      notice("Too many attempts. Please wait a few minutes and try again.");
      return;
    }
    if (resp.status === 404) {
      notice("This link is not available. It may have expired, been used up, or been revoked.");
      return;
    }
    if (resp.status === 413) {
      notice("This note is too long to be opened here. Ask the person who sent you the link.");
      return;
    }
    if (resp.status === 503) {
      notice("The service is temporarily unavailable. Please try again shortly.");
      return;
    }
    notice("Something went wrong opening this link.");
  }

  function submitSecret(ev) {
    ev.preventDefault();
    openFrom($("secret-submit"), $("secret-input").value, failedAt("secret-error"));
  }

  function reveal() {
    openFrom($("reveal-btn"), null, failedAt("reveal-error"));
  }

  function start() {
    if (!token) { notice("This link is not available."); return; }
    $("secret-form").addEventListener("submit", submitSecret);
    $("reveal-btn").addEventListener("click", reveal);
    // A peek first: a link with no secret offers "Show note", a protected one returns 401 with its
    // secret_kind and we prompt. Neither spends a view or records a failed attempt.
    redeemWhenFree(null, true, stillComing)
      .then(handle)
      .catch(function () { notice("Network error. Please try again."); });
  }

  // Not before: a page that lacks one of its files is loaded again then, with nothing asked (page-files.js).
  if (document.readyState !== "complete") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
