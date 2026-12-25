/* Anonymous public FILE/FOLDER-link page.
 *
 * Reads the token from /p/{token}, POSTs to /public-links/{token}/redeem with peek=true to render
 * either one file or a one-level folder listing (a visit spends nothing). The Download click redeems
 * for real, which spends one use of the link and returns a single-use download GRANT, and then hands
 * the file to the browser itself: an ordinary GET of the download address with the grant in its query,
 * which the browser saves as the server's Content-Disposition says. Nothing is fetched into the page,
 * so a file of any size never sits in its memory, and in-app browsers that cannot save a script's blob
 * can still save it. The grant is used by that one request and otherwise expires within 60 s, and the
 * page sends no more than its origin in a Referer, so the address it appears in holds nothing worth
 * keeping. A refused download comes back here as /p/{token}?refused=<status>, and the page says why above
 * whatever the link still offers. A public file link never serves a zero-knowledge file (the server refuses one), so there is
 * nothing for the page to decrypt.
 *
 * All names come from the server as data and are written with textContent only (never innerHTML), so a
 * file name can never inject markup. No inline handlers (strict CSP: script-src 'self'); everything is
 * wired with addEventListener. */
(function () {
  "use strict";

  function $(id) { return document.getElementById(id); }
  function show(id) { $(id).classList.remove("hidden"); }
  function hide(id) { $(id).classList.add("hidden"); }

  var parts = window.location.pathname.split("/").filter(Boolean);
  var token = parts.length ? decodeURIComponent(parts[parts.length - 1]) : "";

  var secret = null;        // the PIN/password the user entered, if any (reused when re-redeeming)

  function notice(text) {
    hide("loading"); hide("secret-form"); hide("content");
    var n = $("notice"); n.textContent = text; show("notice");
  }

  function humanSize(n) {
    n = Number(n) || 0;
    if (n < 1024) { return n + " B"; }
    var u = ["KB", "MB", "GB", "TB"], i = -1;
    do { n = n / 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(1) + " " + u[i];
  }

  function parseDetail(payload) {
    var d = payload && payload.detail;
    return (d && typeof d === "object") ? d : {};
  }

  function redeem(peek) {
    var body = {};
    if (secret != null) { body.secret = secret; }
    // A peek renders the landing page WITHOUT spending a use; the download click redeems for real, and has no need
    // of the folder's list.
    if (peek) { body.peek = true; } else { body.listing = false; }
    return fetch("/public-links/" + encodeURIComponent(token) + "/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
  }

  // A vault that is busy answers 503 and when to ask again (Retry-After). Nothing was spent then, so the page asks
  // again by itself, each time later than the last; `waiting` is told at the first such answer. The last one is the
  // caller's. Few times: a link is not asked often from one address, and every try checks its password again.
  var BUSY_RETRIES = 3, BUSY_WAIT_MOST_SECONDS = 30;

  function redeemWhenFree(peek, waiting, asked) {
    asked = asked || 0;
    return redeem(peek).then(function (resp) {
      var wait = resp.status === 503 ? Number(resp.headers.get("Retry-After")) : 0;
      if (!(wait > 0) || wait > BUSY_WAIT_MOST_SECONDS || asked >= BUSY_RETRIES) { return resp; }
      if (!asked) { waiting(); }
      return new Promise(function (resolve) {
        setTimeout(resolve, wait * 1000 * (asked + 1) * (1 + Math.random() / 2));
      }).then(function () { return redeemWhenFree(peek, waiting, asked + 1); });
    });
  }

  function stillComing() {
    hide("secret-form");
    $("loading").textContent = "The service is busy. This page opens as soon as it answers.";
    show("loading");
  }

  var TOO_LONG = "This folder is too large to be shown here. The person who sent you the link can share a smaller one.";

  function promptSecret(secretKind, errorText) {
    hide("loading"); hide("content"); hide("notice");
    $("secret-label").textContent = secretKind === "pin"
      ? "This link is protected. Enter the PIN to open it."
      : "This link is protected. Enter the password to open it.";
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

  // The address the browser downloads from: the grant rides the query of this one request.
  function downloadAddress(fileId, grant) {
    return "/public-links/" + encodeURIComponent(token) + "/download/" + encodeURIComponent(fileId) +
      "?grant=" + encodeURIComponent(grant);
  }

  // Hand the download to the browser: a link made for this click and removed after it, so nothing on
  // the page holds the grant for a prefetch or a later look to find.
  function startDownload(fileId, grant) {
    var a = document.createElement("a");
    a.href = downloadAddress(fileId, grant);
    a.rel = "noreferrer";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // Why the download that brought the browser back here was refused (the server's redirect names the
  // status). Only these are said, and only once: the address then drops it, so a reload shows the link alone.
  var REFUSED = {
    "404": "This file could not be downloaded. If the link is still open below, you can try again.",
    "429": "Too many requests. Wait a minute, then try again.",
    "503": "The server is busy. Wait a few seconds, then try again."
  };

  function showRefusal() {
    var code = new URLSearchParams(window.location.search).get("refused");
    if (!code || !Object.prototype.hasOwnProperty.call(REFUSED, code)) { return; }
    $("refused").textContent = REFUSED[code];
    show("refused");
    window.history.replaceState(null, "", window.location.pathname);
  }

  function refusedText(status) {
    if (status === 429) { return "Too many attempts. Please wait a minute and try again."; }
    if (status === 503) { return "The service is busy. Please try again shortly."; }
    if (status === 413) { return TOO_LONG; }
    return "That file is no longer available.";
  }

  // Redeem for a single-use grant (this is where the link's use is spent), then let the browser fetch
  // and save the file itself.
  function download(fileId, btn) {
    var errBox = $("dl-error");
    errBox.classList.add("hidden");
    hide("refused");
    btn.disabled = true;
    redeemWhenFree(false, function () { btn.textContent = "Waiting\u2026"; }).then(function (resp) {
      if (resp.status !== 200) {
        errBox.textContent = refusedText(resp.status);
        errBox.classList.remove("hidden");
        return null;
      }
      return resp.json().then(function (data) {
        if (!data || !data.grant) { throw new Error("no grant"); }
        startDownload(fileId, data.grant);
      });
    }).catch(function () {
      errBox.textContent = "Network error. Please try again.";
      errBox.classList.remove("hidden");
    }).then(function () {
      btn.textContent = "Download";
      // Kept off for a moment, so a double click does not spend a second use on the same file.
      setTimeout(function () { btn.disabled = false; }, 1500);
    });
  }

  // ---- the commands for a terminal (link-terminal.js) --------------------------------------------------------
  // The page has one box: under a file link's one file, or in a folder under the row whose button was pressed.
  function commandButton(entry, row) {
    var box = $("terminal");
    var btn = document.createElement("button");
    btn.type = "button"; btn.className = "command"; btn.textContent = "Command";
    btn.setAttribute("aria-label", "Command for " + (entry.name || "(unnamed)"));
    btn.setAttribute("aria-expanded", "false");
    btn.addEventListener("click", function () {
      var open = btn.getAttribute("aria-expanded") === "true";
      document.querySelectorAll("button.command").forEach(function (b) { b.setAttribute("aria-expanded", "false"); });
      box.classList.add("hidden");
      if (open || !LinkTerminal.download(box, token, secret != null, entry.id, entry.name)) { return; }
      row.parentNode.insertBefore(box, row.nextSibling);
      box.open = true;
      btn.setAttribute("aria-expanded", "true");
    });
    return btn;
  }

  function fileRow(entry, withCommand) {
    var row = document.createElement("div");
    row.className = "row";
    var left = document.createElement("div");
    var name = document.createElement("div");
    name.className = "name"; name.textContent = entry.name || "(unnamed)";
    left.appendChild(name);
    if (!entry.is_folder) {
      var sub = document.createElement("div");
      sub.className = "sub"; sub.textContent = humanSize(entry.size);
      left.appendChild(sub);
    } else {
      var sub2 = document.createElement("div");
      sub2.className = "sub"; sub2.textContent = "Folder";
      left.appendChild(sub2);
    }
    row.appendChild(left);
    if (!entry.is_folder) {
      var btn = document.createElement("button");
      btn.type = "button"; btn.textContent = "Download";
      btn.addEventListener("click", function () { download(entry.id, btn); });
      if (withCommand) {
        var both = document.createElement("div");
        both.className = "row-actions";
        both.appendChild(commandButton(entry, row));
        both.appendChild(btn);
        row.appendChild(both);
      } else {
        row.appendChild(btn);
      }
    }
    return row;
  }

  // The deployment's name in the header (the page kind stands under it), and the owner's message under the
  // title (text only).
  function pageIdentity(data) {
    var brand = document.querySelector(".pp-name");
    if (brand && data && data.brand) { brand.textContent = data.brand; }
    var m = $("owner-message");
    if (m) {
      if (data && data.message) { m.textContent = data.message; m.classList.remove("hidden"); }
      else { m.textContent = ""; m.classList.add("hidden"); }
    }
  }

  function render(data) {
    hide("loading"); hide("secret-form"); hide("notice");
    pageIdentity(data);
    var listing = $("listing");
    listing.textContent = "";
    var commands = data.terminal === true && LinkTerminal.canDownload(token);
    if (data.kind === "file") {
      $("title").textContent = data.name || "Shared file";
      listing.appendChild(fileRow({ id: data.file_id, name: data.name, size: data.size, is_folder: false }));
      if (commands) { LinkTerminal.download($("terminal"), token, secret != null, null, data.name); }
    } else {
      $("title").textContent = data.name ? ("Folder: " + data.name) : "Shared folder";
      var entries = data.entries || [];
      if (!entries.length) {
        var empty = document.createElement("div");
        empty.className = "center"; empty.textContent = "This folder is empty.";
        listing.appendChild(empty);
      } else {
        entries.forEach(function (e) { listing.appendChild(fileRow(e, commands)); });
      }
    }
    show("content");
  }

  function handle(resp) {
    if (resp.status === 200) { return resp.json().then(render); }
    if (resp.status === 401) {
      return resp.json().then(function (payload) {
        var d = parseDetail(payload);
        var kind = d.secret_kind || "password";
        promptSecret(kind, d.error === "wrong_secret" ? (kind === "pin" ? "That PIN is incorrect. Please try again." : "That password is incorrect. Please try again.") : null);
      });
    }
    if (resp.status === 429) { notice("Too many attempts. Please wait a few minutes and try again."); return; }
    if (resp.status === 404) { notice("This link is not available. It may have expired, been used up, or been revoked."); return; }
    if (resp.status === 413) { notice(TOO_LONG); return; }
    if (resp.status === 503) { notice("The service is temporarily unavailable. Please try again shortly."); return; }
    notice("Something went wrong opening this link.");
  }

  function submitSecret(ev) {
    ev.preventDefault();
    var btn = $("secret-submit"); var input = $("secret-input");
    secret = input.value;
    btn.disabled = true;
    redeemWhenFree(true, stillComing).then(handle)
      .catch(function () { notice("Network error. Please try again."); })
      .then(function () { btn.disabled = false; });
  }

  function start() {
    if (!token) { notice("This link is not available."); return; }
    showRefusal();
    $("secret-form").addEventListener("submit", submitSecret);
    // First try with no secret: a public link renders immediately; a protected one returns 401 with
    // its secret_kind and we prompt (no use consumed, no failed attempt recorded).
    redeemWhenFree(true, stillComing).then(handle).catch(function () { notice("Network error. Please try again."); });
  }

  // Not before: a page that lacks one of its files is loaded again then, with nothing asked (page-files.js).
  if (document.readyState !== "complete") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
