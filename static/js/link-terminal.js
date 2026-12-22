/* The box "From a terminal" on a link's own page (upload-link.html, public-link.html): the commands with which
 * curl and wget use the same link, each with a Copy button.
 *
 * The box is closed at first and shown only when the vault says links answer curl and wget (`terminal` in the page's
 * own answer) and the page itself came over an encrypted connection or from this computer: a command would send the
 * link's password as openly as the page came.
 *
 * What is printed here ends in somebody's shell. A command is put together from fixed words, the vault's own address,
 * the link's token, a file's id and savedName(), and each of them holds only characters no shell reads as anything
 * else; an address, a token or an id that holds another one shows no box. A file's name never goes in as it is. All
 * text is written with textContent only. */
(function () {
  "use strict";

  var NAME_MAX = 60;

  // The name the printed download command saves under: of the file's own name only the Latin letters, digits, dots,
  // underscores and dashes, and a fixed word in front, so it can neither start with a dash or a dot nor be the name of
  // a file the person has (curl and wget replace one without asking; a browser does not).
  function savedName(name) {
    var kept = String(name || "").replace(/[^A-Za-z0-9._-]/g, "");
    var ending = (/\.[A-Za-z0-9]{1,10}$/.exec(kept) || [""])[0];
    var stem = kept.slice(0, kept.length - ending.length);
    if (!/[A-Za-z0-9]/.test(stem)) { return "download" + ending; }
    return "download-" + stem.slice(0, NAME_MAX - ending.length) + ending;
  }

  // The link's address as a command takes it, or null.
  function address(kind, token) {
    var origin = window.location.origin;
    if (!window.isSecureContext || !/^https?:\/\/[A-Za-z0-9.-]+(:[0-9]+)?$/.test(origin)) { return null; }
    return /^[A-Za-z0-9_-]+$/.test(token) ? origin + "/" + kind + "/" + token : null;
  }

  // Each command by the name its place in the page has (data-command). The private forms keep the address out of the
  // list of running programs, which other people of the same computer can read; with a password the address alone
  // opens nothing, so the page shows them only for a link without one.
  function uploadCommands(url, protectedLink) {
    var curl = "curl " + (protectedLink ? "-u link " : "") + "-F file=@";
    return {
      "file": curl + "FILE " + url,
      "text": curl + "- " + url,
      "private-file": "curl -F file=@FILE -K- <<<\"url=" + url + "\"",
      "private-text": "curl -F file=@- -K <(echo url=" + url + ")"
    };
  }

  function downloadCommands(url, protectedLink, which, name) {
    var curl = "curl " + (protectedLink ? "-u link " : "") + "-fd " + which + " -o " + name;
    var wget = "wget -t1 " + (protectedLink ? "--user=link --ask-password " : "") + "--post-data=" + which +
      " -O " + name;
    return {
      "curl": curl + " " + url,
      "wget": wget + " " + url,
      "private-curl": curl + " -K- <<<\"url=" + url + "\"",
      "private-wget": wget + " -i- <<<\"" + url + "\""
    };
  }

  function copy(code, button) {
    function said(text) {
      button.textContent = text;
      window.setTimeout(function () { button.textContent = "Copy"; }, 2000);
    }
    function select() {                  // the browser would not copy it: marked, ready for the person's own copy key
      window.getSelection().selectAllChildren(code);
      said("Selected");
    }
    if (!navigator.clipboard || !navigator.clipboard.writeText) { select(); return; }
    navigator.clipboard.writeText(code.textContent).then(function () { said("Copied"); }, select);
  }

  // Write the commands into the box and show it, still closed; the parts that are only for a link with a password, or
  // only for one without, show accordingly.
  function fill(box, commands, protectedLink) {
    box.querySelectorAll("[data-command]").forEach(function (place) {
      var code = place.querySelector("code"), button = place.querySelector("button");
      code.textContent = commands[place.getAttribute("data-command")];
      button.onclick = function () { copy(code, button); };
    });
    box.querySelectorAll("[data-with-password]").forEach(function (part) {
      part.classList.toggle("hidden", !protectedLink);
    });
    box.querySelectorAll("[data-without-password]").forEach(function (part) {
      part.classList.toggle("hidden", protectedLink);
    });
    box.classList.remove("hidden");
  }

  window.LinkTerminal = {
    savedName: savedName,

    /* Show the upload link's commands in `box`. False (and nothing shown) when this page prints none. */
    upload: function (box, token, protectedLink) {
      var url = address("u", token);
      if (!url) { return false; }
      fill(box, uploadCommands(url, protectedLink), protectedLink);
      return true;
    },

    /* Whether this page can print commands for the link at all. */
    canDownload: function (token) { return address("p", token) !== null; },

    /* Show the commands for one file of a file link in `box`: `fileId` null is the link's one file. */
    download: function (box, token, protectedLink, fileId, name) {
      var url = address("p", token), which = fileId === null ? "get" : String(fileId);
      if (!url || !/^[A-Za-z0-9-]+$/.test(which)) { return false; }
      fill(box, downloadCommands(url, protectedLink, which, savedName(name)), protectedLink);
      return true;
    }
  };
})();
