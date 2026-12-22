# Links from a terminal

A file link and an upload link also work with one command of `curl`, and file links with `wget`. This helps on a server
without a browser. There is nothing to install and no new address: the command uses the link as it was given to you.

The checks, the limits and the records are the same as on the link's page. A download counts as one use of the link, a
wrong password counts as a wrong try, and the owner sees the same rows in Activity, marked `via: terminal`. Opening the
link in a browser, or a preview of it in a chat app, still spends nothing.

An administrator can turn this off: Settings, Public Links, "Links work with curl and wget". It is on by default.

## The commands

`https://HOST/u/TOKEN` stands for an upload link and `https://HOST/p/TOKEN` for a file link. The link's own page shows
the finished commands under "From a terminal", with a Copy button.

| To do this | Type this |
|---|---|
| Send a file | `curl -F file=@report.pdf https://HOST/u/TOKEN` |
| Send the output of a command | `dmesg \| curl -F file=@- https://HOST/u/TOKEN` |
| Send text that is secret | `curl -F file=@- https://HOST/u/TOKEN`, then paste the text, press Enter and Ctrl+D |
| Send text under a name | `curl -F "file=@-;filename=note.txt" https://HOST/u/TOKEN` |
| Send, when the link has a password | `curl -u link -F file=@report.pdf https://HOST/u/TOKEN` |
| Download | `curl -fd get -o report.pdf https://HOST/p/TOKEN` |
| Download with wget | `wget -t1 --post-data=get -O report.pdf https://HOST/p/TOKEN` |
| Download, when the link has a password | `curl -u link -fd get -o report.pdf https://HOST/p/TOKEN` |
| The same with wget | `wget -t1 --user=link --ask-password --post-data=get -O report.pdf https://HOST/p/TOKEN` |
| One file of a folder link | Press "Command" beside the file on the link's page. The file's id takes the place of `get`. |

- **The word `link` is always the same.** It is not a user name you have to know. The program then asks for a password,
  which curl calls the host password. Type the link's password or PIN there. Never write it in the command: other
  people of the computer could see it, and it would stay in your shell's history.
- **An upload worked only if you see "Received".** The answer names the size and a reference, for example
  `Received, 1.2 MB. Reference 3F2A91C4.` Nothing is shown while the file is sent, and for a large file there are some
  more seconds of silence at the end, while the vault encrypts it.
- **Text you send without a name is named after the time it came**, for example `text-20261222-1530.txt`. The answer
  says so.
- **One command sends one file of up to 1 GB.** The link's page has no such limit.
- **wget only downloads.** It cannot send a file.

## On a computer that other people use too

While a command runs, everybody on the same Linux computer can see it in the list of running programs, with the link in
it. A link without a password needs nothing more to be used. These forms keep it out of that list. They need bash or zsh:

| To do this | Type this |
|---|---|
| Send a file | `curl -F file=@report.pdf -K- <<<"url=https://HOST/u/TOKEN"` |
| Send text | `curl -F file=@- -K <(echo url=https://HOST/u/TOKEN)` |
| Download | `curl -fd get -o report.pdf -K- <<<"url=https://HOST/p/TOKEN"` |
| Download with wget | `wget -t1 --post-data=get -O report.pdf -i- <<<"https://HOST/p/TOKEN"` |

The better way is a link with a password. Then the address alone opens nothing.

## What an answer means

curl shows the vault's one line for an upload. For a download, `-f` and wget show only the number.

| Answer | What it means |
|---|---|
| 401 `This link needs a password.` | Add `-u link`, or for wget `--user=link --ask-password`. |
| 401 `Wrong password.` | Each one counts. After five the link is locked for 15 minutes, for everybody, as on its page. |
| 404 `This link is not available.` | The link ended, was used up, or never existed, or this vault takes no commands. The answer does not say which. |
| 429 `Too many attempts.` | The link is locked. Wait 15 minutes. |
| 429 `Too many requests.` | One address may send 10 commands a minute to one link. wget with a password uses two of them each time. |
| 403 `Open the link in the browser instead.` | The request came from a browser. Open the link itself. |
| 413 | The file is larger than one command, the link or a proxy in front of the vault allows. |
| 503 `The server is busy.` | Try again in a minute. |
| 405 | This vault is older than 0.41.0. |

## Good to know

- **A download overwrites a file of the same name without asking.** wget also empties it when the link has ended. The
  name is the one in your command: the vault never chooses it for you.
- **File names.** The shell does not replace `~` after `file=@`, so write `$HOME`. A name with a comma or a semicolon
  goes in two pairs of quotes: `curl -F 'file=@"a,b.pdf"' https://HOST/u/TOKEN`.
- **In a script** add `--fail-with-body` to an upload, so that a refusal gives an error code (curl 7.76 and later). Do
  not let a script try again after `Wrong password.`: five tries lock the link for everybody.
- **On Windows** write `curl.exe`. In PowerShell plain `curl` is another program. Text piped from Windows PowerShell 5.1
  loses letters that are not Latin: save it to a file and send the file.
- **Download on Windows and macOS with the button on the page.** A browser marks the file as coming from the internet,
  so the system warns before it runs. curl does not do that.
- **A vault with its own certificate:** give curl the certificate's authority with `--cacert ca.pem`. Never use `-k`: it
  sends the password to whoever answers.
- **Alpine and BusyBox:** their own `wget` is another program. Install curl.
- **If the connection breaks** while you send, nothing is stored and the space is given back. Send the file again.

## For the operator: what stands in front of the vault

The page sends a file in small pieces. A command sends it in one request, so a limit of your proxy meets the whole file.

| In front of the vault | What it does | What to set |
|---|---|---|
| Nothing (`dockvault.py setup`) | No limit of its own | Nothing |
| nginx | Refuses more than 1 MB, and keeps the whole file on its own disk first | The two lines below |
| HAProxy | No limit of its own | Nothing |
| Traefik | Ends a request after 60 seconds, however far the file is | A longer `respondingTimeouts.readTimeout` |
| Cloudflare | Refuses more than 100 MB (Free and Pro) or 200 MB (Business) | Nothing. Larger files go through the page |

For nginx, in the location of the vault, or in one for `/u/` with the same proxy settings:

```nginx
client_max_body_size 1100m;
proxy_request_buffering off;
```

With the second line a wrong password is also answered at once, when only the first few megabytes were sent. Without
it, the sender waits until nginx has the whole file.

nginx also gives up when the vault is silent for 60 seconds (`proxy_read_timeout`). At the end of a large file the vault
is silent while it encrypts it, 15 seconds for 1 GB on a server with two CPUs. On a much slower server raise that value.

A proxy that asks for a password of its own does not disturb a link's: the vault counts only a password given for the
user `link`. But one request can carry only one password. Behind such a proxy, use the link's page for a link that has a
password.
