# wreq — fast stealth HTTP client

Single binary wrapping [wreq](https://github.com/0x676e67/wreq)/btls: real-browser TLS & HTTP/2 fingerprint impersonation. Scoop manifest: `bucket/wreq.json`.

## Install or update on Windows x64

PowerShell (5.1 or 7+):

```powershell
irm https://github.com/shekel588/wreq-cli/raw/main/install.ps1 | iex
```

From cmd, Win+R, or anywhere regardless of `ExecutionPolicy`:

```cmd
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://github.com/shekel588/wreq-cli/raw/main/install.ps1 | iex"
```

The Windows installer verifies the SHA-256 checksum of [wreq-windows-x64.zip](https://github.com/shekel588/wreq-cli/releases/latest/download/wreq-windows-x64.zip), checks the extracted binary before replacing `%LOCALAPPDATA%\Programs\wreq\wreq.exe`, and adds it to your User `PATH`. Optional env overrides: `WREQ_VERSION` (e.g. `6.0.0-rc.31.8`) and `WREQ_INSTALL_DIR`.

Via Scoop:

```powershell
irm https://github.com/shekel588/wreq-cli/raw/main/install-or-update.ps1 | iex
```

## Install or update on Linux x86_64

```sh
curl -fsSL https://github.com/shekel588/wreq-cli/raw/main/install.sh | sh
```

The installer verifies the SHA-256 checksum of the [static musl binary](https://github.com/shekel588/wreq-cli/releases/latest/download/wreq-linux-x86_64) before replacing `wreq`. It installs to `~/.local/bin` for your user or `/usr/local/bin` as root. If needed, run `export PATH="$HOME/.local/bin:$PATH"` and check `wreq --version`.

## Default Behavior: 100% Chrome 157 Out-of-the-Box

By default, calling `wreq <URL>` with no extra flags behaves **in exact accordance with a real Chrome 157 browser on your host OS**:
- **TLS layer**: Sends the authentic Chrome 157 `ClientHello` (JA3/JA4, extension permutation, GREASE, `X25519MLKEM768` key share, `mldsa44/65/87` + GREASE sigalgs, Brotli cert compression, ECH GREASE, ALPS new codepoint, and sorted Chromium Root Store `trust_anchors` IDs).
- **HTTP/2 layer**: Uses Chrome's exact `SETTINGS`, `WINDOW_UPDATE`, and `HEADERS` priority frame parameters.
- **HTTP headers & order**: Automatically sends the complete standard set of Chrome 157 headers (`User-Agent`, `Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`, `Upgrade-Insecure-Requests`, `Accept` with `image/jxl`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-User`, `Sec-Fetch-Dest`, `Accept-Encoding: gzip, deflate, br, zstd`, `Accept-Language`) in Chrome's exact wire order (`orig_headers`).
- **Redirects & cookies**: Follows up to 10 redirects (`Referer` updated across hops per `Referrer-Policy`) and keeps an in-memory session cookie jar (`Set-Cookie` on 302 hops is automatically sent on subsequent requests).

**Explicit Overrides**: All tuning flags (`-A`, `-H`, `--http1.1`, `--tlsv1.2`, `--raw`, `-nf`, `-m`, `--retry`, `--doh`, `--verify-host`, `--tls-server-padding`, etc.) do **nothing** unless explicitly passed on the command line — when specified, they selectively override only that part of the default Chrome preset.

## Agent rules (read before calling)

- Call as plain `wreq <URL>`. **Do not pass `-e/--emulation` on Windows** — the Chrome 157 profile matching the host OS is the default and already active. Use `-e firefox|safari|edge|chrome_154|chrome_137|weighted|random` only to cross-impersonate another OS/browser or randomize fingerprints.
- Output is 100% clean plain text (no ANSI escape sequences) for reliable agent parsing: `-I`/`-v` prints `HTTP/2.0 200 OK` and headers to stderr; errors print `wreq: <reason>` to stderr.
- Exit codes: **0** = done, including HTTP 4xx/5xx (parse `-v`/`-I` output for the status). **1** = any error — transport failure, timeout, invalid `--resolve`/`--proxy`/`--doh`, output I/O.
- URL without a scheme gets `https://` (or `http://` when `-k` without `--https-only`). Full flag set: `wreq --help`.
