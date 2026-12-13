# Changelog

Notable changes to wreq-cli. Format follows [Keep a Changelog](https://keepachangelog.com/); versions track `Cargo.toml` / release tags.

## [6.0.0-rc.31.4] — 2026-12-13

### Added
- Default browser profile upgraded to **Chrome 157** (`Profile::Chrome157` from upstream `wreq-util`, including `image/jxl` in `Accept`, sorted `chromium-roots 0.1.3` Trust Anchor IDs, `X25519MLKEM768`, `mldsa44/65/87` + GREASE sigalgs, explicit `TLS13_AES_FIRST`, and `EchGrease::Aead(AES_128_GCM)`).
- `--doh <cloudflare|google|quad9|alidns|dnspod|https://...>` and `--doh-strict`: native DNS-over-HTTPS resolution with bootstrap IPs via `wreq_util::dns::DohResolver`.
- `--verify-host <HOST>`: verify server TLS certificate against a specific DNS name or IP address independent of the request URL host (`CertStoreBuilder::verify_host`).
- `--tls-server-padding <BYTES>`: request TLS 1.3 `EncryptedExtensions` server padding (extension 4832).
- `-e weighted` (`Emulation::weighted_random` based on StatCounter browser market share) and `-e random` (`Emulation::random`), plus `-e safari_26.4`, `-e opera_131`, `-e chrome_154`.

### Changed
- Synced upstream `wreq`, `wreq-util`, `btls`, `http2`, and `netty` to latest `main` (`ClientBuilder::tls_verify`, `netty` transport backend, BoringSSL `0.20260929.0`).
- Default `-e firefox` now uses `Firefox 152` and `-e edge` uses `Edge 148`.

### Removed
- Removed all ANSI color escape sequences and the `--no-color` flag for 100% clean plain-text agent compatibility.

## [6.0.0-rc.31.2] — 2026-10-21

### Changed
- Versions now track upstream wreq release tags + own patch number (first tagged CI release: 6.0.0-rc.31.1).
- Banner and `-e/--emulation` help now state the host-matching fingerprint is the default: agents must NOT pass `-e` on Windows.

### Added
- `README.md` — agent calling rules (fingerprint default, redirect/exit-code semantics, scheme defaulting).

## [0.4.4] — 2026-10-12

### Fixed
- Combined short form `-nf` (was rejected as a duplicate `--nofollow` occurrence).

## [0.4.3] — 2026-10-12

### Added
- Redirects are followed by default (up to 10 hops; error past that). Disable with `--nofollow` — short `-n`, combined `-nf`.

### Changed
- `install-or-update.ps1`: idempotent scoop bucket add + install/update fallback.

## [0.4.2] — 2026-10-12

### Fixed
- Wildcard match arm for macro-generated `Platform` variants (E0004).

## [0.4.1] — 2026-10-12

### Added
- `--resolve <host:ip|host:port:ip>` (repeatable): pin a hostname to an IP for origin-bypass behind CDNs; SNI/Host stay intact.
- `-k, --insecure`: skip TLS certificate verification.
- `-c, --cookie <K=V>` (repeatable, joined into one `Cookie` header).
- `-x, --proxy <URL>`: http/https/socks5/socks5h.
- Fingerprint banner when run without a URL.

## [0.3.4] — 2026-10-10

### Changed
- Upstream wreq/btls sync.

## [0.3.3] — 2026-10-09

### Changed
- Upstream wreq/btls sync.

## [0.3.2] — 2026-10-08

### Added
- Apache-2.0 LICENSE to match the scoop manifest claim.

### Changed
- Upstream wreq/btls sync.

## [0.3.1] — 2026-10-08

### Added
- Scoop manifest (`bucket/wreq.json`), `install.ps1`, and the upstream auto-update & release workflow (first CI release).

## [0.3.0] — 2026-10-08

### Added
- Chrome 154 default fingerprint ("etalon") matching host OS.
- `emulation-chromium-pki` and `emulation-compression` features.

### Changed
- Release profile optimized for size: LTO, `codegen-units=1`, `panic="abort"`, `strip=true`, `opt-level="z"`.
- `wreq` and `btls` ecosystem pinned to git main (trust anchors, GREASE sigalgs).
- CLI simplified to minimal essentials.

## [0.2.0] — 2026-10-06

### Added
- Host OS auto-detection and toml config support.

## [0.1.0] — 2026-10-06

### Added
- Initial CLI: `wreq [OPTIONS] <URL>` wrapping the wreq library with browser TLS & HTTP/2 impersonation (`-X/-e/-H/-d/-o/-I/-v`).
