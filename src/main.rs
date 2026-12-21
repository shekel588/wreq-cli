use bytes::Bytes;
use clap::Parser;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http_body_util::{BodyExt, Full};
use netty::ext::OnPreserveHeaderCallback;
use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use wreq::cookie::{CookieStore, Cookies, Jar};
use wreq::multipart::{Form as MultipartForm, Part as MultipartPart};
use wreq::redirect::Policy as RedirectPolicy;
use wreq::retry::Policy as RetryPolicy;
use wreq::tls::keylog::KeyLog;
use wreq::tls::trust::{CertStore, Identity};
use wreq::tls::TlsVersion;
use wreq::{Client, IntoEmulation, NoProxy, Proxy};
use wreq_util::dns::{DohProvider, DohResolver};
use wreq_util::tower::client_hints::{self as client_hints, ClientHintsLayer, Hints};
use wreq_util::{Emulation, Platform, Profile};

#[derive(Parser, Debug)]
#[command(
    name = "wreq",
    version,
    about = "Fast stealth HTTP client — behaves 100% identically to Chrome by default (TLS, HTTP/2, headers & order)",
    after_help = "Default Chrome behavior:\n  \
        By default, `wreq <URL>` acts identically to a real Chrome 157 browser on your OS:\n  \
        it sends the exact Chrome TLS ClientHello (JA3/JA4 + Chromium Trust Anchor IDs),\n  \
        HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY frames, the full set and exact order of\n  \
        standard Chrome headers (User-Agent, Sec-CH-UA*, Sec-Fetch-*, Accept*, etc.),\n  \
        follows up to 10 redirects with Referer handling, and keeps session cookies across hops.\n  \
        Any CLI flags below (-A, -H, --http1.1, --tlsv1.2, --raw, -nf, etc.), only when\n  \
        passed explicitly, selectively override the corresponding part of the default Chrome preset."
)]
struct Args {
    /// URL to fetch (omit to print the active fingerprint banner)
    url: Option<String>,

    /// HTTP method (GET, POST, PUT, DELETE, HEAD, PATCH, OPTIONS).
    /// Defaults to POST when -d/--json/-F/--data-urlencode is used, otherwise GET.
    #[arg(short = 'X', long = "method", alias = "request")]
    method: Option<String>,

    /// Fingerprint profile override. Default: Chrome 157 profile matching the host OS (already enabled).
    /// Supports all 147 wreq-util profiles (chrome_100..chrome_157, okhttp_3.9..okhttp_5,
    /// firefox_109..firefox_162, firefox_android_135, safari_15.3..safari_26.4, safari_ios_*,
    /// safari_ipad_*, edge_101..edge_148, opera_116..opera_131, weighted, random) plus family
    /// aliases (chrome, okhttp, okhttp3, okhttp4, okhttp5, firefox, safari, safari_ios, safari_ipad,
    /// edge, opera) and inline platform syntax (e.g. -e chrome_157@android, -e firefox_162@android).
    /// Use --list-profiles to print all available profiles and platforms.
    #[arg(
        short = 'e',
        long = "emulation",
        alias = "impersonate",
        short_alias = 'i'
    )]
    emulation: Option<String>,

    /// Target OS platform for emulation (windows | macos | linux | android | ios).
    /// Defaults to Android for OkHttp/Firefox-Android, iOS for Safari-iOS/iPad, macOS for Safari,
    /// and the current host OS for Chrome/Firefox/Edge/Opera.
    #[arg(short = 'p', long = "platform", alias = "os")]
    platform: Option<String>,

    /// List all supported emulation profiles and platforms and exit
    #[arg(long = "list-profiles", alias = "profiles")]
    list_profiles: bool,

    /// Disable automatic User-Agent Client Hints (Accept-CH / Critical-CH) negotiation on Chromium profiles
    #[arg(long = "no-client-hints")]
    no_client_hints: bool,

    /// Add/override header on top of Chrome's default headers (e.g. -H "Authorization: Bearer xxx")
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,

    /// Explicitly override the profile's default User-Agent header
    #[arg(short = 'A', long = "user-agent")]
    user_agent: Option<String>,

    /// Request body string (defaults method to POST if -X is omitted)
    #[arg(
        short = 'd',
        long = "data",
        aliases = ["data-raw", "data-binary"]
    )]
    data: Option<String>,

    /// URL-encoded form field "name=value" or "name@file" (repeatable, sets application/x-www-form-urlencoded)
    #[arg(long = "data-urlencode")]
    data_urlencode: Vec<String>,

    /// Send JSON body (or "@file") with Content-Type: application/json
    #[arg(long = "json")]
    json: Option<String>,

    /// Multipart form field "name=value" or file "name=@path[;type=mime][;filename=name]" (repeatable, Chromium WebKitFormBoundary)
    #[arg(short = 'F', long = "form")]
    form: Vec<String>,

    /// Save response body to file instead of stdout
    #[arg(short = 'o', long = "output")]
    output: Option<String>,

    /// Print response status and headers only
    #[arg(short = 'I', long = "head")]
    head_only: bool,

    /// Print response status and headers alongside body
    #[arg(short = 'v', long = "verbose", alias = "include")]
    include_headers: bool,

    /// Pin a hostname to one or more fixed IPs, curl-style:
    /// "host:ip", "host:port:ip", or "host:port:ip1,ip2" (repeatable).
    /// Port is kept for curl compatibility; put non-default ports in the URL itself.
    #[arg(long = "resolve")]
    resolve: Vec<String>,

    /// Resolve hostnames via DNS-over-HTTPS (cloudflare | google | quad9 | alidns | dnspod | https://...)
    #[arg(long = "doh", alias = "doh-url")]
    doh: Option<String>,

    /// Disable system DNS fallback when DNS-over-HTTPS (--doh) query fails
    #[arg(long = "doh-strict")]
    doh_strict: bool,

    /// Skip TLS certificate and hostname verification (self-signed / stale-cert origins)
    #[arg(short = 'k', long = "insecure")]
    insecure: bool,

    /// Skip TLS hostname verification only (still verifies certificate chain)
    #[arg(long = "no-verify-hostname")]
    no_verify_hostname: bool,

    /// Verify peer TLS certificate against a specific DNS name or IP (independent of URL host)
    #[arg(long = "verify-host")]
    verify_host: Option<String>,

    /// Disable TLS Server Name Indication (SNI)
    #[arg(long = "no-sni", alias = "no-tls-sni")]
    no_sni: bool,

    /// Request TLS 1.3 EncryptedExtensions padding from server (extension 4832, bytes)
    #[arg(long = "tls-server-padding")]
    tls_server_padding: Option<u16>,

    /// Write TLS session keys to file (NSS Key Log format for Wireshark).
    /// Also respects SSLKEYLOGFILE environment variable if set.
    #[arg(long = "keylog", alias = "tls-keylog")]
    keylog: Option<String>,

    /// Override minimum TLS version to 1.0
    #[arg(long = "tlsv1.0")]
    tlsv1_0: bool,

    /// Override minimum TLS version to 1.1
    #[arg(long = "tlsv1.1")]
    tlsv1_1: bool,

    /// Override minimum TLS version to 1.2
    #[arg(long = "tlsv1.2")]
    tlsv1_2: bool,

    /// Override minimum TLS version to 1.3
    #[arg(long = "tlsv1.3")]
    tlsv1_3: bool,

    /// Explicit minimum TLS version override (1.0, 1.1, 1.2, 1.3)
    #[arg(long = "tls-min")]
    tls_min: Option<String>,

    /// Explicit maximum TLS version override (1.0, 1.1, 1.2, 1.3)
    #[arg(long = "tls-max")]
    tls_max: Option<String>,

    /// Custom CA certificate bundle (PEM) for server verification
    #[arg(long = "cacert")]
    cacert: Option<String>,

    /// Client certificate file (PEM or PKCS#12 DER) for mTLS
    #[arg(short = 'E', long = "cert")]
    cert: Option<String>,

    /// Client private key file (PKCS#8 PEM) for mTLS when --cert is PEM
    #[arg(long = "key")]
    key: Option<String>,

    /// Password for PKCS#12 client certificate (--cert)
    #[arg(long = "pass")]
    cert_pass: Option<String>,

    /// Cookie to send, e.g. "name=value" (repeatable, merged into session cookie jar)
    #[arg(short = 'c', short_alias = 'b', long = "cookie")]
    cookies: Vec<String>,

    /// Read/write persistent cookies from/to file
    #[arg(long = "cookie-jar")]
    cookie_jar: Option<String>,

    /// Disable the automatic session cookie store across redirects
    #[arg(long = "no-cookies", alias = "no-cookie-store")]
    no_cookies: bool,

    /// Proxy URL (http://, https://, socks5://, socks5h://)
    #[arg(short = 'x', long = "proxy")]
    proxy: Option<String>,

    /// Bypass proxy for comma-separated hosts, or "*" (or bare --noproxy) to disable all/system proxies
    #[arg(
        long = "noproxy",
        alias = "no-proxy",
        num_args = 0..=1,
        default_missing_value = "*"
    )]
    noproxy: Option<String>,

    /// Do not follow redirects (default: follow up to 10 hops).
    /// Short aliases -n and -f combine as -nf.
    #[arg(
        short = 'n',
        long = "nofollow",
        short_alias = 'f',
        overrides_with = "nofollow"
    )]
    nofollow: bool,

    /// Follow redirects (enabled by default; accepted for curl compatibility)
    #[arg(short = 'L', long = "location", overrides_with = "nofollow")]
    location: bool,

    /// Maximum number of redirects to follow (default: 10)
    #[arg(long = "max-redirs")]
    max_redirs: Option<usize>,

    /// Initial Referer header (automatically updated/forwarded across redirects)
    #[arg(long = "referer")]
    referer: Option<String>,

    /// Disable automatic Referer header forwarding across redirects
    #[arg(long = "no-referer")]
    no_referer: bool,

    /// Maximum total time in seconds for the whole request (curl -m / --max-time)
    #[arg(short = 'm', long = "max-time", alias = "timeout")]
    max_time: Option<f64>,

    /// Maximum time in seconds for the connection phase (DNS + TCP + TLS)
    #[arg(long = "connect-timeout")]
    connect_timeout: Option<f64>,

    /// Maximum time in seconds for reading response data
    #[arg(long = "read-timeout")]
    read_timeout: Option<f64>,

    /// Retry transient failures (transport errors, 429/502/503/504) up to N times (0 disables retries)
    #[arg(long = "retry")]
    retry: Option<u32>,

    /// Disable all automatic response decompression (return raw wire bytes)
    #[arg(long = "raw", aliases = ["no-decompress", "no-compressed"])]
    raw: bool,

    /// Disable automatic gzip decompression
    #[arg(long = "no-gzip")]
    no_gzip: bool,

    /// Disable automatic brotli decompression
    #[arg(long = "no-brotli")]
    no_brotli: bool,

    /// Disable automatic zstd decompression
    #[arg(long = "no-zstd")]
    no_zstd: bool,

    /// Disable automatic deflate decompression
    #[arg(long = "no-deflate")]
    no_deflate: bool,

    /// Force HTTP/1.1 only (overrides Chrome's default HTTP/2 negotiation)
    #[arg(long = "http1.1", aliases = ["http1", "http1-only"])]
    http1_only: bool,

    /// Force HTTP/2 only
    #[arg(long = "http2", alias = "http2-only")]
    http2_only: bool,

    /// Force HTTP/3 over QUIC (Chrome QUIC transport parameters + HTTP/3 SETTINGS/PRIORITY_UPDATE)
    #[arg(long = "http3", aliases = ["h3", "http3-only", "quic"])]
    http3_only: bool,

    /// Restrict client and redirects to HTTPS only
    #[arg(long = "https-only")]
    https_only: bool,

    /// Request context mode for default headers:
    /// auto (navigate for GET/HEAD, cors for POST/PUT/DELETE/PATCH/body/Content-Type/X-*),
    /// navigate (top-level document navigation), or cors/fetch/xhr (subresource API fetch).
    #[arg(long = "mode", alias = "sec-fetch-mode-preset")]
    mode: Option<String>,

    /// Bind outgoing connections to a local IP address or network interface name
    #[arg(long = "interface")]
    interface: Option<String>,

    /// Bind outgoing connections to a local IP address (IPv4 or IPv6)
    #[arg(long = "local-address")]
    local_address: Option<IpAddr>,
}

fn host_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOS
    } else if cfg!(target_os = "linux") {
        Platform::Linux
    } else if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(target_os = "ios") {
        Platform::IOS
    } else {
        Platform::Windows
    }
}

fn platform_name(platform: Platform) -> &'static str {
    match platform {
        Platform::Windows => "Windows",
        Platform::MacOS => "macOS",
        Platform::Linux => "Linux",
        Platform::Android => "Android",
        Platform::IOS => "iOS",
        _ => "host OS",
    }
}

fn parse_platform(raw: &str) -> Result<Platform, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" | "win32" | "win64" => Ok(Platform::Windows),
        "macos" | "mac" | "osx" | "darwin" => Ok(Platform::MacOS),
        "linux" | "gnu" | "ubuntu" => Ok(Platform::Linux),
        "android" => Ok(Platform::Android),
        "ios" | "iphone" | "ipad" | "ipados" => Ok(Platform::IOS),
        other => Err(format!(
            "unknown platform '{other}'. Valid platforms: windows, macos, linux, android, ios"
        )),
    }
}

fn default_platform_for_profile(profile: Profile) -> Platform {
    let name = profile.as_str();
    if name.starts_with("okhttp_") || name.starts_with("firefox_android_") {
        Platform::Android
    } else if name.starts_with("safari_ios_") || name.starts_with("safari_ipad_") {
        Platform::IOS
    } else if name.starts_with("safari_") {
        Platform::MacOS
    } else {
        host_platform()
    }
}

fn profile_label(profile: &Profile) -> String {
    format!("{} ({:?})", profile.as_str(), profile)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EmulationChoice {
    Fixed(Profile, Platform),
    WeightedRandom(Option<Platform>),
    UniformRandom(Option<Platform>),
}

fn compact_profile_key(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

enum ParsedProfileTarget {
    Profile(Profile),
    WeightedRandom,
    UniformRandom,
}

fn parse_profile_name(raw: &str) -> Result<ParsedProfileTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(ParsedProfileTarget::Profile(Profile::Chrome157));
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "chrome" | "default" | "etalon" => return Ok(ParsedProfileTarget::Profile(Profile::Chrome157)),
        "firefox" | "ff" => return Ok(ParsedProfileTarget::Profile(Profile::Firefox162)),
        "firefox_android" | "firefox-android" | "ff_android" | "ff-android" => {
            return Ok(ParsedProfileTarget::Profile(Profile::FirefoxAndroid135));
        }
        "firefox_private" | "firefox-private" | "ff_private" | "ff-private" => {
            return Ok(ParsedProfileTarget::Profile(Profile::FirefoxPrivate136));
        }
        "safari" => return Ok(ParsedProfileTarget::Profile(Profile::Safari26_4)),
        "safari_ios" | "safari-ios" | "ios_safari" | "ios-safari" => {
            return Ok(ParsedProfileTarget::Profile(Profile::SafariIos26_2));
        }
        "safari_ipad" | "safari-ipad" | "ipad_safari" | "ipad-safari" => {
            return Ok(ParsedProfileTarget::Profile(Profile::SafariIpad26_2));
        }
        "edge" | "edg" => return Ok(ParsedProfileTarget::Profile(Profile::Edge148)),
        "opera" => return Ok(ParsedProfileTarget::Profile(Profile::Opera131)),
        "okhttp" | "okhttp5" | "okhttp_5" | "okhttp-5" | "okhttp_5.0" | "okhttp5.0" => {
            return Ok(ParsedProfileTarget::Profile(Profile::OkHttp5));
        }
        "okhttp4" | "okhttp_4" | "okhttp-4" => {
            return Ok(ParsedProfileTarget::Profile(Profile::OkHttp4_12));
        }
        "okhttp3" | "okhttp_3" | "okhttp-3" => {
            return Ok(ParsedProfileTarget::Profile(Profile::OkHttp3_14));
        }
        "weighted" | "weighted-random" | "weighted_random" => {
            return Ok(ParsedProfileTarget::WeightedRandom);
        }
        "random" | "rand" | "uniform" | "uniform-random" | "uniform_random" => {
            return Ok(ParsedProfileTarget::UniformRandom);
        }
        _ => {}
    }

    let snake = lower.replace('-', "_");
    for &variant in Profile::VARIANTS {
        if variant.as_str().eq_ignore_ascii_case(&lower)
            || variant.as_str().eq_ignore_ascii_case(&snake)
        {
            return Ok(ParsedProfileTarget::Profile(variant));
        }
    }

    let wanted_compact = compact_profile_key(&lower);
    for &variant in Profile::VARIANTS {
        if compact_profile_key(variant.as_str()) == wanted_compact {
            return Ok(ParsedProfileTarget::Profile(variant));
        }
    }

    Err(format!(
        "unknown emulation profile '{trimmed}'. Run `wreq --list-profiles` to see all {} available profiles (e.g. chrome_157, okhttp_5, okhttp_4.12, okhttp_3.14, firefox_162, safari_26.4, safari_ios_26.2, edge_148, opera_131, weighted, random)",
        Profile::VARIANTS.len()
    ))
}

fn classify_emulation_spec(
    explicit_profile: Option<&str>,
    explicit_platform: Option<&str>,
) -> Result<EmulationChoice, String> {
    let mut inline_platform: Option<Platform> = None;
    let profile_part = if let Some(raw) = explicit_profile {
        let trimmed = raw.trim();
        if let Some((prof, plat)) = trimmed.split_once('@').or_else(|| trimmed.split_once(':')) {
            inline_platform = Some(parse_platform(plat)?);
            Some(prof)
        } else {
            Some(trimmed)
        }
    } else {
        None
    };

    let cli_platform = match explicit_platform {
        Some(p) => Some(parse_platform(p)?),
        None => None,
    };
    let chosen_platform = cli_platform.or(inline_platform);

    match profile_part {
        None => Ok(EmulationChoice::Fixed(
            Profile::Chrome157,
            chosen_platform.unwrap_or_else(host_platform),
        )),
        Some(prof_str) => match parse_profile_name(prof_str)? {
            ParsedProfileTarget::Profile(profile) => {
                let platform =
                    chosen_platform.unwrap_or_else(|| default_platform_for_profile(profile));
                Ok(EmulationChoice::Fixed(profile, platform))
            }
            ParsedProfileTarget::WeightedRandom => {
                Ok(EmulationChoice::WeightedRandom(chosen_platform))
            }
            ParsedProfileTarget::UniformRandom => {
                Ok(EmulationChoice::UniformRandom(chosen_platform))
            }
        },
    }
}

#[cfg(test)]
fn select_profile(explicit: Option<&str>) -> (Profile, Platform) {
    match classify_emulation_spec(explicit, None).expect("valid emulation profile") {
        EmulationChoice::Fixed(profile, platform) => (profile, platform),
        EmulationChoice::WeightedRandom(plat) | EmulationChoice::UniformRandom(plat) => {
            (Profile::Chrome157, plat.unwrap_or_else(host_platform))
        }
    }
}

fn resolve_emulation_spec(
    explicit_profile: Option<&str>,
    explicit_platform: Option<&str>,
) -> Result<(EmulationChoice, Emulation), String> {
    let choice = classify_emulation_spec(explicit_profile, explicit_platform)?;
    let emu = match choice {
        EmulationChoice::Fixed(profile, platform) => Emulation::builder()
            .profile(profile)
            .platform(platform)
            .build(),
        EmulationChoice::WeightedRandom(None) => Emulation::weighted_random(),
        EmulationChoice::WeightedRandom(Some(platform)) => {
            let base = Emulation::weighted_random();
            Emulation::builder()
                .profile(base.profile())
                .platform(platform)
                .build()
        }
        EmulationChoice::UniformRandom(None) => Emulation::random(),
        EmulationChoice::UniformRandom(Some(platform)) => {
            let base = Emulation::random();
            Emulation::builder()
                .profile(base.profile())
                .platform(platform)
                .build()
        }
    };
    Ok((choice, emu))
}

#[cfg(test)]
fn resolve_emulation(explicit: Option<&str>) -> Emulation {
    resolve_emulation_spec(explicit, None)
        .expect("valid emulation spec")
        .1
}

fn print_profiles_list() {
    let mut chrome = Vec::new();
    let mut okhttp = Vec::new();
    let mut firefox = Vec::new();
    let mut safari = Vec::new();
    let mut edge = Vec::new();
    let mut opera = Vec::new();

    for &p in Profile::VARIANTS {
        let name = p.as_str();
        if name.starts_with("chrome_") {
            chrome.push(name);
        } else if name.starts_with("okhttp_") {
            okhttp.push(name);
        } else if name.starts_with("firefox_") {
            firefox.push(name);
        } else if name.starts_with("safari_") {
            safari.push(name);
        } else if name.starts_with("edge_") {
            edge.push(name);
        } else if name.starts_with("opera_") {
            opera.push(name);
        }
    }

    println!(
        "wreq {} — {} built-in emulation profiles + 2 dynamic modes",
        env!("CARGO_PKG_VERSION"),
        Profile::VARIANTS.len()
    );
    println!();
    println!("Default (when -e is omitted):");
    println!(
        "  chrome_157 on {} (with full TLS/HTTP2/HTTP3 + Client Hints + header ordering)",
        platform_name(host_platform())
    );
    println!();
    println!("Chrome ({}):", chrome.len());
    println!("  Aliases : chrome, default -> chrome_157");
    println!("  Profiles: {}", chrome.join(", "));
    println!();
    println!("OkHttp / Android ({}):", okhttp.len());
    println!("  Aliases : okhttp, okhttp5 -> okhttp_5 | okhttp4 -> okhttp_4.12 | okhttp3 -> okhttp_3.14");
    println!("  Profiles: {}", okhttp.join(", "));
    println!();
    println!("Firefox ({}):", firefox.len());
    println!("  Aliases : firefox -> firefox_162 | firefox_android -> firefox_android_135 | firefox_private -> firefox_private_136");
    println!("  Profiles: {}", firefox.join(", "));
    println!();
    println!("Safari / iOS / iPadOS ({}):", safari.len());
    println!("  Aliases : safari -> safari_26.4 | safari_ios -> safari_ios_26.2 | safari_ipad -> safari_ipad_26.2");
    println!("  Profiles: {}", safari.join(", "));
    println!();
    println!("Edge ({}):", edge.len());
    println!("  Aliases : edge -> edge_148");
    println!("  Profiles: {}", edge.join(", "));
    println!();
    println!("Opera ({}):", opera.len());
    println!("  Aliases : opera -> opera_131");
    println!("  Profiles: {}", opera.join(", "));
    println!();
    println!("Dynamic selection:");
    println!("  weighted (StatCounter real-world market share) | random (uniform across all profiles)");
    println!();
    println!(
        "Platforms (-p / --platform or -e <profile>@<platform>): {}",
        Platform::VARIANTS
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestContext {
    Navigate,
    Cors,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserFamily {
    Chromium,
    Firefox,
    Safari,
    OkHttp,
}

fn detect_browser_family(emulation: &wreq::Emulation) -> BrowserFamily {
    if emulation.headers.contains_key("sec-ch-ua") {
        BrowserFamily::Chromium
    } else if emulation.headers.contains_key("te") {
        BrowserFamily::Firefox
    } else if emulation.headers.contains_key("sec-fetch-dest")
        || emulation
            .headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ua| ua.contains("Safari") && !ua.contains("Chrome"))
    {
        BrowserFamily::Safari
    } else {
        BrowserFamily::OkHttp
    }
}

fn resolve_request_context(
    args: &Args,
    method: &str,
    has_body_payload: bool,
) -> Result<RequestContext, String> {
    if let Some(ref raw_mode) = args.mode {
        match raw_mode.trim().to_ascii_lowercase().as_str() {
            "auto" => {}
            "navigate" | "nav" | "document" | "doc" => return Ok(RequestContext::Navigate),
            "cors" | "fetch" | "xhr" | "api" | "subresource" => return Ok(RequestContext::Cors),
            other => {
                return Err(format!(
                    "invalid --mode '{other}', expected auto, navigate, or cors"
                ));
            }
        }
    }

    let is_nav_method = matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD");
    if !is_nav_method || has_body_payload {
        return Ok(RequestContext::Cors);
    }

    for h in &args.headers {
        if let Some((k, v)) = h.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "sec-fetch-mode" {
                return if val == "navigate" {
                    Ok(RequestContext::Navigate)
                } else {
                    Ok(RequestContext::Cors)
                };
            }
            if matches!(
                key.as_str(),
                "content-type" | "authorization" | "origin" | "x-requested-with"
            ) || key.starts_with("x-")
            {
                return Ok(RequestContext::Cors);
            }
            if key == "accept" && !val.contains("text/html") {
                return Ok(RequestContext::Cors);
            }
        }
    }

    Ok(RequestContext::Navigate)
}

fn compute_sec_fetch_site(
    target_url: &str,
    origin_or_referer: Option<&str>,
) -> &'static str {
    let Some(source) = origin_or_referer else {
        return "none";
    };
    let Ok(target_uri) = target_url.parse::<http::Uri>() else {
        return "cross-site";
    };
    let Ok(source_uri) = source.trim().parse::<http::Uri>() else {
        return "cross-site";
    };

    let target_scheme = target_uri.scheme_str().unwrap_or("");
    let source_scheme = source_uri.scheme_str().unwrap_or("");
    let target_host = target_uri.host().unwrap_or("").to_ascii_lowercase();
    let source_host = source_uri.host().unwrap_or("").to_ascii_lowercase();
    if target_host.is_empty() || source_host.is_empty() {
        return "cross-site";
    }

    let eff_port = |uri: &http::Uri| -> u16 {
        uri.port_u16().unwrap_or(match uri.scheme_str() {
            Some("https") => 443,
            Some("http") => 80,
            _ => 0,
        })
    };

    if target_scheme.eq_ignore_ascii_case(source_scheme)
        && target_host == source_host
        && eff_port(&target_uri) == eff_port(&source_uri)
    {
        return "same-origin";
    }

    let registrable = |h: &str| -> String {
        let h = h.trim_end_matches('.');
        let parts: Vec<&str> = h.split('.').collect();
        if parts.len() >= 2 {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            h.to_string()
        }
    };

    if target_scheme.eq_ignore_ascii_case(source_scheme)
        && registrable(&target_host) == registrable(&source_host)
    {
        return "same-site";
    }

    "cross-site"
}

/// Apply context-specific header adjustments (Navigate vs CORS/Fetch/API) to `emulation.headers`
/// before user `-H` headers are layered on top.
fn apply_context_to_default_headers(
    headers: &mut HeaderMap,
    family: BrowserFamily,
    context: RequestContext,
    target_url: &str,
    origin_or_referer: Option<&str>,
) {
    if context == RequestContext::Navigate || family == BrowserFamily::OkHttp {
        return;
    }

    headers.remove("upgrade-insecure-requests");
    headers.remove("sec-fetch-user");

    headers.insert(http::header::ACCEPT, HeaderValue::from_static("*/*"));
    if headers.contains_key("sec-fetch-site") {
        let site = compute_sec_fetch_site(target_url, origin_or_referer);
        headers.insert("sec-fetch-site", HeaderValue::from_static(site));
    }
    if headers.contains_key("sec-fetch-mode") {
        headers.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
    }
    if headers.contains_key("sec-fetch-dest") {
        headers.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
    }
    if family == BrowserFamily::Chromium && headers.contains_key("priority") {
        headers.insert("priority", HeaderValue::from_static("u=1, i"));
    }
}

#[derive(Clone)]
struct StealthHeaderPreserver {
    family: BrowserFamily,
    context: RequestContext,
    custom_casing: Vec<(HeaderName, Bytes)>,
}

const CHROME_H2_NAV_ORDER: &[&str] = &[
    "cache-control",
    "device-memory",
    "sec-ch-device-memory",
    "dpr",
    "sec-ch-dpr",
    "viewport-width",
    "sec-ch-viewport-width",
    "sec-ch-viewport-height",
    "rtt",
    "downlink",
    "ect",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-full-version",
    "sec-ch-ua-arch",
    "sec-ch-ua-platform",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-model",
    "sec-ch-ua-bitness",
    "sec-ch-ua-wow64",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-form-factors",
    "sec-ch-prefers-color-scheme",
    "sec-ch-prefers-reduced-motion",
    "sec-ch-prefers-reduced-transparency",
    "save-data",
    "upgrade-insecure-requests",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

const CHROME_H2_CORS_ORDER: &[&str] = &[
    "content-length",
    "device-memory",
    "sec-ch-device-memory",
    "dpr",
    "sec-ch-dpr",
    "viewport-width",
    "sec-ch-viewport-width",
    "sec-ch-viewport-height",
    "rtt",
    "downlink",
    "ect",
    "sec-ch-ua-full-version",
    "sec-ch-ua-arch",
    "sec-ch-ua-platform",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-model",
    "sec-ch-ua-bitness",
    "sec-ch-ua-wow64",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-form-factors",
    "sec-ch-prefers-color-scheme",
    "sec-ch-prefers-reduced-motion",
    "sec-ch-prefers-reduced-transparency",
    "save-data",
    "authorization",
    "user-agent",
    "sec-ch-ua",
    "content-type",
    "sec-ch-ua-mobile",
    "accept",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

const FIREFOX_H2_ORDER: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "content-type",
    "content-length",
    "referer",
    "origin",
    "cookie",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "priority",
    "te",
];

const SAFARI_H2_ORDER: &[&str] = &[
    "sec-fetch-dest",
    "user-agent",
    "accept",
    "content-type",
    "content-length",
    "origin",
    "referer",
    "sec-fetch-site",
    "sec-fetch-mode",
    "accept-language",
    "priority",
    "accept-encoding",
    "cookie",
];

const OKHTTP_H2_ORDER: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "content-length",
    "cookie",
    "user-agent",
    "accept-encoding",
];

const CHROME_H1_NAV_ORDER: &[(&str, &[u8])] = &[
    ("host", b"Host"),
    ("connection", b"Connection"),
    ("cache-control", b"Cache-Control"),
    ("device-memory", b"Device-Memory"),
    ("sec-ch-device-memory", b"sec-ch-device-memory"),
    ("dpr", b"DPR"),
    ("sec-ch-dpr", b"sec-ch-dpr"),
    ("viewport-width", b"Viewport-Width"),
    ("sec-ch-viewport-width", b"sec-ch-viewport-width"),
    ("sec-ch-viewport-height", b"sec-ch-viewport-height"),
    ("rtt", b"RTT"),
    ("downlink", b"Downlink"),
    ("ect", b"ECT"),
    ("sec-ch-ua", b"sec-ch-ua"),
    ("sec-ch-ua-mobile", b"sec-ch-ua-mobile"),
    ("sec-ch-ua-full-version", b"sec-ch-ua-full-version"),
    ("sec-ch-ua-arch", b"sec-ch-ua-arch"),
    ("sec-ch-ua-platform", b"sec-ch-ua-platform"),
    ("sec-ch-ua-platform-version", b"sec-ch-ua-platform-version"),
    ("sec-ch-ua-model", b"sec-ch-ua-model"),
    ("sec-ch-ua-bitness", b"sec-ch-ua-bitness"),
    ("sec-ch-ua-wow64", b"sec-ch-ua-wow64"),
    ("sec-ch-ua-full-version-list", b"sec-ch-ua-full-version-list"),
    ("sec-ch-ua-form-factors", b"sec-ch-ua-form-factors"),
    ("sec-ch-prefers-color-scheme", b"sec-ch-prefers-color-scheme"),
    ("sec-ch-prefers-reduced-motion", b"sec-ch-prefers-reduced-motion"),
    (
        "sec-ch-prefers-reduced-transparency",
        b"sec-ch-prefers-reduced-transparency",
    ),
    ("save-data", b"Save-Data"),
    ("upgrade-insecure-requests", b"Upgrade-Insecure-Requests"),
    ("user-agent", b"User-Agent"),
    ("accept", b"Accept"),
    ("sec-fetch-site", b"Sec-Fetch-Site"),
    ("sec-fetch-mode", b"Sec-Fetch-Mode"),
    ("sec-fetch-user", b"Sec-Fetch-User"),
    ("sec-fetch-dest", b"Sec-Fetch-Dest"),
    ("referer", b"Referer"),
    ("accept-encoding", b"Accept-Encoding"),
    ("accept-language", b"Accept-Language"),
    ("cookie", b"Cookie"),
];

const CHROME_H1_CORS_ORDER: &[(&str, &[u8])] = &[
    ("host", b"Host"),
    ("connection", b"Connection"),
    ("content-length", b"Content-Length"),
    ("device-memory", b"Device-Memory"),
    ("sec-ch-device-memory", b"sec-ch-device-memory"),
    ("dpr", b"DPR"),
    ("sec-ch-dpr", b"sec-ch-dpr"),
    ("viewport-width", b"Viewport-Width"),
    ("sec-ch-viewport-width", b"sec-ch-viewport-width"),
    ("sec-ch-viewport-height", b"sec-ch-viewport-height"),
    ("rtt", b"RTT"),
    ("downlink", b"Downlink"),
    ("ect", b"ECT"),
    ("sec-ch-ua-full-version", b"sec-ch-ua-full-version"),
    ("sec-ch-ua-arch", b"sec-ch-ua-arch"),
    ("sec-ch-ua-platform", b"sec-ch-ua-platform"),
    ("sec-ch-ua-platform-version", b"sec-ch-ua-platform-version"),
    ("sec-ch-ua-model", b"sec-ch-ua-model"),
    ("sec-ch-ua-bitness", b"sec-ch-ua-bitness"),
    ("sec-ch-ua-wow64", b"sec-ch-ua-wow64"),
    ("sec-ch-ua-full-version-list", b"sec-ch-ua-full-version-list"),
    ("sec-ch-ua-form-factors", b"sec-ch-ua-form-factors"),
    ("sec-ch-prefers-color-scheme", b"sec-ch-prefers-color-scheme"),
    ("sec-ch-prefers-reduced-motion", b"sec-ch-prefers-reduced-motion"),
    (
        "sec-ch-prefers-reduced-transparency",
        b"sec-ch-prefers-reduced-transparency",
    ),
    ("save-data", b"Save-Data"),
    ("authorization", b"Authorization"),
    ("user-agent", b"User-Agent"),
    ("sec-ch-ua", b"sec-ch-ua"),
    ("content-type", b"Content-Type"),
    ("sec-ch-ua-mobile", b"sec-ch-ua-mobile"),
    ("accept", b"Accept"),
    ("origin", b"Origin"),
    ("sec-fetch-site", b"Sec-Fetch-Site"),
    ("sec-fetch-mode", b"Sec-Fetch-Mode"),
    ("sec-fetch-dest", b"Sec-Fetch-Dest"),
    ("referer", b"Referer"),
    ("accept-encoding", b"Accept-Encoding"),
    ("accept-language", b"Accept-Language"),
    ("cookie", b"Cookie"),
];

const FIREFOX_H1_ORDER: &[(&str, &[u8])] = &[
    ("host", b"Host"),
    ("user-agent", b"User-Agent"),
    ("accept", b"Accept"),
    ("accept-language", b"Accept-Language"),
    ("accept-encoding", b"Accept-Encoding"),
    ("content-type", b"Content-Type"),
    ("content-length", b"Content-Length"),
    ("referer", b"Referer"),
    ("origin", b"Origin"),
    ("connection", b"Connection"),
    ("cookie", b"Cookie"),
    ("upgrade-insecure-requests", b"Upgrade-Insecure-Requests"),
    ("sec-fetch-dest", b"Sec-Fetch-Dest"),
    ("sec-fetch-mode", b"Sec-Fetch-Mode"),
    ("sec-fetch-site", b"Sec-Fetch-Site"),
    ("sec-fetch-user", b"Sec-Fetch-User"),
    ("priority", b"Priority"),
];

const SAFARI_H1_ORDER: &[(&str, &[u8])] = &[
    ("host", b"Host"),
    ("content-type", b"Content-Type"),
    ("origin", b"Origin"),
    ("cookie", b"Cookie"),
    ("content-length", b"Content-Length"),
    ("connection", b"Connection"),
    ("upgrade-insecure-requests", b"Upgrade-Insecure-Requests"),
    ("accept", b"Accept"),
    ("user-agent", b"User-Agent"),
    ("referer", b"Referer"),
    ("sec-fetch-site", b"Sec-Fetch-Site"),
    ("sec-fetch-dest", b"Sec-Fetch-Dest"),
    ("sec-fetch-mode", b"Sec-Fetch-Mode"),
    ("accept-language", b"Accept-Language"),
    ("accept-encoding", b"Accept-Encoding"),
];

const OKHTTP_H1_ORDER: &[(&str, &[u8])] = &[
    ("accept", b"Accept"),
    ("accept-language", b"Accept-Language"),
    ("content-type", b"Content-Type"),
    ("content-length", b"Content-Length"),
    ("cookie", b"Cookie"),
    ("host", b"Host"),
    ("connection", b"Connection"),
    ("accept-encoding", b"Accept-Encoding"),
    ("user-agent", b"User-Agent"),
];

fn title_case_header_name(name: &str) -> Vec<u8> {
    if name.starts_with("sec-ch-") {
        return name.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(name.len());
    let mut capitalize = true;
    for b in name.bytes() {
        if b == b'-' {
            out.push(b'-');
            capitalize = true;
        } else if capitalize {
            out.push(b.to_ascii_uppercase());
            capitalize = false;
        } else {
            out.push(b);
        }
    }
    out
}

impl StealthHeaderPreserver {
    fn new(family: BrowserFamily, context: RequestContext, cli_headers: &[String]) -> Self {
        let mut custom_casing = Vec::new();
        for h in cli_headers {
            if let Some((k, _)) = h.split_once(':') {
                let raw = k.trim();
                if let Ok(hn) = HeaderName::from_bytes(raw.as_bytes()) {
                    if let Some((_, existing)) = custom_casing.iter_mut().find(|(n, _)| *n == hn) {
                        *existing = Bytes::copy_from_slice(raw.as_bytes());
                    } else {
                        custom_casing.push((hn, Bytes::copy_from_slice(raw.as_bytes())));
                    }
                }
            }
        }
        Self {
            family,
            context,
            custom_casing,
        }
    }

    fn cased_bytes<'a>(&'a self, name: &HeaderName, default_cased: &'a [u8]) -> &'a [u8] {
        self.custom_casing
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b.as_ref())
            .unwrap_or(default_cased)
    }
}

impl OnPreserveHeaderCallback for StealthHeaderPreserver {
    fn call(&self, headers: &mut HeaderMap) {
        if headers.len() <= 1 {
            return;
        }

        // If a previous redirect hop converted POST -> GET and dropped Content-Type/Content-Length,
        // ensure Chrome's navigation vs CORS order matches the current headers in `headers`.
        let is_nav_now = headers
            .get("sec-fetch-mode")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|m| m == "navigate");

        let order: &[&str] = match self.family {
            BrowserFamily::Chromium => {
                if is_nav_now && self.context == RequestContext::Navigate {
                    CHROME_H2_NAV_ORDER
                } else {
                    CHROME_H2_CORS_ORDER
                }
            }
            BrowserFamily::Firefox => FIREFOX_H2_ORDER,
            BrowserFamily::Safari => SAFARI_H2_ORDER,
            BrowserFamily::OkHttp => OKHTTP_H2_ORDER,
        };

        let mut sorted = HeaderMap::with_capacity(headers.keys_len());
        let mut custom_after_accept_inserted = false;

        for &key in order {
            let name = HeaderName::from_static(key);
            for value in headers.get_all(&name) {
                sorted.append(name.clone(), value.clone());
            }
            headers.remove(&name);

            // In Chrome CORS/fetch mode, custom user headers (like X-*) sit right after
            // User-Agent / sec-ch-ua / Content-Type / sec-ch-ua-mobile / Accept, before Sec-Fetch-*.
            if matches!(self.family, BrowserFamily::Chromium)
                && key == "accept"
                && !(is_nav_now && self.context == RequestContext::Navigate)
                && !custom_after_accept_inserted
            {
                custom_after_accept_inserted = true;
                for (custom_name, _) in &self.custom_casing {
                    if !order.contains(&custom_name.as_str()) {
                        for value in headers.get_all(custom_name) {
                            sorted.append(custom_name.clone(), value.clone());
                        }
                        headers.remove(custom_name);
                    }
                }
            }
        }

        let mut prev_name: Option<HeaderName> = None;
        for (name, value) in headers.drain() {
            match (name, &prev_name) {
                (Some(name), _) => {
                    prev_name.replace(name.clone());
                    sorted.insert(name, value);
                }
                (None, Some(prev_name)) => {
                    sorted.append(prev_name, value);
                }
                _ => {}
            }
        }

        std::mem::swap(headers, &mut sorted);
    }

    fn call_visit(
        &self,
        headers: &mut HeaderMap,
        dst: &mut dyn FnMut(&dyn AsRef<[u8]>, &HeaderValue),
    ) {
        // Real Chrome, Safari, and OkHttp never send `priority` or `te: trailers` over HTTP/1.1.
        if !matches!(self.family, BrowserFamily::Firefox) {
            headers.remove("priority");
        }
        headers.remove("te");

        // Real browsers always send `Connection: keep-alive` on HTTP/1.1 unless overridden.
        if !headers.contains_key(http::header::CONNECTION) {
            let conn_val = if matches!(self.family, BrowserFamily::OkHttp) {
                "Keep-Alive"
            } else {
                "keep-alive"
            };
            headers.insert(
                http::header::CONNECTION,
                HeaderValue::from_static(conn_val),
            );
        }

        let is_nav_now = headers
            .get("sec-fetch-mode")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|m| m == "navigate");

        let order: &[(&str, &[u8])] = match self.family {
            BrowserFamily::Chromium => {
                if is_nav_now && self.context == RequestContext::Navigate {
                    CHROME_H1_NAV_ORDER
                } else {
                    CHROME_H1_CORS_ORDER
                }
            }
            BrowserFamily::Firefox => FIREFOX_H1_ORDER,
            BrowserFamily::Safari => SAFARI_H1_ORDER,
            BrowserFamily::OkHttp => OKHTTP_H1_ORDER,
        };

        let mut custom_after_accept_emitted = false;

        for &(key, default_cased) in order {
            let name = HeaderName::from_static(key);
            if name == http::header::COOKIE {
                let mut combined = String::new();
                for value in headers.get_all(&name) {
                    if let Ok(s) = value.to_str() {
                        if !combined.is_empty() {
                            combined.push_str("; ");
                        }
                        combined.push_str(s);
                    }
                }
                headers.remove(&name);
                if !combined.is_empty() {
                    if let Ok(val) = HeaderValue::from_str(&combined) {
                        let cased = self.cased_bytes(&name, default_cased);
                        dst(&cased, &val);
                    }
                }
            } else {
                let cased = self.cased_bytes(&name, default_cased);
                for value in headers.get_all(&name) {
                    dst(&cased, value);
                }
                headers.remove(&name);
            }

            if matches!(self.family, BrowserFamily::Chromium)
                && key == "accept"
                && !(is_nav_now && self.context == RequestContext::Navigate)
                && !custom_after_accept_emitted
            {
                custom_after_accept_emitted = true;
                for (custom_name, custom_bytes) in &self.custom_casing {
                    if !order.iter().any(|(k, _)| *k == custom_name.as_str()) {
                        for value in headers.get_all(custom_name) {
                            dst(&custom_bytes.as_ref(), value);
                        }
                        headers.remove(custom_name);
                    }
                }
            }
        }

        let mut prev_cased: Option<Vec<u8>> = None;
        for (name, value) in headers.drain() {
            match (name, &prev_cased) {
                (Some(name), _) => {
                    let cased = self
                        .custom_casing
                        .iter()
                        .find(|(n, _)| *n == name)
                        .map(|(_, b)| b.to_vec())
                        .unwrap_or_else(|| title_case_header_name(name.as_str()));
                    dst(&cased.as_slice(), &value);
                    prev_cased = Some(cased);
                }
                (None, Some(cased)) => {
                    dst(&cased.as_slice(), &value);
                }
                _ => {}
            }
        }
    }
}

fn format_status_line(version: wreq::Version, status: wreq::StatusCode) -> String {
    let code = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("");
    if reason.is_empty() {
        format!("{version:?} {code}")
    } else {
        format!("{version:?} {code} {reason}")
    }
}

fn format_error_line(msg: &str) -> String {
    format!("wreq: {msg}")
}

fn banner(args: &Args, choice: EmulationChoice, emulation: &wreq::Emulation) {
    let active_desc = match choice {
        EmulationChoice::Fixed(profile, platform) => {
            let name = profile_label(&profile);
            let source = if args.emulation.is_none() && args.platform.is_none() {
                "default"
            } else {
                "-e/-p override"
            };
            format!("{} on {}   [{}]", name, platform_name(platform), source)
        }
        EmulationChoice::WeightedRandom(_) => {
            let ua = emulation
                .headers
                .get(wreq::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("weighted-random");
            format!("weighted-random (StatCounter market share)   [UA: {ua}]")
        }
        EmulationChoice::UniformRandom(_) => {
            let ua = emulation
                .headers
                .get(wreq::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("random");
            format!("random profile   [UA: {ua}]")
        }
    };
    println!(
        "wreq {} — stealth HTTP client (browser & OkHttp TLS, HTTP/2 & HTTP/3 impersonation)",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("  Active fingerprint : {}", active_desc);
    println!("  Default behavior   : Acts identically to real Chrome 157 on this OS.");
    println!("                       Sends full Chrome headers & header order (User-Agent,");
    println!("                       Sec-CH-UA* + Accept-CH/Critical-CH, Sec-Fetch-*, Accept*");
    println!("                       with image/jxl), context-aware navigation vs CORS/fetch");
    println!("                       headers, HTTP/1.1 Title-Case preservation, Chrome TLS");
    println!("                       ClientHello (with Chromium Trust Anchor IDs & session");
    println!("                       ticket resumption), HTTP/2 frames, and HTTP/3 over QUIC");
    println!("                       (--http3). Follows redirects & persists cookies.");
    println!(
        "  Profiles & OS      : {} built-in profiles (chrome_100..157, okhttp_3.9..okhttp_5,",
        Profile::VARIANTS.len()
    );
    println!("                       firefox_109..162, safari_15.3..26.4, safari_ios_*, edge_*,");
    println!("                       opera_*, weighted, random) across windows/macos/linux/android/ios.");
    println!("                       Run `wreq --list-profiles` to inspect all profiles.");
    println!();
    println!("  Usage: wreq [OPTIONS] <URL>      Help: wreq --help");
}

struct SystemDnsFallback;

impl wreq::dns::Resolve for SystemDnsFallback {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        Box::pin(async move {
            use std::net::ToSocketAddrs;
            let addrs: Vec<SocketAddr> = (name.as_str(), 0).to_socket_addrs()?.collect();
            let iter: wreq::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn build_doh_resolver(
    spec: &str,
    strict: bool,
) -> Result<DohResolver, Box<dyn std::error::Error>> {
    let trimmed = spec.trim();
    let lower = trimmed.to_ascii_lowercase();
    let builder = match lower.as_str() {
        "cloudflare" | "cf" | "1.1.1.1" => DohResolver::builder().provider(DohProvider::Cloudflare),
        "google" | "8.8.8.8" => DohResolver::builder().provider(DohProvider::Google),
        "quad9" | "9.9.9.9" => DohResolver::builder().provider(DohProvider::Quad9),
        "alidns" | "ali" => DohResolver::builder().provider(DohProvider::AliDns),
        "dnspod" | "tencent" => DohResolver::builder().provider(DohProvider::DnsPod),
        _ if lower.starts_with("https://") || lower.starts_with("http://") => {
            DohResolver::builder().endpoint(trimmed)
        }
        _ => {
            return Err(format!(
                "invalid --doh '{spec}', expected cloudflare, google, quad9, alidns, dnspod, or an https:// DoH URL"
            )
            .into());
        }
    };
    let builder = if strict {
        builder
    } else {
        builder.fallback(SystemDnsFallback)
    };
    builder
        .build()
        .map_err(|e| format!("failed to build DoH resolver for '{spec}': {e}").into())
}

fn parse_ip_list(ips_str: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let mut addrs = Vec::new();
    for raw in ips_str.split(',') {
        let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if trimmed.is_empty() {
            return None;
        }
        let ip: IpAddr = trimmed.parse().ok()?;
        addrs.push(SocketAddr::new(ip, port));
    }
    if addrs.is_empty() {
        None
    } else {
        Some(addrs)
    }
}

/// Parse `--resolve` specification:
/// - `host:ip1[,ip2...]` (defaults port to 443)
/// - `host:port:ip1[,ip2...]`
fn parse_resolve(spec: &str) -> Option<(String, Vec<SocketAddr>)> {
    let (host, rest) = spec.split_once(':')?;
    if host.is_empty() || rest.is_empty() {
        return None;
    }

    if let Some((port_str, ips_str)) = rest.split_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            if let Some(addrs) = parse_ip_list(ips_str, port) {
                return Some((host.to_string(), addrs));
            }
        }
    }

    let addrs = parse_ip_list(rest, 443)?;
    Some((host.to_string(), addrs))
}

fn parse_tls_version(ver: &str) -> Option<TlsVersion> {
    match ver.trim().trim_start_matches("TLSv").trim_start_matches("tlsv") {
        "1.0" | "1" => Some(TlsVersion::TLS_1_0),
        "1.1" => Some(TlsVersion::TLS_1_1),
        "1.2" => Some(TlsVersion::TLS_1_2),
        "1.3" => Some(TlsVersion::TLS_1_3),
        _ => None,
    }
}

fn resolve_min_tls_version(args: &Args) -> Result<Option<TlsVersion>, String> {
    if let Some(ref s) = args.tls_min {
        let v = parse_tls_version(s).ok_or_else(|| {
            format!("invalid --tls-min '{s}', expected 1.0, 1.1, 1.2, or 1.3")
        })?;
        return Ok(Some(v));
    }
    if args.tlsv1_3 {
        Ok(Some(TlsVersion::TLS_1_3))
    } else if args.tlsv1_2 {
        Ok(Some(TlsVersion::TLS_1_2))
    } else if args.tlsv1_1 {
        Ok(Some(TlsVersion::TLS_1_1))
    } else if args.tlsv1_0 {
        Ok(Some(TlsVersion::TLS_1_0))
    } else {
        Ok(None)
    }
}

fn parse_duration_secs(flag: &str, secs: f64) -> Result<Duration, String> {
    if !secs.is_finite() || secs <= 0.0 {
        return Err(format!("invalid {flag} '{secs}', must be a positive number of seconds"));
    }
    Duration::try_from_secs_f64(secs)
        .map_err(|_| format!("invalid {flag} '{secs}', out of range"))
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("json") => "application/json",
        Some("txt" | "log") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("csv") => "text/csv",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz" | "tgz") => "application/gzip",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("mp4") => "video/mp4",
        Some("mp3") => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

/// Build a `wreq::multipart::Form` from curl-style `-F / --form` specifications:
/// - `name=value[;type=mime]`
/// - `name=@filepath[;type=mime][;filename=custom.ext]`
fn build_multipart_form(specs: &[String]) -> Result<MultipartForm, Box<dyn std::error::Error>> {
    let mut form = MultipartForm::new();
    for spec in specs {
        let Some((name, rest)) = spec.split_once('=') else {
            return Err(format!("invalid --form '{spec}', expected name=value or name=@file").into());
        };
        if name.is_empty() {
            return Err(format!("invalid --form '{spec}', field name cannot be empty").into());
        }

        let mut segments = rest.split(';');
        let primary = segments.next().unwrap_or("");
        let mut explicit_mime: Option<&str> = None;
        let mut explicit_filename: Option<&str> = None;
        for param in segments {
            let param = param.trim();
            if let Some(t) = param.strip_prefix("type=") {
                explicit_mime = Some(t.trim());
            } else if let Some(f) = param.strip_prefix("filename=") {
                explicit_filename = Some(f.trim().trim_matches('"'));
            }
        }

        if let Some(file_path_str) = primary.strip_prefix('@') {
            let path = Path::new(file_path_str);
            let bytes = fs::read(path)
                .map_err(|e| format!("cannot read --form file '{file_path_str}': {e}"))?;
            let filename = explicit_filename
                .map(str::to_string)
                .or_else(|| {
                    path.file_name()
                        .map(|f| f.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "file".to_string());
            let mime = explicit_mime.unwrap_or_else(|| guess_mime(path));
            let part = MultipartPart::bytes(bytes)
                .file_name(filename)
                .mime_str(mime)
                .map_err(|e| fail(&format!("invalid MIME '{mime}' in --form '{spec}'"), &e))?;
            form = form.part(name.to_string(), part);
        } else {
            let mut part = MultipartPart::text(primary.to_string());
            if let Some(mime) = explicit_mime {
                part = part
                    .mime_str(mime)
                    .map_err(|e| fail(&format!("invalid MIME '{mime}' in --form '{spec}'"), &e))?;
            }
            form = form.part(name.to_string(), part);
        }
    }
    Ok(form)
}

/// Add CLI `-c / -b / --cookie` string to `Jar`.
/// Handles both multiple pairs (`"a=1; b=2"`) and full Set-Cookie strings (`"sid=123; Path=/; Secure"`).
fn add_cli_cookie(jar: &Jar, raw: &str, url: &str) {
    let mut parts = raw.split(';').map(str::trim).filter(|s| !s.is_empty());
    let Some(first) = parts.next() else {
        return;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        jar.add(format!("{first}; Path=/"), url);
        return;
    }

    let has_cookie_attr = rest.iter().any(|seg| {
        let key = seg.split_once('=').map(|(k, _)| k.trim()).unwrap_or(*seg);
        matches!(
            key.to_ascii_lowercase().as_str(),
            "path" | "domain" | "max-age" | "expires" | "samesite" | "secure" | "httponly" | "partitioned"
        )
    });

    if has_cookie_attr {
        let has_path = rest.iter().any(|seg| {
            seg.split_once('=')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("path"))
        });
        if has_path {
            jar.add(raw, url);
        } else {
            jar.add(format!("{raw}; Path=/"), url);
        }
    } else {
        for pair in std::iter::once(first).chain(rest) {
            jar.add(format!("{pair}; Path=/"), url);
        }
    }
}

/// Parse `--data-urlencode` items:
/// - `name=value`
/// - `=value` (empty key)
/// - `name@file` (reads file content as value)
/// - `value` (empty key)
fn parse_urlencoded_items(
    specs: &[String],
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut pairs = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some((name, val)) = spec.split_once('=') {
            pairs.push((name.to_string(), val.to_string()));
        } else if let Some((name, file_path)) = spec.split_once('@') {
            let content = fs::read_to_string(file_path)
                .map_err(|e| format!("cannot read --data-urlencode file '{file_path}': {e}"))?;
            pairs.push((name.to_string(), content));
        } else {
            pairs.push((String::new(), spec.clone()));
        }
    }
    Ok(pairs)
}

fn main() -> std::process::ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "{}", format_error_line(&e.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

/// One-line cause chain (Display only, no Debug internals).
fn err_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![e.to_string()];
    let mut src = e.source();
    while let Some(s) = src {
        let p = s.to_string();
        if !parts.contains(&p) {
            parts.push(p);
        }
        src = s.source();
    }
    parts.join(": ")
}

/// Attach a short "what failed" context to an error.
fn fail(what: &str, e: &(dyn std::error::Error + 'static)) -> Box<dyn std::error::Error> {
    format!("{what}: {}", err_chain(e)).into()
}

#[derive(Clone)]
struct TokioH3Executor;

impl<F> netty::rt::Executor<F> for TokioH3Executor
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        tokio::spawn(future);
    }
}

struct QuicDatagramSender(quic::Connection);
struct QuicDatagramReceiver(
    std::pin::Pin<
        Box<dyn futures_util::Stream<Item = Result<Bytes, quic::ConnectionError>> + Send>,
    >,
);

struct QuicCompatWithDatagrams {
    compat: netty::rt::quic::Compat<http3_quic::Connection>,
    raw: quic::Connection,
    datagrams_taken: bool,
}

impl QuicCompatWithDatagrams {
    fn new(raw: quic::Connection) -> Self {
        Self {
            compat: netty::rt::quic::Compat::new(http3_quic::Connection::new(raw.clone())),
            raw,
            datagrams_taken: false,
        }
    }
}

impl<B: bytes::Buf> netty::rt::quic::OpenStreams<B> for QuicCompatWithDatagrams {
    type SendStream =
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::OpenStreams<B>>::SendStream;
    type BidiStream =
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::OpenStreams<B>>::BidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, netty::rt::quic::StreamError>> {
        self.compat.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::SendStream, netty::rt::quic::StreamError>> {
        self.compat.poll_open_send(cx)
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::OpenStreams<B>>::close(
            &mut self.compat,
            code,
            reason,
        );
    }
}

impl<B: bytes::Buf> netty::rt::quic::Connection<B> for QuicCompatWithDatagrams {
    type RecvStream =
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::Connection<B>>::RecvStream;
    type OpenStreams =
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::Connection<B>>::OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Option<Self::RecvStream>, netty::rt::quic::ConnectionError>> {
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::Connection<B>>::poll_accept_recv(
            &mut self.compat,
            cx,
        )
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Option<Self::BidiStream>, netty::rt::quic::ConnectionError>> {
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::Connection<B>>::poll_accept_bidi(
            &mut self.compat,
            cx,
        )
    }

    fn opener(&self) -> Self::OpenStreams {
        <netty::rt::quic::Compat<http3_quic::Connection> as netty::rt::quic::Connection<B>>::opener(
            &self.compat,
        )
    }
}

fn map_quic_conn_err(error: quic::ConnectionError) -> netty::rt::quic::ConnectionError {
    match error {
        quic::ConnectionError::ApplicationClosed(close) => {
            netty::rt::quic::ConnectionError::ApplicationClose {
                error_code: close.error_code.into_inner(),
            }
        }
        quic::ConnectionError::TimedOut => netty::rt::quic::ConnectionError::Timeout,
        other => netty::rt::quic::ConnectionError::Undefined(Arc::new(other)),
    }
}

impl netty::rt::quic::SendDatagram for QuicDatagramSender {
    fn max_datagram_size(&self) -> Option<usize> {
        self.0.max_datagram_size()
    }

    fn poll_send(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        data: &Bytes,
    ) -> std::task::Poll<Result<(), netty::rt::quic::DatagramError>> {
        std::task::Poll::Ready(self.0.send_datagram(data.clone()).map_err(|err| match err {
            quic::SendDatagramError::UnsupportedByPeer | quic::SendDatagramError::Disabled => {
                netty::rt::quic::DatagramError::Unavailable
            }
            quic::SendDatagramError::TooLarge => netty::rt::quic::DatagramError::TooLarge,
            quic::SendDatagramError::ConnectionLost(e) => {
                netty::rt::quic::DatagramError::Connection(map_quic_conn_err(e))
            }
        }))
    }
}

impl netty::rt::quic::RecvDatagram for QuicDatagramReceiver {
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Option<Bytes>, netty::rt::quic::ConnectionError>> {
        match self.0.as_mut().poll_next(cx) {
            std::task::Poll::Ready(res) => {
                std::task::Poll::Ready(res.transpose().map_err(map_quic_conn_err))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl netty::rt::quic::DatagramConnection for QuicCompatWithDatagrams {
    type Sender = QuicDatagramSender;
    type Receiver = QuicDatagramReceiver;

    fn take_datagrams(&mut self) -> Option<(Self::Sender, Self::Receiver)> {
        if self.datagrams_taken {
            return None;
        }
        self.datagrams_taken = true;
        let conn = self.raw.clone();
        let stream = Box::pin(futures_util::stream::unfold(conn, |c| async move {
            let item = c.read_datagram().await;
            Some((item, c))
        }));
        Some((QuicDatagramSender(self.raw.clone()), QuicDatagramReceiver(stream)))
    }
}

struct QuicBrotliCompressor;

impl btls::ssl::CertificateCompressor for QuicBrotliCompressor {
    const ALGORITHM: btls::ssl::CertificateCompressionAlgorithm =
        btls::ssl::CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        let mut writer = brotli::CompressorWriter::new(output, input.len(), 11, 32);
        writer.write_all(input)?;
        writer.flush()
    }

    fn decompress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        let mut reader = brotli::Decompressor::new(input, 4096);
        std::io::copy(&mut reader, output)?;
        Ok(())
    }
}

fn decompress_http3_body(
    bytes: Bytes,
    headers: &HeaderMap,
    args: &Args,
) -> Result<Bytes, Box<dyn std::error::Error>> {
    if args.raw {
        return Ok(bytes);
    }
    let Some(enc) = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(bytes);
    };
    let enc = enc.trim().to_ascii_lowercase();
    use std::io::Read;
    match enc.as_str() {
        "gzip" | "x-gzip" if !args.no_gzip => {
            let mut dec = flate2::read::GzDecoder::new(bytes.as_ref());
            let mut out = Vec::new();
            dec.read_to_end(&mut out)?;
            Ok(Bytes::from(out))
        }
        "deflate" if !args.no_deflate => {
            let mut dec = flate2::read::ZlibDecoder::new(bytes.as_ref());
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_err() {
                out.clear();
                let mut raw_dec = flate2::read::DeflateDecoder::new(bytes.as_ref());
                raw_dec.read_to_end(&mut out)?;
            }
            Ok(Bytes::from(out))
        }
        "br" if !args.no_brotli => {
            let mut dec = brotli::Decompressor::new(bytes.as_ref(), 4096);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)?;
            Ok(Bytes::from(out))
        }
        "zstd" if !args.no_zstd => {
            let mut dec = zstd::stream::read::Decoder::new(bytes.as_ref())?;
            let mut out = Vec::new();
            dec.read_to_end(&mut out)?;
            Ok(Bytes::from(out))
        }
        _ => Ok(bytes),
    }
}

fn canonical_udp_addr(addr: SocketAddr) -> Option<SocketAddr> {
    let ip = addr.ip().to_canonical();
    (!ip.is_unspecified() && addr.port() != 0).then(|| SocketAddr::new(ip, addr.port()))
}

async fn resolve_http3_target_addrs(
    host: &str,
    port: u16,
    resolve_map: &[(String, Vec<SocketAddr>)],
    doh: Option<&DohResolver>,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error>> {
    if let Some((_, pinned)) = resolve_map
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(host))
    {
        let addrs: Vec<SocketAddr> = pinned
            .iter()
            .filter_map(|sa| canonical_udp_addr(SocketAddr::new(sa.ip(), port)))
            .collect();
        if !addrs.is_empty() {
            return Ok(addrs);
        }
    }

    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if let Some(addr) = canonical_udp_addr(SocketAddr::new(ip, port)) {
            return Ok(vec![addr]);
        }
        return Err(format!("invalid or unspecified target address '{host}:{port}'").into());
    }

    if let Some(resolver) = doh {
        use wreq::dns::Resolve;
        let name = wreq::dns::Name::from(trimmed);
        let resolved = resolver
            .resolve(name)
            .await
            .map_err(|e| format!("DoH lookup failed for '{host}': {e}"))?;
        let addrs: Vec<SocketAddr> = resolved
            .filter_map(|sa| canonical_udp_addr(SocketAddr::new(sa.ip(), port)))
            .collect();
        if !addrs.is_empty() {
            return Ok(addrs);
        }
    }

    let addrs: Vec<SocketAddr> = (trimmed, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{host}:{port}': {e}"))?
        .filter_map(canonical_udp_addr)
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for '{host}:{port}'").into());
    }
    Ok(addrs)
}

#[allow(clippy::too_many_arguments)]
async fn execute_http3_request(
    args: &Args,
    initial_url: &str,
    method_str: &str,
    emulation: &wreq::Emulation,
    family: BrowserFamily,
    initial_context: RequestContext,
    preserver: StealthHeaderPreserver,
    jar: Option<&Arc<Jar>>,
    resolve_map: &[(String, Vec<SocketAddr>)],
    doh_resolver: Option<&DohResolver>,
) -> Result<(wreq::Version, wreq::StatusCode, HeaderMap, Bytes), Box<dyn std::error::Error>> {
    use netty::http3::{
        Http3Options, PseudoId as H3PseudoId, PseudoOrder as H3PseudoOrder,
        SettingId as H3SettingId, SettingsOrder as H3SettingsOrder,
    };
    use quic::{
        ClientConfig as QuicClientConfigOuter, Endpoint as QuicEndpoint,
        EndpointConfig as QuicEndpointConfig, IdleTimeout as QuicIdleTimeout,
        TransportConfig as QuicTransportConfig, VarInt as QuicVarInt,
    };
    use quic_proto::{
        RandomConnectionIdGenerator, TransportParameterConfig, TransportParameterId,
        TransportParameterKind, VersionEntry, VersionInformation,
    };

    if args.proxy.is_some() {
        return Err(
            "--http3 does not support --proxy yet (use direct connection or omit --http3)".into(),
        );
    }

    // Build initial body and Content-Type
    let mut current_body_bytes = Bytes::new();
    let mut current_content_type: Option<HeaderValue> = None;

    if !args.form.is_empty() {
        let multipart = build_multipart_form(&args.form)?;
        let ct = format!("multipart/form-data; boundary={}", multipart.boundary());
        current_content_type = Some(HeaderValue::from_str(&ct)?);
        let req_tmp = Client::new()
            .post("https://example.com/")
            .multipart(multipart)
            .build()?;
        let (_, body) = http::Request::<wreq::Body>::from(req_tmp).into_parts();
        current_body_bytes = body.collect().await?.to_bytes();
    } else if let Some(ref json_spec) = args.json {
        let raw_json = if let Some(file_path) = json_spec.strip_prefix('@') {
            fs::read_to_string(file_path)
                .map_err(|e| format!("cannot read --json file '{file_path}': {e}"))?
        } else {
            json_spec.clone()
        };
        current_content_type = Some(HeaderValue::from_static("application/json"));
        current_body_bytes = Bytes::from(raw_json);
    } else if !args.data_urlencode.is_empty() {
        let pairs = parse_urlencoded_items(&args.data_urlencode)?;
        let req_tmp = Client::new()
            .post("https://example.com/")
            .form(&pairs)
            .build()?;
        current_content_type = Some(HeaderValue::from_static(
            "application/x-www-form-urlencoded",
        ));
        let (_, body) = http::Request::<wreq::Body>::from(req_tmp).into_parts();
        current_body_bytes = body.collect().await?.to_bytes();
    } else if let Some(ref body) = args.data {
        current_body_bytes = Bytes::from(body.clone());
    }

    // Build BoringSSL SslContextBuilder matching Chrome 157 QUIC TLS 1.3 ClientHello
    let mut ssl_builder = btls::ssl::SslContextBuilder::new(btls::ssl::SslMethod::tls())
        .map_err(|e| fail("QUIC TLS init failed", &e))?;

    ssl_builder
        .set_min_proto_version(Some(btls::ssl::SslVersion::TLS1_3))
        .map_err(|e| fail("QUIC TLS min version failed", &e))?;
    ssl_builder
        .set_max_proto_version(Some(btls::ssl::SslVersion::TLS1_3))
        .map_err(|e| fail("QUIC TLS max version failed", &e))?;

    // Chrome QUIC ClientHello: TLS GREASE disabled (GREASE lives in QUIC TPs & H3 SETTINGS),
    // TLS extensions permuted, AES-128-GCM first, X25519MLKEM768 + X25519 key shares, Brotli cert compression.
    ssl_builder.set_grease_enabled(false);
    ssl_builder.set_permute_extensions(true);
    ssl_builder
        .set_tls13_ciphers(&[
            btls::ssl::Tls13Cipher::AES_128_GCM_SHA256,
            btls::ssl::Tls13Cipher::AES_256_GCM_SHA384,
            btls::ssl::Tls13Cipher::CHACHA20_POLY1305_SHA256,
        ])
        .map_err(|e| fail("QUIC TLS 1.3 ciphers failed", &e))?;
    ssl_builder.set_ech_grease_callback(|_, info| {
        info.boringssl_parameters(btls::ssl::EchGreaseAead::AES_128_GCM)
    });
    ssl_builder
        .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
        .map_err(|e| fail("QUIC curves_list failed", &e))?;
    ssl_builder
        .set_sigalgs_list(concat!(
            "ecdsa_secp256r1_sha256:",
            "rsa_pss_rsae_sha256:",
            "rsa_pkcs1_sha256:",
            "ecdsa_secp384r1_sha384:",
            "rsa_pss_rsae_sha384:",
            "rsa_pkcs1_sha384:",
            "rsa_pss_rsae_sha512:",
            "rsa_pkcs1_sha512:",
            "rsa_pkcs1_sha1"
        ))
        .map_err(|e| fail("QUIC sigalgs_list failed", &e))?;
    ssl_builder
        .add_certificate_compression_algorithm(QuicBrotliCompressor)
        .map_err(|e| fail("QUIC cert compression failed", &e))?;
    ssl_builder
        .set_alpn_protos(b"\x02h3")
        .map_err(|e| fail("QUIC ALPN failed", &e))?;

    if let Some(ref cert_path) = args.cert {
        let cert_bytes = fs::read(cert_path)
            .map_err(|e| format!("cannot read --cert '{cert_path}': {e}"))?;
        if let Some(ref key_path) = args.key {
            let key_bytes = fs::read(key_path)
                .map_err(|e| format!("cannot read --key '{key_path}': {e}"))?;
            let certs = btls::x509::X509::stack_from_pem(&cert_bytes)
                .map_err(|e| fail("invalid PEM --cert", &e))?;
            let pkey = btls::pkey::PKey::private_key_from_pem(&key_bytes)
                .map_err(|e| fail("invalid PEM --key", &e))?;
            if let Some((leaf, chain)) = certs.split_first() {
                ssl_builder.set_certificate(leaf)?;
                ssl_builder.set_private_key(&pkey)?;
                for extra in chain {
                    ssl_builder.add_extra_chain_cert(extra.clone())?;
                }
            }
        } else {
            let pass = args.cert_pass.as_deref().unwrap_or("");
            let pkcs12 = btls::pkcs12::Pkcs12::from_der(&cert_bytes)
                .map_err(|e| fail("invalid PKCS#12 --cert", &e))?;
            let parsed = pkcs12
                .parse(pass)
                .map_err(|e| fail("PKCS#12 decrypt failed", &e))?;
            ssl_builder.set_certificate(&parsed.cert)?;
            ssl_builder.set_private_key(&parsed.pkey)?;
            if let Some(chain) = parsed.chain {
                for extra in chain.into_iter().rev() {
                    ssl_builder.add_extra_chain_cert(extra)?;
                }
            }
        }
    }

    // Certificate verification setup
    if args.insecure {
        ssl_builder.set_custom_verify_callback(btls::ssl::SslVerifyMode::NONE, |_| Ok(()));
    } else {
        let mut x509_store = btls::x509::store::X509StoreBuilder::new()
            .map_err(|e| fail("X509StoreBuilder failed", &e))?;
        if let Some(ref ca_path) = args.cacert {
            let pem = fs::read(ca_path)
                .map_err(|e| format!("cannot read --cacert '{ca_path}': {e}"))?;
            for cert in btls::x509::X509::stack_from_pem(&pem)
                .map_err(|e| fail("invalid --cacert PEM", &e))?
            {
                let _ = x509_store.add_cert(cert);
            }
        } else {
            for der in chromium_roots::TLS_SERVER_ROOT_CERTS {
                if let Ok(cert) = btls::x509::X509::from_der(der) {
                    let _ = x509_store.add_cert(cert);
                }
            }
        }
        if let Some(ref vhost) = args.verify_host {
            let param = x509_store.verify_param_mut();
            param.set_hostflags(btls::x509::verify::X509CheckFlags::NEVER_CHECK_SUBJECT);
            if let Ok(ip) = vhost.parse::<IpAddr>() {
                param
                    .set_ip(ip)
                    .map_err(|e| fail("invalid --verify-host IP", &e))?;
            } else {
                param
                    .set_host(vhost)
                    .map_err(|e| fail("invalid --verify-host domain", &e))?;
            }
        }
        ssl_builder.set_verify_cert_store(x509_store.build())?;
        ssl_builder.set_verify(btls::ssl::SslVerifyMode::PEER);
    }

    if let Some(ref keylog_path) = args.keylog {
        let path = keylog_path.clone();
        ssl_builder.set_keylog_callback(move |_, line| {
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(f, "{line}");
            }
        });
    } else if let Some(env_path) = std::env::var_os("SSLKEYLOGFILE").filter(|v| !v.is_empty()) {
        ssl_builder.set_keylog_callback(move |_, line| {
            if let Ok(mut f) = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&env_path)
            {
                let _ = writeln!(f, "{line}");
            }
        });
    }

    let insecure = args.insecure;
    let verify_hostname = !args.insecure && !args.no_verify_hostname && args.verify_host.is_none();
    let use_sni = !args.no_sni;

    let mut quic_tls = quic::crypto::btls::QuicClientConfig::try_from(ssl_builder)
        .map_err(|e| fail("QuicClientConfig build failed", &e))?;
    quic_tls.set_server_name_indication(use_sni);
    quic_tls.set_verify_hostname(verify_hostname);
    quic_tls.set_ssl_callback(move |ssl, _server_name| {
        if insecure {
            ssl.set_verify(btls::ssl::SslVerifyMode::NONE);
        }
        ssl.set_enable_ech_grease(true);
        ssl.set_client_key_shares(&[
            btls::ssl::KeyShare::X25519_MLKEM768,
            btls::ssl::KeyShare::X25519,
        ])?;
        ssl.add_application_settings(b"h3", None)?;
        ssl.set_alps_use_new_codepoint(true);
        Ok(())
    });

    // Chrome QUIC transport parameters (matching quic.browserleaks.com Chrome fingerprint)
    let tp_config = TransportParameterConfig::new(
        vec![
            TransportParameterKind::Known(TransportParameterId::MaxIdleTimeout),
            TransportParameterKind::Known(TransportParameterId::MaxUdpPayloadSize),
            TransportParameterKind::Known(TransportParameterId::InitialMaxData),
            TransportParameterKind::Known(TransportParameterId::InitialMaxStreamDataBidiLocal),
            TransportParameterKind::Known(TransportParameterId::InitialMaxStreamDataBidiRemote),
            TransportParameterKind::Known(TransportParameterId::InitialMaxStreamDataUni),
            TransportParameterKind::Known(TransportParameterId::InitialMaxStreamsBidi),
            TransportParameterKind::Known(TransportParameterId::InitialMaxStreamsUni),
            TransportParameterKind::Known(TransportParameterId::InitialSourceConnectionId),
            TransportParameterKind::VersionInformation(VersionInformation {
                chosen_version: 1,
                available: vec![VersionEntry::Grease, VersionEntry::Real(1)],
            }),
            TransportParameterKind::Known(TransportParameterId::MaxDatagramFrameSize),
            // Chrome-specific google_connection_options (0x3128 = 12584) -> "ORIG"
            TransportParameterKind::Custom {
                id: 12584,
                value: vec![0x4f, 0x52, 0x49, 0x47],
            },
            TransportParameterKind::Grease,
        ],
        true, // Fisher-Yates per-connection shuffle like Chrome
    );

    let mut transport = QuicTransportConfig::default();
    transport.max_idle_timeout(Some(QuicIdleTimeout::from(QuicVarInt::from_u32(30_000))));
    transport.receive_window(QuicVarInt::from_u32(15_728_640));
    transport.stream_receive_window(QuicVarInt::from_u32(6_291_456));
    transport.max_concurrent_bidi_streams(QuicVarInt::from_u32(100));
    transport.max_concurrent_uni_streams(QuicVarInt::from_u32(103));
    transport.datagram_receive_buffer_size(Some(65_536));
    transport.initial_mtu(1250);
    transport.min_mtu(1250);
    transport.transport_parameter_config(tp_config);

    let mut client_cfg = QuicClientConfigOuter::new(Arc::new(quic_tls));
    client_cfg.transport_config(Arc::new(transport));
    // Chrome uses 8-byte initial destination CIDs
    client_cfg.initial_dst_cid_provider(Arc::new(|| {
        use quic::ConnectionIdGenerator;
        RandomConnectionIdGenerator::new(8).generate_cid()
    }));

    // Chrome HTTP/3 options:
    // SETTINGS: 1:65536;6:262144;7:100;51:1;GREASE | GREASE | PRIORITY_UPDATE (984832) | m,a,s,p
    let h3_options = Http3Options::builder()
        .qpack_max_table_capacity(Some(65_536))
        .max_field_section_size(262_144)
        .qpack_blocked_streams(Some(100))
        .send_grease(true)
        .send_priority_update(true)
        .settings_order(
            H3SettingsOrder::builder()
                .extend([
                    H3SettingId::QPACK_MAX_TABLE_CAPACITY,
                    H3SettingId::MAX_HEADER_LIST_SIZE,
                    H3SettingId::QPACK_MAX_BLOCKED_STREAMS,
                    H3SettingId::H3_DATAGRAM,
                ])
                .build(),
        )
        .headers_pseudo_order(
            H3PseudoOrder::builder()
                .extend([
                    H3PseudoId::Method,
                    H3PseudoId::Authority,
                    H3PseudoId::Scheme,
                    H3PseudoId::Path,
                ])
                .build(),
        )
        .build();

    let max_redirs = if args.nofollow && !args.location {
        0
    } else {
        args.max_redirs.unwrap_or(10)
    };
    let connect_timeout = match args.connect_timeout {
        Some(s) => Some(parse_duration_secs("--connect-timeout", s)?),
        None => Some(Duration::from_secs(15)),
    };
    let total_timeout = match args.max_time {
        Some(s) => Some(parse_duration_secs("--max-time", s)?),
        None => None,
    };

    let mut current_uri: http::Uri = initial_url
        .parse()
        .map_err(|e| format!("invalid URL '{initial_url}': {e}"))?;
    let mut current_method: http::Method = method_str
        .to_uppercase()
        .parse()
        .unwrap_or(http::Method::GET);
    let mut current_context = initial_context;
    let mut current_referer: Option<String> = args.referer.clone();

    let run_h3 = async {
        for hop in 0..=max_redirs {
            if current_uri.scheme_str() != Some("https") {
                return Err::<_, Box<dyn std::error::Error>>(
                    format!("HTTP/3 requires an https:// URL, got '{current_uri}'").into(),
                );
            }
            let host = current_uri
                .host()
                .ok_or_else(|| format!("URL '{current_uri}' has no host"))?
                .to_string();
            let port = current_uri.port_u16().unwrap_or(443);

            let target_addrs =
                resolve_http3_target_addrs(&host, port, resolve_map, doh_resolver).await?;
            let remote_addr = target_addrs[0];

            let bind_addr: SocketAddr = match (args.local_address, remote_addr) {
                (Some(ip), _) => SocketAddr::new(ip, 0),
                (None, SocketAddr::V4(_)) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                (None, SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let udp_socket = UdpSocket::bind(bind_addr)
                .map_err(|e| format!("failed to bind UDP socket on {bind_addr}: {e}"))?;

            // Chrome uses 0-length source Connection IDs
            let mut ep_config = QuicEndpointConfig::default();
            ep_config.cid_generator(Arc::new(|| {
                Box::new(RandomConnectionIdGenerator::new(0)) as Box<dyn quic::ConnectionIdGenerator>
            }));

            let endpoint = QuicEndpoint::new(
                ep_config,
                None,
                udp_socket,
                Arc::new(quic::TokioRuntime),
            )
            .map_err(|e| fail("QUIC endpoint init failed", &e))?;

            let sni_host = host.trim_start_matches('[').trim_end_matches(']');
            let connecting = endpoint
                .connect_with(client_cfg.clone(), remote_addr, sni_host)
                .map_err(|e| fail("QUIC connect init failed", &e))?;

            let handshake_fut = async {
                let quic_conn = connecting
                    .await
                    .map_err(|e| fail("QUIC handshake failed", &e))?;
                let transport = QuicCompatWithDatagrams::new(quic_conn);
                let (mut sender, h3_conn) = netty::conn::http3::Builder::new(TokioH3Executor)
                    .options(h3_options.clone())
                    .handshake_with_datagrams::<_, Full<Bytes>>(transport)
                    .await
                    .map_err(|e| fail("HTTP/3 handshake failed", &e))?;
                tokio::spawn(async move {
                    let _ep = endpoint;
                    let _ = h3_conn.await;
                });
                sender
                    .ready()
                    .await
                    .map_err(|e| fail("HTTP/3 connection not ready", &e))?;
                Ok::<_, Box<dyn std::error::Error>>(sender)
            };

            let mut sender = if let Some(ct) = connect_timeout {
                tokio::time::timeout(ct, handshake_fut)
                    .await
                    .map_err(|_| -> Box<dyn std::error::Error> {
                        "HTTP/3 connect timed out".into()
                    })??
            } else {
                handshake_fut.await?
            };

            // Build request headers from profile + context + user overrides
            let mut headers = emulation.headers.clone();
            let cli_origin = args.headers.iter().find_map(|h| {
                h.split_once(':').and_then(|(k, v)| {
                    if k.trim().eq_ignore_ascii_case("origin") {
                        Some(v.trim())
                    } else {
                        None
                    }
                })
            });
            let origin_or_referer = cli_origin.or(current_referer.as_deref());
            let current_url_str = current_uri.to_string();
            apply_context_to_default_headers(
                &mut headers,
                family,
                current_context,
                &current_url_str,
                origin_or_referer,
            );

            if let Some(ref ua) = args.user_agent {
                headers.insert(http::header::USER_AGENT, HeaderValue::from_str(ua)?);
            }
            if args.raw {
                headers.remove(http::header::ACCEPT_ENCODING);
            }
            if let Some(ref referer) = current_referer {
                headers.insert(http::header::REFERER, HeaderValue::from_str(referer)?);
            }
            if let Some(ref ct) = current_content_type {
                headers.insert(http::header::CONTENT_TYPE, ct.clone());
            }
            if !current_body_bytes.is_empty()
                || matches!(
                    current_method,
                    http::Method::POST | http::Method::PUT | http::Method::PATCH
                )
            {
                headers.insert(
                    http::header::CONTENT_LENGTH,
                    HeaderValue::from(current_body_bytes.len()),
                );
            }

            if hop == 0 {
                for h in &args.headers {
                    if let Some((k, v)) = h.split_once(':') {
                        let hn = HeaderName::from_bytes(k.trim().as_bytes())?;
                        let hv = HeaderValue::from_str(v.trim())?;
                        headers.insert(hn, hv);
                    }
                }
            } else {
                for h in &args.headers {
                    if let Some((k, v)) = h.split_once(':') {
                        let hn = HeaderName::from_bytes(k.trim().as_bytes())?;
                        if matches!(
                            hn,
                            http::header::AUTHORIZATION
                                | http::header::COOKIE
                                | http::header::PROXY_AUTHORIZATION
                                | http::header::CONTENT_TYPE
                                | http::header::CONTENT_LENGTH
                        ) {
                            continue;
                        }
                        let hv = HeaderValue::from_str(v.trim())?;
                        headers.insert(hn, hv);
                    }
                }
            }

            if !headers.contains_key(http::header::COOKIE) {
                if let Some(jar) = jar {
                    match jar.cookies(&current_uri, http::Version::HTTP_3) {
                        Cookies::Compressed(v) => {
                            headers.insert(http::header::COOKIE, v);
                        }
                        Cookies::Uncompressed(vs) => {
                            for v in vs {
                                headers.append(http::header::COOKIE, v);
                            }
                        }
                        Cookies::Empty => {}
                        _ => {}
                    }
                }
                if !headers.contains_key(http::header::COOKIE) && !args.cookies.is_empty() {
                    headers.insert(
                        http::header::COOKIE,
                        HeaderValue::from_str(&args.cookies.join("; "))?,
                    );
                }
            }

            let mut http_req = http::Request::builder()
                .method(current_method.clone())
                .uri(current_uri.clone())
                .version(http::Version::HTTP_3)
                .body(Full::new(current_body_bytes.clone()))?;
            *http_req.headers_mut() = headers;
            netty::ext::on_preserve_header(&mut http_req, preserver.clone());

            let resp = sender
                .try_send_request(http_req)
                .await
                .map_err(|e| fail("HTTP/3 request failed", &e.into_error()))?;

            if let Some(jar) = jar {
                let mut iter = resp.headers().get_all(http::header::SET_COOKIE).iter();
                jar.set_cookies(&mut iter, &current_uri);
            }

            let status = resp.status();
            let resp_headers = resp.headers().clone();

            let is_redirect = matches!(
                status,
                http::StatusCode::MOVED_PERMANENTLY
                    | http::StatusCode::FOUND
                    | http::StatusCode::SEE_OTHER
                    | http::StatusCode::TEMPORARY_REDIRECT
                    | http::StatusCode::PERMANENT_REDIRECT
            );

            if is_redirect && hop < max_redirs {
                if let Some(loc) = resp_headers
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                {
                    let base_str = current_uri.to_string();
                    let next_uri: http::Uri = if loc.starts_with("https://")
                        || loc.starts_with("http://")
                    {
                        loc.parse()?
                    } else if loc.starts_with('/') {
                        let scheme = current_uri.scheme_str().unwrap_or("https");
                        let authority = current_uri
                            .authority()
                            .map(|a| a.as_str())
                            .unwrap_or(&host);
                        format!("{scheme}://{authority}{loc}").parse()?
                    } else {
                        let base_dir = base_str.rsplit_once('/').map(|(d, _)| d).unwrap_or(&base_str);
                        format!("{base_dir}/{loc}").parse()?
                    };

                    if matches!(
                        status,
                        http::StatusCode::MOVED_PERMANENTLY
                            | http::StatusCode::FOUND
                            | http::StatusCode::SEE_OTHER
                    ) && current_method != http::Method::HEAD
                    {
                        current_method = http::Method::GET;
                        current_body_bytes = Bytes::new();
                        current_content_type = None;
                        if args.mode.is_none() {
                            current_context = RequestContext::Navigate;
                        }
                    }

                    if !args.no_referer {
                        current_referer = Some(base_str);
                    }
                    current_uri = next_uri;
                    continue;
                }
            }

            let raw_bytes = if args.head_only {
                Bytes::new()
            } else {
                resp.into_body()
                    .collect()
                    .await
                    .map_err(|e| fail("HTTP/3 read body failed", &e))?
                    .to_bytes()
            };
            let decoded = decompress_http3_body(raw_bytes, &resp_headers, args)?;
            return Ok((http::Version::HTTP_3, status, resp_headers, decoded));
        }

        Err("too many redirects".into())
    };

    if let Some(tt) = total_timeout {
        tokio::time::timeout(tt, run_h3)
            .await
            .map_err(|_| -> Box<dyn std::error::Error> { "request timed out".into() })?
    } else {
        run_h3.await
    }
}

#[derive(Clone)]
struct PreserveHeaderLayer {
    preserver: StealthHeaderPreserver,
}

#[derive(Clone)]
struct PreserveHeaderService<S> {
    inner: S,
    preserver: StealthHeaderPreserver,
}

impl<S> tower::Layer<S> for PreserveHeaderLayer {
    type Service = PreserveHeaderService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PreserveHeaderService {
            inner,
            preserver: self.preserver.clone(),
        }
    }
}

impl<S, ReqBody> tower::Service<http::Request<ReqBody>> for PreserveHeaderService<S>
where
    S: tower::Service<http::Request<ReqBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<ReqBody>) -> Self::Future {
        netty::ext::on_preserve_header(&mut req, self.preserver.clone());
        self.inner.call(req)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    if args.list_profiles {
        print_profiles_list();
        return Ok(());
    }

    let (emulation_choice, emulation_cfg) =
        resolve_emulation_spec(args.emulation.as_deref(), args.platform.as_deref())?;
    let client_hints_cfg = if !args.no_client_hints {
        Hints::from_emulation(&emulation_cfg)
    } else {
        None
    };
    let mut emulation = emulation_cfg.into_emulation();

    let Some(mut url) = args.url.clone() else {
        banner(&args, emulation_choice, &emulation);
        return Ok(());
    };

    // Default the scheme: https normally, http with -k (unless --https-only or --http3).
    if !url.contains("://") {
        url = if args.insecure && !args.https_only && !args.http3_only {
            format!("http://{url}")
        } else {
            format!("https://{url}")
        };
    }

    let version_flags =
        usize::from(args.http1_only) + usize::from(args.http2_only) + usize::from(args.http3_only);
    if version_flags > 1 {
        return Err("cannot combine --http1.1, --http2, and --http3".into());
    }

    let has_body_payload = args.data.is_some()
        || args.json.is_some()
        || !args.form.is_empty()
        || !args.data_urlencode.is_empty();
    let method = args
        .method
        .as_deref()
        .unwrap_or(if has_body_payload { "POST" } else { "GET" })
        .to_string();

    let family = detect_browser_family(&emulation);
    let context = resolve_request_context(&args, &method, has_body_payload)?;
    let cli_origin = args.headers.iter().find_map(|h| {
        h.split_once(':').and_then(|(k, v)| {
            if k.trim().eq_ignore_ascii_case("origin") {
                Some(v.trim())
            } else {
                None
            }
        })
    });
    let origin_or_referer = cli_origin.or(args.referer.as_deref());
    apply_context_to_default_headers(
        &mut emulation.headers,
        family,
        context,
        &url,
        origin_or_referer,
    );

    // Adjust HTTP/2 initial HEADERS priority weight to match Chrome's Priority header (u=0 -> 255, u=1 -> 220).
    if family == BrowserFamily::Chromium && context == RequestContext::Cors {
        if let Some(ref mut h2_opts) = emulation.http2_options {
            h2_opts.headers_priority = Some(wreq::http2::HeadersPriority::new(
                wreq::http2::HeadersDependency::Root,
                220,
                true,
            ));
        }
    }

    let preserver = StealthHeaderPreserver::new(family, context, &args.headers);

    let min_tls = resolve_min_tls_version(&args)?;
    let max_tls = match &args.tls_max {
        Some(s) => Some(parse_tls_version(s).ok_or_else(|| {
            format!("invalid --tls-max '{s}', expected 1.0, 1.1, 1.2, or 1.3")
        })?),
        None => None,
    };

    // Emulation's TlsOptions min/max takes priority over ClientBuilder::tls_min/max_version,
    // so update both when the user explicitly requests a TLS version boundary or server padding.
    // Also strip ALPS ("h2") when --http1.1 is passed so the ClientHello does not advertise ALPS for h2
    // alongside ALPN ["http/1.1"].
    if let Some(ref mut tls_opts) = emulation.tls_options {
        if let Some(v) = min_tls {
            tls_opts.min_tls_version = Some(v);
        }
        if let Some(v) = max_tls {
            tls_opts.max_tls_version = Some(v);
        }
        if let Some(pad) = args.tls_server_padding {
            tls_opts.server_padding = Some(pad);
        }
        if args.http1_only {
            tls_opts.alps_protocols = None;
        }
    }

    let emulation_for_h3 = emulation.clone();
    let mut builder = Client::builder()
        .emulation(emulation)
        .layer(PreserveHeaderLayer {
            preserver: preserver.clone(),
        });
    if let Some(ref hints) = client_hints_cfg {
        builder = builder.layer(ClientHintsLayer::new(hints.clone()));
    }

    if let Some(ref ua) = args.user_agent {
        builder = builder.user_agent(ua.as_str());
    }

    if args.insecure {
        builder = builder
            .tls_verify(false)
            .tls_verify_hostname(false);
    } else if args.no_verify_hostname || args.verify_host.is_some() {
        builder = builder.tls_verify_hostname(false);
    }

    if args.no_sni {
        builder = builder.tls_sni(false);
    }

    if let Some(v) = min_tls {
        builder = builder.tls_min_version(v);
    }
    if let Some(v) = max_tls {
        builder = builder.tls_max_version(v);
    }

    if let Some(ref path) = args.keylog {
        builder = builder.tls_keylog(KeyLog::from_file(path));
    } else if std::env::var_os("SSLKEYLOGFILE").is_some_and(|v| !v.is_empty()) {
        builder = builder.tls_keylog(KeyLog::from_env());
    }

    if args.cacert.is_some() || args.verify_host.is_some() {
        let mut store_builder = CertStore::builder();
        if let Some(ref ca_path) = args.cacert {
            let pem = fs::read(ca_path)
                .map_err(|e| format!("cannot read --cacert '{ca_path}': {e}"))?;
            store_builder = store_builder.add_stack_pem_certs(&pem);
        } else {
            store_builder = store_builder.add_der_certs(
                chromium_roots::TLS_SERVER_ROOT_CERTS
                    .iter()
                    .map(AsRef::as_ref),
            );
        }
        if let Some(ref vhost) = args.verify_host {
            store_builder = store_builder.verify_host(vhost.as_str());
        }
        let store = store_builder
            .build()
            .map_err(|e| fail("invalid TLS certificate store (--cacert/--verify-host)", &e))?;
        builder = builder.tls_cert_store(store);
    }

    if let Some(ref cert_path) = args.cert {
        let cert_bytes = fs::read(cert_path)
            .map_err(|e| format!("cannot read --cert '{cert_path}': {e}"))?;
        let identity = if let Some(ref key_path) = args.key {
            let key_bytes = fs::read(key_path)
                .map_err(|e| format!("cannot read --key '{key_path}': {e}"))?;
            Identity::from_pkcs8_pem(&cert_bytes, &key_bytes)
                .map_err(|e| fail("invalid PEM client identity (--cert/--key)", &e))?
        } else {
            let pass = args.cert_pass.as_deref().unwrap_or("");
            Identity::from_pkcs12_der(&cert_bytes, pass)
                .map_err(|e| fail("invalid PKCS#12 client identity (--cert)", &e))?
        };
        builder = builder.tls_identity(identity);
    }

    let doh_resolver = if let Some(ref doh_spec) = args.doh {
        let resolver = build_doh_resolver(doh_spec, args.doh_strict)?;
        builder = builder.dns_resolver(resolver.clone());
        Some(resolver)
    } else {
        None
    };

    // Group --resolve overrides by host so multiple flags or comma-separated IPs
    // all feed into resolve_to_addrs without overwriting earlier entries.
    let mut resolve_map: Vec<(String, Vec<SocketAddr>)> = Vec::new();
    for spec in &args.resolve {
        match parse_resolve(spec) {
            Some((host, addrs)) => {
                if let Some((_, existing)) = resolve_map
                    .iter_mut()
                    .find(|(h, _)| h.eq_ignore_ascii_case(&host))
                {
                    existing.extend(addrs);
                } else {
                    resolve_map.push((host, addrs));
                }
            }
            None => {
                return Err(format!(
                    "invalid --resolve '{spec}', expected host:ip, host:port:ip, or host:port:ip1,ip2"
                )
                .into());
            }
        }
    }
    for (host, addrs) in &resolve_map {
        builder = builder.resolve_to_addrs(host.clone(), addrs.clone());
    }

    // Proxy & no_proxy handling
    let disable_all_proxies = matches!(args.noproxy.as_deref(), Some("*" | ""));
    if disable_all_proxies {
        builder = builder.no_proxy();
    } else if let Some(ref proxy_url) = args.proxy {
        let mut proxy = Proxy::all(proxy_url.as_str())
            .map_err(|e| format!("invalid --proxy '{proxy_url}': {e}"))?;
        if let Some(ref no_proxy_list) = args.noproxy {
            proxy = proxy.no_proxy(NoProxy::from_string(no_proxy_list));
        }
        builder = builder.proxy(proxy);
    } else if let Some(ref no_proxy_list) = args.noproxy {
        // Let wreq's system/env proxy matcher pick up the host exclusion list.
        std::env::set_var("NO_PROXY", no_proxy_list);
        std::env::set_var("no_proxy", no_proxy_list);
    }

    // Redirect policy & Referer forwarding
    let redirect_policy = if args.nofollow && !args.location {
        RedirectPolicy::none()
    } else {
        match args.max_redirs {
            Some(0) => RedirectPolicy::none(),
            Some(n) => RedirectPolicy::limited(n),
            None => RedirectPolicy::limited(10),
        }
    };
    let redirect_policy = if client_hints_cfg.is_some() {
        client_hints::redirect(redirect_policy)
    } else {
        redirect_policy
    };
    builder = builder
        .redirect(redirect_policy)
        .referer(!args.no_referer);

    // Timeouts
    if let Some(secs) = args.max_time {
        builder = builder.timeout(parse_duration_secs("--max-time", secs)?);
    }
    if let Some(secs) = args.connect_timeout {
        builder = builder.connect_timeout(parse_duration_secs("--connect-timeout", secs)?);
    }
    if let Some(secs) = args.read_timeout {
        builder = builder.read_timeout(parse_duration_secs("--read-timeout", secs)?);
    }

    // Retries
    if let Some(max_retries) = args.retry {
        let policy = if max_retries == 0 {
            RetryPolicy::never()
        } else {
            RetryPolicy::default()
                .max_retries_per_request(max_retries)
                .no_budget()
                .classify_fn(|req_rep| {
                    if req_rep.error().is_some() {
                        return req_rep.retryable();
                    }
                    if let Some(status) = req_rep.status() {
                        if matches!(status.as_u16(), 429 | 502 | 503 | 504) {
                            return req_rep.retryable();
                        }
                    }
                    req_rep.success()
                })
        };
        builder = builder.retry(policy);
    }

    // Decompression toggles
    if args.raw {
        builder = builder.no_gzip().no_brotli().no_zstd().no_deflate();
    } else {
        if args.no_gzip {
            builder = builder.no_gzip();
        }
        if args.no_brotli {
            builder = builder.no_brotli();
        }
        if args.no_zstd {
            builder = builder.no_zstd();
        }
        if args.no_deflate {
            builder = builder.no_deflate();
        }
    }

    // HTTP version & HTTPS-only enforcement
    if args.http1_only {
        builder = builder.http1_only();
    } else if args.http2_only {
        builder = builder.http2_only();
    }
    if args.https_only {
        builder = builder.https_only(true);
    }

    // Local address / interface binding
    if let Some(ip) = args.local_address {
        builder = builder.local_address(ip);
    }
    if let Some(ref iface) = args.interface {
        if let Ok(ip) = iface.parse::<IpAddr>() {
            builder = builder.local_address(ip);
        } else {
            #[cfg(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "illumos",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos",
                target_os = "solaris",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
            ))]
            {
                builder = builder.interface(iface.clone());
            }
            #[cfg(not(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "illumos",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos",
                target_os = "solaris",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
            )))]
            {
                return Err(format!(
                    "--interface '{iface}' on Windows requires a local IP address (e.g. --interface 192.168.1.10)"
                )
                .into());
            }
        }
    }

    // Session cookie jar (enabled by default so Set-Cookie persists across redirect hops)
    let jar = if !args.no_cookies {
        let jar = Arc::new(Jar::default());
        if let Some(ref jar_path) = args.cookie_jar {
            if let Ok(contents) = fs::read_to_string(jar_path) {
                for line in contents.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((uri_part, cookie_part)) = line.split_once('\t') {
                        jar.add(cookie_part.trim(), uri_part.trim());
                    } else {
                        jar.add(line, url.as_str());
                    }
                }
            }
        }
        for c in &args.cookies {
            add_cli_cookie(&jar, c, url.as_str());
        }
        builder = builder.cookie_provider(jar.clone());
        Some(jar)
    } else {
        builder = builder.cookie_store(false);
        None
    };

    let (version, status, headers, bytes) = if args.http3_only {
        execute_http3_request(
            &args,
            &url,
            &method,
            &emulation_for_h3,
            family,
            context,
            preserver,
            jar.as_ref(),
            &resolve_map,
            doh_resolver.as_ref(),
        )
        .await?
    } else {
        let client = builder
            .build()
            .map_err(|e| fail("client build failed", &e))?;

        let mut req = match method.to_uppercase().as_str() {
            "POST" => client.post(&url),
            "PUT" => client.put(&url),
            "DELETE" => client.delete(&url),
            "HEAD" => client.head(&url),
            "PATCH" => client.patch(&url),
            "OPTIONS" => client.options(&url),
            _ => client.get(&url),
        };

        if let Some(ref referer) = args.referer {
            req = req.header("Referer", referer.as_str());
        }

        let user_set_content_type = args.headers.iter().any(|h| {
            h.split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("content-type"))
        });

        for h in &args.headers {
            if let Some((k, v)) = h.split_once(':') {
                req = req.header(k.trim(), v.trim());
            }
        }

        // If cookie jar is disabled (or could not parse custom cookies), send Cookie header directly.
        if !args.cookies.is_empty() && jar.as_ref().is_none_or(|j| j.is_empty()) {
            req = req.header("Cookie", args.cookies.join("; "));
        }

        // Body handling: -F (multipart), --json (application/json), --data-urlencode (form), or -d (raw)
        if !args.form.is_empty() {
            let multipart = build_multipart_form(&args.form)?;
            req = req.multipart(multipart);
        } else if let Some(ref json_spec) = args.json {
            let raw_json = if let Some(file_path) = json_spec.strip_prefix('@') {
                fs::read_to_string(file_path)
                    .map_err(|e| format!("cannot read --json file '{file_path}': {e}"))?
            } else {
                json_spec.clone()
            };
            if !user_set_content_type {
                req = req.header("Content-Type", "application/json");
            }
            req = req
                .header(http::header::CONTENT_LENGTH, raw_json.len())
                .body(raw_json);
        } else if !args.data_urlencode.is_empty() {
            let pairs = parse_urlencoded_items(&args.data_urlencode)?;
            req = req.form(&pairs);
        } else if let Some(ref body) = args.data {
            req = req
                .header(http::header::CONTENT_LENGTH, body.len())
                .body(body.clone());
        } else if matches!(method.to_uppercase().as_str(), "POST" | "PUT" | "PATCH") {
            req = req.header(http::header::CONTENT_LENGTH, 0);
        }

        let resp = req.send().await.map_err(|e| fail("request failed", &e))?;
        let status = resp.status();
        let version = resp.version();
        let headers = resp.headers().clone();
        let bytes = if args.head_only {
            Bytes::new()
        } else {
            resp.bytes()
                .await
                .map_err(|e| fail("read body failed", &e))?
        };
        (version, status, headers, bytes)
    };

    if let (Some(ref jar_path), Some(ref jar)) = (&args.cookie_jar, &jar) {
        let mut out = String::new();
        for c in jar.get_all() {
            if let Some(host) = c.host() {
                let scheme = if c.secure() { "https" } else { "http" };
                let path = c.path().unwrap_or("/");
                out.push_str(&format!("{scheme}://{host}{path}\t{c}\n"));
            }
        }
        fs::write(jar_path, out)
            .map_err(|e| format!("cannot write --cookie-jar '{jar_path}': {e}"))?;
    }

    if args.head_only || args.include_headers {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{}", format_status_line(version, status));
        for (k, v) in headers.iter() {
            let _ = writeln!(stderr, "{}: {}", k, v.to_str().unwrap_or(""));
        }
        if args.head_only {
            return Ok(());
        }
        let _ = writeln!(stderr);
    }

    if let Some(out_path) = args.output {
        let mut file =
            File::create(&out_path).map_err(|e| format!("cannot create '{out_path}': {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("cannot write '{out_path}': {e}"))?;
        let _ = writeln!(std::io::stderr(), "Saved to {}", out_path);
    } else if let Err(e) = std::io::stdout().write_all(&bytes) {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(fail("write to stdout failed", &e));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_resolve_single_and_multi_ip() {
        let (host, addrs) = parse_resolve("example.com:1.1.1.1").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(addrs, vec!["1.1.1.1:443".parse().unwrap()]);

        let (host, addrs) = parse_resolve("example.com:8443:1.1.1.1,1.0.0.1").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(
            addrs,
            vec![
                "1.1.1.1:8443".parse().unwrap(),
                "1.0.0.1:8443".parse().unwrap()
            ]
        );

        let (host, addrs) = parse_resolve("example.com:443:[2606:4700::1],1.1.1.1").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(
            addrs,
            vec![
                "[2606:4700::1]:443".parse().unwrap(),
                "1.1.1.1:443".parse().unwrap()
            ]
        );

        assert!(parse_resolve("invalid").is_none());
        assert!(parse_resolve("example.com:").is_none());
        assert!(parse_resolve(":1.1.1.1").is_none());
    }

    #[test]
    fn test_parse_tls_version() {
        assert_eq!(parse_tls_version("1.0"), Some(TlsVersion::TLS_1_0));
        assert_eq!(parse_tls_version("1.1"), Some(TlsVersion::TLS_1_1));
        assert_eq!(parse_tls_version("1.2"), Some(TlsVersion::TLS_1_2));
        assert_eq!(parse_tls_version("1.3"), Some(TlsVersion::TLS_1_3));
        assert_eq!(parse_tls_version("TLSv1.2"), Some(TlsVersion::TLS_1_2));
        assert_eq!(parse_tls_version("1.4"), None);
    }

    #[test]
    fn test_plain_text_status_and_error_no_ansi() {
        let ok_line = format_status_line(wreq::Version::HTTP_2, wreq::StatusCode::OK);
        assert_eq!(ok_line, "HTTP/2.0 200 OK");
        assert!(!ok_line.contains("\x1b["));

        let redir_line = format_status_line(wreq::Version::HTTP_2, wreq::StatusCode::FOUND);
        assert_eq!(redir_line, "HTTP/2.0 302 Found");
        assert!(!redir_line.contains("\x1b["));

        let err_line = format_status_line(wreq::Version::HTTP_2, wreq::StatusCode::FORBIDDEN);
        assert_eq!(err_line, "HTTP/2.0 403 Forbidden");
        assert!(!err_line.contains("\x1b["));

        let cert_err = format_error_line("request failed: certificate verify failed");
        assert_eq!(cert_err, "wreq: request failed: certificate verify failed");
        assert!(!cert_err.contains("\x1b["));

        let net_err = format_error_line("request failed: connection refused");
        assert_eq!(net_err, "wreq: request failed: connection refused");
        assert!(!net_err.contains("\x1b["));
    }

    #[test]
    fn test_default_chrome_157_tls_and_headers_compliance() {
        let (profile, _) = select_profile(None);
        assert_eq!(profile, Profile::Chrome157);

        let emu = resolve_emulation(None).into_emulation();
        let tls = emu.tls_options.expect("Chrome 157 must have TLS options");

        assert_eq!(tls.grease_enabled, Some(true));
        assert_eq!(tls.grease_sigalgs_enabled, Some(true));
        assert_eq!(tls.permute_extensions, Some(true));
        assert!(tls.pre_shared_key);
        assert!(tls.alps_use_new_codepoint);
        assert_eq!(tls.min_tls_version, Some(TlsVersion::TLS_1_2));
        assert_eq!(tls.max_tls_version, Some(TlsVersion::TLS_1_3));
        assert_eq!(
            tls.ech_grease,
            Some(wreq::tls::EchGrease::Aead(
                wreq::tls::EchGreaseAead::AES_128_GCM
            ))
        );
        assert_eq!(
            tls.tls13_cipher_list.as_deref(),
            Some(
                [
                    wreq::tls::Tls13Cipher::AES_128_GCM_SHA256,
                    wreq::tls::Tls13Cipher::AES_256_GCM_SHA384,
                    wreq::tls::Tls13Cipher::CHACHA20_POLY1305_SHA256,
                ]
                .as_slice()
            )
        );

        let trust_anchors = tls.trust_anchors.expect("Chrome 157 must send trust_anchors");
        assert!(!trust_anchors.is_empty());

        let ua = emu
            .headers
            .get(wreq::header::USER_AGENT)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ua.contains("Chrome/157.0.0.0"));

        let sec_ch_ua = emu.headers.get("sec-ch-ua").unwrap().to_str().unwrap();
        assert!(sec_ch_ua.contains("\"Google Chrome\";v=\"157\""));

        let accept = emu
            .headers
            .get(wreq::header::ACCEPT)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(accept.contains("image/jxl"));
    }

    #[test]
    fn test_doh_and_random_emulation_builders() {
        assert!(build_doh_resolver("cloudflare", false).is_ok());
        assert!(build_doh_resolver("google", true).is_ok());
        assert!(build_doh_resolver("quad9", false).is_ok());
        assert!(build_doh_resolver("https://cloudflare-dns.com/dns-query", true).is_ok());
        assert!(build_doh_resolver("invalid-provider", false).is_err());

        let weighted = resolve_emulation(Some("weighted")).into_emulation();
        assert!(weighted.tls_options.is_some());
        assert!(!weighted.headers.is_empty());

        let random = resolve_emulation(Some("random")).into_emulation();
        assert!(random.tls_options.is_some());
    }

    #[test]
    fn test_add_cli_cookie_pairs_and_attributes() {
        let jar = Jar::default();
        add_cli_cookie(&jar, "a=1; b=2", "https://example.com/path");
        add_cli_cookie(&jar, "sid=xyz; Path=/; Secure; HttpOnly", "https://example.com/path");
        assert_eq!(jar.len(), 3);
        assert!(jar.contains("a", "https://example.com/"));
        assert!(jar.contains("b", "https://example.com/"));
        assert!(jar.contains("sid", "https://example.com/"));
    }

    #[test]
    fn test_multipart_and_urlencoded_builders() {
        let form = build_multipart_form(&[
            "field1=val1".to_string(),
            "json={\"a\":1};type=application/json".to_string(),
        ])
        .unwrap();
        assert!(form.boundary().starts_with("----WebKitFormBoundary"));

        let pairs = parse_urlencoded_items(&[
            "key=hello world".to_string(),
            "=raw_val".to_string(),
        ])
        .unwrap();
        assert_eq!(
            pairs,
            vec![
                ("key".to_string(), "hello world".to_string()),
                ("".to_string(), "raw_val".to_string())
            ]
        );
    }

    #[tokio::test]
    async fn test_wire_client_hello_matches_chrome_157_fingerprint() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let mut emu = resolve_emulation(None).into_emulation();
        let expected_trust_anchors = emu
            .tls_options
            .as_ref()
            .unwrap()
            .trust_anchors
            .clone()
            .unwrap()
            .into_owned();

        // Also verify server_padding extension 4832 is emitted when configured
        emu.tls_options.as_mut().unwrap().server_padding = Some(0);

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let client = Client::builder()
            .emulation(emu)
            .no_proxy()
            .resolve_to_addrs("example.com", [addr])
            .build()
            .unwrap();

        let connect_task = tokio::spawn(async move {
            let _ = client
                .get(format!("https://example.com:{}/", addr.port()))
                .send()
                .await;
        });

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "EOF before ClientHello complete");
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() >= 9 {
                let hs_len =
                    ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
                if buf.len() >= 9 + hs_len {
                    break;
                }
            }
        }
        drop(stream);
        let _ = connect_task.await;

        // TLS record header: 0x16 (Handshake), 0x03 0x01 (TLS 1.0 legacy record), length
        assert_eq!(buf[0], 0x16);
        assert_eq!(buf[5], 0x01); // HandshakeType::ClientHello

        let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        let mut hello = &buf[9..9 + hs_len];

        // client_version (0x0303 = TLS 1.2) + 32-byte random
        assert_eq!(&hello[0..2], &[0x03, 0x03]);
        hello = &hello[34..];

        // session_id (32 bytes in TLS 1.3 middlebox compatibility mode)
        let sid_len = hello[0] as usize;
        assert_eq!(sid_len, 32);
        hello = &hello[1 + sid_len..];

        // cipher_suites
        let cs_len = u16::from_be_bytes([hello[0], hello[1]]) as usize;
        let cs_bytes = &hello[2..2 + cs_len];
        hello = &hello[2 + cs_len..];
        let mut ciphers: Vec<u16> = cs_bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        // First cipher is GREASE (0x?a?a)
        assert_eq!(ciphers[0] & 0x0f0f, 0x0a0a);
        ciphers.remove(0);
        // Chrome 157 exact cipher suite list (15 suites, TLS 1.3 AES-128, AES-256, CHACHA20 first)
        assert_eq!(
            ciphers,
            vec![
                0x1301, 0x1302, 0x1303, // TLS 1.3 suites
                0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE AEAD
                0xc013, 0xc014, // ECDHE CBC
                0x009c, 0x009d, 0x002f, 0x0035, // RSA
            ]
        );

        // compression_methods (1 byte: 0x00)
        let comp_len = hello[0] as usize;
        assert_eq!(&hello[1..1 + comp_len], &[0x00]);
        hello = &hello[1 + comp_len..];

        // extensions
        let ext_total_len = u16::from_be_bytes([hello[0], hello[1]]) as usize;
        let mut exts = &hello[2..2 + ext_total_len];
        let mut seen_exts = Vec::new();
        let mut wire_trust_anchors: Option<Vec<u8>> = None;
        let mut wire_groups: Vec<u16> = Vec::new();
        let mut wire_sigalgs: Vec<u16> = Vec::new();

        while !exts.is_empty() {
            let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
            let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
            let ext_data = &exts[4..4 + ext_len];
            exts = &exts[4 + ext_len..];
            seen_exts.push(ext_type);

            match ext_type {
                10 => {
                    // supported_groups
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    wire_groups = ext_data[2..2 + list_len]
                        .chunks_exact(2)
                        .map(|b| u16::from_be_bytes([b[0], b[1]]))
                        .collect();
                }
                13 => {
                    // signature_algorithms
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    wire_sigalgs = ext_data[2..2 + list_len]
                        .chunks_exact(2)
                        .map(|b| u16::from_be_bytes([b[0], b[1]]))
                        .collect();
                }
                51764 => {
                    // trust_anchors
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    wire_trust_anchors = Some(ext_data[2..2 + list_len].to_vec());
                }
                _ => {}
            }
        }

        // Verify supported_groups: GREASE + X25519MLKEM768 (0x11ec) + X25519 (0x001d) + P-256 (0x0017) + P-384 (0x0018)
        assert_eq!(wire_groups[0] & 0x0f0f, 0x0a0a);
        assert_eq!(&wire_groups[1..], &[0x11ec, 0x001d, 0x0017, 0x0018]);

        // Verify signature_algorithms: leading GREASE + mldsa44 (0x0904), mldsa65 (0x0905), mldsa87 (0x0906) + classic
        assert_eq!(wire_sigalgs[0] & 0x0f0f, 0x0a0a);
        assert_eq!(&wire_sigalgs[1..4], &[0x0904, 0x0905, 0x0906]);

        // Verify key Chrome 157 extensions are present:
        // 0 (SNI), 27 (compress_certificate), 17613 (ALPS new codepoint), 51764 (trust_anchors), 65037 (ECH GREASE), 4832 (server_padding)
        for req_ext in [0u16, 27, 17613, 51764, 65037, 4832] {
            assert!(
                seen_exts.contains(&req_ext),
                "missing required Chrome 157 TLS extension {req_ext}"
            );
        }

        assert_eq!(wire_trust_anchors.unwrap(), expected_trust_anchors);
    }

    #[tokio::test]
    async fn test_wire_http1_clears_alps_and_matches_chrome_headers_casing_order() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Verify --http1.1 clears ALPS extension (17613) on TLS ClientHello
        let mut tls_emu = resolve_emulation(None).into_emulation();
        tls_emu.tls_options.as_mut().unwrap().alps_protocols = None;

        let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_client = Client::builder()
            .emulation(tls_emu)
            .http1_only()
            .no_proxy()
            .resolve_to_addrs("example.com", [tls_addr])
            .build()
            .unwrap();
        let tls_task = tokio::spawn(async move {
            let _ = tls_client
                .get(format!("https://example.com:{}/", tls_addr.port()))
                .send()
                .await;
        });
        let (mut tls_stream, _) =
            tokio::time::timeout(Duration::from_secs(5), tls_listener.accept())
                .await
                .unwrap()
                .unwrap();
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), tls_stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() >= 9 {
                let hs_len =
                    ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
                if buf.len() >= 9 + hs_len {
                    break;
                }
            }
        }
        drop(tls_stream);
        let _ = tls_task.await;

        let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        let mut hello = &buf[9..9 + hs_len];
        hello = &hello[34..];
        let sid_len = hello[0] as usize;
        hello = &hello[1 + sid_len..];
        let cs_len = u16::from_be_bytes([hello[0], hello[1]]) as usize;
        hello = &hello[2 + cs_len..];
        let comp_len = hello[0] as usize;
        hello = &hello[1 + comp_len..];
        let ext_total_len = u16::from_be_bytes([hello[0], hello[1]]) as usize;
        let mut exts = &hello[2..2 + ext_total_len];
        let mut seen_exts = Vec::new();
        while !exts.is_empty() {
            let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
            let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
            exts = &exts[4 + ext_len..];
            seen_exts.push(ext_type);
        }
        assert!(
            !seen_exts.contains(&17613),
            "HTTP/1.1 ClientHello must not send ALPS extension 17613"
        );

        // 2. Verify raw HTTP/1.1 wire headers match real Chrome navigation order & casing
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let emu = resolve_emulation(None).into_emulation();
        let preserver = StealthHeaderPreserver::new(
            BrowserFamily::Chromium,
            RequestContext::Navigate,
            &[],
        );
        let client = Client::builder()
            .emulation(emu)
            .layer(PreserveHeaderLayer { preserver })
            .http1_only()
            .no_proxy()
            .build()
            .unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            String::from_utf8(raw).unwrap()
        });

        let resp = client
            .get(format!("http://127.0.0.1:{}/info", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), wreq::StatusCode::OK);
        let raw_req = server_task.await.unwrap();

        let header_names: Vec<&str> = raw_req
            .split("\r\n")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| line.split_once(':').unwrap().0)
            .collect();

        assert_eq!(
            header_names,
            vec![
                "Host",
                "Connection",
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "Upgrade-Insecure-Requests",
                "User-Agent",
                "Accept",
                "Sec-Fetch-Site",
                "Sec-Fetch-Mode",
                "Sec-Fetch-User",
                "Sec-Fetch-Dest",
                "Accept-Encoding",
                "Accept-Language",
            ]
        );
        assert!(
            raw_req.contains("Connection: keep-alive\r\n"),
            "missing Connection: keep-alive in HTTP/1.1 request: {raw_req}"
        );
    }

    #[tokio::test]
    async fn test_wire_http1_post_json_uses_chrome_cors_context_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://127.0.0.1:{}/api", addr.port());

        let mut emu = resolve_emulation(None).into_emulation();
        let origin = format!("http://127.0.0.1:{}", addr.port());
        apply_context_to_default_headers(
            &mut emu.headers,
            BrowserFamily::Chromium,
            RequestContext::Cors,
            &url,
            Some(&origin),
        );
        let preserver = StealthHeaderPreserver::new(
            BrowserFamily::Chromium,
            RequestContext::Cors,
            &[],
        );
        let client = Client::builder()
            .emulation(emu)
            .layer(PreserveHeaderLayer { preserver })
            .http1_only()
            .no_proxy()
            .build()
            .unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            String::from_utf8(raw).unwrap()
        });

        let body = r#"{"a":1}"#;
        let resp = client
            .post(&url)
            .header("Origin", &origin)
            .header("Content-Type", "application/json")
            .header(http::header::CONTENT_LENGTH, body.len())
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), wreq::StatusCode::OK);
        let raw_req = server_task.await.unwrap();

        let header_lines: Vec<(&str, &str)> = raw_req
            .split("\r\n")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| {
                let (k, v) = line.split_once(':').unwrap();
                (k, v.trim())
            })
            .collect();
        let names: Vec<&str> = header_lines.iter().map(|(k, _)| *k).collect();

        assert_eq!(
            names,
            vec![
                "Host",
                "Connection",
                "Content-Length",
                "sec-ch-ua-platform",
                "User-Agent",
                "sec-ch-ua",
                "Content-Type",
                "sec-ch-ua-mobile",
                "Accept",
                "Origin",
                "Sec-Fetch-Site",
                "Sec-Fetch-Mode",
                "Sec-Fetch-Dest",
                "Accept-Encoding",
                "Accept-Language",
            ]
        );
        assert!(header_lines.contains(&("Accept", "*/*")));
        assert!(header_lines.contains(&("Sec-Fetch-Site", "same-origin")));
        assert!(header_lines.contains(&("Sec-Fetch-Mode", "cors")));
        assert!(header_lines.contains(&("Sec-Fetch-Dest", "empty")));
        assert!(!names.contains(&"Upgrade-Insecure-Requests"));
        assert!(!names.contains(&"Sec-Fetch-User"));
        assert!(!names.contains(&"Priority"));
    }

    #[test]
    fn test_request_context_auto_and_sec_fetch_site() {
        let get_args = Args::try_parse_from(["wreq", "https://example.com"]).unwrap();
        assert_eq!(
            resolve_request_context(&get_args, "GET", false).unwrap(),
            RequestContext::Navigate
        );

        let post_args =
            Args::try_parse_from(["wreq", "--json", "{\"ok\":true}", "https://example.com"])
                .unwrap();
        assert_eq!(
            resolve_request_context(&post_args, "POST", true).unwrap(),
            RequestContext::Cors
        );

        let api_get = Args::try_parse_from([
            "wreq",
            "-H",
            "Authorization: Bearer tok",
            "https://example.com/api",
        ])
        .unwrap();
        assert_eq!(
            resolve_request_context(&api_get, "GET", false).unwrap(),
            RequestContext::Cors
        );

        let forced_nav =
            Args::try_parse_from(["wreq", "--mode", "navigate", "-X", "POST", "https://example.com"])
                .unwrap();
        assert_eq!(
            resolve_request_context(&forced_nav, "POST", false).unwrap(),
            RequestContext::Navigate
        );

        let h3_args = Args::try_parse_from(["wreq", "--http3", "https://quic.browserleaks.com/"])
            .unwrap();
        assert!(h3_args.http3_only);

        assert_eq!(
            compute_sec_fetch_site("https://api.example.com/v1", None),
            "none"
        );
        assert_eq!(
            compute_sec_fetch_site(
                "https://api.example.com/v1",
                Some("https://api.example.com/app")
            ),
            "same-origin"
        );
        assert_eq!(
            compute_sec_fetch_site(
                "https://api.example.com/v1",
                Some("https://www.example.com/")
            ),
            "same-site"
        );
        assert_eq!(
            compute_sec_fetch_site(
                "https://api.example.com/v1",
                Some("https://other.org/")
            ),
            "cross-site"
        );
    }

    #[test]
    fn test_clap_curl_flags_parsing() {
        let args = Args::try_parse_from([
            "wreq",
            "-L",
            "--max-redirs",
            "5",
            "-m",
            "10.5",
            "--connect-timeout",
            "3",
            "--retry",
            "2",
            "-A",
            "CustomUA/1.0",
            "--referer",
            "https://google.com",
            "--http1.1",
            "--https-only",
            "--tlsv1.2",
            "--tls-max",
            "1.3",
            "--no-sni",
            "--verify-host",
            "example.com",
            "--tls-server-padding",
            "0",
            "--doh",
            "cloudflare",
            "--doh-strict",
            "--raw",
            "--noproxy",
            "-b",
            "sid=123",
            "-F",
            "a=b",
            "--data-urlencode",
            "k=v",
            "--json",
            "{\"ok\":true}",
            "--resolve",
            "example.com:443:1.1.1.1,1.0.0.1",
            "--local-address",
            "127.0.0.1",
            "https://example.com",
        ])
        .unwrap();

        assert!(args.location);
        assert_eq!(args.max_redirs, Some(5));
        assert_eq!(args.max_time, Some(10.5));
        assert_eq!(args.connect_timeout, Some(3.0));
        assert_eq!(args.retry, Some(2));
        assert_eq!(args.user_agent.as_deref(), Some("CustomUA/1.0"));
        assert_eq!(args.referer.as_deref(), Some("https://google.com"));
        assert!(args.http1_only);
        assert!(args.https_only);
        assert!(args.tlsv1_2);
        assert_eq!(args.tls_max.as_deref(), Some("1.3"));
        assert!(args.no_sni);
        assert_eq!(args.verify_host.as_deref(), Some("example.com"));
        assert_eq!(args.tls_server_padding, Some(0));
        assert_eq!(args.doh.as_deref(), Some("cloudflare"));
        assert!(args.doh_strict);
        assert!(args.raw);
        assert_eq!(args.noproxy.as_deref(), Some("*"));
        assert_eq!(args.cookies, vec!["sid=123"]);
        assert_eq!(args.form, vec!["a=b"]);
        assert_eq!(args.data_urlencode, vec!["k=v"]);
        assert_eq!(args.json.as_deref(), Some("{\"ok\":true}"));
        assert_eq!(
            args.local_address,
            Some("127.0.0.1".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn test_all_147_profiles_and_platforms_supported_and_unknown_rejected() {
        assert!(Profile::VARIANTS.len() >= 147);

        // Every single Profile::VARIANTS entry must resolve without fallback to Chrome157
        for &variant in Profile::VARIANTS {
            let (choice, emu_cfg) =
                resolve_emulation_spec(Some(variant.as_str()), None).unwrap();
            match choice {
                EmulationChoice::Fixed(resolved_profile, _) => {
                    assert_eq!(resolved_profile, variant);
                }
                other => panic!("expected Fixed for {}, got {other:?}", variant.as_str()),
            }
            assert_eq!(emu_cfg.profile(), variant);
            let native = emu_cfg.into_emulation();
            assert!(native.tls_options.is_some());
            assert!(!native.headers.is_empty());
        }

        // All 8 OkHttp Android profiles + aliases
        for (input, expected_profile, expected_ua_substr) in [
            ("okhttp_3.9", Profile::OkHttp3_9, "okhttp/3.9"),
            ("okhttp_3.11", Profile::OkHttp3_11, "OkHttp/3.11.0"),
            ("okhttp_3.13", Profile::OkHttp3_13, "OkHttp/3.13.0"),
            ("okhttp_3.14", Profile::OkHttp3_14, "OkHttp/3.14.0"),
            ("okhttp3", Profile::OkHttp3_14, "OkHttp/3.14.0"),
            ("okhttp_4.9", Profile::OkHttp4_9, "OkHttp/4.9"),
            ("okhttp_4.10", Profile::OkHttp4_10, "OkHttp/4.10.0"),
            ("okhttp_4.12", Profile::OkHttp4_12, "okhttp/4.12.0"),
            ("okhttp4", Profile::OkHttp4_12, "okhttp/4.12.0"),
            ("okhttp_5", Profile::OkHttp5, "OkHttp/5.0.0-alpha2"),
            ("okhttp5", Profile::OkHttp5, "OkHttp/5.0.0-alpha2"),
            ("okhttp", Profile::OkHttp5, "OkHttp/5.0.0-alpha2"),
        ] {
            let (choice, emu_cfg) = resolve_emulation_spec(Some(input), None).unwrap();
            assert_eq!(choice, EmulationChoice::Fixed(expected_profile, Platform::Android));
            let native = emu_cfg.into_emulation();
            let ua = native
                .headers
                .get(http::header::USER_AGENT)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                ua.contains(expected_ua_substr),
                "profile {input} UA '{ua}' missing '{expected_ua_substr}'"
            );
            assert_eq!(detect_browser_family(&native), BrowserFamily::OkHttp);
        }

        // New Chrome 155, 156, 157 and Firefox 154, 155, 162 profiles + inline @platform
        let (c155, emu155) = resolve_emulation_spec(Some("chrome_155@android"), None).unwrap();
        assert_eq!(c155, EmulationChoice::Fixed(Profile::Chrome155, Platform::Android));
        assert!(Hints::from_emulation(&emu155).is_some());

        let (c156, emu156) = resolve_emulation_spec(Some("chrome_156"), Some("linux")).unwrap();
        assert_eq!(c156, EmulationChoice::Fixed(Profile::Chrome156, Platform::Linux));
        assert!(Hints::from_emulation(&emu156).is_some());

        // Firefox on Android HTTP/2 settings (wreq-util PR #155: 4096 header_table_size, 32768 initial_window_size)
        let (_, ff_android_cfg) =
            resolve_emulation_spec(Some("firefox_162@android"), None).unwrap();
        let ff_android_emu = ff_android_cfg.into_emulation();
        let ff_h2 = ff_android_emu.http2_options.unwrap();
        assert_eq!(ff_h2.header_table_size, Some(4096));
        assert_eq!(ff_h2.initial_window_size, Some(32768));

        // Unknown profile or platform must return Err (never silently fallback to Chrome 157)
        assert!(resolve_emulation_spec(Some("nonexistent_browser_999"), None).is_err());
        assert!(resolve_emulation_spec(Some("chrome_157"), Some("symbian")).is_err());
        assert!(resolve_emulation_spec(Some("chrome_157@beos"), None).is_err());
    }

    #[tokio::test]
    async fn test_wire_http1_okhttp_android_headers_and_order() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://127.0.0.1:{}/mobile/ping", addr.port());

        let (_, emu_cfg) = resolve_emulation_spec(Some("okhttp_4.12"), None).unwrap();
        let emu = emu_cfg.into_emulation();
        let family = detect_browser_family(&emu);
        assert_eq!(family, BrowserFamily::OkHttp);

        let preserver = StealthHeaderPreserver::new(family, RequestContext::Navigate, &[]);
        let client = Client::builder()
            .emulation(emu)
            .layer(PreserveHeaderLayer { preserver })
            .http1_only()
            .no_proxy()
            .build()
            .unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            String::from_utf8(raw).unwrap()
        });

        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(resp.status(), wreq::StatusCode::OK);
        let raw_req = server_task.await.unwrap();

        let header_lines: Vec<(&str, &str)> = raw_req
            .split("\r\n")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| {
                let (k, v) = line.split_once(':').unwrap();
                (k, v.trim())
            })
            .collect();
        let names: Vec<&str> = header_lines.iter().map(|(k, _)| *k).collect();

        assert_eq!(
            names,
            vec![
                "Accept",
                "Accept-Language",
                "Host",
                "Connection",
                "Accept-Encoding",
                "User-Agent",
            ]
        );
        assert!(header_lines.contains(&("Connection", "Keep-Alive")));
        assert!(header_lines.contains(&("User-Agent", "okhttp/4.12.0")));
    }

    #[tokio::test]
    async fn test_client_hints_layer_critical_ch_and_header_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();

        let server_task = tokio::spawn(async move {
            let mut recorded = Vec::new();
            for i in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                recorded.push(String::from_utf8(raw).unwrap());
                if i == 0 {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nAccept-CH: Sec-CH-UA-Full-Version-List, Sec-CH-UA-Arch\r\nCritical-CH: Sec-CH-UA-Full-Version-List\r\nContent-Length: 2\r\nConnection: close\r\n\r\n1st",
                        )
                        .await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            }
            recorded
        });

        let (_, emu_cfg) = resolve_emulation_spec(Some("chrome_157"), None).unwrap();
        let hints = Hints::from_emulation(&emu_cfg).unwrap();
        let emu = emu_cfg.into_emulation();
        let preserver = StealthHeaderPreserver::new(
            BrowserFamily::Chromium,
            RequestContext::Navigate,
            &[],
        );
        let client = Client::builder()
            .emulation(emu)
            .layer(PreserveHeaderLayer { preserver })
            .layer(ClientHintsLayer::new(hints))
            .redirect(client_hints::redirect(RedirectPolicy::limited(10)))
            .http1_only()
            .no_proxy()
            .build()
            .unwrap();

        let resp = client
            .get(format!("http://127.0.0.1:{}/ch", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), wreq::StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let requests = server_task.await.unwrap();
        assert!(!requests[0].contains("sec-ch-ua-full-version-list:"));
        assert!(
            requests[1].contains("sec-ch-ua-full-version-list:")
                && requests[1].contains("\"Google Chrome\";v=\"157.0.8130.50\""),
            "restarted request missing full version list hint: {}",
            requests[1]
        );
        assert!(requests[1].contains("sec-ch-ua-arch:"));
    }
}
