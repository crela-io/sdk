//! C-Schnittstelle des Crela-Lizenz-SDK.
//!
//! Dünne Hülle um das Crate `crela-license`: Prüfung, Krypto und Parsing kommen
//! unverändert von dort (Vertrag in docs/architecture/sdk.md, "Lizenzvertrag"). Hier
//! passiert nur die Übersetzung zwischen C-Zeigern, festen Puffern und Rückgabecodes.
//! Der Header `include/crela_license.h` ist von Hand geschrieben; `tests/abi.rs` hält
//! ihn mit dieser Datei deckungsgleich.

use std::ffi::{c_char, c_int, CStr};
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::ptr;

use crela_license::{
    check_marker, AgeBracket, LicenseClaims, LicenseError, LicenseVerifier, MarkerProblem,
};

pub const CRELA_LICENSE_OK: c_int = 0;
pub const CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA: c_int = -1;
pub const CRELA_LICENSE_E_INVALID_JWT_FORMAT: c_int = -2;
pub const CRELA_LICENSE_E_INVALID_SIGNATURE: c_int = -3;
pub const CRELA_LICENSE_E_EXPIRED: c_int = -4;
pub const CRELA_LICENSE_E_WRONG_TOOL: c_int = -5;
pub const CRELA_LICENSE_E_WRONG_DEVICE: c_int = -6;
pub const CRELA_LICENSE_E_MISSING_CLAIM: c_int = -7;
pub const CRELA_LICENSE_E_INVALID_MARKER: c_int = -8;
pub const CRELA_LICENSE_E_INVALID_PUBKEY: c_int = -9;
pub const CRELA_LICENSE_E_INVALID_ARGUMENT: c_int = -10;
pub const CRELA_LICENSE_E_CLAIM_TOO_LONG: c_int = -11;
pub const CRELA_LICENSE_E_INTERNAL: c_int = -12;

pub const CRELA_LICENSE_AGE_NONE: c_int = 0;
pub const CRELA_LICENSE_AGE_UNDER_13: c_int = 1;
pub const CRELA_LICENSE_AGE_13_15: c_int = 2;
pub const CRELA_LICENSE_AGE_16_17: c_int = 3;
pub const CRELA_LICENSE_AGE_18_PLUS: c_int = 4;

/// Puffergröße je String-Claim, mit abschließendem NUL.
pub const CRELA_LICENSE_CLAIM_SIZE: usize = 256;

const EXIT_LICENSE: i32 = 0xC1;
const EXIT_MARKER: i32 = 0xC2;

/// `crela_license_claims` im Header.
#[repr(C)]
pub struct CrelaLicenseClaims {
    pub sub: [c_char; CRELA_LICENSE_CLAIM_SIZE],
    pub tool: [c_char; CRELA_LICENSE_CLAIM_SIZE],
    pub fp: [c_char; CRELA_LICENSE_CLAIM_SIZE],
    pub iat: u64,
    pub exp: u64,
    pub grace: u64,
    pub is_dev: i32,
}

/// `crela_license_options` im Header.
#[repr(C)]
pub struct CrelaLicenseOptions {
    pub tool_slug: *const c_char,
    pub marker_token: *const c_char,
    pub pubkey_hex: *const c_char,
    pub cache_path: *const c_char,
    pub device_fp: *const c_char,
    pub allow_dev_mode: i32,
}

/// Warum eine Prüfung scheiterte; trägt den Text für stderr mit.
enum Failure {
    /// Nullzeiger oder kein UTF-8; der Name sagt, welches Argument.
    Argument(&'static str),
    Marker(MarkerProblem),
    License(LicenseError),
    ClaimTooLong,
    Panic,
}

impl Failure {
    fn code(&self) -> c_int {
        match self {
            Failure::Argument(_) => CRELA_LICENSE_E_INVALID_ARGUMENT,
            Failure::Marker(_) => CRELA_LICENSE_E_INVALID_MARKER,
            Failure::ClaimTooLong => CRELA_LICENSE_E_CLAIM_TOO_LONG,
            Failure::Panic => CRELA_LICENSE_E_INTERNAL,
            Failure::License(e) => match e {
                LicenseError::NotLaunchedFromCrela => CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA,
                LicenseError::InvalidJwtFormat
                | LicenseError::Base64(_)
                | LicenseError::Json(_) => CRELA_LICENSE_E_INVALID_JWT_FORMAT,
                LicenseError::InvalidSignature => CRELA_LICENSE_E_INVALID_SIGNATURE,
                LicenseError::Expired => CRELA_LICENSE_E_EXPIRED,
                LicenseError::WrongTool { .. } => CRELA_LICENSE_E_WRONG_TOOL,
                LicenseError::WrongDevice => CRELA_LICENSE_E_WRONG_DEVICE,
                LicenseError::MissingClaim(_) => CRELA_LICENSE_E_MISSING_CLAIM,
                LicenseError::InvalidPubkey => CRELA_LICENSE_E_INVALID_PUBKEY,
                LicenseError::NoCacheDir | LicenseError::Io(_) => CRELA_LICENSE_E_INTERNAL,
            },
        }
    }

    /// Ein fehlender oder falscher Marker ist ein Build-Fehler des Developers (0xC2), alles
    /// andere ein Lizenzfehler (0xC1), wie im Rust-Crate.
    fn exit_code(&self) -> i32 {
        match self {
            Failure::Marker(_) | Failure::Argument("marker_token") => EXIT_MARKER,
            _ => EXIT_LICENSE,
        }
    }

    fn message(&self) -> String {
        match self {
            // Der Text des Rust-Crates nennt dessen Build-Variable; in C kommt der Marker aus dem Makro.
            Failure::Marker(MarkerProblem::NotSetAtBuildTime)
            | Failure::Argument("marker_token") => {
                "no marker passed. Copy the marker from the developer dashboard into \
                 CRELA_LICENSE_MARKER(name, \"CRELA_SDKv2_...\"), pass it to \
                 crela_license_verify_or_exit and rebuild - without it the review rejects \
                 the upload (KO-10)."
                    .to_string()
            }
            Failure::Marker(p) => p.to_string(),
            Failure::Argument(name) => format!("invalid argument {name} (NULL or not UTF-8)"),
            Failure::License(e) => e.to_string(),
            Failure::ClaimTooLong => format!(
                "a licence claim is longer than {} bytes",
                CRELA_LICENSE_CLAIM_SIZE - 1
            ),
            Failure::Panic => "internal error".to_string(),
        }
    }
}

/// Liest einen Pflicht-String; NULL und ungültiges UTF-8 sind Argumentfehler.
///
/// # Safety
/// `p` ist NULL oder zeigt auf einen NUL-terminierten String.
unsafe fn required<'a>(p: *const c_char, name: &'static str) -> Result<&'a str, Failure> {
    optional(p, name)?.ok_or(Failure::Argument(name))
}

/// # Safety
/// `p` ist NULL oder zeigt auf einen NUL-terminierten String, der für `'a` gültig bleibt.
unsafe fn optional<'a>(p: *const c_char, name: &'static str) -> Result<Option<&'a str>, Failure> {
    if p.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(p)
        .to_str()
        .map(Some)
        .map_err(|_| Failure::Argument(name))
}

struct Request<'a> {
    tool_slug: &'a str,
    pubkey_hex: Option<&'a str>,
    cache_path: Option<&'a str>,
    device_fp: Option<&'a str>,
    allow_dev_mode: bool,
}

/// Marker zuerst, wie `crela_license::verify_or_exit`: ein Build ohne Marker scheitert immer gleich,
/// egal ob eine Lizenz da ist.
///
/// # Safety
/// `marker` ist NULL oder ein NUL-terminierter String.
unsafe fn check_marker_ptr(marker: *const c_char) -> Result<(), Failure> {
    check_marker(required(marker, "marker_token")?).map_err(Failure::Marker)
}

/// # Safety
/// `opts` ist NULL oder zeigt auf gültige Optionen.
unsafe fn request_from_options<'a>(
    opts: *const CrelaLicenseOptions,
) -> Result<Request<'a>, Failure> {
    let opts = opts.as_ref().ok_or(Failure::Argument("opts"))?;
    check_marker_ptr(opts.marker_token)?;
    Ok(Request {
        tool_slug: required(opts.tool_slug, "tool_slug")?,
        pubkey_hex: optional(opts.pubkey_hex, "pubkey_hex")?,
        cache_path: optional(opts.cache_path, "cache_path")?,
        device_fp: optional(opts.device_fp, "device_fp")?,
        allow_dev_mode: opts.allow_dev_mode != 0,
    })
}

/// # Safety
/// Beide Zeiger sind NULL oder NUL-terminierte Strings.
unsafe fn production_request<'a>(
    tool_slug: *const c_char,
    marker: *const c_char,
) -> Result<Request<'a>, Failure> {
    check_marker_ptr(marker)?;
    Ok(Request {
        tool_slug: required(tool_slug, "tool_slug")?,
        pubkey_hex: None,
        cache_path: None,
        device_fp: None,
        allow_dev_mode: false,
    })
}

fn run(req: Request<'_>) -> Result<LicenseClaims, Failure> {
    let verifier = match req.pubkey_hex {
        Some(hex) => LicenseVerifier::with_pubkey_hex(req.tool_slug, hex),
        None => LicenseVerifier::new(req.tool_slug),
    }
    .map_err(Failure::License)?;
    let verifier = match req.cache_path {
        Some(p) => verifier.with_cache_path(PathBuf::from(p)),
        None => verifier,
    };
    let verifier = match req.device_fp {
        Some(fp) => verifier.with_device_fp(fp),
        None => verifier,
    };
    let verifier = if req.allow_dev_mode {
        verifier
    } else {
        verifier.disallow_dev_mode()
    };
    verifier.verify().map_err(Failure::License)
}

fn copy_claim(dst: &mut [c_char; CRELA_LICENSE_CLAIM_SIZE], src: &str) -> Result<(), Failure> {
    let bytes = src.as_bytes();
    if bytes.len() >= CRELA_LICENSE_CLAIM_SIZE {
        return Err(Failure::ClaimTooLong);
    }
    for (d, s) in dst.iter_mut().zip(bytes) {
        *d = *s as c_char;
    }
    Ok(())
}

/// # Safety
/// `out` zeigt auf beschreibbaren Speicher für `CrelaLicenseClaims` (Inhalt egal).
unsafe fn write_claims(
    out: *mut CrelaLicenseClaims,
    claims: &LicenseClaims,
) -> Result<(), Failure> {
    let out = &mut *out;
    copy_claim(&mut out.sub, &claims.sub)?;
    copy_claim(&mut out.tool, &claims.tool)?;
    copy_claim(&mut out.fp, &claims.fp)?;
    out.iat = claims.iat;
    out.exp = claims.exp;
    out.grace = claims.grace;
    out.is_dev = claims.is_dev as i32;
    Ok(())
}

/// Führt die Prüfung ohne Panik über die Grenze aus und füllt `out` (falls nicht NULL).
fn verify_into<'a>(
    out: *mut CrelaLicenseClaims,
    request: impl FnOnce() -> Result<Request<'a>, Failure>,
) -> c_int {
    if !out.is_null() {
        // Bei jedem Fehler bleibt ein genullter Puffer zurück, nie ein halb gefüllter.
        unsafe { ptr::write_bytes(out, 0, 1) };
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let claims = run(request()?)?;
        if !out.is_null() {
            unsafe { write_claims(out, &claims) }?;
        }
        Ok::<(), Failure>(())
    }))
    .unwrap_or(Err(Failure::Panic));
    match result {
        Ok(()) => CRELA_LICENSE_OK,
        Err(f) => {
            if !out.is_null() {
                unsafe { ptr::write_bytes(out, 0, 1) };
            }
            f.code()
        }
    }
}

fn verify_or_exit_with<'a>(request: impl FnOnce() -> Result<Request<'a>, Failure>) {
    let result = catch_unwind(AssertUnwindSafe(|| run(request()?).map(|_| ())))
        .unwrap_or(Err(Failure::Panic));
    if let Err(f) = result {
        // writeln statt eprintln: eprintln panikt bei geschlossenem stderr, mitten in der C-Grenze.
        let _ = writeln!(std::io::stderr(), "crela-license: {}", f.message());
        std::process::exit(f.exit_code());
    }
}

/// # Safety
/// `tool_slug` und `marker_token` sind NULL oder NUL-terminierte Strings; `out_claims` ist NULL oder
/// zeigt auf Speicher für `crela_license_claims`.
#[no_mangle]
pub unsafe extern "C" fn crela_license_verify(
    tool_slug: *const c_char,
    marker_token: *const c_char,
    out_claims: *mut CrelaLicenseClaims,
) -> c_int {
    verify_into(out_claims, || production_request(tool_slug, marker_token))
}

/// # Safety
/// `opts` ist NULL oder zeigt auf gültige Optionen; `out_claims` wie bei `crela_license_verify`.
#[no_mangle]
pub unsafe extern "C" fn crela_license_verify_with(
    opts: *const CrelaLicenseOptions,
    out_claims: *mut CrelaLicenseClaims,
) -> c_int {
    verify_into(out_claims, || request_from_options(opts))
}

/// # Safety
/// Wie `crela_license_verify`.
#[no_mangle]
pub unsafe extern "C" fn crela_license_verify_or_exit(
    tool_slug: *const c_char,
    marker_token: *const c_char,
) {
    verify_or_exit_with(|| production_request(tool_slug, marker_token))
}

/// # Safety
/// Wie `crela_license_verify_with`.
#[no_mangle]
pub unsafe extern "C" fn crela_license_verify_with_or_exit(opts: *const CrelaLicenseOptions) {
    verify_or_exit_with(|| request_from_options(opts))
}

#[no_mangle]
pub extern "C" fn crela_license_error_code_name(code: c_int) -> *const c_char {
    let name: &'static CStr = match code {
        CRELA_LICENSE_OK => c"OK",
        CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA => c"NOT_LAUNCHED_FROM_CRELA",
        CRELA_LICENSE_E_INVALID_JWT_FORMAT => c"INVALID_JWT_FORMAT",
        CRELA_LICENSE_E_INVALID_SIGNATURE => c"INVALID_SIGNATURE",
        CRELA_LICENSE_E_EXPIRED => c"EXPIRED",
        CRELA_LICENSE_E_WRONG_TOOL => c"WRONG_TOOL",
        CRELA_LICENSE_E_WRONG_DEVICE => c"WRONG_DEVICE",
        CRELA_LICENSE_E_MISSING_CLAIM => c"MISSING_CLAIM",
        CRELA_LICENSE_E_INVALID_MARKER => c"INVALID_MARKER",
        CRELA_LICENSE_E_INVALID_PUBKEY => c"INVALID_PUBKEY",
        CRELA_LICENSE_E_INVALID_ARGUMENT => c"INVALID_ARGUMENT",
        CRELA_LICENSE_E_CLAIM_TOO_LONG => c"CLAIM_TOO_LONG",
        CRELA_LICENSE_E_INTERNAL => c"INTERNAL",
        _ => c"UNKNOWN",
    };
    name.as_ptr()
}

/// # Safety
/// `buf` ist NULL oder zeigt auf `len` beschreibbare Bytes.
#[no_mangle]
pub unsafe extern "C" fn crela_license_device_fingerprint(buf: *mut c_char, len: usize) -> usize {
    let fp = catch_unwind(crela_license::device_fingerprint).unwrap_or_default();
    let bytes = fp.as_bytes();
    if buf.is_null() || len == 0 {
        return bytes.len();
    }
    if len > bytes.len() {
        ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    } else {
        // Ein abgeschnittener Wert wäre eine falsche Maschinen-ID; lieber leer.
        *buf = 0;
    }
    bytes.len()
}

#[no_mangle]
pub extern "C" fn crela_license_age_signal() -> c_int {
    match catch_unwind(crela_license::age_signal).ok().flatten() {
        None => CRELA_LICENSE_AGE_NONE,
        Some(AgeBracket::Under13) => CRELA_LICENSE_AGE_UNDER_13,
        Some(AgeBracket::From13To15) => CRELA_LICENSE_AGE_13_15,
        Some(AgeBracket::From16To17) => CRELA_LICENSE_AGE_16_17,
        Some(AgeBracket::Adult) => CRELA_LICENSE_AGE_18_PLUS,
    }
}
