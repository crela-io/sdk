//! Crela License SDK - Rust / Tauri
//!
//! Required integration for tools on the Crela marketplace (paid and free).
//! The SDK reads a JWT signed by the Crela launcher, either from the
//! environment variable `CRELA_LICENSE_JWT` or from a shared cache file, and
//! verifies it offline against a compiled-in Ed25519 public key. No network
//! call happens.
//!
//! Typical use in the `lib.rs` of a Tauri app:
//!
//! ```ignore
//! pub fn run() {
//!     crela_license::verify_or_exit("my-tool", crela_license::CRELA_SDK_MARKER);
//!     tauri::Builder::default().run(/* ... */);
//! }
//! ```

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Per-tool marker (`CRELA_SDKv2_<base64url>`) that the Crela review agent
/// looks for inside the packaged binary (KO-10). The value is read from the
/// `CRELA_SDK_MARKER` environment variable at build time.
///
/// `#[no_mangle]` and `#[used]` keep LTO from dropping the symbol.
///
/// Read with `option_env!` rather than `env!` on purpose: `env!` would make
/// the crate impossible to compile without the build env set, and therefore
/// impossible to publish on crates.io (the publish verifies the tarball with
/// a real build), to document on docs.rs, or to test here. When the marker is
/// missing the value is empty and `verify_or_exit` aborts at startup with a
/// clear diagnosis; the KO-10 gate rejects such a build on submit anyway.
#[no_mangle]
#[used]
pub static CRELA_SDK_MARKER: &str = match option_env!("CRELA_SDK_MARKER") {
    Some(marker) => marker,
    None => "",
};

/// Prefix of every v2 marker. Same name as `CRELA_SDK_MARKER_PREFIX` in the
/// Node SDK and `SDK_MARKER_PREFIX_V2` on the review side.
pub const CRELA_SDK_MARKER_PREFIX: &str = "CRELA_SDKv2_";

/// Why a marker is unusable. Kept separate from `LicenseError` because this
/// is a build configuration problem on the developer side, not a licence one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MarkerProblem {
    /// `CRELA_SDK_MARKER` was not set at compile time.
    #[error(
        "CRELA_SDK_MARKER was not set at build time. Fetch the marker from \
         the developer dashboard, set it as an environment variable before \
         building and rebuild - without it the review rejects the upload \
         (KO-10)."
    )]
    NotSetAtBuildTime,
    /// Set, but not a v2 marker.
    #[error("invalid marker token (must start with CRELA_SDKv2_)")]
    WrongPrefix,
}

/// Checks the compiled-in marker before any licence is read at all.
pub fn check_marker(marker: &str) -> std::result::Result<(), MarkerProblem> {
    if marker.is_empty() {
        return Err(MarkerProblem::NotSetAtBuildTime);
    }
    if !marker.starts_with(CRELA_SDK_MARKER_PREFIX) {
        return Err(MarkerProblem::WrongPrefix);
    }
    Ok(())
}

/// Production public key for Ed25519 JWT verification against crela.io.
/// Injected at build time from `CRELA_LICENSE_PUBKEY_HEX`, e.g. for
/// self-hosted Crela instances. The default is the crela.io production key,
/// so standard builds work out of the box without every developer configuring
/// one.
///
/// Taken from the `x` field of the production CRELA_LICENSE_SIGNING_JWK,
/// base64url-decoded, as 32-byte hex.
const PRODUCTION_PUBKEY_HEX: &str =
    "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231";

const BUILD_TIME_PUBKEY_HEX: &str = match option_env!("CRELA_LICENSE_PUBKEY_HEX") {
    Some(v) => v,
    None => PRODUCTION_PUBKEY_HEX,
};

const SKEW_SECONDS: u64 = 300; // 5 Minuten Clock-Skew-Toleranz

#[derive(Debug, thiserror::Error)]
pub enum LicenseError {
    #[error("No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.")]
    NotLaunchedFromCrela,
    #[error("Malformed licence token")]
    InvalidJwtFormat,
    #[error("Licence signature could not be verified")]
    InvalidSignature,
    #[error("Licence has expired")]
    Expired,
    #[error("Licence was issued for a different tool (expected: {expected}, found: {found})")]
    WrongTool { expected: String, found: String },
    #[error("Licence is bound to a different device (it was copied from another machine)")]
    WrongDevice,
    #[error("Incomplete licence claims: {0}")]
    MissingClaim(&'static str),
    #[error("Ed25519 public key is missing or malformed (CRELA_LICENSE_PUBKEY_HEX not set?)")]
    InvalidPubkey,
    #[error("Could not determine the cache directory")]
    NoCacheDir,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("JSON decode error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, LicenseError>;

/// Successfully verified licence claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseClaims {
    /// Licence id (UUID from the Crela `licenses` table)
    pub sub: String,
    /// Tool-Slug
    pub tool: String,
    /// Device-Fingerprint
    pub fp: String,
    /// Unix timestamp, issued at
    #[serde(default)]
    pub iat: u64,
    /// Unix timestamp, expires at
    pub exp: u64,
    /// Grace period in seconds
    #[serde(default)]
    pub grace: u64,
    /// True when `CRELA_DEV_MODE=1` was active (verification skipped)
    #[serde(default)]
    pub is_dev: bool,
}

impl LicenseClaims {
    fn dev(tool: &str) -> Self {
        Self {
            sub: "dev-mode".to_string(),
            tool: tool.to_string(),
            fp: "dev-fingerprint".to_string(),
            iat: unix_now(),
            exp: unix_now() + 86_400,
            grace: 86_400,
            is_dev: true,
        }
    }
}

/// Verifier with a configurable public key and cache path, for tests.
pub struct LicenseVerifier {
    tool_slug: String,
    pubkey: VerifyingKey,
    cache_path: Option<PathBuf>,
    allow_dev_mode: bool,
    /// Override for the local device fingerprint (tests only). Normally it
    /// comes from machine_uid::get() - the same source the launcher uses.
    device_fp: Option<String>,
}

impl LicenseVerifier {
    /// Default constructor: the public key comes from the compiled-in value
    /// (`CRELA_LICENSE_PUBKEY_HEX` at build time).
    pub fn new(tool_slug: impl Into<String>) -> Result<Self> {
        Self::with_pubkey_hex(tool_slug, BUILD_TIME_PUBKEY_HEX)
    }

    /// Constructor with an explicit public key hex - useful for tests.
    pub fn with_pubkey_hex(tool_slug: impl Into<String>, pubkey_hex: &str) -> Result<Self> {
        if pubkey_hex.is_empty() {
            return Err(LicenseError::InvalidPubkey);
        }
        let bytes = hex::decode(pubkey_hex).map_err(|_| LicenseError::InvalidPubkey)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| LicenseError::InvalidPubkey)?;
        let pubkey = VerifyingKey::from_bytes(&arr).map_err(|_| LicenseError::InvalidPubkey)?;
        Ok(Self {
            tool_slug: tool_slug.into(),
            pubkey,
            cache_path: None,
            allow_dev_mode: true,
            device_fp: None,
        })
    }

    /// Override the cache file path (default: `<DATA_LOCAL>/crela/licenses/<slug>.jwt`).
    pub fn with_cache_path(mut self, path: PathBuf) -> Self {
        self.cache_path = Some(path);
        self
    }

    /// Override the local device fingerprint (tests only). Production uses
    /// machine_uid::get().
    pub fn with_device_fp(mut self, fp: impl Into<String>) -> Self {
        self.device_fp = Some(fp.into());
        self
    }

    /// Resolves the local device fingerprint from machine_uid::get() - the
    /// same value the launcher uses; an override wins if set (tests).
    fn resolve_device_fp(&self) -> Option<String> {
        if let Some(fp) = &self.device_fp {
            return Some(fp.clone());
        }
        machine_uid::get().ok()
    }

    /// Disable `CRELA_DEV_MODE=1`, e.g. for production builds.
    pub fn disallow_dev_mode(mut self) -> Self {
        self.allow_dev_mode = false;
        self
    }

    /// Verification order:
    /// 1. `CRELA_DEV_MODE=1` env -> return dev claims
    /// 2. `CRELA_LICENSE_JWT` env -> verify token
    /// 3. cache file (`<DATA_LOCAL>/crela/licenses/<slug>.jwt`) -> verify token
    /// 4. nothing found -> `NotLaunchedFromCrela`
    pub fn verify(&self) -> Result<LicenseClaims> {
        // Dev-Mode wird NUR in Debug-Builds beruecksichtigt. Ausgelieferte
        // (Release-)Tool-Binaries ignorieren CRELA_DEV_MODE komplett, damit ein
        // Endnutzer die Lizenzpruefung nicht per Umgebungsvariable aushebeln kann.
        if cfg!(debug_assertions)
            && self.allow_dev_mode
            && std::env::var("CRELA_DEV_MODE").ok().as_deref() == Some("1")
        {
            return Ok(LicenseClaims::dev(&self.tool_slug));
        }

        let token = self.resolve_token()?;
        let claims = self.verify_jwt(&token)?;

        if claims.tool != self.tool_slug {
            return Err(LicenseError::WrongTool {
                expected: self.tool_slug.clone(),
                found: claims.tool,
            });
        }

        let now = unix_now();
        // Erlaube SKEW_SECONDS Toleranz nach Ablauf (Clock-Skew)
        if claims.exp + SKEW_SECONDS < now {
            return Err(LicenseError::Expired);
        }

        // Geraetebindung: der fp-Claim muss zur lokalen Maschine passen, sonst
        // laesst sich ein gueltiges Token einfach auf beliebig viele Rechner
        // kopieren. Quelle ist machine_uid::get() (identisch zum Launcher).
        // Faellt die Ermittlung aus, wird fail-closed abgelehnt - ein vom
        // Launcher gestartetes Tool hat immer einen ermittelbaren machine_uid.
        match self.resolve_device_fp() {
            Some(local_fp) if local_fp.eq_ignore_ascii_case(&claims.fp) => {}
            _ => return Err(LicenseError::WrongDevice),
        }

        Ok(claims)
    }

    /// Convenience: on failure, write to stderr and exit(0xC1).
    pub fn verify_or_exit(&self) -> LicenseClaims {
        match self.verify() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("crela-license: {}", e);
                std::process::exit(0xC1);
            }
        }
    }

    fn resolve_token(&self) -> Result<String> {
        if let Ok(t) = std::env::var("CRELA_LICENSE_JWT") {
            if !t.is_empty() {
                return Ok(t);
            }
        }
        if let Some(t) = self.read_cache_file()? {
            return Ok(t);
        }
        Err(LicenseError::NotLaunchedFromCrela)
    }

    fn resolve_cache_path(&self) -> Result<PathBuf> {
        if let Some(p) = &self.cache_path {
            return Ok(p.clone());
        }
        let base = directories::BaseDirs::new()
            .ok_or(LicenseError::NoCacheDir)?
            .data_local_dir()
            .to_path_buf();
        Ok(base.join("crela").join("licenses").join(format!("{}.jwt", self.tool_slug)))
    }

    fn read_cache_file(&self) -> Result<Option<String>> {
        let path = self.resolve_cache_path()?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Ok(None);
        }
        Ok(Some(trimmed))
    }

    fn verify_jwt(&self, token: &str) -> Result<LicenseClaims> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(LicenseError::InvalidJwtFormat);
        }

        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload_bytes = b64.decode(parts[1])?;
        let sig_bytes = b64.decode(parts[2])?;

        if sig_bytes.len() != 64 {
            return Err(LicenseError::InvalidJwtFormat);
        }
        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| LicenseError::InvalidJwtFormat)?;
        let signature = Signature::from_bytes(&sig_arr);

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        // Streng wie Launcher und Server: lehnt schwache Schlüssel und nicht-kanonische
        // Signaturen ab.
        self.pubkey
            .verify_strict(signing_input.as_bytes(), &signature)
            .map_err(|_| LicenseError::InvalidSignature)?;

        // Vertrag Punkt 4: die Nutzlast ist ein JSON-Objekt; sub, tool und fp sind nicht leere
        // Strings, exp eine nicht negative ganze Zahl. iat und grace mit falschem Typ zählen als 0.
        let raw: serde_json::Value = serde_json::from_slice(&payload_bytes)?;
        let raw = raw.as_object().ok_or(LicenseError::InvalidJwtFormat)?;
        let text = |name: &'static str| -> Result<String> {
            match raw.get(name).and_then(|v| v.as_str()) {
                Some(v) if !v.is_empty() => Ok(v.to_string()),
                _ => Err(LicenseError::MissingClaim(name)),
            }
        };
        let unsigned = |name: &str| raw.get(name).and_then(|v| v.as_u64());
        Ok(LicenseClaims {
            sub: text("sub")?,
            tool: text("tool")?,
            fp: text("fp")?,
            iat: unsigned("iat").unwrap_or(0),
            exp: unsigned("exp").ok_or(LicenseError::MissingClaim("exp"))?,
            grace: unsigned("grace").unwrap_or(0),
            is_dev: false,
        })
    }
}

/// Top-level convenience: verifies, and exits on failure.
pub fn verify_or_exit(tool_slug: &str, marker_token: &str) -> LicenseClaims {
    // `marker_token` ist vor allem fuer die Build-Time-Embedding-Pflicht da
    // (KO-10 sucht den String im Binary). Hier pruefen wir nur, ob ueberhaupt
    // ein brauchbarer Marker einkompiliert wurde.
    if let Err(problem) = check_marker(marker_token) {
        eprintln!("crela-license: {}", problem);
        std::process::exit(0xC2);
    }
    match LicenseVerifier::new(tool_slug) {
        Ok(v) => v.verify_or_exit(),
        Err(e) => {
            eprintln!("crela-license: {}", e);
            std::process::exit(0xC1);
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The device id the licence is bound to (the `fp` claim): MachineGuid on Windows, IOPlatformUUID
/// on macOS, machine-id on Linux. Empty when the id cannot be read; the licence check then fails.
pub fn device_fingerprint() -> String {
    machine_uid::get().unwrap_or_default()
}

/// Age brackets of California's Digital Age Assurance Act (Civ. Code § 1798.501 (a)(2)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeBracket {
    Under13,
    From13To15,
    From16To17,
    Adult,
}

impl AgeBracket {
    /// All brackets, youngest first.
    pub const ALL: [AgeBracket; 4] = [AgeBracket::Under13, AgeBracket::From13To15, AgeBracket::From16To17, AgeBracket::Adult];

    /// Value as the launcher writes it to `CRELA_AGE_SIGNAL`.
    pub fn as_str(self) -> &'static str {
        match self {
            AgeBracket::Under13 => "under-13",
            AgeBracket::From13To15 => "13-15",
            AgeBracket::From16To17 => "16-17",
            AgeBracket::Adult => "18-plus",
        }
    }

    /// Parses a value of `CRELA_AGE_SIGNAL`; "none" and unknown values give `None`.
    pub fn from_signal(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.as_str() == value)
    }
}

/// Age signal from the Crela Launcher (California Digital Age Assurance Act, in force from
/// January 1, 2027). The launcher asks the operating system for the age bracket of the device's
/// primary user and hands the latest answer to your tool at every start in `CRELA_AGE_SIGNAL`.
/// Call this when your tool starts. `None` means there is no signal: the operating system gave
/// none (Linux, Windows without the age API, no age on the account), or the tool was not started
/// by the launcher.
pub fn age_signal() -> Option<AgeBracket> {
    std::env::var("CRELA_AGE_SIGNAL").ok().and_then(|v| AgeBracket::from_signal(&v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use serial_test::serial;
    use tempfile::tempdir;

    fn make_keypair() -> (SigningKey, String) {
        let mut csprng = rand::rngs::OsRng;
        let sk = SigningKey::generate(&mut csprng);
        let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
        (sk, pubkey_hex)
    }

    fn make_jwt(sk: &SigningKey, payload: serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT" });
        let header_b64 = b64.encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = b64.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let sig = sk.sign(signing_input.as_bytes());
        let sig_b64 = b64.encode(sig.to_bytes());
        format!("{}.{}.{}", header_b64, payload_b64, sig_b64)
    }

    fn valid_payload(tool: &str) -> serde_json::Value {
        serde_json::json!({
            "iss": "crela.io",
            "sub": "license-uuid-123",
            "tool": tool,
            "fp": "test-fingerprint",
            "iat": unix_now() - 60,
            "exp": unix_now() + 3600,
            "grace": 604800,
        })
    }

    fn clear_env() {
        std::env::remove_var("CRELA_LICENSE_JWT");
        std::env::remove_var("CRELA_DEV_MODE");
    }

    #[test]
    #[serial]
    fn env_handoff_valid_jwt_succeeds() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let jwt = make_jwt(&sk, valid_payload("my-tool"));
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_device_fp("test-fingerprint")
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let claims = v.verify().unwrap();
        assert_eq!(claims.tool, "my-tool");
        assert_eq!(claims.sub, "license-uuid-123");
        assert!(!claims.is_dev);
        clear_env();
    }

    #[test]
    #[serial]
    fn cache_file_fallback_when_no_env() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let jwt = make_jwt(&sk, valid_payload("my-tool"));
        let dir = tempdir().unwrap();
        let cache = dir.path().join("my-tool.jwt");
        std::fs::write(&cache, &jwt).unwrap();

        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_device_fp("test-fingerprint")
            .with_cache_path(cache);
        let claims = v.verify().unwrap();
        assert_eq!(claims.tool, "my-tool");
        clear_env();
    }

    #[test]
    #[serial]
    fn wrong_tool_slug_fails() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let jwt = make_jwt(&sk, valid_payload("other-tool"));
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::WrongTool { .. }));
        clear_env();
    }

    /// Strenge Prüfung wie Launcher und Server (`verify_strict`): Ein schwacher Schlüssel
    /// kleiner Ordnung (hier der Neutralpunkt) mit R = Neutralpunkt und s = 0 besteht die
    /// einfache Gleichung für jede Nachricht, darf aber nie als gültig durchgehen.
    #[test]
    #[serial]
    fn weak_key_signature_is_rejected() {
        clear_env();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let header_b64 = b64.encode(serde_json::to_vec(&serde_json::json!({ "alg": "EdDSA", "typ": "JWT" })).unwrap());
        let payload_b64 = b64.encode(serde_json::to_vec(&valid_payload("my-tool")).unwrap());
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&identity);
        let jwt = format!("{}.{}.{}", header_b64, payload_b64, b64.encode(sig));
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &hex::encode(identity))
            .unwrap()
            .with_device_fp("test-fingerprint")
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::InvalidSignature));
        clear_env();
    }

    #[test]
    #[serial]
    fn expired_jwt_fails_outside_grace() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let mut payload = valid_payload("my-tool");
        payload["exp"] = serde_json::json!(unix_now() - 1000); // weit ueber Skew abgelaufen
        let jwt = make_jwt(&sk, payload);
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::Expired));
        clear_env();
    }

    #[test]
    #[serial]
    fn expired_within_skew_succeeds() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let mut payload = valid_payload("my-tool");
        payload["exp"] = serde_json::json!(unix_now() - 60); // 60s abgelaufen, aber innerhalb Skew
        let jwt = make_jwt(&sk, payload);
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_device_fp("test-fingerprint")
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        v.verify().expect("Token innerhalb Skew sollte gueltig sein");
        clear_env();
    }

    #[test]
    #[serial]
    fn invalid_signature_fails() {
        clear_env();
        let (sk, _pubkey_hex) = make_keypair();
        let (_, wrong_pubkey_hex) = make_keypair();
        let jwt = make_jwt(&sk, valid_payload("my-tool"));
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &wrong_pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::InvalidSignature));
        clear_env();
    }

    #[test]
    #[serial]
    fn dev_mode_skips_verification() {
        clear_env();
        std::env::set_var("CRELA_DEV_MODE", "1");

        let (_, pubkey_hex) = make_keypair();
        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let claims = v.verify().unwrap();
        assert!(claims.is_dev);
        assert_eq!(claims.tool, "my-tool");
        clear_env();
    }

    #[test]
    #[serial]
    fn no_jwt_anywhere_returns_not_launched_from_crela() {
        clear_env();
        let (_, pubkey_hex) = make_keypair();
        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::NotLaunchedFromCrela));
        clear_env();
    }

    #[test]
    #[serial]
    fn malformed_jwt_fails() {
        clear_env();
        let (_, pubkey_hex) = make_keypair();
        std::env::set_var("CRELA_LICENSE_JWT", "this.is.not-a-real-jwt!!");

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::Base64(_) | LicenseError::InvalidJwtFormat));
        clear_env();
    }

    #[test]
    #[serial]
    fn empty_env_falls_through_to_cache() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let jwt = make_jwt(&sk, valid_payload("my-tool"));
        std::env::set_var("CRELA_LICENSE_JWT", ""); // explizit leer

        let dir = tempdir().unwrap();
        let cache = dir.path().join("my-tool.jwt");
        std::fs::write(&cache, &jwt).unwrap();

        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_device_fp("test-fingerprint")
            .with_cache_path(cache);
        let claims = v.verify().unwrap();
        assert_eq!(claims.tool, "my-tool");
        clear_env();
    }

    #[test]
    #[serial]
    fn dev_mode_disallowed_when_explicitly_disabled() {
        clear_env();
        std::env::set_var("CRELA_DEV_MODE", "1");

        let (_, pubkey_hex) = make_keypair();
        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .disallow_dev_mode()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::NotLaunchedFromCrela));
        clear_env();
    }

    #[test]
    fn marker_has_correct_prefix_when_set() {
        // Ohne gesetzte Build-Env ist der Marker leer - das ist der legitime
        // "noch nicht konfiguriert"-Zustand, damit das Crate ueberhaupt
        // kompiliert (crates.io verifiziert den Tarball mit einem Build).
        if CRELA_SDK_MARKER.is_empty() {
            return;
        }
        assert!(
            CRELA_SDK_MARKER.starts_with(CRELA_SDK_MARKER_PREFIX),
            "CRELA_SDK_MARKER muss mit dem v2-Prefix beginnen, war: {}",
            CRELA_SDK_MARKER
        );
    }

    #[test]
    fn unset_marker_is_reported_as_missing_not_as_invalid() {
        // Der haeufigste Developer-Fehler: vergessen, CRELA_SDK_MARKER vor dem
        // Build zu setzen. Das muss eine eigene Diagnose geben, nicht die
        // irrefuehrende Meldung "ungueltiger Marker".
        assert_eq!(check_marker(""), Err(MarkerProblem::NotSetAtBuildTime));
    }

    #[test]
    fn wrong_prefix_is_reported_as_invalid() {
        assert_eq!(check_marker("nope"), Err(MarkerProblem::WrongPrefix));
        assert_eq!(check_marker("CRELA_SDKv1_abc"), Err(MarkerProblem::WrongPrefix));
    }

    #[test]
    fn valid_marker_passes() {
        assert_eq!(check_marker("CRELA_SDKv2_abc123"), Ok(()));
    }

    /// Liefert genau den Wert, an den der Launcher die Lizenz bindet (Vertrag Punkt 5).
    #[test]
    #[serial]
    fn fingerprint_is_the_machine_id_the_check_uses() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let fp = device_fingerprint();
        assert!(!fp.is_empty());
        let mut payload = valid_payload("fp-tool");
        payload["fp"] = serde_json::json!(fp);
        std::env::set_var("CRELA_LICENSE_JWT", make_jwt(&sk, payload));
        let dir = tempdir().unwrap();
        let claims = LicenseVerifier::with_pubkey_hex("fp-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("none.jwt"))
            .disallow_dev_mode()
            .verify()
            .unwrap();
        assert_eq!(claims.fp, fp);
        clear_env();
    }

    fn error_code(e: &LicenseError) -> &'static str {
        match e {
            LicenseError::NotLaunchedFromCrela => "NOT_LAUNCHED_FROM_CRELA",
            LicenseError::InvalidJwtFormat | LicenseError::Base64(_) | LicenseError::Json(_) => "INVALID_JWT_FORMAT",
            LicenseError::InvalidSignature => "INVALID_SIGNATURE",
            LicenseError::Expired => "EXPIRED",
            LicenseError::WrongTool { .. } => "WRONG_TOOL",
            LicenseError::WrongDevice => "WRONG_DEVICE",
            LicenseError::MissingClaim(_) => "MISSING_CLAIM",
            other => panic!("unerwarteter Fehler: {other}"),
        }
    }

    /// Gemeinsame Testfälle aller Lizenz-SDKs (shared/license.vectors.json, E-0170).
    #[test]
    #[serial]
    fn shared_license_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../shared/license.vectors.json")).unwrap();
        let tool = v["tool"].as_str().unwrap();
        let mut failures = Vec::new();
        for case in v["cases"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            clear_env();
            let dir = tempdir().unwrap();
            let cache = dir.path().join(format!("{tool}.jwt"));
            if let Some(text) = case["cache"].as_str() {
                std::fs::write(&cache, text).unwrap();
            }
            if let Some(token) = case["env"].as_str() {
                std::env::set_var("CRELA_LICENSE_JWT", token);
            }
            let res = LicenseVerifier::with_pubkey_hex(tool, v["pubkey_hex"].as_str().unwrap())
                .unwrap()
                .with_cache_path(cache)
                .with_device_fp(v["device_fp"].as_str().unwrap())
                .disallow_dev_mode()
                .verify();
            let got = match &res {
                Ok(_) => "ok",
                Err(e) => error_code(e),
            };
            if got != case["expect"].as_str().unwrap() {
                failures.push(format!("{id}: erwartet {}, bekommen {got}", case["expect"]));
                continue;
            }
            if let (Ok(c), Some(want)) = (&res, case.get("claims")) {
                let mut have = serde_json::to_value(c).unwrap();
                assert_eq!(have["is_dev"], serde_json::json!(false), "{id}");
                have.as_object_mut().unwrap().remove("is_dev");
                if &have != want {
                    failures.push(format!("{id}: Claims {have} statt {want}"));
                }
            }
        }
        clear_env();
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    #[serial]
    fn copied_token_on_other_device_is_rejected() {
        // Token ist an fp "device-A" gebunden; die App laeuft auf "device-B"
        // (Lizenz wurde auf eine fremde Maschine kopiert).
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let mut payload = valid_payload("my-tool");
        payload["fp"] = serde_json::json!("device-A");
        let jwt = make_jwt(&sk, payload);
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_device_fp("device-B")
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let err = v.verify().unwrap_err();
        assert!(matches!(err, LicenseError::WrongDevice), "erwartet WrongDevice, war: {err:?}");
        clear_env();
    }

    #[test]
    #[serial]
    fn matching_device_fp_succeeds() {
        clear_env();
        let (sk, pubkey_hex) = make_keypair();
        let mut payload = valid_payload("my-tool");
        payload["fp"] = serde_json::json!("device-A");
        let jwt = make_jwt(&sk, payload);
        std::env::set_var("CRELA_LICENSE_JWT", &jwt);

        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_device_fp("device-A")
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let claims = v.verify().expect("gleicher fp muss durchgehen");
        assert_eq!(claims.fp, "device-A");
        clear_env();
    }

    #[test]
    #[serial]
    fn dev_mode_only_honored_in_debug_builds() {
        // CRELA_DEV_MODE darf nur in Debug-Builds greifen; in Release wird es ignoriert.
        clear_env();
        std::env::set_var("CRELA_DEV_MODE", "1");
        let (_, pubkey_hex) = make_keypair();
        let dir = tempdir().unwrap();
        let v = LicenseVerifier::with_pubkey_hex("my-tool", &pubkey_hex)
            .unwrap()
            .with_cache_path(dir.path().join("nonexistent.jwt"));
        let res = v.verify();
        if cfg!(debug_assertions) {
            assert!(res.unwrap().is_dev, "Debug-Build: dev-mode aktiv");
        } else {
            // Release: dev-mode ignoriert -> kein Token -> NotLaunchedFromCrela
            assert!(matches!(res.unwrap_err(), LicenseError::NotLaunchedFromCrela));
        }
        clear_env();
    }

    /// Gemeinsame Testvektoren mit dem Launcher und dem Node-SDK.
    #[test]
    fn age_signal_names_match_the_launcher() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../shared/age-signal.vectors.json")).unwrap();
        let names: Vec<&str> = AgeBracket::ALL.iter().map(|b| b.as_str()).collect();
        assert_eq!(serde_json::json!(names), v["brackets"]);
        for bracket in AgeBracket::ALL {
            assert_eq!(AgeBracket::from_signal(bracket.as_str()), Some(bracket));
        }
        assert_eq!(AgeBracket::from_signal(v["none"].as_str().unwrap()), None);
        assert_eq!(AgeBracket::from_signal(""), None);
    }

    #[test]
    #[serial]
    fn age_signal_reads_the_launcher_variable() {
        std::env::set_var("CRELA_AGE_SIGNAL", "16-17");
        assert_eq!(age_signal(), Some(AgeBracket::From16To17));
        std::env::set_var("CRELA_AGE_SIGNAL", "none");
        assert_eq!(age_signal(), None);
        std::env::remove_var("CRELA_AGE_SIGNAL");
        assert_eq!(age_signal(), None);
    }
}
