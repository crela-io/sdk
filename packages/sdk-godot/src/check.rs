//! Brücke ohne Godot-Typen, damit sie ohne laufende Engine testbar ist.

use crela_license::{check_marker, LicenseClaims, LicenseError, LicenseVerifier};

/// Fehler der Prüfung: Code wie in `shared/license.vectors.json` und englische Meldung.
#[derive(Debug)]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
}

/// Prüft erst den Marker, dann die Lizenz (Vertrag in docs/architecture/sdk.md).
pub fn check(verifier: &LicenseVerifier, marker: &str) -> Result<LicenseClaims, Failure> {
    if let Err(problem) = check_marker(marker) {
        return Err(Failure { code: "INVALID_MARKER", message: problem.to_string() });
    }
    verifier.verify().map_err(|e| Failure { code: code_of(&e), message: e.to_string() })
}

/// Code eines Fehlers des Crates, gleich benannt in allen SDKs.
pub fn code_of(e: &LicenseError) -> &'static str {
    match e {
        LicenseError::NotLaunchedFromCrela | LicenseError::NoCacheDir | LicenseError::Io(_) => "NOT_LAUNCHED_FROM_CRELA",
        LicenseError::InvalidJwtFormat | LicenseError::Base64(_) | LicenseError::Json(_) => "INVALID_JWT_FORMAT",
        LicenseError::InvalidSignature => "INVALID_SIGNATURE",
        LicenseError::Expired => "EXPIRED",
        LicenseError::WrongTool { .. } => "WRONG_TOOL",
        LicenseError::WrongDevice => "WRONG_DEVICE",
        LicenseError::MissingClaim(_) => "MISSING_CLAIM",
        LicenseError::InvalidPubkey => "INVALID_PUBKEY",
    }
}

/// Exit-Code wie bei allen SDKs: 0xC2 für einen unbrauchbaren Marker, sonst 0xC1.
pub fn exit_code(code: &str) -> i32 {
    if code == "INVALID_MARKER" { 0xC2 } else { 0xC1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crela_license::LicenseVerifier;
    use serial_test::serial;

    /// Gemeinsame Testfälle aller Lizenz-SDKs (shared/license.vectors.json, K-LIZENZ-9).
    #[test]
    #[serial]
    fn shared_license_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../shared/license.vectors.json")).unwrap();
        let tool = v["tool"].as_str().unwrap();
        let mut failures = Vec::new();
        for case in v["cases"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            std::env::remove_var("CRELA_LICENSE_JWT");
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join(format!("{tool}.jwt"));
            if let Some(text) = case["cache"].as_str() {
                std::fs::write(&cache, text).unwrap();
            }
            if let Some(token) = case["env"].as_str() {
                std::env::set_var("CRELA_LICENSE_JWT", token);
            }
            let verifier = LicenseVerifier::with_pubkey_hex(tool, v["pubkey_hex"].as_str().unwrap())
                .unwrap()
                .with_cache_path(cache)
                .with_device_fp(v["device_fp"].as_str().unwrap())
                .disallow_dev_mode();
            let result = check(&verifier, "CRELA_SDKv2_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            let got = match &result {
                Ok(_) => "ok",
                Err(f) => f.code,
            };
            if got != case["expect"].as_str().unwrap() {
                failures.push(format!("{id}: erwartet {}, bekommen {got}", case["expect"]));
            } else if let (Ok(c), Some(want)) = (&result, case.get("claims")) {
                let have = serde_json::json!({
                    "sub": c.sub, "tool": c.tool, "fp": c.fp, "iat": c.iat, "exp": c.exp, "grace": c.grace,
                });
                if &have != want {
                    failures.push(format!("{id}: Claims {have} statt {want}"));
                }
            }
        }
        std::env::remove_var("CRELA_LICENSE_JWT");
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn marker_ohne_praefix_ist_invalid_marker() {
        let verifier = LicenseVerifier::new("x").unwrap();
        assert_eq!(check(&verifier, "nope").unwrap_err().code, "INVALID_MARKER");
    }

    #[test]
    fn exit_codes_wie_alle_sdks() {
        assert_eq!(exit_code("INVALID_MARKER"), 0xC2);
        assert_eq!(exit_code("WRONG_DEVICE"), 0xC1);
    }
}
