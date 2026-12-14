//! Gemeinsame Testfälle aller Lizenz-SDKs (shared/license.vectors.json, Vertrag in
//! docs/architecture/sdk.md, "Lizenzvertrag"), hier durch die C-Schnittstelle.

use std::ffi::{CStr, CString};
use std::ptr;

use crela_license_c::*;
use serial_test::serial;

fn read_json(name: &str) -> serde_json::Value {
    let path = format!("{}/../../shared/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn clear_env() {
    std::env::remove_var("CRELA_LICENSE_JWT");
    std::env::remove_var("CRELA_DEV_MODE");
    std::env::remove_var("CRELA_AGE_SIGNAL");
}

fn text(buf: &[std::ffi::c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
#[serial]
fn shared_license_vectors_through_the_c_abi() {
    let v = read_json("license.vectors.json");
    let tool = CString::new(v["tool"].as_str().unwrap()).unwrap();
    let pubkey = CString::new(v["pubkey_hex"].as_str().unwrap()).unwrap();
    let fp = CString::new(v["device_fp"].as_str().unwrap()).unwrap();
    let marker = CString::new("CRELA_SDKv2_vectortest").unwrap();
    let mut failures = Vec::new();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 34);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        clear_env();
        let dir = tempfile::tempdir().unwrap();
        let cache = dir
            .path()
            .join(format!("{}.jwt", v["tool"].as_str().unwrap()));
        if let Some(content) = case["cache"].as_str() {
            std::fs::write(&cache, content).unwrap();
        }
        if let Some(token) = case["env"].as_str() {
            std::env::set_var("CRELA_LICENSE_JWT", token);
        }
        let cache_c = CString::new(cache.to_str().unwrap()).unwrap();
        let opts = CrelaLicenseOptions {
            tool_slug: tool.as_ptr(),
            marker_token: marker.as_ptr(),
            pubkey_hex: pubkey.as_ptr(),
            cache_path: cache_c.as_ptr(),
            device_fp: fp.as_ptr(),
            allow_dev_mode: 0,
        };
        let mut claims = std::mem::MaybeUninit::<CrelaLicenseClaims>::uninit();
        let rc = unsafe { crela_license_verify_with(&opts, claims.as_mut_ptr()) };
        let rc_without_claims = unsafe { crela_license_verify_with(&opts, ptr::null_mut()) };
        let got = if rc == CRELA_LICENSE_OK {
            "ok".to_string()
        } else {
            unsafe { CStr::from_ptr(crela_license_error_code_name(rc)) }
                .to_str()
                .unwrap()
                .to_string()
        };
        let expect = case["expect"].as_str().unwrap();
        if got != expect {
            failures.push(format!("{id}: erwartet {expect}, bekommen {got} ({rc})"));
            continue;
        }
        if rc != rc_without_claims {
            failures.push(format!(
                "{id}: ohne Claims-Puffer {rc_without_claims} statt {rc}"
            ));
        }
        if let Some(want) = case.get("claims") {
            let c = unsafe { claims.assume_init() };
            let have = serde_json::json!({
                "sub": text(&c.sub), "tool": text(&c.tool), "fp": text(&c.fp),
                "iat": c.iat, "exp": c.exp, "grace": c.grace,
            });
            if &have != want {
                failures.push(format!("{id}: Claims {have} statt {want}"));
            }
            if c.is_dev != 0 {
                failures.push(format!("{id}: is_dev gesetzt"));
            }
        }
    }
    clear_env();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Die sieben Vertragscodes haben in der C-Schnittstelle dieselben Namen, in derselben Reihenfolge.
#[test]
fn contract_codes_are_the_first_seven_return_codes() {
    let v = read_json("license.vectors.json");
    let codes: Vec<&str> = v["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    for (i, want) in codes.iter().enumerate() {
        let code = -(i as i32 + 1);
        let name = unsafe { CStr::from_ptr(crela_license_error_code_name(code)) };
        assert_eq!(name.to_str().unwrap(), *want, "Code {code}");
    }
}

#[test]
#[serial]
fn age_signal_vectors_through_the_c_abi() {
    let v = read_json("age-signal.vectors.json");
    assert_eq!(v["env"], "CRELA_AGE_SIGNAL");
    clear_env();
    assert_eq!(crela_license_age_signal(), CRELA_LICENSE_AGE_NONE);
    let want = [
        CRELA_LICENSE_AGE_UNDER_13,
        CRELA_LICENSE_AGE_13_15,
        CRELA_LICENSE_AGE_16_17,
        CRELA_LICENSE_AGE_18_PLUS,
    ];
    let brackets = v["brackets"].as_array().unwrap();
    assert_eq!(brackets.len(), want.len());
    for (bracket, code) in brackets.iter().zip(want) {
        std::env::set_var("CRELA_AGE_SIGNAL", bracket.as_str().unwrap());
        assert_eq!(crela_license_age_signal(), code, "{bracket}");
    }
    for no_signal in [v["none"].as_str().unwrap(), "", "18+", "adult"] {
        std::env::set_var("CRELA_AGE_SIGNAL", no_signal);
        assert_eq!(
            crela_license_age_signal(),
            CRELA_LICENSE_AGE_NONE,
            "{no_signal:?}"
        );
    }
    clear_env();
}
