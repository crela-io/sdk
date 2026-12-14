//! Verhalten der C-Schnittstelle über die Vertragsfälle hinaus: Nullzeiger, Puffergrenzen,
//! Produktions-Voreinstellungen, Exit-Codes und Übereinstimmung mit include/crela_license.h.

use std::ffi::{c_char, CStr, CString};
use std::process::Command;
use std::ptr;

use base64::Engine;
use crela_license_c::*;
use ed25519_dalek::{Signer, SigningKey};
use serial_test::serial;
use sha2::{Digest, Sha256};

const VECTOR_PUBKEY: &str = "a036c3125d2ea1d43d3c04bc2c0349e2465619ce96fb5df07db5eece3be8cd87";
const MARKER: &str = "CRELA_SDKv2_abitest";

/// Token mit dem Testschlüssel der gemeinsamen Testfälle (Seed wie scripts/build-license-vectors.mjs).
fn token(payload: serde_json::Value) -> String {
    let seed: [u8; 32] = Sha256::digest(b"crela-license-vectors-v1").into();
    let key = SigningKey::from_bytes(&seed);
    assert_eq!(hex_of(key.verifying_key().as_bytes()), VECTOR_PUBKEY);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let input = format!(
        "{}.{}",
        b64.encode(r#"{"alg":"EdDSA","typ":"JWT"}"#),
        b64.encode(payload.to_string())
    );
    format!(
        "{input}.{}",
        b64.encode(key.sign(input.as_bytes()).to_bytes())
    )
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn payload(tool: &str, fp: &str) -> serde_json::Value {
    serde_json::json!({ "sub": "license-abi-1", "tool": tool, "fp": fp, "iat": 1765584000u64, "exp": 4102444800u64, "grace": 604800 })
}

fn clear_env() {
    std::env::remove_var("CRELA_LICENSE_JWT");
    std::env::remove_var("CRELA_DEV_MODE");
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn name(code: i32) -> String {
    unsafe { CStr::from_ptr(crela_license_error_code_name(code)) }
        .to_str()
        .unwrap()
        .to_string()
}

/// Optionen mit Testschlüssel und leerem Cache; die CStrings müssen den Aufruf überleben.
struct Opts {
    _keep: Vec<CString>,
    _dir: tempfile::TempDir,
    opts: CrelaLicenseOptions,
}

fn opts(tool: &str, device_fp: Option<&str>) -> Opts {
    let dir = tempfile::tempdir().unwrap();
    let keep = vec![
        c(tool),
        c(MARKER),
        c(VECTOR_PUBKEY),
        c(dir.path().join("none.jwt").to_str().unwrap()),
        c(device_fp.unwrap_or("")),
    ];
    let opts = CrelaLicenseOptions {
        tool_slug: keep[0].as_ptr(),
        marker_token: keep[1].as_ptr(),
        pubkey_hex: keep[2].as_ptr(),
        cache_path: keep[3].as_ptr(),
        device_fp: if device_fp.is_some() {
            keep[4].as_ptr()
        } else {
            ptr::null()
        },
        allow_dev_mode: 0,
    };
    Opts {
        _keep: keep,
        _dir: dir,
        opts,
    }
}

fn verify_with(o: &CrelaLicenseOptions, out: *mut CrelaLicenseClaims) -> i32 {
    unsafe { crela_license_verify_with(o, out) }
}

#[test]
fn null_pointers_are_invalid_arguments() {
    let marker = c(MARKER);
    let tool = c("t");
    unsafe {
        assert_eq!(
            crela_license_verify(ptr::null(), marker.as_ptr(), ptr::null_mut()),
            CRELA_LICENSE_E_INVALID_ARGUMENT
        );
        assert_eq!(
            crela_license_verify(tool.as_ptr(), ptr::null(), ptr::null_mut()),
            CRELA_LICENSE_E_INVALID_ARGUMENT
        );
        assert_eq!(
            crela_license_verify_with(ptr::null(), ptr::null_mut()),
            CRELA_LICENSE_E_INVALID_ARGUMENT
        );
    }
    let mut o = opts("t", None);
    o.opts.tool_slug = ptr::null();
    assert_eq!(
        verify_with(&o.opts, ptr::null_mut()),
        CRELA_LICENSE_E_INVALID_ARGUMENT
    );
    let mut o = opts("t", None);
    o.opts.marker_token = ptr::null();
    assert_eq!(
        verify_with(&o.opts, ptr::null_mut()),
        CRELA_LICENSE_E_INVALID_ARGUMENT
    );
}

#[test]
fn non_utf8_strings_are_invalid_arguments() {
    let bad = [0xffu8, 0xfe, 0];
    let mut o = opts("t", None);
    o.opts.tool_slug = bad.as_ptr() as *const c_char;
    assert_eq!(
        verify_with(&o.opts, ptr::null_mut()),
        CRELA_LICENSE_E_INVALID_ARGUMENT
    );
}

/// Der Marker wird vor jeder Lizenz geprüft, auch wenn gar kein Token da ist.
#[test]
#[serial]
fn marker_is_checked_before_the_licence() {
    clear_env();
    for marker in ["", "CRELA_SDKv1_old", "nope"] {
        let m = c(marker);
        let mut o = opts("t", None);
        o.opts.marker_token = m.as_ptr();
        assert_eq!(
            verify_with(&o.opts, ptr::null_mut()),
            CRELA_LICENSE_E_INVALID_MARKER,
            "{marker:?}"
        );
        let tool = c("t");
        assert_eq!(
            unsafe { crela_license_verify(tool.as_ptr(), m.as_ptr(), ptr::null_mut()) },
            CRELA_LICENSE_E_INVALID_MARKER
        );
    }
}

#[test]
fn malformed_pubkey_is_reported() {
    for key in [
        "",
        "abcd",
        "zz36c3125d2ea1d43d3c04bc2c0349e2465619ce96fb5df07db5eece3be8cd87",
    ] {
        let k = c(key);
        let mut o = opts("t", None);
        o.opts.pubkey_hex = k.as_ptr();
        assert_eq!(
            verify_with(&o.opts, ptr::null_mut()),
            CRELA_LICENSE_E_INVALID_PUBKEY,
            "{key:?}"
        );
    }
}

#[test]
#[serial]
fn claims_are_zeroed_on_failure() {
    clear_env();
    let o = opts("t", None);
    let mut claims: CrelaLicenseClaims = unsafe { std::mem::zeroed() };
    claims.sub[0] = b'x' as c_char;
    claims.exp = 7;
    claims.is_dev = 1;
    assert_eq!(
        verify_with(&o.opts, &mut claims),
        CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA
    );
    assert_eq!((claims.sub[0], claims.exp, claims.is_dev), (0, 0, 0));
}

#[test]
#[serial]
fn claim_longer_than_the_buffer_is_an_error_only_with_a_buffer() {
    clear_env();
    let mut p = payload("t", "fp-1");
    p["sub"] = serde_json::json!("s".repeat(CRELA_LICENSE_CLAIM_SIZE));
    std::env::set_var("CRELA_LICENSE_JWT", token(p));
    let o = opts("t", Some("fp-1"));
    assert_eq!(verify_with(&o.opts, ptr::null_mut()), CRELA_LICENSE_OK);
    let mut claims: CrelaLicenseClaims = unsafe { std::mem::zeroed() };
    assert_eq!(
        verify_with(&o.opts, &mut claims),
        CRELA_LICENSE_E_CLAIM_TOO_LONG
    );
    assert_eq!(claims.sub[0], 0);

    let mut p = payload("t", "fp-1");
    p["sub"] = serde_json::json!("s".repeat(CRELA_LICENSE_CLAIM_SIZE - 1));
    std::env::set_var("CRELA_LICENSE_JWT", token(p));
    assert_eq!(verify_with(&o.opts, &mut claims), CRELA_LICENSE_OK);
    assert_eq!(
        unsafe { CStr::from_ptr(claims.sub.as_ptr()) }
            .to_bytes()
            .len(),
        CRELA_LICENSE_CLAIM_SIZE - 1
    );
    clear_env();
}

/// Ohne device_fp gilt die echte Maschinen-ID, dieselbe, die crela_license_device_fingerprint liefert.
/// Ist sie nicht lesbar (Container ohne /etc/machine-id), ist der Wert leer und die Prüfung lehnt ab.
#[test]
#[serial]
fn default_device_is_this_machine() {
    clear_env();
    let needed = unsafe { crela_license_device_fingerprint(ptr::null_mut(), 0) };
    let mut buf = vec![b'x' as c_char; needed + 1];
    assert_eq!(
        unsafe { crela_license_device_fingerprint(buf.as_mut_ptr(), buf.len()) },
        needed
    );
    let fp = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(fp, crela_license::device_fingerprint());
    if needed == 0 {
        let o = opts("t", None);
        std::env::set_var("CRELA_LICENSE_JWT", token(payload("t", "any-device")));
        assert_eq!(
            verify_with(&o.opts, ptr::null_mut()),
            CRELA_LICENSE_E_WRONG_DEVICE
        );
        clear_env();
        return;
    }

    let mut small = vec![b'x' as c_char; needed];
    assert_eq!(
        unsafe { crela_license_device_fingerprint(small.as_mut_ptr(), small.len()) },
        needed
    );
    assert_eq!(
        small[0], 0,
        "zu kleiner Puffer bekommt keinen abgeschnittenen Wert"
    );

    let o = opts("t", None);
    std::env::set_var("CRELA_LICENSE_JWT", token(payload("t", &fp.to_uppercase())));
    let mut claims: CrelaLicenseClaims = unsafe { std::mem::zeroed() };
    assert_eq!(verify_with(&o.opts, &mut claims), CRELA_LICENSE_OK);
    std::env::set_var("CRELA_LICENSE_JWT", token(payload("t", "other-device")));
    assert_eq!(
        verify_with(&o.opts, &mut claims),
        CRELA_LICENSE_E_WRONG_DEVICE
    );
    clear_env();
}

/// crela_license_verify nimmt den einkompilierten Produktionsschlüssel: Ein Token mit dem
/// Testschlüssel fällt durch, ohne Token kommt NOT_LAUNCHED_FROM_CRELA.
#[test]
#[serial]
fn production_verify_uses_the_compiled_in_key() {
    clear_env();
    let tool = c("crela-c-abi-test-no-cache-file");
    let marker = c(MARKER);
    let fp = crela_license::device_fingerprint();
    let rc = unsafe { crela_license_verify(tool.as_ptr(), marker.as_ptr(), ptr::null_mut()) };
    assert_eq!(rc, CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA);
    std::env::set_var(
        "CRELA_LICENSE_JWT",
        token(payload("crela-c-abi-test-no-cache-file", &fp)),
    );
    let rc = unsafe { crela_license_verify(tool.as_ptr(), marker.as_ptr(), ptr::null_mut()) };
    assert_eq!(rc, CRELA_LICENSE_E_INVALID_SIGNATURE);
    clear_env();
}

/// Dev-Modus nur mit allow_dev_mode und nur in einem Debug-Build der Bibliothek; die
/// Produktionsfunktion ignoriert ihn immer.
#[test]
#[serial]
fn dev_mode_needs_the_option_and_a_debug_build() {
    clear_env();
    std::env::set_var("CRELA_DEV_MODE", "1");
    let mut o = opts("t", None);
    let mut claims: CrelaLicenseClaims = unsafe { std::mem::zeroed() };
    assert_eq!(
        verify_with(&o.opts, &mut claims),
        CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA
    );
    o.opts.allow_dev_mode = 1;
    let rc = verify_with(&o.opts, &mut claims);
    if cfg!(debug_assertions) {
        assert_eq!(rc, CRELA_LICENSE_OK);
        assert_eq!(claims.is_dev, 1);
    } else {
        assert_eq!(rc, CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA);
    }
    let tool = c("crela-c-abi-test-no-cache-file");
    let marker = c(MARKER);
    let rc = unsafe { crela_license_verify(tool.as_ptr(), marker.as_ptr(), ptr::null_mut()) };
    assert_eq!(rc, CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA);
    clear_env();
}

#[test]
fn every_code_has_a_name() {
    let want = [
        (0, "OK"),
        (-1, "NOT_LAUNCHED_FROM_CRELA"),
        (-2, "INVALID_JWT_FORMAT"),
        (-3, "INVALID_SIGNATURE"),
        (-4, "EXPIRED"),
        (-5, "WRONG_TOOL"),
        (-6, "WRONG_DEVICE"),
        (-7, "MISSING_CLAIM"),
        (-8, "INVALID_MARKER"),
        (-9, "INVALID_PUBKEY"),
        (-10, "INVALID_ARGUMENT"),
        (-11, "CLAIM_TOO_LONG"),
        (-12, "INTERNAL"),
    ];
    for (code, n) in want {
        assert_eq!(name(code), n);
    }
    for unknown in [1, -13, i32::MIN, i32::MAX] {
        assert_eq!(name(unknown), "UNKNOWN");
    }
}

/// Der Header ist von Hand geschrieben; dieser Test hält ihn mit src/lib.rs deckungsgleich.
#[test]
fn header_matches_the_rust_abi() {
    let root = env!("CARGO_MANIFEST_DIR");
    let header = std::fs::read_to_string(format!("{root}/include/crela_license.h")).unwrap();
    let source = std::fs::read_to_string(format!("{root}/src/lib.rs")).unwrap();

    for code in -12..=-1 {
        let line = format!("#define CRELA_LICENSE_E_{} ({code})", name(code));
        assert!(header.contains(&line), "fehlt im Header: {line}");
    }
    assert_eq!(header.matches("#define CRELA_LICENSE_E_").count(), 12);
    for (n, v) in [
        ("CRELA_LICENSE_OK", CRELA_LICENSE_OK as i64),
        ("CRELA_LICENSE_CLAIM_SIZE", CRELA_LICENSE_CLAIM_SIZE as i64),
        ("CRELA_LICENSE_AGE_NONE", CRELA_LICENSE_AGE_NONE as i64),
        (
            "CRELA_LICENSE_AGE_UNDER_13",
            CRELA_LICENSE_AGE_UNDER_13 as i64,
        ),
        ("CRELA_LICENSE_AGE_13_15", CRELA_LICENSE_AGE_13_15 as i64),
        ("CRELA_LICENSE_AGE_16_17", CRELA_LICENSE_AGE_16_17 as i64),
        (
            "CRELA_LICENSE_AGE_18_PLUS",
            CRELA_LICENSE_AGE_18_PLUS as i64,
        ),
        ("CRELA_LICENSE_EXIT_LICENSE", 0xC1),
        ("CRELA_LICENSE_EXIT_MARKER", 0xC2),
    ] {
        let found = header.lines().any(|l| {
            let mut parts = l.split_whitespace();
            parts.next() == Some("#define")
                && parts.next() == Some(n)
                && parts.next().map(parse_c_int) == Some(v)
        });
        assert!(found, "{n} muss im Header {v} sein");
    }
    assert!(header.contains(&format!(
        "#define CRELA_LICENSE_VERSION \"{}\"",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(header.contains(&format!(
        "#define CRELA_LICENSE_MARKER_PREFIX \"{}\"",
        crela_license::CRELA_SDK_MARKER_PREFIX
    )));

    let exported = fn_names(&source, "pub unsafe extern \"C\" fn ")
        .chain(fn_names(&source, "pub extern \"C\" fn "))
        .collect::<Vec<_>>();
    let declared = fn_names(&header, "CRELA_LICENSE_API ").collect::<Vec<_>>();
    let mut a = exported.clone();
    let mut b = declared.clone();
    a.sort();
    b.sort();
    assert_eq!(
        a, b,
        "exportierte Funktionen und Header-Deklarationen weichen ab"
    );
    assert_eq!(a.len(), 7);

    assert_eq!(
        std::mem::size_of::<CrelaLicenseClaims>(),
        3 * CRELA_LICENSE_CLAIM_SIZE + 3 * 8 + 8
    );
    assert_eq!(
        std::mem::size_of::<CrelaLicenseOptions>(),
        5 * std::mem::size_of::<usize>() + std::mem::size_of::<usize>()
    );
}

fn parse_c_int(s: &str) -> i64 {
    let s = s.trim_matches(|c| c == '(' || c == ')');
    match s.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).unwrap(),
        None => s.parse().unwrap(),
    }
}

/// Funktionsnamen hinter `prefix`; im Header steht der Rückgabetyp dazwischen.
fn fn_names<'a>(text: &'a str, prefix: &'a str) -> impl Iterator<Item = String> + 'a {
    text.lines().filter_map(move |l| {
        let rest = l.trim_start().strip_prefix(prefix)?;
        let before_paren = rest.split('(').next()?;
        let ident = before_paren
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next()?;
        ident
            .starts_with("crela_license_")
            .then(|| ident.to_string())
    })
}

/// Startet diesen Testprozess erneut, nur mit `exit_child`, und liefert Exit-Code und stderr.
fn run_child(scenario: &str, jwt: Option<&str>) -> (i32, String) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "exit_child", "--nocapture", "--test-threads=1"])
        .env("CRELA_C_EXIT_CHILD", scenario)
        .env_remove("CRELA_LICENSE_JWT")
        .env_remove("CRELA_DEV_MODE");
    if let Some(t) = jwt {
        cmd.env("CRELA_LICENSE_JWT", t);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Kind-Prozess für exit_codes_and_messages; ohne CRELA_C_EXIT_CHILD tut er nichts.
#[test]
fn exit_child() {
    let Ok(scenario) = std::env::var("CRELA_C_EXIT_CHILD") else {
        return;
    };
    let tool = c("crela-c-abi-test-no-cache-file");
    match scenario.as_str() {
        "production" => unsafe { crela_license_verify_or_exit(tool.as_ptr(), c(MARKER).as_ptr()) },
        "empty-marker" => unsafe { crela_license_verify_or_exit(tool.as_ptr(), c("").as_ptr()) },
        "wrong-marker" => unsafe {
            crela_license_verify_or_exit(tool.as_ptr(), c("CRELA_SDKv1_x").as_ptr())
        },
        "null" => unsafe { crela_license_verify_or_exit(ptr::null(), ptr::null()) },
        "with" => {
            let o = opts("t", Some("fp-1"));
            unsafe { crela_license_verify_with_or_exit(&o.opts) }
        }
        other => panic!("unbekanntes Szenario {other}"),
    }
    std::process::exit(0);
}

#[test]
fn exit_codes_and_messages() {
    let (code, err) = run_child("production", None);
    assert_eq!(code, 0xC1, "{err}");
    assert!(
        err.contains("crela-license: No licence token found"),
        "{err}"
    );

    let (code, err) = run_child("empty-marker", None);
    assert_eq!(code, 0xC2, "{err}");
    assert!(err.contains("crela-license: no marker passed"), "{err}");
    assert!(err.contains("CRELA_LICENSE_MARKER"), "{err}");

    let (code, err) = run_child("wrong-marker", None);
    assert_eq!(code, 0xC2, "{err}");
    assert!(err.contains("must start with CRELA_SDKv2_"), "{err}");

    let (code, err) = run_child("null", None);
    assert_eq!(code, 0xC2, "{err}");

    let (code, err) = run_child("with", Some(&token(payload("t", "FP-1"))));
    assert_eq!(code, 0, "{err}");

    let (code, err) = run_child("with", Some(&token(payload("t", "fp-2"))));
    assert_eq!(code, 0xC1, "{err}");
    assert!(
        err.contains("crela-license: Licence is bound to a different device"),
        "{err}"
    );

    let (code, err) = run_child("with", Some(&token(payload("other", "fp-1"))));
    assert_eq!(code, 0xC1, "{err}");
    assert!(err.contains("different tool"), "{err}");
}
