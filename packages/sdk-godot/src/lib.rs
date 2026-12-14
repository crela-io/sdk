//! Crela-Lizenzprüfung für Godot 4 (GDExtension). Die Prüfung selbst ist das Crate
//! `crela-license`; hier steht nur die Brücke zu GDScript:
//!
//! ```gdscript
//! func _ready():
//!     CrelaLicense.verify_or_exit()
//! ```
//!
//! Slug und Marker stehen in `project.godot` (Abschnitt `[crela]`). Dort bleiben sie im Export
//! lesbar; eine GDScript-Konstante landet komprimiert im Paket und wäre für die Prüfung (KO-10)
//! unsichtbar (gemessen mit Godot 4.8 am 13.12.2026).

pub mod check;

use crela_license::{AgeBracket, LicenseVerifier};
use godot::prelude::*;

struct CrelaLicenseExtension;

#[gdextension]
unsafe impl ExtensionLibrary for CrelaLicenseExtension {}

/// Nur statische Funktionen; GDScript ruft sie als `CrelaLicense.verify_or_exit(...)`.
#[derive(GodotClass)]
#[class(no_init, base = RefCounted)]
pub struct CrelaLicense {}

#[godot_api]
impl CrelaLicense {
    /// Prüft die Lizenz und gibt ein Dictionary zurück: `ok`, `code`, `message` und bei Erfolg
    /// `sub`, `tool`, `fp`, `iat`, `exp`, `grace`.
    #[func]
    fn verify() -> VarDictionary {
        let mut out = VarDictionary::new();
        match run() {
            Ok(c) => {
                out.set("ok", true);
                out.set("code", "ok");
                out.set("message", "");
                out.set("sub", c.sub.as_str());
                out.set("tool", c.tool.as_str());
                out.set("fp", c.fp.as_str());
                out.set("iat", c.iat as i64);
                out.set("exp", c.exp as i64);
                out.set("grace", c.grace as i64);
            }
            Err(f) => {
                out.set("ok", false);
                out.set("code", f.code);
                out.set("message", f.message.as_str());
            }
        }
        out
    }

    /// Wie in allen SDKs: bei einem Fehler Meldung auf stderr und Ende mit 0xC1 (0xC2 bei
    /// unbrauchbarem Marker).
    #[func]
    fn verify_or_exit() {
        if let Err(f) = run() {
            godot_error!("crela-license: {}", f.message);
            eprintln!("crela-license: {}", f.message);
            eprintln!("Please start this game through the Crela launcher.");
            std::process::exit(check::exit_code(f.code));
        }
    }

    /// Die Geräte-Kennung, an die die Lizenz gebunden ist (leer, wenn sie sich nicht lesen lässt).
    #[func]
    fn device_fingerprint() -> GString {
        GString::from(crela_license::device_fingerprint().as_str())
    }

    /// Altersgruppe aus `CRELA_AGE_SIGNAL` ("under-13", "13-15", "16-17", "18-plus") oder "".
    #[func]
    fn age_signal() -> GString {
        GString::from(crela_license::age_signal().map(AgeBracket::as_str).unwrap_or(""))
    }
}

/// Einstellungen in `project.godot`, die `@crela/init` schreibt.
const SLUG_SETTING: &str = "crela/license/tool_slug";
const MARKER_SETTING: &str = "crela/license/marker";

fn setting(name: &str) -> String {
    let settings = godot::classes::ProjectSettings::singleton();
    if settings.has_setting(name) { settings.get_setting(name).to_string() } else { String::new() }
}

fn run() -> Result<crela_license::LicenseClaims, check::Failure> {
    let tool_slug = setting(SLUG_SETTING);
    let marker = setting(MARKER_SETTING);
    if tool_slug.is_empty() {
        return Err(check::Failure { code: "INVALID_MARKER", message: format!("{SLUG_SETTING} is missing in project.godot") });
    }
    let verifier = LicenseVerifier::new(&tool_slug).map_err(|e| check::Failure {
        code: check::code_of(&e),
        message: e.to_string(),
    })?;
    check::check(&verifier, &marker)
}
