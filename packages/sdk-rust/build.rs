// Cargo soll bei Aenderungen an den env-vars neu bauen, sonst greift
// der gecachte env!()/option_env!()-Wert.
fn main() {
    println!("cargo:rerun-if-env-changed=CRELA_SDK_MARKER");
    println!("cargo:rerun-if-env-changed=CRELA_LICENSE_PUBKEY_HEX");

    // Der Marker wird per option_env! gelesen, damit das Crate ohne ihn
    // kompiliert (sonst waere es nicht auf crates.io veroeffentlichbar).
    // Damit ein Developer das Versaeumnis trotzdem beim Bauen bemerkt und
    // nicht erst beim abgelehnten Upload, warnt der Build hier.
    if std::env::var_os("CRELA_SDK_MARKER").is_none() {
        println!(
            "cargo:warning=CRELA_SDK_MARKER ist nicht gesetzt - der Build \
             enthaelt keinen Crela-SDK-Marker. Fuer ein kostenpflichtiges \
             Tool lehnt die Pruefung den Upload ab (KO-10). Marker im \
             Developer-Dashboard holen und vor dem Build setzen."
        );
    }
}
