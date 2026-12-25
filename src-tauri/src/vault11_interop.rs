//! Vault11 – genau EIN getrennter, test-only nativer Rust-Interop-Gegentest.
//!
//! Spiegelt Native09, belegt aber zusätzlich das persistente verschlüsselte CEK-Repository
//! (`vault_persisted`) und den tatsächlichen `ConfiguredProvider`-Serveradapter
//! (`configured_server_provider`). Der native Lauf publiziert Originalsignierer-Artefakt + AEAD-
//! geschützte CEK gemeinsam, verwirft die rohe Builder-CEK und liest sie ausschliesslich aus dem
//! persistenten Vault über den ConfiguredProvider zurück. Die App erhält weiterhin nur den
//! bekannten Sealed-Box-Grant – niemals die Vaultbox/KEK (I4).
//!
//! Rein test-only: ändert KEINE bestehende Implementierung. Mein privater X25519-Installationskey
//! bleibt im Rust-Prozess; über STDIN geht nur der 44-Zeichen-Base64-Publickey. Läuft real, wenn
//! Runner/Python erreichbar sind; sonst INTEROP-VAULT-SKIPPED (zählt NICHT als Beleg). Kein
//! synthetischer Ersatz. Pin nur Testkontext (ephemerer Laborpin), KEIN Produktionssignierbeleg;
//! `DSG_PINNED_PUBLIC_KEY_B64`/`dsg.plugin_test_loopback` unverändert.

use serde_json::Value;

#[test]
fn php_vault11_interop() {
    use crate::plugin_content::{verify_and_open, verify_registration_receipt, LoaderContext, PLUGIN_CONTRACT};
    use std::io::Write as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    let runner =
        r"I:\DSG-Codex\2026-10-07\new-chat\work\AEGIS-Vault11-20261224\lab\run-native.py";
    if !Path::new(runner).exists() {
        eprintln!("INTEROP-VAULT-SKIPPED: Vault11-Runner nicht erreichbar – zählt NICHT als Beleg.");
        return;
    }

    // Frischer X25519-Installationskey; nur der Public geht an den Runner.
    let secret = crate::plugin_keystore::generate_secret().unwrap();
    let public_b64 = crate::plugin_keystore::public_b64(&secret);
    assert_eq!(public_b64.len(), 44, "X25519-Public-Key muss 44 Base64-Zeichen sein");

    let mut child = Command::new("python")
        .args([runner, "--resume-own-vault11", "--interop"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Vault11-Runner startet");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(public_b64.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("Vault11-Runner läuft");
    assert!(
        out.status.success(),
        "Vault11-Runner-Fehler (Exit {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("Vault11-JSON");
    assert_eq!(parsed["native_pipeline"], serde_json::json!(true));
    assert_eq!(parsed["production"], serde_json::json!(false));
    assert_eq!(parsed["identity"], serde_json::json!("EPHEMERAL_LOCAL_LAB"));
    assert_eq!(parsed["http_listener_started"], serde_json::json!(false));
    // Vault11-spezifisch: CEK kam aus dem persistenten verschlüsselten Repo über den echten Adapter.
    assert_eq!(parsed["vault_persisted"], serde_json::json!(true), "CEK muss aus persistentem Vault stammen");
    assert_eq!(parsed["configured_server_provider"], serde_json::json!(true), "ConfiguredProvider-Adapter muss aktiv sein");

    // Beide nativen Responseheader binden Vertrag + no-store.
    for which in ["registration", "bundle"] {
        let h = &parsed["headers"][which];
        assert_eq!(h["X-AEGIS-Plugin-Contract"], serde_json::json!(PLUGIN_CONTRACT), "{which}: Vertragsheader");
        assert_eq!(h["Cache-Control"], serde_json::json!("private, no-store"), "{which}: no-store");
    }

    let pin = parsed["public_key"].as_str().expect("ephemerer Laborpin").to_string();
    let now = parsed["now"].as_i64().expect("now");
    let bundle = &parsed["bundle"];
    let sl = &bundle["license"]["signed_license"];
    let product = sl["product_id"].as_str().unwrap().to_string();
    let installation = sl["installation_id"].as_str().unwrap().to_string();
    let license_id = sl["license_id"].as_str().unwrap().to_string();
    assert_eq!(product, "aegis-pro");
    assert_eq!(installation, "vault11_test_install");

    let ctx = LoaderContext {
        pinned_ed25519_b64: &pin,
        installation_x25519_secret: &secret,
        expected_product_id: "aegis-pro",
        expected_installation_id: "vault11_test_install",
        now_unix: now,
    };

    // Natives Bundle (CEK aus Vault zurückgelesen) öffnen: Klartext/Hash + Katalogtreue.
    let opened = verify_and_open(bundle, &ctx).expect("natives Vault-Bundle sollte sich öffnen");
    let expected_str = parsed["expected_plaintext"].as_str().expect("expected_plaintext String");
    let expected_json: Value = serde_json::from_str(expected_str).expect("expected_plaintext ist JSON");
    assert_eq!(opened.content, expected_json);
    assert_eq!(opened.plugin_id, "synthetic-governance");
    assert_eq!(opened.version, "1.0.0");
    assert_eq!(opened.required_feature, "governance_export");

    // Signierte native Registrierungsquittung gegen Pin/Lizenz/Installation.
    verify_registration_receipt(&parsed["registration"], &ctx, &license_id)
        .expect("native Quittung sollte gültig sein");

    eprintln!("INTEROP-VAULT-RAN: nativ WP7.2/MariaDB publish→Vault-persist→Provider-read→bundle→verify erfolgreich.");
}
