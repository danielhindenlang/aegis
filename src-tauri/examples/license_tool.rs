//! Herausgeber-Werkzeug für AEGIS-Lizenzen – **nicht Teil der ausgelieferten App**.
//!
//! Erzeugt einmalig das Signier-Schlüsselpaar und stellt danach signierte Lizenzen aus.
//! Der **private Seed bleibt bei dir** (sicher aufbewahren, nie in den App-Code, nie teilen);
//! nur den **öffentlichen** Schlüssel trägst du in `src/license.rs` als `LICENSE_PUBLIC_KEY` ein.
//! Die App prüft Lizenzen damit offline – ohne Server, ohne Geheimnis im Client.
//!
//! Nutzung (im Ordner src-tauri):
//!   cargo run --example license_tool -- keygen
//!   cargo run --example license_tool -- mint --seed <hex> --tier governance --customer kunde@example.com
//!   cargo run --example license_tool -- mint --seed <hex> --tier defense --customer "Stripe #ch_123" --days 365 --features report,proof-ledger

use daniels_ai_workshop_lib::license::{public_key_hex, sign_claims, LicenseClaims, SCHEMA};
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hex_to_seed(s: &str) -> [u8; 32] {
    let s = s.trim();
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("ungültiges Hex im Seed"))
        .collect();
    bytes.try_into().expect("Seed muss genau 32 Byte (64 Hex-Zeichen) sein")
}

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter().position(|a| a == key).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let mut seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut seed);
            let seed_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
            println!("PRIVATER Seed – GEHEIM halten, sicher aufbewahren (z. B. Passwortmanager):");
            println!("  {seed_hex}");
            println!();
            println!("Öffentlicher Schlüssel – in src/license.rs als LICENSE_PUBLIC_KEY eintragen:");
            println!("  {}", public_key_hex(&seed));
        }
        Some("mint") => {
            let seed = hex_to_seed(&arg(&args, "--seed").expect("--seed <hex> fehlt"));
            let tier = arg(&args, "--tier").unwrap_or_else(|| "governance".into());
            let customer = arg(&args, "--customer").expect("--customer <ref> fehlt");
            let product = arg(&args, "--product").unwrap_or_else(|| "AEGIS".into());
            let issued = now();
            let expires = arg(&args, "--days")
                .map(|d| issued + d.parse::<u64>().expect("--days braucht eine Zahl") * 86_400);
            let features: Vec<String> = arg(&args, "--features")
                .map(|f| f.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();
            let claims = LicenseClaims {
                schema: SCHEMA.into(),
                product,
                tier,
                customer,
                issued_at_unix: issued,
                expires_at_unix: expires,
                features,
            };
            let token = sign_claims(&claims, &seed).expect("Signieren fehlgeschlagen");
            println!("{token}");
        }
        _ => {
            eprintln!("AEGIS Lizenz-Werkzeug (nicht Teil der App)\n");
            eprintln!("  cargo run --example license_tool -- keygen");
            eprintln!("  cargo run --example license_tool -- mint --seed <hex> --tier <stufe> --customer <ref> [--days N] [--features a,b] [--product AEGIS]");
        }
    }
}
