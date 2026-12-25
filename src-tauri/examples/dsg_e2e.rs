//! Lokaler API-E2E-Test gegen Codex' Loopback-Labor (0.2.1-local). KEIN Teil der App.
//!
//! Nutzt die echten App-Client-Funktionen (`daniels_ai_workshop_lib::dsg_client`) gegen den
//! Live-Endpunkt. **Geheimnisse (Pairing-Wert, access_token) werden niemals ausgegeben** – nur
//! Status/Booleans. Der Pairing-Wert wird genau einmal im Prozess aus der dafür bereitgestellten
//! Labor-Fixture gelesen.
//!
//! Aufruf:
//!   cargo run --example dsg_e2e -- <runtime-public.json> <e2e-pair-delivery.json>
//!
//! Ausgabe enthält bewusst keine Tokens/Codes/Passwörter.

use std::time::{SystemTime, UNIX_EPOCH};

use daniels_ai_workshop_lib::dsg_client as dc;
use serde_json::Value;

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// Sucht in einem JSON-Objekt den ersten String-Wert, dessen Schlüsselname „pair" oder „token"
/// enthält. So muss der genaue Feldname nicht vorab bekannt sein – und der Wert selbst wird nie
/// ausgegeben.
fn extract_secret(v: &Value) -> Option<String> {
    let obj = v.as_object()?;
    for (k, val) in obj {
        let kl = k.to_lowercase();
        if (kl.contains("pair") || kl.contains("token")) && val.is_string() {
            let s = val.as_str().unwrap_or("").trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        println!("USAGE runtime-public.json e2e-pair-delivery.json");
        std::process::exit(2);
    }
    let pub_json: Value = serde_json::from_str(&std::fs::read_to_string(&args[1]).expect("runtime-public.json lesbar"))
        .expect("runtime-public.json JSON");
    let api_base = pub_json["api_base"].as_str().expect("api_base").trim_end_matches('/').to_string();
    let pin = pub_json["public_key"].as_str().expect("public_key").to_string();
    let product = pub_json["product_id"].as_str().unwrap_or("aegis-pro").to_string();

    // Pairing-Wert genau einmal lesen; NIE ausgeben.
    let pair_json: Value = serde_json::from_str(&std::fs::read_to_string(&args[2]).expect("pair-delivery lesbar"))
        .expect("pair-delivery JSON");
    let pairing = match extract_secret(&pair_json) {
        Some(p) => p,
        None => {
            println!("NO_PAIRING_VALUE_FOUND");
            std::process::exit(1);
        }
    };

    let installation = dc::new_installation_id().expect("installation-id");
    println!("PIN_LEN_OK={}", pin.trim().len() > 0);
    println!("INSTALLATION_ID_LEN={}", installation.len());

    let body = dc::LicenseCallBody {
        product_id: product.clone(),
        installation_id: installation.clone(),
        software_version: "e2e-test".into(),
    };

    // 1) ACTIVATE (Bearer = Pairing-Wert; nur im Header).
    let activate_url = format!("{api_base}{}", dc::PATH_ACTIVATE);
    let resp = match dc::post_license_call(&activate_url, pairing.trim(), &body, false, true).await {
        Ok(r) => r,
        Err(e) => {
            if e.contains("401") || e.contains("abgelehnt") {
                println!("PAIR_EXPIRED");
            } else {
                println!("ACTIVATE_ERR {e}");
            }
            std::process::exit(1);
        }
    };
    let now = dc::unix_to_rfc3339(now_secs());
    match dc::apply_envelope(&resp, &pin, &product, &installation, &now, "") {
        Ok(a) => println!(
            "ACTIVATE entitled={} product={} installation_match={} reason={}",
            a.view.entitled_now,
            a.view.product_id,
            a.view.installation_id == installation,
            a.view.reason
        ),
        Err(e) => {
            println!("ACTIVATE_APPLY_ERR {e}");
            std::process::exit(1);
        }
    }
    let access = match resp.access_token.as_deref() {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => {
            println!("NO_ACCESS_TOKEN");
            std::process::exit(1);
        }
    };

    // 2) VALIDATE (Bearer = access_token).
    let validate_url = format!("{api_base}{}", dc::PATH_VALIDATE);
    match dc::post_license_call(&validate_url, &access, &body, false, true).await {
        Ok(vr) => {
            let now2 = dc::unix_to_rfc3339(now_secs());
            match dc::apply_envelope(&vr, &pin, &product, &installation, &now2, "") {
                Ok(a) => println!("VALIDATE entitled={} reason={}", a.view.entitled_now, a.view.reason),
                Err(e) => println!("VALIDATE_APPLY_ERR {e}"),
            }
        }
        Err(e) => println!("VALIDATE_ERR {e}"),
    }

    // 3) DEACTIVATE (gibt den Platz frei).
    let deactivate_url = format!("{api_base}{}", dc::PATH_DEACTIVATE);
    match dc::post_license_call(&deactivate_url, &access, &body, false, true).await {
        Ok(_) => println!("DEACTIVATE ok"),
        Err(e) => println!("DEACTIVATE_ERR {e}"),
    }

    // 4) Erneutes VALIDATE muss nach Deaktivierung scheitern (Zugang gesperrt).
    match dc::post_license_call(&validate_url, &access, &body, false, true).await {
        Ok(_) => println!("POST_DEACTIVATE_VALIDATE unexpected_ok"),
        Err(e) => println!("POST_DEACTIVATE_VALIDATE blocked={}", e.contains("401") || e.contains("abgelehnt")),
    }

    println!("E2E_DONE");
}
