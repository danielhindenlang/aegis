// AEGIS-Edition zur Compile-Zeit (Frontend-Spiegel der Rust-Cargo-Features `pro`/`defense`).
//
// Zweck: Im oeffentlichen Kern-Build (aegis, gebaut mit `cargo ... --no-default-features`) existieren
// die Paid-Tauri-Commands (governance_*, egress_audit_export_siem/alarms, vsnfd_*) NICHT. Das Frontend
// darf deren Panels dann nicht anzeigen, sonst laufen `invoke`-Aufrufe ins Leere. Diese Edition muss
// beim Bauen zur gewaehlten Cargo-Feature-Menge passen (via Umgebungsvariable `VITE_AEGIS_EDITION`).
//
// WICHTIG — nur Sichtbarkeit, nicht Freischaltung: Ob eine Paid-Funktion tatsaechlich nutzbar ist,
// entscheidet weiterhin die serverseitig signierte Lizenz (Laufzeit-Entitlement, siehe core/license.ts
// und ProBadge). Die Edition blendet im Kern-Build nur aus, was im Binary gar nicht vorhanden ist.
//
// Default (Variable nicht gesetzt) = "defense" = voller Build (pro+defense), passend zum Rust-Default
// `default = ["defense"]`. So bleibt der normale Dev-/Vollbau unveraendert; "core"/"pro" sind Opt-out.

export type Edition = "core" | "pro" | "defense";

const raw = (import.meta.env.VITE_AEGIS_EDITION as string | undefined)?.toLowerCase();

/** Edition dieses Builds. Im oeffentlichen Kern-Repo ⇒ Default "core" (keine Paid-Panels). */
export const EDITION: Edition = raw === "pro" ? "pro" : raw === "defense" ? "defense" : "core";

/** Enthaelt dieser Build die Pro-Module (governance, siem)? */
export function editionHasPro(): boolean {
  return EDITION === "pro" || EDITION === "defense";
}

/** Enthaelt dieser Build das Defense-Modul (vsnfd)? */
export function editionHasDefense(): boolean {
  return EDITION === "defense";
}
