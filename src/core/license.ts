import { invoke } from "@tauri-apps/api/core";

// Grobe UI-/Routing-Stufe, konsistent mit der zentralen Rust-Quelle (`entitlements` →
// `Entitlement.plan`): "free" | "pro" | "defense". Sie dient NUR dem Provider-Routing
// (`router.ts`, Filter `plan!=='free'`). Die tatsächliche Freigabe bezahlter Funktionen
// entscheidet ausschließlich `Entitlement` (unten) über exakt signierte Flags – nie ein
// plan-/tier-basiertes Ableiten. Das frühere, ungenutzte plan-Feature-Set
// (`hasFeature`/`Feature`/`free`/`pro`/`defaultPlan`, Stufe "business") wurde entfernt, weil es
// nicht mit dieser Quelle übereinstimmte (Konsolidierung 2026-12-24).
export type Plan = 'free' | 'pro' | 'defense';

// Zentrale Entitlement-Quelle (Rust): vereint die signierte DSG-Kontolizenz mit der manuellen
// Lizenz. Core bleibt frei; fehlende/abgelaufene/widerrufene DSG-Lizenz gibt keine bezahlten Rechte.
export type Entitlement = {
  plan: string;        // "free" | "pro" | "defense"
  governance: boolean; // Pro/Governance-Gate
  defense: boolean;    // Defense/VS-NfD-Gate (nie aus Governance abgeleitet)
  features: string[];
  sources: string[];
  reason: string;
};

export async function loadEntitlements(): Promise<Entitlement> {
  return await invoke<Entitlement>("entitlements");
}

// Bildet die ProBadge-Namen auf die zentralen Gates ab. Unbekannt ⇒ nicht berechtigt.
export function featureEntitled(ent: Entitlement | null, feature: string): boolean {
  if (!ent) return false;
  if (feature === "governance") return ent.governance;
  if (feature === "vsnfd") return ent.defense;
  return false;
}

// ===== AEGIS-Kaufweg05: geschützter Backend-Kaufeinstieg (fail-closed) =====
// Die App öffnet nur den festen Backend-Einstieg für aegis-pro; sie baut keinen Payhip-Link, trägt
// keine Secrets/WP-Session und leitet aus dem Browser nie eine Freischaltung ab. Ohne reale
// Produktbindung bleibt der Weg gesperrt (kein Shop-Fallback).
export type PurchaseEntryStatus = {
  available: boolean;
  reason: string;
  entry_url: string | null;
  checkout_ready: boolean;
  air_gap: boolean;
};

// Status des Kaufwegs (ohne Nebenwirkung; öffnet nichts).
export async function purchaseEntryStatus(baseUrl?: string): Promise<PurchaseEntryStatus> {
  return await invoke<PurchaseEntryStatus>("purchase_entry_status", { baseUrl });
}

// Öffnet den geschützten Backend-Kaufeinstieg im System-Browser (fail-closed; Err, wenn gesperrt).
export async function purchaseEntryOpen(baseUrl: string): Promise<PurchaseEntryStatus> {
  return await invoke<PurchaseEntryStatus>("purchase_entry_open", { baseUrl });
}

// Expliziter erneuter Lizenzabruf nach dem Kauf: KEIN automatischer Erfolg aus dem Browser-Rücksprung.
// Nur die signierte Lizenz über den bestehenden Abrufweg (dsg_validate) schaltet frei; anschließend
// werden die zentralen Entitlements neu gelesen.
export async function purchaseRefetchEntitlements(baseUrl: string): Promise<Entitlement> {
  await invoke("dsg_validate", { baseUrl });
  return await loadEntitlements();
}
