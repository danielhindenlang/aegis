# Open-Core-Build — Editionen & Kompiliergrenze

**Stand:** 2026-12-25 · **Komponente:** AEGIS / Daniels AI Workshop
**Zweck:** Wie die drei Editionen (Kern / Pro / Defense) reproduzierbar gebaut werden und warum die
Trennung sowohl im Rust-Backend als auch im React-Frontend gesetzt werden muss.

> Grundlage: `docs/PRODUCT_DIRECTION.md` + das Trennungs-Manifest (Wissensbasis Output 2026-12-25).
> Diese Datei beschreibt den **aktuellen Monorepo-Zustand** (alle Module vorhanden, Trennung über
> Cargo-Features). Der spätere Schnitt in getrennte Repos und die verschlüsselte Plugin-Auslieferung
> (§6.2+ der Schutz-Architektur) sind davon unberührt und kommen später.

## Zwei Ebenen — nicht verwechseln

1. **Compile-Ebene (welches Binary):** Cargo-Features `pro`/`defense` entscheiden, ob die
   proprietären Module überhaupt einkompiliert werden. Der öffentliche Kern enthält sie nicht.
2. **Laufzeit-Ebene (schaltet frei):** Auch im Pro-/Defense-Binary bleiben die Paid-Funktionen durch
   das Entitlement-Gate (`require_feature`, server-signierte Lizenz) gesperrt. **Unverändert.**

Die Edition blendet also nur aus, was im Binary nicht existiert — sie schaltet nichts frei.

## Modul-Zuordnung

| Feature | Rust-Module | Tauri-Commands |
|---|---|---|
| `pro` | `governance`, `siem` | governance_report, _report_export, _report_verify, _report_sign, _proof_verify, _public_key, _report_anchor, _anchor_verify, egress_audit_export_siem, egress_audit_alarms |
| `defense` | `vsnfd` (zieht `pro` nach) | vsnfd_readiness, vsnfd_mode_enable |
| Kern (flag-gegatet, bleibt im Kern) | — | classification_router_full (im Egress-Gate verwoben, nicht als Modul auslagerbar) |

## Frontend-Spiegel (Pflicht: konsistent zur Cargo-Feature-Menge)

Das React-UI darf keine Panels zu fehlenden Commands zeigen. `src/core/edition.ts` steuert das über die
Vite-Variable `VITE_AEGIS_EDITION`:

| `VITE_AEGIS_EDITION` | Sichtbar |
|---|---|
| nicht gesetzt / `defense` | GovernancePanel + VsNfdPanel + SIEM-Karte (voll) |
| `pro` | GovernancePanel + SIEM-Karte; VS-NfD aus |
| `core` | keine Paid-Panels (nur Kern-UI) |

## Build-Matrix pro SKU (Rust-Feature UND Frontend-Edition **müssen** zusammenpassen)

```
# Kern (oeffentliches aegis, Apache-2.0)
VITE_AEGIS_EDITION=core   cargo build --release --no-default-features --manifest-path src-tauri/Cargo.toml

# Pro (aegis-pro)
VITE_AEGIS_EDITION=pro     cargo build --release --no-default-features --features pro --manifest-path src-tauri/Cargo.toml

# Defense (aegis-defense) — "defense" zieht "pro" nach
VITE_AEGIS_EDITION=defense cargo build --release --features defense --manifest-path src-tauri/Cargo.toml
```

Normaler Dev-Build (`cargo build`, `tauri dev`) = Rust-Default `default = ["defense"]` = voll, und ohne
gesetzte Vite-Variable zeigt das UI ebenfalls die volle Edition. So bleibt die Entwicklung unverändert.

## Verifikation (lokal belegt, 2026-12-25)

- Kern baut ohne Paid-Module: `cargo build --lib --no-default-features` → exit 0.
- Voller Build + Tests: `cargo test --lib --features defense` → 340 Tests grün.
- Frontend: `tsc --noEmit` → exit 0.

Dauerhaft abgesichert durch `.github/workflows/open-core-check.yml` (baut Kern ohne Features, testet den
vollen Build, prüft das Frontend-Typing), damit die Kompiliergrenze nicht still zurückfällt.
