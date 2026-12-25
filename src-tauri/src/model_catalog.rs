//! Explainable, provider-neutral selection of locally installed coding models.
//!
//! The catalog is intentionally static and does not probe the host or contact a
//! model provider. Callers supply detected hardware and model metadata, which
//! keeps recommendation policy deterministic and straightforward to test.

use serde::{Deserialize, Serialize};

const MIB_PER_GIB: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub system_memory_mib: u64,
    pub available_memory_mib: Option<u64>,
    pub dedicated_vram_mib: Option<u64>,
    /// Context length Ollama is currently configured to make available.
    pub configured_context_tokens: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalModelInfo {
    /// Provider-owned identifier, for example `qwen3-coder:30b`.
    pub id: String,
    pub provider: String,
    pub size_mib: Option<u64>,
    pub context_tokens: Option<u32>,
    pub supports_tools: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingSuitability {
    Recommended,
    Limited,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRequirements {
    pub minimum_system_memory_mib: u64,
    pub recommended_vram_mib: u64,
    pub minimum_context_tokens: u32,
    pub recommended_context_tokens: u32,
    pub tool_support_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEvaluation {
    pub model: LocalModelInfo,
    pub family: Option<String>,
    pub suitability: CodingSuitability,
    pub score: i32,
    pub requirements: Option<ModelRequirements>,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRecommendation {
    pub selected_model_id: Option<String>,
    #[serde(default)]
    pub ranked_models: Vec<ModelEvaluation>,
}

struct CatalogEntry {
    family: &'static str,
    aliases: &'static [&'static str],
    quality_score: i32,
    requirements: ModelRequirements,
}

fn gib(value: u64) -> u64 {
    value * MIB_PER_GIB
}

fn catalog() -> Vec<CatalogEntry> {
    vec![
        CatalogEntry {
            family: "qwen3-coder-30b-a3b",
            aliases: &["qwen3-coder:30b", "qwen3-coder-30b", "qwen3-coder:latest"],
            quality_score: 100,
            requirements: ModelRequirements {
                minimum_system_memory_mib: gib(24),
                recommended_vram_mib: gib(20),
                minimum_context_tokens: 32_768,
                recommended_context_tokens: 65_536,
                tool_support_required: true,
            },
        },
        CatalogEntry {
            family: "devstral-24b",
            aliases: &["devstral:24b", "devstral-small", "devstral:latest"],
            quality_score: 90,
            requirements: ModelRequirements {
                minimum_system_memory_mib: gib(20),
                recommended_vram_mib: gib(16),
                minimum_context_tokens: 32_768,
                recommended_context_tokens: 65_536,
                tool_support_required: true,
            },
        },
        CatalogEntry {
            family: "qwen2.5-coder-14b",
            aliases: &["qwen2.5-coder:14b", "qwen2.5-coder-14b"],
            quality_score: 72,
            requirements: ModelRequirements {
                minimum_system_memory_mib: gib(12),
                recommended_vram_mib: gib(10),
                minimum_context_tokens: 16_384,
                recommended_context_tokens: 32_768,
                tool_support_required: false,
            },
        },
        CatalogEntry {
            family: "qwen2.5-coder-7b",
            aliases: &["qwen2.5-coder:7b", "qwen2.5-coder-7b", "qwen2.5-coder:latest"],
            quality_score: 55,
            requirements: ModelRequirements {
                minimum_system_memory_mib: gib(8),
                recommended_vram_mib: gib(6),
                minimum_context_tokens: 16_384,
                recommended_context_tokens: 32_768,
                tool_support_required: false,
            },
        },
    ]
}

fn find_entry<'a>(model_id: &str, entries: &'a [CatalogEntry]) -> Option<&'a CatalogEntry> {
    let normalized = model_id.to_ascii_lowercase();
    entries.iter().find(|entry| {
        entry
            .aliases
            .iter()
            .any(|alias| normalized.contains(alias))
    })
}

pub fn evaluate_local_model(
    hardware: &HardwareProfile,
    model: &LocalModelInfo,
) -> ModelEvaluation {
    let entries = catalog();
    let Some(entry) = find_entry(&model.id, &entries) else {
        return ModelEvaluation {
            model: model.clone(),
            family: None,
            suitability: CodingSuitability::Unsupported,
            score: 0,
            requirements: None,
            reasons: vec![
                "Das Modell ist im geprüften Coding-Modellkatalog nicht bekannt.".into(),
            ],
        };
    };

    let requirements = entry.requirements.clone();
    let effective_context = model
        .context_tokens
        .unwrap_or(hardware.configured_context_tokens)
        .min(hardware.configured_context_tokens);
    let mut score = entry.quality_score;
    let mut limited = false;
    let mut reasons = vec![format!(
        "{} ist als Coding-Modell mit Basiswert {} eingestuft.",
        entry.family, entry.quality_score
    )];

    if hardware.system_memory_mib < requirements.minimum_system_memory_mib {
        score -= 80;
        reasons.push(format!(
            "Nicht genügend Arbeitsspeicher: mindestens {} MiB erforderlich, {} MiB erkannt.",
            requirements.minimum_system_memory_mib, hardware.system_memory_mib
        ));
        return ModelEvaluation {
            model: model.clone(),
            family: Some(entry.family.into()),
            suitability: CodingSuitability::Unsupported,
            score,
            requirements: Some(requirements),
            reasons,
        };
    }

    if hardware
        .available_memory_mib
        .is_some_and(|available| available < requirements.minimum_system_memory_mib)
    {
        score -= 20;
        limited = true;
        reasons.push("Der aktuell freie Arbeitsspeicher liegt unter dem Mindestwert.".into());
    }

    match hardware.dedicated_vram_mib {
        Some(vram) if vram >= requirements.recommended_vram_mib => {
            score += 10;
            reasons.push("Der empfohlene Grafikspeicher ist verfügbar.".into());
        }
        Some(_) => {
            score -= 10;
            limited = true;
            reasons.push(
                "Der Grafikspeicher liegt unter der Empfehlung; CPU-Auslagerung kann langsam sein."
                    .into(),
            );
        }
        None => {
            score -= 8;
            limited = true;
            reasons.push("Grafikspeicher ist unbekannt; die Leistung ist nicht abgesichert.".into());
        }
    }

    if effective_context < requirements.minimum_context_tokens {
        score -= 40;
        limited = true;
        reasons.push(format!(
            "Der nutzbare Kontext von {effective_context} Tokens ist kleiner als das Minimum von {}.",
            requirements.minimum_context_tokens
        ));
    } else if effective_context >= requirements.recommended_context_tokens {
        score += 10;
        reasons.push("Der Kontext reicht für größere Repository-Aufgaben.".into());
    } else {
        reasons.push("Der Kontext erfüllt das Minimum, aber nicht die Empfehlung.".into());
    }

    if requirements.tool_support_required {
        match model.supports_tools {
            Some(true) => {
                score += 10;
                reasons.push("Tool-Aufrufe werden vom Modell unterstützt.".into());
            }
            Some(false) => {
                score -= 60;
                reasons.push("Erforderliche Tool-Aufrufe werden nicht unterstützt.".into());
                return ModelEvaluation {
                    model: model.clone(),
                    family: Some(entry.family.into()),
                    suitability: CodingSuitability::Unsupported,
                    score,
                    requirements: Some(requirements),
                    reasons,
                };
            }
            None => {
                score -= 15;
                limited = true;
                reasons.push("Tool-Unterstützung konnte nicht bestätigt werden.".into());
            }
        }
    }

    ModelEvaluation {
        model: model.clone(),
        family: Some(entry.family.into()),
        suitability: if limited {
            CodingSuitability::Limited
        } else {
            CodingSuitability::Recommended
        },
        score,
        requirements: Some(requirements),
        reasons,
    }
}

/// Ranks installed models by support status, score, then stable model id.
pub fn recommend_local_model(
    hardware: &HardwareProfile,
    models: &[LocalModelInfo],
) -> ModelRecommendation {
    let mut ranked_models: Vec<_> = models
        .iter()
        .map(|model| evaluate_local_model(hardware, model))
        .collect();
    ranked_models.sort_by(|left, right| {
        suitability_rank(right.suitability)
            .cmp(&suitability_rank(left.suitability))
            .then_with(|| right.score.cmp(&left.score))
            .then_with(|| left.model.id.cmp(&right.model.id))
    });
    let selected_model_id = ranked_models
        .iter()
        .find(|evaluation| evaluation.suitability != CodingSuitability::Unsupported)
        .map(|evaluation| evaluation.model.id.clone());

    ModelRecommendation {
        selected_model_id,
        ranked_models,
    }
}

fn suitability_rank(value: CodingSuitability) -> u8 {
    match value {
        CodingSuitability::Recommended => 2,
        CodingSuitability::Limited => 1,
        CodingSuitability::Unsupported => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardware(ram_gib: u64, vram_gib: u64, context: u32) -> HardwareProfile {
        HardwareProfile {
            system_memory_mib: gib(ram_gib),
            available_memory_mib: Some(gib(ram_gib)),
            dedicated_vram_mib: Some(gib(vram_gib)),
            configured_context_tokens: context,
        }
    }

    fn model(id: &str, tools: bool) -> LocalModelInfo {
        LocalModelInfo {
            id: id.into(),
            provider: "ollama".into(),
            size_mib: None,
            context_tokens: None,
            supports_tools: Some(tools),
        }
    }

    #[test]
    fn recommends_capable_qwen3_over_smaller_fallback() {
        let recommendation = recommend_local_model(
            &hardware(64, 24, 65_536),
            &[
                model("qwen2.5-coder:7b", true),
                model("qwen3-coder:30b", true),
            ],
        );

        assert_eq!(
            recommendation.selected_model_id.as_deref(),
            Some("qwen3-coder:30b")
        );
        assert_eq!(
            recommendation.ranked_models[0].suitability,
            CodingSuitability::Recommended
        );
    }

    #[test]
    fn rejects_model_when_system_memory_is_insufficient() {
        let evaluation = evaluate_local_model(
            &hardware(16, 8, 65_536),
            &model("qwen3-coder:30b", true),
        );

        assert_eq!(evaluation.suitability, CodingSuitability::Unsupported);
        assert!(evaluation.reasons.iter().any(|reason| reason.contains("Arbeitsspeicher")));
    }

    #[test]
    fn required_tool_support_is_enforced() {
        let evaluation = evaluate_local_model(
            &hardware(64, 24, 65_536),
            &model("devstral:24b", false),
        );

        assert_eq!(evaluation.suitability, CodingSuitability::Unsupported);
        assert!(evaluation.reasons.iter().any(|reason| reason.contains("Tool-Aufrufe")));
    }

    #[test]
    fn low_context_is_explainably_limited() {
        let evaluation = evaluate_local_model(
            &hardware(32, 16, 8_192),
            &model("qwen2.5-coder:14b", true),
        );

        assert_eq!(evaluation.suitability, CodingSuitability::Limited);
        assert!(evaluation.reasons.iter().any(|reason| reason.contains("8192")));
    }

    #[test]
    fn tie_breaker_is_stable_by_model_id() {
        let recommendation = recommend_local_model(
            &hardware(16, 8, 32_768),
            &[
                model("qwen2.5-coder:7b-z", true),
                model("qwen2.5-coder:7b-a", true),
            ],
        );

        assert_eq!(recommendation.ranked_models[0].model.id, "qwen2.5-coder:7b-a");
    }

    #[test]
    fn serialized_contract_round_trips() {
        let recommendation = recommend_local_model(
            &hardware(64, 24, 65_536),
            &[model("qwen3-coder:30b", true)],
        );
        let json = serde_json::to_string(&recommendation).expect("serialize recommendation");
        let decoded: ModelRecommendation =
            serde_json::from_str(&json).expect("deserialize recommendation");
        assert_eq!(decoded, recommendation);
    }
}
