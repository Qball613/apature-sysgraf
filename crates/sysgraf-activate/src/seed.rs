// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Continuous seed energy computation (zero discrete tiers, zero lane splits — F4, F6).

use std::collections::{HashMap, HashSet};
use sysgraf_chemotaxis::ChemotaxisIndex;
use sysgraf_core::disposition::{is_test_path, query_mentions_test};
use sysgraf_core::tokens::{extract_query_tokens, fnv1a_32_lower, QueryToken};
use sysgraf_forage::CsrGraph;

pub const EXACT_SYMBOL_BONUS: f32 = 3.0;
pub const START_NODE_BONUS: f32 = 2.5;
pub const FORAGED_SEED_BONUS: f32 = 1.2;
pub const INIT_INTENT_BONUS: f32 = 2.5;

pub const WEIGHT_NAME: f32 = 2.0;
pub const WEIGHT_ID_SYM: f32 = 1.8;
pub const WEIGHT_QUALIFIED: f32 = 1.5;
pub const WEIGHT_BODY: f32 = 1.25;
pub const BODY_BONUS_CAP: f32 = 8.0;
pub const WEIGHT_SIGNATURE: f32 = 1.0;
pub const WEIGHT_SUMMARY: f32 = 0.8;
pub const WEIGHT_PATH: f32 = 0.4;
pub const TEST_NODE_DEMOTION: f32 = 0.25;

#[derive(Debug, Clone)]
pub struct SeedState {
    pub seed_scores: HashMap<u32, f32>,
    pub query_tokens: Vec<QueryToken>,
    pub query_token_lowers: HashSet<String>,
}

/// Compute continuous `seed_score` for every alive node in `CsrGraph`.
///
/// NOTE: Containers keep their **unattenuated** energy here so they conduct full
/// energy downward along `CONTAINS` / `METHOD_OF` during propagation (F7).
/// Container attenuation (`x 0.55`) is applied strictly to `final_score` at ranking time.
pub fn compute_seeds(
    index: &ChemotaxisIndex,
    graph: &CsrGraph,
    query: &str,
    start_nodes: &[String],
    start_paths: &[String],
    foraged_seed_node_ids: &[String],
) -> SeedState {
    let query_tokens = extract_query_tokens(query, None);
    let mentions_test = query_mentions_test(query);
    let mentions_init = query_tokens
        .iter()
        .any(|t| t.lower.starts_with("init") || t.lower == "constructor");
    let query_token_lowers: HashSet<String> =
        query_tokens.iter().map(|t| t.lower.clone()).collect();
    let start_node_set: HashSet<&str> = start_nodes.iter().map(|s| s.as_str()).collect();
    let start_path_set: HashSet<String> =
        start_paths.iter().map(|s| s.replace('\\', "/")).collect();
    let foraged_set: HashSet<&str> = foraged_seed_node_ids.iter().map(|s| s.as_str()).collect();

    // Precompute exact IDF for every query token from postings.bin in RAM (F5).
    let token_idfs: Vec<f32> = query_tokens
        .iter()
        .map(|t| {
            let idf = index.postings.idf(t.hash);
            if idf > 0.0 {
                idf
            } else {
                // Token absent from postings.bin: give a modest floor for newly added symbols.
                0.5
            }
        })
        .collect();

    let mut seed_scores: HashMap<u32, f32> = HashMap::new();

    for node in &graph.nodes {
        if !node.alive {
            continue;
        }
        let mut score: f32 = 0.0;

        let name_lower = node.name.to_ascii_lowercase();
        let qual_lower = node.qualified_name.to_ascii_lowercase();
        let id_lower = node.id.to_ascii_lowercase();
        let id_sym_suffix = node
            .id
            .split_once("::")
            .map(|(_, s)| s)
            .unwrap_or(node.name.as_str());
        let id_sym_lower = id_sym_suffix.to_ascii_lowercase();
        let id_segments: Vec<&str> = id_sym_lower.split("::").collect();
        let sig_lower = node.signature.to_ascii_lowercase();
        let sum_lower = node.summary.to_ascii_lowercase();
        let path_lower = node.file_path.to_ascii_lowercase();

        let mut exact_hit = false;
        let mut body_bonus: f32 = 0.0;
        for (i, tok) in query_tokens.iter().enumerate() {
            let idf = token_idfs[i];

            if !exact_hit
                && (name_lower == tok.lower
                    || qual_lower == tok.lower
                    || id_lower == tok.lower
                    || (tok.is_code_anchor_ident
                        && (qual_lower.ends_with(&tok.lower)
                            || id_segments.contains(&tok.lower.as_str()))))
            {
                score += EXACT_SYMBOL_BONUS;
                exact_hit = true;
            }

            if tok.lower.len() >= 3 {
                if name_lower.contains(&tok.lower) {
                    score += WEIGHT_NAME * idf;
                } else if id_sym_lower.contains(&tok.lower) {
                    score += WEIGHT_ID_SYM * idf;
                } else if qual_lower.contains(&tok.lower) {
                    score += WEIGHT_QUALIFIED * idf;
                } else if !sig_lower.is_empty() && sig_lower.contains(&tok.lower) {
                    score += WEIGHT_SIGNATURE * idf;
                } else if !sum_lower.is_empty() && sum_lower.contains(&tok.lower) {
                    score += WEIGHT_SUMMARY * idf;
                } else if path_lower.contains(&tok.lower) {
                    score += WEIGHT_PATH * idf;
                }
            } else if name_lower == tok.lower {
                score += WEIGHT_NAME * idf;
            } else if id_sym_lower == tok.lower || id_segments.contains(&tok.lower.as_str()) {
                score += WEIGHT_ID_SYM * idf;
            }
            // Additive signature parameter-type scoring for overload disambiguation
            // (e.g., `JsonWriter::value(double)` vs `value(String)`).
            let param_slice = sig_lower.find('(').map(|i| &sig_lower[i..]).unwrap_or("");
            if !param_slice.is_empty()
                && tok.lower.len() >= 3
                && name_lower != tok.lower
                && param_slice.contains(&tok.lower)
            {
                score += 0.6 * idf.max(0.5);
            }
            if !exact_hit && !node.is_container && tok.lower.len() >= 4 {
                let stripped = ["is_", "has_", "get_", "set_", "is", "has", "get", "set"]
                    .iter()
                    .find_map(|p| name_lower.strip_prefix(p));
                if stripped == Some(tok.lower.as_str()) {
                    score += 2.5;
                    exact_hit = true;
                }
            }
            // In-RAM body token IDF scoring for concrete callables (zero extra disk reads).
            if !node.is_container && body_bonus < BODY_BONUS_CAP && node.has_body_token(tok.hash) {
                let body_idf = idf.max(0.5);
                body_bonus =
                    (body_bonus + WEIGHT_BODY * body_idf * tok.weight.min(1.5)).min(BODY_BONUS_CAP);
            }
        }
        score += body_bonus;

        // Constructor / init intent boost (e.g., "initialized" -> `__init__` / `constructor` / `new`).
        if mentions_init
            && !node.is_container
            && matches!(name_lower.as_str(), "__init__" | "constructor" | "new")
        {
            score += INIT_INTENT_BONUS;
        }

        // Exact hash equality check for rule codes / short identifiers embedded in node name.
        if !exact_hit && !node.name.is_empty() {
            let nh = fnv1a_32_lower(node.name.as_bytes());
            if query_tokens
                .iter()
                .any(|t| t.is_exact_ident && t.hash == nh)
            {
                score += EXACT_SYMBOL_BONUS;
            }
        }

        // Explicit start_nodes / start_paths boost.
        let is_explicit =
            start_node_set.contains(node.id.as_str()) || start_path_set.contains(&node.file_path);
        if is_explicit {
            score += START_NODE_BONUS;
        }

        // Newly hydrated cold-file top symbols injected as wave seeds (foraged -> activate).
        if foraged_set.contains(node.id.as_str()) {
            score += FORAGED_SEED_BONUS;
        }

        // Demote test-file nodes unless query explicitly mentions tests or path is explicit.
        if !is_explicit && !mentions_test && is_test_path(&node.file_path) {
            score *= TEST_NODE_DEMOTION;
        }

        if score > 0.0 {
            seed_scores.insert(node.idx, score);
        }
    }

    SeedState {
        seed_scores,
        query_tokens,
        query_token_lowers,
    }
}
