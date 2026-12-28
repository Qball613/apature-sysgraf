// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Chemotaxis query (< 0.1 ms): binary-search `postings.bin`, exact IDF weighting,
//! `2.0x` code-anchor boost, `0.30x` test-path demotion, top-K file selection.

use std::collections::HashMap;
use sysgraf_chemotaxis::ChemotaxisIndex;
use sysgraf_core::disposition::{is_test_path, query_mentions_test};
use sysgraf_core::tokens::extract_query_tokens;

pub const TEST_PATH_DEMOTION: f32 = 0.08;
pub const START_PATH_BOOST: f32 = 10.0;
pub const PATH_TOKEN_WEIGHT: f32 = 0.85;

#[derive(Debug, Clone)]
pub struct ChemotaxisHit {
    pub file_id: u32,
    pub path: String,
    pub score: f32,
}

/// Score all indexed files against `query` using exact in-RAM `IDF(t)` from `postings.bin`
/// plus directory/filename segment matching, prioritizing non-test implementation files.
pub fn score_files(
    index: &ChemotaxisIndex,
    query: &str,
    start_paths: &[String],
    top_k: usize,
) -> Vec<ChemotaxisHit> {
    let tokens = extract_query_tokens(query, None);
    let mentions_test = query_mentions_test(query);
    let mut scores: HashMap<u32, f32> = HashMap::new();
    let mut token_idfs: Vec<(String, f32)> = Vec::new();

    for tok in &tokens {
        let idf = index.postings.idf(tok.hash).max(0.05);
        token_idfs.push((tok.text.to_ascii_lowercase(), idf));
        let postings = index.postings.lookup_range(tok.hash);
        if postings.is_empty() {
            continue;
        }
        let contrib = idf * tok.weight;
        for p in postings {
            *scores.entry(p.file_id).or_insert(0.0) += contrib;
        }
    }

    // Explicit start_paths always enter the top candidate set.
    let explicit_ids: std::collections::HashSet<u32> = start_paths
        .iter()
        .filter_map(|sp| {
            let norm = sp.replace('\\', "/");
            index.manifest.file_id_by_path(&norm)
        })
        .collect();
    for &fid in &explicit_ids {
        *scores.entry(fid).or_insert(0.0) += START_PATH_BOOST;
    }

    let mut prod_hits: Vec<ChemotaxisHit> = Vec::new();
    let mut test_hits: Vec<ChemotaxisHit> = Vec::new();

    for (file_id, mut score) in scores {
        let Some(entry) = index.manifest.get(file_id) else {
            continue;
        };
        let is_test =
            !explicit_ids.contains(&file_id) && !mentions_test && is_test_path(&entry.path);

        // Credit path/filename segments (e.g., `parentheses.ts`, `form_mapping.go`, `fixes.rs`).
        let path_low = entry.path.to_ascii_lowercase();
        let path_segs: Vec<&str> = path_low
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| s.len() >= 3)
            .collect();
        for (tok_low, idf) in &token_idfs {
            if path_segs
                .iter()
                .any(|seg| *seg == tok_low.as_str() || seg.starts_with(tok_low.as_str()))
            {
                score += idf * PATH_TOKEN_WEIGHT;
            }
        }

        if is_test {
            score *= TEST_PATH_DEMOTION;
            test_hits.push(ChemotaxisHit {
                file_id,
                path: entry.path.clone(),
                score,
            });
        } else {
            prod_hits.push(ChemotaxisHit {
                file_id,
                path: entry.path.clone(),
                score,
            });
        }
    }

    let cmp = |a: &ChemotaxisHit, b: &ChemotaxisHit| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.file_id.cmp(&b.file_id))
    };
    prod_hits.sort_by(cmp);
    if prod_hits.len() >= top_k {
        prod_hits.truncate(top_k);
        return prod_hits;
    }
    test_hits.sort_by(cmp);
    prod_hits.extend(test_hits.into_iter().take(top_k - prod_hits.len()));
    prod_hits
}
