// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! 3-hop neuromorphic spreading activation with downward container conduction (F7),
//! hub centrality damping, and vascular edge flux reinforcement.

use crate::seed::compute_seeds;
use std::collections::{HashMap, HashSet};
use std::time::Instant;
use sysgraf_chemotaxis::ChemotaxisIndex;
use sysgraf_core::lang::{is_callable_kind, lang_profile};
use sysgraf_forage::{CsrGraph, RelType};

pub const HOPS: usize = 3;
pub const DEPTH_FACTOR: f32 = 0.72;
pub const CONTAINER_RANK_ATTENUATION: f32 = 0.55;
pub const CONTAINER_DOWNWARD_FACTOR: f32 = 0.85;
pub const ENTRY_OR_QUERY_CHILD_BONUS: f32 = 1.25;
pub const FLUX_REINFORCE_DELTA: f32 = 0.15;
pub const FLUX_MAX: f32 = 5.0;
const MIN_FRONTIER_ENERGY: f32 = 0.01;
const MAX_PROPAGATED_ENERGY: f32 = 4.0;
const LOW_FAN_IN_CALL_PROPAGATION_CAP: f32 = 12.0;

#[inline]
pub fn hub_centrality_damping(out_degree: usize) -> f32 {
    1.0 / (1.0 + (out_degree.saturating_sub(4) as f32).ln_1p())
}

#[derive(Debug, Clone)]
pub struct ActivatedNode {
    pub idx: u32,
    pub seed_score: f32,
    pub propagated_energy: f32,
    pub final_score: f32,
    pub is_container: bool,
    pub is_callable: bool,
}

#[derive(Debug, Clone)]
pub struct ActivationResult {
    pub ranked: Vec<ActivatedNode>,
    pub elapsed_ms: f64,
    pub reinforced_edges: usize,
}

/// Run the single continuous spreading-activation wave over `CsrGraph`:
/// `final_score = seed_score + propagated_energy` (with `x 0.55` container attenuation).
pub fn spread_activation(
    index: &ChemotaxisIndex,
    graph: &mut CsrGraph,
    query: &str,
    start_nodes: &[String],
    start_paths: &[String],
    foraged_seed_node_ids: &[String],
) -> ActivationResult {
    let t0 = Instant::now();
    graph.ensure_csr();

    let seeds = compute_seeds(
        index,
        graph,
        query,
        start_nodes,
        start_paths,
        foraged_seed_node_ids,
    );

    let mut frontier: HashMap<u32, f32> = seeds.seed_scores.clone();
    let mut propagated: HashMap<u32, f32> = HashMap::new();
    let mut traversed_edges: HashSet<usize> = HashSet::new();

    for _hop in 0..HOPS {
        if frontier.is_empty() {
            break;
        }
        let mut next_frontier: HashMap<u32, f32> = HashMap::new();

        for (&src_idx, &src_energy) in &frontier {
            if src_energy < MIN_FRONTIER_ENERGY {
                continue;
            }
            let Some(src) = graph.nodes.get(src_idx as usize) else {
                continue;
            };
            if !src.alive {
                continue;
            }
            let edge_idxs = graph.out_edge_indices(src_idx);
            let out_deg = edge_idxs.len();
            let in_deg = graph.in_edge_indices(src_idx).len();
            // Struct/class/interface containers are immune to hub damping on structural fan-in (Mk2 Go/Java rule).
            let damping = if src.is_container {
                1.0
            } else if in_deg >= 6 && in_deg * 2 >= out_deg {
                1.0 / (1.0 + (in_deg as f32).ln_1p())
            } else {
                hub_centrality_damping(out_deg)
            };
            let is_thin_wrapper = !src.is_container
                && is_callable_kind(&src.kind)
                && src.line_end.saturating_sub(src.line_start) <= 8;
            let src_profile = lang_profile(src.lang_id);

            for &ei_u32 in edge_idxs {
                let ei = ei_u32 as usize;
                let edge = graph.edges[ei];
                let Some(dst) = graph.nodes.get(edge.dst as usize) else {
                    continue;
                };
                if !dst.alive {
                    continue;
                }

                let (delta, edge_cap) = if src.is_container
                    && matches!(edge.rel, RelType::Contains | RelType::MethodOf)
                    && is_callable_kind(&dst.kind)
                {
                    // Downward container conduction into child callables (F7).
                    let mut d = src_energy * CONTAINER_DOWNWARD_FACTOR;
                    let dst_profile = lang_profile(dst.lang_id);
                    let dst_lower = dst.name.to_ascii_lowercase();
                    let matches_query = seeds
                        .query_token_lowers
                        .iter()
                        .any(|q| dst_lower.contains(q.as_str()));
                    if dst_profile.is_entry_method(&dst.name) || matches_query {
                        d += ENTRY_OR_QUERY_CHILD_BONUS * DEPTH_FACTOR;
                    }
                    (d, MAX_PROPAGATED_ENERGY)
                } else {
                    let cond = src_profile.edge_conductance.for_rel(edge.rel.as_str());
                    // Zero-cost thin-wrapper continuation: short forwarding wrappers conduct full energy to leaf workers.
                    let effective_depth = if is_thin_wrapper && edge.rel == RelType::Calls {
                        1.0
                    } else {
                        DEPTH_FACTOR
                    };
                    // Destination fan-in damping prevents high-in-degree helpers (e.g. `record_once`)
                    // from multiplying accumulated wave energy 20x-30x above query-matching methods.
                    let (dst_fan_in_damp, edge_cap) = if edge.rel == RelType::Calls {
                        let dst_in_deg = graph.in_edge_indices(dst.idx).len().max(1);
                        let cap = if dst_in_deg <= 5 {
                            LOW_FAN_IN_CALL_PROPAGATION_CAP
                        } else {
                            MAX_PROPAGATED_ENERGY
                        };
                        (1.0 / (dst_in_deg as f32).sqrt(), cap)
                    } else {
                        (1.0, MAX_PROPAGATED_ENERGY)
                    };
                    (
                        src_energy
                            * cond
                            * edge.flux.sqrt()
                            * effective_depth
                            * damping
                            * dst_fan_in_damp,
                        edge_cap,
                    )
                };

                if delta >= MIN_FRONTIER_ENERGY {
                    let prop = propagated.entry(dst.idx).or_insert(0.0);
                    *prop = (*prop + delta).min(edge_cap);
                    let nf = next_frontier.entry(dst.idx).or_insert(0.0);
                    *nf = (*nf + delta).min(edge_cap);
                    traversed_edges.insert(ei);
                }
            }
        }

        frontier = next_frontier;
    }

    // Vascular reinforcement on traversed active edges.
    let reinforced_edges = traversed_edges.len();
    for ei in traversed_edges {
        graph.reinforce_edge(ei, FLUX_REINFORCE_DELTA, FLUX_MAX);
    }

    // Collect all visited nodes and apply container rank attenuation (x 0.55).
    let mut visited: HashSet<u32> =
        HashSet::with_capacity(seeds.seed_scores.len() + propagated.len());
    visited.extend(seeds.seed_scores.keys().copied());
    visited.extend(propagated.keys().copied());

    let mut ranked: Vec<ActivatedNode> = visited
        .into_iter()
        .filter_map(|idx| {
            let node = graph.nodes.get(idx as usize)?;
            if !node.alive {
                return None;
            }
            let seed_score = seeds.seed_scores.get(&idx).copied().unwrap_or(0.0);
            let propagated_energy = propagated.get(&idx).copied().unwrap_or(0.0);
            let raw = seed_score + propagated_energy;
            if raw <= 0.0 {
                return None;
            }
            let final_score = if node.is_container {
                raw * CONTAINER_RANK_ATTENUATION
            } else {
                raw
            };
            Some(ActivatedNode {
                idx,
                seed_score,
                propagated_energy,
                final_score,
                is_container: node.is_container,
                is_callable: is_callable_kind(&node.kind),
            })
        })
        .collect();

    // Sort strictly by callable-first, non-container before container, then final_score descending.
    ranked.sort_by(|a, b| {
        a.is_container
            .cmp(&b.is_container)
            .then_with(|| b.is_callable.cmp(&a.is_callable))
            .then_with(|| {
                b.final_score
                    .partial_cmp(&a.final_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.idx.cmp(&b.idx))
    });

    ActivationResult {
        ranked,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        reinforced_edges,
    }
}
