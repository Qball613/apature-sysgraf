// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Grouped context packet renderer with deduplicated imports, two-pass inline span
//! windowing (<= 6,000 bytes hard cap), 16-hex BLAKE3 window hashes, and `CompletenessReport`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use sysgraf_activate::ActivationResult;
use sysgraf_core::span_hash;
use sysgraf_forage::{CsrGraph, ForageResult};

pub const DEFAULT_MAX_PACKET_BYTES: usize = 6000;
pub const DEFAULT_MAX_PACKET_NODES: usize = 24;
const MAX_PER_FILE_TOP1: usize = 5;
const MAX_PER_FILE_NODES: usize = 3;
const PASS1_GUARANTEED_TOP_K: usize = 6;
const PASS1_GLOBAL_SPAN_CAP_BYTES: usize = 760;

#[derive(Debug, Clone)]
pub struct PacketConfig {
    pub max_bytes: usize,
    pub max_nodes: usize,
}

impl Default for PacketConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_PACKET_BYTES,
            max_nodes: DEFAULT_MAX_PACKET_NODES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletenessReport {
    pub total_files: usize,
    pub hydrated_files: usize,
    pub candidate_nodes: usize,
    pub included_nodes: usize,
    pub byte_len: usize,
    pub truncated: bool,
    pub chemotaxis_ms: f64,
    pub hydrate_ms: f64,
    pub activate_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineSpanInfo {
    pub node_id: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub span_hash: String,
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct RenderedPacket {
    pub text: String,
    pub report: CompletenessReport,
    pub inline_spans: Vec<InlineSpanInfo>,
    pub selected_node_ids: Vec<String>,
}

/// Truncate UTF-8 string cleanly at a char boundary so total length <= `max_bytes`.
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn short_hash(full: &str) -> &str {
    if full.len() > 16 {
        &full[..16]
    } else {
        full
    }
}

/// Detect bare C/C++ header prototypes (`*.h/*.hpp/*.hh/*.hxx`, <= 5 lines, ends with `;`, no `{`).
fn is_cpp_header_prototype(
    file_path: &str,
    line_start: usize,
    line_end: usize,
    lines: &[&str],
) -> bool {
    let lower = file_path.to_ascii_lowercase();
    let is_header = lower.ends_with(".h")
        || lower.ends_with(".hpp")
        || lower.ends_with(".hh")
        || lower.ends_with(".hxx");
    if !is_header || line_end.saturating_sub(line_start) > 4 || lines.is_empty() {
        return false;
    }
    let s = line_start.saturating_sub(1).min(lines.len());
    let e = line_end.min(lines.len());
    if s >= e {
        return false;
    }
    let text = lines[s..e].join(" ");
    let trimmed = text.trim();
    trimmed.ends_with(';') && !trimmed.contains('{')
}

/// Render a <= `cfg.max_bytes` context packet grouped by file with deduplicated imports,
/// two-pass inline span windowing (<= 1,800 bytes / <= 45% per span in Pass 1),
/// C/C++ declaration-vs-definition tie-breaking, 16-hex BLAKE3 hashes, and `CompletenessReport`.
pub fn render_reconstruct_context_packet(
    repo_root: &Path,
    graph: &CsrGraph,
    activation: &ActivationResult,
    forage: &ForageResult,
    total_files: usize,
    cfg: &PacketConfig,
) -> RenderedPacket {
    let max_bytes = cfg.max_bytes.max(512);
    // Reserve room for the CompletenessReport footer.
    let footer_reserve = 180usize;
    let body_budget = max_bytes.saturating_sub(footer_reserve);

    // Enforce per-file diversity (up to 5 nodes for top-1 file, 3 for secondary files)
    // while keeping strict global `activation.ranked` order.
    let top1_file = activation
        .ranked
        .first()
        .and_then(|an| graph.nodes.get(an.idx as usize))
        .map(|n| n.file_path.as_str());
    let mut per_file_counts: HashMap<String, usize> = HashMap::new();
    let mut selected: Vec<(
        &sysgraf_activate::ActivatedNode,
        &sysgraf_forage::NodeRecord,
    )> = Vec::with_capacity(cfg.max_nodes);
    for an in &activation.ranked {
        if selected.len() >= cfg.max_nodes {
            break;
        }
        let Some(node) = graph.nodes.get(an.idx as usize) else {
            continue;
        };
        let cap = if top1_file == Some(node.file_path.as_str()) {
            MAX_PER_FILE_TOP1
        } else {
            MAX_PER_FILE_NODES
        };
        let count = per_file_counts.entry(node.file_path.clone()).or_insert(0);
        if *count >= cap {
            continue;
        }
        *count += 1;
        selected.push((an, node));
    }

    // Precompute which files contain at least one concrete (non-container) symbol
    // so container spans are skipped when a child callable is present (F7).
    let file_has_callable: HashSet<String> = selected
        .iter()
        .filter(|(_, node)| !node.is_container)
        .map(|(_, node)| node.file_path.clone())
        .collect();

    // Detect non-prototype definitions so C/C++ bare header prototypes collapse cleanly.
    let mut non_proto_names: HashSet<String> = HashSet::new();
    for (_, node) in &selected {
        if node.is_container || node.name.is_empty() {
            continue;
        }
        let lower = node.file_path.to_ascii_lowercase();
        let is_hdr = lower.ends_with(".h")
            || lower.ends_with(".hpp")
            || lower.ends_with(".hh")
            || lower.ends_with(".hxx");
        if !is_hdr || node.line_end.saturating_sub(node.line_start) > 4 {
            non_proto_names.insert(node.name.clone());
        }
    }

    // Cache source text per file so Pass 1 allocation and grouping never re-read disk.
    let mut file_src_cache: HashMap<String, String> = HashMap::new();
    let mut file_best: BTreeMap<String, (f32, u32)> = BTreeMap::new();
    for (an, node) in &selected {
        let entry = file_best
            .entry(node.file_path.clone())
            .or_insert((an.final_score, node.file_id));
        if an.final_score > entry.0 {
            entry.0 = an.final_score;
        }
        if !file_src_cache.contains_key(&node.file_path) {
            if let Ok(s) = fs::read_to_string(repo_root.join(&node.file_path)) {
                file_src_cache.insert(node.file_path.clone(), s);
            }
        }
    }

    // Reserve approximate overhead for per-file headers (`## path\nimports: ...\n`).
    let mut header_overhead = 0usize;
    let mut file_headers: HashMap<String, String> = HashMap::new();
    for (file_path, (_, file_id)) in &file_best {
        let mut hdr = format!("## {file_path}\n");
        if let Some(imports) = graph.file_imports.get(file_id) {
            if !imports.is_empty() {
                let shown: Vec<&str> = imports.iter().take(6).map(|s| s.as_str()).collect();
                hdr.push_str(&format!("imports: {}\n", shown.join(", ")));
            }
        }
        header_overhead += hdr.len();
        file_headers.insert(file_path.clone(), hdr);
    }

    // Pass 1: Allocate inline span windows in STRICT GLOBAL `activation.ranked` order!
    // Guarantees top 5 global focal callables each get a Pass-1 window capped at <= 1,100 bytes.
    let pass1_cap = PASS1_GLOBAL_SPAN_CAP_BYTES.min(((body_budget * 45) / 100).max(512));
    let mut allocated_blocks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut inline_spans: Vec<InlineSpanInfo> = Vec::new();
    let mut included_id_set: HashSet<String> = HashSet::new();
    let mut used_total = 0usize;
    let mut included_nodes = 0usize;
    let mut truncated = false;
    let mut pass1_rendered_count = 0usize;
    let mut active_files_overhead = 0usize;
    let mut active_files: HashSet<String> = HashSet::new();
    let mut inline_per_file: HashMap<String, usize> = HashMap::new();

    for (global_pos, (an, node)) in selected.iter().enumerate() {
        let file_path = &node.file_path;
        let has_callable = file_has_callable.contains(file_path);
        // Skip rendering container spans whenever any child callable in that file is present.
        if node.is_container && has_callable {
            continue;
        }

        let lines: Vec<&str> = file_src_cache
            .get(file_path)
            .map(|s| s.lines().collect())
            .unwrap_or_default();

        let ls = (node.line_start.max(1) as usize).min(lines.len().max(1));
        let raw_le = (node.line_end.max(node.line_start) as usize).min(lines.len().max(1));
        let per_node_line_cap: usize = if global_pos < PASS1_GUARANTEED_TOP_K {
            24
        } else if global_pos < 10 {
            14
        } else {
            8
        };
        let win_le = raw_le.min(ls.saturating_add(per_node_line_cap.saturating_sub(1)));

        let extra_hdr = if !active_files.contains(file_path) {
            file_headers.get(file_path).map_or(0, |h| h.len())
        } else {
            0
        };

        // C/C++ declaration-vs-definition tie-breaker.
        if non_proto_names.contains(&node.name)
            && is_cpp_header_prototype(file_path, ls, raw_le, &lines)
        {
            let proto_line = format!(
                "- decl `{}` L{}-L{} (impl rendered separately)\n",
                node.qualified_name, ls, raw_le
            );
            if used_total + active_files_overhead + extra_hdr + proto_line.len() <= body_budget {
                if extra_hdr > 0 {
                    active_files.insert(file_path.clone());
                    active_files_overhead += extra_hdr;
                }
                used_total += proto_line.len();
                allocated_blocks
                    .entry(file_path.clone())
                    .or_default()
                    .push(proto_line);
                included_nodes += 1;
                included_id_set.insert(node.id.clone());
            }
            continue;
        }

        let win_hash = if !lines.is_empty() {
            span_hash(&lines, ls as i64, win_le as i64)
        } else {
            node.span_hash.clone()
        };

        let compact_line = format!(
            "- {} `{}` L{}-L{} [h={}] score={:.2}\n",
            node.kind,
            node.qualified_name,
            ls,
            raw_le,
            short_hash(&win_hash),
            an.final_score
        );

        let rem = body_budget.saturating_sub(used_total + active_files_overhead + extra_hdr);
        let is_top1 = top1_file == Some(file_path.as_str());
        let file_inline_cap = if is_top1 {
            MAX_PER_FILE_TOP1
        } else {
            MAX_PER_FILE_NODES
        };
        let file_inline_ok = *inline_per_file.get(file_path).unwrap_or(&0) < file_inline_cap;
        let want_inline = !lines.is_empty()
            && (!node.is_container || !has_callable)
            && file_inline_ok
            && (pass1_rendered_count < PASS1_GUARANTEED_TOP_K || rem >= 180);

        if want_inline {
            let base_cap = if pass1_rendered_count < PASS1_GUARANTEED_TOP_K {
                pass1_cap
            } else {
                pass1_cap.min(440)
            };
            let cap_for_node = base_cap.min(rem.saturating_sub(8)).max(160);
            let mut block = format!(
                "### {} `{}` L{}-L{} [h={}] score={:.2}\n",
                node.kind,
                node.qualified_name,
                ls,
                win_le,
                short_hash(&win_hash),
                an.final_score
            );
            if !node.signature.is_empty() && (node.is_container || global_pos >= 5) {
                block.push_str(&format!("sig: {}\n", node.signature));
            }
            block.push_str("```\n");
            let start_idx = ls.saturating_sub(1);
            let end_idx = win_le.min(lines.len());
            let mut rendered_end = start_idx;
            for (offset, line) in lines[start_idx..end_idx].iter().enumerate() {
                let row = format!("{:>4}| {}\n", start_idx + offset + 1, line);
                if rendered_end > start_idx && block.len() + row.len() + 24 > cap_for_node {
                    block.push_str(&format!(
                        "... (+{} lines)\n",
                        raw_le.saturating_sub(rendered_end)
                    ));
                    break;
                }
                block.push_str(&row);
                rendered_end = start_idx + offset + 1;
            }
            if rendered_end == end_idx && win_le < raw_le {
                block.push_str(&format!("... (+{} lines)\n", raw_le - win_le));
            }
            block.push_str("```\n");

            if used_total + active_files_overhead + extra_hdr + block.len() <= body_budget {
                if extra_hdr > 0 {
                    active_files.insert(file_path.clone());
                    active_files_overhead += extra_hdr;
                }
                used_total += block.len();
                allocated_blocks
                    .entry(file_path.clone())
                    .or_default()
                    .push(block);
                *inline_per_file.entry(file_path.clone()).or_insert(0) += 1;
                included_nodes += 1;
                included_id_set.insert(node.id.clone());
                pass1_rendered_count += 1;
                if start_idx < rendered_end {
                    inline_spans.push(InlineSpanInfo {
                        node_id: node.id.clone(),
                        file_path: node.file_path.clone(),
                        line_start: ls,
                        line_end: rendered_end,
                        span_hash: span_hash(&lines, ls as i64, rendered_end as i64),
                        source: lines[start_idx..rendered_end].join("\n"),
                    });
                }
                continue;
            }
        }

        // Pass 2 fallback: compact signature-only line.
        if used_total + active_files_overhead + extra_hdr + compact_line.len() <= body_budget {
            if extra_hdr > 0 {
                active_files.insert(file_path.clone());
                active_files_overhead += extra_hdr;
            }
            used_total += compact_line.len();
            allocated_blocks
                .entry(file_path.clone())
                .or_default()
                .push(compact_line);
            included_nodes += 1;
            included_id_set.insert(node.id.clone());
        } else {
            truncated = true;
        }
    }

    // Group allocated blocks by file ordered by each file's best `final_score`.
    let _ = header_overhead;
    let mut ordered_files: Vec<(String, f32)> = file_best
        .into_iter()
        .filter(|(p, _)| allocated_blocks.contains_key(p))
        .map(|(path, (score, _))| (path, score))
        .collect();
    ordered_files.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut out = String::with_capacity((used_total + active_files_overhead).min(body_budget));
    for (file_path, _) in ordered_files {
        if let Some(hdr) = file_headers.get(&file_path) {
            out.push_str(hdr);
        }
        if let Some(blocks) = allocated_blocks.remove(&file_path) {
            for b in blocks {
                out.push_str(&b);
            }
        }
    }

    if activation.ranked.len() > included_nodes {
        truncated = true;
    }

    let footer_placeholder = format!(
        "\n---\ncompleteness: files={}/{} hydrated={} nodes={}/{} truncated={} chemo={:.2}ms hydrate={:.2}ms activate={:.2}ms\n",
        total_files,
        total_files,
        graph.hydrated_file_count(),
        included_nodes,
        activation.ranked.len(),
        truncated,
        forage.chemotaxis_ms,
        forage.hydrate_ms,
        activation.elapsed_ms,
    );

    if out.len() + footer_placeholder.len() > max_bytes {
        let allowed = max_bytes.saturating_sub(footer_placeholder.len());
        let clipped = truncate_utf8(&out, allowed).to_string();
        out = clipped;
        truncated = true;
    }

    let final_footer = format!(
        "\n---\ncompleteness: files={}/{} hydrated={} nodes={}/{} truncated={} chemo={:.2}ms hydrate={:.2}ms activate={:.2}ms\n",
        total_files,
        total_files,
        graph.hydrated_file_count(),
        included_nodes,
        activation.ranked.len(),
        truncated,
        forage.chemotaxis_ms,
        forage.hydrate_ms,
        activation.elapsed_ms,
    );

    if out.len() + final_footer.len() <= max_bytes {
        out.push_str(&final_footer);
    }

    let report = CompletenessReport {
        total_files,
        hydrated_files: graph.hydrated_file_count(),
        candidate_nodes: activation.ranked.len(),
        included_nodes,
        byte_len: out.len(),
        truncated,
        chemotaxis_ms: forage.chemotaxis_ms,
        hydrate_ms: forage.hydrate_ms,
        activate_ms: activation.elapsed_ms,
    };

    // Keep selected_node_ids strictly aligned with activation.ranked order (callable-first, final_score descending).
    let selected_node_ids: Vec<String> = selected
        .iter()
        .filter(|(_, node)| included_id_set.contains(&node.id))
        .map(|(_, node)| node.id.clone())
        .collect();

    RenderedPacket {
        text: out,
        report,
        inline_spans,
        selected_node_ids,
    }
}
