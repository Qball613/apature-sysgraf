// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Compact in-memory `u32` `CsrGraph` with `HashMap` string interning,
//! `HashSet` edge deduplication, and incremental dirty-flag CSR rebuild.

use std::collections::{HashMap, HashSet};
use sysgraf_core::lang::{is_callable_kind, is_container_kind, lang_profile, LangId};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelType {
    Contains = 0,
    MethodOf = 1,
    Calls = 2,
    Imports = 3,
    Reexports = 4,
    IncludesMod = 5,
    Includes = 6,
    Implements = 7,
    Inherits = 8,
    References = 9,
    Other = 10,
}

impl RelType {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(rel: &str) -> Self {
        match rel {
            "CONTAINS" => RelType::Contains,
            "METHOD_OF" => RelType::MethodOf,
            "CALLS" => RelType::Calls,
            "IMPORTS" => RelType::Imports,
            "REEXPORTS" => RelType::Reexports,
            "INCLUDES_MOD" => RelType::IncludesMod,
            "INCLUDES" => RelType::Includes,
            "IMPLEMENTS" => RelType::Implements,
            "INHERITS" => RelType::Inherits,
            "REFERENCES" | "USES" => RelType::References,
            _ => RelType::Other,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            RelType::Contains => "CONTAINS",
            RelType::MethodOf => "METHOD_OF",
            RelType::Calls => "CALLS",
            RelType::Imports => "IMPORTS",
            RelType::Reexports => "REEXPORTS",
            RelType::IncludesMod => "INCLUDES_MOD",
            RelType::Includes => "INCLUDES",
            RelType::Implements => "IMPLEMENTS",
            RelType::Inherits => "INHERITS",
            RelType::References => "REFERENCES",
            RelType::Other => "OTHER",
        }
    }

    pub const fn is_pseudopod_rel(self) -> bool {
        matches!(
            self,
            RelType::Reexports
                | RelType::IncludesMod
                | RelType::Imports
                | RelType::Includes
                | RelType::Calls
        )
    }
}

#[derive(Debug, Clone)]
pub struct NodeRecord {
    pub idx: u32,
    pub id: String,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub file_id: u32,
    pub file_path: String,
    pub lang_id: LangId,
    pub line_start: i64,
    pub line_end: i64,
    pub span_hash: String,
    pub parent_name: String,
    pub signature: String,
    pub summary: String,
    pub is_container: bool,
    pub alive: bool,
    /// Sorted, deduplicated lowercase FNV-1a token hashes extracted from the node's source body.
    pub body_token_hashes: Vec<u32>,
}

impl NodeRecord {
    #[inline]
    pub fn has_body_token(&self, hash: u32) -> bool {
        self.body_token_hashes.binary_search(&hash).is_ok()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EdgeRecord {
    pub src: u32,
    pub dst: u32,
    pub rel: RelType,
    pub flux: f32,
}

#[derive(Debug, Clone)]
pub struct PendingRef {
    pub src_idx: u32,
    pub src_lang: LangId,
    pub target: String,
    pub qualifier: String,
    pub rel: RelType,
    pub exact: bool,
}

#[derive(Debug, Default, Clone)]
pub struct CsrGraph {
    pub nodes: Vec<NodeRecord>,
    pub node_id_to_idx: HashMap<String, u32>,
    pub name_to_idxs: HashMap<String, Vec<u32>>,
    pub file_to_nodes: HashMap<u32, Vec<u32>>,
    pub file_detail_level: HashMap<u32, u8>,
    pub pending_refs: HashMap<String, Vec<PendingRef>>,
    pub file_outgoing_refs: HashMap<u32, Vec<PendingRef>>,
    pub file_imports: HashMap<u32, Vec<String>>,
    edge_set: HashSet<(u32, u32, RelType)>,
    pub edges: Vec<EdgeRecord>,
    pub out_offsets: Vec<u32>,
    pub out_edges: Vec<u32>,
    pub in_offsets: Vec<u32>,
    pub in_edges: Vec<u32>,
    dirty: bool,
}

impl CsrGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn hydrated_file_count(&self) -> usize {
        self.file_detail_level.values().filter(|&&d| d >= 1).count()
    }

    /// Insert or update a node by string ID, returning its dense `u32` index.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_node(
        &mut self,
        id: String,
        name: String,
        kind: String,
        file_id: u32,
        file_path: String,
        lang_id: LangId,
        line_start: i64,
        line_end: i64,
        span_hash: String,
        parent_name: String,
        signature: String,
        summary: String,
    ) -> u32 {
        let qualified_name = if parent_name.is_empty() {
            name.clone()
        } else {
            format!("{parent_name}::{name}")
        };
        let is_container = is_container_kind(&kind);

        if let Some(&idx) = self.node_id_to_idx.get(&id) {
            let n = &mut self.nodes[idx as usize];
            n.name = name.clone();
            n.qualified_name = qualified_name;
            n.kind = kind;
            n.file_id = file_id;
            n.file_path = file_path;
            n.lang_id = lang_id;
            n.line_start = line_start;
            n.line_end = line_end;
            n.span_hash = span_hash;
            n.parent_name = parent_name;
            n.signature = signature;
            n.summary = summary;
            n.is_container = is_container;
            n.alive = true;
            let file_nodes = self.file_to_nodes.entry(file_id).or_default();
            if !file_nodes.contains(&idx) {
                file_nodes.push(idx);
            }
            self.dirty = true;
            return idx;
        }

        let idx = self.nodes.len() as u32;
        self.node_id_to_idx.insert(id.clone(), idx);
        self.name_to_idxs.entry(name.clone()).or_default().push(idx);
        self.file_to_nodes.entry(file_id).or_default().push(idx);
        self.nodes.push(NodeRecord {
            idx,
            id,
            name,
            qualified_name,
            kind,
            file_id,
            file_path,
            lang_id,
            line_start,
            line_end,
            span_hash,
            parent_name,
            signature,
            summary,
            is_container,
            alive: true,
            body_token_hashes: Vec::new(),
        });
        self.dirty = true;
        idx
    }

    /// Mark existing nodes for `file_id` dead before re-hydrating after an edit.
    pub fn clear_file(&mut self, file_id: u32) {
        if let Some(idxs) = self.file_to_nodes.remove(&file_id) {
            for idx in idxs {
                if let Some(n) = self.nodes.get_mut(idx as usize) {
                    n.alive = false;
                }
            }
        }
        self.file_outgoing_refs.remove(&file_id);
        self.file_imports.remove(&file_id);
        self.file_detail_level.insert(file_id, 0);
        self.dirty = true;
    }

    /// Add a deduplicated directed edge to the graph.
    pub fn add_edge(&mut self, src: u32, dst: u32, rel: RelType, initial_flux: f32) -> bool {
        if src == dst {
            return false;
        }
        if !self.edge_set.insert((src, dst, rel)) {
            return false;
        }
        self.edges.push(EdgeRecord {
            src,
            dst,
            rel,
            flux: initial_flux.clamp(0.1, 5.0),
        });
        self.dirty = true;
        true
    }

    /// Build or refresh CSR offset/edge arrays if dirty.
    pub fn ensure_csr(&mut self) {
        if !self.dirty && self.out_offsets.len() == self.nodes.len() + 1 {
            return;
        }
        let n = self.nodes.len();
        let mut out_counts = vec![0u32; n];
        let mut in_counts = vec![0u32; n];

        for e in &self.edges {
            let s = e.src as usize;
            let d = e.dst as usize;
            if s < n && d < n && self.nodes[s].alive && self.nodes[d].alive {
                out_counts[s] += 1;
                in_counts[d] += 1;
            }
        }

        let mut out_offsets = vec![0u32; n + 1];
        let mut in_offsets = vec![0u32; n + 1];
        for i in 0..n {
            out_offsets[i + 1] = out_offsets[i] + out_counts[i];
            in_offsets[i + 1] = in_offsets[i] + in_counts[i];
        }

        let mut out_edges = vec![0u32; out_offsets[n] as usize];
        let mut in_edges = vec![0u32; in_offsets[n] as usize];
        let mut out_cursor = out_offsets[..n].to_vec();
        let mut in_cursor = in_offsets[..n].to_vec();

        for (ei, e) in self.edges.iter().enumerate() {
            let s = e.src as usize;
            let d = e.dst as usize;
            if s < n && d < n && self.nodes[s].alive && self.nodes[d].alive {
                let oc = out_cursor[s] as usize;
                out_edges[oc] = ei as u32;
                out_cursor[s] += 1;

                let ic = in_cursor[d] as usize;
                in_edges[ic] = ei as u32;
                in_cursor[d] += 1;
            }
        }

        self.out_offsets = out_offsets;
        self.out_edges = out_edges;
        self.in_offsets = in_offsets;
        self.in_edges = in_edges;
        self.dirty = false;
    }

    /// Outgoing edge indices for `node_idx` (requires `ensure_csr()`).
    #[inline]
    pub fn out_edge_indices(&self, node_idx: u32) -> &[u32] {
        let i = node_idx as usize;
        if i + 1 >= self.out_offsets.len() {
            return &[];
        }
        let s = self.out_offsets[i] as usize;
        let e = self.out_offsets[i + 1] as usize;
        &self.out_edges[s..e]
    }

    /// Incoming edge indices for `node_idx` (requires `ensure_csr()`).
    #[inline]
    pub fn in_edge_indices(&self, node_idx: u32) -> &[u32] {
        let i = node_idx as usize;
        if i + 1 >= self.in_offsets.len() {
            return &[];
        }
        let s = self.in_offsets[i] as usize;
        let e = self.in_offsets[i + 1] as usize;
        &self.in_edges[s..e]
    }

    /// Vascular reinforcement of a traversed edge: `flux = (flux + delta).min(max_flux)`.
    #[inline]
    pub fn reinforce_edge(&mut self, edge_idx: usize, delta: f32, max_flux: f32) {
        if let Some(edge) = self.edges.get_mut(edge_idx) {
            edge.flux = (edge.flux + delta).min(max_flux);
        }
    }

    /// Select top concrete symbol `node_id`s for a newly hydrated cold file so
    /// `sysgraf-activate` immediately injects them as wave seeds.
    ///
    /// Prioritizes non-container callables and language `entry_methods`, skipping the bare `file` node.
    pub fn top_symbol_node_ids_for_file(&self, file_id: u32, limit: usize) -> Vec<String> {
        let Some(idxs) = self.file_to_nodes.get(&file_id) else {
            return Vec::new();
        };
        let mut scored: Vec<(i32, usize, &str)> = Vec::new();
        for &idx in idxs {
            let Some(n) = self.nodes.get(idx as usize) else {
                continue;
            };
            if !n.alive || n.kind == "file" {
                continue;
            }
            let profile = lang_profile(n.lang_id);
            let mut priority: i32 = 0;
            if is_callable_kind(&n.kind) {
                priority += 100;
                if profile.is_entry_method(&n.name) {
                    priority += 40;
                }
            } else if !n.is_container {
                priority += 50;
            } else {
                // class / struct / trait / impl containers ranked below concrete callables
                priority += 10;
            }
            // Prefer symbols with non-trivial bodies (longer span), capped to avoid outliers.
            let span_len = (n.line_end - n.line_start).max(0) as usize;
            priority += (span_len.min(60) / 5) as i32;
            scored.push((priority, n.idx as usize, n.id.as_str()));
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored
            .into_iter()
            .take(limit)
            .map(|(_, _, id)| id.to_string())
            .collect()
    }
}
