// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! On-demand Tree-sitter hydration (`detail_level = 0 -> 1`) and 1-hop pseudopod expansion.

use crate::chemotaxis_query::score_files;
use crate::csr::{CsrGraph, PendingRef, RelType};
use anyhow::Result;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;
use sysgraf_chemotaxis::{ChemotaxisIndex, FileEntry};
use sysgraf_core::lang::{lang_profile, LangId};
use sysgraf_core::tokens::{extract_file_token_hashes, extract_query_tokens, fnv1a_32_lower};
use sysgraf_core::{file_node, CipherRegistry, Extraction};

/// Skip giant generated parser/lexer files (e.g., Bison/Flex `src/parser.c`) during on-demand hydration.
const MAX_HYDRATE_FILE_BYTES: u64 = 300 * 1024;

#[derive(Debug, Clone)]
pub struct ForageConfig {
    pub top_k_files: usize,
    pub max_neighbor_files: usize,
    pub top_symbols_per_foraged_file: usize,
}

impl Default for ForageConfig {
    fn default() -> Self {
        Self {
            top_k_files: 10,
            max_neighbor_files: 6,
            top_symbols_per_foraged_file: 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ForageResult {
    pub primary_files: Vec<u32>,
    pub neighbor_files: Vec<u32>,
    pub newly_hydrated_files: Vec<u32>,
    /// Top concrete symbol `node_id`s from newly hydrated cold files, injected into
    /// `sysgraf-activate` as wave seeds.
    pub foraged_seed_node_ids: Vec<String>,
    pub chemotaxis_ms: f64,
    pub hydrate_ms: f64,
}

fn dir_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn stem_of(path: &str) -> &str {
    let fname = path.rsplit('/').next().unwrap_or(path);
    match fname.rsplit_once('.') {
        Some((stem, _)) => stem,
        None => fname,
    }
}

fn ext_of(path: &str) -> &str {
    let fname = path.rsplit('/').next().unwrap_or(path);
    match fname.rsplit_once('.') {
        Some((_, ext)) => ext,
        None => "",
    }
}

/// Normalize a path containing `.` and `..` segments using forward slashes.
fn normalize_rel_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let norm = raw.replace('\\', "/");
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Parse `module <prefix>` from `<repo_root>/go.mod` if present.
fn read_go_module_prefix(repo_root: &Path) -> Option<String> {
    let text = fs::read_to_string(repo_root.join("go.mod")).ok()?;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("module ") {
            let m = rest.split_whitespace().next()?.trim_matches('"');
            if !m.is_empty() {
                return Some(m.to_string());
            }
        }
    }
    None
}

/// Parse `[package] name = "..."` from `<repo_root>/Cargo.toml` and `<repo_root>/crates/*/Cargo.toml`,
/// mapping normalized crate ident (`grep-printer` -> `grep_printer`) to its relative `src/` dir.
fn read_rust_workspace_crates(repo_root: &Path) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let parse_pkg = |toml_path: &Path, rel_dir: &str, map: &mut HashMap<String, String>| {
        let Ok(text) = fs::read_to_string(toml_path) else {
            return;
        };
        let mut in_pkg = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_pkg = t == "[package]";
                continue;
            }
            if !in_pkg {
                continue;
            }
            if let Some(rest) = t.strip_prefix("name") {
                let rest = rest.trim();
                if let Some(val) = rest.strip_prefix('=') {
                    let name = val.trim().trim_matches(|c| c == '"' || c == '\'');
                    if !name.is_empty() {
                        let ident = name.replace('-', "_");
                        let src_rel = if rel_dir.is_empty() {
                            "src".to_string()
                        } else if repo_root.join(rel_dir).join("src").is_dir() {
                            format!("{rel_dir}/src")
                        } else {
                            rel_dir.to_string()
                        };
                        map.insert(ident, src_rel);
                        break;
                    }
                }
            }
        }
    };

    parse_pkg(&repo_root.join("Cargo.toml"), "", &mut map);
    let crates_dir = repo_root.join("crates");
    if let Ok(entries) = fs::read_dir(&crates_dir) {
        for dent in entries.flatten() {
            let p = dent.path();
            if p.is_dir() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    parse_pkg(&p.join("Cargo.toml"), &format!("crates/{name}"), &mut map);
                }
            }
        }
    }
    map
}

/// Return the enclosing Rust crate's `src` directory prefix for `file_path` (e.g. `crates/ruff_linter/src`).
fn enclosing_rust_src_dir(file_path: &str) -> Option<String> {
    if let Some(pos) = file_path.find("/src/") {
        return Some(file_path[..pos + 4].to_string());
    }
    if file_path.starts_with("src/") {
        return Some("src".to_string());
    }
    None
}

/// Shared 6-language import/include/module resolver returning matching `file_id`s from `manifest`.
fn resolve_import_target_files(
    index: &ChemotaxisIndex,
    from_entry: &FileEntry,
    target: &str,
    rel: RelType,
    go_module_prefix: Option<&str>,
    rust_crates: &HashMap<String, String>,
) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    let trimmed = target
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
    if trimmed.is_empty() {
        return out;
    }
    let dir = dir_of(&from_entry.path);
    let stem = stem_of(&from_entry.path);

    let try_exact = |out: &mut Vec<u32>, cand: String| {
        let norm = normalize_rel_path(&cand);
        if let Some(fid) = index.manifest.file_id_by_path(&norm) {
            if fid != from_entry.file_id && !out.contains(&fid) {
                out.push(fid);
            }
        }
    };

    match from_entry.lang_id {
        LangId::Rust => {
            if rel == RelType::IncludesMod {
                let mod_name = trimmed.rsplit("::").next().unwrap_or(trimmed);
                if !mod_name.is_empty()
                    && mod_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    for base in [
                        dir.to_string(),
                        if dir.is_empty() {
                            stem.to_string()
                        } else {
                            format!("{dir}/{stem}")
                        },
                    ] {
                        if base.is_empty() {
                            try_exact(&mut out, format!("{mod_name}.rs"));
                            try_exact(&mut out, format!("{mod_name}/mod.rs"));
                        } else {
                            try_exact(&mut out, format!("{base}/{mod_name}.rs"));
                            try_exact(&mut out, format!("{base}/{mod_name}/mod.rs"));
                        }
                    }
                }
            } else {
                let is_barrel = matches!(stem, "mod" | "lib" | "main");
                // Relative `super::` / `self::` resolution FIRST before global suffix fallback.
                let is_super = trimmed.starts_with("super::");
                let is_self = trimmed.starts_with("self::");
                if is_super || is_self {
                    let mut n_super = 0usize;
                    let mut rest = trimmed;
                    while let Some(r) = rest.strip_prefix("super::") {
                        n_super += 1;
                        rest = r;
                    }
                    if let Some(r) = rest.strip_prefix("self::") {
                        rest = r;
                    }
                    let segs: Vec<&str> = rest
                        .split("::")
                        .filter(|s| !s.is_empty() && *s != "*")
                        .collect();
                    if !segs.is_empty() {
                        if n_super > 0 {
                            let up_dirs = if is_barrel {
                                n_super
                            } else {
                                n_super.saturating_sub(1)
                            };
                            let mut base = dir.to_string();
                            for _ in 0..up_dirs {
                                base = dir_of(&base).to_string();
                            }
                            let prefix = if base.is_empty() {
                                String::new()
                            } else {
                                format!("{base}/")
                            };
                            for k in (1..=segs.len()).rev() {
                                let sub = segs[..k].join("/");
                                try_exact(&mut out, format!("{prefix}{sub}.rs"));
                                try_exact(&mut out, format!("{prefix}{sub}/mod.rs"));
                                if !out.is_empty() {
                                    break;
                                }
                            }
                        } else {
                            let bases: Vec<String> = if !is_barrel {
                                vec![
                                    if dir.is_empty() {
                                        stem.to_string()
                                    } else {
                                        format!("{dir}/{stem}")
                                    },
                                    dir.to_string(),
                                ]
                            } else {
                                vec![dir.to_string()]
                            };
                            for base in bases {
                                let prefix = if base.is_empty() {
                                    String::new()
                                } else {
                                    format!("{base}/")
                                };
                                for k in (1..=segs.len()).rev() {
                                    let sub = segs[..k].join("/");
                                    try_exact(&mut out, format!("{prefix}{sub}.rs"));
                                    try_exact(&mut out, format!("{prefix}{sub}/mod.rs"));
                                    if !out.is_empty() {
                                        break;
                                    }
                                }
                                if !out.is_empty() {
                                    break;
                                }
                            }
                        }
                    }
                }
                // Workspace crate import (`use grep_printer::util;`) or enclosing `crate::...` FIRST.
                if out.is_empty() {
                    if let Some(rest) = trimmed.strip_prefix("crate::") {
                        if let Some(src_dir) = enclosing_rust_src_dir(&from_entry.path) {
                            let segs: Vec<&str> = rest
                                .split("::")
                                .filter(|s| !s.is_empty() && *s != "*")
                                .collect();
                            for k in (1..=segs.len()).rev() {
                                let sub = segs[..k].join("/");
                                try_exact(&mut out, format!("{src_dir}/{sub}.rs"));
                                try_exact(&mut out, format!("{src_dir}/{sub}/mod.rs"));
                                if !out.is_empty() {
                                    break;
                                }
                            }
                        }
                    } else if let Some((first_seg, rest_opt)) = trimmed
                        .split_once("::")
                        .map(|(a, b)| (a, Some(b)))
                        .or(Some((trimmed, None)))
                    {
                        if let Some(crate_src) = rust_crates.get(first_seg) {
                            if let Some(rest) = rest_opt {
                                let segs: Vec<&str> = rest
                                    .split("::")
                                    .filter(|s| !s.is_empty() && *s != "*")
                                    .collect();
                                for k in (1..=segs.len()).rev() {
                                    let sub = segs[..k].join("/");
                                    try_exact(&mut out, format!("{crate_src}/{sub}.rs"));
                                    try_exact(&mut out, format!("{crate_src}/{sub}/mod.rs"));
                                    if !out.is_empty() {
                                        break;
                                    }
                                }
                            }
                            if out.is_empty() {
                                try_exact(&mut out, format!("{crate_src}/lib.rs"));
                            }
                        }
                    }
                }
                if out.is_empty() {
                    // Fallback global suffix scan
                    let stripped = trimmed
                        .strip_prefix("crate::")
                        .or_else(|| trimmed.strip_prefix("self::"))
                        .unwrap_or(trimmed)
                        .trim_start_matches("super::");
                    let segs: Vec<&str> = stripped
                        .split("::")
                        .filter(|s| !s.is_empty() && *s != "*")
                        .collect();
                    if !segs.is_empty() {
                        let slash = segs.join("/");
                        let parent_slash = if segs.len() > 1 {
                            segs[..segs.len() - 1].join("/")
                        } else {
                            String::new()
                        };
                        for cand in &index.manifest.files {
                            if cand.file_id == from_entry.file_id || cand.lang_id != LangId::Rust {
                                continue;
                            }
                            if cand.path.ends_with(&format!("/{slash}.rs"))
                                || cand.path.ends_with(&format!("/{slash}/mod.rs"))
                                || (!parent_slash.is_empty()
                                    && (cand.path.ends_with(&format!("/{parent_slash}.rs"))
                                        || cand.path.ends_with(&format!("/{parent_slash}/mod.rs"))))
                            {
                                out.push(cand.file_id);
                                if out.len() >= 4 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        LangId::Python => {
            let dot_count = trimmed.bytes().take_while(|&b| b == b'.').count();
            let rest = &trimmed[dot_count..];
            let sub = rest.replace('.', "/");
            if dot_count > 0 {
                let mut base = dir.to_string();
                for _ in 1..dot_count {
                    base = dir_of(&base).to_string();
                }
                let joined = if sub.is_empty() {
                    base
                } else if base.is_empty() {
                    sub
                } else {
                    format!("{base}/{sub}")
                };
                try_exact(&mut out, format!("{joined}.py"));
                try_exact(&mut out, format!("{joined}/__init__.py"));
            } else if !sub.is_empty() {
                for cand in &index.manifest.files {
                    if cand.file_id == from_entry.file_id || cand.lang_id != LangId::Python {
                        continue;
                    }
                    if cand.path == format!("{sub}.py")
                        || cand.path.ends_with(&format!("/{sub}.py"))
                        || cand.path == format!("{sub}/__init__.py")
                        || cand.path.ends_with(&format!("/{sub}/__init__.py"))
                    {
                        out.push(cand.file_id);
                        if out.len() >= 4 {
                            break;
                        }
                    }
                }
            }
        }
        LangId::TypeScript => {
            if trimmed.starts_with("./") || trimmed.starts_with("../") {
                let base = if dir.is_empty() {
                    trimmed.to_string()
                } else {
                    format!("{dir}/{trimmed}")
                };
                for ext in [
                    ".ts",
                    ".tsx",
                    ".js",
                    ".jsx",
                    "/index.ts",
                    "/index.tsx",
                    "/index.js",
                ] {
                    try_exact(&mut out, format!("{base}{ext}"));
                }
                try_exact(&mut out, base);
            }
        }
        LangId::Go => {
            if let Some(prefix) = go_module_prefix {
                if let Some(sub) = trimmed
                    .strip_prefix(prefix)
                    .map(|s| s.trim_start_matches('/'))
                {
                    for cand in &index.manifest.files {
                        if cand.file_id == from_entry.file_id
                            || cand.lang_id != LangId::Go
                            || cand.path.ends_with("_test.go")
                        {
                            continue;
                        }
                        if dir_of(&cand.path) == sub {
                            out.push(cand.file_id);
                            if out.len() >= 4 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        LangId::Java => {
            let class_path = trimmed
                .strip_prefix("static ")
                .unwrap_or(trimmed)
                .trim_end_matches(".*")
                .replace('.', "/");
            if !class_path.is_empty() {
                for cand in &index.manifest.files {
                    if cand.file_id == from_entry.file_id || cand.lang_id != LangId::Java {
                        continue;
                    }
                    if cand.path.ends_with(&format!("/{class_path}.java"))
                        || cand.path == format!("{class_path}.java")
                    {
                        out.push(cand.file_id);
                        if out.len() >= 4 {
                            break;
                        }
                    }
                }
            }
        }
        LangId::Cpp => {
            let inc = trimmed.replace('\\', "/");
            if !dir.is_empty() {
                try_exact(&mut out, format!("{dir}/{inc}"));
            }
            try_exact(&mut out, inc.clone());
            if out.is_empty() {
                for cand in &index.manifest.files {
                    if cand.file_id == from_entry.file_id || cand.lang_id != LangId::Cpp {
                        continue;
                    }
                    if cand.path.ends_with(&format!("/{inc}")) || cand.path == inc {
                        out.push(cand.file_id);
                        if out.len() >= 4 {
                            break;
                        }
                    }
                }
            }
        }
        LangId::Generic => {}
    }

    out
}

fn compute_line_offsets(src: &str) -> Vec<usize> {
    let mut offsets = Vec::with_capacity(src.len() / 32 + 2);
    offsets.push(0);
    for (i, b) in src.bytes().enumerate() {
        if b == b'\n' {
            offsets.push(i + 1);
        }
    }
    offsets.push(src.len());
    offsets
}

fn read_and_extract_file(
    repo_root: &Path,
    registry: &CipherRegistry,
    entry: &FileEntry,
) -> Option<(String, Extraction)> {
    let full = repo_root.join(&entry.path);
    if let Ok(meta) = fs::metadata(&full) {
        if meta.len() > MAX_HYDRATE_FILE_BYTES {
            return None;
        }
    }
    let src = fs::read_to_string(&full).ok()?;
    let extraction = if let Some(ext) = registry.extract(&entry.path, &src) {
        ext
    } else {
        let lines: Vec<&str> = src.lines().collect();
        let mut ex = Extraction::default();
        ex.nodes
            .push(file_node(&entry.path, &lines, String::new(), String::new()));
        ex
    };
    Some((src, extraction))
}

fn merge_extracted_file(
    index: &mut ChemotaxisIndex,
    graph: &mut CsrGraph,
    entry: &FileEntry,
    src: &str,
    extraction: Extraction,
) -> bool {
    let line_offsets = compute_line_offsets(src);
    let src_bytes = src.as_bytes();
    let max_line = line_offsets.len().saturating_sub(1);

    // Ensure a file node exists so containers always wire cleanly.
    let mut file_node_idx: Option<u32> = None;
    let mut local_by_name: HashMap<String, u32> = HashMap::new();
    let mut newly_added_names: Vec<String> = Vec::new();
    let mut hash_buf: Vec<u32> = Vec::with_capacity(64);
    let file_id = entry.file_id;

    for node in &extraction.nodes {
        let idx = graph.upsert_node(
            node.id.clone(),
            node.name.clone(),
            node.kind.clone(),
            file_id,
            entry.path.clone(),
            entry.lang_id,
            node.line_start,
            node.line_end,
            node.span_hash.clone(),
            node.parent_name.clone(),
            node.signature.clone(),
            node.summary.clone(),
        );
        if node.kind == "file" {
            file_node_idx = Some(idx);
        } else {
            // Extract sorted, deduplicated body token hashes directly from in-RAM `src` (0 extra disk reads).
            if !graph.nodes[idx as usize].is_container && max_line > 0 {
                let s_line = (node.line_start.max(1) as usize)
                    .saturating_sub(1)
                    .min(max_line);
                let e_line = (node.line_end.max(node.line_start) as usize).min(max_line);
                let b_start = line_offsets[s_line];
                let b_end = line_offsets[e_line];
                if b_start < b_end && b_end <= src_bytes.len() {
                    hash_buf.clear();
                    extract_file_token_hashes(
                        &src_bytes[b_start..b_end],
                        entry.lang_id,
                        &mut hash_buf,
                    );
                    hash_buf.sort_unstable();
                    hash_buf.dedup();
                    graph.nodes[idx as usize].body_token_hashes = hash_buf.clone();
                }
            }
            local_by_name.insert(node.name.clone(), idx);
            newly_added_names.push(node.name.clone());
        }
    }

    // Wire intra-file CONTAINS / METHOD_OF edges.
    if let Some(f_idx) = file_node_idx {
        for node in &extraction.nodes {
            if node.kind == "file" {
                continue;
            }
            let Some(&child_idx) = graph.node_id_to_idx.get(&node.id) else {
                continue;
            };
            if !node.parent_name.is_empty() {
                if let Some(&parent_idx) = local_by_name.get(&node.parent_name) {
                    graph.add_edge(parent_idx, child_idx, RelType::MethodOf, 1.0);
                    continue;
                }
            }
            graph.add_edge(f_idx, child_idx, RelType::Contains, 1.0);
        }
    }

    // Store imports for deduplicated packet headers & process outgoing refs.
    let profile = lang_profile(entry.lang_id);
    let mut imports: Vec<String> = Vec::new();
    let mut outgoing_refs: Vec<PendingRef> = Vec::new();

    for r in &extraction.refs {
        let rel = RelType::from_str(r.rel);
        let is_file_import = matches!(
            rel,
            RelType::Imports | RelType::Includes | RelType::IncludesMod | RelType::Reexports
        );
        if is_file_import && !r.target.is_empty() {
            imports.push(r.target.clone());
        }
        let Some(&src_idx) = graph.node_id_to_idx.get(&r.src_id) else {
            if is_file_import {
                let pref_src = file_node_idx.unwrap_or(0);
                outgoing_refs.push(PendingRef {
                    src_idx: pref_src,
                    src_lang: entry.lang_id,
                    target: r.target.clone(),
                    qualifier: r.qualifier.clone(),
                    rel,
                    exact: r.exact,
                });
            }
            continue;
        };
        if is_file_import {
            outgoing_refs.push(PendingRef {
                src_idx,
                src_lang: entry.lang_id,
                target: r.target.clone(),
                qualifier: r.qualifier.clone(),
                rel,
                exact: r.exact,
            });
        }
        let target_short = r.target.rsplit([':', '.', '/']).next().unwrap_or(&r.target);

        // Try direct node_id match first.
        if let Some(&dst_idx) = graph.node_id_to_idx.get(&r.target) {
            graph.add_edge(src_idx, dst_idx, rel, 1.0);
            continue;
        }
        // Try local intra-file name match (skip self-edge for external `mod util;`).
        if rel != RelType::IncludesMod {
            if let Some(&dst_idx) = local_by_name.get(target_short) {
                graph.add_edge(src_idx, dst_idx, rel, 1.0);
                continue;
            }
        }
        // Skip ubiquitous methods on incoming fuzzy cross-file call resolution (F8).
        let is_ubiq =
            rel == RelType::Calls && !r.exact && profile.is_ubiquitous_method(target_short);
        if is_ubiq {
            continue;
        }
        // Try resolving against already-hydrated global nodes.
        if let Some(cands) = graph.name_to_idxs.get(target_short).cloned() {
            if !r.qualifier.is_empty() && !r.qualifier.starts_with('@') {
                let qual_short = r
                    .qualifier
                    .rsplit([':', '.'])
                    .next()
                    .unwrap_or(&r.qualifier);
                let qualified: Vec<u32> = cands
                    .iter()
                    .copied()
                    .filter(|&idx| graph.nodes[idx as usize].parent_name == qual_short)
                    .collect();
                if !qualified.is_empty() && qualified.len() <= 3 {
                    for dst_idx in qualified {
                        graph.add_edge(src_idx, dst_idx, rel, 1.0);
                    }
                    continue;
                }
            }
            if cands.len() <= 3 {
                for dst_idx in cands {
                    graph.add_edge(src_idx, dst_idx, rel, 1.0);
                }
                continue;
            }
        }
        let pref = PendingRef {
            src_idx,
            src_lang: entry.lang_id,
            target: r.target.clone(),
            qualifier: r.qualifier.clone(),
            rel,
            exact: r.exact,
        };
        if !is_file_import {
            outgoing_refs.push(pref.clone());
        }
        graph
            .pending_refs
            .entry(target_short.to_string())
            .or_default()
            .push(pref);
    }

    // Resolve any previously pending cross-file refs pointing to newly added symbols.
    for name in newly_added_names {
        let Some(prefs) = graph.pending_refs.remove(&name) else {
            continue;
        };
        let Some(dst_idxs) = graph.name_to_idxs.get(&name).cloned() else {
            continue;
        };
        for pref in prefs {
            if pref.rel == RelType::Calls
                && !pref.exact
                && lang_profile(pref.src_lang).is_ubiquitous_method(&name)
            {
                continue;
            }
            let filtered: Vec<u32> =
                if !pref.qualifier.is_empty() && !pref.qualifier.starts_with('@') {
                    let qual_short = pref
                        .qualifier
                        .rsplit([':', '.'])
                        .next()
                        .unwrap_or(&pref.qualifier);
                    let q: Vec<u32> = dst_idxs
                        .iter()
                        .copied()
                        .filter(|&idx| graph.nodes[idx as usize].parent_name == qual_short)
                        .collect();
                    if q.is_empty() {
                        dst_idxs.clone()
                    } else {
                        q
                    }
                } else {
                    dst_idxs.clone()
                };
            for &dst_idx in filtered.iter().take(3) {
                graph.add_edge(pref.src_idx, dst_idx, pref.rel, 1.0);
            }
        }
    }

    // Intra-hydration OOP/interface method bridging (e.g. Java @Override / Rust trait impls):
    // O(N_involved) single-pass index instead of nested O(E * N) scan over all graph.nodes.
    let impl_pairs: Vec<(u32, u32)> = graph
        .edges
        .iter()
        .filter(|e| matches!(e.rel, RelType::Implements | RelType::Inherits))
        .filter_map(|e| {
            let s = graph.nodes.get(e.src as usize)?;
            let d = graph.nodes.get(e.dst as usize)?;
            if s.alive && d.alive && (s.file_id == file_id || d.file_id == file_id) {
                Some((s.idx, d.idx))
            } else {
                None
            }
        })
        .collect();
    if !impl_pairs.is_empty() {
        let mut involved_parents: HashSet<String> = HashSet::with_capacity(impl_pairs.len() * 2);
        for &(sub_idx, base_idx) in &impl_pairs {
            let sn = &graph.nodes[sub_idx as usize].name;
            let bn = &graph.nodes[base_idx as usize].name;
            if !sn.is_empty() && !bn.is_empty() {
                involved_parents.insert(sn.clone());
                involved_parents.insert(bn.clone());
            }
        }
        let mut methods_by_parent: HashMap<String, Vec<(String, u32)>> =
            HashMap::with_capacity(involved_parents.len());
        for n in &graph.nodes {
            if n.alive && n.kind == "method" && involved_parents.contains(&n.parent_name) {
                methods_by_parent
                    .entry(n.parent_name.clone())
                    .or_default()
                    .push((n.name.clone(), n.idx));
            }
        }
        let mut bridge_edges: Vec<(u32, u32)> = Vec::new();
        for (sub_idx, base_idx) in impl_pairs {
            let sub_name = &graph.nodes[sub_idx as usize].name;
            let base_name = &graph.nodes[base_idx as usize].name;
            let (Some(base_methods), Some(sub_methods)) = (
                methods_by_parent.get(base_name),
                methods_by_parent.get(sub_name),
            ) else {
                continue;
            };
            for (b_mname, b_midx) in base_methods {
                for (s_mname, s_midx) in sub_methods {
                    if b_mname == s_mname {
                        bridge_edges.push((*b_midx, *s_midx));
                    }
                }
            }
        }
        for (base_m, sub_m) in bridge_edges {
            graph.add_edge(base_m, sub_m, RelType::Implements, 0.92);
        }
    }

    // Go implicit interface-to-struct method bridging (e.g. Binding::Bind -> formMultipartBinding::Bind).
    if entry.lang_id == LangId::Go {
        let mut go_ifaces: HashSet<String> = HashSet::new();
        let mut go_structs: HashSet<String> = HashSet::new();
        let mut go_methods_by_name: HashMap<String, (Vec<u32>, Vec<u32>)> = HashMap::new();
        let mut touched_go_type_or_method = false;

        for n in &graph.nodes {
            if !n.alive || n.lang_id != LangId::Go {
                continue;
            }
            if n.file_id == file_id && matches!(n.kind.as_str(), "interface" | "struct" | "method")
            {
                touched_go_type_or_method = true;
            }
            match n.kind.as_str() {
                "interface" if !n.name.is_empty() => {
                    go_ifaces.insert(n.name.clone());
                }
                "struct" if !n.name.is_empty() => {
                    go_structs.insert(n.name.clone());
                }
                _ => {}
            }
        }
        if touched_go_type_or_method && !go_ifaces.is_empty() && !go_structs.is_empty() {
            for n in &graph.nodes {
                if !n.alive
                    || n.lang_id != LangId::Go
                    || n.kind != "method"
                    || n.parent_name.is_empty()
                    || profile.is_ubiquitous_method(&n.name)
                {
                    continue;
                }
                if go_ifaces.contains(&n.parent_name) {
                    go_methods_by_name
                        .entry(n.name.clone())
                        .or_default()
                        .0
                        .push(n.idx);
                } else if go_structs.contains(&n.parent_name) {
                    go_methods_by_name
                        .entry(n.name.clone())
                        .or_default()
                        .1
                        .push(n.idx);
                }
            }
            let mut go_bridges: Vec<(u32, u32)> = Vec::new();
            for (_mname, (iface_ms, struct_ms)) in go_methods_by_name {
                if iface_ms.is_empty() || struct_ms.is_empty() {
                    continue;
                }
                for im in iface_ms {
                    for sm in struct_ms.iter().take(6) {
                        go_bridges.push((im, *sm));
                    }
                }
            }
            for (im, sm) in go_bridges {
                graph.add_edge(im, sm, RelType::Implements, 0.92);
            }
        }
    }

    imports.sort();
    imports.dedup();
    graph.file_imports.insert(file_id, imports);
    graph.file_outgoing_refs.insert(file_id, outgoing_refs);
    graph.file_detail_level.insert(file_id, 1);
    index.manifest.set_detail_level(file_id, 1);
    true
}

/// Resolve a single file's AST on demand using the registered `LanguageCipher`s.
/// Transitions `detail_level: 0 -> 1` and incrementally patches `CsrGraph`.
pub fn hydrate_file(
    index: &mut ChemotaxisIndex,
    graph: &mut CsrGraph,
    registry: &CipherRegistry,
    file_id: u32,
) -> Result<bool> {
    if graph.file_detail_level.get(&file_id) == Some(&1) {
        return Ok(false);
    }
    let Some(entry) = index.manifest.get(file_id).cloned() else {
        return Ok(false);
    };
    let Some((src, extraction)) = read_and_extract_file(&index.repo_root, registry, &entry) else {
        return Ok(false);
    };
    Ok(merge_extracted_file(index, graph, &entry, &src, extraction))
}

/// Extract a batch of unhydrated files in parallel with `rayon`, then merge sequentially into `CsrGraph`.
fn hydrate_files_batch(
    index: &mut ChemotaxisIndex,
    graph: &mut CsrGraph,
    registry: &CipherRegistry,
    file_ids: &[u32],
    newly_hydrated: &mut Vec<u32>,
) {
    let entries: Vec<FileEntry> = file_ids
        .iter()
        .filter(|fid| graph.file_detail_level.get(fid) != Some(&1))
        .filter_map(|&fid| index.manifest.get(fid).cloned())
        .collect();
    if entries.is_empty() {
        return;
    }
    let repo_root = index.repo_root.clone();
    let extracted: Vec<(FileEntry, String, Extraction)> = entries
        .into_par_iter()
        .filter_map(|entry| {
            let (src, ex) = read_and_extract_file(&repo_root, registry, &entry)?;
            Some((entry, src, ex))
        })
        .collect();
    for (entry, src, ex) in extracted {
        let fid = entry.file_id;
        if merge_extracted_file(index, graph, &entry, &src, ex) {
            newly_hydrated.push(fid);
        }
    }
}

/// Discover up to `max_neighbors` 1-hop pseudopod neighbor files via outgoing refs
/// and language-profile module siblings (`mod.rs`/`fixes.rs`, `__init__.py`, `index.ts`, `.h`<->`.cpp`)
/// across all top 4 chemotaxis anchors.
fn collect_pseudopod_neighbors(
    index: &ChemotaxisIndex,
    graph: &CsrGraph,
    primary_files: &[u32],
    query: &str,
    max_neighbors: usize,
) -> Vec<u32> {
    if max_neighbors == 0 {
        return Vec::new();
    }
    let primary_set: HashSet<u32> = primary_files.iter().copied().collect();
    let mut scores: HashMap<u32, f32> = HashMap::new();
    let go_module_prefix = read_go_module_prefix(&index.repo_root);
    let rust_crates = read_rust_workspace_crates(&index.repo_root);
    let query_terms: Vec<String> = extract_query_tokens(query, None)
        .into_iter()
        .filter(|t| t.lower.len() >= 3)
        .map(|t| t.lower)
        .collect();
    let mentions_test = query.to_ascii_lowercase().contains("test");

    let mut bump = |fid: u32, weight: f32| {
        if !primary_set.contains(&fid) && graph.file_detail_level.get(&fid) != Some(&1) {
            let w = if !mentions_test
                && index
                    .manifest
                    .get(fid)
                    .is_some_and(|e| sysgraf_core::disposition::is_test_path(&e.path))
            {
                weight * 0.15
            } else {
                weight
            };
            *scores.entry(fid).or_insert(0.0) += w;
        }
    };

    for (anchor_pos, &fid) in primary_files.iter().enumerate() {
        let Some(entry) = index.manifest.get(fid) else {
            continue;
        };
        let anchor_decay = 1.0 / (1.0 + 0.25 * anchor_pos as f32);
        let mut bumped_imports: HashSet<u32> = HashSet::new();
        let mut bumped_calls: HashSet<u32> = HashSet::new();
        let profile = lang_profile(entry.lang_id);
        let dir = dir_of(&entry.path);
        let parent_dir = if !dir.is_empty() { dir_of(dir) } else { "" };
        let stem = stem_of(&entry.path);
        let ext = ext_of(&entry.path).to_ascii_lowercase();

        // 1. Direct 6-language import/include/module resolution + postings fallback
        if let Some(prefs) = graph.file_outgoing_refs.get(&fid) {
            for pref in prefs {
                if !pref.rel.is_pseudopod_rel() {
                    continue;
                }
                if matches!(
                    pref.rel,
                    RelType::Reexports
                        | RelType::IncludesMod
                        | RelType::Includes
                        | RelType::Imports
                ) {
                    let resolved = resolve_import_target_files(
                        index,
                        entry,
                        &pref.target,
                        pref.rel,
                        go_module_prefix.as_deref(),
                        &rust_crates,
                    );
                    if !resolved.is_empty() {
                        let base_rw = match pref.rel {
                            RelType::Reexports | RelType::IncludesMod | RelType::Includes => 4.5,
                            RelType::Imports => 3.2,
                            _ => 1.5,
                        };
                        for rfid in resolved {
                            // Strongly prioritize same-module / parent-module imported targets
                            // so local `fixes.rs` / `util.rs` are never crowded out by global imports.
                            let is_local = index.manifest.get(rfid).is_some_and(|ce| {
                                let cd = dir_of(&ce.path);
                                cd == dir || (!dir.is_empty() && cd == parent_dir)
                            });
                            let w = if bumped_imports.insert(rfid) {
                                (if is_local { 6.0 } else { base_rw }) * anchor_decay
                            } else {
                                0.35 * anchor_decay
                            };
                            bump(rfid, w);
                        }
                        continue;
                    }
                }
                let weight = match pref.rel {
                    RelType::Reexports | RelType::IncludesMod => 3.0,
                    RelType::Includes => 2.8,
                    RelType::Imports => 2.0,
                    RelType::Calls => 1.5,
                    _ => 0.5,
                };
                let target_short = pref
                    .target
                    .rsplit([':', '.', '/'])
                    .next()
                    .unwrap_or(&pref.target);
                if target_short.len() < 2
                    || (pref.rel == RelType::Calls
                        && !pref.exact
                        && profile.is_ubiquitous_method(target_short))
                {
                    continue;
                }
                let h = fnv1a_32_lower(target_short.as_bytes());
                let postings = index.postings.lookup_range(h);
                // Ignore ultra-common tokens that hit dozens of unrelated files.
                if !postings.is_empty() && postings.len() <= 8 {
                    let idf = index.postings.idf(h).max(0.2);
                    for p in postings {
                        let w = if bumped_calls.insert(p.file_id) {
                            weight * idf * anchor_decay
                        } else {
                            0.25 * idf * anchor_decay
                        };
                        bump(p.file_id, w);
                    }
                }
            }
        }

        // 2. Language-profile header pair siblings (same-dir AND cross-dir include/<stem>.h <-> src/<stem>.cpp)
        if !profile.header_pair_exts.is_empty() {
            for &(a, b) in profile.header_pair_exts {
                let target_ext = if ext == a {
                    b
                } else if ext == b {
                    a
                } else {
                    continue;
                };
                let cand = if dir.is_empty() {
                    format!("{stem}.{target_ext}")
                } else {
                    format!("{dir}/{stem}.{target_ext}")
                };
                if let Some(cfid) = index.manifest.file_id_by_path(&cand) {
                    bump(cfid, 4.5 * anchor_decay);
                } else {
                    let target_fname = format!("{stem}.{target_ext}");
                    for m in &index.manifest.files {
                        if m.file_id != fid
                            && m.lang_id == LangId::Cpp
                            && (m.path == target_fname
                                || m.path.ends_with(&format!("/{target_fname}")))
                        {
                            bump(m.file_id, 4.0 * anchor_decay);
                        }
                    }
                }
            }
        }

        // 3. All-anchor (top 4) same-dir & parent-dir sibling expansion (LANG_PROFILES[lang])
        if anchor_pos < 4 {
            for barrel in profile.barrel_filenames {
                let cand = if dir.is_empty() {
                    (*barrel).to_string()
                } else {
                    format!("{dir}/{barrel}")
                };
                if let Some(cfid) = index.manifest.file_id_by_path(&cand) {
                    bump(cfid, 2.5 * anchor_decay);
                }
            }
            if profile.sibling_depth >= 2 && !dir.is_empty() {
                for barrel in profile.barrel_filenames {
                    let cand = if parent_dir.is_empty() {
                        (*barrel).to_string()
                    } else {
                        format!("{parent_dir}/{barrel}")
                    };
                    if let Some(cfid) = index.manifest.file_id_by_path(&cand) {
                        bump(cfid, 1.8 * anchor_decay);
                    }
                }
            }

            // Rust local implementation sibling probes for top-2 anchors (`fixes.rs`, `util.rs`, `helpers.rs`).
            if anchor_pos < 2 && entry.lang_id == LangId::Rust {
                for local_name in ["fixes.rs", "util.rs", "utils.rs", "helpers.rs"] {
                    let same_cand = if dir.is_empty() {
                        local_name.to_string()
                    } else {
                        format!("{dir}/{local_name}")
                    };
                    if let Some(cfid) = index.manifest.file_id_by_path(&same_cand) {
                        bump(cfid, 3.5 * anchor_decay);
                    }
                    if !dir.is_empty() {
                        let par_cand = if parent_dir.is_empty() {
                            local_name.to_string()
                        } else {
                            format!("{parent_dir}/{local_name}")
                        };
                        if let Some(cfid) = index.manifest.file_id_by_path(&par_cand) {
                            bump(cfid, 3.0 * anchor_decay);
                        }
                    }
                }
            }

            // Prioritize siblings whose stem matches any query term (e.g. fixes.rs, form_mapping.go).
            if !query_terms.is_empty() {
                for cand in &index.manifest.files {
                    let cfid = cand.file_id;
                    if cfid == fid
                        || primary_set.contains(&cfid)
                        || graph.file_detail_level.get(&cfid) == Some(&1)
                    {
                        continue;
                    }
                    let cand_dir = dir_of(&cand.path);
                    let same_dir = cand_dir == dir;
                    let parent_or_cousin = profile.sibling_depth >= 1
                        && !dir.is_empty()
                        && (cand_dir == parent_dir
                            || (profile.sibling_depth >= 2 && dir_of(cand_dir) == parent_dir));
                    if !same_dir && !parent_or_cousin {
                        continue;
                    }
                    let cand_stem = stem_of(&cand.path).to_ascii_lowercase();
                    let stem_matches = cand_stem
                        .split(['_', '-'])
                        .filter(|sub| !sub.is_empty())
                        .any(|sub| {
                            query_terms.iter().any(|term| {
                                sub == term.as_str()
                                    || (term.len() >= 3
                                        && (sub.starts_with(term.as_str())
                                            || term.starts_with(sub)))
                            })
                        });
                    if stem_matches {
                        bump(cfid, (if same_dir { 5.0 } else { 3.5 }) * anchor_decay);
                    }
                }
            }
        }

        // 4. Reverse-caller / implementer pseudopod lookup across ALL primary_files
        // (including lower-ranked anchors such as `crates/matcher/src/lib.rs`).
        if !query_terms.is_empty() {
            for n in &graph.nodes {
                if !n.alive
                    || n.file_id != fid
                    || n.is_container
                    || n.name.len() < 4
                    || profile.is_ubiquitous_method(&n.name)
                    || !matches!(
                        n.kind.as_str(),
                        "fn" | "method"
                            | "function"
                            | "struct"
                            | "trait"
                            | "interface"
                            | "enum"
                            | "class"
                    )
                {
                    continue;
                }
                let n_lower = n.name.to_ascii_lowercase();
                let match_count = query_terms
                    .iter()
                    .filter(|t| n_lower.contains(t.as_str()))
                    .count();
                if match_count >= 1 {
                    let h = fnv1a_32_lower(n.name.as_bytes());
                    let postings = index.postings.lookup_range(h);
                    if !postings.is_empty() && postings.len() <= 10 {
                        let idf = index.postings.idf(h).max(0.2);
                        let w = if match_count >= 2 { 5.0 } else { 2.0 };
                        for p in postings {
                            bump(p.file_id, w * idf);
                        }
                    }
                }
            }
        }
    }

    let mut ranked: Vec<(u32, f32)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    let is_barrel = |fid: u32| -> bool {
        index.manifest.get(fid).is_some_and(|e| {
            let fname = e.path.rsplit('/').next().unwrap_or(&e.path);
            lang_profile(e.lang_id).barrel_filenames.contains(&fname)
        })
    };
    let mut picked: Vec<u32> = Vec::with_capacity(max_neighbors);
    let mut deferred_barrels: Vec<u32> = Vec::new();
    let mut barrel_count = 0usize;
    for (fid, _) in ranked {
        if picked.len() >= max_neighbors {
            break;
        }
        if is_barrel(fid) {
            if barrel_count < 1 {
                picked.push(fid);
                barrel_count += 1;
            } else {
                deferred_barrels.push(fid);
            }
        } else {
            picked.push(fid);
        }
    }
    for fid in deferred_barrels {
        if picked.len() >= max_neighbors {
            break;
        }
        picked.push(fid);
    }
    picked
}

/// Execute Module 2 pipeline:
/// 1. Chemotaxis query (top 6 files, < 0.1 ms)
/// 2. Hydrate those 6 files (`detail_level = 0 -> 1`)
/// 3. 1-hop pseudopod + language-profile sibling expansion (up to 4 neighbors)
/// 4. Rebuild CSR adjacency
/// 5. Emit `foraged_seed_node_ids` (`top_symbol_node_ids_for_file`) for newly hydrated files
pub fn forage_and_hydrate(
    index: &mut ChemotaxisIndex,
    graph: &mut CsrGraph,
    registry: &CipherRegistry,
    query: &str,
    start_nodes: &[String],
    start_paths: &[String],
    cfg: &ForageConfig,
) -> Result<ForageResult> {
    // Also extract file paths implied by start_nodes (e.g. `src/foo.rs::bar`).
    let mut all_start_paths: Vec<String> = start_paths.to_vec();
    for sn in start_nodes {
        if let Some((path, _)) = sn.split_once("::") {
            all_start_paths.push(path.to_string());
        } else if index.manifest.file_id_by_path(sn).is_some() {
            all_start_paths.push(sn.clone());
        }
    }

    let t_chemo = Instant::now();
    let hits = score_files(index, query, &all_start_paths, cfg.top_k_files);
    let chemotaxis_ms = t_chemo.elapsed().as_secs_f64() * 1000.0;
    let primary_files: Vec<u32> = hits.iter().map(|h| h.file_id).collect();

    let t_hyd = Instant::now();
    let mut newly_hydrated_files: Vec<u32> = Vec::new();
    hydrate_files_batch(
        index,
        graph,
        registry,
        &primary_files,
        &mut newly_hydrated_files,
    );

    let neighbor_files =
        collect_pseudopod_neighbors(index, graph, &primary_files, query, cfg.max_neighbor_files);
    hydrate_files_batch(
        index,
        graph,
        registry,
        &neighbor_files,
        &mut newly_hydrated_files,
    );

    graph.ensure_csr();
    let hydrate_ms = t_hyd.elapsed().as_secs_f64() * 1000.0;

    // Emit top symbol seeds for newly hydrated cold files (foraged -> activate).
    let mut foraged_seed_node_ids: Vec<String> = Vec::new();
    let mut seen_seeds: HashSet<String> = HashSet::new();
    for &fid in &newly_hydrated_files {
        for sym_id in graph.top_symbol_node_ids_for_file(fid, cfg.top_symbols_per_foraged_file) {
            if seen_seeds.insert(sym_id.clone()) {
                foraged_seed_node_ids.push(sym_id);
            }
        }
    }

    // Persist updated manifest detail levels if any files transitioned 0 -> 1.
    if !newly_hydrated_files.is_empty() {
        let _ = index.save_manifest();
    }

    Ok(ForageResult {
        primary_files,
        neighbor_files,
        newly_hydrated_files,
        foraged_seed_node_ids,
        chemotaxis_ms,
        hydrate_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysgraf_chemotaxis::init_repo;
    use sysgraf_core::{reference_with_context, EvidenceSpan};

    #[test]
    fn super_super_fixes_resolves_from_nested_rule_file() {
        let root =
            std::env::temp_dir().join(format!("sysgraf_hydrate_super2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/ruff_linter/src/rules/pyflakes/rules")).unwrap();
        fs::write(
            root.join("crates/ruff_linter/src/rules/pyflakes/fixes.rs"),
            "pub fn remove_unused_positional_arguments_from_format_call() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/ruff_linter/src/rules/pyflakes/rules/strings.rs"),
            "use super::super::fixes::remove_unused_positional_arguments_from_format_call;\n",
        )
        .unwrap();

        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let from_fid = idx
            .manifest
            .file_id_by_path("crates/ruff_linter/src/rules/pyflakes/rules/strings.rs")
            .unwrap();
        let fixes_fid = idx
            .manifest
            .file_id_by_path("crates/ruff_linter/src/rules/pyflakes/fixes.rs")
            .unwrap();
        let from_entry = idx.manifest.get(from_fid).unwrap();
        let resolved = resolve_import_target_files(
            &idx,
            from_entry,
            "super::super::fixes::remove_unused_positional_arguments_from_format_call",
            RelType::Imports,
            None,
            &HashMap::new(),
        );
        assert_eq!(resolved, vec![fixes_fid]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn external_mod_kept_in_file_outgoing_refs_and_resolved() {
        let root =
            std::env::temp_dir().join(format!("sysgraf_hydrate_ext_mod_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/printer/src")).unwrap();
        let lib_src = "mod util;\n";
        fs::write(root.join("crates/printer/src/lib.rs"), lib_src).unwrap();
        fs::write(
            root.join("crates/printer/src/util.rs"),
            "pub fn helper() {}\n",
        )
        .unwrap();

        let (mut idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let lib_fid = idx
            .manifest
            .file_id_by_path("crates/printer/src/lib.rs")
            .unwrap();
        let util_fid = idx
            .manifest
            .file_id_by_path("crates/printer/src/util.rs")
            .unwrap();
        let entry = idx.manifest.get(lib_fid).unwrap().clone();

        let mut graph = CsrGraph::new();
        let mut ex = Extraction::default();
        ex.refs.push(reference_with_context(
            "crates/printer/src/lib.rs",
            "util",
            "",
            "INCLUDES_MOD",
            false,
            &["mod util;"],
            EvidenceSpan::new(1, 1),
            "",
            "",
            "",
        ));
        merge_extracted_file(&mut idx, &mut graph, &entry, lib_src, ex);

        let outgoing = graph
            .file_outgoing_refs
            .get(&lib_fid)
            .expect("file_outgoing_refs populated");
        assert!(outgoing
            .iter()
            .any(|p| p.rel == RelType::IncludesMod && p.target == "util"));

        let from_entry = idx.manifest.get(lib_fid).unwrap();
        let resolved = resolve_import_target_files(
            &idx,
            from_entry,
            "util",
            RelType::IncludesMod,
            None,
            &HashMap::new(),
        );
        assert_eq!(resolved, vec![util_fid]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reverse_caller_pseudopod_bumps_file_referencing_query_matching_symbol() {
        let root =
            std::env::temp_dir().join(format!("sysgraf_hydrate_rev_pseudo_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/matcher/src")).unwrap();
        fs::create_dir_all(root.join("crates/printer/src")).unwrap();
        fs::write(
            root.join("crates/matcher/src/lib.rs"),
            "pub trait Matcher { fn replace_with_captures_at(&self) {} }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/printer/src/util.rs"),
            "pub fn run<M>(m: &M) { m.replace_with_captures_at(); }\n",
        )
        .unwrap();

        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let matcher_fid = idx
            .manifest
            .file_id_by_path("crates/matcher/src/lib.rs")
            .unwrap();
        let util_fid = idx
            .manifest
            .file_id_by_path("crates/printer/src/util.rs")
            .unwrap();

        let mut graph = CsrGraph::new();
        graph.upsert_node(
            "crates/matcher/src/lib.rs::Matcher::replace_with_captures_at".into(),
            "replace_with_captures_at".into(),
            "method".into(),
            matcher_fid,
            "crates/matcher/src/lib.rs".into(),
            LangId::Rust,
            1,
            3,
            "1111".into(),
            "Matcher".into(),
            "fn replace_with_captures_at(&self)".into(),
            String::new(),
        );

        let neighbors = collect_pseudopod_neighbors(
            &idx,
            &graph,
            &[matcher_fid],
            "replace captures matcher",
            4,
        );
        assert!(neighbors.contains(&util_fid));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn go_binding_interface_bridges_to_concrete_implementors() {
        let root =
            std::env::temp_dir().join(format!("sysgraf_hydrate_go_bridge_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("binding")).unwrap();
        let binding_src = "package binding\ntype Binding interface { Bind() error }\n";
        let form_src = "package binding\ntype formBinding struct{}\nfunc (formBinding) Bind() error { return nil }\ntype formMultipartBinding struct{}\nfunc (formMultipartBinding) Bind() error { return nil }\n";
        fs::write(root.join("binding/binding.go"), binding_src).unwrap();
        fs::write(root.join("binding/form.go"), form_src).unwrap();

        let (mut idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let b_fid = idx.manifest.file_id_by_path("binding/binding.go").unwrap();
        let f_fid = idx.manifest.file_id_by_path("binding/form.go").unwrap();
        let b_entry = idx.manifest.get(b_fid).unwrap().clone();
        let f_entry = idx.manifest.get(f_fid).unwrap().clone();

        let mut graph = CsrGraph::new();
        let mut b_ex = Extraction::default();
        b_ex.nodes.push(sysgraf_core::ExNode {
            id: "binding/binding.go::Binding".into(),
            name: "Binding".into(),
            kind: "interface".into(),
            line_start: 2,
            line_end: 2,
            span_hash: "aaaa".into(),
            parent_name: String::new(),
            signature: "type Binding interface".into(),
            summary: String::new(),
        });
        b_ex.nodes.push(sysgraf_core::ExNode {
            id: "binding/binding.go::Binding::Bind".into(),
            name: "Bind".into(),
            kind: "method".into(),
            line_start: 2,
            line_end: 2,
            span_hash: "bbbb".into(),
            parent_name: "Binding".into(),
            signature: "Bind() error".into(),
            summary: String::new(),
        });
        b_ex.refs.push(reference_with_context(
            "binding/binding.go::Binding::Bind",
            "binding/binding.go::Binding",
            "",
            "METHOD_OF",
            true,
            &["Bind() error"],
            EvidenceSpan::new(2, 2),
            "",
            "",
            "",
        ));
        merge_extracted_file(&mut idx, &mut graph, &b_entry, binding_src, b_ex);

        let mut f_ex = Extraction::default();
        for (ty, m_line) in [("formBinding", 3), ("formMultipartBinding", 5)] {
            f_ex.nodes.push(sysgraf_core::ExNode {
                id: format!("binding/form.go::{ty}"),
                name: ty.into(),
                kind: "struct".into(),
                line_start: m_line - 1,
                line_end: m_line - 1,
                span_hash: "cccc".into(),
                parent_name: String::new(),
                signature: format!("type {ty} struct{{}}"),
                summary: String::new(),
            });
            f_ex.nodes.push(sysgraf_core::ExNode {
                id: format!("binding/form.go::{ty}::Bind"),
                name: "Bind".into(),
                kind: "method".into(),
                line_start: m_line,
                line_end: m_line,
                span_hash: "dddd".into(),
                parent_name: ty.into(),
                signature: format!("func ({ty}) Bind() error"),
                summary: String::new(),
            });
            f_ex.refs.push(reference_with_context(
                &format!("binding/form.go::{ty}::Bind"),
                &format!("binding/form.go::{ty}"),
                "",
                "METHOD_OF",
                true,
                &["Bind"],
                EvidenceSpan::new(m_line, m_line),
                "",
                "",
                "",
            ));
            f_ex.refs.push(reference_with_context(
                &format!("binding/form.go::{ty}"),
                "Binding",
                "",
                "IMPLEMENTS",
                false,
                &["Binding"],
                EvidenceSpan::new(m_line - 1, m_line - 1),
                "",
                "",
                "",
            ));
        }
        merge_extracted_file(&mut idx, &mut graph, &f_entry, form_src, f_ex);

        let b_bind = graph.node_id_to_idx["binding/binding.go::Binding::Bind"];
        let fb_bind = graph.node_id_to_idx["binding/form.go::formBinding::Bind"];
        let mp_bind = graph.node_id_to_idx["binding/form.go::formMultipartBinding::Bind"];
        let has_edge = |s: u32, d: u32| {
            graph
                .edges
                .iter()
                .any(|e| e.src == s && e.dst == d && e.rel == RelType::Implements)
        };
        assert!(has_edge(fb_bind, b_bind) || has_edge(b_bind, fb_bind));
        assert!(has_edge(mp_bind, b_bind) || has_edge(b_bind, mp_bind));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn barrel_neighbor_cap_defers_excess_mod_rs_for_fixes_rs() {
        let root =
            std::env::temp_dir().join(format!("sysgraf_hydrate_barrel_cap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/linter/src/rules/a/b")).unwrap();
        fs::create_dir_all(root.join("crates/linter/src/rules/c")).unwrap();
        fs::write(
            root.join("crates/linter/src/rules/a/mod.rs"),
            "pub mod b;\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/linter/src/rules/a/b/mod.rs"),
            "pub mod rule;\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/linter/src/rules/a/b/rule.rs"),
            "pub fn check_rule() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/linter/src/rules/a/fixes.rs"),
            "pub fn fix_rule() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/linter/src/rules/c/mod.rs"),
            "pub fn other() {}\n",
        )
        .unwrap();

        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let rule_fid = idx
            .manifest
            .file_id_by_path("crates/linter/src/rules/a/b/rule.rs")
            .unwrap();
        let fixes_fid = idx
            .manifest
            .file_id_by_path("crates/linter/src/rules/a/fixes.rs")
            .unwrap();
        let mod_a_fid = idx
            .manifest
            .file_id_by_path("crates/linter/src/rules/a/mod.rs")
            .unwrap();
        let mod_b_fid = idx
            .manifest
            .file_id_by_path("crates/linter/src/rules/a/b/mod.rs")
            .unwrap();
        let mod_c_fid = idx
            .manifest
            .file_id_by_path("crates/linter/src/rules/c/mod.rs")
            .unwrap();

        let mut graph = CsrGraph::new();
        graph.file_outgoing_refs.insert(
            rule_fid,
            vec![
                PendingRef {
                    src_idx: 0,
                    src_lang: LangId::Rust,
                    target: "super::super::mod".into(),
                    qualifier: String::new(),
                    rel: RelType::Imports,
                    exact: false,
                },
                PendingRef {
                    src_idx: 0,
                    src_lang: LangId::Rust,
                    target: "super::mod".into(),
                    qualifier: String::new(),
                    rel: RelType::Imports,
                    exact: false,
                },
                PendingRef {
                    src_idx: 0,
                    src_lang: LangId::Rust,
                    target: "crate::rules::c".into(),
                    qualifier: String::new(),
                    rel: RelType::Imports,
                    exact: false,
                },
                PendingRef {
                    src_idx: 0,
                    src_lang: LangId::Rust,
                    target: "super::super::fixes::fix_rule".into(),
                    qualifier: String::new(),
                    rel: RelType::Imports,
                    exact: false,
                },
            ],
        );

        let picked = collect_pseudopod_neighbors(&idx, &graph, &[rule_fid], "check fix", 2);
        assert!(
            picked.contains(&fixes_fid),
            "expected fixes.rs in {picked:?}"
        );
        let barrels = picked
            .iter()
            .filter(|id| **id == mod_a_fid || **id == mod_b_fid || **id == mod_c_fid)
            .count();
        assert!(barrels <= 1, "expected at most 1 barrel in {picked:?}");

        let _ = fs::remove_dir_all(&root);
    }
}
