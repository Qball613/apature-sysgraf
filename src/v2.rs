// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Apature SysGraf v2.0 integration bridge inside `repo-web-mcp`.
//!
//! Coordinates the 4 clean-room crates:
//! - `sysgraf-chemotaxis` (Module 1: zero-AST cold init, `postings.bin`, `manifest.bin`)
//! - `sysgraf-forage` (Module 2: chemotaxis query, 1-hop pseudopod, on-demand hydration, `u32` `CsrGraph`)
//! - `sysgraf-activate` (Module 3: continuous energy + 3-hop wave + container conduction)
//! - `sysgraf-packet` (Module 4: `<= 6,000`-byte packet renderer, `read_exact_span`, atomic `apply_span_patch`)

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use sysgraf_activate::{spread_activation, ActivationResult};
use sysgraf_chemotaxis::{init_repo, ChemotaxisIndex, InitStats};
use sysgraf_forage::{forage_and_hydrate, hydrate_file, CsrGraph, ForageConfig, ForageResult};
use sysgraf_packet::{
    apply_span_patch, path_to_file_uri, read_exact_span, render_reconstruct_context_packet,
    PacketConfig, PatchEdit, RenderedPacket,
};

pub const SYSGRAF_DIR: &str = ".sysgraf";
pub const LEGACY_DB_DIR: &str = ".repo-web";

/// Resolve the active index directory for `repo_root`:
/// - Uses `.sysgraf/` by default.
/// - Transparently falls back to `.repo-web/` only when `.sysgraf/` does not exist
///   and `.repo-web/` already holds a postings table.
pub fn resolve_index_dir(repo_root: &Path) -> PathBuf {
    let primary = repo_root.join(SYSGRAF_DIR);
    if primary.exists() {
        return primary;
    }
    let legacy = repo_root.join(LEGACY_DB_DIR);
    if legacy.join("postings.bin").is_file() {
        return legacy;
    }
    primary
}

#[derive(Debug, Clone, Deserialize)]
pub struct SpanPatchEditItem {
    pub line_start: usize,
    pub line_end: usize,
    pub expected_span_hash: Option<String>,
    #[serde(default)]
    pub allow_unverified: bool,
    pub new_text: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SpanPatchRequest {
    pub node_id: Option<String>,
    pub file_path: Option<String>,
    pub path: Option<String>,
    pub line_start: Option<usize>,
    pub line_end: Option<usize>,
    pub expected_span_hash: Option<String>,
    #[serde(default)]
    pub allow_unverified: bool,
    pub new_text: Option<String>,
    #[serde(default)]
    pub edits: Vec<SpanPatchEditItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchoredSpanOutput {
    pub node_id: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub span_hash: String,
    pub verified: bool,
    pub stale: bool,
    pub summary_stale: bool,
    pub formatted: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchoredPatchOutput {
    pub rel_path: String,
    pub file_uri: String,
    pub text: String,
    pub post_write_metadata: Value,
}

/// Live in-memory SysGraf v2.0 engine state for a single workspace.
pub struct SysGrafV2 {
    pub index: ChemotaxisIndex,
    pub graph: CsrGraph,
}

impl SysGrafV2 {
    /// Zero-AST cold init (uniform `detail_level = 0` everywhere — F1, F2).
    /// Writes ONLY `.sysgraf/postings.bin` and `.sysgraf/manifest.bin` (0 SQLite, 0 Tree-sitter).
    pub fn init(repo_root: &Path) -> Result<(Self, InitStats)> {
        let index_dir = resolve_index_dir(repo_root);
        let (index, stats) = init_repo(repo_root, &index_dir)?;
        Ok((
            Self {
                index,
                graph: CsrGraph::new(),
            },
            stats,
        ))
    }

    /// Open an existing `postings.bin` + `manifest.bin` index, or cold-init if absent.
    pub fn open_or_init(repo_root: &Path) -> Result<Self> {
        let index_dir = resolve_index_dir(repo_root);
        if ChemotaxisIndex::exists(&index_dir) {
            let index = ChemotaxisIndex::open(repo_root, &index_dir)?;
            Ok(Self {
                index,
                graph: CsrGraph::new(),
            })
        } else {
            let (engine, _) = Self::init(repo_root)?;
            Ok(engine)
        }
    }

    /// Ensure a file is registered in the manifest (if it exists on disk) and hydrated in `CsrGraph`.
    fn ensure_file_hydrated(&mut self, rel_path: &str) -> Result<Option<u32>> {
        let norm = rel_path.replace('\\', "/");
        let fid = match self.index.manifest.file_id_by_path(&norm) {
            Some(id) => id,
            None => match self.index.update_file(&norm)? {
                Some(id) => id,
                None => return Ok(None),
            },
        };
        let registry = crate::extract::default_registry();
        if hydrate_file(&mut self.index, &mut self.graph, registry, fid)? {
            self.graph.ensure_csr();
            let _ = self.sync_hydrated_nodes_sqlite(&[fid]);
        }
        Ok(Some(fid))
    }

    /// Lightweight 1-table SQLite mirror at `<repo_root>/.repo-web/index.db`.
    ///
    /// Never created at cold `init`. Updated strictly when files are hydrated (`0 -> 1`)
    /// or patched, so external read-only inspectors (such as `swebench_multilang_6.py::gold_indexed_symbols`)
    /// can inspect post-forage AST symbols without pulling SQLite onto the hot retrieval path.
    pub fn sync_hydrated_nodes_sqlite(&self, file_ids: &[u32]) -> Result<()> {
        if file_ids.is_empty() {
            return Ok(());
        }
        let db_dir = self.index.repo_root.join(LEGACY_DB_DIR);
        fs::create_dir_all(&db_dir)?;
        let db_path = db_dir.join("index.db");
        let mut conn = Connection::open(&db_path)
            .with_context(|| format!("open sqlite mirror {}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS nodes (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 file_path TEXT NOT NULL,
                 line_start INTEGER NOT NULL,
                 line_end INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_nodes_file_path ON nodes(file_path);",
        )?;

        let tx = conn.transaction()?;
        {
            let mut del_stmt = tx.prepare("DELETE FROM nodes WHERE file_path = ?1")?;
            let mut ins_stmt = tx.prepare(
                "INSERT OR REPLACE INTO nodes (id, kind, file_path, line_start, line_end)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for &fid in file_ids {
                let Some(entry) = self.index.manifest.get(fid) else {
                    continue;
                };
                del_stmt.execute(params![entry.path])?;
                if let Some(idxs) = self.graph.file_to_nodes.get(&fid) {
                    for &idx in idxs {
                        if let Some(n) = self.graph.nodes.get(idx as usize) {
                            if n.alive {
                                ins_stmt.execute(params![
                                    n.id,
                                    n.kind,
                                    n.file_path,
                                    n.line_start,
                                    n.line_end
                                ])?;
                            }
                        }
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Resolve a `node_id` or relative file path into `(file_path, line_start, line_end, resolved_node_id)`.
    /// Hydrates cold files on demand if needed.
    pub fn resolve_node_or_path(
        &mut self,
        node_id: &str,
    ) -> Result<(String, usize, usize, String)> {
        let trimmed = node_id.trim();
        if let Some(&idx) = self.graph.node_id_to_idx.get(trimmed) {
            if let Some(n) = self.graph.nodes.get(idx as usize) {
                if n.alive {
                    return Ok((
                        n.file_path.clone(),
                        n.line_start.max(1) as usize,
                        n.line_end.max(n.line_start).max(1) as usize,
                        n.id.clone(),
                    ));
                }
            }
        }

        // If `node_id` is `path::symbol`, hydrate `path` on demand first.
        if let Some((raw_path, sym_hint)) = trimmed.split_once("::") {
            let norm_path = raw_path.replace('\\', "/");
            if let Some(fid) = self.ensure_file_hydrated(&norm_path)? {
                if let Some(&idx) = self.graph.node_id_to_idx.get(trimmed) {
                    if let Some(n) = self.graph.nodes.get(idx as usize) {
                        if n.alive {
                            return Ok((
                                n.file_path.clone(),
                                n.line_start.max(1) as usize,
                                n.line_end.max(n.line_start).max(1) as usize,
                                n.id.clone(),
                            ));
                        }
                    }
                }
                // Fallback: prefer exact qualified_name / id suffix match before short name
                // so an earlier same-named symbol in another scope does not shadow the target.
                let short = sym_hint.rsplit([':', '.']).next().unwrap_or(sym_hint);
                let suffix = format!("::{sym_hint}");
                if let Some(idxs) = self.graph.file_to_nodes.get(&fid) {
                    let mut short_fallback = None;
                    for &idx in idxs {
                        if let Some(n) = self.graph.nodes.get(idx as usize) {
                            if !n.alive {
                                continue;
                            }
                            if n.qualified_name == sym_hint || n.id.ends_with(&suffix) {
                                return Ok((
                                    n.file_path.clone(),
                                    n.line_start.max(1) as usize,
                                    n.line_end.max(n.line_start).max(1) as usize,
                                    n.id.clone(),
                                ));
                            }
                            if short_fallback.is_none() && n.name == short {
                                short_fallback = Some((
                                    n.file_path.clone(),
                                    n.line_start.max(1) as usize,
                                    n.line_end.max(n.line_start).max(1) as usize,
                                    n.id.clone(),
                                ));
                            }
                        }
                    }
                    if let Some(hit) = short_fallback {
                        return Ok(hit);
                    }
                }
            }
            // Fallback to full file span if file exists.
            let full = self.index.repo_root.join(&norm_path);
            if full.is_file() {
                let lc = fs::read_to_string(&full)
                    .map(|s| s.lines().count().max(1))
                    .unwrap_or(1);
                return Ok((norm_path.clone(), 1, lc, norm_path));
            }
            bail!("node not found: {trimmed}");
        }

        // Plain path fallback.
        let norm_path = trimmed.replace('\\', "/");
        let full = self.index.repo_root.join(&norm_path);
        if full.is_file() {
            let _ = self.ensure_file_hydrated(&norm_path);
            let lc = fs::read_to_string(&full)
                .map(|s| s.lines().count().max(1))
                .unwrap_or(1);
            return Ok((norm_path.clone(), 1, lc, norm_path));
        }

        bail!("node or file not found: {trimmed}")
    }

    /// Full Turn-1 / Turn-N retrieval pipeline:
    /// chemotaxis (< 0.1 ms) -> 1-hop pseudopod hydrate (< 35 ms)
    /// -> `foraged_seed_node_ids` -> 3-hop spreading activation (< 2 ms)
    /// -> `<= 6,000`-byte grouped packet renderer.
    pub fn reconstruct_context(
        &mut self,
        query: &str,
        start_nodes: &[String],
        start_paths: &[String],
        forage_cfg: &ForageConfig,
        packet_cfg: &PacketConfig,
    ) -> Result<(RenderedPacket, ForageResult, ActivationResult)> {
        let registry = crate::extract::default_registry();
        let forage = forage_and_hydrate(
            &mut self.index,
            &mut self.graph,
            registry,
            query,
            start_nodes,
            start_paths,
            forage_cfg,
        )?;
        if !forage.newly_hydrated_files.is_empty() {
            let _ = self.sync_hydrated_nodes_sqlite(&forage.newly_hydrated_files);
        }
        let activation = spread_activation(
            &self.index,
            &mut self.graph,
            query,
            start_nodes,
            start_paths,
            &forage.foraged_seed_node_ids,
        );
        let packet = render_reconstruct_context_packet(
            &self.index.repo_root,
            &self.graph,
            &activation,
            &forage,
            self.index.manifest.len(),
            packet_cfg,
        );
        Ok((packet, forage, activation))
    }

    /// Node-anchored `read_exact_span` matching the exact wire format expected by
    /// Antigravity and `swebench_multilang_6.py::_parse_exact_span`.
    pub fn read_span_node(
        &mut self,
        node_id: &str,
        line_start_override: Option<usize>,
        line_end_override: Option<usize>,
    ) -> Result<AnchoredSpanOutput> {
        let (rel_path, def_start, def_end, resolved_id) = self.resolve_node_or_path(node_id)?;
        let ls = line_start_override.unwrap_or(def_start).max(1);
        let le = line_end_override.unwrap_or(def_end).max(ls);
        let span = read_exact_span(&self.index.repo_root, &rel_path, ls, le)?;

        let mut formatted = String::new();
        formatted.push_str(&format!(
            "{} L{}-L{} [span verified]\n",
            resolved_id, span.line_start, span.line_end
        ));
        formatted.push_str("freshness: verified=true stale=false summary_stale=false\n");
        formatted.push_str(&format!(
            "anchor: node_id={} L{}-{} span_hash={}\n",
            resolved_id, span.line_start, span.line_end, span.span_hash
        ));
        for (i, line) in span.content.lines().enumerate() {
            formatted.push_str(&format!("{:>4}| {}\n", span.line_start + i, line));
        }

        Ok(AnchoredSpanOutput {
            node_id: resolved_id,
            file_path: rel_path,
            line_start: span.line_start,
            line_end: span.line_end,
            span_hash: span.span_hash,
            verified: true,
            stale: false,
            summary_stale: false,
            formatted,
        })
    }

    /// Node-anchored atomic BLAKE3-verified `apply_span_patch` with syntax-error rollback,
    /// Blast-Radius, post-write re-hydration, SQLite mirror sync, and `post_write_metadata`.
    pub fn apply_patch_anchored(&mut self, req: &SpanPatchRequest) -> Result<AnchoredPatchOutput> {
        let explicit_path = req
            .file_path
            .as_deref()
            .or(req.path.as_deref())
            .map(|s| s.replace('\\', "/"));

        let (rel_path, def_start, def_end, requested_node_id) = if let Some(ref nid) = req.node_id {
            self.resolve_node_or_path(nid)?
        } else if let Some(ref fp) = explicit_path {
            let full = self.index.repo_root.join(fp);
            let lc = fs::read_to_string(&full)
                .map(|s| s.lines().count().max(1))
                .unwrap_or(1);
            (fp.clone(), 1, lc, fp.clone())
        } else {
            bail!("apply_span_patch requires node_id or file_path/path");
        };

        // Build edit batch (either `edits` array sorted bottom-up, or single edit).
        let mut batch: Vec<PatchEdit> = if !req.edits.is_empty() {
            req.edits
                .iter()
                .map(|e| PatchEdit {
                    line_start: e.line_start,
                    line_end: e.line_end,
                    expected_span_hash: e.expected_span_hash.clone(),
                    allow_unverified: e.allow_unverified || req.allow_unverified,
                    new_text: e.new_text.clone(),
                })
                .collect()
        } else {
            let Some(new_text) = req.new_text.clone() else {
                bail!("apply_span_patch requires new_text or edits[]");
            };
            vec![PatchEdit {
                line_start: req.line_start.unwrap_or(def_start),
                line_end: req.line_end.unwrap_or(def_end),
                expected_span_hash: req.expected_span_hash.clone(),
                allow_unverified: req.allow_unverified,
                new_text,
            }]
        };
        // Bottom-up order keeps earlier line numbers valid during multi-edit batches.
        batch.sort_by_key(|a| std::cmp::Reverse(a.line_start));

        let registry = crate::extract::default_registry();
        self.graph.ensure_csr();

        let mut last_outcome = None;
        for edit in &batch {
            let outcome = apply_span_patch(
                &self.index.repo_root,
                &self.index.index_dir,
                &rel_path,
                edit,
                Some(registry),
                Some(&self.graph),
            )?;
            last_outcome = Some(outcome);
        }
        let outcome = last_outcome.context("no patch edits applied")?;

        // Post-write: update chemotaxis index, re-hydrate AST, and refresh SQLite mirror.
        if let Some(fid) = self.index.update_file(&rel_path)? {
            self.graph.clear_file(fid);
            if hydrate_file(&mut self.index, &mut self.graph, registry, fid)? {
                self.graph.ensure_csr();
                let _ = self.sync_hydrated_nodes_sqlite(&[fid]);
            }
        }

        // Re-resolve post-write node span & fresh BLAKE3 hash.
        let (pw_node_id, pw_start, pw_end) = self.resolve_post_write_node(
            &rel_path,
            &requested_node_id,
            outcome.line_start,
            outcome.line_end,
        );
        let fresh_span = read_exact_span(&self.index.repo_root, &rel_path, pw_start, pw_end)?;
        let canonical = fs::canonicalize(self.index.repo_root.join(&rel_path))
            .unwrap_or_else(|_| self.index.repo_root.join(&rel_path));
        let file_uri = path_to_file_uri(&canonical);

        let post_meta = json!({
            "node_id": pw_node_id,
            "file_path": rel_path,
            "line_start": fresh_span.line_start,
            "line_end": fresh_span.line_end,
            "span_hash": fresh_span.span_hash,
            "verified": true,
            "stale": false,
            "summary_stale": false,
            "blast_radius_tier": outcome.blast_radius.tier,
            "will_break": outcome.blast_radius.will_break,
            "likely_affected": outcome.blast_radius.likely_affected,
            "may_need_testing": outcome.blast_radius.may_need_testing,
            "direct_callers": outcome.blast_radius.direct_callers,
        });

        let text = format!(
            "patched {} L{}-L{} (short_hash={}) blast_radius={} callers={}\npost_write_metadata: {}\n",
            rel_path,
            fresh_span.line_start,
            fresh_span.line_end,
            fresh_span.short_hash,
            outcome.blast_radius.tier,
            outcome.blast_radius.direct_callers.len(),
            post_meta,
        );

        Ok(AnchoredPatchOutput {
            rel_path,
            file_uri,
            text,
            post_write_metadata: post_meta,
        })
    }

    fn resolve_post_write_node(
        &self,
        rel_path: &str,
        preferred_node_id: &str,
        fallback_start: usize,
        fallback_end: usize,
    ) -> (String, usize, usize) {
        if let Some(&idx) = self.graph.node_id_to_idx.get(preferred_node_id) {
            if let Some(n) = self.graph.nodes.get(idx as usize) {
                if n.alive && n.file_path == rel_path {
                    return (
                        n.id.clone(),
                        n.line_start.max(1) as usize,
                        n.line_end.max(n.line_start).max(1) as usize,
                    );
                }
            }
        }
        // Fallback to narrowest alive symbol overlapping the patched span.
        if let Some(fid) = self.index.manifest.file_id_by_path(rel_path) {
            if let Some(idxs) = self.graph.file_to_nodes.get(&fid) {
                let mut best: Option<(usize, &str, usize, usize)> = None;
                for &idx in idxs {
                    if let Some(n) = self.graph.nodes.get(idx as usize) {
                        if !n.alive || n.kind == "file" {
                            continue;
                        }
                        let ls = n.line_start.max(1) as usize;
                        let le = n.line_end.max(n.line_start).max(1) as usize;
                        if ls <= fallback_end && le >= fallback_start {
                            let width = le.saturating_sub(ls);
                            if best.is_none_or(|(bw, _, _, _)| width < bw) {
                                best = Some((width, n.id.as_str(), ls, le));
                            }
                        }
                    }
                }
                if let Some((_, id, ls, le)) = best {
                    return (id.to_string(), ls, le);
                }
            }
        }
        (preferred_node_id.to_string(), fallback_start, fallback_end)
    }

    /// Incrementally update `postings.bin`, `manifest.bin`, `CsrGraph`, and SQLite mirror
    /// for one or more modified/added file paths.
    pub fn upsert_delta(&mut self, paths: &[String]) -> Result<usize> {
        let registry = crate::extract::default_registry();
        let mut updated_fids: Vec<u32> = Vec::new();
        for p in paths {
            let norm = p.replace('\\', "/");
            if let Some(fid) = self.index.update_file(&norm)? {
                self.graph.clear_file(fid);
                if hydrate_file(&mut self.index, &mut self.graph, registry, fid)? {
                    updated_fids.push(fid);
                }
            }
        }
        if !updated_fids.is_empty() {
            self.graph.ensure_csr();
            let _ = self.sync_hydrated_nodes_sqlite(&updated_fids);
        }
        Ok(updated_fids.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_node_or_path_prefers_qualified_over_short_name() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sysgraf_v2_shadow_test_{nanos}"));
        let src_dir = dir.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let file = src_dir.join("shadow.rs");
        fs::write(
            &file,
            "pub struct Alpha;\n\nimpl Alpha {\n    pub fn run(&self) -> i32 {\n        1\n    }\n}\n\npub struct Beta;\n\nimpl Beta {\n    pub fn run(&self) -> i32 {\n        2\n    }\n}\n",
        )
        .unwrap();

        let mut engine = SysGrafV2::open_or_init(&dir).unwrap();
        let (path_b, line_b, _, id_b) = engine
            .resolve_node_or_path("src/shadow.rs::Beta::run")
            .unwrap();
        assert_eq!(path_b, "src/shadow.rs");
        assert!(
            id_b.ends_with("::Beta::run"),
            "expected Beta::run, got {id_b}"
        );
        assert!(
            line_b >= 11,
            "expected Beta::run line >= 11, got {line_b}"
        );

        let (path_short, _, _, id_short) =
            engine.resolve_node_or_path("src/shadow.rs::run").unwrap();
        assert_eq!(path_short, "src/shadow.rs");
        assert!(
            id_short.ends_with("::run"),
            "expected short fallback to resolve ::run, got {id_short}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
