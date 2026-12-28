// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Atomic temp+rename BLAKE3-verified `apply_span_patch` with undo snapshots,
//! syntax-error rollback, Blast-Radius impact tiers, and RFC-8089 `file:///` URI formatting.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use sysgraf_core::disposition::is_test_path;
use sysgraf_core::{span_hash, CipherRegistry};
use sysgraf_forage::{CsrGraph, RelType};

#[derive(Debug, Clone)]
pub struct PatchEdit {
    pub line_start: usize,
    pub line_end: usize,
    pub expected_span_hash: Option<String>,
    pub allow_unverified: bool,
    pub new_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadius {
    pub will_break: Vec<String>,
    pub likely_affected: Vec<String>,
    pub may_need_testing: Vec<String>,
    pub direct_callers: Vec<String>,
    pub same_file_symbols: Vec<String>,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchOutcome {
    pub rel_path: String,
    pub canonical_path: PathBuf,
    pub file_uri: String,
    pub new_span_hash: String,
    pub short_hash: String,
    pub line_start: usize,
    pub line_end: usize,
    pub undo_snapshot_path: Option<PathBuf>,
    pub blast_radius: BlastRadius,
}

/// Convert a filesystem path to an RFC-8089 `file:///` URI (stripping Windows `\\?\` prefix).
pub fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let forward = stripped.replace('\\', "/");
    if forward.starts_with('/') {
        format!("file://{forward}")
    } else {
        // Windows drive-letter path, e.g. C:/Users/... -> file:///C:/Users/...
        format!("file:///{forward}")
    }
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("sysgraf_patch.tmp");
    fs::write(&tmp, bytes).with_context(|| format!("write temp patch {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("atomic rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn save_undo_snapshot(index_dir: &Path, rel_path: &str, original: &[u8]) -> Result<PathBuf> {
    let undo_dir = index_dir.join("undo");
    fs::create_dir_all(&undo_dir)?;
    let safe_name = format!(
        "{}.bak",
        &blake3::hash(format!("{}:{}", rel_path, blake3::hash(original).to_hex()).as_bytes())
            .to_hex()[..16]
    );
    let snap_path = undo_dir.join(safe_name);
    fs::write(&snap_path, original)?;
    Ok(snap_path)
}

fn compute_blast_radius(
    graph: Option<&CsrGraph>,
    rel_path: &str,
    line_start: usize,
    line_end: usize,
) -> BlastRadius {
    let Some(g) = graph else {
        return BlastRadius {
            will_break: Vec::new(),
            likely_affected: Vec::new(),
            may_need_testing: Vec::new(),
            direct_callers: Vec::new(),
            same_file_symbols: Vec::new(),
            tier: "low".to_string(),
        };
    };

    let mut will_break: Vec<String> = Vec::new();
    let mut likely_affected: Vec<String> = Vec::new();
    let mut may_need_testing: Vec<String> = Vec::new();
    let mut direct_callers: Vec<String> = Vec::new();
    let mut same_file_symbols: Vec<String> = Vec::new();

    for node in &g.nodes {
        if !node.alive || node.file_path != rel_path || node.kind == "file" {
            continue;
        }
        let overlaps = node.line_start as usize <= line_end && node.line_end as usize >= line_start;
        if overlaps {
            same_file_symbols.push(node.qualified_name.clone());
            for &ei_u32 in g.in_edge_indices(node.idx) {
                let edge = g.edges[ei_u32 as usize];
                let Some(caller) = g.nodes.get(edge.src as usize) else {
                    continue;
                };
                if !caller.alive {
                    continue;
                }
                if is_test_path(&caller.file_path) {
                    if !may_need_testing.contains(&caller.id) {
                        may_need_testing.push(caller.id.clone());
                    }
                    continue;
                }
                match edge.rel {
                    RelType::Calls | RelType::Implements | RelType::Inherits => {
                        if !will_break.contains(&caller.id) {
                            will_break.push(caller.id.clone());
                        }
                        if edge.rel == RelType::Calls && !direct_callers.contains(&caller.id) {
                            direct_callers.push(caller.id.clone());
                        }
                        // 2-hop callers -> LIKELY AFFECTED
                        for &hop2_ei in g.in_edge_indices(caller.idx) {
                            let h2 = g.edges[hop2_ei as usize];
                            if h2.rel == RelType::Calls {
                                if let Some(h2_caller) = g.nodes.get(h2.src as usize) {
                                    if h2_caller.alive
                                        && !will_break.contains(&h2_caller.id)
                                        && !likely_affected.contains(&h2_caller.id)
                                    {
                                        if is_test_path(&h2_caller.file_path) {
                                            if !may_need_testing.contains(&h2_caller.id) {
                                                may_need_testing.push(h2_caller.id.clone());
                                            }
                                        } else {
                                            likely_affected.push(h2_caller.id.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    RelType::Imports | RelType::Includes | RelType::Reexports
                        if !will_break.contains(&caller.id)
                            && !likely_affected.contains(&caller.id) =>
                    {
                        likely_affected.push(caller.id.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    let tier = if will_break.len() >= 5 {
        "high"
    } else if !will_break.is_empty() || !likely_affected.is_empty() {
        "medium"
    } else {
        "low"
    }
    .to_string();

    BlastRadius {
        will_break,
        likely_affected,
        may_need_testing,
        direct_callers,
        same_file_symbols,
        tier,
    }
}

/// Apply a single BLAKE3-verified line-range patch with atomic write, undo snapshot,
/// Tree-sitter syntax-error rollback, and Blast-Radius calculation.
pub fn apply_span_patch(
    repo_root: &Path,
    index_dir: &Path,
    rel_path: &str,
    edit: &PatchEdit,
    registry: Option<&CipherRegistry>,
    graph: Option<&CsrGraph>,
) -> Result<PatchOutcome> {
    let norm = rel_path.replace('\\', "/");
    let full = repo_root.join(&norm);
    let original_str = fs::read_to_string(&full)
        .with_context(|| format!("read patch target {}", full.display()))?;
    let original_bytes = original_str.as_bytes().to_vec();
    let ends_with_newline = original_str.ends_with('\n');
    let line_ending = if original_str.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let lines: Vec<&str> = original_str.lines().collect();
    if lines.is_empty() {
        bail!("cannot patch empty file {}", norm);
    }
    let ls = edit.line_start.max(1);
    let le = edit.line_end.max(ls);
    if ls > lines.len() || le > lines.len() {
        bail!(
            "line range L{}-L{} out of bounds for {} ({} lines)",
            ls,
            le,
            norm,
            lines.len()
        );
    }

    // BLAKE3 span hash verification (accepts full 64-hex or >= 16-hex prefix).
    let actual_hash = span_hash(&lines, ls as i64, le as i64);
    if !edit.allow_unverified {
        let Some(expected) = edit.expected_span_hash.as_deref() else {
            bail!(
                "missing expected_span_hash for {} L{}-L{} (actual {})",
                norm,
                ls,
                le,
                &actual_hash[..16]
            );
        };
        let exp = expected.trim().to_ascii_lowercase();
        if exp.len() < 16 || !actual_hash.starts_with(&exp) {
            bail!(
                "span hash mismatch for {} L{}-L{}: expected {}, actual {}",
                norm,
                ls,
                le,
                exp,
                actual_hash
            );
        }
    }

    let undo_snapshot_path = save_undo_snapshot(index_dir, &norm, &original_bytes).ok();

    let prev_syntax_err = registry.and_then(|r| r.syntax_error_line(&norm, &original_str));

    let mut new_lines: Vec<String> = Vec::with_capacity(lines.len() + 8);
    for l in &lines[..ls - 1] {
        new_lines.push((*l).to_string());
    }
    let replacement_lines: Vec<&str> = if edit.new_text.is_empty() {
        Vec::new()
    } else {
        edit.new_text.lines().collect()
    };
    let new_end = ls + replacement_lines.len().saturating_sub(1);
    for l in &replacement_lines {
        new_lines.push((*l).to_string());
    }
    for l in &lines[le..] {
        new_lines.push((*l).to_string());
    }

    let mut patched = new_lines.join(line_ending);
    if ends_with_newline && !patched.is_empty() {
        patched.push_str(line_ending);
    }

    // Atomic temp+rename write.
    write_atomic_bytes(&full, patched.as_bytes())?;

    // Syntax-error rollback if patch introduces a new parse error.
    if let Some(reg) = registry {
        if let Some(err_line) = reg.syntax_error_line(&norm, &patched) {
            if prev_syntax_err.is_none() {
                let _ = write_atomic_bytes(&full, &original_bytes);
                bail!(
                    "rolled back {} due to syntax error introduced at line {}",
                    norm,
                    err_line
                );
            }
        }
    }

    let patched_lines: Vec<&str> = patched.lines().collect();
    let new_span_hash = if replacement_lines.is_empty() {
        blake3::hash(b"").to_hex().to_string()
    } else {
        span_hash(&patched_lines, ls as i64, new_end as i64)
    };
    let short_hash = new_span_hash[..16.min(new_span_hash.len())].to_string();

    let canonical_path = fs::canonicalize(&full).unwrap_or_else(|_| full.clone());
    let file_uri = path_to_file_uri(&canonical_path);
    let blast_radius = compute_blast_radius(graph, &norm, ls, le);

    Ok(PatchOutcome {
        rel_path: norm,
        canonical_path,
        file_uri,
        new_span_hash,
        short_hash,
        line_start: ls,
        line_end: new_end,
        undo_snapshot_path,
        blast_radius,
    })
}
