// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Single-pass parallel file scanner (`rayon`) producing `manifest.bin` + `postings.bin`.
//!
//! Zero Tree-sitter parsing at init (F1). Uniform `detail_level = 0` everywhere (F2).
//! Bounded chunked streaming keeps peak RSS <= 128 MB even on monorepos.

use crate::manifest::{FileEntry, Manifest};
use crate::postings::{Posting, PostingsTable};
use anyhow::{Context, Result};
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use sysgraf_core::disposition::{classify_source_path, SourceDisposition};
use sysgraf_core::lang::LangId;
use sysgraf_core::tokens::extract_file_token_hashes;

pub const POSTINGS_FILENAME: &str = "postings.bin";
pub const MANIFEST_FILENAME: &str = "manifest.bin";

/// Skip individual files larger than 2 MB or containing NUL bytes in the first 4 KB.
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Bounded batch size per rayon wave to keep peak RSS <= 128 MB.
const SCAN_CHUNK_SIZE: usize = 2048;

#[derive(Debug, Clone)]
pub struct InitStats {
    pub files_indexed: usize,
    pub postings_count: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct ChemotaxisIndex {
    pub repo_root: PathBuf,
    pub index_dir: PathBuf,
    pub manifest: Manifest,
    pub postings: PostingsTable,
}

struct ScannedFile {
    file_id: u32,
    entry: FileEntry,
    hashes: Vec<u32>,
}

fn is_binary_prefix(bytes: &[u8]) -> bool {
    let check_len = bytes.len().min(4096);
    bytes[..check_len].contains(&0)
}

fn count_lines(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count() as u32;
    if *bytes.last().unwrap_or(&b'\n') == b'\n' {
        newlines
    } else {
        newlines + 1
    }
}

fn collect_authored_paths(repo_root: &Path) -> Vec<(String, LangId)> {
    let mut paths: Vec<(String, LangId)> = Vec::new();
    let walker = WalkBuilder::new(repo_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            if !is_dir {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git"
                    | ".sysgraf"
                    | ".repo-web"
                    | "target"
                    | "node_modules"
                    | "fixtures"
                    | "__snapshots__"
                    | "vendor"
                    | "vendors"
                    | "third_party"
                    | "third-party"
                    | "dist"
                    | "build"
                    | "out"
                    | "__pycache__"
            )
        })
        .build();

    for dent in walker.flatten() {
        let path = dent.path();
        if !path.is_file() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(repo_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let lang = LangId::from_path(&rel_str);
        if lang == LangId::Generic {
            continue;
        }
        if classify_source_path(&rel_str) != SourceDisposition::Authored {
            continue;
        }
        if let Ok(meta) = dent.metadata() {
            if meta.len() > MAX_FILE_BYTES {
                continue;
            }
        }
        paths.push((rel_str, lang));
    }

    paths.sort_by(|a, b| a.0.cmp(&b.0));
    paths
}

fn scan_one(
    repo_root: &Path,
    file_id: u32,
    rel_path: String,
    lang_id: LangId,
) -> Option<ScannedFile> {
    let full = repo_root.join(&rel_path);
    let bytes = fs::read(&full).ok()?;
    if bytes.len() as u64 > MAX_FILE_BYTES || is_binary_prefix(&bytes) {
        return None;
    }
    let blake3_hash: [u8; 32] = *blake3::hash(&bytes).as_bytes();
    let line_count = count_lines(&bytes);

    let mut hashes = Vec::with_capacity(64);
    extract_file_token_hashes(&bytes, lang_id, &mut hashes);
    hashes.sort_unstable();
    hashes.dedup();

    Some(ScannedFile {
        file_id,
        entry: FileEntry {
            file_id,
            path: rel_path,
            blake3_hash,
            line_count,
            lang_id,
            detail_level: 0, // Uniform cold start (F2)
        },
        hashes,
    })
}

/// Zero-AST cold initialization: scans all authored code files, builds sorted `postings.bin`
/// and `manifest.bin` with `detail_level = 0` everywhere, and writes both atomically.
pub fn init_repo(repo_root: &Path, index_dir: &Path) -> Result<(ChemotaxisIndex, InitStats)> {
    let start = Instant::now();
    fs::create_dir_all(index_dir)
        .with_context(|| format!("create index dir {}", index_dir.display()))?;

    let candidate_paths = collect_authored_paths(repo_root);
    let mut entries: Vec<FileEntry> = Vec::with_capacity(candidate_paths.len());
    let mut all_postings: Vec<Posting> = Vec::with_capacity(candidate_paths.len() * 32);

    for chunk in candidate_paths.chunks(SCAN_CHUNK_SIZE) {
        let base_id = entries.len() as u32;
        let scanned: Vec<ScannedFile> = chunk
            .par_iter()
            .enumerate()
            .filter_map(|(offset, (rel, lang))| {
                scan_one(repo_root, base_id + offset as u32, rel.clone(), *lang)
            })
            .collect();

        // Re-assign contiguous file_ids after skipping any binary/unreadable files.
        for sf in scanned {
            let new_id = entries.len() as u32;
            let mut entry = sf.entry;
            let _old = sf.file_id;
            entry.file_id = new_id;
            entries.push(entry);
            all_postings.reserve(sf.hashes.len());
            for h in sf.hashes {
                all_postings.push(Posting {
                    token_hash: h,
                    file_id: new_id,
                });
            }
        }
    }

    all_postings.par_sort_unstable();
    all_postings.dedup();

    let num_files = entries.len() as u32;
    let manifest = Manifest::from_entries(entries);
    let postings = PostingsTable::from_presorted(num_files, all_postings);

    manifest.write_atomic(&index_dir.join(MANIFEST_FILENAME))?;
    postings.write_atomic(&index_dir.join(POSTINGS_FILENAME))?;

    let stats = InitStats {
        files_indexed: manifest.len(),
        postings_count: postings.len(),
        elapsed_ms: start.elapsed().as_millis(),
    };

    Ok((
        ChemotaxisIndex {
            repo_root: repo_root.to_path_buf(),
            index_dir: index_dir.to_path_buf(),
            manifest,
            postings,
        },
        stats,
    ))
}

impl ChemotaxisIndex {
    pub fn open(repo_root: &Path, index_dir: &Path) -> Result<Self> {
        let manifest = Manifest::open(&index_dir.join(MANIFEST_FILENAME))?;
        let postings = PostingsTable::open(&index_dir.join(POSTINGS_FILENAME))?;
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            index_dir: index_dir.to_path_buf(),
            manifest,
            postings,
        })
    }

    pub fn exists(index_dir: &Path) -> bool {
        index_dir.join(MANIFEST_FILENAME).is_file() && index_dir.join(POSTINGS_FILENAME).is_file()
    }

    pub fn save_manifest(&self) -> Result<()> {
        self.manifest
            .write_atomic(&self.index_dir.join(MANIFEST_FILENAME))
    }

    pub fn save_postings(&self) -> Result<()> {
        self.postings
            .write_atomic(&self.index_dir.join(POSTINGS_FILENAME))
    }

    /// Incrementally re-index a single modified/created file into `manifest.bin` + `postings.bin`.
    pub fn update_file(&mut self, rel_path: &str) -> Result<Option<u32>> {
        let norm = rel_path.replace('\\', "/");
        let lang_id = LangId::from_path(&norm);
        if lang_id == LangId::Generic || classify_source_path(&norm) != SourceDisposition::Authored
        {
            return Ok(None);
        }
        let full = self.repo_root.join(&norm);
        if !full.is_file() {
            if let Some(id) = self.manifest.file_id_by_path(&norm) {
                self.postings.remove_file(id);
                self.save_postings()?;
            }
            return Ok(None);
        }
        let bytes = fs::read(&full).with_context(|| format!("read {}", full.display()))?;
        if bytes.len() as u64 > MAX_FILE_BYTES || is_binary_prefix(&bytes) {
            return Ok(None);
        }
        let blake3_hash: [u8; 32] = *blake3::hash(&bytes).as_bytes();
        let line_count = count_lines(&bytes);
        let file_id = self
            .manifest
            .upsert_file(norm, blake3_hash, line_count, lang_id, 0);

        let mut hashes = Vec::with_capacity(64);
        extract_file_token_hashes(&bytes, lang_id, &mut hashes);
        hashes.sort_unstable();
        hashes.dedup();

        self.postings
            .update_file(file_id, &hashes, self.manifest.len() as u32);
        self.save_manifest()?;
        self.save_postings()?;
        Ok(Some(file_id))
    }
}
