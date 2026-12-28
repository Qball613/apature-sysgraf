// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Flat binary file manifest (`manifest.bin`) storing per-file identity, BLAKE3 hash,
//! language ID, and uniform `detail_level` (`0` at cold init, `1` after Tree-sitter hydration).

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use sysgraf_core::lang::LangId;

pub const MANIFEST_MAGIC: &[u8; 8] = b"SGMNF002";
pub const MANIFEST_VERSION: u32 = 2;

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub file_id: u32,
    pub path: String,
    pub blake3_hash: [u8; 32],
    pub line_count: u32,
    pub lang_id: LangId,
    pub detail_level: u8,
}

#[derive(Debug, Clone, Default)]
pub struct Manifest {
    pub files: Vec<FileEntry>,
    path_to_id: HashMap<String, u32>,
}

impl Manifest {
    pub fn from_entries(files: Vec<FileEntry>) -> Self {
        let mut path_to_id = HashMap::with_capacity(files.len());
        for entry in &files {
            path_to_id.insert(entry.path.clone(), entry.file_id);
        }
        Self { files, path_to_id }
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    #[inline]
    pub fn get(&self, file_id: u32) -> Option<&FileEntry> {
        let idx = file_id as usize;
        if let Some(entry) = self.files.get(idx) {
            if entry.file_id == file_id {
                return Some(entry);
            }
        }
        self.files.iter().find(|e| e.file_id == file_id)
    }

    #[inline]
    pub fn get_mut(&mut self, file_id: u32) -> Option<&mut FileEntry> {
        let idx = file_id as usize;
        if let Some(entry) = self.files.get(idx) {
            if entry.file_id == file_id {
                return Some(&mut self.files[idx]);
            }
        }
        self.files.iter_mut().find(|e| e.file_id == file_id)
    }

    #[inline]
    pub fn file_id_by_path(&self, path: &str) -> Option<u32> {
        let norm = path.replace('\\', "/");
        self.path_to_id.get(&norm).copied()
    }

    pub fn set_detail_level(&mut self, file_id: u32, level: u8) {
        if let Some(entry) = self.get_mut(file_id) {
            entry.detail_level = level;
        }
    }

    pub fn upsert_file(
        &mut self,
        path: String,
        blake3_hash: [u8; 32],
        line_count: u32,
        lang_id: LangId,
        detail_level: u8,
    ) -> u32 {
        let norm = path.replace('\\', "/");
        if let Some(&id) = self.path_to_id.get(&norm) {
            if let Some(entry) = self.get_mut(id) {
                entry.blake3_hash = blake3_hash;
                entry.line_count = line_count;
                entry.lang_id = lang_id;
                entry.detail_level = detail_level;
            }
            return id;
        }
        let file_id = self.files.len() as u32;
        self.path_to_id.insert(norm.clone(), file_id);
        self.files.push(FileEntry {
            file_id,
            path: norm,
            blake3_hash,
            line_count,
            lang_id,
            detail_level,
        });
        file_id
    }

    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create manifest dir {}", parent.display()))?;
        }
        let tmp_path = path.with_extension("bin.tmp");
        let file = File::create(&tmp_path)
            .with_context(|| format!("create temp manifest {}", tmp_path.display()))?;
        let mut w = BufWriter::with_capacity(128 * 1024, file);

        w.write_all(MANIFEST_MAGIC)?;
        w.write_all(&MANIFEST_VERSION.to_le_bytes())?;
        w.write_all(&(self.files.len() as u32).to_le_bytes())?;

        for entry in &self.files {
            w.write_all(&entry.file_id.to_le_bytes())?;
            w.write_all(&entry.blake3_hash)?;
            w.write_all(&entry.line_count.to_le_bytes())?;
            w.write_all(&[entry.lang_id.as_u8(), entry.detail_level])?;
            let pb = entry.path.as_bytes();
            w.write_all(&(pb.len() as u32).to_le_bytes())?;
            w.write_all(pb)?;
        }
        w.flush()?;
        drop(w);

        fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "rename manifest {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open manifest {}", path.display()))?;
        let mut r = BufReader::with_capacity(128 * 1024, file);

        let mut header = [0u8; 16];
        r.read_exact(&mut header)
            .with_context(|| format!("read manifest header {}", path.display()))?;
        if &header[0..8] != MANIFEST_MAGIC {
            bail!("invalid manifest magic in {}", path.display());
        }
        let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
        if version != MANIFEST_VERSION {
            bail!(
                "unsupported manifest version {} in {} (expected {})",
                version,
                path.display(),
                MANIFEST_VERSION
            );
        }
        let num_files = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;

        let mut files = Vec::with_capacity(num_files);
        let mut fixed = [0u8; 46]; // 4 + 32 + 4 + 1 + 1 + 4
        for _ in 0..num_files {
            r.read_exact(&mut fixed)?;
            let file_id = u32::from_le_bytes(fixed[0..4].try_into().unwrap());
            let mut blake3_hash = [0u8; 32];
            blake3_hash.copy_from_slice(&fixed[4..36]);
            let line_count = u32::from_le_bytes(fixed[36..40].try_into().unwrap());
            let lang_id = LangId::from_u8(fixed[40]);
            let detail_level = fixed[41];
            let path_len = u32::from_le_bytes(fixed[42..46].try_into().unwrap()) as usize;
            let mut path_buf = vec![0u8; path_len];
            r.read_exact(&mut path_buf)?;
            let path = String::from_utf8(path_buf).context("invalid UTF-8 path in manifest")?;
            files.push(FileEntry {
                file_id,
                path,
                blake3_hash,
                line_count,
                lang_id,
                detail_level,
            });
        }

        Ok(Self::from_entries(files))
    }
}
