// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Apature SysGraf v2.0 — Module 1: `sysgraf-chemotaxis`.
//!
//! Zero-AST cold init building `manifest.bin` and flat sorted `postings.bin` in < 1.0 s.

pub mod manifest;
pub mod postings;
pub mod scanner;

pub use manifest::{FileEntry, Manifest};
pub use postings::{Posting, PostingsTable};
pub use scanner::{init_repo, ChemotaxisIndex, InitStats, MANIFEST_FILENAME, POSTINGS_FILENAME};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use sysgraf_core::lang::LangId;
    use sysgraf_core::tokens::fnv1a_32_lower;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sysgraf_chemotaxis_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn init_roundtrip_and_uniform_cold_start() {
        let root = temp_dir("roundtrip");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        fs::create_dir_all(root.join("vendor")).unwrap();

        fs::write(
            root.join("src/blueprint.py"),
            "class Blueprint:\n    def register_route(self):\n        pass\n",
        )
        .unwrap();
        fs::write(
            root.join("src/router.rs"),
            "pub fn dispatch_interval_builder() {}\n",
        )
        .unwrap();
        // Excluded paths:
        fs::write(root.join("target/gen.rs"), "pub fn ignored_build() {}\n").unwrap();
        fs::write(root.join("vendor/dep.py"), "def ignored_vendor(): pass\n").unwrap();
        fs::write(root.join("README.md"), "# Generic non-code\n").unwrap();

        let idx_dir = root.join(".sysgraf");
        let (idx, stats) = init_repo(&root, &idx_dir).unwrap();
        assert_eq!(stats.files_indexed, 2);
        assert!(stats.postings_count > 0);

        // Uniform detail_level = 0 everywhere (F2)
        for entry in &idx.manifest.files {
            assert_eq!(entry.detail_level, 0);
        }

        // Exact binary search lookup & IDF (F3, F5)
        let h_bp = fnv1a_32_lower(b"blueprint");
        let hits = idx.postings.lookup_range(h_bp);
        assert_eq!(hits.len(), 1);
        let idf = idx.postings.idf(h_bp);
        let expected_idf = ((2.0f32 + 1.0) / (1.0 + 1.0)).ln();
        assert!((idf - expected_idf).abs() < 1e-5);

        // Re-open from disk
        let reopened = ChemotaxisIndex::open(&root, &idx_dir).unwrap();
        assert_eq!(reopened.manifest.len(), 2);
        assert_eq!(reopened.postings.df(h_bp), 1);

        // Verify LangId mapping
        let py_id = reopened
            .manifest
            .file_id_by_path("src/blueprint.py")
            .unwrap();
        assert_eq!(
            reopened.manifest.get(py_id).unwrap().lang_id,
            LangId::Python
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn incremental_update_file() {
        let root = temp_dir("incremental");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "pub fn alpha_one() {}\n").unwrap();

        let idx_dir = root.join(".sysgraf");
        let (mut idx, _) = init_repo(&root, &idx_dir).unwrap();
        assert_eq!(idx.postings.df(fnv1a_32_lower(b"alpha_one")), 1);
        assert_eq!(idx.postings.df(fnv1a_32_lower(b"beta_two")), 0);

        fs::write(root.join("src/a.rs"), "pub fn beta_two() {}\n").unwrap();
        idx.update_file("src/a.rs").unwrap();
        assert_eq!(idx.postings.df(fnv1a_32_lower(b"alpha_one")), 0);
        assert_eq!(idx.postings.df(fnv1a_32_lower(b"beta_two")), 1);

        let _ = fs::remove_dir_all(&root);
    }
}
