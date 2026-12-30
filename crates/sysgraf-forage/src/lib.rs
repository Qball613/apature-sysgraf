// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Apature SysGraf v2.0 — Module 2: `sysgraf-forage`.
//!
//! Chemotaxis query, 1-hop pseudopod expansion, on-demand Tree-sitter hydration,
//! and compact in-memory `u32` `CsrGraph`.

pub mod chemotaxis_query;
pub mod csr;
pub mod hydrate;

pub use chemotaxis_query::{
    score_files, ChemotaxisHit, PATH_TOKEN_WEIGHT, START_PATH_BOOST, TEST_PATH_DEMOTION,
};
pub use csr::{CsrGraph, EdgeRecord, NodeRecord, PendingRef, RelType};
pub use hydrate::{forage_and_hydrate, hydrate_file, ForageConfig, ForageResult};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use sysgraf_chemotaxis::init_repo;
    use sysgraf_core::{file_node, CipherRegistry, ExNode, ExRef, Extraction, LanguageCipher};

    struct DummyRustCipher;

    impl LanguageCipher for DummyRustCipher {
        fn id(&self) -> &'static str {
            "rust"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["rs"]
        }
        fn extract(&self, path: &str, src: &str) -> Extraction {
            let lines: Vec<&str> = src.lines().collect();
            let mut ex = Extraction::default();
            ex.nodes
                .push(file_node(path, &lines, "rust module".into(), String::new()));
            if src.contains("fn apply_fix") {
                ex.nodes.push(ExNode {
                    id: format!("{path}::apply_fix"),
                    name: "apply_fix".into(),
                    kind: "fn".into(),
                    line_start: 1,
                    line_end: lines.len() as i64,
                    span_hash: "deadbeef".into(),
                    parent_name: String::new(),
                    signature: "pub fn apply_fix()".into(),
                    summary: "applies diagnostic fix".into(),
                });
                ex.refs.push(ExRef {
                    src_id: format!("{path}::apply_fix"),
                    target: "helper_emit".into(),
                    qualifier: String::new(),
                    rel: "CALLS",
                    exact: false,
                    evidence_line_start: 1,
                    evidence_line_end: 1,
                    evidence_span_hash: String::new(),
                    evidence_kind: "call",
                    guard_condition: String::new(),
                    guard_polarity: String::new(),
                    build_predicate: String::new(),
                    call_arguments: String::new(),
                    call_result_target: String::new(),
                });
            }
            if src.contains("fn helper_emit") {
                ex.nodes.push(ExNode {
                    id: format!("{path}::helper_emit"),
                    name: "helper_emit".into(),
                    kind: "fn".into(),
                    line_start: 1,
                    line_end: lines.len() as i64,
                    span_hash: "cafebabe".into(),
                    parent_name: String::new(),
                    signature: "pub fn helper_emit()".into(),
                    summary: "emits output".into(),
                });
            }
            ex
        }
    }

    #[test]
    fn chemotaxis_demotes_tests_and_forages_neighbors_with_seeds() {
        let root = std::env::temp_dir().join(format!("sysgraf_forage_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/rules")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();

        fs::write(
            root.join("src/rules/fixes.rs"),
            "pub fn apply_fix() { helper_emit(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/rules/mod.rs"),
            "pub mod fixes;\npub fn helper_emit() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/fixes_test.rs"),
            "fn test_apply_fix() { apply_fix(); }\n",
        )
        .unwrap();

        let (mut idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let mut graph = CsrGraph::new();
        let mut registry = CipherRegistry::new();
        registry.register(Box::new(DummyRustCipher));

        let hits = score_files(&idx, "apply_fix", &[], 6);
        assert_eq!(hits[0].path, "src/rules/fixes.rs");
        assert!(hits.iter().find(|h| h.path.contains("test")).unwrap().score < hits[0].score);

        let res = forage_and_hydrate(
            &mut idx,
            &mut graph,
            &registry,
            "apply_fix",
            &[],
            &[],
            &ForageConfig::default(),
        )
        .unwrap();

        assert!(res
            .newly_hydrated_files
            .contains(&idx.manifest.file_id_by_path("src/rules/fixes.rs").unwrap()));
        assert!(res
            .neighbor_files
            .contains(&idx.manifest.file_id_by_path("src/rules/mod.rs").unwrap()));
        assert!(res
            .foraged_seed_node_ids
            .iter()
            .any(|id| id == "src/rules/fixes.rs::apply_fix"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_overlap_boost_and_top10_default_config() {
        assert_eq!(ForageConfig::default().top_k_files, 10);

        let root = std::env::temp_dir().join(format!("sysgraf_forage_path_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("packages/babel-generator/src/node")).unwrap();
        fs::create_dir_all(root.join("packages/babel-types/src/node")).unwrap();

        fs::write(
            root.join("packages/babel-generator/src/node/parentheses.ts"),
            "export function ArrowFunctionExpression() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("packages/babel-types/src/node/other.ts"),
            "export function ArrowFunctionExpression() {}\n",
        )
        .unwrap();

        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let hits = score_files(
            &idx,
            "parentheses generator ArrowFunctionExpression",
            &[],
            10,
        );
        assert_eq!(
            hits[0].path,
            "packages/babel-generator/src/node/parentheses.ts"
        );
        assert!(hits[0].score > hits[1].score);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn all_anchor_sibling_expansion_finds_query_matching_sibling() {
        let root = std::env::temp_dir().join(format!("sysgraf_forage_sib_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/ruff_linter/src/rules/pyflakes/rules")).unwrap();
        fs::write(
            root.join("crates/ruff_linter/src/rules/pyflakes/rules/unused_var.rs"),
            "pub fn check_unused() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/ruff_linter/src/rules/pyflakes/fixes.rs"),
            "pub fn remove_unused_helper() {}\n",
        )
        .unwrap();

        let (mut idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let mut graph = CsrGraph::new();
        let registry = CipherRegistry::new();

        let res = forage_and_hydrate(
            &mut idx,
            &mut graph,
            &registry,
            "pyflakes check_unused fixes",
            &[],
            &[],
            &ForageConfig {
                top_k_files: 1,
                max_neighbor_files: 4,
                top_symbols_per_foraged_file: 4,
            },
        )
        .unwrap();

        let fixes_id = idx
            .manifest
            .file_id_by_path("crates/ruff_linter/src/rules/pyflakes/fixes.rs")
            .unwrap();
        assert!(
            res.primary_files.contains(&fixes_id) || res.neighbor_files.contains(&fixes_id),
            "expected fixes.rs to be hydrated as primary or sibling neighbor"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rust_workspace_crate_and_local_fixes_resolution() {
        let root = std::env::temp_dir().join(format!("sysgraf_forage_rws_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/printer/src")).unwrap();
        fs::create_dir_all(root.join("crates/core/src")).unwrap();

        fs::write(
            root.join("crates/printer/Cargo.toml"),
            "[package]\nname = \"grep-printer\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/printer/src/util.rs"),
            "pub fn helper_emit() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/core/src/args.rs"),
            "use grep_printer::util::helper_emit;\npub fn apply_fix() { helper_emit(); }\n",
        )
        .unwrap();

        let (mut idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let mut graph = CsrGraph::new();
        let mut registry = CipherRegistry::new();
        registry.register(Box::new(DummyRustCipher));

        let res = forage_and_hydrate(
            &mut idx,
            &mut graph,
            &registry,
            "apply_fix",
            &[],
            &[],
            &ForageConfig {
                top_k_files: 1,
                max_neighbor_files: 4,
                top_symbols_per_foraged_file: 4,
            },
        )
        .unwrap();

        let util_id = idx
            .manifest
            .file_id_by_path("crates/printer/src/util.rs")
            .unwrap();
        assert!(res.neighbor_files.contains(&util_id));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn upsert_node_after_clear_file_restores_file_to_nodes_and_seeds() {
        use sysgraf_core::lang::LangId;

        let mut graph = CsrGraph::new();
        let idx = graph.upsert_node(
            "src/a.rs::alpha".into(),
            "alpha".into(),
            "fn".into(),
            0,
            "src/a.rs".into(),
            LangId::Rust,
            1,
            5,
            "aaaa".into(),
            String::new(),
            "pub fn alpha()".into(),
            String::new(),
        );
        graph.clear_file(0);
        assert!(!graph.file_to_nodes.contains_key(&0));

        let idx2 = graph.upsert_node(
            "src/a.rs::alpha".into(),
            "alpha".into(),
            "fn".into(),
            0,
            "src/a.rs".into(),
            LangId::Rust,
            1,
            6,
            "bbbb".into(),
            String::new(),
            "pub fn alpha()".into(),
            String::new(),
        );
        assert_eq!(idx, idx2);
        assert_eq!(graph.file_to_nodes.get(&0), Some(&vec![idx]));
        assert!(graph
            .top_symbol_node_ids_for_file(0, 4)
            .contains(&"src/a.rs::alpha".to_string()));

        // Duplicate upsert without clear_file must not duplicate idx.
        let _ = graph.upsert_node(
            "src/a.rs::alpha".into(),
            "alpha".into(),
            "fn".into(),
            0,
            "src/a.rs".into(),
            LangId::Rust,
            1,
            6,
            "bbbb".into(),
            String::new(),
            "pub fn alpha()".into(),
            String::new(),
        );
        assert_eq!(graph.file_to_nodes.get(&0), Some(&vec![idx]));
    }
}
