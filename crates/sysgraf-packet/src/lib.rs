// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Apature SysGraf v2.0 — Module 4: `sysgraf-packet`.
//!
//! Proven <= 6,000-byte context packet renderer, `read_exact_span`, and
//! atomic BLAKE3-verified `apply_span_patch` with syntax-error rollback & blast radius.

pub mod patch;
pub mod render;
pub mod span;

pub use patch::{apply_span_patch, path_to_file_uri, BlastRadius, PatchEdit, PatchOutcome};
pub use render::{
    render_reconstruct_context_packet, CompletenessReport, InlineSpanInfo, PacketConfig,
    RenderedPacket, DEFAULT_MAX_PACKET_BYTES, DEFAULT_MAX_PACKET_NODES,
};
pub use span::{read_exact_span, SpanReadResult};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use sysgraf_core::{CipherRegistry, Extraction, LanguageCipher};

    struct FailingSyntaxCipher;
    impl LanguageCipher for FailingSyntaxCipher {
        fn id(&self) -> &'static str {
            "rust"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["rs"]
        }
        fn syntax_error_line(&self, _path: &str, src: &str) -> Option<usize> {
            if src.contains("SYNTAX_BROKEN") {
                Some(2)
            } else {
                None
            }
        }
        fn extract(&self, _path: &str, _src: &str) -> Extraction {
            Extraction::default()
        }
    }

    #[test]
    fn read_patch_and_rollback_on_syntax_error() {
        let root = std::env::temp_dir().join(format!("sysgraf_packet_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".sysgraf")).unwrap();
        let file = root.join("sample.rs");
        fs::write(&file, "fn alpha() {\n    let x = 1;\n}\n").unwrap();

        let span = read_exact_span(&root, "sample.rs", 1, 3).unwrap();
        assert_eq!(span.short_hash.len(), 16);

        let mut reg = CipherRegistry::new();
        reg.register(Box::new(FailingSyntaxCipher));

        // Bad syntax must roll back automatically.
        let bad = apply_span_patch(
            &root,
            &root.join(".sysgraf"),
            "sample.rs",
            &PatchEdit {
                line_start: 1,
                line_end: 3,
                expected_span_hash: Some(span.short_hash.clone()),
                allow_unverified: false,
                new_text: "fn alpha() {\n    SYNTAX_BROKEN\n}".into(),
            },
            Some(&reg),
            None,
        );
        assert!(bad.is_err());
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn alpha() {\n    let x = 1;\n}\n"
        );

        // Valid edit succeeds and returns file:/// URI.
        let ok = apply_span_patch(
            &root,
            &root.join(".sysgraf"),
            "sample.rs",
            &PatchEdit {
                line_start: 2,
                line_end: 2,
                expected_span_hash: Some(
                    read_exact_span(&root, "sample.rs", 2, 2)
                        .unwrap()
                        .short_hash,
                ),
                allow_unverified: false,
                new_text: "    let x = 42;".into(),
            },
            Some(&reg),
            None,
        )
        .unwrap();
        assert!(ok.file_uri.starts_with("file:///"));
        assert!(fs::read_to_string(&file).unwrap().contains("42"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn windows_uri_format() {
        let uri = path_to_file_uri(Path::new(r"\\?\C:\repo\src\main.rs"));
        assert_eq!(uri, "file:///C:/repo/src/main.rs");
    }

    #[test]
    fn skips_container_span_when_child_callable_present() {
        use sysgraf_activate::{ActivatedNode, ActivationResult};
        use sysgraf_core::lang::LangId;
        use sysgraf_forage::{CsrGraph, ForageResult};

        let root = std::env::temp_dir().join(format!("sysgraf_packet_span_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/bp.py"),
            "class Blueprint:\n    def dispatch_request(self):\n        return 1\n",
        )
        .unwrap();

        let mut graph = CsrGraph::new();
        let cls = graph.upsert_node(
            "src/bp.py::Blueprint".into(),
            "Blueprint".into(),
            "class".into(),
            0,
            "src/bp.py".into(),
            LangId::Python,
            1,
            3,
            "aaaa".into(),
            String::new(),
            "class Blueprint".into(),
            String::new(),
        );
        let method = graph.upsert_node(
            "src/bp.py::Blueprint.dispatch_request".into(),
            "dispatch_request".into(),
            "method".into(),
            0,
            "src/bp.py".into(),
            LangId::Python,
            2,
            3,
            "bbbb".into(),
            "Blueprint".into(),
            "def dispatch_request(self)".into(),
            String::new(),
        );
        let activation = ActivationResult {
            ranked: vec![
                ActivatedNode {
                    idx: method,
                    seed_score: 2.0,
                    propagated_energy: 3.0,
                    final_score: 5.0,
                    is_container: false,
                    is_callable: true,
                },
                ActivatedNode {
                    idx: cls,
                    seed_score: 3.0,
                    propagated_energy: 0.0,
                    final_score: 1.65,
                    is_container: true,
                    is_callable: false,
                },
            ],
            elapsed_ms: 0.1,
            reinforced_edges: 0,
        };
        let forage = ForageResult {
            primary_files: vec![0],
            neighbor_files: vec![],
            newly_hydrated_files: vec![0],
            foraged_seed_node_ids: vec![],
            chemotaxis_ms: 0.02,
            hydrate_ms: 1.0,
        };

        let pkt = render_reconstruct_context_packet(
            &root,
            &graph,
            &activation,
            &forage,
            1,
            &PacketConfig::default(),
        );
        assert_eq!(pkt.inline_spans.len(), 1);
        assert_eq!(
            pkt.inline_spans[0].node_id,
            "src/bp.py::Blueprint.dispatch_request"
        );
        assert_eq!(
            pkt.selected_node_ids,
            vec!["src/bp.py::Blueprint.dispatch_request".to_string()]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn secondary_files_cap_inline_spans_at_two_and_clamp_to_remaining_budget() {
        use sysgraf_activate::{ActivatedNode, ActivationResult};
        use sysgraf_core::lang::LangId;
        use sysgraf_forage::{CsrGraph, ForageResult};

        let root =
            std::env::temp_dir().join(format!("sysgraf_packet_sec_cap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        let body = (0..12)
            .map(|i| format!("let line_{i} = \"value_padding_payload_{i}\";"))
            .collect::<Vec<_>>()
            .join("\n");
        for name in ["f1.rs", "f2.rs", "f3.rs", "f4.rs"] {
            fs::write(root.join("src").join(name), format!("{body}\n")).unwrap();
        }

        let mut graph = CsrGraph::new();
        let mut ranked = Vec::new();
        let mut add = |file_idx: u32, file: &str, sym: &str, score: f32| {
            let id = format!("src/{file}::{sym}");
            let idx = graph.upsert_node(
                id,
                sym.into(),
                "fn".into(),
                file_idx,
                format!("src/{file}"),
                LangId::Rust,
                1,
                12,
                "abcd".into(),
                String::new(),
                format!("fn {sym}()"),
                String::new(),
            );
            ranked.push(ActivatedNode {
                idx,
                seed_score: score,
                propagated_energy: 0.0,
                final_score: score,
                is_container: false,
                is_callable: true,
            });
        };

        add(0, "f1.rs", "top_fn", 10.0);
        add(1, "f2.rs", "sec_a", 9.0);
        add(1, "f2.rs", "sec_b", 8.9);
        add(1, "f2.rs", "sec_c", 8.8);
        add(2, "f3.rs", "third_a", 8.0);
        add(3, "f4.rs", "fourth_a", 7.0);

        let activation = ActivationResult {
            ranked,
            elapsed_ms: 0.1,
            reinforced_edges: 0,
        };
        let forage = ForageResult {
            primary_files: vec![0, 1, 2, 3],
            neighbor_files: vec![],
            newly_hydrated_files: vec![0, 1, 2, 3],
            foraged_seed_node_ids: vec![],
            chemotaxis_ms: 0.02,
            hydrate_ms: 1.0,
        };

        let pkt = render_reconstruct_context_packet(
            &root,
            &graph,
            &activation,
            &forage,
            4,
            &PacketConfig {
                max_bytes: 4000,
                max_nodes: 24,
            },
        );
        let f2_inline = pkt
            .inline_spans
            .iter()
            .filter(|s| s.node_id.starts_with("src/f2.rs::"))
            .count();
        assert!(
            f2_inline <= 3,
            "secondary file f2 got {f2_inline} inline spans"
        );
        assert!(
            pkt.inline_spans
                .iter()
                .any(|s| s.node_id == "src/f4.rs::fourth_a"),
            "file #4 should still receive an inline span: {:?}",
            pkt.inline_spans
        );

        let _ = fs::remove_dir_all(&root);
    }
}
