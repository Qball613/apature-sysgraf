// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Apature SysGraf v2.0 — Module 3: `sysgraf-activate`.
//!
//! Single continuous energy function (`final_score = seed_score + propagated_energy`),
//! zero discrete tiers/lanes (F6), downward container conduction (F7),
//! and vascular edge flux reinforcement.

pub mod propagate;
pub mod seed;

pub use propagate::{
    hub_centrality_damping, spread_activation, ActivatedNode, ActivationResult,
    CONTAINER_DOWNWARD_FACTOR, CONTAINER_RANK_ATTENUATION, DEPTH_FACTOR,
    ENTRY_OR_QUERY_CHILD_BONUS, FLUX_MAX, FLUX_REINFORCE_DELTA, HOPS,
};
pub use seed::{
    compute_seeds, SeedState, EXACT_SYMBOL_BONUS, FORAGED_SEED_BONUS, START_NODE_BONUS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use sysgraf_chemotaxis::init_repo;
    use sysgraf_core::lang::LangId;
    use sysgraf_forage::{CsrGraph, RelType};

    #[test]
    fn container_conducts_downward_and_attenuates_own_rank() {
        let root = std::env::temp_dir().join(format!("sysgraf_activate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/blueprint.py"),
            "class Blueprint:\n    def dispatch_request(self):\n        pass\n",
        )
        .unwrap();

        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let fid = idx.manifest.file_id_by_path("src/blueprint.py").unwrap();

        let mut graph = CsrGraph::new();
        let cls = graph.upsert_node(
            "src/blueprint.py::Blueprint".into(),
            "Blueprint".into(),
            "class".into(),
            fid,
            "src/blueprint.py".into(),
            LangId::Python,
            1,
            3,
            "aaaa".into(),
            String::new(),
            "class Blueprint".into(),
            "flask blueprint".into(),
        );
        let method = graph.upsert_node(
            "src/blueprint.py::Blueprint.dispatch_request".into(),
            "dispatch_request".into(),
            "method".into(),
            fid,
            "src/blueprint.py".into(),
            LangId::Python,
            2,
            3,
            "bbbb".into(),
            "Blueprint".into(),
            "def dispatch_request(self)".into(),
            "dispatches incoming request".into(),
        );
        graph.add_edge(cls, method, RelType::MethodOf, 1.0);
        graph.ensure_csr();

        let initial_flux = graph.edges[0].flux;
        let res = spread_activation(&idx, &mut graph, "Blueprint", &[], &[], &[]);
        assert!(!res.ranked.is_empty());

        // Method must rank ahead of enclosing container class (F7)!
        assert_eq!(res.ranked[0].idx, method);
        assert!(res.ranked[0].propagated_energy > 0.0);
        assert!(res.ranked[0].final_score > res.ranked[1].final_score);

        // Vascular reinforcement fired on the traversed edge.
        assert!(graph.edges[0].flux > initial_flux);
        assert_eq!(res.reinforced_edges, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn thin_wrapper_continuation_conducts_without_depth_decay() {
        let root =
            std::env::temp_dir().join(format!("sysgraf_activate_wrap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/bind.go"), "package bind\n").unwrap();
        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let fid = idx.manifest.file_id_by_path("src/bind.go").unwrap();

        let mut graph = CsrGraph::new();
        let wrapper = graph.upsert_node(
            "src/bind.go::ShouldBind".into(),
            "ShouldBind".into(),
            "fn".into(),
            fid,
            "src/bind.go".into(),
            LangId::Go,
            1,
            4, // <= 8 lines: thin forwarding wrapper
            "1111".into(),
            String::new(),
            "func ShouldBind()".into(),
            String::new(),
        );
        let worker = graph.upsert_node(
            "src/bind.go::mapForm".into(),
            "mapForm".into(),
            "fn".into(),
            fid,
            "src/bind.go".into(),
            LangId::Go,
            10,
            40,
            "2222".into(),
            String::new(),
            "func mapForm()".into(),
            String::new(),
        );
        graph.add_edge(wrapper, worker, RelType::Calls, 1.0);
        graph.ensure_csr();

        let res = spread_activation(&idx, &mut graph, "ShouldBind", &[], &[], &[]);
        let w_node = res.ranked.iter().find(|n| n.idx == wrapper).unwrap();
        let l_node = res.ranked.iter().find(|n| n.idx == worker).unwrap();
        // Zero-cost continuation: propagated energy equals seed * calls_conductance (0.80) * 1.0 (no 0.72 decay),
        // bounded by LOW_FAN_IN_CALL_PROPAGATION_CAP (12.0) for low-fan-in CALLS targets.
        let expected = (w_node.seed_score * 0.80).min(12.0);
        assert!((l_node.propagated_energy - expected).abs() < 1e-4);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn body_token_scoring_breaks_same_class_tie() {
        use sysgraf_core::tokens::fnv1a_32_lower;

        let root =
            std::env::temp_dir().join(format!("sysgraf_activate_body_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/blueprints.py"),
            "class Blueprint:\n    pass\n",
        )
        .unwrap();
        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let fid = idx.manifest.file_id_by_path("src/blueprints.py").unwrap();

        let mut graph = CsrGraph::new();
        let init_m = graph.upsert_node(
            "src/blueprints.py::Blueprint::__init__".into(),
            "__init__".into(),
            "method".into(),
            fid,
            "src/blueprints.py".into(),
            LangId::Python,
            1,
            10,
            "1111".into(),
            "Blueprint".into(),
            "def __init__(self, name)".into(),
            String::new(),
        );
        graph.nodes[init_m as usize].body_token_hashes = vec![fnv1a_32_lower(b"valueerror")];

        let rec_m = graph.upsert_node(
            "src/blueprints.py::Blueprint::record_once".into(),
            "record_once".into(),
            "method".into(),
            fid,
            "src/blueprints.py".into(),
            LangId::Python,
            11,
            20,
            "2222".into(),
            "Blueprint".into(),
            "def record_once(self, state)".into(),
            String::new(),
        );
        graph.ensure_csr();

        let res = spread_activation(&idx, &mut graph, "Blueprint ValueError", &[], &[], &[]);
        assert_eq!(res.ranked[0].idx, init_m);
        assert!(
            res.ranked[0].final_score
                > res
                    .ranked
                    .iter()
                    .find(|n| n.idx == rec_m)
                    .unwrap()
                    .final_score
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn high_in_degree_helper_does_not_outrank_query_matching_method() {
        use sysgraf_core::tokens::fnv1a_32_lower;

        let root =
            std::env::temp_dir().join(format!("sysgraf_activate_hub_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/bp.py"), "class Blueprint:\n    pass\n").unwrap();
        let (idx, _) = init_repo(&root, &root.join(".sysgraf")).unwrap();
        let fid = idx.manifest.file_id_by_path("src/bp.py").unwrap();

        let mut graph = CsrGraph::new();
        let cls = graph.upsert_node(
            "src/bp.py::Blueprint".into(),
            "Blueprint".into(),
            "class".into(),
            fid,
            "src/bp.py".into(),
            LangId::Python,
            1,
            100,
            "0000".into(),
            String::new(),
            "class Blueprint".into(),
            String::new(),
        );
        let init_m = graph.upsert_node(
            "src/bp.py::Blueprint::__init__".into(),
            "__init__".into(),
            "method".into(),
            fid,
            "src/bp.py".into(),
            LangId::Python,
            2,
            12,
            "1111".into(),
            "Blueprint".into(),
            "def __init__(self, name)".into(),
            String::new(),
        );
        graph.nodes[init_m as usize].body_token_hashes = vec![fnv1a_32_lower(b"valueerror")];
        graph.add_edge(cls, init_m, RelType::MethodOf, 1.0);

        let helper = graph.upsert_node(
            "src/bp.py::Blueprint::record_once".into(),
            "record_once".into(),
            "method".into(),
            fid,
            "src/bp.py".into(),
            LangId::Python,
            20,
            30,
            "2222".into(),
            "Blueprint".into(),
            "def record_once(self, func)".into(),
            String::new(),
        );
        graph.add_edge(cls, helper, RelType::MethodOf, 1.0);

        for i in 0..15 {
            let caller = graph.upsert_node(
                format!("src/bp.py::Blueprint::sibling_{i}"),
                format!("sibling_{i}"),
                "method".into(),
                fid,
                "src/bp.py".into(),
                LangId::Python,
                40 + i,
                42 + i,
                "3333".into(),
                "Blueprint".into(),
                format!("def sibling_{i}(self)"),
                String::new(),
            );
            graph.add_edge(cls, caller, RelType::MethodOf, 1.0);
            graph.add_edge(caller, helper, RelType::Calls, 1.0);
        }
        graph.ensure_csr();

        let res = spread_activation(&idx, &mut graph, "Blueprint ValueError", &[], &[], &[]);
        let h_node = res.ranked.iter().find(|n| n.idx == helper).unwrap();
        assert!(h_node.propagated_energy <= 10.0 + 1e-4);
        assert_eq!(res.ranked[0].idx, init_m);

        let _ = fs::remove_dir_all(&root);
    }
}
