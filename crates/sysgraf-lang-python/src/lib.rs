// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Python structural extraction via tree-sitter-python.
//!
//! Key extraction invariants:
//! - Class attributes (both class-body annotated/assigned variables such as
//!   `count: int` / `count: int = 0` and method `self.<attr>` assignment
//!   targets) are emitted as `kind = "field"` nodes and deduplicated per
//!   `(class_id, attr_name)` via `PyCx::class_fields` so `index::resolve_refs`
//!   never sees ambiguous duplicate member candidates.
//! - Plain `assignment` LHS targets emit `WRITES` only (no false `READS`),
//!   while `augmented_assignment` (`+=`, `-=`, etc.) emits both `WRITES` and
//!   `READS` on `self.<attr>`. Call callees (`self.method()`) never emit false
//!   `READS` on `method`.
//! - `assert_statement` extracts deduplicated `ASSERTS` edges to referenced
//!   identifiers, bound parameters/locals, and attributes inside the condition
//!   expression instead of discarded `src_id -> src_id` self-edges.
//! - Functions and methods emit 0-based `param#N` formal `parameter` nodes
//!   (skipping leading `self`/`cls` on non-`@staticmethod` methods so indices
//!   align 1:1 with call arguments), function-scoped local `var` bindings, and
//!   positional `CallArgumentEvidence` JSON on `CALLS` refs (stopping at
//!   keyword arguments or `*`/`**` splats).

use std::collections::{HashMap, HashSet};
use sysgraf_core::compact;
use sysgraf_core::{
    file_node, first_sentence, reference_with_evidence, span_hash, CallArgumentEvidence,
    EvidenceSpan, ExNode, Extraction,
};
use tree_sitter::Node;

struct LocalBinding {
    name: String,
    id: String,
    visible_from: usize,
    visible_until: usize,
}

struct PyCx<'a> {
    path: &'a str,
    src: &'a [u8],
    lines: Vec<&'a str>,
    used: HashMap<String, usize>,
    class_fields: HashSet<(String, String)>,
    out: Extraction,
}

#[derive(Clone)]
struct PyScope {
    prefix: String,
    parent_id: String,
    class: Option<(String, String)>, // (class_name, class_id)
}

impl<'a> PyCx<'a> {
    fn text(&self, n: Node) -> &'a str {
        n.utf8_text(self.src).unwrap_or("")
    }

    fn unique_id(&mut self, base: String) -> String {
        if !self.used.contains_key(&base) {
            self.used.insert(base.clone(), 1);
            return base;
        }
        let mut c = self.used.get(&base).copied().unwrap_or(1) + 1;
        loop {
            let cand = format!("{base}#{c}");
            if !self.used.contains_key(&cand) {
                self.used.insert(base, c);
                self.used.insert(cand.clone(), 1);
                return cand;
            }
            c += 1;
        }
    }

    fn leading_docstring(&self, body: Option<Node>) -> String {
        let Some(body) = body else {
            return String::new();
        };
        let Some(first) = body.named_child(0) else {
            return String::new();
        };
        if first.kind() == "expression_statement" {
            if let Some(s) = first.named_child(0) {
                if s.kind() == "string" {
                    let raw = self.text(s).trim();
                    let stripped = raw
                        .trim_start_matches("\"\"\"")
                        .trim_end_matches("\"\"\"")
                        .trim_start_matches("'''")
                        .trim_end_matches("'''")
                        .trim_matches(['"', '\'']);
                    return first_sentence(stripped, 240);
                }
            }
        }
        String::new()
    }

    fn signature(&self, item: Node) -> String {
        let end = item
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let s = std::str::from_utf8(&self.src[item.start_byte()..end]).unwrap_or("");
        compact(s.trim_end_matches([':', ' ', '\n', '\r']), 200)
    }

    fn push_node(
        &mut self,
        item: Node,
        base_id: String,
        name: String,
        kind: &str,
        parent_name: String,
        summary: String,
    ) -> String {
        let start = item.start_position().row as i64 + 1;
        let end = item.end_position().row as i64 + 1;
        let id = self.unique_id(base_id);
        self.out.nodes.push(ExNode {
            id: id.clone(),
            name,
            kind: kind.into(),
            line_start: start,
            line_end: end,
            span_hash: span_hash(&self.lines, start, end),
            parent_name,
            signature: self.signature(item),
            summary,
        });
        id
    }

    fn add_ref(
        &mut self,
        src: &str,
        target: &str,
        qual: &str,
        rel: &'static str,
        exact: bool,
        node: Node,
    ) {
        if src.is_empty() || target.is_empty() {
            return;
        }
        let s = node.start_position().row as i64 + 1;
        let e = node.end_position().row as i64 + 1;
        self.out.refs.push(reference_with_evidence(
            src,
            target,
            qual,
            rel,
            exact,
            &self.lines,
            EvidenceSpan::new(s, e),
        ));
    }

    fn add_call_ref(
        &mut self,
        src: &str,
        target: &str,
        qual: &str,
        rel: &'static str,
        node: Node,
        call_arguments: String,
    ) {
        if src.is_empty() || target.is_empty() {
            return;
        }
        let s = node.start_position().row as i64 + 1;
        let e = node.end_position().row as i64 + 1;
        let mut r = reference_with_evidence(
            src,
            target,
            qual,
            rel,
            false,
            &self.lines,
            EvidenceSpan::new(s, e),
        );
        r.call_arguments = call_arguments;
        self.out.refs.push(r);
    }

    /// Ensures a single deduplicated `kind = "field"` node exists for
    /// `(class_id, attr_name)` with a `CONTAINS` edge from the owning class.
    /// Deduplication is required because `index::resolve_refs` refuses to bind
    /// `READS`/`WRITES` when multiple matching field nodes share a name.
    fn ensure_class_field(
        &mut self,
        site: Node,
        class_name: &str,
        class_id: &str,
        attr_name: &str,
    ) {
        if attr_name.is_empty() || class_id.is_empty() {
            return;
        }
        if self
            .class_fields
            .insert((class_id.to_string(), attr_name.to_string()))
        {
            let fid = self.push_node(
                site,
                format!("{class_id}::{attr_name}"),
                attr_name.to_string(),
                "field",
                class_name.to_string(),
                String::new(),
            );
            self.add_ref(class_id, &fid, "", "CONTAINS", true, site);
        }
    }

    /// Registers class-body annotated and/or assigned variables (including
    /// tuple unpacking and chained `a = b = 0`) as deduplicated `field` nodes.
    fn collect_class_assignment_fields(
        &mut self,
        assignment: Node,
        class_name: &str,
        class_id: &str,
    ) {
        if let Some(left) = assignment.child_by_field_name("left") {
            let mut names = Vec::new();
            self.collect_pattern_idents(left, &mut names);
            for ident in names {
                let name = self.text(ident).trim().to_string();
                if !name.is_empty() && name != "_" {
                    self.ensure_class_field(assignment, class_name, class_id, &name);
                }
            }
        }
        if let Some(right) = assignment.child_by_field_name("right") {
            if right.kind() == "assignment" {
                self.collect_class_assignment_fields(right, class_name, class_id);
            }
        }
    }

    fn collect_pattern_idents<'t>(&self, node: Node<'t>, out: &mut Vec<Node<'t>>) {
        match node.kind() {
            "identifier" => out.push(node),
            "pattern_list" | "tuple_pattern" | "list_pattern" | "parenthesized_expression" => {
                let mut c = node.walk();
                for kid in node.named_children(&mut c) {
                    self.collect_pattern_idents(kid, out);
                }
            }
            _ => {}
        }
    }

    fn binding_for_node<'b>(
        &self,
        node: Node,
        bindings: &'b [LocalBinding],
    ) -> Option<&'b LocalBinding> {
        if node.kind() != "identifier" {
            return None;
        }
        let name = self.text(node);
        bindings
            .iter()
            .filter(|b| {
                b.name == name
                    && node.start_byte() >= b.visible_from
                    && node.start_byte() <= b.visible_until
            })
            .max_by_key(|b| b.visible_from)
    }

    fn extract_param_ident<'t>(&self, param: Node<'t>) -> Option<Node<'t>> {
        match param.kind() {
            "identifier" => Some(param),
            "typed_parameter" => {
                let mut c = param.walk();
                let first = param.named_children(&mut c).next()?;
                self.extract_param_ident(first)
            }
            "default_parameter" | "typed_default_parameter" => param
                .child_by_field_name("name")
                .and_then(|n| self.extract_param_ident(n)),
            "list_splat_pattern" | "dictionary_splat_pattern" => {
                let mut c = param.walk();
                let found = param
                    .named_children(&mut c)
                    .find(|n| n.kind() == "identifier");
                found
            }
            _ => None,
        }
    }

    /// Extracts 0-based formal `parameter` nodes (`param#N ...`) for a Python
    /// function or method, skipping positional/keyword separators and skipping
    /// leading `self`/`cls` on non-`@staticmethod` methods so indices match
    /// call-site positional arguments.
    fn extract_parameters(
        &mut self,
        fn_item: Node,
        fn_id: &str,
        body: Option<Node>,
        is_method: bool,
        is_staticmethod: bool,
        bindings: &mut Vec<LocalBinding>,
    ) {
        let Some(params) = fn_item.child_by_field_name("parameters") else {
            return;
        };
        let (vis_from, vis_until) = body
            .map(|b| (b.start_byte(), b.end_byte()))
            .unwrap_or((fn_item.end_byte(), fn_item.end_byte()));
        let mut param_idx = 0usize;
        let mut c = params.walk();
        for (raw_idx, param) in params.named_children(&mut c).enumerate() {
            if matches!(
                param.kind(),
                "positional_separator" | "keyword_separator" | "comment"
            ) {
                continue;
            }
            let Some(ident) = self.extract_param_ident(param) else {
                continue;
            };
            let pname = self.text(ident).trim().to_string();
            if pname.is_empty() || pname == "_" {
                param_idx += 1;
                continue;
            }
            if is_method
                && !is_staticmethod
                && raw_idx == 0
                && matches!(pname.as_str(), "self" | "cls")
            {
                continue;
            }
            let pid = self.push_node(
                param,
                format!("{fn_id}::parameter::{pname}"),
                pname.clone(),
                "parameter",
                fn_id.to_string(),
                String::new(),
            );
            if let Some(n) = self.out.nodes.last_mut() {
                n.signature = format!("param#{param_idx} {}", n.signature);
            }
            self.add_ref(fn_id, &pid, "", "CONTAINS", true, param);
            bindings.push(LocalBinding {
                name: pname,
                id: pid,
                visible_from: vis_from,
                visible_until: vis_until,
            });
            param_idx += 1;
        }
    }

    /// Collects function-scoped local `var` bindings from simple identifier
    /// assignment targets (stopping at nested `function_definition`,
    /// `class_definition`, and `lambda` boundaries).
    fn collect_local_bindings(
        &mut self,
        node: Node,
        body: Node,
        fn_id: &str,
        bindings: &mut Vec<LocalBinding>,
    ) {
        if matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        ) {
            return;
        }
        if node.kind() == "assignment" {
            if let Some(left) = node.child_by_field_name("left") {
                let mut idents = Vec::new();
                self.collect_pattern_idents(left, &mut idents);
                for ident in idents {
                    let vname = self.text(ident).trim().to_string();
                    if vname.is_empty() || vname == "_" {
                        continue;
                    }
                    if !bindings.iter().any(|b| b.name == vname) {
                        let span_node = if node.start_position().row == node.end_position().row {
                            node
                        } else {
                            ident
                        };
                        let lid = self.push_node(
                            span_node,
                            format!("{fn_id}::local::{vname}"),
                            vname.clone(),
                            "var",
                            fn_id.to_string(),
                            String::new(),
                        );
                        self.add_ref(fn_id, &lid, "", "CONTAINS", true, span_node);
                        bindings.push(LocalBinding {
                            name: vname,
                            id: lid,
                            visible_from: node.end_byte(),
                            visible_until: body.end_byte(),
                        });
                    }
                }
            }
        }
        let mut c = node.walk();
        let kids: Vec<Node> = node.named_children(&mut c).collect();
        for kid in kids {
            self.collect_local_bindings(kid, body, fn_id, bindings);
        }
    }

    /// Extracts positional argument evidence (`@field:Owner::Attr`, exact
    /// `LocalBinding` ID, or `@constant:TOKEN`) from a Python call argument
    /// subtree, stopping at nested `call` or `lambda` expressions.
    fn collect_call_argument_sources(
        &self,
        node: Node,
        bindings: &[LocalBinding],
        owner: &str,
        out: &mut Vec<CallArgumentEvidence>,
    ) {
        if node.kind() == "attribute" {
            let obj = node
                .child_by_field_name("object")
                .map(|o| self.text(o).trim())
                .unwrap_or("");
            if obj == "self" && !owner.is_empty() {
                if let Some(attr) = node.child_by_field_name("attribute") {
                    let start = attr.start_position().row as i64 + 1;
                    let end = attr.end_position().row as i64 + 1;
                    out.push(CallArgumentEvidence {
                        source: format!("@field:{owner}::{}", self.text(attr)),
                        line_start: start,
                        line_end: end,
                        span_hash: span_hash(&self.lines, start, end),
                    });
                }
            }
            return;
        }
        if node.kind() == "identifier" {
            let source = if let Some(binding) = self.binding_for_node(node, bindings) {
                Some(binding.id.clone())
            } else {
                let token = self.text(node);
                let upper = token.chars().any(|ch| ch.is_ascii_alphabetic())
                    && token
                        .chars()
                        .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
                upper.then(|| format!("@constant:{token}"))
            };
            if let Some(source) = source {
                let start = node.start_position().row as i64 + 1;
                let end = node.end_position().row as i64 + 1;
                out.push(CallArgumentEvidence {
                    source,
                    line_start: start,
                    line_end: end,
                    span_hash: span_hash(&self.lines, start, end),
                });
            }
            return;
        }
        if matches!(node.kind(), "call" | "lambda") {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_call_argument_sources(child, bindings, owner, out);
        }
    }

    /// Handles Python assignment LHS targets without emitting false `READS` on
    /// plain assignments: registers `self.<attr>` as a `field`, emits `WRITES`,
    /// and emits `READS` only when `is_augmented` is true. `(lhs, stmt)` is
    /// tupled to keep argument count within Clippy's threshold.
    fn collect_py_lhs_targets(
        &mut self,
        (lhs, stmt): (Node, Node),
        src_id: &str,
        class_ctx: Option<(&str, &str)>,
        is_augmented: bool,
        bindings: &[LocalBinding],
        is_test: bool,
    ) {
        match lhs.kind() {
            "attribute" => {
                let obj_node = lhs.child_by_field_name("object");
                let obj = obj_node.map(|o| self.text(o).trim()).unwrap_or("");
                if obj == "self" {
                    if let Some((cname, cid)) = class_ctx {
                        if let Some(attr) = lhs.child_by_field_name("attribute") {
                            let attr_name = self.text(attr).trim().to_string();
                            let field_site = if stmt.start_position().row == stmt.end_position().row
                            {
                                stmt
                            } else {
                                lhs
                            };
                            self.ensure_class_field(field_site, cname, cid, &attr_name);
                            self.add_ref(src_id, &attr_name, cname, "WRITES", false, attr);
                            if is_augmented {
                                self.add_ref(src_id, &attr_name, cname, "READS", false, attr);
                            }
                        }
                    }
                } else if let Some(obj_node) = obj_node {
                    self.collect_body_refs(obj_node, src_id, class_ctx, bindings, is_test);
                }
            }
            "subscript" => {
                self.collect_body_refs(lhs, src_id, class_ctx, bindings, is_test);
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" | "parenthesized_expression" => {
                let mut c = lhs.walk();
                let kids: Vec<Node> = lhs.named_children(&mut c).collect();
                for kid in kids {
                    self.collect_py_lhs_targets(
                        (kid, stmt),
                        src_id,
                        class_ctx,
                        is_augmented,
                        bindings,
                        is_test,
                    );
                }
            }
            _ => {}
        }
    }

    /// Walks an `assert_statement` condition to emit deduplicated `ASSERTS`
    /// edges to referenced callables, attributes (`self.<attr>` qualified by
    /// owner), and bound parameters/locals instead of self-edges.
    fn collect_assert_targets(
        &mut self,
        node: Node,
        src_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
        seen: &mut HashSet<(String, String, bool)>,
    ) {
        match node.kind() {
            "attribute" => {
                let obj_node = node.child_by_field_name("object");
                let obj = obj_node.map(|o| self.text(o).trim()).unwrap_or("");
                if let Some(attr) = node.child_by_field_name("attribute") {
                    let attr_name = self.text(attr).trim().to_string();
                    if !attr_name.is_empty() {
                        let qual = if obj == "self" {
                            owner.to_string()
                        } else {
                            String::new()
                        };
                        if seen.insert((attr_name.clone(), qual.clone(), false)) {
                            self.add_ref(src_id, &attr_name, &qual, "ASSERTS", false, attr);
                        }
                    }
                }
                if obj != "self" {
                    if let Some(obj_node) = obj_node {
                        self.collect_assert_targets(obj_node, src_id, owner, bindings, seen);
                    }
                }
                return;
            }
            "identifier" => {
                let tok = self.text(node).trim();
                if tok.is_empty() || matches!(tok, "self" | "cls" | "True" | "False" | "None") {
                    return;
                }
                if let Some(binding) = self.binding_for_node(node, bindings) {
                    let target = binding.id.clone();
                    if seen.insert((target.clone(), String::new(), true)) {
                        self.add_ref(src_id, &target, "", "ASSERTS", true, node);
                    }
                } else if seen.insert((tok.to_string(), String::new(), false)) {
                    self.add_ref(src_id, tok, "", "ASSERTS", false, node);
                }
                return;
            }
            "call" => {
                if let Some(func) = node.child_by_field_name("function") {
                    self.collect_assert_targets(func, src_id, owner, bindings, seen);
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    let kids: Vec<Node> = args.named_children(&mut c).collect();
                    for kid in kids {
                        self.collect_assert_targets(kid, src_id, owner, bindings, seen);
                    }
                }
                return;
            }
            _ => {}
        }
        let mut c = node.walk();
        let kids: Vec<Node> = node.named_children(&mut c).collect();
        for kid in kids {
            self.collect_assert_targets(kid, src_id, owner, bindings, seen);
        }
    }

    fn walk(&mut self, container: Node, scope: &PyScope) {
        let mut cursor = container.walk();
        for child in container.named_children(&mut cursor) {
            self.visit_item(child, scope, false, false);
        }
    }

    fn visit_item(&mut self, item: Node, scope: &PyScope, is_fixture: bool, is_staticmethod: bool) {
        match item.kind() {
            "decorated_definition" => {
                let mut fixture = is_fixture;
                let mut staticmethod = is_staticmethod;
                let mut cursor = item.walk();
                for child in item.named_children(&mut cursor) {
                    if child.kind() == "decorator" {
                        let dtext = self.text(child);
                        if dtext.contains("fixture") {
                            fixture = true;
                        }
                        if dtext.contains("staticmethod") {
                            staticmethod = true;
                        }
                    } else if matches!(child.kind(), "function_definition" | "class_definition") {
                        self.visit_item(child, scope, fixture, staticmethod);
                    }
                }
            }
            "class_definition" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let body = item.child_by_field_name("body");
                let summary = self.leading_docstring(body);
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name.clone(),
                    "class",
                    String::new(),
                    summary,
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);

                if let Some(supers) = item.child_by_field_name("superclasses") {
                    let mut c = supers.walk();
                    for sup in supers.named_children(&mut c) {
                        let base = self.text(sup).rsplit('.').next().unwrap_or("").trim();
                        if !base.is_empty() {
                            self.add_ref(&id, base, "", "IMPLEMENTS", false, sup);
                        }
                    }
                }

                if let Some(body) = body {
                    let inner = PyScope {
                        prefix: id.clone(),
                        parent_id: id.clone(),
                        class: Some((name, id)),
                    };
                    self.walk(body, &inner);
                }
            }
            "function_definition" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let body = item.child_by_field_name("body");
                let summary = self.leading_docstring(body);

                let in_test = self
                    .path
                    .replace('\\', "/")
                    .split('/')
                    .any(|p| p == "tests" || p == "test")
                    || name.starts_with("test_");
                let (base_kind, owner) = match &scope.class {
                    Some((cname, _)) => ("method", cname.clone()),
                    None => ("fn", String::new()),
                };
                let kind = if is_fixture {
                    "fixture"
                } else if in_test && name.starts_with("test_") {
                    "test"
                } else {
                    base_kind
                };

                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name.clone(),
                    kind,
                    owner.clone(),
                    summary,
                );

                match &scope.class {
                    Some((_, cid)) => {
                        let cid = cid.clone();
                        self.add_ref(&id, &cid, "", "METHOD_OF", true, item);
                    }
                    None => {
                        let pid = scope.parent_id.clone();
                        self.add_ref(&pid, &id, "", "CONTAINS", true, item);
                    }
                }

                let mut bindings = Vec::new();
                self.extract_parameters(
                    item,
                    &id,
                    body,
                    scope.class.is_some(),
                    is_staticmethod,
                    &mut bindings,
                );
                if let Some(body) = body {
                    self.collect_local_bindings(body, body, &id, &mut bindings);
                    let class_ctx = scope
                        .class
                        .as_ref()
                        .map(|(c, cid)| (c.as_str(), cid.as_str()));
                    self.collect_body_refs(body, &id, class_ctx, &bindings, kind == "test");
                }
            }
            "expression_statement" => {
                if let Some((cname, cid)) = &scope.class {
                    if let Some(assign) = item.named_child(0).filter(|n| n.kind() == "assignment") {
                        self.collect_class_assignment_fields(assign, cname, cid);
                    }
                }
            }
            "assignment" => {
                if let Some((cname, cid)) = &scope.class {
                    self.collect_class_assignment_fields(item, cname, cid);
                }
            }
            "import_statement" | "import_from_statement" => {
                let raw = self.text(item);
                for tok in raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if !tok.is_empty() && !matches!(tok, "from" | "import" | "as") {
                        self.add_ref(&scope.parent_id, tok, "", "IMPORTS", false, item);
                    }
                }
            }
            _ => {}
        }
    }

    /// Walks a Python function/method body to emit `CALLS`/`TESTS` (with
    /// positional `call_arguments`), `WRITES`, `READS`, and target-based
    /// `ASSERTS` references without descending into nested definitions.
    fn collect_body_refs(
        &mut self,
        node: Node,
        src_id: &str,
        class_ctx: Option<(&str, &str)>,
        bindings: &[LocalBinding],
        is_test: bool,
    ) {
        let owner = class_ctx.map(|(c, _)| c).unwrap_or("");
        match node.kind() {
            "function_definition" | "class_definition" => return,
            "call" => {
                let mut call_arguments = Vec::<Vec<CallArgumentEvidence>>::new();
                if let Some(args) = node.child_by_field_name("arguments") {
                    if args.kind() == "argument_list" {
                        let mut c = args.walk();
                        for arg in args.named_children(&mut c) {
                            if arg.kind() == "comment" {
                                continue;
                            }
                            if matches!(
                                arg.kind(),
                                "keyword_argument" | "list_splat" | "dictionary_splat"
                            ) {
                                break;
                            }
                            let mut sources = Vec::new();
                            self.collect_call_argument_sources(arg, bindings, owner, &mut sources);
                            call_arguments.push(sources);
                        }
                    } else if args.kind() == "generator_expression" {
                        let mut sources = Vec::new();
                        self.collect_call_argument_sources(args, bindings, owner, &mut sources);
                        call_arguments.push(sources);
                    }
                }
                let call_args_json = serde_json::to_string(&call_arguments).unwrap_or_default();
                if let Some(func) = node.child_by_field_name("function") {
                    let (callee, qual) = match func.kind() {
                        "identifier" => (self.text(func).to_string(), String::new()),
                        "attribute" => {
                            let attr = func
                                .child_by_field_name("attribute")
                                .map(|a| self.text(a))
                                .unwrap_or("");
                            let obj = func
                                .child_by_field_name("object")
                                .map(|o| self.text(o).trim())
                                .unwrap_or("");
                            let q = if obj == "self" {
                                owner.to_string()
                            } else {
                                String::new()
                            };
                            (attr.to_string(), q)
                        }
                        _ => (String::new(), String::new()),
                    };
                    if !callee.is_empty() {
                        let rel = if is_test { "TESTS" } else { "CALLS" };
                        self.add_call_ref(src_id, &callee, &qual, rel, func, call_args_json);
                    }
                    if func.kind() == "attribute" {
                        if let Some(obj_node) = func.child_by_field_name("object") {
                            self.collect_body_refs(obj_node, src_id, class_ctx, bindings, is_test);
                        }
                    } else {
                        self.collect_body_refs(func, src_id, class_ctx, bindings, is_test);
                    }
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    self.collect_body_refs(args, src_id, class_ctx, bindings, is_test);
                }
                return;
            }
            "assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.collect_py_lhs_targets(
                        (left, node),
                        src_id,
                        class_ctx,
                        false,
                        bindings,
                        is_test,
                    );
                }
                if let Some(right) = node.child_by_field_name("right") {
                    self.collect_body_refs(right, src_id, class_ctx, bindings, is_test);
                }
                return;
            }
            "augmented_assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.collect_py_lhs_targets(
                        (left, node),
                        src_id,
                        class_ctx,
                        true,
                        bindings,
                        is_test,
                    );
                }
                if let Some(right) = node.child_by_field_name("right") {
                    self.collect_body_refs(right, src_id, class_ctx, bindings, is_test);
                }
                return;
            }
            "attribute" => {
                let obj = node
                    .child_by_field_name("object")
                    .map(|o| self.text(o).trim())
                    .unwrap_or("");
                if obj == "self" && !owner.is_empty() {
                    if let Some(attr) = node.child_by_field_name("attribute") {
                        self.add_ref(src_id, self.text(attr), owner, "READS", false, attr);
                    }
                }
            }
            "assert_statement" => {
                if let Some(cond) = node.named_child(0) {
                    let mut seen = HashSet::new();
                    self.collect_assert_targets(cond, src_id, owner, bindings, &mut seen);
                }
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_body_refs(child, src_id, class_ctx, bindings, is_test);
        }
    }
}

pub fn extract_python(path: &str, src: &str) -> Extraction {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Extraction::default();
    let Some(tree) =
        sysgraf_core::parse_with_language("python", tree_sitter_python::LANGUAGE.into(), src)
    else {
        out.nodes.push(file_node(
            path,
            &lines,
            String::new(),
            format!("{} lines", lines.len()),
        ));
        return out;
    };
    let mut cx = PyCx {
        path,
        src: src.as_bytes(),
        lines,
        used: HashMap::new(),
        class_fields: HashSet::new(),
        out,
    };
    let mod_doc = cx.leading_docstring(Some(tree.root_node()));
    cx.out.nodes.push(file_node(
        path,
        &cx.lines,
        mod_doc,
        format!("{} lines", cx.lines.len()),
    ));
    let scope = PyScope {
        prefix: path.to_string(),
        parent_id: path.to_string(),
        class: None,
    };
    cx.walk(tree.root_node(), &scope);
    cx.out
}

pub struct PythonCipher;

impl sysgraf_core::LanguageCipher for PythonCipher {
    fn id(&self) -> &'static str {
        "python"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["py", "pyi"]
    }

    fn shebangs(&self) -> &'static [&'static str] {
        &["python", "python3"]
    }

    fn syntax_error_line(&self, _path: &str, src: &str) -> Option<usize> {
        sysgraf_core::syntax_error_line_with_language(
            "python",
            tree_sitter_python::LANGUAGE.into(),
            src,
        )
    }

    fn extract(&self, path: &str, src: &str) -> sysgraf_core::Extraction {
        extract_python(path, src)
    }
}
