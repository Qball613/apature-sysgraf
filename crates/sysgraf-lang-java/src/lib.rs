// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Java structural extraction via tree-sitter-java.
//!
//! Key extraction invariants:
//! - Multi-field `field_declaration` nodes emit one `kind = "field"` node per
//!   `variable_declarator` using the declarator's own line span and signature.
//! - Methods and constructors emit 0-based `param#N` formal `parameter` nodes
//!   (`formal_parameter` and `spread_parameter`, skipping explicit Java
//!   `receiver_parameter` entries) and block-scoped `local_variable_declaration`
//!   `var` nodes.
//! - `method_invocation` references carry positional `CallArgumentEvidence`
//!   JSON so `index::resolve_refs` can emit `ARGUMENT_TO_PARAMETER` edges.
//! - Plain `=` assignment LHS targets emit `WRITES` only without false
//!   `READS`; compound assignments (`+=`, `-=`, etc.) and `update_expression`
//!   (`++`, `--`) emit both `WRITES` and `READS` on `this.<field>`.

use std::collections::HashMap;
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

struct JavaCx<'a> {
    path: &'a str,
    src: &'a [u8],
    lines: Vec<&'a str>,
    used: HashMap<String, usize>,
    out: Extraction,
}

#[derive(Clone)]
struct JavaScope {
    prefix: String,
    parent_id: String,
    class: Option<(String, String)>,
}

impl<'a> JavaCx<'a> {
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

    fn leading_javadoc(&self, item: Node) -> (String, i64) {
        let mut docs = Vec::new();
        let mut start = item.start_position().row as i64 + 1;
        let mut cur = item.prev_sibling();
        while let Some(p) = cur {
            if matches!(p.kind(), "block_comment" | "line_comment") {
                let raw = self.text(p).trim();
                let cleaned = raw
                    .trim_start_matches("/**")
                    .trim_start_matches("/*")
                    .trim_end_matches("*/")
                    .lines()
                    .map(|l| {
                        l.trim()
                            .trim_start_matches('*')
                            .trim_start_matches("//")
                            .trim()
                    })
                    .filter(|l| !l.is_empty() && !l.starts_with('@'))
                    .collect::<Vec<_>>()
                    .join(" ");
                if !cleaned.is_empty() {
                    docs.push(cleaned);
                }
                start = p.start_position().row as i64 + 1;
                cur = p.prev_sibling();
            } else {
                break;
            }
        }
        docs.reverse();
        (first_sentence(&docs.join(" "), 240), start)
    }

    fn signature(&self, item: Node) -> String {
        let end = item
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let s = std::str::from_utf8(&self.src[item.start_byte()..end]).unwrap_or("");
        compact(s.trim_end_matches(['{', ';', ' ', '\n', '\r']), 200)
    }

    fn push_node(
        &mut self,
        item: Node,
        base_id: String,
        name: String,
        kind: &str,
        parent_name: String,
    ) -> String {
        let (summary, start) = self.leading_javadoc(item);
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

    fn enclosing_block_end(&self, node: Node, body: Node) -> usize {
        let mut cur = node.parent();
        while let Some(p) = cur {
            if matches!(p.kind(), "block" | "constructor_body") {
                return p.end_byte();
            }
            if p.id() == body.id() {
                break;
            }
            cur = p.parent();
        }
        body.end_byte()
    }

    /// Extracts 0-based formal `parameter` nodes (`param#N ...`) for a Java
    /// method or constructor, skipping explicit `receiver_parameter` nodes and
    /// unwrapping `spread_parameter` varargs declarators.
    fn extract_parameters(
        &mut self,
        method_item: Node,
        method_id: &str,
        body: Option<Node>,
        bindings: &mut Vec<LocalBinding>,
    ) {
        let Some(params) = method_item.child_by_field_name("parameters") else {
            return;
        };
        let (vis_from, vis_until) = body
            .map(|b| (b.start_byte(), b.end_byte()))
            .unwrap_or((method_item.end_byte(), method_item.end_byte()));
        let mut param_idx = 0usize;
        let mut c = params.walk();
        for param in params.named_children(&mut c) {
            let name_node = match param.kind() {
                "receiver_parameter" => continue,
                "formal_parameter" => param.child_by_field_name("name"),
                "spread_parameter" => {
                    let mut sc = param.walk();
                    let found = param
                        .named_children(&mut sc)
                        .find(|n| n.kind() == "variable_declarator")
                        .and_then(|d| d.child_by_field_name("name"));
                    found
                }
                _ => continue,
            };
            let Some(name_node) = name_node else { continue };
            let pname = self.text(name_node).trim().to_string();
            if pname.is_empty() || pname == "_" {
                param_idx += 1;
                continue;
            }
            let pid = self.push_node(
                param,
                format!("{method_id}::parameter::{pname}"),
                pname.clone(),
                "parameter",
                method_id.to_string(),
            );
            if let Some(n) = self.out.nodes.last_mut() {
                n.signature = format!("param#{param_idx} {}", n.signature);
            }
            self.add_ref(method_id, &pid, "", "CONTAINS", true, param);
            bindings.push(LocalBinding {
                name: pname,
                id: pid,
                visible_from: vis_from,
                visible_until: vis_until,
            });
            param_idx += 1;
        }
    }

    /// Collects block-scoped local `var` bindings from `local_variable_declaration`
    /// statements (stopping at nested `class_declaration` and `lambda_expression`
    /// boundaries) so call arguments can resolve to exact local node IDs.
    fn collect_local_bindings(
        &mut self,
        node: Node,
        body: Node,
        method_id: &str,
        bindings: &mut Vec<LocalBinding>,
    ) {
        if matches!(node.kind(), "class_declaration" | "lambda_expression") {
            return;
        }
        if node.kind() == "local_variable_declaration" {
            let vis_until = self.enclosing_block_end(node, body);
            let mut c = node.walk();
            let decls: Vec<Node> = node
                .named_children(&mut c)
                .filter(|n| n.kind() == "variable_declarator")
                .collect();
            for decl in decls {
                if let Some(name_node) = decl.child_by_field_name("name") {
                    if name_node.kind() == "identifier" {
                        let vname = self.text(name_node).trim().to_string();
                        if !vname.is_empty() && vname != "_" {
                            let lid = self.push_node(
                                decl,
                                format!("{method_id}::local::{vname}"),
                                vname.clone(),
                                "var",
                                method_id.to_string(),
                            );
                            self.add_ref(method_id, &lid, "", "CONTAINS", true, decl);
                            bindings.push(LocalBinding {
                                name: vname,
                                id: lid,
                                visible_from: decl.end_byte(),
                                visible_until: vis_until,
                            });
                        }
                    }
                }
            }
        }
        let mut c = node.walk();
        let kids: Vec<Node> = node.named_children(&mut c).collect();
        for kid in kids {
            self.collect_local_bindings(kid, body, method_id, bindings);
        }
    }

    /// Extracts positional argument evidence (`@field:Owner::Field`, exact
    /// `LocalBinding` ID, or `@constant:TOKEN`) from a Java call argument
    /// subtree, stopping at nested invocations, constructors, and lambdas.
    fn collect_call_argument_sources(
        &self,
        node: Node,
        bindings: &[LocalBinding],
        owner: &str,
        out: &mut Vec<CallArgumentEvidence>,
    ) {
        if node.kind() == "field_access" {
            let obj = node
                .child_by_field_name("object")
                .map(|o| self.text(o).trim())
                .unwrap_or("");
            if obj == "this" && !owner.is_empty() {
                if let Some(field) = node.child_by_field_name("field") {
                    let start = field.start_position().row as i64 + 1;
                    let end = field.end_position().row as i64 + 1;
                    out.push(CallArgumentEvidence {
                        source: format!("@field:{owner}::{}", self.text(field)),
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
        if matches!(
            node.kind(),
            "method_invocation" | "object_creation_expression" | "lambda_expression"
        ) {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_call_argument_sources(child, bindings, owner, out);
        }
    }

    fn walk(&mut self, container: Node, scope: &JavaScope) {
        let mut cursor = container.walk();
        for child in container.named_children(&mut cursor) {
            self.visit_item(child, scope);
        }
    }

    fn visit_item(&mut self, item: Node, scope: &JavaScope) {
        match item.kind() {
            "import_declaration" => {
                let raw = self.text(item).trim().trim_end_matches(';');
                let pkg = raw
                    .strip_prefix("import")
                    .unwrap_or(raw)
                    .trim()
                    .trim_start_matches("static")
                    .trim();
                if !pkg.is_empty() {
                    self.add_ref(&scope.parent_id, pkg, "", "IMPORTS", false, item);
                    if let Some(cls) = pkg
                        .rsplit('.')
                        .next()
                        .filter(|s| !s.is_empty() && *s != "*")
                    {
                        self.add_ref(&scope.parent_id, cls, "", "IMPORTS", false, item);
                    }
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let kind = match item.kind() {
                    "interface_declaration" => "interface",
                    "enum_declaration" => "enum",
                    _ => "class",
                };
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name.clone(),
                    kind,
                    String::new(),
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);

                if let Some(sup) = item.child_by_field_name("superclass") {
                    let base = self.text(sup).trim_start_matches("extends").trim();
                    let base_clean = base.split('<').next().unwrap_or(base).trim();
                    if !base_clean.is_empty() {
                        self.add_ref(&id, base_clean, "", "IMPLEMENTS", false, sup);
                    }
                }
                if let Some(ifaces) = item.child_by_field_name("interfaces") {
                    for tok in self
                        .text(ifaces)
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    {
                        if !tok.is_empty() && !matches!(tok, "implements" | "extends") {
                            self.add_ref(&id, tok, "", "IMPLEMENTS", false, ifaces);
                        }
                    }
                }

                if let Some(body) = item.child_by_field_name("body") {
                    let inner = JavaScope {
                        prefix: id.clone(),
                        parent_id: id.clone(),
                        class: Some((name, id)),
                    };
                    self.walk(body, &inner);
                }
            }
            "method_declaration" | "constructor_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let owner = scope
                    .class
                    .as_ref()
                    .map(|(c, _)| c.clone())
                    .unwrap_or_default();
                let is_test = self.has_test_annotation(item)
                    || (self
                        .path
                        .replace('\\', "/")
                        .to_ascii_lowercase()
                        .contains("/test/")
                        && name.starts_with("test"));
                let kind = if is_test { "test" } else { "method" };
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name,
                    kind,
                    owner.clone(),
                );
                if let Some((_, cid)) = &scope.class {
                    let cid = cid.clone();
                    self.add_ref(&id, &cid, "", "METHOD_OF", true, item);
                } else {
                    self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
                }
                let body = item.child_by_field_name("body");
                let mut bindings = Vec::new();
                self.extract_parameters(item, &id, body, &mut bindings);
                if let Some(body) = body {
                    self.collect_local_bindings(body, body, &id, &mut bindings);
                    self.collect_body_refs(body, &id, &owner, &bindings, is_test);
                }
            }
            "field_declaration" => {
                let owner = scope
                    .class
                    .as_ref()
                    .map(|(c, _)| c.clone())
                    .unwrap_or_default();
                let mut c = item.walk();
                for decl in item.named_children(&mut c) {
                    if decl.kind() == "variable_declarator" {
                        if let Some(name_node) = decl.child_by_field_name("name") {
                            let name = self.text(name_node).to_string();
                            if !name.is_empty() {
                                let id = self.push_node(
                                    decl,
                                    format!("{}::{name}", scope.prefix),
                                    name.clone(),
                                    "field",
                                    owner.clone(),
                                );
                                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, decl);
                                // Descend into anonymous class bodies in field initializers
                                // (e.g. `static final Foo BAR = new Foo() { ... };`).
                                if let Some(value) = decl.child_by_field_name("value") {
                                    self.walk_anonymous_class_bodies(value, &id, &name);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn walk_anonymous_class_bodies(&mut self, node: Node, parent_id: &str, owner_name: &str) {
        if node.kind() == "object_creation_expression" {
            let mut c = node.walk();
            for child in node.named_children(&mut c) {
                if child.kind() == "class_body" {
                    let inner = JavaScope {
                        prefix: parent_id.to_string(),
                        parent_id: parent_id.to_string(),
                        class: Some((owner_name.to_string(), parent_id.to_string())),
                    };
                    self.walk(child, &inner);
                } else {
                    self.walk_anonymous_class_bodies(child, parent_id, owner_name);
                }
            }
            return;
        }
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            self.walk_anonymous_class_bodies(child, parent_id, owner_name);
        }
    }

    fn has_test_annotation(&self, item: Node) -> bool {
        let mut cursor = item.walk();
        for child in item.named_children(&mut cursor) {
            if child.kind() == "modifiers" && self.text(child).contains("@Test") {
                return true;
            }
        }
        false
    }

    /// Walks a Java method/constructor body to emit `CALLS`/`TESTS`/`ASSERTS`
    /// (with positional `call_arguments`), `WRITES`, and `READS` references.
    /// Plain `=` assignment LHS targets do not emit false `READS`; compound
    /// assignments and `update_expression` emit both `WRITES` and `READS`.
    fn collect_body_refs(
        &mut self,
        node: Node,
        src_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
        is_test: bool,
    ) {
        match node.kind() {
            "class_declaration" | "lambda_expression" => return,
            "method_invocation" => {
                let mut call_arguments = Vec::<Vec<CallArgumentEvidence>>::new();
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    for arg in args.named_children(&mut c) {
                        if matches!(arg.kind(), "line_comment" | "block_comment") {
                            continue;
                        }
                        let mut sources = Vec::new();
                        self.collect_call_argument_sources(arg, bindings, owner, &mut sources);
                        call_arguments.push(sources);
                    }
                }
                let call_args_json = serde_json::to_string(&call_arguments).unwrap_or_default();
                if let Some(name_node) = node.child_by_field_name("name") {
                    let callee = self.text(name_node).to_string();
                    let obj = node
                        .child_by_field_name("object")
                        .map(|o| self.text(o).trim())
                        .unwrap_or("");
                    let qual = if obj.is_empty() || obj == "this" {
                        owner.to_string()
                    } else {
                        String::new()
                    };
                    if !callee.is_empty() {
                        let rel = if callee.starts_with("assert") || callee == "verify" {
                            "ASSERTS"
                        } else if is_test {
                            "TESTS"
                        } else {
                            "CALLS"
                        };
                        self.add_call_ref(src_id, &callee, &qual, rel, name_node, call_args_json);
                    }
                }
                if let Some(obj_node) = node.child_by_field_name("object") {
                    self.collect_body_refs(obj_node, src_id, owner, bindings, is_test);
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    self.collect_body_refs(args, src_id, owner, bindings, is_test);
                }
                return;
            }
            "assignment_expression" => {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o).trim().to_string())
                    .or_else(|| {
                        let (l, r) = (left?, right?);
                        std::str::from_utf8(self.src.get(l.end_byte()..r.start_byte())?)
                            .ok()
                            .map(|s| s.trim().to_string())
                    })
                    .unwrap_or_else(|| "=".to_string());
                let is_compound = op != "=";
                if let Some(left) = left {
                    if left.kind() == "field_access" {
                        let obj_node = left.child_by_field_name("object");
                        let obj = obj_node.map(|o| self.text(o).trim()).unwrap_or("");
                        if obj == "this" && !owner.is_empty() {
                            if let Some(field) = left.child_by_field_name("field") {
                                self.add_ref(
                                    src_id,
                                    self.text(field),
                                    owner,
                                    "WRITES",
                                    false,
                                    field,
                                );
                                if is_compound {
                                    self.add_ref(
                                        src_id,
                                        self.text(field),
                                        owner,
                                        "READS",
                                        false,
                                        field,
                                    );
                                }
                            }
                        } else if let Some(obj_node) = obj_node {
                            self.collect_body_refs(obj_node, src_id, owner, bindings, is_test);
                        }
                    } else if left.kind() == "array_access" {
                        self.collect_body_refs(left, src_id, owner, bindings, is_test);
                    }
                }
                if let Some(right) = right {
                    self.collect_body_refs(right, src_id, owner, bindings, is_test);
                }
                return;
            }
            "update_expression" => {
                if let Some(target) = node.named_child(0) {
                    if target.kind() == "field_access" && !owner.is_empty() {
                        let obj = target
                            .child_by_field_name("object")
                            .map(|o| self.text(o).trim())
                            .unwrap_or("");
                        if obj == "this" {
                            if let Some(field) = target.child_by_field_name("field") {
                                self.add_ref(
                                    src_id,
                                    self.text(field),
                                    owner,
                                    "WRITES",
                                    false,
                                    field,
                                );
                                self.add_ref(
                                    src_id,
                                    self.text(field),
                                    owner,
                                    "READS",
                                    false,
                                    field,
                                );
                            }
                            return;
                        }
                    }
                }
            }
            "field_access" => {
                let obj = node
                    .child_by_field_name("object")
                    .map(|o| self.text(o).trim())
                    .unwrap_or("");
                if obj == "this" && !owner.is_empty() {
                    if let Some(field) = node.child_by_field_name("field") {
                        self.add_ref(src_id, self.text(field), owner, "READS", false, field);
                    }
                }
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_body_refs(child, src_id, owner, bindings, is_test);
        }
    }
}

pub fn extract_java(path: &str, src: &str) -> Extraction {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Extraction::default();
    let Some(tree) =
        sysgraf_core::parse_with_language("java", tree_sitter_java::LANGUAGE.into(), src)
    else {
        out.nodes.push(file_node(
            path,
            &lines,
            String::new(),
            format!("{} lines", lines.len()),
        ));
        return out;
    };
    let mut cx = JavaCx {
        path,
        src: src.as_bytes(),
        lines,
        used: HashMap::new(),
        out,
    };
    cx.out.nodes.push(file_node(
        path,
        &cx.lines,
        String::new(),
        format!("{} lines", cx.lines.len()),
    ));
    let scope = JavaScope {
        prefix: path.to_string(),
        parent_id: path.to_string(),
        class: None,
    };
    cx.walk(tree.root_node(), &scope);
    cx.out
}

pub struct JavaCipher;

impl sysgraf_core::LanguageCipher for JavaCipher {
    fn id(&self) -> &'static str {
        "java"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["java"]
    }

    fn syntax_error_line(&self, _path: &str, src: &str) -> Option<usize> {
        sysgraf_core::syntax_error_line_with_language(
            "java",
            tree_sitter_java::LANGUAGE.into(),
            src,
        )
    }

    fn extract(&self, path: &str, src: &str) -> sysgraf_core::Extraction {
        extract_java(path, src)
    }
}
