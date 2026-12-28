// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Strict per-language isolation profiles (`LANG_PROFILES[LangId]`).
//!
//! Zero-alloc static tables preventing cross-language heuristic coupling (F8).

use serde::{Deserialize, Serialize};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LangId {
    Rust = 0,
    Python = 1,
    Go = 2,
    Java = 3,
    TypeScript = 4,
    Cpp = 5,
    Generic = 6,
}

impl LangId {
    pub const COUNT: usize = 7;

    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => LangId::Rust,
            1 => LangId::Python,
            2 => LangId::Go,
            3 => LangId::Java,
            4 => LangId::TypeScript,
            5 => LangId::Cpp,
            _ => LangId::Generic,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            LangId::Rust => "rust",
            LangId::Python => "python",
            LangId::Go => "go",
            LangId::Java => "java",
            LangId::TypeScript => "typescript",
            LangId::Cpp => "cpp",
            LangId::Generic => "generic",
        }
    }

    pub fn from_path(path: &str) -> Self {
        let filename = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let ext = match filename.rsplit_once('.') {
            Some((_, e)) => e.to_ascii_lowercase(),
            None => return LangId::Generic,
        };
        match ext.as_str() {
            "rs" => LangId::Rust,
            "py" | "pyi" => LangId::Python,
            "go" => LangId::Go,
            "java" => LangId::Java,
            "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => LangId::TypeScript,
            "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "inl" => LangId::Cpp,
            _ => LangId::Generic,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EdgeConductance {
    pub contains: f32,
    pub method_of: f32,
    pub calls: f32,
    pub imports: f32,
    pub reexports: f32,
    pub includes_mod: f32,
    pub includes: f32,
    pub implements: f32,
    pub inherits: f32,
    pub default: f32,
}

impl EdgeConductance {
    pub const fn for_rel(&self, rel: &str) -> f32 {
        match rel.as_bytes() {
            b"CONTAINS" => self.contains,
            b"METHOD_OF" => self.method_of,
            b"CALLS" => self.calls,
            b"IMPORTS" => self.imports,
            b"REEXPORTS" => self.reexports,
            b"INCLUDES_MOD" => self.includes_mod,
            b"INCLUDES" => self.includes,
            b"IMPLEMENTS" => self.implements,
            b"INHERITS" => self.inherits,
            _ => self.default,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LanguageProfile {
    pub lang: LangId,
    pub query_stopwords: &'static [&'static str],
    pub ubiquitous_methods: &'static [&'static str],
    pub entry_methods: &'static [&'static str],
    pub barrel_filenames: &'static [&'static str],
    pub sibling_depth: u8,
    pub header_pair_exts: &'static [(&'static str, &'static str)],
    pub edge_conductance: EdgeConductance,
}

impl LanguageProfile {
    pub fn is_stopword(&self, tok_lower: &str) -> bool {
        self.query_stopwords
            .iter()
            .any(|w| w.eq_ignore_ascii_case(tok_lower))
    }

    pub fn is_ubiquitous_method(&self, name: &str) -> bool {
        self.ubiquitous_methods.contains(&name)
    }

    pub fn is_entry_method(&self, name: &str) -> bool {
        self.entry_methods.contains(&name)
    }

    pub fn is_barrel_filename(&self, filename: &str) -> bool {
        self.barrel_filenames
            .iter()
            .any(|b| b.eq_ignore_ascii_case(filename))
    }
}

const DEFAULT_CONDUCTANCE: EdgeConductance = EdgeConductance {
    contains: 0.85,
    method_of: 0.85,
    calls: 0.80,
    imports: 0.45,
    reexports: 0.65,
    includes_mod: 0.60,
    includes: 0.55,
    implements: 0.70,
    inherits: 0.70,
    default: 0.35,
};

pub static LANG_PROFILES: [LanguageProfile; LangId::COUNT] = [
    // Rust
    LanguageProfile {
        lang: LangId::Rust,
        query_stopwords: &[
            "fn", "let", "mut", "pub", "use", "mod", "impl", "struct", "enum", "trait", "where",
            "match", "for", "while", "loop", "return", "self", "super", "crate", "async", "await",
            "const", "static", "type", "ref", "move", "dyn", "unsafe", "extern", "true", "false",
            "some", "none", "ok", "err", "result", "option", "string", "str", "vec",
        ],
        ubiquitous_methods: &[
            "new",
            "default",
            "clone",
            "fmt",
            "from",
            "into",
            "len",
            "is_empty",
            "get",
            "set",
            "push",
            "pop",
            "iter",
            "next",
            "unwrap",
            "expect",
            "ok",
            "err",
            "to_string",
            "as_ref",
            "deref",
            "drop",
            "eq",
            "hash",
            "cmp",
        ],
        entry_methods: &[
            "new", "run", "execute", "check", "handle", "process", "parse", "format", "resolve",
            "visit", "apply", "build", "render", "fix",
        ],
        barrel_filenames: &["mod.rs", "lib.rs"],
        sibling_depth: 2,
        header_pair_exts: &[],
        edge_conductance: EdgeConductance {
            reexports: 0.72,
            includes_mod: 0.68,
            ..DEFAULT_CONDUCTANCE
        },
    },
    // Python
    LanguageProfile {
        lang: LangId::Python,
        query_stopwords: &[
            "def", "class", "self", "cls", "return", "import", "from", "with", "as", "pass",
            "none", "true", "false", "and", "or", "not", "in", "is", "lambda", "yield", "async",
            "await", "try", "except", "finally", "raise", "assert", "elif", "else", "for", "while",
            "str", "int", "dict", "list", "set", "tuple", "bool", "any", "optional",
        ],
        ubiquitous_methods: &[
            "__init__",
            "__str__",
            "__repr__",
            "__len__",
            "__eq__",
            "__hash__",
            "__iter__",
            "__next__",
            "__enter__",
            "__exit__",
            "get",
            "set",
            "items",
            "keys",
            "values",
            "append",
            "update",
            "pop",
            "close",
            "read",
            "write",
            "copy",
            "clear",
        ],
        entry_methods: &[
            "__init__",
            "__call__",
            "dispatch_request",
            "wsgi_app",
            "handle",
            "run",
            "process",
            "parse",
            "format",
            "route",
            "register",
            "add_url_rule",
        ],
        barrel_filenames: &["__init__.py"],
        sibling_depth: 1,
        header_pair_exts: &[],
        edge_conductance: EdgeConductance {
            imports: 0.55,
            reexports: 0.65,
            ..DEFAULT_CONDUCTANCE
        },
    },
    // Go
    LanguageProfile {
        lang: LangId::Go,
        query_stopwords: &[
            "func",
            "var",
            "const",
            "type",
            "struct",
            "interface",
            "package",
            "import",
            "return",
            "defer",
            "go",
            "chan",
            "select",
            "case",
            "default",
            "switch",
            "for",
            "range",
            "if",
            "else",
            "map",
            "nil",
            "true",
            "false",
            "err",
            "error",
            "string",
            "int",
            "bool",
            "byte",
            "ctx",
            "context",
        ],
        ubiquitous_methods: &[
            "Error", "String", "Close", "Read", "Write", "Len", "Less", "Swap", "New", "Init",
            "Reset", "Copy", "Clone",
        ],
        entry_methods: &[
            "ServeHTTP",
            "Handle",
            "Bind",
            "ShouldBind",
            "ShouldBindJSON",
            "Run",
            "Execute",
            "Parse",
            "New",
            "Do",
        ],
        barrel_filenames: &[],
        sibling_depth: 1,
        header_pair_exts: &[],
        edge_conductance: DEFAULT_CONDUCTANCE,
    },
    // Java
    LanguageProfile {
        lang: LangId::Java,
        query_stopwords: &[
            "public",
            "private",
            "protected",
            "static",
            "final",
            "abstract",
            "class",
            "interface",
            "enum",
            "extends",
            "implements",
            "import",
            "package",
            "return",
            "void",
            "null",
            "true",
            "false",
            "this",
            "super",
            "new",
            "try",
            "catch",
            "finally",
            "throw",
            "throws",
            "boolean",
            "int",
            "long",
            "double",
            "float",
            "byte",
            "char",
            "object",
            "string",
            "override",
        ],
        ubiquitous_methods: &[
            "toString",
            "equals",
            "hashCode",
            "get",
            "set",
            "size",
            "isEmpty",
            "add",
            "remove",
            "close",
            "build",
            "of",
            "valueOf",
            "clear",
            "clone",
            "compareTo",
        ],
        entry_methods: &[
            "execute", "run", "call", "apply", "build", "parse", "search", "score", "nextDoc",
            "advance", "create", "init",
        ],
        barrel_filenames: &[],
        sibling_depth: 0,
        header_pair_exts: &[],
        edge_conductance: EdgeConductance {
            implements: 0.78,
            inherits: 0.78,
            ..DEFAULT_CONDUCTANCE
        },
    },
    // TypeScript / JavaScript
    LanguageProfile {
        lang: LangId::TypeScript,
        query_stopwords: &[
            "const",
            "let",
            "var",
            "function",
            "class",
            "interface",
            "type",
            "enum",
            "export",
            "import",
            "from",
            "return",
            "async",
            "await",
            "new",
            "this",
            "super",
            "null",
            "undefined",
            "true",
            "false",
            "void",
            "any",
            "unknown",
            "never",
            "string",
            "number",
            "boolean",
            "object",
            "readonly",
            "public",
            "private",
            "protected",
            "static",
            "extends",
            "implements",
            "default",
        ],
        ubiquitous_methods: &[
            "toString", "valueOf", "get", "set", "map", "filter", "forEach", "reduce", "push",
            "pop", "slice", "keys", "values", "entries", "then", "catch", "finally", "includes",
            "indexOf", "join", "split",
        ],
        entry_methods: &[
            "transform",
            "visit",
            "print",
            "parse",
            "compile",
            "render",
            "handle",
            "execute",
            "run",
            "process",
            "format",
        ],
        barrel_filenames: &[
            "index.ts",
            "index.tsx",
            "index.js",
            "index.jsx",
            "index.mjs",
        ],
        sibling_depth: 1,
        header_pair_exts: &[],
        edge_conductance: EdgeConductance {
            reexports: 0.72,
            imports: 0.50,
            ..DEFAULT_CONDUCTANCE
        },
    },
    // C / C++
    LanguageProfile {
        lang: LangId::Cpp,
        query_stopwords: &[
            "auto",
            "const",
            "constexpr",
            "consteval",
            "static",
            "inline",
            "virtual",
            "override",
            "final",
            "class",
            "struct",
            "enum",
            "namespace",
            "template",
            "typename",
            "using",
            "typedef",
            "public",
            "private",
            "protected",
            "return",
            "void",
            "bool",
            "char",
            "int",
            "long",
            "short",
            "unsigned",
            "signed",
            "float",
            "double",
            "nullptr",
            "true",
            "false",
            "this",
            "new",
            "delete",
            "std",
            "include",
            "define",
            "ifdef",
            "ifndef",
            "endif",
        ],
        ubiquitous_methods: &[
            "size",
            "empty",
            "begin",
            "end",
            "push_back",
            "emplace_back",
            "clear",
            "data",
            "get",
            "set",
            "reset",
            "swap",
            "str",
            "c_str",
            "operator",
            "reserve",
            "resize",
            "find",
        ],
        entry_methods: &[
            "format", "parse", "run", "execute", "handle", "process", "eval", "render", "write",
        ],
        barrel_filenames: &[],
        sibling_depth: 1,
        header_pair_exts: &[
            ("h", "cpp"),
            ("h", "cc"),
            ("h", "c"),
            ("hpp", "cpp"),
            ("hh", "cc"),
            ("hxx", "cxx"),
            ("inl", "h"),
        ],
        edge_conductance: EdgeConductance {
            includes: 0.72,
            ..DEFAULT_CONDUCTANCE
        },
    },
    // Generic fallback
    LanguageProfile {
        lang: LangId::Generic,
        query_stopwords: &[],
        ubiquitous_methods: &[],
        entry_methods: &[],
        barrel_filenames: &[],
        sibling_depth: 0,
        header_pair_exts: &[],
        edge_conductance: DEFAULT_CONDUCTANCE,
    },
];

pub const fn lang_profile(lang: LangId) -> &'static LanguageProfile {
    &LANG_PROFILES[lang as usize]
}

/// Returns true for container node kinds that conduct energy downward to child callables
/// and attenuate their own rank (F7).
pub fn is_container_kind(kind: &str) -> bool {
    matches!(
        kind,
        "file"
            | "class"
            | "struct"
            | "impl"
            | "mod"
            | "module"
            | "interface"
            | "trait"
            | "namespace"
            | "enum"
            | "decl"
    )
}

/// Returns true for concrete callable node kinds that receive downward container energy (F7).
pub fn is_callable_kind(kind: &str) -> bool {
    matches!(kind, "fn" | "function" | "method" | "constructor" | "macro")
}
