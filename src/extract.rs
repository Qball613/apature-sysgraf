// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Feature-gated registry of declarative Tree-sitter `LanguageCipher` crates.

use std::sync::OnceLock;
use sysgraf_core::CipherRegistry;

/// Global registry of declarative Tree-sitter language ciphers.
pub fn default_registry() -> &'static CipherRegistry {
    static REGISTRY: OnceLock<CipherRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut r = CipherRegistry::new();
        #[cfg(feature = "lang-rust")]
        r.register(Box::new(sysgraf_lang_rust::RustCipher));
        #[cfg(feature = "lang-cpp")]
        r.register(Box::new(sysgraf_lang_cpp::CppCipher));
        #[cfg(feature = "lang-python")]
        r.register(Box::new(sysgraf_lang_python::PythonCipher));
        #[cfg(feature = "lang-go")]
        r.register(Box::new(sysgraf_lang_go::GoCipher));
        #[cfg(feature = "lang-java")]
        r.register(Box::new(sysgraf_lang_java::JavaCipher));
        #[cfg(feature = "lang-ts")]
        r.register(Box::new(sysgraf_lang_ts::TypeScriptCipher));
        r
    })
}
