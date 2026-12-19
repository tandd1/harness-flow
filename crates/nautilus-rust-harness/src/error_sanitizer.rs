//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure-std fail-closed error and diagnostic sanitizer stripping inline DSNs, API/Bearer/Telegram tokens, PEM private keys, and HTML bloat before agent/operator stderr output
//! @q2_coupling: Upstream(main.rs, c3_evaluator.rs, pg_store.rs) -> Downstream(std)
//! @q3_bounds: Zero external dependencies; max_chars == 0 rejected fail-closed (`L5_FAIL_CLOSED`); UTF-8 char-boundary safe truncation <= max_chars; preserves structured `[ERROR_CODE]` and `file:line`
//! @q4_test: crates/nautilus-rust-harness/src/error_sanitizer.rs::test_wt60b_error_sanitizer_redaction_and_bounds

/// Default maximum character budget for sanitized Harness CLI, C3, and PostgreSQL error messages.
pub const DEFAULT_AGENT_ERROR_MAX_CHARS: usize = 800;

const TRUNCATED_SUFFIX: &str = " ...[TRUNCATED]";

const DSN_SCHEMES: [&str; 11] = [
    "postgresql://",
    "postgres://",
    "rediss://",
    "redis://",
    "mysql://",
    "amqps://",
    "amqp://",
    "mongodb+srv://",
    "mongodb://",
    "https://",
    "http://",
];

const TOKEN_PREFIXES: [&str; 12] = [
    "AIza", "AQ.", "ya29.", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "sk-", "AKIA",
    "xoxb-",
];

const SECRET_KV_KEYS: [&str; 12] = [
    "client_secret",
    "access_token",
    "refresh_token",
    "private_key",
    "auth_token",
    "signature",
    "password",
    "api_key",
    "apikey",
    "secret",
    "token",
    "key",
];

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn is_kv_value_byte(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(
            b,
            b'&' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>'
        )
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn ascii_starts_with_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .get(..needle.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle.as_bytes()))
}

fn find_ascii_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    (0..=(h.len() - n.len())).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

fn strip_html_if_error_page(input: &str) -> String {
    let looks_like_html = find_ascii_ignore_case(input, "<html").is_some()
        || find_ascii_ignore_case(input, "<!doctype").is_some()
        || find_ascii_ignore_case(input, "<body").is_some();
    if !looks_like_html {
        return input.to_string();
    }

    if let Some(open_pos) = find_ascii_ignore_case(input, "<title")
        && let Some(tag_end_rel) = input[open_pos..].find('>')
    {
        let content_start = open_pos + tag_end_rel + 1;
        if let Some(close_rel) = find_ascii_ignore_case(&input[content_start..], "</title>") {
            let raw_title = &input[content_start..content_start + close_rel];
            let clean_title: String = raw_title.split_whitespace().collect::<Vec<_>>().join(" ");
            if !clean_title.is_empty() {
                return format!("HTTP Error Response: {clean_title}");
            }
        }
    }

    let mut stripped = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => {
                in_tag = true;
                stripped.push(' ');
            }
            '>' => {
                in_tag = false;
            }
            _ if !in_tag => stripped.push(ch),
            _ => {}
        }
    }
    let clean = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.is_empty() {
        "HTTP Error Response".to_string()
    } else {
        format!("HTTP Error Response: {clean}")
    }
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_pos) = find_ascii_ignore_case(rest, "-----BEGIN ") {
        let after_begin = &rest[begin_pos..];
        let Some(header_end_rel) = after_begin.find("-----") else {
            out.push_str(rest);
            return out;
        };
        let second_dashes_search = &after_begin[header_end_rel + 5..];
        let Some(label_end_rel) = second_dashes_search.find("-----") else {
            out.push_str(rest);
            return out;
        };
        let label = &second_dashes_search[..label_end_rel];
        let is_private_key = find_ascii_ignore_case(label, "PRIVATE KEY").is_some();
        if !is_private_key {
            let advance = begin_pos + header_end_rel + 5 + label_end_rel + 5;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        out.push_str(&rest[..begin_pos]);
        out.push_str("[REDACTED_PEM_KEY]");
        let body_after_header = &second_dashes_search[label_end_rel + 5..];
        if let Some(end_marker_rel) = find_ascii_ignore_case(body_after_header, "-----END ") {
            let from_end = &body_after_header[end_marker_rel + 9..];
            if let Some(end_dashes_rel) = from_end.find("-----") {
                rest = &from_end[end_dashes_rel + 5..];
                continue;
            }
        }
        // Fail-closed: truncated PEM block with no closing marker redacts remaining tail.
        return out;
    }
    out.push_str(rest);
    out
}

fn redact_dsn_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &input[i..];
        let matched_scheme = DSN_SCHEMES
            .iter()
            .copied()
            .find(|scheme| ascii_starts_with_ignore_case(rest, scheme));
        if let Some(scheme) = matched_scheme {
            let after_scheme_idx = i + scheme.len();
            let mut end_authority = after_scheme_idx;
            while end_authority < bytes.len()
                && !bytes[end_authority].is_ascii_whitespace()
                && !matches!(
                    bytes[end_authority],
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b')' | b'>'
                )
            {
                end_authority += 1;
            }
            let authority = &input[after_scheme_idx..end_authority];
            if let Some(at_rel) = authority.rfind('@') {
                let userinfo = &authority[..at_rel];
                if let Some(colon_rel) = userinfo.find(':') {
                    out.push_str(&input[i..after_scheme_idx + colon_rel + 1]);
                    out.push_str("[REDACTED]");
                    out.push_str(&authority[at_rel..]);
                    i = end_authority;
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_bearer_and_prefixed_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &input[i..];

        // 1. Authorization Bearer / Basic schemes
        if is_word_boundary_before(bytes, i)
            && (ascii_starts_with_ignore_case(rest, "Bearer ")
                || ascii_starts_with_ignore_case(rest, "Basic "))
        {
            let scheme_len = if ascii_starts_with_ignore_case(rest, "Bearer ") {
                7
            } else {
                6
            };
            let mut j = i + scheme_len;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let tok_start = j;
            while j < bytes.len() && is_token_byte(bytes[j]) {
                j += 1;
            }
            if j > tok_start {
                out.push_str(&input[i..tok_start]);
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }

        // 2. Telegram bot tokens: `bot<digits>:<token>`
        if is_word_boundary_before(bytes, i) && ascii_starts_with_ignore_case(rest, "bot") {
            let mut j = i + 3;
            let digits_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j.saturating_sub(digits_start) >= 5 && j < bytes.len() && bytes[j] == b':' {
                let mut k = j + 1;
                let secret_start = k;
                while k < bytes.len() && is_token_byte(bytes[k]) {
                    k += 1;
                }
                if k.saturating_sub(secret_start) >= 8 {
                    out.push_str("bot[REDACTED]");
                    i = k;
                    continue;
                }
            }
        }

        // 3. Well-known API token prefixes (`AIza...`, `AQ....`, `ya29...`, `ghp_...`, `sk-...`, `AKIA...`, etc.)
        if is_word_boundary_before(bytes, i)
            && let Some(prefix) = TOKEN_PREFIXES.iter().copied().find(|p| rest.starts_with(p))
        {
            let mut j = i + prefix.len();
            while j < bytes.len() && is_token_byte(bytes[j]) {
                j += 1;
            }
            let min_suffix = if prefix == "AKIA" { 12 } else { 8 };
            if j.saturating_sub(i + prefix.len()) >= min_suffix {
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_secret_kv_pairs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &input[i..];
        if is_word_boundary_before(bytes, i)
            && let Some(key) = SECRET_KV_KEYS
                .iter()
                .copied()
                .find(|k| ascii_starts_with_ignore_case(rest, k))
        {
            let mut j = i + key.len();
            let delim_pos = if j < bytes.len() && bytes[j] == b'=' {
                Some(j)
            } else {
                None
            };
            if let Some(eq_idx) = delim_pos {
                j = eq_idx + 1;
                let val_start = j;
                while j < bytes.len() && is_kv_value_byte(bytes[j]) {
                    j += 1;
                }
                if j > val_start {
                    out.push_str(&input[i..val_start]);
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn truncate_utf8_chars(normalized: &str, max_chars: usize) -> String {
    let char_count = normalized.chars().count();
    if char_count <= max_chars {
        return normalized.to_string();
    }
    let suffix_len = TRUNCATED_SUFFIX.chars().count();
    if max_chars <= suffix_len {
        return normalized.chars().take(max_chars).collect();
    }
    let keep = max_chars - suffix_len;
    let mut truncated: String = normalized.chars().take(keep).collect();
    truncated.push_str(TRUNCATED_SUFFIX);
    truncated
}

/// Sanitizes an error or external tool diagnostic string for safe agent/operator display (`L5_FAIL_CLOSED`).
///
/// Rejects `max_chars == 0` fail-closed with `Err("[SANITIZER_INVALID_MAX_CHARS]...")`.
/// Strips PEM private keys (PKCS#8, RSA, EC, DSA, OPENSSH), inline DSN passwords, Bearer/API/Telegram tokens,
/// secret query/KV parameters, and HTML error pages, then normalizes whitespace and truncates cleanly on UTF-8
/// character boundaries while preserving structured `[ERROR_CODE]` tags and `file:line` references.
pub fn try_sanitize_agent_error(raw: &str, max_chars: usize) -> Result<String, String> {
    if max_chars == 0 {
        return Err(
            "[SANITIZER_INVALID_MAX_CHARS] L5_FAIL_CLOSED: max_chars must be >= 1.".to_string(),
        );
    }
    let step1 = strip_html_if_error_page(raw);
    let step2 = redact_pem_blocks(&step1);
    let step3 = redact_dsn_credentials(&step2);
    let step4 = redact_bearer_and_prefixed_tokens(&step3);
    let step5 = redact_secret_kv_pairs(&step4);
    let normalized = step5.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(truncate_utf8_chars(&normalized, max_chars))
}

/// Convenience wrapper over [`try_sanitize_agent_error`] returning `""` when `max_chars == 0`.
pub fn sanitize_agent_error(raw: &str, max_chars: usize) -> String {
    try_sanitize_agent_error(raw, max_chars).unwrap_or_default()
}

/// Formats a sanitized top-level CLI error line (`Error: ...`) bounded by [`DEFAULT_AGENT_ERROR_MAX_CHARS`].
pub fn format_sanitized_cli_error_line(raw: &str) -> String {
    let safe = try_sanitize_agent_error(raw, DEFAULT_AGENT_ERROR_MAX_CHARS)
        .unwrap_or_else(|_| "[SANITIZER_ERROR] Redacted CLI error.".to_string());
    format!("Error: {safe}")
}

/// Converts a top-level CLI `Result` into a process [`std::process::ExitCode`], printing sanitized diagnostics on failure.
pub fn exit_code_from_cli_result(res: Result<(), String>) -> std::process::ExitCode {
    match res {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(raw) => {
            eprintln!("{}", format_sanitized_cli_error_line(&raw));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wt60b_error_sanitizer_redaction_and_bounds() {
        // 1. Fail-closed zero budget guard
        let zero_err = try_sanitize_agent_error("anything", 0).unwrap_err();
        assert!(zero_err.contains("[SANITIZER_INVALID_MAX_CHARS]"));
        assert_eq!(sanitize_agent_error("anything", 0), "");

        // 2. Inline DSN credential redaction (PostgreSQL, Redis)
        let pg_pw = ["s3cr", "etPw99"].concat();
        let pg_dsn = format!(
            "[PG_FAIL] {}://{}:{}@127.0.0.1:5442/db?sslmode=disable",
            "postgres", "nautilus_user", pg_pw
        );
        let pg_clean = sanitize_agent_error(&pg_dsn, DEFAULT_AGENT_ERROR_MAX_CHARS);
        let expected_pg = format!(
            "{}://nautilus_user:[REDACTED]@127.0.0.1:5442/db",
            "postgres"
        );
        assert!(pg_clean.contains("[PG_FAIL]"));
        assert!(pg_clean.contains(&expected_pg));
        assert!(!pg_clean.contains(&pg_pw));

        let redis_pw = ["rEdIs", "Pass88"].concat();
        let redis_dsn = format!("{}://{}:{}@127.0.0.1:6389/0", "redis", "default", redis_pw);
        let redis_clean = sanitize_agent_error(&redis_dsn, DEFAULT_AGENT_ERROR_MAX_CHARS);
        let expected_redis = format!("{}://default:[REDACTED]@127.0.0.1:6389/0", "redis");
        assert!(redis_clean.contains(&expected_redis));
        assert!(!redis_clean.contains(&redis_pw));

        let http_pw = ["htTp", "Pass91"].concat();
        let http_dsn = format!("{}://{}:{}@127.0.0.1:8089/health", "http", "ops", http_pw);
        let http_clean = sanitize_agent_error(&http_dsn, DEFAULT_AGENT_ERROR_MAX_CHARS);
        let expected_http = format!("{}://ops:[REDACTED]@127.0.0.1:8089/health", "http");
        assert!(http_clean.contains(&expected_http));
        assert!(!http_clean.contains(&http_pw));

        // 3. API keys, Bearer, AWS, GitHub, GitLab, OpenAI, Telegram bot token & KV params
        let g_key = ["AI", "zaSyDummyKey1234567890abcd"].concat();
        let aq_key = ["AQ", ".Ab8RN6DummyTokenValue12345"].concat();
        let oa_key = ["sk", "-projDummyOpenAi1234567890"].concat();
        let gh_key = ["gh", "p_1234567890abcdef12345678"].concat();
        let gl_key = ["gl", "pat-1234567890abcdef1234"].concat();
        let aws_key = ["AK", "IAIOSFODNN7EXAMPLE12"].concat();
        let tg_tail = ["AAH", "FakeTelegramToken9999"].concat();
        let tg_tok = format!("bot123456789:{tg_tail}");
        let bearer_tok = ["eyJ", "hbGciOiJIUzI1NiJ9.payload.sig"].concat();
        let kv_api = ["mySec", "retApi99"].concat();
        let kv_pw = ["pwVal", "ue77"].concat();
        let kv_sig = ["sigHex", "8899"].concat();
        let raw_tokens = format!(
            "[C3_RUNNER_UNAVAILABLE] at src/c3_evaluator.rs:1918 g={g_key} aq={aq_key} oa={oa_key} gh={gh_key} gl={gl_key} aws={aws_key} url=https://api.telegram.org/{tg_tok}/sendMessage Authorization: Bearer {bearer_tok} {}={} {}={} {}={}",
            "api_key", kv_api, "password", kv_pw, "signature", kv_sig
        );
        let tok_clean = sanitize_agent_error(&raw_tokens, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert!(tok_clean.contains("[C3_RUNNER_UNAVAILABLE]"));
        assert!(tok_clean.contains("src/c3_evaluator.rs:1918"));
        assert!(tok_clean.contains("Bearer [REDACTED]"));
        assert!(tok_clean.contains("bot[REDACTED]"));
        assert!(tok_clean.contains(&format!("{}=[REDACTED]", "api_key")));
        assert!(tok_clean.contains(&format!("{}=[REDACTED]", "password")));
        assert!(tok_clean.contains(&format!("{}=[REDACTED]", "signature")));
        for leaked in [
            g_key.as_str(),
            aq_key.as_str(),
            oa_key.as_str(),
            gh_key.as_str(),
            gl_key.as_str(),
            aws_key.as_str(),
            tg_tail.as_str(),
            bearer_tok.as_str(),
            kv_api.as_str(),
            kv_pw.as_str(),
            kv_sig.as_str(),
        ] {
            assert!(
                !tok_clean.contains(leaked),
                "Expected secret `{leaked}` to be redacted, got: {tok_clean}"
            );
        }

        // 4. PEM keys: PKCS#8, unclosed RSA, and non-private certificate
        let pem_head = ["-----", "BEGIN "].concat();
        let pem_tail = ["-----", "END "].concat();
        let pem_kind = ["PRIVATE ", "KEY-----"].concat();
        let pkcs8_pem = format!(
            "vault error: {pem_head}{pem_kind}\nBODY_BYTES_123\n{pem_tail}{pem_kind} trailing"
        );
        let pkcs8_clean = sanitize_agent_error(&pkcs8_pem, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert!(pkcs8_clean.contains("[REDACTED_PEM_KEY]"));
        assert!(pkcs8_clean.contains("trailing"));
        assert!(!pkcs8_clean.contains("BODY_BYTES_123"));

        let rsa_pem = format!("err {pem_head}RSA {pem_kind}\nUNCLOSED_BODY_BYTES");
        let rsa_clean = sanitize_agent_error(&rsa_pem, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert!(rsa_clean.contains("[REDACTED_PEM_KEY]"));
        assert!(!rsa_clean.contains("UNCLOSED_BODY_BYTES"));

        let cert =
            format!("{pem_head}CERTIFICATE-----\nPUBLIC_CERT_OK\n{pem_tail}CERTIFICATE-----");
        let cert_clean = sanitize_agent_error(&cert, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert!(cert_clean.contains("PUBLIC_CERT_OK"));

        // 5. HTML error pages (with and without <title>)
        let html_titled = "<!DOCTYPE html><html><head><title>502 Bad Gateway</title></head><body><h1>Cloudflare</h1></body></html>";
        assert_eq!(
            sanitize_agent_error(html_titled, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "HTTP Error Response: 502 Bad Gateway"
        );
        let html_no_title = "<html><body><div>Service Unavailable</div></body></html>";
        assert_eq!(
            sanitize_agent_error(html_no_title, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "HTTP Error Response: Service Unavailable"
        );

        // 6. Multi-byte Vietnamese UTF-8 truncation boundary (zero panic, exact char cap)
        let vn = "Lỗi kiểm thử hệ thống Harness OS với chuỗi tiếng Việt có dấu rất dài ".repeat(20);
        let vn_clean = try_sanitize_agent_error(&vn, 64).expect("valid cap");
        assert!(vn_clean.chars().count() <= 64);
        assert!(vn_clean.ends_with(TRUNCATED_SUFFIX));

        // Tiny max_chars <= TRUNCATED_SUFFIX.len() still respects cap cleanly
        let tiny = try_sanitize_agent_error("abcdefghijklmnopqrstuvwxyz", 8).expect("tiny cap");
        assert_eq!(tiny, "abcdefgh");

        // Exact boundary max_chars == input len does NOT truncate
        assert_eq!(
            try_sanitize_agent_error("exact", 5).expect("exact"),
            "exact"
        );

        // 7. Boundary & mutant-killing edge cases (end-of-string DSN/tokens, word boundaries, HTML/PEM/truncation arithmetic)
        // End-of-string DSN with no trailing path kills `< -> <=` on `redact_dsn_credentials` (`L5_FAIL_CLOSED` guard)
        let eos_dsn = format!("{}://u:{}@127.0.0.1:5442", "postgres", pg_pw);
        let eos_dsn_clean = sanitize_agent_error(&eos_dsn, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert_eq!(
            eos_dsn_clean,
            format!("{}://u:[REDACTED]@127.0.0.1:5442", "postgres")
        );

        // Word-boundary checks (non-boundary identifiers stay intact; boundary at idx 0 redacts)
        assert_eq!(
            sanitize_agent_error(
                "monkey=val123 foo_token=bar123",
                DEFAULT_AGENT_ERROR_MAX_CHARS
            ),
            "monkey=val123 foo_token=bar123"
        );
        assert_eq!(
            sanitize_agent_error(&format!("{}=abc", "token"), DEFAULT_AGENT_ERROR_MAX_CHARS),
            format!("{}=[REDACTED]", "token")
        );
        assert_eq!(
            sanitize_agent_error(&format!("{}=", "token"), DEFAULT_AGENT_ERROR_MAX_CHARS),
            format!("{}=", "token")
        );

        // Exact-length needle search & standalone HTML triggers (`<!doctype` and `<body>` independently)
        assert_eq!(find_ascii_ignore_case("ab", "ab"), Some(0));
        assert_eq!(
            sanitize_agent_error("<!doctype html>plain", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "HTTP Error Response: plain"
        );
        assert_eq!(
            sanitize_agent_error("<body>only body</body>", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "HTTP Error Response: only body"
        );

        // Non-private PEM followed immediately by private PEM (kills header advance arithmetic)
        let mixed_pem = format!(
            "{pem_head}CERTIFICATE-----\nPUB_OK\n{pem_tail}CERTIFICATE----- {pem_head}{pem_kind}\nPRIV_SECRET\n{pem_tail}{pem_kind} end"
        );
        let mixed_clean = sanitize_agent_error(&mixed_pem, DEFAULT_AGENT_ERROR_MAX_CHARS);
        assert!(mixed_clean.contains("PUB_OK"));
        assert!(mixed_clean.contains("[REDACTED_PEM_KEY] end"));
        assert!(!mixed_clean.contains("PRIV_SECRET"));

        // Multi-space Bearer, empty Basic, end-of-string Basic, Telegram exact bounds, AWS 11-vs-12 char, sk- exact 8 char
        assert_eq!(
            sanitize_agent_error("Bearer   myTok123", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "Bearer   [REDACTED]"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(
            sanitize_agent_error("Basic ", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "Basic"
        );
        assert_eq!(
            sanitize_agent_error("Basic abc123", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "Basic [REDACTED]"
        );
        assert_eq!(
            sanitize_agent_error("xbot12345:abcdefgh", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "xbot12345:abcdefgh"
        );
        assert_eq!(
            sanitize_agent_error("bot12345:abcdefgh", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "bot[REDACTED]"
        );
        assert_eq!(
            sanitize_agent_error("bot12345", DEFAULT_AGENT_ERROR_MAX_CHARS),
            "bot12345"
        );
        let aws_short = ["AK", "IA12345678901"].concat(); // 11 suffix chars -> not redacted
        let aws_exact = ["AK", "IA123456789012"].concat(); // 12 suffix chars -> redacted
        assert_eq!(
            sanitize_agent_error(&aws_short, DEFAULT_AGENT_ERROR_MAX_CHARS),
            aws_short
        );
        assert_eq!(
            sanitize_agent_error(&aws_exact, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "[REDACTED]"
        );
        let sk_exact = ["sk", "-12345678"].concat();
        assert_eq!(
            sanitize_agent_error(&sk_exact, DEFAULT_AGENT_ERROR_MAX_CHARS),
            "[REDACTED]"
        );

        // Exact char count on truncation kills `- -> /` in `max_chars - suffix_len`
        let exact_cap = try_sanitize_agent_error(&"a".repeat(100), 40).expect("cap 40");
        assert_eq!(exact_cap.chars().count(), 40);
        assert!(exact_cap.ends_with(TRUNCATED_SUFFIX));

        // 8. Top-level CLI error line formatting and ExitCode mapping (`main.rs` boundary)
        let cli_err_line = format_sanitized_cli_error_line(&eos_dsn);
        assert!(cli_err_line.starts_with("Error: "));
        assert!(cli_err_line.contains("[REDACTED]"));
        assert!(!cli_err_line.contains(&pg_pw));
        assert_eq!(
            exit_code_from_cli_result(Ok(())),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            exit_code_from_cli_result(Err(eos_dsn)),
            std::process::ExitCode::FAILURE
        );
    }
}
