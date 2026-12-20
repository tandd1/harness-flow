//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure-std fail-closed error and diagnostic sanitizer stripping inline DSNs, API/Bearer/Telegram tokens, PEM private keys, and HTML bloat before agent/operator stderr output
//! @q2_coupling: Upstream(main.rs, c3_evaluator.rs, pg_store.rs) -> Downstream(std)
//! @q3_bounds: Zero external dependencies; max_chars == 0 rejected fail-closed (`L5_FAIL_CLOSED`); UTF-8 char-boundary safe truncation <= max_chars; preserves structured `[ERROR_CODE]` and `file:line`
//! @q4_test: crates/nautilus-rust-harness/src/error_sanitizer.rs::test_wt60b_error_sanitizer_redaction_and_bounds

pub use harness_core_pure::error_sanitizer::*;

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
