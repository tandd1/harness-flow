"""
harness/tests/unit/test_p1_rfc8785_canonical.py

Unit test suite for RFC 8785 (JSON Canonicalization Scheme - JCS) canonical serialization.
Verifies:
  1. UTF-16 code unit key sorting order (RFC 8785 Section 3.2.3)
  2. Whitespace elimination (no spaces around tokens)
  3. IEEE 754 float & integer formatting (ES6 Section 7.1.12.1)
  4. Forbidden float values (NaN, Infinity) fail-closed
  5. Binding SHA-256 hash invariance under arbitrary dictionary key order
"""

import json
import math
import pytest

from nautilus_harness_runtime.serializers.jcs_rfc8785 import (
    canonicalize_rfc8785,
    compute_binding_sha256,
)


class TestRFC8785KeySorting:
    """Verifies UTF-16 code unit lexicographical key sorting per RFC 8785 Section 3.2.3."""

    def test_basic_ascii_key_sorting(self):
        obj = {"z": 1, "a": 2, "m": 3}
        canonical = canonicalize_rfc8785(obj)
        assert canonical == b'{"a":2,"m":3,"z":1}'

    def test_case_sensitive_sorting(self):
        # In UTF-16, uppercase ASCII precedes lowercase ASCII ('A'=65, 'a'=97)
        obj = {"b": 1, "B": 2, "a": 3, "A": 4}
        canonical = canonicalize_rfc8785(obj)
        assert canonical == b'{"A":4,"B":2,"a":3,"b":1}'

    def test_unicode_code_unit_sorting(self):
        # \u00e9 (233) vs ASCII characters
        obj = {"\u00e9": 1, "e": 2, "f": 3}
        canonical = canonicalize_rfc8785(obj)
        # 'e' (101) < 'f' (102) < '\u00e9' (233)
        assert canonical == '{"e":2,"f":3,"\u00e9":1}'.encode("utf-8")


class TestRFC8785NumberFormatting:
    """Verifies ECMAScript IEEE 754 float/integer serialization per ES6 Section 7.1.12.1."""

    def test_integer_formatting(self):
        assert canonicalize_rfc8785(0) == b"0"
        assert canonicalize_rfc8785(42) == b"42"
        assert canonicalize_rfc8785(-100) == b"-100"

    def test_float_zero_normalization(self):
        # IEEE 754 negative zero must serialize as '0'
        assert canonicalize_rfc8785(-0.0) == b"0"
        assert canonicalize_rfc8785(0.0) == b"0"

    def test_float_exact_integers(self):
        # Floats with exact integer values must serialize without decimals
        assert canonicalize_rfc8785(1.0) == b"1"
        assert canonicalize_rfc8785(100.0) == b"100"
        assert canonicalize_rfc8785(9007199254740992.0) == b"9007199254740992"

    def test_float_decimal_representation(self):
        assert canonicalize_rfc8785(0.5) == b"0.5"
        assert canonicalize_rfc8785(0.000001) == b"0.000001"
        assert canonicalize_rfc8785(-123.456) == b"-123.456"

    def test_forbidden_floats_fail_closed(self):
        with pytest.raises(ValueError, match="NaN or Infinity"):
            canonicalize_rfc8785(float("nan"))
        with pytest.raises(ValueError, match="NaN or Infinity"):
            canonicalize_rfc8785(float("inf"))
        with pytest.raises(ValueError, match="NaN or Infinity"):
            canonicalize_rfc8785(float("-inf"))


class TestRFC8785WhitespaceElimination:
    """Verifies that no superfluous whitespace is emitted."""

    def test_no_whitespace_in_complex_structure(self):
        obj = {
            "title": "Task Preflight",
            "items": [1, 2, "three", {"nested": True, "empty": None}],
            "version": 1,
        }
        canonical = canonicalize_rfc8785(obj)
        # Verify no spaces after colons or commas
        assert b": " not in canonical
        assert b", " not in canonical
        assert b"\n" not in canonical
        assert b"\t" not in canonical
        assert canonical == b'{"items":[1,2,"three",{"empty":null,"nested":true}],"title":"Task Preflight","version":1}'


class TestRFC8785BindingDigest:
    """Verifies cryptographic hash computation over canonical representations."""

    def test_binding_digest_ignores_self_field(self):
        binding1 = {
            "task_id": "task-p1a-schema-001",
            "work_id": "wrk_p1a_schema_001",
            "phase": "P1-A",
            "binding_sha256": "old_hash_to_be_excluded",
        }
        binding2 = {
            "phase": "P1-A",
            "work_id": "wrk_p1a_schema_001",
            "task_id": "task-p1a-schema-001",
        }
        # Both must produce identical digests regardless of key order or presence of binding_sha256
        digest1 = compute_binding_sha256(binding1)
        digest2 = compute_binding_sha256(binding2)
        assert len(digest1) == 64
        assert digest1 == digest2
        # Digest must be lowercase hexadecimal
        assert digest1 == digest1.lower()
