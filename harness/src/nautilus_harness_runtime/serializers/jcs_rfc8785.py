"""
harness/src/nautilus_harness_runtime/serializers/jcs_rfc8785.py

RFC 8785 (JSON Canonicalization Scheme - JCS) implementation for Harness vNext (WP3).
Provides ECMAScript 2015 Section 7.1.12.1 IEEE 754 float formatting and deterministic
UTF-16 code unit key sorting.
"""

import hashlib
import json
import math
import re
from typing import Any, Dict


def _serialize_rfc8785_number(obj: Any) -> bytes:
    """Format integers and IEEE 754 floats per RFC 8785 Section 3.2.2 / ES6 Section 7.1.12.1."""
    if isinstance(obj, bool):
        raise TypeError("Boolean is not a number")
    if isinstance(obj, int):
        return str(obj).encode("utf-8")
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise ValueError(f"NaN or Infinity floats are forbidden in RFC 8785: {obj}")
        if obj == 0.0:
            return b"0"

        sign = "-" if obj < 0 else ""
        abs_val = abs(obj)

        # ES6 integer representation (< 1e21)
        if abs_val.is_integer() and abs_val < 1e21:
            return f"{sign}{int(abs_val)}".encode("utf-8")

        s_repr = repr(abs_val)
        if "e" in s_repr or "E" in s_repr:
            mantissa_str, exp_str = re.split(r"[eE]", s_repr)
            digits = mantissa_str.replace(".", "")
            dec_pos = mantissa_str.find(".")
            if dec_pos == -1:
                k = len(digits)
                n = int(exp_str) + k
            else:
                k = len(digits)
                n = int(exp_str) + dec_pos
        else:
            digits = s_repr.replace(".", "")
            dec_pos = s_repr.find(".")
            k = len(digits)
            n = dec_pos if dec_pos != -1 else k

        # ES6 Section 7.1.12.1 formatting rules
        if k <= n <= 21:
            res = digits + "0" * (n - k)
        elif 0 < n <= 21:
            res = digits[:n] + "." + digits[n:]
        elif -6 < n <= 0:
            res = "0." + "0" * (-n) + digits
        elif k == 1:
            exp_sign = "+" if (n - 1) >= 0 else ""
            res = f"{digits}e{exp_sign}{n - 1}"
        else:
            exp_sign = "+" if (n - 1) >= 0 else ""
            res = f"{digits[0]}.{digits[1:]}e{exp_sign}{n - 1}"

        return f"{sign}{res}".encode("utf-8")

    raise TypeError(f"Expected int or float, got {type(obj)}")


def canonicalize_rfc8785(obj: Any) -> bytes:
    """Canonicalize a Python object into UTF-8 encoded bytes per RFC 8785.

    Rules:
    - Object keys sorted lexicographically by UTF-16 code units (encode utf-16be).
    - No whitespace between tokens (collapses separators to ',' and ':').
    - Strings UTF-8 encoded with standard escape rules.
    - Floating point and integer representation normalized per ECMAScript IEEE 754 (e.g. 1e-6 -> 0.000001, 1e20 -> 100000000000000000000, 9007199254740994.0 -> 9007199254740994, 1e+21, 1e-7, -0.0 -> 0).
    """
    if obj is None:
        return b"null"
    elif isinstance(obj, bool):
        return b"true" if obj else b"false"
    elif isinstance(obj, (int, float)):
        return _serialize_rfc8785_number(obj)
    elif isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False).encode("utf-8")
    elif isinstance(obj, list):
        items = [canonicalize_rfc8785(item) for item in obj]
        return b"[" + b",".join(items) + b"]"
    elif isinstance(obj, dict):
        # Sort keys lexicographically by UTF-16 code units per RFC 8785 Section 3.2.3
        sorted_keys = sorted(obj.keys(), key=lambda k: k.encode("utf-16be"))
        pairs = []
        for key in sorted_keys:
            if not isinstance(key, str):
                raise TypeError(f"Dictionary key must be string, got {type(key)}")
            k_bytes = json.dumps(key, ensure_ascii=False).encode("utf-8")
            v_bytes = canonicalize_rfc8785(obj[key])
            pairs.append(k_bytes + b":" + v_bytes)
        return b"{" + b",".join(pairs) + b"}"
    else:
        raise TypeError(f"Type {type(obj)} is not JSON serializable")


def compute_binding_sha256(binding_dict: Dict[str, Any]) -> str:
    """Compute binding_sha256 hex string over RFC 8785 canonical bytes excluding binding_sha256 field."""
    clean_dict = {k: v for k, v in binding_dict.items() if k != "binding_sha256"}
    canonical_bytes = canonicalize_rfc8785(clean_dict)
    return hashlib.sha256(canonical_bytes).hexdigest()
