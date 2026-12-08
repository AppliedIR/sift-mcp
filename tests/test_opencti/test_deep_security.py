"""Deep security tests for sophisticated attack scenarios.

These tests simulate advanced attacker techniques including:
- Timing attacks
- Memory exhaustion attempts
- Unicode normalization attacks
- Protocol-level injection
- State manipulation
- Race condition simulation
"""

from __future__ import annotations

import inspect
import time

import pytest
from opencti_mcp import validation
from opencti_mcp.client import CircuitBreaker, CircuitState, RateLimiter
from opencti_mcp.config import Config, SecretStr
from opencti_mcp.errors import ValidationError
from opencti_mcp.validation import (
    MAX_IOC_LENGTH,
    MAX_QUERY_LENGTH,
    sanitize_for_log,
    truncate_response,
    validate_date_filter,
    validate_ioc,
    validate_labels,
    validate_length,
    validate_note_types,
    validate_observable_types,
    validate_relationship_types,
    validate_uuid,
)

# =============================================================================
# Timing Attack Prevention Tests
# =============================================================================


class TestTimingAttackPrevention:
    """Ensure validation doesn't leak information via timing."""

    def test_uuid_validation_constant_time_on_length(self):
        """A UUID of the wrong length is refused before any scan of its
        characters. Counted, not timed."""
        _uuid_refused_before_any_scan(validate_uuid)

    def test_a_uuid_validator_that_scans_before_the_length_check_fails_the_row(self):
        """The row above catches a validate_uuid whose character scan runs
        before its length check (the same code, the two checks swapped)."""
        _holds_as_written_fails_swapped(
            inspect.getsource(validation.validate_uuid),
            UUID_LENGTH_CHECK,
            UUID_CHARS_CHECK,
            "validate_uuid",
            _uuid_refused_before_any_scan,
        )

    def test_ioc_validation_fails_fast_on_length(self):
        """An over-length IOC is refused before any scan of it or any type
        test. Counted, not timed."""
        _ioc_refused_before_any_detection(validate_ioc, vars(validation))

    def test_an_ioc_validator_that_detects_before_the_length_check_fails_the_row(self):
        """The row above catches a validate_ioc whose length check runs after
        its type tests (the same code, the check moved to the end)."""
        source = inspect.getsource(validation.validate_ioc)
        assert IOC_LENGTH_CHECK in source and IOC_LAST in source, source
        late = source.replace(IOC_LENGTH_CHECK, "")
        late = late.replace(IOC_LAST, IOC_LENGTH_CHECK + IOC_LAST)
        _ioc_refused_before_any_detection(*_compiled(source, "validate_ioc"))
        with pytest.raises(AssertionError, match="before refused"):
            _ioc_refused_before_any_detection(*_compiled(late, "validate_ioc"))

    def test_query_length_validation_constant(self):
        """An over-length query is refused before any scan of its characters,
        so its cost doesn't grow with its length. Counted, not timed: a
        wall-clock ratio at sub-microsecond scale fails on a loaded runner."""
        _refused_before_any_scan(validate_length)

    def test_a_validator_that_scans_before_the_length_check_fails_the_row(self):
        """The row above catches a validate_length whose null-byte scan runs
        before its length check (the same code, the two checks swapped)."""
        _holds_as_written_fails_swapped(
            inspect.getsource(validation.validate_length),
            LENGTH_CHECK,
            NULL_CHECK,
            "validate_length",
            _refused_before_any_scan,
        )


class _Watched(str):
    """A query that counts each scan of its characters."""

    def __new__(cls, text: str):
        query = super().__new__(cls, text)
        query.scans = 0
        return query

    def __contains__(self, item) -> bool:
        self.scans += 1
        return super().__contains__(item)

    def __iter__(self):
        self.scans += 1
        return super().__iter__()


def _refused_before_any_scan(validate) -> None:
    """Over-length: refused with 0 scans. Valid: accepted with 1 (the
    null-byte check)."""
    for extra in (1, 10_000):
        query = _Watched("a" * (MAX_QUERY_LENGTH + extra))
        with pytest.raises(ValidationError, match="exceeds maximum length"):
            validate(query, MAX_QUERY_LENGTH, "query")
        assert query.scans == 0, f"scanned before refused: {query.scans} scan(s)"
    query = _Watched("a" * 100)
    validate(query, MAX_QUERY_LENGTH, "query")
    assert query.scans == 1, f"a valid query: {query.scans} scan(s)"


# validate_length's two checks, as written in validation.py
LENGTH_CHECK = """\
        if len(value) > max_length:
            raise ValidationError(
                f"{field} exceeds maximum length of {max_length} characters"
            )
"""
NULL_CHECK = """\
        # Check for null bytes
        if "\\x00" in value:
            raise ValidationError(f"{field} contains invalid null byte")
"""


UUID = "12345678-1234-1234-1234-123456789abc"
# validate_uuid's two checks, as written in validation.py
UUID_LENGTH_CHECK = """\
    # Length check first (UUIDs are exactly 36 chars with hyphens)
    if len(value) != 36:
        raise ValidationError(f"{field} must be a valid UUID (36 characters)")
"""
UUID_CHARS_CHECK = """\
    # Character check (only hex digits and hyphens)
    if not all(c in _UUID_CHARS for c in value):
        raise ValidationError(f"{field} contains invalid characters")
"""
# validate_ioc's length check, and the line before its last return
IOC_LENGTH_CHECK = """\
    # 1. Length check FIRST (security)
    validate_length(ioc, MAX_IOC_LENGTH, "IOC")
"""
IOC_LAST = """\
    # Allow unknown types - let OpenCTI handle them
"""


def _uuid_refused_before_any_scan(validate) -> None:
    """Wrong length: refused with 0 scans. Valid: accepted with 1."""
    for text in ("abc", "a" * 1000):
        value = _Watched(text)
        with pytest.raises(ValidationError, match="36 characters"):
            validate(value, "id")
        assert value.scans == 0, f"scanned before refused: {value.scans} scan(s)"
    value = _Watched(UUID)
    assert validate(value, "id") == UUID
    assert value.scans == 1, f"a valid UUID: {value.scans} scan(s)"


def _ioc_refused_before_any_detection(validate, names: dict) -> None:
    """Over-length: refused with no scan of it and no type test (counted at
    the first, _is_ipv4, in ``names``). Valid: one type test."""
    real = names["_is_ipv4"]
    tested: list[str] = []
    names["_is_ipv4"] = lambda value: tested.append(value) or real(value)
    try:
        huge = _Watched("a" * (MAX_IOC_LENGTH + 10_000))
        with pytest.raises(ValidationError, match="exceeds maximum length"):
            validate(huge)
        worked = (huge.scans, len(tested))
        assert worked == (0, 0), f"worked on before refused: (scans, tests) {worked}"
        assert validate("8.8.8.8") == (True, "ipv4")
        assert len(tested) == 1, f"a valid IOC: {len(tested)} type test(s)"
    finally:
        names["_is_ipv4"] = real


def _holds_as_written_fails_swapped(source, first, second, name, check) -> None:
    """``check`` holds for ``name`` built from ``source``, and fails for it
    built with the blocks ``first`` and ``second`` swapped."""
    assert first in source and second in source, source
    swapped = source.replace(first, "\0").replace(second, first).replace("\0", second)
    check(_compiled(source, name)[0])
    with pytest.raises(AssertionError, match="before refused"):
        check(_compiled(swapped, name)[0])


def _compiled(source: str, name: str):
    """``name`` built from ``source`` in a copy of validation's names: the
    function, and the names it reads as its globals."""
    names = dict(vars(validation))
    exec(compile(source, f"<{name}>", "exec"), names)
    return names[name], names


# =============================================================================
# Memory Exhaustion Prevention Tests
# =============================================================================


class TestMemoryExhaustionPrevention:
    """Ensure inputs can't cause memory exhaustion."""

    def test_nested_dict_truncation(self):
        """Deeply nested dicts are handled safely."""
        # Create a deeply nested structure
        data = {"level": 0}
        current = data
        for i in range(100):
            current["nested"] = {"level": i + 1}
            current = current["nested"]

        # Should not crash
        result = truncate_response(data)
        assert isinstance(result, dict)

    def test_wide_dict_truncation(self):
        """Wide dicts are handled safely."""
        # Create a very wide structure
        data = {f"key_{i}": f"value_{i}" * 100 for i in range(1000)}

        # Should not crash
        result = truncate_response(data)
        assert isinstance(result, dict)

    def test_long_list_truncation(self):
        """Long lists are truncated."""
        data = {"items": list(range(10000))}

        result = truncate_response(data)
        # Should be truncated to MAX_LIMIT (100)
        assert len(result["items"]) <= 100

    def test_large_string_truncation(self):
        """Large strings are truncated."""
        data = {"description": "x" * 100000}

        result = truncate_response(data)
        assert len(result["description"]) <= 503  # 500 + "..."


# =============================================================================
# Unicode Normalization Attack Tests
# =============================================================================


class TestUnicodeNormalizationAttacks:
    """Test handling of Unicode normalization attacks."""

    def test_combining_characters_in_domain(self):
        """Combining characters don't bypass validation."""
        # 'e' + combining acute = different from 'é'
        combining = "example\u0301.com"  # e + combining acute
        result = validate_ioc(combining)
        # Should either reject or classify as unknown, not as valid domain
        assert result[1] in ("unknown", "domain")  # Domain if ASCII

    def test_fullwidth_characters_rejected(self):
        """Fullwidth ASCII variants are rejected."""
        # Fullwidth 'a' (U+FF41)
        fullwidth = "\uff41nalysis"
        with pytest.raises(ValidationError, match="invalid characters"):
            validate_note_types([fullwidth])

    def test_mathematical_alphanumeric_rejected(self):
        """Mathematical alphanumeric symbols are rejected."""
        # Mathematical bold 'a' (U+1D41A)
        math_bold = "\U0001d41analysis"
        with pytest.raises(ValidationError):
            validate_note_types([math_bold])

    def test_superscript_numbers_rejected(self):
        """Superscript numbers are rejected."""
        # Superscript 1 (U+00B9)
        superscript = "type\u00b9"
        with pytest.raises(ValidationError, match="invalid characters"):
            validate_relationship_types([superscript])

    def test_subscript_numbers_rejected(self):
        """Subscript numbers are rejected."""
        # Subscript 2 (U+2082)
        subscript = "type\u2082"
        with pytest.raises(ValidationError, match="invalid characters"):
            validate_relationship_types([subscript])


# =============================================================================
# Protocol Injection Tests
# =============================================================================


class TestProtocolInjection:
    """Test for protocol-level injection attempts."""

    def test_graphql_injection_in_query(self):
        """GraphQL injection attempts are safely handled."""
        # Can't truly inject because pycti uses parameterized queries
        # But validate that special GraphQL chars don't crash us
        queries = [
            'test") { indicator { id } }',
            'test", first: 9999999) { id }',
            'test\\") { __schema { types { name } } }',
        ]
        for q in queries:
            # Should pass validation (pycti handles escaping)
            validate_length(q, MAX_QUERY_LENGTH, "query")

    def test_json_injection_in_labels(self):
        """JSON injection attempts are rejected."""
        malicious = '{"key": "value"}'
        with pytest.raises(ValidationError):
            validate_labels([malicious])

    def test_http_header_injection(self):
        """HTTP header injection in IOCs is handled."""
        injection = "test\r\nX-Injected: header"
        # Should not crash, null/control chars should be caught
        result = validate_ioc(injection)
        # Either rejected or classified as unknown
        assert result[0] is True  # Format-wise it's "valid" but unknown

    def test_log_injection_sanitized(self):
        """Log injection attempts are sanitized."""
        injection = "user\nERROR: Fake error\nDanger"
        sanitized = sanitize_for_log(injection)
        # Newlines should be escaped
        assert "\n" not in sanitized
        assert "\\n" in sanitized or "Fake error" not in sanitized


# =============================================================================
# State Manipulation Tests
# =============================================================================


class TestStateManipulation:
    """Test resistance to state manipulation attacks."""

    def test_rate_limiter_window_manipulation(self):
        """Rate limiter handles time jumps gracefully."""
        limiter = RateLimiter(max_calls=2, window_seconds=60)

        # Record some calls
        limiter.check_and_record()
        limiter.check_and_record()

        # Should be rate limited
        assert not limiter.check()

        # Wait time should be positive
        wait = limiter.wait_time()
        assert wait > 0
        assert wait <= 60  # Not longer than window

    def test_circuit_breaker_state_transitions(self):
        """Circuit breaker state transitions are correct."""
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=1)

        # Start closed
        assert cb.state == CircuitState.CLOSED
        assert cb.allow_request()

        # Record failures to trip
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED  # Not yet
        cb.record_failure()
        assert cb.state == CircuitState.OPEN  # Tripped
        assert not cb.allow_request()

        # Wait for recovery
        time.sleep(1.1)
        assert cb.state == CircuitState.HALF_OPEN
        assert cb.allow_request()

        # Success closes
        cb.record_success()
        assert cb.state == CircuitState.CLOSED

    def test_circuit_breaker_reset(self):
        """Circuit breaker reset works correctly."""
        cb = CircuitBreaker(failure_threshold=1, recovery_timeout=1000)

        cb.record_failure()
        assert cb.state == CircuitState.OPEN

        cb.reset()
        assert cb.state == CircuitState.CLOSED
        assert cb.allow_request()


# =============================================================================
# Boundary Condition Stress Tests
# =============================================================================


class TestBoundaryStress:
    """Stress test boundary conditions."""

    def test_max_length_boundary(self):
        """Exact max length is accepted."""
        exact = "a" * MAX_QUERY_LENGTH
        validate_length(exact, MAX_QUERY_LENGTH, "query")  # Should not raise

    def test_max_length_plus_one_rejected(self):
        """One over max length is rejected."""
        over = "a" * (MAX_QUERY_LENGTH + 1)
        with pytest.raises(ValidationError):
            validate_length(over, MAX_QUERY_LENGTH, "query")

    def test_uuid_all_zeros(self):
        """All-zero UUID is valid."""
        result = validate_uuid("00000000-0000-0000-0000-000000000000", "id")
        assert result == "00000000-0000-0000-0000-000000000000"

    def test_uuid_all_fs(self):
        """All-F UUID is valid."""
        result = validate_uuid("ffffffff-ffff-ffff-ffff-ffffffffffff", "id")
        assert result == "ffffffff-ffff-ffff-ffff-ffffffffffff"

    def test_date_boundary_year_1970(self):
        """Year 1970 (min) is accepted."""
        result = validate_date_filter("1970-01-01", "date")
        assert result == "1970-01-01"

    def test_date_boundary_year_2100(self):
        """Year 2100 (max) is accepted."""
        result = validate_date_filter("2100-12-31", "date")
        assert result == "2100-12-31"

    def test_empty_vs_whitespace_vs_none(self):
        """Distinguish between empty, whitespace, and None."""
        # None
        assert validate_date_filter(None, "date") is None
        assert validate_observable_types(None) is None
        assert validate_note_types(None) is None

        # Empty string
        assert validate_date_filter("", "date") is None

        # Whitespace only
        assert validate_date_filter("   ", "date") is None

        # Empty list
        assert validate_observable_types([]) is None
        assert validate_note_types([]) is None


# =============================================================================
# Concurrent Access Safety Tests
# =============================================================================


class TestConcurrentSafety:
    """Test thread safety of shared components."""

    def test_rate_limiter_concurrent_simulation(self):
        """Rate limiter handles simulated concurrent access."""
        limiter = RateLimiter(max_calls=10, window_seconds=1)

        # Simulate concurrent calls
        results = []
        for _ in range(20):
            results.append(limiter.check_and_record())

        # Should have allowed exactly 10
        assert sum(results) == 10
        assert results.count(True) == 10
        assert results.count(False) == 10

    def test_circuit_breaker_concurrent_simulation(self):
        """Circuit breaker handles simulated concurrent operations."""
        cb = CircuitBreaker(failure_threshold=5, recovery_timeout=60)

        # Record mixed success/failure
        for i in range(10):
            if i % 2 == 0:
                cb.record_success()
            else:
                cb.record_failure()

        # Should still be closed (failures didn't hit threshold)
        assert cb.state == CircuitState.CLOSED


# =============================================================================
# Error Message Information Leakage Tests
# =============================================================================


class TestErrorLeakage:
    """Ensure error messages don't leak sensitive information."""

    def test_uuid_error_no_value_leak(self):
        """UUID error doesn't include the full invalid value."""
        secret = "secret-password-in-uuid-field"
        try:
            validate_uuid(secret, "id")
        except ValidationError as e:
            assert "secret-password" not in str(e)

    def test_label_error_no_full_value(self):
        """Label error doesn't include entire malicious value."""
        long_secret = "secret" * 50
        try:
            validate_labels([long_secret])
        except ValidationError as e:
            assert long_secret not in str(e)

    def test_date_error_generic_message(self):
        """Date error gives generic format message."""
        try:
            validate_date_filter("not-a-date", "date")
        except ValidationError as e:
            assert "ISO8601" in str(e)
            assert "not-a-date" not in str(e)


# =============================================================================
# Config Security Tests
# =============================================================================


class TestConfigSecurity:
    """Test configuration security."""

    def test_config_token_not_in_repr(self):
        """Token doesn't appear in config repr."""
        config = Config(
            opencti_url="http://localhost:8080",
            opencti_token=SecretStr("super-secret-token"),
        )
        assert "super-secret-token" not in repr(config)
        assert "super-secret-token" not in str(config)
        assert "***" in repr(config)

    def test_secret_str_equality(self):
        """SecretStr equality works without exposing value."""
        s1 = SecretStr("secret")
        s2 = SecretStr("secret")
        s3 = SecretStr("different")

        assert s1 == s2
        assert s1 != s3

    def test_secret_str_bool(self):
        """SecretStr bool works correctly."""
        assert bool(SecretStr("value")) is True
        assert bool(SecretStr("")) is False

    def test_secret_str_len(self):
        """SecretStr length works correctly."""
        assert len(SecretStr("test")) == 4
        assert len(SecretStr("")) == 0


# =============================================================================
# Fuzzing-Style Random Input Tests
# =============================================================================


class TestFuzzingStyle:
    """Fuzzing-style tests with various input patterns."""

    @pytest.mark.parametrize(
        "input_str",
        [
            "",  # Empty
            " ",  # Single space
            "   ",  # Multiple spaces
            "\t",  # Tab
            "\n",  # Newline
            "\r\n",  # Windows newline
            "\x00",  # Null byte
            "\xff",  # High byte
            "a" * 10000,  # Very long
            "🔥" * 100,  # Emoji
            "α" * 100,  # Greek
            "中文" * 100,  # Chinese
            "مرحبا" * 100,  # Arabic (RTL)
            "\u202e" * 10,  # RTL override
            "\u200b" * 10,  # Zero-width space
            "${test}",  # Shell variable
            "$(whoami)",  # Command substitution
            "`id`",  # Backtick execution
            "{{7*7}}",  # Template injection
            "'; DROP TABLE--",  # SQL injection
            "<script>",  # XSS
            "\\x00\\x00",  # Escaped nulls
        ],
    )
    def test_various_inputs_dont_crash(self, input_str: str):
        """Various inputs don't crash validation."""
        # Should not raise unhandled exceptions
        try:
            validate_length(input_str, MAX_QUERY_LENGTH, "test")
        except ValidationError:
            pass  # Expected for some inputs

        try:
            validate_ioc(input_str)
        except ValidationError:
            pass

        try:
            validate_date_filter(input_str, "date")
        except ValidationError:
            pass

    @pytest.mark.parametrize("length", [0, 1, 35, 36, 37, 100, 1000])
    def test_uuid_various_lengths(self, length: int):
        """UUID validation handles various lengths."""
        input_str = "a" * length
        try:
            validate_uuid(input_str, "id")
        except ValidationError:
            pass  # Expected for most lengths
