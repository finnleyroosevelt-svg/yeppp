#!/usr/bin/env bash
# Central assertion helpers for the Fedora VM test harness.
# A failed assertion prints ASSERTION FAILED and exits non-zero.
# No continue-on-error or hidden fallback is allowed here.

assert_eq() {
    local actual="$1" expected="$2" label="$3"
    if [[ "$actual" != "$expected" ]]; then
        echo "ASSERTION FAILED: ${label}: expected '${expected}', got '${actual}'" >&2
        exit 1
    fi
    echo "ASSERT PASS: ${label} == ${actual}"
}

assert_ge() {
    local actual="$1" minimum="$2" label="$3"
    if ! [[ "$actual" =~ ^[0-9]+$ ]] || (( actual < minimum )); then
        echo "ASSERTION FAILED: ${label}: expected >= ${minimum}, got '${actual}'" >&2
        exit 1
    fi
    echo "ASSERT PASS: ${label}: ${actual} >= ${minimum}"
}

assert_ne() {
    local actual="$1" unexpected="$2" label="$3"
    if [[ "$actual" == "$unexpected" ]]; then
        echo "ASSERTION FAILED: ${label}: value must not be '${unexpected}'" >&2
        exit 1
    fi
    echo "ASSERT PASS: ${label} != ${unexpected}"
}

assert_contains() {
    local file="$1" pattern="$2" label="$3"
    if [[ ! -f "$file" ]] || ! grep -a -q -- "$pattern" "$file"; then
        echo "ASSERTION FAILED: ${label}: pattern not found in ${file}: ${pattern}" >&2
        exit 1
    fi
    echo "ASSERT PASS: ${label}: found '${pattern}' in ${file}"
}
