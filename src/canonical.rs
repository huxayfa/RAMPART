//! Deterministic, self-describing canonical encoding.
//!
//! RAMPART signs and hashes structured data, so the byte representation must be
//! unambiguous. Rather than depend on JSON key ordering or a general-purpose
//! canonicalization scheme, each signed structure implements [`Canonical`]
//! explicitly:
//!
//! * integers are fixed-width big-endian;
//! * byte strings and text are length-prefixed with a `u64`;
//! * sequences are length-prefixed;
//! * optional values carry an explicit `0`/`1` presence tag;
//! * every top-level message is prefixed with a length-prefixed domain label.
//!
//! The encoding is injective by construction for the types that use it. It is
//! not a general serialization format and no decoder is provided: signed
//! structures travel as JSON, and the canonical form is recomputed from the
//! parsed, validated fields before verification.

/// A value with a deterministic byte encoding suitable for signing/hashing.
pub trait Canonical {
    fn encode(&self, out: &mut Vec<u8>);
}

pub fn push_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub fn push_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}

pub fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
    push_u64(out, value.len() as u64);
    out.extend_from_slice(value);
}

pub fn push_str(out: &mut Vec<u8>, value: &str) {
    push_bytes(out, value.as_bytes());
}

pub fn push_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => push_u8(out, 0),
        Some(v) => {
            push_u8(out, 1);
            push_u64(out, v);
        }
    }
}

pub fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => push_u8(out, 0),
        Some(v) => {
            push_u8(out, 1);
            push_str(out, v);
        }
    }
}

pub fn push_seq<T: Canonical>(out: &mut Vec<u8>, values: &[T]) {
    push_u64(out, values.len() as u64);
    for value in values {
        value.encode(out);
    }
}

/// Encode `value` with a domain label, producing the exact bytes to sign/hash.
pub fn domain_separated<T: Canonical>(domain: &str, value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    push_str(&mut out, domain);
    value.encode(&mut out);
    out
}

/// Domain-separate an already-built canonical payload. The payload is length
/// prefixed, so concatenation with the domain label is unambiguous.
pub fn domain_separated_raw(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_str(&mut out, domain);
    push_bytes(&mut out, payload);
    out
}

impl Canonical for str {
    fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, self);
    }
}

impl Canonical for String {
    fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, self);
    }
}

impl Canonical for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        push_u64(out, *self);
    }
}

impl<T: Canonical> Canonical for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => push_u8(out, 0),
            Some(value) => {
                push_u8(out, 1);
                value.encode(out);
            }
        }
    }
}

impl<T: Canonical> Canonical for Vec<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        push_seq(out, self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixing_prevents_concatenation_ambiguity() {
        // "ab" + "c" and "a" + "bc" must not encode identically.
        let mut left = Vec::new();
        push_str(&mut left, "ab");
        push_str(&mut left, "c");

        let mut right = Vec::new();
        push_str(&mut right, "a");
        push_str(&mut right, "bc");

        assert_ne!(left, right);
    }

    #[test]
    fn optional_presence_is_encoded() {
        let mut none = Vec::new();
        push_opt_u64(&mut none, None);
        let mut some_zero = Vec::new();
        push_opt_u64(&mut some_zero, Some(0));
        assert_ne!(none, some_zero);
    }

    #[test]
    fn domain_separation_changes_bytes() {
        let value = "same-value".to_string();
        let a = domain_separated("RAMPART/a", &value);
        let b = domain_separated("RAMPART/b", &value);
        assert_ne!(a, b);
    }
}
