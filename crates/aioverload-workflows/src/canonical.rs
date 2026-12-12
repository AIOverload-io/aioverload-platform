//! Canonical JSON hashing and logical JSON equality for execution start
//! idempotence (ADR-0016, ADR-0018).
//!
//! `executions.input_hash` commits to the caller's input. Postgres `jsonb`
//! orders object keys by `(byte_length, bytes)` and normalizes numeric
//! notation, while `serde_json` (with `preserve_order` enabled by `dbos`)
//! keeps insertion order. Hashing the canonical form makes inline starts and
//! `jsonb` round-trip re-drives agree; when an existing row carries a legacy
//! noncanonical hash, [`logical_json_eq`] compares the requested input
//! against the authoritative pinned input recorded in DBOS without `f64`
//! rounding collisions on `i64`/`u64` integers.

use serde_json::{Number, Value};

/// The canonical `jsonb`-ordered hash of one JSON input.
///
/// # Errors
///
/// Returns an error if a string or non-finite float cannot be serialized
/// (never for a parsed JSON value).
pub fn canonical_input_hash(input: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(input, &mut out)?;
    Ok(aioverload_events::command::payload_hash(out.as_bytes()))
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&canonical_number(number)?),
        Value::String(text) => {
            out.push_str(&serde_json::to_string(text).map_err(|e| e.to_string())?);
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // Postgres jsonb orders object keys by (byte length, bytewise).
            entries.sort_by(|(a, _), (b, _)| {
                a.len()
                    .cmp(&b.len())
                    .then_with(|| a.as_bytes().cmp(b.as_bytes()))
            });
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).map_err(|e| e.to_string())?);
                out.push(':');
                write_canonical(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Formats a number the way `jsonb::text` renders the `serde_json` value
/// sent to Postgres: integers keep exact digits (`-0` → `0`); floats keep
/// their fractional scale, normalize `-0.0` → `0.0` and expand exponents to
/// plain decimal digits.
fn canonical_number(number: &Number) -> Result<String, String> {
    if number.is_i64() {
        return number
            .as_i64()
            .map(|n| n.to_string())
            .ok_or_else(|| "an i64 JSON number lost its value".to_string());
    }
    if number.is_u64() {
        return number
            .as_u64()
            .map(|n| n.to_string())
            .ok_or_else(|| "a u64 JSON number lost its value".to_string());
    }
    let float = number
        .as_f64()
        .ok_or_else(|| "an unsupported JSON number cannot be canonicalized".to_string())?;
    if !float.is_finite() {
        return Err("a non-finite JSON number cannot be canonicalized".to_string());
    }
    if float == 0.0 {
        return Ok("0.0".to_string());
    }
    let rendered = serde_json::to_string(&float).map_err(|e| e.to_string())?;
    Ok(expand_exponent(&rendered))
}

fn expand_exponent(rendered: &str) -> String {
    let Some((mantissa, exponent)) = rendered.split_once(['e', 'E']) else {
        return rendered.to_string();
    };
    let Ok(exponent) = exponent.parse::<i32>() else {
        return rendered.to_string();
    };
    let (sign, unsigned) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa),
    };
    let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let digits = format!("{int_part}{frac_part}");
    let point = int_part.len() as i32 + exponent;
    if point <= 0 {
        format!("{sign}0.{}{digits}", "0".repeat((-point) as usize))
    } else if point as usize >= digits.len() {
        format!(
            "{sign}{digits}{}",
            "0".repeat(point as usize - digits.len())
        )
    } else {
        let point = point as usize;
        format!("{sign}{}.{}", &digits[..point], &digits[point..])
    }
}

/// Logical JSON equality: object key order is ignored at every depth, array
/// order is preserved, and numbers compare by exact mathematical value
/// (`100` == `1e2` == `100.0`, `-0` == `-0.0`, exact `i64`/`u64` with no
/// `> 2^53` rounding collision).
#[must_use]
pub fn logical_json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| logical_json_eq(a, b))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, va)| y.get(key).is_some_and(|vb| logical_json_eq(va, vb)))
        }
        (Value::Number(x), Value::Number(y)) => numbers_equal(x, y),
        _ => false,
    }
}

fn numbers_equal(a: &Number, b: &Number) -> bool {
    match (exact_integer(a), exact_integer(b)) {
        (Some(x), Some(y)) => x == y,
        (Some(x), None) => b.as_f64().is_some_and(|y| float_equals_integer(y, x)),
        (None, Some(y)) => a.as_f64().is_some_and(|x| float_equals_integer(x, y)),
        (None, None) => match (a.as_f64(), b.as_f64()) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        },
    }
}

fn exact_integer(number: &Number) -> Option<i128> {
    if number.is_i64() {
        number.as_i64().map(i128::from)
    } else if number.is_u64() {
        number.as_u64().map(i128::from)
    } else {
        None
    }
}

fn float_equals_integer(float: f64, integer: i128) -> bool {
    const TWO_POW_127: f64 = 170141183460469231731687303715884105728.0;
    if !float.is_finite() || float.fract() != 0.0 || !(-TWO_POW_127..TWO_POW_127).contains(&float) {
        return false;
    }
    (float as i128) == integer
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_keys_match_postgres_jsonb_length_then_bytewise_order() {
        let value = json!({"b": 1, "aa": 2, "a": 3, "á": 4, "z": 5, "é": 6});
        let mut rendered = String::new();
        write_canonical(&value, &mut rendered).expect("canonical");
        assert_eq!(
            rendered, r#"{"a":3,"b":1,"z":5,"aa":2,"á":4,"é":6}"#,
            "the exact key order Postgres 16 jsonb::text produced"
        );
        let reordered: Value =
            serde_json::from_str(r#"{"é":6,"z":5,"a":3,"á":4,"b":1,"aa":2}"#).expect("json");
        assert_eq!(
            canonical_input_hash(&value).expect("hash"),
            canonical_input_hash(&reordered).expect("hash")
        );
    }

    #[test]
    fn canonical_numbers_match_jsonb_notation_without_losing_integer_precision() {
        let value: Value = serde_json::from_str(
            r#"{"exp":1e2,"neg_exp":1e-2,"neg_zero":-0.0,"big":1e100,"small":1e-7,"int":9007199254740993,"neg_zero_int":-0}"#,
        )
        .expect("json");
        let mut rendered = String::new();
        write_canonical(&value, &mut rendered).expect("canonical");
        assert!(rendered.contains(r#""exp":100.0"#), "{rendered}");
        assert!(rendered.contains(r#""neg_exp":0.01"#), "{rendered}");
        assert!(rendered.contains(r#""neg_zero":0.0"#), "{rendered}");
        assert!(
            rendered.contains(&format!(r#""big":1{}"#, "0".repeat(100))),
            "{rendered}"
        );
        assert!(rendered.contains(r#""small":0.0000001"#), "{rendered}");
        assert!(rendered.contains(r#""int":9007199254740993"#), "{rendered}");
        assert!(rendered.contains(r#""neg_zero_int":0"#), "{rendered}");
    }

    #[test]
    fn logical_equality_handles_numeric_boundaries_without_rounding_collisions() {
        assert!(logical_json_eq(&json!(100), &json!(1e2)));
        assert!(logical_json_eq(&json!(100), &json!(100.0)));
        assert!(logical_json_eq(&json!(0), &json!(-0.0)));
        assert!(logical_json_eq(
            &json!({"a": [1, {"x": 2, "y": 3}], "b": 4}),
            &json!({"b": 4, "a": [1.0, {"y": 3, "x": 2}]})
        ));
        assert!(logical_json_eq(
            &json!(9_007_199_254_740_992_u64),
            &json!(9_007_199_254_740_992.0)
        ));
        assert!(
            !logical_json_eq(
                &json!(9_007_199_254_740_993_u64),
                &json!(9_007_199_254_740_992.0)
            ),
            "2^53 + 1 must never collide with 2^53"
        );
        assert!(!logical_json_eq(
            &json!(9_007_199_254_740_993_u64),
            &json!(9_007_199_254_740_992_u64)
        ));
        assert!(logical_json_eq(
            &json!(u64::MAX),
            &json!(18_446_744_073_709_551_615_u64)
        ));
        assert!(
            !logical_json_eq(&json!(u64::MAX), &json!(18_446_744_073_709_551_616.0)),
            "u64::MAX must never collide with 2^64"
        );
        assert!(!logical_json_eq(&json!(i64::MIN), &json!(i64::MAX)));
        assert!(!logical_json_eq(&json!(1), &json!(1.5)));
        assert!(!logical_json_eq(&json!([1, 2]), &json!([2, 1])));
        assert!(!logical_json_eq(&json!({"a": 1}), &json!({"a": 1, "b": 2})));
    }
}
