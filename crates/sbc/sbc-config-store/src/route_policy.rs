//! Typed parsing of the routing-policy documents: route patterns, calling
//! search spaces (CSS), partitions and route lists.
//!
//! One implementation for every path a document can take: the REST API
//! servers check a request with it, and the daemon installs exactly the
//! value it returns. What was accepted is therefore what is enforced.
//!
//! ## NIST 800-53 Rev5: SI-10 (Information Input Validation), CM-6, AC-3

use serde_json::Value;
use uc_routing::{
    CallingSearchSpace, DialPattern, NumberTransform, Partition, RouteList, RouteListMember,
    RoutePattern,
};

/// Longest `pattern` and `transform_value`, in characters. A dialled number
/// has at most 32 digits.
pub const MAX_PATTERN_LEN: usize = 64;
/// Longest id, in bytes: of a document, or of one it refers to.
pub const MAX_ID_LEN: usize = 128;
/// Most partitions of one CSS. Each call that uses it walks them all.
pub const MAX_CSS_PARTITIONS: usize = 256;
/// Most members of one route list.
pub const MAX_ROUTE_LIST_MEMBERS: usize = 256;
/// Characters of a received value that an error message repeats.
const MAX_ECHO_CHARS: usize = 32;

/// Why a routing-policy document is refused. Names the field and the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePolicyError {
    field: &'static str,
    reason: String,
}

impl RoutePolicyError {
    fn new(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }

    /// The field that failed.
    #[must_use]
    pub const fn field(&self) -> &'static str {
        self.field
    }
}

impl std::fmt::Display for RoutePolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.field, self.reason)
    }
}

impl std::error::Error for RoutePolicyError {}

type Parsed<T> = Result<T, RoutePolicyError>;

/// The four kinds of routing-policy document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePolicyKind {
    /// A partition.
    Partition,
    /// A calling search space.
    CallingSearchSpace,
    /// A route pattern.
    RoutePattern,
    /// A route list.
    RouteList,
}

/// Checks a document of `kind` without building anything from it: for
/// callers that store it and do not route.
///
/// # Errors
/// [`RoutePolicyError`] with the field and the rule it breaks.
pub fn validate(kind: RoutePolicyKind, body: &Value) -> Parsed<()> {
    match kind {
        RoutePolicyKind::Partition => parse_partition(body).map(drop),
        RoutePolicyKind::CallingSearchSpace => parse_css(body).map(drop),
        RoutePolicyKind::RoutePattern => parse_route_pattern(body).map(drop),
        RoutePolicyKind::RouteList => parse_route_list(body).map(drop),
    }
}

/// The start of a received value, quoted, for an error message.
fn echo(value: &str) -> String {
    let start: String = value.chars().take(MAX_ECHO_CHARS).collect();
    let cut = if start.len() < value.len() { "..." } else { "" };
    format!("{start:?}{cut}")
}

/// An id of at most [`MAX_ID_LEN`] bytes that must be present.
fn required_id<'a>(body: &'a Value, field: &'static str) -> Parsed<&'a str> {
    optional_id(body, field)?.ok_or_else(|| RoutePolicyError::new(field, "is required"))
}

/// An optional id of at most [`MAX_ID_LEN`] bytes.
fn optional_id<'a>(body: &'a Value, field: &'static str) -> Parsed<Option<&'a str>> {
    let id = optional(body, field)?;
    if id.is_some_and(|id| id.len() > MAX_ID_LEN) {
        return Err(too_long(field));
    }
    Ok(id)
}

fn too_long(field: &'static str) -> RoutePolicyError {
    RoutePolicyError::new(field, format!("must be at most {MAX_ID_LEN} bytes per id"))
}

/// A non-empty string field that must be present.
fn required<'a>(body: &'a Value, field: &'static str) -> Parsed<&'a str> {
    optional(body, field)?.ok_or_else(|| RoutePolicyError::new(field, "is required"))
}

/// An optional string field; absent, `null` and `""` are `None`.
fn optional<'a>(body: &'a Value, field: &'static str) -> Parsed<Option<&'a str>> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str()).filter(|s| !s.is_empty())),
        Some(_) => Err(RoutePolicyError::new(field, "must be a string")),
    }
}

/// An optional array field of at most `max` items; `None` when absent or
/// `null`.
fn array<'a>(body: &'a Value, field: &'static str, max: usize) -> Parsed<Option<&'a [Value]>> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) if items.len() <= max => Ok(Some(items)),
        Some(Value::Array(_)) => Err(RoutePolicyError::new(
            field,
            format!("must have at most {max} items"),
        )),
        Some(_) => Err(RoutePolicyError::new(field, "must be an array")),
    }
}

/// An optional `priority`; it must fit `u32` and is never truncated.
fn priority(body: &Value) -> Parsed<Option<u32>> {
    match body.get("priority") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .map(Some)
            .ok_or_else(|| RoutePolicyError::new("priority", "must be a whole number >= 0")),
    }
}

/// Display text; it has no effect on routing, so a wrong type is ignored.
fn description(body: &Value) -> Option<&str> {
    body.get("description")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
}

/// Display name, by default the id.
fn name_or<'a>(body: &'a Value, id: &'a str) -> &'a str {
    body.get("name").and_then(Value::as_str).unwrap_or(id)
}

/// Parses a partition.
///
/// # Errors
/// `id` missing, empty, longer than [`MAX_ID_LEN`] or not a string.
pub fn parse_partition(body: &Value) -> Parsed<Partition> {
    let id = required_id(body, "id")?;
    let partition = Partition::new(id, name_or(body, id));
    Ok(match description(body) {
        Some(d) => partition.with_description(d),
        None => partition,
    })
}

/// Parses a calling search space. The order of `partitions` is kept: it is
/// the search order.
///
/// # Errors
/// `id` as for [`parse_partition`]; `partitions` absent, `null`, longer than
/// [`MAX_CSS_PARTITIONS`] or not an array of partition ids. A CSS without a
/// partition has no blocks, so that has to be said with an explicit `[]`.
///
/// ## NIST 800-53 Rev5: AC-3, CM-6
pub fn parse_css(body: &Value) -> Parsed<CallingSearchSpace> {
    let id = required_id(body, "id")?;
    let mut css = CallingSearchSpace::new(id, name_or(body, id));
    let partitions = array(body, "partitions", MAX_CSS_PARTITIONS)?.ok_or_else(|| {
        RoutePolicyError::new(
            "partitions",
            "is required; use [] for none (no blocks apply)",
        )
    })?;
    for item in partitions {
        match item.as_str() {
            Some(partition) if partition.len() > MAX_ID_LEN => {
                return Err(too_long("partitions"));
            }
            Some(partition) if !partition.is_empty() => css.add_partition(partition),
            _ => {
                return Err(RoutePolicyError::new(
                    "partitions",
                    "must contain partition ids (non-empty strings)",
                ));
            }
        }
    }
    Ok(css)
}

/// Parses a route list. A member without `priority` gets its position.
///
/// # Errors
/// `id` as for [`parse_partition`]; `members` longer than
/// [`MAX_ROUTE_LIST_MEMBERS`] or not an array of objects with a non-empty
/// `route_group_id` and an optional `priority`.
pub fn parse_route_list(body: &Value) -> Parsed<RouteList> {
    let id = required_id(body, "id")?;
    let mut list = RouteList::new(id, name_or(body, id));
    if let Some(d) = description(body) {
        list = list.with_description(d);
    }
    let members = array(body, "members", MAX_ROUTE_LIST_MEMBERS)?.unwrap_or_default();
    for (idx, member) in members.iter().enumerate() {
        let group = required_id(member, "route_group_id")?;
        let position = u32::try_from(idx).unwrap_or(u32::MAX).saturating_add(1);
        let priority = priority(member)?.unwrap_or(position);
        list.add_member(RouteListMember::new(group, priority));
    }
    Ok(list)
}

/// Parses a route pattern.
///
/// # Errors
/// - `id` or `partition_id` missing, empty, longer than [`MAX_ID_LEN`] or
///   not a string
/// - `blocked` not absent, `null` or a boolean
/// - an unknown `pattern_type`, or a `pattern` that does not fit it
/// - `priority` not a `u32`; `route_list_id` or `route_group_id` not an id
/// - a transform the daemon could not apply
pub fn parse_route_pattern(body: &Value) -> Parsed<RoutePattern> {
    let id = required_id(body, "id")?;
    let partition = required_id(body, "partition_id")?;
    let blocked = match body.get("blocked") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RoutePolicyError::new("blocked", "must be true or false")),
    };
    let mut pattern = RoutePattern::new(id, parse_dial_pattern(body)?, partition)
        .with_block(blocked)
        .with_transform(parse_transform(body)?);
    if let Some(list) = optional_id(body, "route_list_id")? {
        pattern = pattern.with_route_list(list);
    }
    if let Some(group) = optional_id(body, "route_group_id")? {
        pattern = pattern.with_route_group(group);
    }
    if let Some(p) = priority(body)? {
        pattern = pattern.with_priority(p);
    }
    if let Some(d) = description(body) {
        pattern = pattern.with_description(d);
    }
    Ok(pattern)
}

/// Whether a document asks for a block, however badly it says so: any
/// `blocked` other than a clear negative (`false`, `null`, `0`, `""`,
/// `"false"`, `"no"`, `"0"`).
///
/// ## NIST 800-53 Rev5: AC-3, SI-10 (a malformed block is never "allowed")
#[must_use]
pub fn block_intent(body: &Value) -> bool {
    match body.get("blocked") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => {
            let s = s.trim();
            !["", "false", "no", "0"]
                .iter()
                .any(|negative| s.eq_ignore_ascii_case(negative))
        }
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

/// A block taken from a refused document, see [`salvage_block`].
#[derive(Debug)]
pub struct SalvagedBlock {
    /// The block to install.
    pub pattern: RoutePattern,
    /// Whether its partition is known. If not, the block applies to calls
    /// that are compared with every block, but to none that uses a CSS
    /// (an existing `routing.default_css` included): no CSS lists it.
    pub partition_known: bool,
}

/// The block to install for a document [`parse_route_pattern`] refuses.
///
/// `None` unless it was meant as a block ([`block_intent`]) and its pattern
/// is usable. Only id, partition and pattern are taken from it, and the
/// length limits of the ids do not apply. Without a usable partition the
/// block stays in that of `in_force`, the pattern that now has this id. The
/// caller still reports the document as rejected.
///
/// ## NIST 800-53 Rev5: AC-3 (Access Enforcement)
#[must_use]
pub fn salvage_block(body: &Value, in_force: Option<&RoutePattern>) -> Option<SalvagedBlock> {
    if !block_intent(body) {
        return None;
    }
    let id = required(body, "id").ok()?;
    let pattern = parse_dial_pattern(body).ok()?;
    let partition = required(body, "partition_id")
        .unwrap_or_else(|_| in_force.map_or("", RoutePattern::partition_id));
    Some(SalvagedBlock {
        pattern: RoutePattern::new(id, pattern, partition).with_block(true),
        partition_known: !partition.is_empty(),
    })
}

/// A character of a canonical dialled number after its optional `+`.
const fn is_dial_char(c: u8) -> bool {
    matches!(c, b'0'..=b'9' | b'*' | b'#' | b'A'..=b'D')
}

/// Whether `s` may become the start of a dialled number: dial characters
/// after an optional `+`. Empty and a lone `+` count.
fn is_number_start(s: &str) -> bool {
    s.strip_prefix('+').unwrap_or(s).bytes().all(is_dial_char)
}

/// `pattern_type` (absent or `null` is `prefix`) and `pattern`.
///
/// Numbers are compared in canonical form (`uc_types::DialedNumber`: digits,
/// `*`, `#`, `A`-`D`, a leading `+`), so a pattern with any other character
/// could never match and is refused instead of stored.
fn parse_dial_pattern(body: &Value) -> Parsed<DialPattern> {
    let kind = match body.get("pattern_type") {
        None | Some(Value::Null) => "prefix",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(RoutePolicyError::new("pattern_type", "must be a string")),
    };
    // NIST 800-53 Rev5: SI-10 - an unknown kind is an error, never a prefix.
    if !["exact", "prefix", "wildcard", "any"].contains(&kind) {
        return Err(RoutePolicyError::new(
            "pattern_type",
            format!(
                "{} is unknown; expected exact, prefix, wildcard or any",
                echo(kind)
            ),
        ));
    }
    if kind == "any" {
        return Ok(DialPattern::Any);
    }
    let value = required(body, "pattern")?;
    if value.chars().count() > MAX_PATTERN_LEN {
        return Err(RoutePolicyError::new(
            "pattern",
            format!("must be at most {MAX_PATTERN_LEN} characters"),
        ));
    }
    let number = value.strip_prefix('+').unwrap_or(value);
    let (number, wild) = if kind == "wildcard" {
        (number.strip_suffix('.').unwrap_or(number), true)
    } else {
        (number, false)
    };
    let fits = number
        .bytes()
        .all(|c| is_dial_char(c) || (wild && c == b'X'));
    // A lone "+" or "." is no number; "any" says "every number".
    if number.is_empty() || !fits {
        return Err(RoutePolicyError::new(
            "pattern",
            if wild {
                "must be 0-9 * # A-D and X (one digit), with an optional leading + and one trailing . (any rest)"
            } else {
                "must be 0-9 * # A-D with an optional leading +, without separators"
            },
        ));
    }
    DialPattern::from_kind(kind, value).map_err(|e| RoutePolicyError::new("pattern", e.to_string()))
}

/// Digit manipulation, spelled as in dial-plan entries: `transform_type` is
/// `none` (default), `strip_prefix` (`transform_value`: digit count),
/// `add_prefix` (digits), `replace_prefix` (`from|to`) or `replace` (the
/// whole number). Numbers and prefixes are written as in `pattern`; any
/// other character would make the number unusable on a trunk.
fn parse_transform(body: &Value) -> Parsed<NumberTransform> {
    const VALUE: &str = "transform_value";
    let kind = match body.get("transform_type") {
        None | Some(Value::Null) => return Ok(NumberTransform::None),
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(RoutePolicyError::new("transform_type", "must be a string")),
    };
    let value = match body.get(VALUE) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => return Err(RoutePolicyError::new(VALUE, "must be a string")),
    };
    if value.chars().count() > MAX_PATTERN_LEN {
        return Err(RoutePolicyError::new(VALUE, "is too long"));
    }
    let needs = |what: &str| Err(RoutePolicyError::new(VALUE, format!("must be {what}")));
    match kind {
        "none" | "" => Ok(NumberTransform::None),
        "strip_prefix" => match value.trim().parse::<usize>() {
            Ok(n) if n > 0 => Ok(NumberTransform::strip_prefix(n)),
            _ => needs("the number of digits to strip (> 0) for strip_prefix"),
        },
        "add_prefix" if !value.is_empty() && is_number_start(&value) => {
            Ok(NumberTransform::add_prefix(value))
        }
        "add_prefix" => needs("the digits to prepend (0-9 * # A-D, leading +) for add_prefix"),
        "replace_prefix" => match value.split_once('|') {
            Some((from, to))
                if !from.is_empty() && is_number_start(from) && is_number_start(to) =>
            {
                Ok(NumberTransform::replace_prefix(from, to))
            }
            _ => needs(
                "\"from|to\" (0-9 * # A-D, leading +) with a non-empty from for replace_prefix",
            ),
        },
        "replace" if is_number_start(&value) && value.bytes().any(is_dial_char) => {
            Ok(NumberTransform::Replace { number: value })
        }
        "replace" => needs("the replacement number (0-9 * # A-D, leading +) for replace"),
        other => Err(RoutePolicyError::new(
            "transform_type",
            format!(
                "{} is unknown; expected none, strip_prefix, add_prefix, replace_prefix or replace",
                echo(other)
            ),
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use serde_json::json;

    /// A valid pattern document with `extra` merged over it.
    fn doc(extra: &Value) -> Value {
        let mut body = json!({"id": "p1", "partition_id": "pt", "pattern": "9"});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    }

    fn refused(extra: &Value) -> &'static str {
        parse_route_pattern(&doc(extra)).unwrap_err().field()
    }

    #[test]
    fn a_full_pattern_is_parsed_as_written() {
        let p = parse_route_pattern(&doc(&json!({
            "pattern_type": "wildcard", "pattern": "+1900XXX.", "blocked": true,
            "priority": 7, "route_list_id": "rl", "route_group_id": "rg", "description": "d",
        })))
        .unwrap();
        assert_eq!((p.id(), p.partition_id(), p.priority()), ("p1", "pt", 7));
        assert_eq!(p.route_list_id(), Some("rl"));
        assert_eq!(p.route_group_id(), Some("rg"));
        assert!(p.is_blocked());
        assert!(p.matches("+19005550100"));
        assert!(!p.matches("+18005550100"));
    }

    #[test]
    fn absent_and_null_fields_take_their_defaults() {
        for extra in [
            json!({}),
            json!({"blocked": null, "pattern_type": null, "priority": null,
                   "route_list_id": null, "route_group_id": "", "transform_type": null}),
        ] {
            let p = parse_route_pattern(&doc(&extra)).unwrap();
            assert!(!p.is_blocked());
            assert!(p.matches("911"));
            assert_eq!((p.route_list_id(), p.route_group_id()), (None, None));
        }
    }

    #[test]
    fn required_ids_and_field_types_are_checked() {
        for (extra, field) in [
            (json!({"id": ""}), "id"),
            (json!({"id": 5}), "id"),
            (json!({"partition_id": null}), "partition_id"),
            (json!({"partition_id": ""}), "partition_id"),
            (json!({"route_list_id": 1}), "route_list_id"),
            (json!({"route_group_id": ["rg"]}), "route_group_id"),
            (json!({"priority": -1}), "priority"),
            (json!({"priority": "1"}), "priority"),
            (json!({"priority": 4_294_967_296_u64}), "priority"),
            (json!({"blocked": "true"}), "blocked"),
            (json!({"blocked": 1}), "blocked"),
            (json!({"blocked": []}), "blocked"),
            (json!({"blocked": "false"}), "blocked"),
        ] {
            assert_eq!(refused(&extra), field, "{extra}");
        }
        for not_an_object in [json!(null), json!([]), json!("x")] {
            assert!(parse_route_pattern(&not_an_object).is_err());
        }
    }

    #[test]
    fn pattern_type_is_one_of_four_exact_spellings() {
        for kind in ["exact", "prefix", "wildcard", "any"] {
            assert!(parse_route_pattern(&doc(&json!({"pattern_type": kind}))).is_ok());
        }
        for bad in [
            json!("regex"),
            json!("Prefix"),
            json!(" prefix"),
            json!("prefix "),
            json!("ANY"),
            json!("bogus"),
            json!(""),
            json!(5),
            json!(true),
            json!(["prefix"]),
            json!({"k": "prefix"}),
        ] {
            assert_eq!(
                refused(&json!({"pattern_type": bad})),
                "pattern_type",
                "{bad}"
            );
        }
    }

    #[test]
    fn pattern_text_must_fit_its_type() {
        for (kind, good) in [
            ("prefix", "1900"),
            ("prefix", "+1900"),
            ("prefix", "*67"),
            ("exact", "911"),
            ("exact", "#A1"),
            ("wildcard", "1XXX5550100"),
            ("wildcard", "+44."),
            ("any", ""),
        ] {
            let extra = json!({"pattern_type": kind, "pattern": good});
            assert!(parse_route_pattern(&doc(&extra)).is_ok(), "{kind} {good:?}");
        }
        let long = "1".repeat(MAX_PATTERN_LEN + 1);
        for (kind, bad) in [
            ("prefix", ""),
            ("exact", ""),
            ("wildcard", ""),
            ("prefix", "+"),
            ("wildcard", "."),
            ("prefix", "1-900"),
            ("prefix", "1 900"),
            ("prefix", "1+900"),
            ("prefix", "1900."),
            ("prefix", "19X"),
            ("exact", "alice"),
            ("wildcard", "1.9"),
            ("wildcard", "1.."),
            ("wildcard", "1[0-9]"),
            ("wildcard", "1xx"),
            ("prefix", &long),
        ] {
            let extra = json!({"pattern_type": kind, "pattern": bad});
            assert_eq!(refused(&extra), "pattern", "{kind} {bad:?}");
        }
        for bad in [json!(null), json!(1900)] {
            assert_eq!(refused(&json!({"pattern": bad})), "pattern");
        }
    }

    #[test]
    fn transform_validation_accepts_well_formed_documents() {
        for (extra, sent) in [
            (json!({}), "0115550100"),
            (json!({"transform_type": "none"}), "0115550100"),
            (
                json!({"transform_type": "strip_prefix", "transform_value": "1"}),
                "115550100",
            ),
            (
                json!({"transform_type": "strip_prefix", "transform_value": 3}),
                "5550100",
            ),
            (
                json!({"transform_type": "add_prefix", "transform_value": "+1"}),
                "+10115550100",
            ),
            (
                json!({"transform_type": "replace_prefix", "transform_value": "011|+"}),
                "+5550100",
            ),
            (
                json!({"transform_type": "replace", "transform_value": "2000"}),
                "2000",
            ),
        ] {
            let p = parse_route_pattern(&doc(&extra)).unwrap();
            assert_eq!(p.transform_number("0115550100"), sent, "{extra}");
        }
    }

    #[test]
    fn transform_validation_rejects_malformed_documents() {
        for body in [
            json!({"transform_type": 5}),
            json!({"transform_type": "strip_prefix"}),
            json!({"transform_type": "strip_prefix", "transform_value": "0"}),
            json!({"transform_type": "strip_prefix", "transform_value": "x"}),
            json!({"transform_type": "add_prefix"}),
            json!({"transform_type": "add_prefix", "transform_value": ["1"]}),
            json!({"transform_type": "add_prefix", "transform_value": "1".repeat(65)}),
            json!({"transform_type": "replace_prefix", "transform_value": "+"}),
            json!({"transform_type": "replace_prefix", "transform_value": "|to"}),
            json!({"transform_type": "replace", "transform_value": ""}),
            json!({"transform_type": "replace", "transform_value": "+"}),
            json!({"transform_type": "replace", "transform_value": "1 202"}),
            json!({"transform_type": "replace", "transform_value": "alice"}),
            json!({"transform_type": "add_prefix", "transform_value": "1+"}),
            json!({"transform_type": "add_prefix", "transform_value": "9;x"}),
            json!({"transform_type": "replace_prefix", "transform_value": "0-|1"}),
            json!({"transform_type": "replace_prefix", "transform_value": "0|1@"}),
            json!({"transform_type": "bogus"}),
        ] {
            assert!(refused(&body).starts_with("transform_"), "{body}");
        }
    }

    #[test]
    fn block_intent_is_false_only_for_clear_negatives() {
        assert!(!block_intent(&json!({})));
        for no in [
            json!(false),
            json!(null),
            json!(0),
            json!(0.0),
            json!(""),
            json!(" "),
            json!("false"),
            json!("False"),
            json!("no"),
            json!("0"),
        ] {
            assert!(!block_intent(&json!({"blocked": no})), "{no}");
        }
        for yes in [
            json!(true),
            json!(1),
            json!(-1),
            json!("true"),
            json!("yes"),
            json!("maybe"),
            json!([]),
            json!({}),
        ] {
            assert!(block_intent(&json!({"blocked": yes})), "{yes}");
        }
    }

    #[test]
    fn a_refused_block_with_a_usable_pattern_still_blocks() {
        let salvage = |extra| salvage_block(&doc(&extra), None);
        let block = salvage(json!({"pattern": "1900", "blocked": "true"})).unwrap();
        assert!(block.partition_known);
        assert!(block.pattern.is_blocked() && block.pattern.matches("19005550100"));
        // An id over the limit is refused, and the block is still installed.
        let long = json!({"id": "i".repeat(MAX_ID_LEN + 1), "blocked": true});
        assert_eq!(refused(&long), "id");
        assert!(salvage(long).is_some());
        // Not a block, no usable pattern, or no id: nothing to install.
        assert!(salvage(json!({"blocked": "false"})).is_none());
        assert!(salvage(json!({"blocked": 1, "pattern": ""})).is_none());
        assert!(salvage(json!({"blocked": 1, "id": ""})).is_none());
    }

    #[test]
    fn a_refused_block_without_a_partition_keeps_the_one_in_force() {
        let in_force = RoutePattern::new("p1", DialPattern::prefix("1"), "pt-old");
        for partition in [json!(null), json!(""), json!(7)] {
            let body = doc(&json!({"partition_id": partition, "blocked": true}));
            let kept = salvage_block(&body, Some(&in_force)).unwrap();
            assert_eq!(kept.pattern.partition_id(), "pt-old");
            assert!(kept.partition_known);
            let unknown = salvage_block(&body, None).unwrap();
            assert_eq!(unknown.pattern.partition_id(), "");
            assert!(!unknown.partition_known);
        }
    }

    #[test]
    fn sizes_are_limited_and_errors_repeat_little() {
        let long = "i".repeat(MAX_ID_LEN + 1);
        for field in ["id", "partition_id", "route_list_id", "route_group_id"] {
            assert_eq!(refused(&json!({field: long})), field);
            assert!(parse_route_pattern(&doc(&json!({field: &long[1..]}))).is_ok());
        }
        let css =
            |partitions: Vec<String>| parse_css(&json!({"id": "c", "partitions": partitions}));
        let ids = |n: usize| (0..n).map(|i| i.to_string()).collect::<Vec<_>>();
        assert!(css(ids(MAX_CSS_PARTITIONS)).is_ok());
        assert!(css(ids(MAX_CSS_PARTITIONS + 1)).is_err());
        assert!(css(vec![long]).is_err());
        let list = |n| {
            let members = vec![json!({"route_group_id": "g"}); n];
            parse_route_list(&json!({"id": "l", "members": members}))
        };
        assert!(list(MAX_ROUTE_LIST_MEMBERS).is_ok());
        assert!(list(MAX_ROUTE_LIST_MEMBERS + 1).is_err());
        for field in ["pattern_type", "transform_type"] {
            let error = parse_route_pattern(&doc(&json!({field: "é".repeat(5_000)}))).unwrap_err();
            assert!(error.to_string().len() < 300, "{error}");
        }
    }

    #[test]
    fn css_and_route_list_items_are_checked() {
        let css = parse_css(&json!({"id": "c", "partitions": ["b", "a"]})).unwrap();
        assert_eq!(css.partitions(), ["b", "a"]);
        let css = parse_css(&json!({"id": "c", "partitions": []})).unwrap();
        assert_eq!(css.partitions().len(), 0);
        assert_eq!(
            parse_css(&json!({"id": "c"})).unwrap_err().field(),
            "partitions"
        );
        for bad in [
            json!(null),
            json!("a"),
            json!({"a": 1}),
            json!(["a", 1]),
            json!([""]),
        ] {
            let err = parse_css(&json!({"id": "c", "partitions": bad})).unwrap_err();
            assert_eq!(err.field(), "partitions", "{bad}");
        }
        assert!(parse_css(&json!({"partitions": []})).is_err());

        let list = parse_route_list(&json!({"id": "l", "members": [
            {"route_group_id": "second"},
            {"route_group_id": "first", "priority": 1},
        ]}))
        .unwrap();
        let order: Vec<&str> = list
            .ordered_members()
            .iter()
            .map(|m| m.route_group_id())
            .collect();
        assert_eq!(order.len(), 2);
        assert!(order.contains(&"first") && order.contains(&"second"));
        for bad in [
            json!("a"),
            json!(["a"]),
            json!([{}]),
            json!([{"route_group_id": ""}]),
            json!([{"route_group_id": "g", "priority": "1"}]),
        ] {
            assert!(
                parse_route_list(&json!({"id": "l", "members": bad})).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn validate_covers_every_kind() {
        use RoutePolicyKind as K;
        for kind in [
            K::Partition,
            K::CallingSearchSpace,
            K::RoutePattern,
            K::RouteList,
        ] {
            assert!(
                validate(kind, &doc(&json!({"partitions": []}))).is_ok(),
                "{kind:?}"
            );
            assert!(validate(kind, &json!({"id": ""})).is_err(), "{kind:?}");
        }
    }
}
