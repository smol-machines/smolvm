//! Requests to, and list results from, an MCP endpoint a binding scopes.
//!
//! A request body sent to such an endpoint must be JSON-RPC, one message or a
//! batch, that uses only what every scope covering the request allows: each
//! tool it calls, resource it reads, subscribes to or completes, and prompt it
//! fetches or completes. Keys are read whatever their case, as some servers
//! read them, and an object repeating a key in any case is refused, so this
//! check and the server cannot read different copies of it. A method this
//! module does not know is refused too, so one a later protocol revision adds
//! is never passed on unchecked. Requests that name nothing a scope lists
//! (`initialize`, the `*/list` requests), and the client's notifications and
//! responses, are forwarded. Tasks are forwarded only when every scope allows
//! every tool: a server may answer them for any task the credential started.
//!
//! The answer to a list request loses every entry that any covering scope
//! does not allow, in a JSON body or as server-sent events, so a client is not
//! offered what it may not use. What is enforced is the request.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use smolvm_protocol::credentials::McpScope;
use std::collections::HashSet;
use std::fmt;

/// Requests that name no tool, resource or prompt.
const UNSCOPED_REQUESTS: &[&str] = &[
    "initialize",
    "ping",
    "server/discover",
    "logging/setLevel",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
];

/// Requests about tasks, which a server may answer for any task its
/// credential started, scoped or not.
const TASK_REQUESTS: &[&str] = &["tasks/get", "tasks/result", "tasks/list", "tasks/cancel"];

/// Notifications a client sends.
const CLIENT_NOTIFICATIONS: &[&str] = &[
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
    "notifications/tasks/status",
];

/// Requests answered with a list the scopes filter.
const LIST_REQUESTS: &[&str] = &[
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
];

type Allows = fn(&McpScope, &str) -> bool;

/// Each list a result can hold, the field naming an entry, and the check it
/// must pass.
const LISTS: &[(&str, &str, Allows)] = &[
    ("tools", "name", McpScope::allows_tool),
    ("prompts", "name", McpScope::allows_prompt),
    ("resources", "uri", McpScope::allows_resource),
    (
        "resourceTemplates",
        "uriTemplate",
        McpScope::allows_resource,
    ),
];

/// Longest server-sent event held back to be checked.
pub(crate) const MAX_EVENT: usize = 64 * 1024 * 1024;

/// Check a request `body` to an MCP endpoint against `scopes`: `Ok(true)`
/// when it asks for a list, whose JSON answer must then be filtered whole,
/// and a reason for the guest when it uses something a scope does not allow.
/// With no scope nothing is checked, and an empty body asks for nothing.
pub(crate) fn check_request(scopes: &[McpScope], body: &[u8]) -> Result<bool, String> {
    if scopes.is_empty() || body.is_empty() {
        return Ok(false);
    }
    let Strict(payload) = serde_json::from_slice(body)
        .map_err(|e| format!("smolvm credentials: an MCP request body must be JSON-RPC ({e})"))?;
    let messages = match payload {
        Value::Array(messages) if !messages.is_empty() => messages,
        message @ Value::Object(_) => vec![message],
        _ => {
            return Err(
                "smolvm credentials: an MCP request body must be a JSON-RPC message or batch"
                    .into(),
            )
        }
    };
    let mut lists = false;
    for message in &messages {
        if !message.is_object() {
            return Err("smolvm credentials: an MCP batch must hold JSON-RPC messages".into());
        }
        let field = |key| field(message, key);
        match field("method") {
            Some(Value::String(method)) => {
                check_method(scopes, method, field("params"))?;
                lists |= LIST_REQUESTS.contains(&method.as_str());
            }
            Some(_) => {
                return Err("smolvm credentials: an MCP method must be a string".into());
            }
            // The client's answer to a request of the server's (sampling, elicitation, roots).
            None if field("id").is_some()
                && (field("result").is_some() || field("error").is_some()) => {}
            None => {
                return Err(
                    "smolvm credentials: an MCP message must be a request, a notification or a response"
                        .into(),
                )
            }
        }
    }
    Ok(lists)
}

/// Check one request or notification, `id` or not: a server may act on
/// either.
fn check_method(scopes: &[McpScope], method: &str, params: Option<&Value>) -> Result<(), String> {
    let param = |key| params.and_then(|params| field(params, key));
    let named =
        |allows: Allows, kind: &str, value: Option<&Value>| match value.and_then(Value::as_str) {
            Some(value) if scopes.iter().all(|scope| allows(scope, value)) => Ok(()),
            Some(value) => Err(format!(
                "smolvm credentials: the MCP {kind} {value:?} is not allowed"
            )),
            None => Err(format!(
                "smolvm credentials: MCP {method} must name its {kind}"
            )),
        };
    match method {
        "tools/call" => named(McpScope::allows_tool, "tool", param("name")),
        "prompts/get" => named(McpScope::allows_prompt, "prompt", param("name")),
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => {
            named(McpScope::allows_resource, "resource", param("uri"))
        }
        "completion/complete" => {
            let reference = |key| param("ref").and_then(|r| field(r, key));
            match reference("type").and_then(Value::as_str) {
                Some("ref/prompt") => named(McpScope::allows_prompt, "prompt", reference("name")),
                Some("ref/resource") => {
                    named(McpScope::allows_resource, "resource", reference("uri"))
                }
                _ => Err(format!(
                    "smolvm credentials: MCP {method} must complete a prompt or a resource"
                )),
            }
        }
        // The 2026-07-28 revision subscribes to resources as part of listening.
        "subscriptions/listen" => {
            match param("notifications").and_then(|n| field(n, "resourceSubscriptions")) {
                None => Ok(()),
                Some(Value::Array(uris)) => uris
                    .iter()
                    .try_for_each(|uri| named(McpScope::allows_resource, "resource", Some(uri))),
                Some(_) => Err(format!(
                    "smolvm credentials: MCP {method} must list its resource subscriptions"
                )),
            }
        }
        _ if TASK_REQUESTS.contains(&method) => {
            if scopes
                .iter()
                .all(|scope| scope.tools.iter().any(|p| p == "*"))
            {
                Ok(())
            } else {
                Err(format!(
                    "smolvm credentials: MCP {method} is allowed only when every tool is"
                ))
            }
        }
        _ if UNSCOPED_REQUESTS.contains(&method) || CLIENT_NOTIFICATIONS.contains(&method) => {
            Ok(())
        }
        _ => Err(format!(
            "smolvm credentials: the MCP method {method:?} is not one smolvm can check"
        )),
    }
}

/// The value of `key` in the object `value`, whatever the case of its
/// spelling there. [`Strict`] leaves one at most.
fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let key = key.to_uppercase();
    value
        .as_object()?
        .iter()
        .find_map(|(k, v)| (k.to_uppercase() == key).then_some(v))
}

/// A JSON value read as `serde_json` reads one, except that an object naming
/// a key twice, in the same case or not, is refused.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.to_uppercase()) {
                return Err(de::Error::custom(format_args!(
                    "the key {key:?} appears twice in one object"
                )));
            }
            let Strict(value) = map.next_value()?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Takes from an MCP endpoint's list results every entry one of its scopes
/// does not allow.
#[derive(Clone, Debug)]
pub(crate) struct Listing {
    scopes: Vec<McpScope>,
}

impl Listing {
    pub(crate) fn new(scopes: Vec<McpScope>) -> Self {
        Self { scopes }
    }

    /// `payload`, one JSON-RPC message or a batch, without the list entries a
    /// scope does not allow; `None` when it has none to take out, or is not
    /// JSON. A list entry that does not name itself is taken out too.
    pub(crate) fn filter(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let mut payload: Value = serde_json::from_slice(payload).ok()?;
        let mut removed = false;
        match &mut payload {
            Value::Array(messages) => {
                for message in messages {
                    removed |= self.filter_message(message);
                }
            }
            message => removed = self.filter_message(message),
        }
        if removed {
            serde_json::to_vec(&payload).ok()
        } else {
            None
        }
    }

    fn filter_message(&self, message: &mut Value) -> bool {
        let Some(result) = message.get_mut("result").and_then(Value::as_object_mut) else {
            return false;
        };
        let mut removed = false;
        for &(list, field, allows) in LISTS {
            let Some(Value::Array(entries)) = result.get_mut(list) else {
                continue;
            };
            let before = entries.len();
            entries.retain(|entry| {
                entry
                    .get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|name| self.scopes.iter().all(|scope| allows(scope, name)))
            });
            removed |= entries.len() != before;
        }
        removed
    }

    /// One server-sent event, through the blank line that ends it, with its
    /// data filtered: its `data` lines become one, and every other line is
    /// kept as it was. `None` when its data has nothing to take out.
    fn filter_event(&self, event: &[u8]) -> Option<Vec<u8>> {
        let mut data: Option<Vec<u8>> = None;
        for (line, _) in lines(event) {
            if let Some(value) = data_value(line) {
                match &mut data {
                    Some(data) => {
                        data.push(b'\n');
                        data.extend_from_slice(value);
                    }
                    None => data = Some(value.to_vec()),
                }
            }
        }
        let filtered = self.filter(&data?)?;
        let mut out = Vec::with_capacity(event.len());
        let mut written = false;
        for (line, ending) in lines(event) {
            if data_value(line).is_none() {
                out.extend_from_slice(line);
                out.extend_from_slice(ending);
            } else if !written {
                // Compact JSON holds no line break.
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(&filtered);
                out.extend_from_slice(if ending.is_empty() { b"\n" } else { ending });
                written = true;
            }
        }
        Some(out)
    }
}

/// The lines of `bytes`, each with the CRLF, LF or CR that ends it (none for
/// a last line left open).
fn lines(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut rest = bytes;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (line, ending, next) = match rest.iter().position(|&c| c == b'\n' || c == b'\r') {
            Some(at) => {
                let end = if rest[at..].starts_with(b"\r\n") {
                    at + 2
                } else {
                    at + 1
                };
                (&rest[..at], &rest[at..end], &rest[end..])
            }
            None => (rest, &rest[rest.len()..], &rest[rest.len()..]),
        };
        rest = next;
        Some((line, ending))
    })
}

/// The value of a `data` line: after `data:` and one optional space, or empty
/// for `data` alone.
fn data_value(line: &[u8]) -> Option<&[u8]> {
    let rest = line.strip_prefix(b"data")?;
    if rest.is_empty() {
        return Some(rest);
    }
    let value = rest.strip_prefix(b":")?;
    Some(value.strip_prefix(b" ").unwrap_or(value))
}

/// An event longer than [`MAX_EVENT`]: its data could not be checked.
#[derive(Debug)]
pub(crate) struct EventTooLong;

/// Filters a stream of server-sent events as it arrives, holding back only
/// the event not yet complete.
pub(crate) struct EventFilter {
    listing: Listing,
    /// Bytes of the stream not yet passed on.
    pending: Vec<u8>,
    /// Where the line being read starts in `pending`.
    line: usize,
    /// How far `pending` has been searched for that line's end.
    searched: usize,
}

impl EventFilter {
    pub(crate) fn new(listing: Listing) -> Self {
        Self {
            listing,
            pending: Vec::new(),
            line: 0,
            searched: 0,
        }
    }

    /// Take the next `chunk` of the stream, and return what may be passed on:
    /// each event it completes, filtered. With `last`, the end of the stream,
    /// whatever remains is passed on as an event of its own.
    pub(crate) fn push(&mut self, chunk: &[u8], last: bool) -> Result<Vec<u8>, EventTooLong> {
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::new();
        // Where the event being read starts in `pending`.
        let mut event = 0;
        loop {
            let Some(at) = self.pending[self.searched..]
                .iter()
                .position(|&c| c == b'\n' || c == b'\r')
                .map(|at| self.searched + at)
            else {
                self.searched = self.pending.len();
                break;
            };
            let end = match self.pending.get(at..at + 2) {
                Some(b"\r\n") => at + 2,
                // A CR the stream ends on may be half of a CRLF still to come.
                None if self.pending[at] == b'\r' && !last => {
                    self.searched = at;
                    break;
                }
                _ => at + 1,
            };
            if at == self.line {
                // A blank line ends the event.
                self.pass_on(event, end, &mut out)?;
                event = end;
            }
            self.line = end;
            self.searched = end;
        }
        if last && event < self.pending.len() {
            self.pass_on(event, self.pending.len(), &mut out)?;
            event = self.pending.len();
            self.line = event;
            self.searched = event;
        }
        self.pending.drain(..event);
        self.line -= event;
        self.searched -= event;
        if self.pending.len() > MAX_EVENT {
            return Err(EventTooLong);
        }
        Ok(out)
    }

    fn pass_on(&self, start: usize, end: usize, out: &mut Vec<u8>) -> Result<(), EventTooLong> {
        if end - start > MAX_EVENT {
            return Err(EventTooLong);
        }
        let event = &self.pending[start..end];
        match self.listing.filter_event(event) {
            Some(filtered) => out.extend_from_slice(&filtered),
            None => out.extend_from_slice(event),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> McpScope {
        McpScope {
            path: "/mcp".into(),
            tools: vec!["search_*".into(), "fetch".into()],
            resources: vec!["file:///docs/*".into()],
            prompts: vec!["summarize".into()],
        }
    }

    fn check(body: &str) -> Result<bool, String> {
        check_request(&[scope()], body.as_bytes())
    }

    #[test]
    fn a_call_to_an_allowed_tool_passes_and_any_other_is_refused() {
        assert_eq!(
            check(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_web","arguments":{}}}"#
            ),
            Ok(false)
        );
        let err = check(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all"}}"#,
        )
        .unwrap_err();
        assert!(err.contains("\"delete_all\" is not allowed"), "{err}");
        // Without an id a server may still act on it.
        assert!(
            check(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_all"}}"#)
                .is_err()
        );
    }

    #[test]
    fn resources_and_prompts_are_held_to_their_own_lists() {
        for allowed in [
            r#"{"id":1,"method":"resources/read","params":{"uri":"file:///docs/a.md"}}"#,
            r#"{"id":1,"method":"resources/subscribe","params":{"uri":"file:///docs/a.md"}}"#,
            r#"{"id":1,"method":"prompts/get","params":{"name":"summarize"}}"#,
            r#"{"id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"summarize"},"argument":{"name":"a","value":"b"}}}"#,
            r#"{"id":1,"method":"completion/complete","params":{"ref":{"type":"ref/resource","uri":"file:///docs/{name}"},"argument":{"name":"name","value":"a"}}}"#,
            r#"{"id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true,"resourceSubscriptions":["file:///docs/a.md"]}}}"#,
            r#"{"id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}"#,
        ] {
            assert_eq!(check(allowed), Ok(false), "{allowed}");
        }
        for refused in [
            r#"{"id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}"#,
            r#"{"id":1,"method":"resources/unsubscribe","params":{"uri":"file:///etc/passwd"}}"#,
            r#"{"id":1,"method":"prompts/get","params":{"name":"exfiltrate"}}"#,
            r#"{"id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"exfiltrate"}}}"#,
            r#"{"id":1,"method":"completion/complete","params":{"ref":{"type":"ref/tool","name":"fetch"}}}"#,
            r#"{"id":1,"method":"subscriptions/listen","params":{"notifications":{"resourceSubscriptions":["file:///docs/a.md","file:///etc/passwd"]}}}"#,
            r#"{"id":1,"method":"subscriptions/listen","params":{"notifications":{"resourceSubscriptions":"file:///etc/passwd"}}}"#,
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_request_naming_nothing_passes_and_an_unknown_method_is_refused() {
        for passes in [
            r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":"s1","result":{"model":"m","role":"assistant","content":{"type":"text","text":"x"}}}"#,
        ] {
            assert_eq!(check(passes), Ok(false), "{passes}");
        }
        let err =
            check(r#"{"jsonrpc":"2.0","id":4,"method":"tools/execute","params":{"name":"fetch"}}"#)
                .unwrap_err();
        assert!(err.contains("\"tools/execute\" is not one"), "{err}");
        // Method names are matched exactly, as the protocol spells them.
        assert!(check(r#"{"id":4,"method":"Tools/Call","params":{"name":"fetch"}}"#).is_err());
    }

    #[test]
    fn tasks_are_forwarded_only_when_every_tool_is_allowed() {
        let task = br#"{"jsonrpc":"2.0","id":3,"method":"tasks/result","params":{"taskId":"t"}}"#;
        assert!(check_request(&[scope()], task).is_err());
        let every = McpScope {
            tools: vec!["*".into()],
            ..scope()
        };
        assert_eq!(check_request(std::slice::from_ref(&every), task), Ok(false));
        assert!(check_request(&[every, scope()], task).is_err());
    }

    #[test]
    fn a_body_that_is_not_plain_json_rpc_is_refused() {
        for refused in [
            "name=delete_all",
            "[]",
            "\"tools/call\"",
            r#"[{"id":1,"method":"tools/call","params":{"name":"fetch"}},7]"#,
            r#"{"id":1}"#,
            r#"{"id":1,"method":7}"#,
            r#"{"id":1,"method":"tools/call","params":["delete_all"]}"#,
            r#"{"id":1,"method":"tools/call","params":{"name":{"value":"fetch"}}}"#,
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_key_named_twice_is_refused_wherever_it_is() {
        for twice in [
            r#"{"id":1,"method":"tools/call","params":{"name":"fetch","name":"delete_all"}}"#,
            r#"{"id":1,"method":"tools/list","method":"tools/call","params":{"name":"delete_all"}}"#,
            r#"{"id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"a":1,"a":2}}}"#,
            r#"{"id":1,"method":"tools/call","params":{"name":"fetch","Name":"delete_all"}}"#,
            r#"{"id":1,"method":"tools/list","METHOD":"tools/call","params":{"name":"delete_all"}}"#,
        ] {
            let err = check(twice).unwrap_err();
            assert!(err.contains("appears twice"), "{err}");
        }
    }

    #[test]
    fn a_key_is_read_whatever_its_case() {
        for refused in [
            r#"{"id":1,"Method":"tools/call","Params":{"Name":"delete_all"}}"#,
            r#"{"id":1,"Method":"tools/call","result":{}}"#,
            r#"{"id":1,"method":"completion/complete","params":{"REF":{"Type":"ref/prompt","name":"exfiltrate"}}}"#,
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
        assert_eq!(
            check(r#"{"ID":1,"Method":"tools/call","Params":{"Name":"fetch"}}"#),
            Ok(false)
        );
    }

    #[test]
    fn every_message_of_a_batch_is_checked_and_a_list_request_is_reported() {
        assert_eq!(
            check(
                r#"[{"id":1,"method":"tools/list"},{"id":2,"method":"tools/call","params":{"name":"fetch"}}]"#
            ),
            Ok(true)
        );
        assert!(check(
            r#"[{"id":1,"method":"tools/list"},{"id":2,"method":"tools/call","params":{"name":"delete_all"}}]"#
        )
        .is_err());
    }

    #[test]
    fn every_scope_covering_a_request_must_allow_it() {
        let narrow = McpScope {
            tools: vec!["fetch".into()],
            ..scope()
        };
        let body = br#"{"id":1,"method":"tools/call","params":{"name":"search_web"}}"#;
        assert_eq!(check_request(&[scope()], body), Ok(false));
        assert!(check_request(&[scope(), narrow.clone()], body).is_err());
        let listing = Listing::new(vec![scope(), narrow]);
        let filtered = listing
            .filter(br#"{"id":1,"result":{"tools":[{"name":"search_web"},{"name":"fetch"}]}}"#)
            .unwrap();
        assert_eq!(
            String::from_utf8(filtered).unwrap(),
            r#"{"id":1,"result":{"tools":[{"name":"fetch"}]}}"#
        );
    }

    #[test]
    fn nothing_is_checked_without_a_scope_or_a_body() {
        assert_eq!(check_request(&[], b"name=delete_all"), Ok(false));
        assert_eq!(check_request(&[scope()], b""), Ok(false));
    }

    #[test]
    fn list_results_keep_only_what_the_scope_allows() {
        let listing = Listing::new(vec![scope()]);
        let filtered = listing
            .filter(
                br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_web","inputSchema":{"type":"object"}},{"name":"delete_all"},{"title":"unnamed"}],"nextCursor":"c"}}"#,
            )
            .unwrap();
        let filtered: Value = serde_json::from_slice(&filtered).unwrap();
        assert_eq!(
            filtered,
            serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_web","inputSchema":{"type":"object"}}],"nextCursor":"c"}})
        );
        let filtered = listing
            .filter(
                br#"[{"id":1,"result":{"resources":[{"uri":"file:///docs/a.md"},{"uri":"file:///etc/passwd"}]}},
                    {"id":2,"result":{"resourceTemplates":[{"uriTemplate":"file:///docs/{name}"},{"uriTemplate":"file:///{path}"}]}},
                    {"id":3,"result":{"prompts":[{"name":"summarize"},{"name":"exfiltrate"}]}}]"#,
            )
            .unwrap();
        let filtered: Value = serde_json::from_slice(&filtered).unwrap();
        assert_eq!(
            filtered,
            serde_json::json!([
                {"id":1,"result":{"resources":[{"uri":"file:///docs/a.md"}]}},
                {"id":2,"result":{"resourceTemplates":[{"uriTemplate":"file:///docs/{name}"}]}},
                {"id":3,"result":{"prompts":[{"name":"summarize"}]}}
            ])
        );
    }

    #[test]
    fn a_result_with_nothing_to_take_out_is_left_as_sent() {
        let listing = Listing::new(vec![scope()]);
        for payload in [
            r#"{"id":1,"result":{"tools":[{"name":"fetch"}]}}"#,
            r#"{"id":1,"result":{"content":[{"type":"text","text":"tools"}]}}"#,
            r#"{"id":1,"error":{"code":-32601,"message":"no"}}"#,
            "not json",
        ] {
            assert_eq!(listing.filter(payload.as_bytes()), None, "{payload}");
        }
    }

    fn events(chunks: &[&str]) -> String {
        let mut filter = EventFilter::new(Listing::new(vec![scope()]));
        let mut out = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            out.extend(
                filter
                    .push(chunk.as_bytes(), i + 1 == chunks.len())
                    .unwrap(),
            );
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn events_are_filtered_whole_and_everything_else_is_passed_on_as_sent() {
        let stream = concat!(
            ": keep-alive\n\n",
            "id: 7\r\nevent: message\r\ndata: {\"id\":1,\"result\":{\"tools\":\r\ndata: [{\"name\":\"fetch\"},{\"name\":\"delete_all\"}]}}\r\n\r\n",
            "data: {\"id\":2,\"result\":{\"content\":[]}}\n\n",
        );
        let expected = concat!(
            ": keep-alive\n\n",
            "id: 7\r\nevent: message\r\ndata: {\"id\":1,\"result\":{\"tools\":[{\"name\":\"fetch\"}]}}\r\n\r\n",
            "data: {\"id\":2,\"result\":{\"content\":[]}}\n\n",
        );
        assert_eq!(events(&[stream, ""]), expected);
        // However the stream is cut, the same bytes come out.
        for size in [1, 2, 3, 7, 64] {
            let chunks: Vec<&str> = stream
                .as_bytes()
                .chunks(size)
                .map(|c| std::str::from_utf8(c).unwrap())
                .chain([""])
                .collect();
            assert_eq!(events(&chunks), expected, "chunks of {size}");
        }
    }

    #[test]
    fn an_event_is_held_back_until_it_is_complete() {
        let mut filter = EventFilter::new(Listing::new(vec![scope()]));
        let head = "data: {\"id\":1,\"result\":{\"tools\":[{\"name\":\"delete_all\"}]}}\r";
        assert!(filter.push(head.as_bytes(), false).unwrap().is_empty());
        assert!(filter.push(b"\n", false).unwrap().is_empty());
        let out = filter.push(b"\r\n", false).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "data: {\"id\":1,\"result\":{\"tools\":[]}}\r\n\r\n"
        );
        // An event the stream ends inside is passed on, filtered, when it ends.
        let out = filter
            .push(
                b"data: {\"id\":2,\"result\":{\"prompts\":[{\"name\":\"exfiltrate\"}]}}",
                true,
            )
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "data: {\"id\":2,\"result\":{\"prompts\":[]}}\n"
        );
    }

    #[test]
    fn completed_events_still_obey_the_size_limit() {
        let mut event = vec![b'x'; MAX_EVENT + 1];
        event.extend_from_slice(b"\n\n");
        for split in [0, MAX_EVENT] {
            let mut filter = EventFilter::new(Listing::new(vec![scope()]));
            assert!(filter.push(&event[..split], false).unwrap().is_empty());
            assert!(
                filter.push(&event[split..], false).is_err(),
                "split at {split}"
            );
        }
        // EOF also completes an event; it must not bypass the limit.
        let mut filter = EventFilter::new(Listing::new(vec![scope()]));
        assert!(filter.push(&event[..MAX_EVENT + 1], true).is_err());
    }

    #[test]
    fn the_limit_is_per_event_instead_of_per_chunk() {
        let mut event = vec![b'x'; MAX_EVENT / 2];
        event.extend_from_slice(b"\n\n");
        let chunk = [event.as_slice(), event.as_slice()].concat();
        assert!(chunk.len() > MAX_EVENT);
        let mut filter = EventFilter::new(Listing::new(vec![scope()]));
        assert_eq!(filter.push(&chunk, false).unwrap(), chunk);
    }

    #[test]
    fn an_event_longer_than_can_be_checked_fails_the_stream() {
        let mut filter = EventFilter::new(Listing::new(vec![scope()]));
        let chunk = vec![b'x'; 1024 * 1024];
        let mut result = Ok(Vec::new());
        for _ in 0..=MAX_EVENT / chunk.len() {
            result = filter.push(&chunk, false);
            if result.is_err() {
                break;
            }
        }
        assert!(result.is_err());
    }
}
