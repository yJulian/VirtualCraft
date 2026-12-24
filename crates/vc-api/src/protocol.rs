//! JSON-RPC 2.0 framing: one message per line, UTF-8.

use serde_json::{json, Map, Value};

/// Protocol version; the major number changes when something breaks.
pub const PROTOCOL_MAJOR: u32 = 1;
pub const PROTOCOL_MINOR: u32 = 0;

/// Largest request line in bytes (without the newline).
pub const MAX_MESSAGE: usize = 1 << 20;

/// Stable error codes. The numbers and names never change; new ones may
/// be added within a major version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    // JSON-RPC 2.0
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    Internal,
    // VirtualCraft
    VmNotFound,
    VmAmbiguous,
    InvalidState,
    ConfirmationRequired,
    JobNotFound,
    NotCancellable,
    SnapshotNotFound,
    Busy,
    TooManyConnections,
    Timeout,
    Failed,
    TpmLocked,
}

impl ErrorCode {
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::ParseError,
        ErrorCode::InvalidRequest,
        ErrorCode::MethodNotFound,
        ErrorCode::InvalidParams,
        ErrorCode::Internal,
        ErrorCode::VmNotFound,
        ErrorCode::VmAmbiguous,
        ErrorCode::InvalidState,
        ErrorCode::ConfirmationRequired,
        ErrorCode::JobNotFound,
        ErrorCode::NotCancellable,
        ErrorCode::SnapshotNotFound,
        ErrorCode::Busy,
        ErrorCode::TooManyConnections,
        ErrorCode::Timeout,
        ErrorCode::Failed,
        ErrorCode::TpmLocked,
    ];

    pub fn code(self) -> i64 {
        match self {
            ErrorCode::ParseError => -32700,
            ErrorCode::InvalidRequest => -32600,
            ErrorCode::MethodNotFound => -32601,
            ErrorCode::InvalidParams => -32602,
            ErrorCode::Internal => -32603,
            ErrorCode::VmNotFound => 1001,
            ErrorCode::VmAmbiguous => 1002,
            ErrorCode::InvalidState => 1003,
            ErrorCode::ConfirmationRequired => 1004,
            ErrorCode::JobNotFound => 1005,
            ErrorCode::NotCancellable => 1006,
            ErrorCode::SnapshotNotFound => 1007,
            ErrorCode::Busy => 1008,
            ErrorCode::TooManyConnections => 1009,
            ErrorCode::Timeout => 1010,
            ErrorCode::Failed => 1011,
            ErrorCode::TpmLocked => 1012,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::ParseError => "parse_error",
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::MethodNotFound => "method_not_found",
            ErrorCode::InvalidParams => "invalid_params",
            ErrorCode::Internal => "internal_error",
            ErrorCode::VmNotFound => "vm_not_found",
            ErrorCode::VmAmbiguous => "vm_ambiguous",
            ErrorCode::InvalidState => "invalid_state",
            ErrorCode::ConfirmationRequired => "confirmation_required",
            ErrorCode::JobNotFound => "job_not_found",
            ErrorCode::NotCancellable => "not_cancellable",
            ErrorCode::SnapshotNotFound => "snapshot_not_found",
            ErrorCode::Busy => "busy",
            ErrorCode::TooManyConnections => "too_many_connections",
            ErrorCode::Timeout => "timeout",
            ErrorCode::Failed => "failed",
            ErrorCode::TpmLocked => "tpm_locked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        ApiError { code, message: message.into() }
    }

    pub fn params(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParams, message)
    }

    pub fn state(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidState, message)
    }

    /// An operation of the library failed.
    pub fn failed(e: &anyhow::Error) -> Self {
        Self::new(ErrorCode::Failed, format!("{e:#}"))
    }

    pub fn to_json(&self) -> Value {
        json!({ "code": self.code.code(), "message": self.message, "data": { "name": self.code.name() } })
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.name(), self.message)
    }
}

impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

/// A parsed request. `id` is `None` for a notification (no answer).
#[derive(Debug)]
pub struct Request {
    pub id: Option<Value>,
    pub method: String,
    pub params: Map<String, Value>,
}

/// A request that could not be used; the error response carries `id`.
#[derive(Debug)]
pub struct Rejected {
    pub id: Value,
    pub error: ApiError,
}

fn reject(id: Value, code: ErrorCode, message: &str) -> Rejected {
    Rejected { id, error: ApiError::new(code, message) }
}

/// Parses one line (without its newline).
pub fn parse_request(line: &[u8]) -> Result<Request, Rejected> {
    let text = std::str::from_utf8(line).map_err(|_| reject(Value::Null, ErrorCode::ParseError, "the message is not valid UTF-8"))?;
    let value: Value = serde_json::from_str(text).map_err(|e| reject(Value::Null, ErrorCode::ParseError, &format!("invalid JSON: {e}")))?;
    let Value::Object(mut obj) = value else {
        let what = if value.is_array() { "batch requests are not supported" } else { "a request must be a JSON object" };
        return Err(reject(Value::Null, ErrorCode::InvalidRequest, what));
    };
    let id = match obj.remove("id") {
        None => None,
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => Some(v),
        Some(_) => return Err(reject(Value::Null, ErrorCode::InvalidRequest, "id must be a string, a number or null")),
    };
    let echo = id.clone().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(reject(echo, ErrorCode::InvalidRequest, "\"jsonrpc\" must be \"2.0\""));
    }
    let Some(Value::String(method)) = obj.remove("method") else {
        return Err(reject(echo, ErrorCode::InvalidRequest, "\"method\" must be a string"));
    };
    let params = match obj.remove("params") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => return Err(reject(echo, ErrorCode::InvalidParams, "params must be an object (named parameters)")),
    };
    Ok(Request { id, method, params })
}

pub fn success(id: &Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

pub fn failure(id: &Value, error: &ApiError) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": error.to_json() }).to_string()
}

/// A server-initiated message.
pub fn notification(event: &Value) -> String {
    json!({ "jsonrpc": "2.0", "method": "event", "params": event }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_request() {
        let r = parse_request(br#"{"jsonrpc":"2.0","id":7,"method":"vm.list","params":{"tag":"x"}}"#).unwrap();
        assert_eq!(r.method, "vm.list");
        assert_eq!(r.id, Some(json!(7)));
        assert_eq!(r.params["tag"], "x");
    }

    #[test]
    fn notification_has_no_id() {
        let r = parse_request(br#"{"jsonrpc":"2.0","method":"api.version"}"#).unwrap();
        assert!(r.id.is_none() && r.params.is_empty());
    }

    #[test]
    fn rejects_malformed_input() {
        for (line, code) in [
            (&b"not json"[..], ErrorCode::ParseError),
            (&b"{\"jsonrpc\":\"2.0\""[..], ErrorCode::ParseError),
            (&b"\xff\xfe"[..], ErrorCode::ParseError),
            (&b""[..], ErrorCode::ParseError),
            (&b"[]"[..], ErrorCode::InvalidRequest),
            (&b"42"[..], ErrorCode::InvalidRequest),
            (&br#"{"id":1,"method":"x"}"#[..], ErrorCode::InvalidRequest),
            (&br#"{"jsonrpc":"1.0","id":1,"method":"x"}"#[..], ErrorCode::InvalidRequest),
            (&br#"{"jsonrpc":"2.0","id":1}"#[..], ErrorCode::InvalidRequest),
            (&br#"{"jsonrpc":"2.0","id":1,"method":5}"#[..], ErrorCode::InvalidRequest),
            (&br#"{"jsonrpc":"2.0","id":{"a":1},"method":"x"}"#[..], ErrorCode::InvalidRequest),
            (&br#"{"jsonrpc":"2.0","id":1,"method":"x","params":[1]}"#[..], ErrorCode::InvalidParams),
        ] {
            let e = parse_request(line).unwrap_err();
            assert_eq!(e.error.code, code, "{}", String::from_utf8_lossy(line));
        }
    }

    #[test]
    fn error_id_is_echoed_when_known() {
        let e = parse_request(br#"{"jsonrpc":"2.0","id":"abc","method":3}"#).unwrap_err();
        assert_eq!(e.id, json!("abc"));
    }

    #[test]
    fn codes_are_unique() {
        let mut codes: Vec<_> = ErrorCode::ALL.iter().map(|c| c.code()).collect();
        let mut names: Vec<_> = ErrorCode::ALL.iter().map(|c| c.name()).collect();
        codes.sort();
        codes.dedup();
        names.sort();
        names.dedup();
        assert_eq!(codes.len(), ErrorCode::ALL.len());
        assert_eq!(names.len(), ErrorCode::ALL.len());
    }
}
