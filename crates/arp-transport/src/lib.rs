//! Transport rules shared by the endpoint and relay. No access to keys or storage.

use serde_json::{json, Value};

/// Check both advertised and actual body size. Chunked transfers have no
/// Content-Length and must be bounded before buffering or parsing any JSON.
pub async fn read_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    const OVERSIZE: &str = "HTTP response exceeds size limit";
    let size = response.content_length().unwrap_or(0);
    if size > limit as u64 {
        return Err(OVERSIZE);
    }
    let mut data = Vec::with_capacity(size as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "HTTP response interrupted")?
    {
        if chunk.len() > limit - data.len() {
            return Err(OVERSIZE);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// A single MCP request. Neither ARP transport accepts batches or positional parameters.
#[derive(Debug)]
pub struct Request<'a> {
    pub id: &'a Value,
    pub method: &'a str,
    pub params: &'a Value,
}

/// Ignore notifications on both transports before dispatching any state-changing method.
pub fn parse_request(value: &Value) -> Result<Option<Request<'_>>, Value> {
    let invalid = || error(&Value::Null, -32600, "invalid request", Value::Null);
    if value["jsonrpc"] != "2.0" {
        return Err(invalid());
    }
    let method = value["method"].as_str().ok_or_else(invalid)?;
    let Some(id) = value.get("id") else {
        return Ok(None);
    };
    if !(id.is_string() || id.is_i64() || id.is_u64()) {
        return Err(invalid());
    }
    if value.get("params").is_some_and(|p| !p.is_object()) {
        return Err(error(id, -32602, "expected named parameters", Value::Null));
    }
    Ok(Some(Request {
        id,
        method,
        params: &value["params"],
    }))
}

pub fn success(id: &Value, result: Value) -> Value {
    let mut response = json!({"jsonrpc":"2.0", "id":id});
    // Move large inboxes instead of reserializing them inside json!().
    response["result"] = result;
    response
}

pub fn error(id: &Value, code: i64, message: &str, data: Value) -> Value {
    let mut response = json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}});
    if !data.is_null() {
        response["error"]["data"] = data;
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_validation_precedes_dispatch() {
        let mut value = json!({"jsonrpc":"2.0","method":"tools/call"});
        assert!(parse_request(&value).unwrap().is_none());
        for invalid in [Value::Null, json!(1.5), json!(false), json!({})] {
            value["id"] = invalid;
            assert_eq!(parse_request(&value).unwrap_err()["error"]["code"], -32600);
        }
        value["id"] = json!(1);
        value["params"] = json!([]);
        assert_eq!(parse_request(&value).unwrap_err()["error"]["code"], -32602);
        value["params"] = json!({});
        assert_eq!(parse_request(&value).unwrap().unwrap().id, 1);
        value["jsonrpc"] = json!("1.0");
        assert!(parse_request(&value).is_err());
    }
}
