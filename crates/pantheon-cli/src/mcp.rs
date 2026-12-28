use std::io::{self, BufRead, Write};

use pantheon_crypto::firewall::{FirewallMode, TrustLabel, inspect_egress};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{GateRequest, Receipt, gate, verify};

const PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Debug, Deserialize)]
struct MaskRequest {
    text: String,
    #[serde(default)]
    untrusted: bool,
}

pub fn serve(input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(request) => respond(&request),
            Err(_) => Some(error(&Value::Null, -32700, "invalid JSON")),
        };
        if let Some(reply) = reply {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
    }
    Ok(())
}

fn respond(request: &Value) -> Option<Value> {
    let id = request.get("id")?;
    let params = &request["params"];
    let result = match request["method"].as_str().unwrap_or_default() {
        "initialize" => initialize(params),
        "ping" => json!({}),
        "tools/list" => tools(),
        "tools/call" => call(params),
        method => return Some(error(id, -32601, &format!("unknown method: {method}"))),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn initialize(params: &Value) -> Value {
    let asked = params["protocolVersion"].as_str().unwrap_or_default();
    let version = PROTOCOL_VERSIONS
        .into_iter()
        .find(|v| *v == asked)
        .unwrap_or(PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "pantheon", "version": env!("CARGO_PKG_VERSION")},
    })
}

fn tools() -> Value {
    json!({"tools": [
        {
            "name": "pantheon_mask",
            "description": "Mask known secret formats and email addresses in text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "untrusted": {"type": "boolean", "description": "Block known prompt-injection phrases"},
                },
                "required": ["text"],
            },
        },
        {
            "name": "pantheon_verify",
            "description": "Check a receipt's Ed25519 and SLH-DSA signatures against the key inside it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "canonical_payload": {"type": "string"},
                    "hybrid_signature": {"type": "object"},
                },
                "required": ["canonical_payload", "hybrid_signature"],
            },
        },
        {
            "name": "pantheon_gate",
            "description": "Decide whether paired gains in [-1, 1] justify a change of a given size.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "patch_bytes": {"type": "integer", "minimum": 0},
                    "paired_gains": {"type": "array", "items": {"type": "number"}},
                    "alpha": {"type": "number"},
                    "min_gain_threshold": {"type": "number"},
                },
                "required": ["patch_bytes", "paired_gains"],
            },
        },
    ]})
}

fn call(params: &Value) -> Value {
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let outcome = match params["name"].as_str().unwrap_or_default() {
        "pantheon_mask" => parse(arguments).map(|r: MaskRequest| {
            let source = if r.untrusted {
                TrustLabel::UntrustedPeer
            } else {
                TrustLabel::OwnerVerified
            };
            json!(inspect_egress(&r.text, source, FirewallMode::StandardMask))
        }),
        "pantheon_verify" => parse(arguments).and_then(|r: Receipt| verify(&r, None)),
        "pantheon_gate" => parse(arguments).map(|r: GateRequest| json!(gate(&r))),
        name => Err(format!("unknown tool: {name}")),
    };
    let (text, is_error) = match outcome {
        Ok(value) => (value.to_string(), false),
        Err(message) => (message, true),
    };
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn parse<T: DeserializeOwned>(arguments: Value) -> Result<T, String> {
    serde_json::from_value(arguments).map_err(|e| format!("invalid arguments: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(input: &str) -> Vec<Value> {
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn answers_requests_and_ignores_notifications() {
        let replies = exchange(
            "{\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n\
             {\"method\":\"notifications/initialized\"}\n\
             {\"id\":2,\"method\":\"tools/list\"}\n\
             nonsense\n\
             {\"id\":3,\"method\":\"nope\"}\n",
        );
        assert_eq!(replies.len(), 4);
        assert_eq!(replies[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 3);
        assert_eq!(replies[2]["error"]["code"], -32700);
        assert_eq!(replies[3]["error"]["code"], -32601);
    }

    #[test]
    fn tool_failures_are_marked_as_errors() {
        let replies = exchange(
            "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"pantheon_mask\",\"arguments\":{\"text\":\"a@example.com\"}}}\n\
             {\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"pantheon_gate\",\"arguments\":{}}}\n",
        );
        assert_eq!(replies[0]["result"]["isError"], false);
        assert!(!replies[0].to_string().contains("a@example.com"));
        assert_eq!(replies[1]["result"]["isError"], true);
    }
}
