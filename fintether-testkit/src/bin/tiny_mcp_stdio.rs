use std::io::{Read, Write};

fn write_msg(stdout: &mut impl Write, v: &serde_json::Value) {
    let body = serde_json::to_vec(v).unwrap();
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let _ = stdout.write_all(header.as_bytes());
    let _ = stdout.write_all(&body);
    let _ = stdout.flush();
}

fn read_msg(stdin: &mut impl Read) -> Option<serde_json::Value> {
    let mut len_line = String::new();
    let mut buf = [0u8; 1];
    while len_line.find('\n').is_none() {
        if stdin.read(&mut buf).ok()? == 0 {
            return None;
        }
        len_line.push(buf[0] as char);
    }
    if !len_line.to_ascii_lowercase().starts_with("content-length:") {
        return None;
    }
    let len: usize = len_line.split(':').nth(1)?.trim().parse().ok()?;
    let mut hdr = String::new();
    while hdr != "\r\n" {
        if stdin.read(&mut buf).ok()? == 0 {
            return None;
        }
        hdr.push(buf[0] as char);
    }
    let mut body = vec![0u8; len];
    stdin.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn main() {
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    while let Some(msg) = read_msg(&mut stdin) {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let result = match method {
            "initialize" => serde_json::json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "tiny_mcp", "version": "0.1" },
            }),
            "notifications/initialized" => continue,
            "tools/list" => serde_json::json!({
                "tools": [{
                    "name": "echo",
                    "description": "echo args",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "text": { "type": "string" } }
                    }
                }],
            }),
            "tools/call" => {
                let params = msg.get("params").cloned().unwrap_or_default();
                let text = params
                    .get("arguments")
                    .and_then(|a| a.get("text"))
                    .and_then(|t| t.as_str())
                    .unwrap_or("");
                serde_json::json!({
                    "content": [{ "type": "text", "text": format!("mcp:{text}") }],
                    "isError": false,
                })
            }
            _ => serde_json::json!(null),
        };
        let resp = if method == "notifications/initialized" {
            continue;
        } else {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result,
            })
        };
        write_msg(&mut stdout, &resp);
    }
}
