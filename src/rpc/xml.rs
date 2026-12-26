use super::Server;
use anyhow::{bail, ensure, Context, Result};
use roxmltree::Node;
use serde_json::{json, Value};

fn read(node: Node<'_, '_>, depth: usize) -> Result<Value> {
    ensure!(depth < 32, "XML-RPC nesting too deep");
    let Some(v) = node.children().find(Node::is_element) else {
        return Ok(json!(node.text().unwrap_or("")));
    };
    let text = v.text().unwrap_or("");
    match v.tag_name().name() {
        "string" | "base64" => Ok(json!(text)),
        "i4" | "int" | "i8" => Ok(json!(text.trim().parse::<i64>()?)),
        "boolean" => Ok(json!(text == "1")),
        "array" => {
            let values = v
                .children()
                .filter(|n| n.has_tag_name("data"))
                .flat_map(|n| n.children())
                .filter(|n| n.has_tag_name("value"))
                .map(|n| read(n, depth + 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(Value::Array(values))
        }
        "struct" => {
            let mut map = serde_json::Map::new();
            for member in v.children().filter(|n| n.has_tag_name("member")) {
                let name = member
                    .children()
                    .find(|n| n.has_tag_name("name"))
                    .and_then(|n| n.text())
                    .context("missing name")?;
                let value = member
                    .children()
                    .find(|n| n.has_tag_name("value"))
                    .context("missing value")?;
                map.insert(name.to_owned(), read(value, depth + 1)?);
            }
            Ok(Value::Object(map))
        }
        _ => bail!("unsupported XML-RPC type"),
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn encode(v: &Value) -> String {
    let inner = match v {
        Value::Object(obj) => {
            let mut items = String::new();
            for (k, v) in obj {
                items.push_str(&format!(
                    "<member><name>{}</name>{}</member>",
                    escape(k),
                    encode(v)
                ));
            }
            format!("<struct>{items}</struct>")
        }
        Value::Array(values) => {
            let data = values.iter().map(encode).collect::<String>();
            format!("<array><data>{data}</data></array>")
        }
        Value::Number(n) => format!("<int>{n}</int>"),
        Value::Bool(b) => format!("<boolean>{}</boolean>", u8::from(*b)),
        _ => format!("<string>{}</string>", escape(v.as_str().unwrap_or(""))),
    };
    format!("<value>{inner}</value>")
}

fn parse(server: &Server, xml: &str) -> Result<Value> {
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("methodCall"), "missing methodCall");
    let name = root
        .children()
        .find(|n| n.has_tag_name("methodName"))
        .and_then(|n| n.text())
        .context("missing methodName")?;
    let args = root
        .children()
        .filter(|n| n.has_tag_name("params"))
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("param"))
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("value"))
        .map(|n| read(n, 0))
        .collect::<Result<Vec<_>>>()?;
    server.dispatch(name, &args, false)
}

pub(super) fn call(server: &Server, xml: &str) -> String {
    let body = match parse(server, xml) {
        Ok(v) => format!("<params><param>{}</param></params>", encode(&v)),
        Err(e) => format!(
            "<fault>{}</fault>",
            encode(&json!({"faultCode":1,"faultString":e.to_string()}))
        ),
    };
    format!("<?xml version=\"1.0\"?><methodResponse>{body}</methodResponse>")
}
