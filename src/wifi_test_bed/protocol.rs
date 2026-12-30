// SPDX-License-Identifier: Apache-2.0

use std::{io, net::SocketAddr, path::Path};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
};

pub(crate) const PROTOCOL_VERSION: u64 = 1;
const MAX_PROTOCOL_MESSAGE_BYTES: usize = 1024 * 1024;

pub(crate) struct Connection {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    peer: SocketAddr,
}

impl Connection {
    pub(crate) fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        let peer = stream.peer_addr()?;
        let (reader, writer) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(reader),
            writer,
            peer,
        })
    }

    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub(crate) async fn send(&mut self, message: Value) -> io::Result<()> {
        let mut line = serde_json::to_vec(&message).map_err(|error| {
            io::Error::new(io::ErrorKind::InvalidData, error)
        })?;
        line.push(b'\n');
        self.writer.write_all(&line).await
    }

    pub(crate) async fn recv(&mut self) -> Result<Value, String> {
        let mut line = Vec::new();
        loop {
            let buf = self.reader.fill_buf().await.map_err(|error| {
                format!("failed to read protocol message: {error}")
            })?;
            if buf.is_empty() {
                return Err("peer closed the control connection".to_string());
            }
            let (used, complete) = match buf.iter().position(|&b| b == b'\n') {
                Some(position) => (position + 1, true),
                None => (buf.len(), false),
            };
            if line.len() + used > MAX_PROTOCOL_MESSAGE_BYTES {
                return Err(format!(
                    "protocol message exceeds {MAX_PROTOCOL_MESSAGE_BYTES} \
                     bytes"
                ));
            }
            line.extend_from_slice(&buf[..used]);
            self.reader.consume(used);
            if complete {
                break;
            }
        }
        serde_json::from_slice(&line)
            .map_err(|error| format!("invalid protocol message: {error}"))
    }
}

pub(crate) fn message(kind: &str) -> serde_json::Map<String, Value> {
    let mut value = serde_json::Map::new();
    value.insert("type".to_string(), json!(kind));
    value
}

pub(crate) fn status(
    case: &str,
    state: &str,
    extra: serde_json::Map<String, Value>,
) -> Value {
    let mut value = message("status");
    value.insert("case".to_string(), json!(case));
    value.insert("state".to_string(), json!(state));
    value.extend(extra);
    Value::Object(value)
}

pub(crate) fn error(case: &str, error: impl Into<String>) -> Value {
    let mut value = message("error");
    value.insert("case".to_string(), json!(case));
    value.insert("error".to_string(), json!(error.into()));
    Value::Object(value)
}

pub(crate) fn field_str<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

pub(crate) fn field_u64(value: &Value, name: &str) -> Option<u64> {
    value.get(name).and_then(Value::as_u64)
}

pub(crate) fn field_bool(value: &Value, name: &str) -> bool {
    value.get(name).and_then(Value::as_bool).unwrap_or(false)
}

pub(crate) fn field_value<'a>(
    value: &'a Value,
    name: &str,
) -> Option<&'a Value> {
    value.get(name)
}

pub(crate) fn json_lines(path: &Path, value: &Value) {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{value}");
    }
}

pub(crate) fn ensure_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|error| {
        format!("failed to create directory {}: {error}", path.display())
    })
}

#[cfg(test)]
#[path = "unit_tests/protocol.rs"]
mod unit_tests;
