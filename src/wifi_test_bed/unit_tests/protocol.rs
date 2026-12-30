// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn recv_rejects_oversized_protocol_lines() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut line = vec![b'a'; MAX_PROTOCOL_MESSAGE_BYTES + 2];
        line.push(b'\n');
        stream.write_all(&line).await.unwrap();
    });
    let (stream, _) = listener.accept().await.unwrap();
    let mut connection = Connection::new(stream).unwrap();
    let error = connection.recv().await.unwrap_err();
    assert!(error.contains("exceeds"), "{error}");
    client.await.unwrap();
}

#[test]
fn status_message_has_machine_readable_fields() {
    let message = status(
        "open",
        "data_ready",
        [("bssid".to_string(), json!("02:00:00:00:00:01"))]
            .into_iter()
            .collect(),
    );
    assert_eq!(field_str(&message, "type"), Some("status"));
    assert_eq!(field_str(&message, "case"), Some("open"));
    assert_eq!(field_str(&message, "state"), Some("data_ready"));
    assert_eq!(field_str(&message, "bssid"), Some("02:00:00:00:00:01"));
}
