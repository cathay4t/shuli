// SPDX-License-Identifier: Apache-2.0

//! Line-oriented control protocol used by `shuli-apctl` and the tests.
//!
//! Request:  one command per line, e.g. `status` or
//!           `disassociate 02:00:00:00:00:01 reason=4`.
//! Response: `OK <text>` or `ERR <text>`.

use std::path::Path;

use shuli_core::{ErrorKind, WifiError};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

/// Command understood by `shuli-apd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApControlRequest {
    /// Report the running BSSes.
    Status,
    /// Stop beaconing on a BSS (all BSSes when `None`).
    Disable(Option<String>),
    /// Re-start beaconing on a BSS (all stopped BSSes when `None`).
    Enable(Option<String>),
    /// Send a Deauthentication frame and drop a station.
    Disassociate { mac: [u8; 6], reason: u16 },
    /// Flush the PMKSA cache.
    PmksaFlush(Option<String>),
    /// Start an SA Query for a station.
    SaQuery([u8; 6]),
    /// Send a BSS Transition Management Request.
    BssTmReq { mac: [u8; 6], args: Vec<String> },
    /// Shut the daemon down.
    Stop,
}

/// Parsed control request and its textual response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApControlResponse {
    pub ok: bool,
    pub message: String,
}

impl ApControlRequest {
    /// Parse one request line. Commands are case-insensitive so the
    /// hostapd_cli spelling (`DISASSOCIATE`, `DISABLE`, ...) works too.
    pub fn parse(line: &str) -> Result<Self, WifiError> {
        let line = line.trim();
        let mut parts = line.split_whitespace();
        let command = parts
            .next()
            .ok_or_else(|| invalid("empty control command"))?
            .to_ascii_lowercase();
        match command.as_str() {
            "status" => Ok(Self::Status),
            "stop" | "terminate" | "quit" => Ok(Self::Stop),
            "disable" => Ok(Self::Disable(parts.next().map(str::to_string))),
            "enable" => Ok(Self::Enable(parts.next().map(str::to_string))),
            "pmksa_flush" | "pmksa-flush" | "flush_pmksa" => {
                Ok(Self::PmksaFlush(parts.next().map(str::to_string)))
            }
            "disassociate" | "deauthenticate" => {
                let mac = parts
                    .next()
                    .ok_or_else(|| invalid("disassociate needs a MAC"))?;
                let mac = parse_mac(mac)?;
                let mut reason = 1u16;
                for arg in parts {
                    if let Some(value) = arg.strip_prefix("reason=") {
                        reason = value.parse().map_err(|e| {
                            invalid(&format!("invalid reason={value}: {e}"))
                        })?;
                    }
                }
                Ok(Self::Disassociate { mac, reason })
            }
            "sa_query" | "sa-query" => {
                let mac = parts
                    .next()
                    .ok_or_else(|| invalid("sa_query needs a MAC"))?;
                Ok(Self::SaQuery(parse_mac(mac)?))
            }
            "bss_tm_req" | "bss-tm-req" => {
                let mac = parts
                    .next()
                    .ok_or_else(|| invalid("bss_tm_req needs a MAC"))?;
                Ok(Self::BssTmReq {
                    mac: parse_mac(mac)?,
                    args: parts.map(str::to_string).collect(),
                })
            }
            other => Err(invalid(&format!("unknown control command {other}"))),
        }
    }
}

fn parse_mac(value: &str) -> Result<[u8; 6], WifiError> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(invalid(&format!("invalid MAC address {value}")));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16).map_err(|e| {
            invalid(&format!("invalid MAC address {value}: {e}"))
        })?;
    }
    Ok(mac)
}

fn invalid(message: &str) -> WifiError {
    WifiError::new(ErrorKind::InvalidConfig, message.to_string())
}

/// A connected control client (used by `shuli-apctl`).
pub struct ApControlClient {
    stream: BufReader<UnixStream>,
}

impl ApControlClient {
    /// Connect to the daemon control socket.
    pub async fn connect(path: &Path) -> Result<Self, WifiError> {
        let stream = UnixStream::connect(path).await.map_err(|e| {
            WifiError::new(
                ErrorKind::Io,
                format!("failed to connect to {}: {e}", path.display()),
            )
        })?;
        Ok(Self {
            stream: BufReader::new(stream),
        })
    }

    /// Send one request and read the textual response.
    pub async fn request(
        &mut self,
        request: &ApControlRequest,
    ) -> Result<ApControlResponse, WifiError> {
        let line = format_request(request);
        {
            let stream = self.stream.get_mut();
            stream.write_all(line.as_bytes()).await.map_err(io_err)?;
            stream.write_all(b"\n").await.map_err(io_err)?;
        }
        let mut response = String::new();
        self.stream.read_line(&mut response).await.map_err(io_err)?;
        parse_response(&response)
    }
}

fn io_err(e: std::io::Error) -> WifiError {
    WifiError::new(ErrorKind::Io, e.to_string())
}

/// Format a request for the wire.
pub fn format_request(request: &ApControlRequest) -> String {
    match request {
        ApControlRequest::Status => "status".to_string(),
        ApControlRequest::Disable(target) => {
            format!("disable{}", target_arg(target))
        }
        ApControlRequest::Enable(target) => {
            format!("enable{}", target_arg(target))
        }
        ApControlRequest::Disassociate { mac, reason } => {
            format!("disassociate {} reason={reason}", format_mac(*mac))
        }
        ApControlRequest::PmksaFlush(target) => {
            format!("pmksa_flush{}", target_arg(target))
        }
        ApControlRequest::SaQuery(mac) => {
            format!("sa_query {}", format_mac(*mac))
        }
        ApControlRequest::BssTmReq { mac, args } => {
            let mut line = format!("bss_tm_req {}", format_mac(*mac));
            for arg in args {
                line.push(' ');
                line.push_str(arg);
            }
            line
        }
        ApControlRequest::Stop => "stop".to_string(),
    }
}

fn target_arg(target: &Option<String>) -> String {
    target.as_ref().map(|t| format!(" {t}")).unwrap_or_default()
}

/// Format a MAC address for the wire.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn parse_response(line: &str) -> Result<ApControlResponse, WifiError> {
    let line = line.trim();
    if let Some(message) = line.strip_prefix("OK") {
        return Ok(ApControlResponse {
            ok: true,
            message: message.trim().to_string(),
        });
    }
    if let Some(message) = line.strip_prefix("ERR") {
        return Ok(ApControlResponse {
            ok: false,
            message: message.trim().to_string(),
        });
    }
    Err(invalid(&format!("malformed control response: {line}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hostapd_style_commands() {
        assert_eq!(
            ApControlRequest::parse("DISASSOCIATE 02:00:00:00:00:01 reason=4")
                .unwrap(),
            ApControlRequest::Disassociate {
                mac: [0x02, 0, 0, 0, 0, 1],
                reason: 4,
            }
        );
        assert_eq!(
            ApControlRequest::parse("DISABLE").unwrap(),
            ApControlRequest::Disable(None)
        );
        assert_eq!(
            ApControlRequest::parse("PMKSA_FLUSH").unwrap(),
            ApControlRequest::PmksaFlush(None)
        );
        assert_eq!(
            ApControlRequest::parse(
                "BSS_TM_REQ 02:00:00:00:00:01 pref=1 \
                 neighbor=02:00:00:00:03:00,0,81,1,10"
            )
            .unwrap(),
            ApControlRequest::BssTmReq {
                mac: [0x02, 0, 0, 0, 0, 1],
                args: vec![
                    "pref=1".to_string(),
                    "neighbor=02:00:00:00:03:00,0,81,1,10".to_string()
                ],
            }
        );
    }

    #[test]
    fn request_roundtrip() {
        let requests = [
            ApControlRequest::Status,
            ApControlRequest::Disable(Some("wifi_ap".to_string())),
            ApControlRequest::Enable(None),
            ApControlRequest::Disassociate {
                mac: [0x02, 0, 0, 0, 0, 1],
                reason: 4,
            },
            ApControlRequest::PmksaFlush(None),
            ApControlRequest::SaQuery([0x02, 0, 0, 0, 0, 1]),
            ApControlRequest::Stop,
        ];
        for request in requests {
            let line = format_request(&request);
            assert_eq!(ApControlRequest::parse(&line).unwrap(), request);
        }
    }
}
