// SPDX-License-Identifier: Apache-2.0

//! Station MAC allow/deny policy.

use std::path::Path;

use shuli_core::{ErrorKind, WifiError};

use crate::config::ApMacAddrAcl;

#[derive(Default)]
pub(crate) struct MacAcl {
    policy: ApMacAddrAcl,
    accept: Vec<[u8; 6]>,
    deny: Vec<[u8; 6]>,
}

impl MacAcl {
    pub(crate) fn load(
        policy: ApMacAddrAcl,
        accept_file: Option<&Path>,
        deny_file: Option<&Path>,
    ) -> Result<Self, WifiError> {
        Ok(Self {
            policy,
            accept: accept_file
                .map(parse_mac_file)
                .transpose()?
                .unwrap_or_default(),
            deny: deny_file
                .map(parse_mac_file)
                .transpose()?
                .unwrap_or_default(),
        })
    }

    pub(crate) fn allows(&self, mac: [u8; 6]) -> bool {
        if self.accept.contains(&mac) {
            return true;
        }
        if self.deny.contains(&mac) {
            return false;
        }
        matches!(self.policy, ApMacAddrAcl::AcceptUnlessDenied)
    }

    /// The equivalent kernel ACL, if one can be expressed without
    /// contradicting the accept-list precedence used by hostapd.
    pub(crate) fn kernel_acl(&self) -> Option<(u32, Vec<[u8; 6]>)> {
        let (policy, macs) = match self.policy {
            ApMacAddrAcl::AcceptUnlessDenied => (
                0,
                self.deny
                    .iter()
                    .copied()
                    .filter(|mac| !self.accept.contains(mac))
                    .collect(),
            ),
            ApMacAddrAcl::DenyUnlessAccepted => (1, self.accept.clone()),
        };
        if macs.is_empty() {
            None
        } else {
            Some((policy, macs))
        }
    }
}

fn parse_mac_file(path: &Path) -> Result<Vec<[u8; 6]>, WifiError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        WifiError::new(
            ErrorKind::InvalidConfig,
            format!("failed to read MAC list {}: {e}", path.display()),
        )
    })?;
    let mut macs = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mac = parse_mac(line).map_err(|e| {
            WifiError::new(
                ErrorKind::InvalidConfig,
                format!("{}:{}: {e}", path.display(), index + 1),
            )
        })?;
        if macs.contains(&mac) {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "{}:{}: duplicate MAC {line}",
                    path.display(),
                    index + 1
                ),
            ));
        }
        macs.push(mac);
    }
    Ok(macs)
}

fn parse_mac(value: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address {value}"));
    }
    let mut mac = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        mac[index] = u8::from_str_radix(part, 16)
            .map_err(|e| format!("invalid MAC address {value}: {e}"))?;
    }
    Ok(mac)
}

#[cfg(test)]
#[path = "unit_tests/acl.rs"]
mod unit_tests;
