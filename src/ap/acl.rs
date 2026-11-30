// SPDX-License-Identifier: Apache-2.0

//! Station MAC allow/deny policy.

use std::path::Path;

use shuli_core::{ErrorKind, WifiError};

use crate::config::MacAddrAcl;

#[derive(Default)]
pub(crate) struct MacAcl {
    policy: MacAddrAcl,
    accept: Vec<[u8; 6]>,
    deny: Vec<[u8; 6]>,
}

impl MacAcl {
    pub(crate) fn load(
        policy: MacAddrAcl,
        accept_file: Option<&Path>,
        deny_file: Option<&Path>,
    ) -> Result<Self, WifiError> {
        Ok(Self {
            policy,
            accept: accept_file.map(parse_mac_file).transpose()?.unwrap_or_default(),
            deny: deny_file.map(parse_mac_file).transpose()?.unwrap_or_default(),
        })
    }

    pub(crate) fn allows(&self, mac: [u8; 6]) -> bool {
        match self.policy {
            MacAddrAcl::AcceptUnlessDenied => !self.deny.contains(&mac),
            MacAddrAcl::DenyUnlessAccepted => self.accept.contains(&mac),
        }
    }

    pub(crate) fn kernel_policy(&self) -> u32 {
        match self.policy {
            MacAddrAcl::AcceptUnlessDenied => 0,
            MacAddrAcl::DenyUnlessAccepted => 1,
        }
    }

    pub(crate) fn kernel_macs(&self) -> &[[u8; 6]] {
        match self.policy {
            MacAddrAcl::AcceptUnlessDenied => &self.deny,
            MacAddrAcl::DenyUnlessAccepted => &self.accept,
        }
    }

    pub(crate) fn needs_kernel_list(&self) -> bool {
        !self.kernel_macs().is_empty()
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
mod tests {
    use super::*;

    #[test]
    fn allow_and_deny_policies_use_the_selected_list() {
        let allowed = MacAcl {
            policy: MacAddrAcl::DenyUnlessAccepted,
            accept: vec![[1; 6]],
            deny: vec![[2; 6]],
        };
        assert!(allowed.allows([1; 6]));
        assert!(!allowed.allows([2; 6]));
        assert!(!allowed.allows([3; 6]));

        let denied = MacAcl {
            policy: MacAddrAcl::AcceptUnlessDenied,
            accept: vec![[1; 6]],
            deny: vec![[2; 6]],
        };
        assert!(denied.allows([1; 6]));
        assert!(!denied.allows([2; 6]));
        assert!(denied.allows([3; 6]));
    }

    #[test]
    fn mac_files_ignore_comments_and_reject_duplicates() {
        let path = std::env::temp_dir().join(format!(
            "shuli-mac-acl-{}",
            std::process::id()
        ));
        std::fs::write(&path, "# devices\n02:00:00:00:00:09\n").unwrap();
        assert_eq!(
            parse_mac_file(&path).unwrap(),
            vec![[0x02, 0, 0, 0, 0, 9]]
        );
        std::fs::write(
            &path,
            "02:00:00:00:00:09\n02:00:00:00:00:09\n",
        )
        .unwrap();
        assert!(parse_mac_file(&path).is_err());
        let _ = std::fs::remove_file(path);
    }
}
