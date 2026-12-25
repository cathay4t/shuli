// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn allow_and_deny_policies_use_the_selected_list() {
    let allowed = MacAcl {
        policy: ApMacAddrAcl::DenyUnlessAccepted,
        accept: vec![[1; 6]],
        deny: vec![[2; 6]],
    };
    assert!(allowed.allows([1; 6]));
    assert!(!allowed.allows([2; 6]));
    assert!(!allowed.allows([3; 6]));

    let denied = MacAcl {
        policy: ApMacAddrAcl::AcceptUnlessDenied,
        accept: vec![[1; 6]],
        deny: vec![[2; 6]],
    };
    assert!(denied.allows([1; 6]));
    assert!(!denied.allows([2; 6]));
    assert!(denied.allows([3; 6]));
}

#[test]
fn accept_list_overrides_both_default_policies() {
    let denied_by_default = MacAcl {
        policy: ApMacAddrAcl::AcceptUnlessDenied,
        accept: vec![[1; 6]],
        deny: vec![[1; 6], [2; 6]],
    };
    assert!(denied_by_default.allows([1; 6]));
    assert!(!denied_by_default.allows([2; 6]));
    assert!(denied_by_default.allows([3; 6]));
    assert_eq!(denied_by_default.kernel_acl(), Some((0, vec![[2; 6]])));

    let allowed_by_default = MacAcl {
        policy: ApMacAddrAcl::DenyUnlessAccepted,
        accept: vec![[1; 6]],
        deny: vec![[1; 6]],
    };
    assert!(allowed_by_default.allows([1; 6]));
    assert_eq!(allowed_by_default.kernel_acl(), Some((1, vec![[1; 6]])));
}

#[test]
fn mac_files_ignore_comments_and_reject_duplicates() {
    let path = std::env::temp_dir()
        .join(format!("shuli-mac-acl-{}", std::process::id()));
    std::fs::write(&path, "# devices\n02:00:00:00:00:09\n").unwrap();
    assert_eq!(parse_mac_file(&path).unwrap(), vec![[0x02, 0, 0, 0, 0, 9]]);
    std::fs::write(&path, "02:00:00:00:00:09\n02:00:00:00:00:09\n").unwrap();
    assert!(parse_mac_file(&path).is_err());
    let _ = std::fs::remove_file(path);
}
