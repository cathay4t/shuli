// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn resolv_conf_uses_a_single_search_directive() {
    let dns = DnsConfig {
        nameservers: vec!["192.0.2.1".to_string(), "2001:db8::1".to_string()],
        searches: vec!["corp.example".to_string(), "lab.example".to_string()],
    };
    let rendered = render_resolv_conf(&dns);
    assert_eq!(rendered.matches("search ").count(), 1, "{rendered}");
    assert!(
        rendered.contains("search corp.example lab.example\n"),
        "{rendered}"
    );
    assert!(rendered.contains("nameserver 192.0.2.1\n"));
    assert!(rendered.contains("nameserver 2001:db8::1\n"));
    assert_eq!(render_resolv_conf(&DnsConfig::default()), String::new());
}
