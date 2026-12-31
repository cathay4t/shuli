# Third-party notices

Shuli is licensed under the Apache License, Version 2.0. It links
third-party Rust crates whose exact versions are pinned in `Cargo.lock`.
Each dependency remains under its own copyright and license; refer to the
crate source or its packaged license file for the authoritative text.

Direct dependencies include crates from the rust-netlink project (MIT),
Tokio (MIT), rustls (MIT/Apache-2.0/ISC), aws-lc-rs (ISC/Apache-2.0),
ring (ISC-style), and the RustCrypto hash, MAC, cipher, and bigint crates
(MIT/Apache-2.0). The Linux kernel UAPI descriptions used by the netlink
crates are not redistributed here.

`wireless-regdb`, when installed on the target system, is an external
regulatory database provided by its own package. It is not part of a
shuli binary distribution.

If you redistribute compiled binaries, include the license texts for the
dependencies you link, as required by their respective licenses.
