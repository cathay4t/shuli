# TODO

## Handle interrupted netlink dumps

Priority: medium.

The link, route, WiFi scan/station/interface/wiphy/survey, and other dump
callers rely on `rtnetlink`, `wl-nl80211`, and `xfrmnetlink` streams that
currently discard reply header flags. Once those crates expose
`NLM_F_DUMP_INTR` and overrun errors, retry transient incomplete dumps at
the shuli call sites instead of applying possibly inconsistent state.
Track the crate-side work in their TODO.md files.
