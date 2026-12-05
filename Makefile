.PHONY: check check-integration

check:
	cargo fmt --all -- --check
	cargo test --workspace --lib --bins

check-integration:
	sudo -E cargo test -p shuli-wired --lib --features wired-integration-tests
	sudo -E cargo test -p shuli-wifi --lib --features hwsim-tests
	sudo -E pytest -q tests/test_interop.py
