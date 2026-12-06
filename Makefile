.PHONY: check check-integration

check:
	cargo fmt --all -- --check
	cargo test --workspace --lib --bins

check-integration:
	sudo env "PATH=$$PATH" "HOME=$$HOME" \
		"CARGO_HOME=$${CARGO_HOME:-$$HOME/.cargo}" \
		"RUSTUP_HOME=$${RUSTUP_HOME:-$$HOME/.rustup}" \
		cargo test -p shuli-wired --lib --features wired-integration-tests
	sudo env "PATH=$$PATH" "HOME=$$HOME" \
		"CARGO_HOME=$${CARGO_HOME:-$$HOME/.cargo}" \
		"RUSTUP_HOME=$${RUSTUP_HOME:-$$HOME/.rustup}" \
		cargo test -p shuli-wifi --lib --features hwsim-tests
	sudo env "PATH=$$PATH" "HOME=$$HOME" \
		"SHULI_TEST_KEEP=$${SHULI_TEST_KEEP:-}" \
		"SHULI_TEST_RUN_DIR=$${SHULI_TEST_RUN_DIR:-}" \
		pytest -q tests
