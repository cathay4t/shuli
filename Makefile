.PHONY: check check-integration

# Keep root-owned integration builds out of target/debug, which is also used
# by unprivileged builds and the pytest harness.
ROOT_CARGO_TARGET_DIR ?= $(CURDIR)/target/root-integration

check:
	cargo fmt --all -- --check
	cargo test --workspace --lib --bins

check-integration:
	cargo build -p shulid -p shuli-apd
	sudo env "PATH=$$PATH" "HOME=$$HOME" \
		"CARGO_HOME=$${CARGO_HOME:-$$HOME/.cargo}" \
		"RUSTUP_HOME=$${RUSTUP_HOME:-$$HOME/.rustup}" \
		"CARGO_TARGET_DIR=$(ROOT_CARGO_TARGET_DIR)" \
		cargo test -p shuli-wired --lib --features wired-integration-tests
	sudo env "PATH=$$PATH" "HOME=$$HOME" \
		"CARGO_HOME=$${CARGO_HOME:-$$HOME/.cargo}" \
		"RUSTUP_HOME=$${RUSTUP_HOME:-$$HOME/.rustup}" \
		"CARGO_TARGET_DIR=$(ROOT_CARGO_TARGET_DIR)" \
		cargo test -p shuli-wifi --lib --features hwsim-tests
	sudo env "PATH=$$PATH" "HOME=$$HOME" \
		"SHULI_TEST_KEEP=$${SHULI_TEST_KEEP:-}" \
		"SHULI_TEST_RUN_DIR=$${SHULI_TEST_RUN_DIR:-}" \
		pytest -q tests
