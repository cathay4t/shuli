.PHONY: check

check:
	cargo fmt --all -- --check
	RUST_TEST_THREADS=1 cargo test --workspace
