# Shuli fuzz targets

These targets exercise protocol parsers with arbitrary bytes. They are
kept outside the workspace so ordinary builds do not need a nightly
toolchain or libFuzzer.

Install `cargo-fuzz`, then run a smoke pass from the repository root:

```sh
cargo install cargo-fuzz --locked
scripts/run-fuzz-smoke.sh 1000
```

Run one target interactively while developing:

```sh
cargo fuzz run ikev2
```

The parser wrappers behind the targets are hidden behind the `fuzzing`
crate features and are not part of the supported library API.
