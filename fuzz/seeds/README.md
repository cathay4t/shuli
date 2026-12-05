# Fuzz seed corpus

The smoke runner copies these inputs into `fuzz/corpus/<target>/` before
starting each target. They are deliberately minimal valid prefixes so
libFuzzer reaches the length and type checks quickly.
