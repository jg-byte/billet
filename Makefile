# SPDX-License-Identifier: Apache-2.0

MUSL_TARGET ?= $(shell uname -m)-unknown-linux-musl

.PHONY: build build-static test test-musl check check-examples kani miri asan clean

build:
	cargo build --locked

build-static:
	cargo build --release --locked --target $(MUSL_TARGET)

test:
	cargo test --locked

test-musl:
	cargo test --locked --target $(MUSL_TARGET)

check:
	cargo clippy --locked --all-targets -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --lib

check-examples:
	for spec in examples/*.json; do \
		for arch in x86_64 aarch64; do \
			cargo run --locked -q -- --check-spec "$$spec" --arch "$$arch" >/dev/null || exit 1; \
		done; \
	done

kani:
	./scripts/kani.sh

miri:
	MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check" \
		cargo +nightly miri test --locked --lib

asan:
	RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --locked --lib --target "$$(rustc -vV | awk '/host:/ { print $$2 }')"

clean:
	rm -rf target
