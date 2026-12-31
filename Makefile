# SPDX-License-Identifier: Apache-2.0

MUSL_TARGET ?= $(shell uname -m)-unknown-linux-musl

.PHONY: build build-static test test-root test-musl check lint doc check-examples kani miri asan clean

build:
	cargo build --locked

build-static:
	cargo build --release --locked --target $(MUSL_TARGET)

test:
	@$(CARGO_TEST_REPORT) cargo test --locked

# On a disposable machine only: runs every test as root, or those matching TEST.
test-root: export TEST_REPORT_TITLE = Tests as root
test-root: export TEST_REPORT_RERUN = make test-root TEST={test}
test-root:
	CARGO_TARGET_$(shell echo $(MUSL_TARGET) | tr a-z- A-Z_)_RUNNER='bash scripts/as-root.sh' \
		$(CARGO_TEST_REPORT) cargo test --locked --target $(MUSL_TARGET) $(TEST)

test-musl:
	cargo test --locked --target $(MUSL_TARGET)

check: lint doc

lint:
	cargo clippy --locked --all-targets -- -D warnings

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --lib

check-examples:
	@cargo build --locked -q; failed=0; \
	for spec in examples/*.json; do \
		for arch in x86_64 aarch64; do \
			if cargo run --locked -q -- --check-spec "$$spec" --arch "$$arch" >/dev/null; \
			then echo "ok      $$spec ($$arch)"; \
			else echo "FAILED  $$spec ($$arch)"; failed=1; fi; \
		done; \
	done; exit $$failed

kani:
	./scripts/kani.sh

miri:
	MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check" \
		cargo +nightly miri test --locked --lib

asan:
	RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --locked --lib --target "$$(rustc -vV | awk '/host:/ { print $$2 }')"

clean:
	rm -rf target
