.PHONY: test lint bench demo demo-ok ts proto

test:
	cargo test --workspace

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings

bench:
	cargo bench -p vexrs-server --offline

demo:
	cargo run -q -p vexrs-cli -- check --demo || true
	cargo run -q -p vexrs-cli -- report --demo

demo-ok:
	cargo run -q -p vexrs-cli -- check --demo-ok

ts:
	pnpm install && pnpm -r typecheck && pnpm -r test

proto:
	buf lint
	buf generate --path examples/notes/proto
