## Summary

<!-- Describe what changed and why. -->

## PR Checklist

- [ ] For security fixes, a failing test was written first.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` pass.
- [ ] `pnpm -r typecheck && pnpm -r test && pnpm -r build` pass (when touching TypeScript).
- [ ] `cargo run -q -p vexrs-cli --locked -- check --report` passes.
- [ ] An ADR in `docs/adr/` was created or updated if an architectural decision changed.
- [ ] Relevant documentation and `CHANGELOG.md` were updated.
- [ ] Every commit has `Signed-off-by` (`git commit -s`, DCO 1.1).
- [ ] No secrets, no unguarded `unwrap()` on request paths, and no broad `#[allow]`.
