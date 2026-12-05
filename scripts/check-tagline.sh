#!/usr/bin/env bash
set -euo pipefail

TAG="Verified EXposure Rules for Services"
EXCL=(--exclude-dir=node_modules --exclude-dir=target --exclude-dir=.git --exclude-dir=.archive)

# 1) Nenhuma variação de grafia (singular, "Exposition", caixa diferente do EX).
if grep -rniE "verified exposure rules for services" "${EXCL[@]}" \
    --include=*.md --include=*.rs --include=*.toml --include=*.json --include=*.proto . \
    | grep -vF "$TAG"; then
  echo "ERRO: grafia do slogan fora do padrão (esperado: $TAG)"; exit 1
fi
if grep -rniE "verified exposition rules|verified exposure rules? for service([^s]|$)|verified exposure rule for services" \
    "${EXCL[@]}" --include=*.md --include=*.rs --include=*.toml --include=*.json --include=*.proto .; then
  echo "ERRO: variação incorreta do slogan"; exit 1
fi

# 2) A grafia exata existe nos lugares de identidade.
for f in \
  README.md \
  README.pt-BR.md \
  crates/vexrs-core/src/lib.rs \
  crates/vexrs-core/Cargo.toml \
  crates/vexrs-policy/Cargo.toml \
  cli/Cargo.toml \
  proto/vexrs/policy/v1/policy.proto \
  package.json \
  packages/client/package.json \
  packages/react/package.json \
  docs/QUICKSTART.md \
  docs/architecture/README.md; do
  grep -qF "$TAG" "$f" || { echo "ERRO: slogan ausente em $f"; exit 1; }
done
echo "slogan ok"
