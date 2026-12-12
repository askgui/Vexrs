#!/usr/bin/env bash
set -euo pipefail

# Publicação ordenada das crates Vexrs no crates.io.
# Modo padrão: --dry-run (simulado). Use --execute para publicar de verdade.

MODE="dry-run"
FROM_CRATE=""
MAX_RETRIES=5
DEFAULT_RATE_LIMIT_WAIT=60

CRATES=(
  vexrs-core
  vexrs-policy
  vexrs-errors-derive
  vexrs-errors
  vexrs-build
  vexrs-store
  vexrs-outbox
  vexrs-server
  vexrs-testing
  vexrs-store-postgres
  vexrs-store-redis
  vexrs-cedar
  vexrs-loadtest
  vexrs-cli
  vexrs
)

usage() {
  cat <<'EOF'
Uso: bash scripts/publish-crates.sh [--dry-run | --execute] [--from <crate>]

Opções:
  --dry-run        Valida pacotes e simula a publicação (padrão).
  --execute        Publica de fato no crates.io (exige CARGO_REGISTRY_TOKEN).
  --from <crate>   Retoma a execução a partir do crate especificado.
  -h, --help       Mostra esta ajuda.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --execute)
      MODE="execute"
      shift
      ;;
    --from)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "ERRO: --from exige o nome do crate." >&2
        exit 2
      fi
      FROM_CRATE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERRO: argumento desconhecido: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -n "$FROM_CRATE" ]]; then
  found=0
  for c in "${CRATES[@]}"; do
    if [[ "$c" == "$FROM_CRATE" ]]; then
      found=1
      break
    fi
  done
  if [[ "$found" -eq 0 ]]; then
    echo "ERRO: crate desconhecido em --from: $FROM_CRATE" >&2
    exit 2
  fi
fi

if [[ "$MODE" == "execute" ]]; then
  if [[ -z "${CARGO_REGISTRY_TOKEN:-}" ]]; then
    echo "ERRO: CARGO_REGISTRY_TOKEN não está definido. Defina a variável de ambiente antes de usar --execute." >&2
    exit 1
  fi
fi

crate_version() {
  local crate="$1"
  cargo metadata --no-deps --format-version=1 --locked | python3 -c "
import json, sys
data = json.load(sys.stdin)
for pkg in data['packages']:
    if pkg['name'] == '$crate':
        print(pkg['version'])
        sys.exit(0)
sys.exit(1)
" 2>/dev/null || python -c "
import json, sys
data = json.load(sys.stdin)
for pkg in data['packages']:
    if pkg['name'] == '$crate':
        print(pkg['version'])
        sys.exit(0)
sys.exit(1)
" < <(cargo metadata --no-deps --format-version=1 --locked)
}

is_already_published() {
  local crate="$1"
  local version="$2"
  command -v curl >/dev/null 2>&1 || return 1
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' \
    -A "vexrs-publish-script" \
    "https://crates.io/api/v1/crates/${crate}/${version}" || true)"
  [[ "$code" == "200" ]]
}

extract_wait_seconds() {
  local text="$1"
  local secs=""
  if [[ "$text" =~ ([Rr]etry-[Aa]fter:?[[:space:]]*)([0-9]+) ]]; then
    secs="${BASH_REMATCH[2]}"
  elif [[ "$text" =~ ([Ww]ait|[Tt]ry[[:space:]]+again[[:space:]]+(in|after))[[:space:]]+([0-9]+)[[:space:]]*(s|sec|seconds?) ]]; then
    secs="${BASH_REMATCH[3]}"
  fi
  if [[ -n "$secs" && "$secs" -gt 0 ]]; then
    echo "$secs"
  else
    echo "$DEFAULT_RATE_LIMIT_WAIT"
  fi
}

PUBLISHED=()
SKIPPED=()
PENDING=("${CRATES[@]}")

remove_from_pending() {
  local target="$1"
  local next=()
  for item in "${PENDING[@]}"; do
    if [[ "$item" != "$target" ]]; then
      next+=("$item")
    fi
  done
  PENDING=("${next[@]}")
}

print_summary() {
  echo ""
  echo "=== Resumo (${MODE}) ==="
  echo "Publicados (${#PUBLISHED[@]}): ${PUBLISHED[*]:-nenhum}"
  echo "Pulados    (${#SKIPPED[@]}): ${SKIPPED[*]:-nenhum}"
  echo "Pendentes  (${#PENDING[@]}): ${PENDING[*]:-nenhum}"
}

if [[ "$MODE" == "dry-run" ]]; then
  echo "[dry-run] Validando lista de arquivos de todos os crates (--locked)..."
  started=0
  [[ -z "$FROM_CRATE" ]] && started=1
  for crate in "${CRATES[@]}"; do
    if [[ "$started" -eq 0 ]]; then
      if [[ "$crate" == "$FROM_CRATE" ]]; then
        started=1
      else
        SKIPPED+=("$crate")
        remove_from_pending "$crate"
        continue
      fi
    fi
    echo "[dry-run] cargo package --list -p $crate --locked"
    cargo package --list -p "$crate" --locked >/dev/null
  done

  echo "[dry-run] Validando árvore de publicação com cargo publish --workspace --dry-run --locked..."
  set +e
  dry_out="$(cargo publish --workspace --dry-run --locked 2>&1)"
  dry_status=$?
  set -e
  if [[ "$dry_status" -eq 0 ]]; then
    echo "$dry_out"
    for crate in "${CRATES[@]}"; do
      remove_from_pending "$crate"
      PUBLISHED+=("$crate (simulado)")
    done
  elif grep -qiE "failed to update registry|SEC_E_UNTRUSTED_ROOT|Could not resolve|SSL|curl failed" <<<"$dry_out"; then
    echo "[dry-run] AVISO: índice do crates.io inacessível; validando apenas as crates-folha offline com cargo package (a árvore completa NÃO foi validada)..." >&2
    for leaf in vexrs-core vexrs-policy vexrs-errors-derive; do
      echo "[dry-run] cargo package -p $leaf --locked --offline"
      cargo package -p "$leaf" --locked --offline >/dev/null
    done
    echo "[dry-run] Ordem planejada para --execute: ${CRATES[*]}"
  else
    echo "$dry_out" >&2
    exit "$dry_status"
  fi

  print_summary
  exit 0
fi

started=0
[[ -z "$FROM_CRATE" ]] && started=1

for crate in "${CRATES[@]}"; do
  if [[ "$started" -eq 0 ]]; then
    if [[ "$crate" == "$FROM_CRATE" ]]; then
      started=1
    else
      SKIPPED+=("$crate")
      remove_from_pending "$crate"
      continue
    fi
  fi

  version="$(crate_version "$crate")"
  echo "==> Processando ${crate} v${version}..."

  if is_already_published "$crate" "$version"; then
    echo "    [skip] ${crate} v${version} já existe no crates.io."
    SKIPPED+=("$crate")
    remove_from_pending "$crate"
    continue
  fi

  attempt=1
  while true; do
    set +e
    pub_out="$(cargo publish -p "$crate" --locked 2>&1)"
    pub_status=$?
    set -e

    if [[ "$pub_status" -eq 0 ]]; then
      echo "$pub_out"
      PUBLISHED+=("$crate")
      remove_from_pending "$crate"
      sleep 2
      break
    fi

    if grep -qiE "already exists|is already uploaded" <<<"$pub_out"; then
      echo "    [skip] ${crate} v${version} já publicado (crates.io)."
      SKIPPED+=("$crate")
      remove_from_pending "$crate"
      break
    fi

    if grep -qiE "429|Too Many Requests|rate.?limit" <<<"$pub_out"; then
      if [[ "$attempt" -ge "$MAX_RETRIES" ]]; then
        echo "$pub_out" >&2
        echo "ERRO: limite de taxa (HTTP 429) persistente ao publicar ${crate}." >&2
        echo "Retome com: bash scripts/publish-crates.sh --execute --from ${crate}" >&2
        print_summary
        exit 1
      fi
      wait_secs="$(extract_wait_seconds "$pub_out")"
      echo "    [rate-limit] HTTP 429 em ${crate}; aguardando ${wait_secs}s (tentativa ${attempt}/${MAX_RETRIES})..."
      sleep "$wait_secs"
      attempt=$((attempt + 1))
      continue
    fi

    echo "$pub_out" >&2
    echo "ERRO: falha ao publicar ${crate}." >&2
    echo "Retome com: bash scripts/publish-crates.sh --execute --from ${crate}" >&2
    print_summary
    exit "$pub_status"
  done
done

print_summary
