#!/usr/bin/env bash
set -euo pipefail

# Publicação ordenada dos pacotes npm do Vexrs.
# Modo padrão: --dry-run (simulado). Use --execute para publicar de verdade.

MODE="dry-run"
FROM_PKG=""
TMP_NPMRC=""

cleanup() {
  if [[ -n "$TMP_NPMRC" && -f "$TMP_NPMRC" ]]; then
    rm -f "$TMP_NPMRC"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Uso: bash scripts/publish-npm.sh [--dry-run | --execute] [--from <pacote>]

Opções:
  --dry-run          Valida tarballs e simula a publicação (padrão).
  --execute          Publica de fato no npm (exige NPM_TOKEN ou sessão npm login).
  --from <pacote>    Retoma a partir do pacote especificado (ex.: @vexrs/react).
  -h, --help         Mostra esta ajuda.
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
        echo "ERRO: --from exige o nome do pacote." >&2
        exit 2
      fi
      FROM_PKG="$2"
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

PKG_DIRS=("packages/client" "packages/react")
if [[ -f "packages/vexrs/package.json" ]]; then
  PKG_DIRS+=("packages/vexrs")
fi

pkg_field() {
  local dir="$1"
  local field="$2"
  node -e "const p = require(process.argv[1]); console.log(p[process.argv[2]] || '');" \
    "$ROOT_DIR/$dir/package.json" "$field"
}

PKG_NAMES=()
for dir in "${PKG_DIRS[@]}"; do
  PKG_NAMES+=("$(pkg_field "$dir" name)")
done

if [[ -n "$FROM_PKG" ]]; then
  found=0
  for name in "${PKG_NAMES[@]}"; do
    if [[ "$name" == "$FROM_PKG" ]]; then
      found=1
      break
    fi
  done
  if [[ "$found" -eq 0 ]]; then
    echo "ERRO: pacote desconhecido em --from: $FROM_PKG" >&2
    exit 2
  fi
fi

if [[ "$MODE" == "execute" ]]; then
  if [[ -z "${NPM_TOKEN:-}" ]] && ! npm whoami >/dev/null 2>&1; then
    if [[ -t 0 ]]; then
      read -rsp "Cole o NPM_TOKEN (entrada oculta): " NPM_TOKEN
      echo ""
    fi
  fi
  if [[ -n "${NPM_TOKEN:-}" ]]; then
    TMP_NPMRC="$(mktemp)"
    chmod 600 "$TMP_NPMRC"
    printf '//registry.npmjs.org/:_authToken=%s\n' "$NPM_TOKEN" >"$TMP_NPMRC"
    TMP_NPMRC_WIN="$TMP_NPMRC"
    if command -v cygpath >/dev/null 2>&1; then
      TMP_NPMRC_WIN="$(cygpath -w "$TMP_NPMRC")"
    fi
    export NPM_CONFIG_USERCONFIG="$TMP_NPMRC_WIN"
    export npm_config_userconfig="$TMP_NPMRC_WIN"
  elif ! npm whoami >/dev/null 2>&1; then
    echo "ERRO: NPM_TOKEN não está definido e não há sessão ativa do npm (npm whoami falhou)." >&2
    echo "Defina NPM_TOKEN ou execute 'npm login' antes de usar --execute." >&2
    exit 1
  fi
fi

PUBLISHED=()
SKIPPED=()
PENDING=("${PKG_NAMES[@]}")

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

is_already_published() {
  local name="$1"
  local version="$2"
  local found
  found="$(npm view "${name}@${version}" version 2>/dev/null || true)"
  [[ "$found" == "$version" ]]
}

started=0
[[ -z "$FROM_PKG" ]] && started=1

for i in "${!PKG_DIRS[@]}"; do
  dir="${PKG_DIRS[$i]}"
  name="${PKG_NAMES[$i]}"
  version="$(pkg_field "$dir" version)"

  if [[ "$started" -eq 0 ]]; then
    if [[ "$name" == "$FROM_PKG" ]]; then
      started=1
    else
      SKIPPED+=("$name")
      remove_from_pending "$name"
      continue
    fi
  fi

  echo "==> Processando ${name}@${version} (${dir})..."

  if [[ "$MODE" == "dry-run" ]]; then
    pnpm publish "$dir" --dry-run --access public --no-git-checks
    PUBLISHED+=("$name (simulado)")
    remove_from_pending "$name"
    continue
  fi

  if is_already_published "$name" "$version"; then
    echo "    [skip] ${name}@${version} já publicado no npm."
    SKIPPED+=("$name")
    remove_from_pending "$name"
    continue
  fi

  set +e
  pub_out="$(pnpm publish "$dir" --access public --no-git-checks 2>&1)"
  pub_status=$?
  set -e

  if [[ "$pub_status" -eq 0 ]]; then
    echo "$pub_out"
    PUBLISHED+=("$name")
    remove_from_pending "$name"
  elif grep -qiE "EPUBLISHCONFLICT|cannot publish over the previously published versions|already exists" <<<"$pub_out"; then
    echo "    [skip] ${name}@${version} já publicado no npm."
    SKIPPED+=("$name")
    remove_from_pending "$name"
  else
    echo "$pub_out" >&2
    echo "ERRO: falha ao publicar ${name}@${version}." >&2
    echo "Retome com: bash scripts/publish-npm.sh --execute --from ${name}" >&2
    print_summary
    exit "$pub_status"
  fi
done

print_summary
