#!/usr/bin/env bash
set -euo pipefail

# Providence AI Triage — Bootstrapper Tipis (mendelegasikan .env setup & diagnostik ke CLI Rust)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${PROVIDENCE_ENV_FILE:-$SCRIPT_DIR/.env}"
ENV_EXAMPLE="$SCRIPT_DIR/.env.example"
MIN_RUSTC_VERSION="1.99.0"

MODE=""
NON_INTERACTIVE=0
CLI_PORT=""
CLI_ADMIN_USER=""
ENV_CREATED=0

log_info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
log_ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
log_warn() { printf '\033[1;33m[PERINGATAN]\033[0m %s\n' "$*" >&2; }
log_err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

print_help() {
  cat <<'EOF'
Providence AI Triage — Installer

Penggunaan:
  ./install.sh [OPSI]

Opsi:
  --docker            Install & jalankan via Docker Compose (tidak butuh Rust di host)
  --native            Install/update rustup (>= 1.99) & build binary release lokal
  --port <PORT>       Set port server HTTP (default: 9999)
  --admin-user <USER> Set username admin awal
  -y, --non-interactive
                      Jalankan otomatis tanpa prompt interaktif
  -h, --help          Tampilkan bantuan ini
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --docker) MODE="docker" ;;
      --native) MODE="native" ;;
      -y|--non-interactive) NON_INTERACTIVE=1 ;;
      --port) shift; CLI_PORT="${1:-}" ;;
      --admin-user) shift; CLI_ADMIN_USER="${1:-}" ;;
      -h|--help) print_help; exit 0 ;;
      *) log_err "Opsi tidak dikenal: $1"; print_help >&2; exit 2 ;;
    esac
    shift
  done
}

version_ge() {
  local -a a b
  IFS='.' read -r -a a <<< "${1%%-*}"
  IFS='.' read -r -a b <<< "${2%%-*}"
  local i n1 n2
  for i in 0 1 2; do
    n1="${a[$i]:-0}"; n1="${n1//[!0-9]/}"; n1="${n1:-0}"
    n2="${b[$i]:-0}"; n2="${n2//[!0-9]/}"; n2="${n2:-0}"
    if (( 10#$n1 > 10#$n2 )); then return 0; fi
    if (( 10#$n1 < 10#$n2 )); then return 1; fi
  done
  return 0
}

read_port_from_env() {
  local val=""
  if [[ -f "$ENV_FILE" ]]; then
    val="$(grep -E '^PORT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- | tr -d "\"' \r" || true)"
  fi
  printf '%s' "${val:-9999}"
}

check_writable_target() {
  local env_dir owner_user owner_group cur_user cur_group
  env_dir="$(dirname "$ENV_FILE")"
  if { [[ -f "$ENV_FILE" ]] && [[ ! -w "$ENV_FILE" ]]; } || { [[ ! -f "$ENV_FILE" ]] && [[ ! -w "$env_dir" ]]; }; then
    owner_user="$(stat -c '%U' "$env_dir" 2>/dev/null || echo 'user lain')"
    owner_group="$(stat -c '%G' "$env_dir" 2>/dev/null || echo "$owner_user")"
    cur_user="$(id -un)"; cur_group="$(id -gn)"
    log_err "User '${cur_user}' tidak punya izin tulis ke '${env_dir}' (pemilik: ${owner_user}:${owner_group})."
    printf 'Jalankan: sudo chown -R %s:%s "%s"\n' "$cur_user" "$cur_group" "$env_dir" >&2
    exit 1
  fi
  if [[ ! -f "$ENV_FILE" ]]; then
    [[ -f "$ENV_EXAMPLE" ]] && cp "$ENV_EXAMPLE" "$ENV_FILE" || : > "$ENV_FILE"
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    ENV_CREATED=1
  fi
}

select_mode() {
  [[ -n "$MODE" ]] && return
  if (( NON_INTERACTIVE == 1 )); then
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
      MODE="docker"
    else
      MODE="native"
    fi
    log_info "Mode otomatis dipilih: $MODE"
    return
  fi

  printf '\n=== Instalasi Providence AI Triage ===\n'
  printf '  1) Docker Compose (Direkomendasikan — tidak perlu install Rust di host)\n'
  printf '  2) Native Rust    (Install/update rustup resmi >= %s & build binary lokal)\n' "$MIN_RUSTC_VERSION"
  local choice
  read -r -p "Pilih metode instalasi [1/2] (default: 1): " choice
  case "${choice:-1}" in
    1|docker|Docker) MODE="docker" ;;
    2|native|Native) MODE="native" ;;
    *) log_err "Pilihan tidak valid: $choice"; exit 1 ;;
  esac
}

build_setup_args() {
  local env_arg="$1" ex_arg="$2" skip_pg="$3"
  SETUP_ARGS=(setup --env-file "$env_arg" --example "$ex_arg")
  (( NON_INTERACTIVE == 1 )) && SETUP_ARGS+=(--non-interactive)
  [[ -n "$CLI_PORT" ]] && SETUP_ARGS+=(--port "$CLI_PORT")
  [[ -n "$CLI_ADMIN_USER" ]] && SETUP_ARGS+=(--admin-user "$CLI_ADMIN_USER")
  (( skip_pg == 1 )) && SETUP_ARGS+=(--skip-pg-password)
  return 0
}

install_docker() {
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    log_err "Docker / plugin 'docker compose' tidak ditemukan. Ubuntu 24.04: sudo apt-get install -y docker-compose-v2 docker-buildx"
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    log_err "Tidak dapat terhubung ke Docker daemon (pastikan service docker aktif atau jalankan dengan sudo)."
    exit 1
  fi

  log_info "Membangun image Docker Providence..."
  docker compose -f "$SCRIPT_DIR/docker-compose.yml" build providence

  local skip_pg=0 owner_uid owner_gid env_rel ex_rel
  if (( ENV_CREATED == 0 )) && docker volume ls --format '{{.Name}}' 2>/dev/null | grep -qE '(^|_)providence_(pgrust_data|pgdata)$'; then
    skip_pg=1
  fi
  owner_uid="$(stat -c '%u' "$ENV_FILE" 2>/dev/null || id -u)"
  owner_gid="$(stat -c '%g' "$ENV_FILE" 2>/dev/null || id -g)"
  env_rel="${ENV_FILE#"$SCRIPT_DIR"/}"
  ex_rel="${ENV_EXAMPLE#"$SCRIPT_DIR"/}"
  build_setup_args "/work/$env_rel" "/work/$ex_rel" "$skip_pg"

  log_info "Mengonfigurasi .env via Rust CLI (providence setup)..."
  docker compose -f "$SCRIPT_DIR/docker-compose.yml" run --rm --no-deps \
    -u "${owner_uid}:${owner_gid}" -v "$SCRIPT_DIR:/work" \
    -e AUTH_ENABLED=false -e PGHOST= -e DATABASE_URL= \
    providence providence "${SETUP_ARGS[@]}"
  chmod 600 "$ENV_FILE" 2>/dev/null || true

  log_info "Menjalankan container postgres & providence..."
  docker compose -f "$SCRIPT_DIR/docker-compose.yml" up -d
  if docker buildx version >/dev/null 2>&1; then
    docker image prune -f >/dev/null 2>&1 || true
    docker builder prune --filter "until=168h" -f >/dev/null 2>&1 || true
  else
    docker image prune -f --filter "until=168h" >/dev/null 2>&1 || true
  fi

  local port attempt
  port="$(read_port_from_env)"
  if command -v curl >/dev/null 2>&1; then
    log_info "Menunggu healthcheck http://127.0.0.1:${port}/healthz ..."
    for attempt in $(seq 1 30); do
      if curl -fsS --max-time 2 "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
        log_ok "Container Providence sehat di port ${port}"
        docker compose -f "$SCRIPT_DIR/docker-compose.yml" run --rm --no-deps -T \
          -u "${owner_uid}:${owner_gid}" -v "$SCRIPT_DIR:/work" \
          -e AUTH_ENABLED=false -e PGHOST= -e DATABASE_URL= \
          providence providence doctor --env-file "/work/$env_rel" || true
        return 0
      fi
      sleep 1
    done
    log_err "Healthcheck gagal di port ${port}."
    docker compose -f "$SCRIPT_DIR/docker-compose.yml" logs --tail=20 providence >&2 || true
    exit 1
  fi
}

install_native() {
  local missing=()
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v cc >/dev/null 2>&1 || missing+=(build-essential)
  command -v pkg-config >/dev/null 2>&1 || missing+=(pkg-config)
  if (( ${#missing[@]} > 0 )); then
    log_err "Dependensi build belum lengkap (${missing[*]}). Pasang: sudo apt-get update && sudo apt-get install -y build-essential pkg-config libssl-dev curl"
    exit 1
  fi

  [[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
  local cur_ver=""
  if command -v rustc >/dev/null 2>&1; then cur_ver="$(rustc --version | awk '{print $2}')"; fi
  if [[ -z "$cur_ver" ]] || ! version_ge "$cur_ver" "$MIN_RUSTC_VERSION"; then
    if command -v rustup >/dev/null 2>&1; then
      rustup toolchain install stable && rustup default stable
    else
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
      # shellcheck disable=SC1091
      source "$HOME/.cargo/env"
    fi
  fi

  log_info "Membangun binary release Providence..."
  (cd "$SCRIPT_DIR" && cargo build --release --locked)
  local bin_path="$SCRIPT_DIR/target/release/providence-rust"
  [[ -x "$bin_path" ]] || { log_err "Binary tidak ditemukan di $bin_path"; exit 1; }

  build_setup_args "$ENV_FILE" "$ENV_EXAMPLE" 0
  log_info "Mengonfigurasi .env via Rust CLI (providence setup)..."
  (cd "$SCRIPT_DIR" && AUTH_ENABLED=false PGHOST= DATABASE_URL= "$bin_path" "${SETUP_ARGS[@]}")
  (cd "$SCRIPT_DIR" && AUTH_ENABLED=false PGHOST= DATABASE_URL= "$bin_path" doctor --env-file "$ENV_FILE" || true)
}

print_summary() {
  local port ip
  port="$(read_port_from_env)"
  printf '\n=== Instalasi Selesai ===\nAkses lokal : http://localhost:%s\n' "$port"
  if command -v hostname >/dev/null 2>&1 && hostname -I >/dev/null 2>&1; then
    while IFS= read -r ip; do
      [[ -n "$ip" ]] && printf 'Akses LAN   : http://%s:%s\n' "$ip" "$port"
    done < <(hostname -I | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' || true)
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ufw 2>/dev/null; then
    log_warn "UFW aktif — buka port: sudo ufw allow ${port}/tcp"
  fi
}

parse_args "$@"
select_mode
check_writable_target
if [[ "$MODE" == "docker" ]]; then install_docker; else install_native; fi
print_summary
