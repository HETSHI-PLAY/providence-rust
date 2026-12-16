#!/usr/bin/env bash
set -euo pipefail

# Providence AI Triage — Script Instalasi Otomatis (Docker Compose / Native Rust)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${PROVIDENCE_ENV_FILE:-$SCRIPT_DIR/.env}"
ENV_EXAMPLE="$SCRIPT_DIR/.env.example"
MIN_RUSTC_VERSION="1.99.0"

MODE=""
NON_INTERACTIVE=0
ENV_CREATED=0
NEED_APP_KEY=0
ADMIN_PLAIN_PW=""
FINAL_PORT="9999"

log_info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
log_ok()    { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
log_warn()  { printf '\033[1;33m[PERINGATAN]\033[0m %s\n' "$*" >&2; }
log_err()   { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

print_help() {
  cat <<'EOF'
Providence AI Triage — Installer

Penggunaan:
  ./install.sh [OPSI]

Opsi:
  --docker            Install & jalankan via Docker Compose (tidak butuh Rust di host)
  --native            Install/update rustup (>= 1.99) & build binary release lokal
  -y, --non-interactive
                      Jalankan otomatis tanpa prompt interaktif (default: Docker jika tersedia)
  -h, --help          Tampilkan bantuan ini

Contoh:
  ./install.sh                  # Menu interaktif
  ./install.sh --docker         # Setup .env + build & jalankan container Docker
  ./install.sh --native         # Setup toolchain Rust resmi (rustup) + build release
  ./install.sh --docker -y      # Setup cepat non-interaktif dengan Docker
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --docker)
        MODE="docker"
        ;;
      --native)
        MODE="native"
        ;;
      -y|--non-interactive)
        NON_INTERACTIVE=1
        ;;
      -h|--help)
        print_help
        exit 0
        ;;
      *)
        log_err "Opsi tidak dikenal: $1"
        print_help >&2
        exit 2
        ;;
    esac
    shift
  done
}

# Bandingkan versi semver dasar ($1 >= $2)
version_ge() {
  local v1="$1" v2="$2"
  local -a a b
  IFS='.' read -r -a a <<< "${v1%%-*}"
  IFS='.' read -r -a b <<< "${v2%%-*}"
  local i
  for i in 0 1 2; do
    local n1="${a[$i]:-0}"
    local n2="${b[$i]:-0}"
    n1="${n1//[!0-9]/}"
    n2="${n2//[!0-9]/}"
    n1="${n1:-0}"
    n2="${n2:-0}"
    if (( 10#$n1 > 10#$n2 )); then
      return 0
    elif (( 10#$n1 < 10#$n2 )); then
      return 1
    fi
  done
  return 0
}

get_env_var() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  local line val=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      ''|\#*) continue ;;
    esac
    if [[ "$line" == "$key="* ]]; then
      val="${line#"$key="}"
      if [[ ${#val} -ge 2 ]]; then
        if [[ ( "$val" == \"*\" && "$val" == *\" ) || ( "$val" == \'*\' && "$val" == *\' ) ]]; then
          val="${val:1:${#val}-2}"
        fi
      fi
    fi
  done < "$file"
  printf '%s' "$val"
}

# Tulis ulang KEY=VALUE secara atomik tanpa sed agar karakter /, +, =, $, & tetap aman
set_env_var() {
  local file="$1" key="$2" value="$3"
  local dir tmp found=0 line atomic=1
  dir="$(dirname "$file")"
  mkdir -p "$dir" 2>/dev/null || true
  if [[ -w "$dir" ]]; then
    tmp="$(mktemp "$dir/.env.tmp.XXXXXX")"
  else
    tmp="$(mktemp "${TMPDIR:-/tmp}/.env.tmp.XXXXXX")"
    atomic=0
  fi

  if [[ -f "$file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      if [[ "$line" == "$key="* ]]; then
        printf '%s=%s\n' "$key" "$value" >> "$tmp"
        found=1
      else
        printf '%s\n' "$line" >> "$tmp"
      fi
    done < "$file"
  fi

  if (( found == 0 )); then
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
  fi

  if (( atomic == 1 )); then
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$file"
  else
    cat "$tmp" > "$file"
    rm -f "$tmp"
  fi
  if [[ -n "${SUDO_USER:-}" ]]; then
    chown "${SUDO_USER}:${SUDO_USER}" "$file" 2>/dev/null || chown "${SUDO_USER}" "$file" 2>/dev/null || true
  fi
}

generate_app_key() {
  local b64=""
  if command -v openssl >/dev/null 2>&1; then
    b64="$(openssl rand -base64 32 | tr -d '\r\n')"
  else
    b64="$(head -c 32 /dev/urandom | base64 | tr -d '\r\n')"
  fi
  printf 'base64:%s' "$b64"
}

generate_random_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 12 | tr -d '\r\n'
  else
    LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24
  fi
}

select_mode() {
  if [[ -n "$MODE" ]]; then
    return
  fi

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
    1|docker|Docker)
      MODE="docker"
      ;;
    2|native|Native)
      MODE="native"
      ;;
    *)
      log_err "Pilihan tidak valid: $choice"
      exit 1
      ;;
  esac
}

has_existing_pg_volume() {
  command -v docker >/dev/null 2>&1 || return 1
  docker volume ls --format '{{.Name}}' 2>/dev/null | grep -qE '(^|_)providence_(pgrust_data|pgdata)$'
}

prepare_env() {
  local env_dir owner_user owner_group cur_user_name cur_group_name
  env_dir="$(dirname "$ENV_FILE")"
  if { [[ -f "$ENV_FILE" ]] && [[ ! -w "$ENV_FILE" ]]; } || { [[ ! -f "$ENV_FILE" ]] && [[ ! -w "$env_dir" ]]; }; then
    owner_user="$(stat -c '%U' "$env_dir" 2>/dev/null || echo 'user lain')"
    owner_group="$(stat -c '%G' "$env_dir" 2>/dev/null || echo "$owner_user")"
    cur_user_name="$(id -un)"
    cur_group_name="$(id -gn)"
    log_err "User '${cur_user_name}' tidak memiliki izin tulis ke '${env_dir}' (pemilik: ${owner_user}:${owner_group})."
    cat >&2 <<EOF
Pilih salah satu cara berikut untuk melanjutkan:
  1) Ambil alih kepemilikan folder project ke user Anda saat ini:
       sudo chown -R ${cur_user_name}:${cur_group_name} "${env_dir}"
       ./install.sh
  2) Atau jalankan installer sebagai pemilik folder:
       sudo -u ${owner_user} ./install.sh
EOF
    exit 1
  fi

  if [[ ! -f "$ENV_FILE" ]]; then
    if [[ ! -f "$ENV_EXAMPLE" ]]; then
      log_err "File .env.example tidak ditemukan di $SCRIPT_DIR"
      exit 1
    fi
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    if [[ -n "${SUDO_USER:-}" ]]; then
      chown "${SUDO_USER}:${SUDO_USER}" "$ENV_FILE" 2>/dev/null || chown "${SUDO_USER}" "$ENV_FILE" 2>/dev/null || true
    fi
    ENV_CREATED=1
    log_ok "Membuat .env dari .env.example"
  else
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    log_info "Menggunakan .env yang sudah ada (rahasia existing tetap dipertahankan)"
  fi

  local cur_app_key cur_pg_pw cur_port cur_user cur_hash cur_pw cur_cookie_secure
  cur_app_key="$(get_env_var "$ENV_FILE" "APP_KEY")"
  if [[ -z "$cur_app_key" ]]; then
    NEED_APP_KEY=1
    log_info "APP_KEY belum diisi — akan digenerate memakai perintah 'key:generate' bawaan Laravel for Rust."
  fi

  # Pastikan setting LAN & DHCP selalu rapi tanpa mengubah nilai non-kosong milik user
  set_env_var "$ENV_FILE" "HOST" "0.0.0.0"
  set_env_var "$ENV_FILE" "APP_URL" ""
  cur_cookie_secure="$(get_env_var "$ENV_FILE" "COOKIE_SECURE")"
  if [[ -z "$cur_cookie_secure" ]]; then
    set_env_var "$ENV_FILE" "COOKIE_SECURE" "auto"
  fi

  cur_port="$(get_env_var "$ENV_FILE" "PORT")"
  cur_port="${cur_port:-9999}"
  cur_user="$(get_env_var "$ENV_FILE" "ADMIN_USERNAME")"
  cur_user="${cur_user:-admin}"
  cur_hash="$(get_env_var "$ENV_FILE" "ADMIN_PASSWORD_HASH")"
  cur_pw="$(get_env_var "$ENV_FILE" "ADMIN_PASSWORD")"

  if (( NON_INTERACTIVE == 0 )); then
    local input_port input_user pw1 pw2
    read -r -p "Port server [${cur_port}]: " input_port
    if [[ -n "${input_port:-}" ]]; then
      if [[ ! "$input_port" =~ ^[0-9]+$ ]] || (( input_port < 1 || input_port > 65535 )); then
        log_err "Port harus angka 1..65535"
        exit 1
      fi
      cur_port="$input_port"
    fi

    read -r -p "Username admin awal [${cur_user}]: " input_user
    if [[ -n "${input_user:-}" ]]; then
      cur_user="$input_user"
    fi

    if [[ -z "$cur_hash" && -z "$cur_pw" ]]; then
      printf 'Password admin awal belum diatur di .env.\n'
      while true; do
        read -r -s -p "Masukkan password admin (min. 6 karakter, Enter untuk lewati): " pw1
        printf '\n'
        if [[ -z "$pw1" ]]; then
          log_warn "Password admin dilewati — pastikan ADMIN_PASSWORD_HASH / ADMIN_PASSWORD diisi di .env."
          break
        fi
        if (( ${#pw1} < 6 )); then
          log_warn "Password minimal 6 karakter."
          continue
        fi
        read -r -s -p "Ulangi password admin: " pw2
        printf '\n'
        if [[ "$pw1" != "$pw2" ]]; then
          log_warn "Konfirmasi password tidak cocok, ulangi."
          continue
        fi
        ADMIN_PLAIN_PW="$pw1"
        break
      done
    fi
  fi

  FINAL_PORT="$cur_port"
  set_env_var "$ENV_FILE" "PORT" "$FINAL_PORT"
  set_env_var "$ENV_FILE" "ADMIN_USERNAME" "$cur_user"

  if [[ "$MODE" == "docker" ]]; then
    cur_pg_pw="$(get_env_var "$ENV_FILE" "PGPASSWORD")"
    if [[ -z "$cur_pg_pw" ]]; then
      if (( ENV_CREATED == 1 )) || ! has_existing_pg_volume; then
        set_env_var "$ENV_FILE" "PGPASSWORD" "$(generate_random_secret)"
        log_ok "PGPASSWORD acak dibuat untuk database Docker PostgreSQL"
      else
        log_warn "PGPASSWORD di .env masih kosong dan volume data PostgreSQL sudah ada; biarkan agar cocok dengan database existing atau samakan manual."
      fi
    fi
  fi
}

extract_scrypt_hash() {
  tr -d '\r' | grep -E '^scrypt\$[0-9a-fA-F]+\$[0-9a-fA-F]+' | tail -n 1 | tr -d '\n'
}

extract_app_key() {
  tr -d '\r' | grep -E '^base64:[A-Za-z0-9+/=]{40,}$' | tail -n 1 | tr -d '\n'
}

install_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    log_err "Docker belum terpasang di mesin ini."
    cat >&2 <<'EOF'
Pasang Docker Engine & Compose plugin terlebih dahulu (Ubuntu/Debian):
  curl -fsSL https://get.docker.com | sh
  sudo usermod -aG docker "$USER"
  newgrp docker
Lalu jalankan ulang: ./install.sh --docker
EOF
    exit 1
  fi

  if ! docker compose version >/dev/null 2>&1; then
    log_err "Plugin 'docker compose' tidak ditemukan. Pasang 'docker-compose-plugin' lalu ulangi."
    exit 1
  fi

  if ! docker info >/dev/null 2>&1; then
    log_err "Tidak dapat terhubung ke Docker daemon (pastikan service docker aktif dan user Anda ada di grup 'docker', atau jalankan dengan sudo)."
    exit 1
  fi

  log_info "Membangun image Docker Providence..."
  docker compose -f "$SCRIPT_DIR/docker-compose.yml" build providence

  if (( NEED_APP_KEY == 1 )); then
    log_info "Membuat APP_KEY menggunakan laravel-rust (providence key:generate --show)..."
    local key_out app_key
    key_out="$(
      docker compose -f "$SCRIPT_DIR/docker-compose.yml" run --rm --no-deps -T \
        -e AUTH_ENABLED=false -e PGHOST= -e DATABASE_URL= \
        providence providence key:generate --show 2>/dev/null || true
    )"
    app_key="$(printf '%s\n' "$key_out" | extract_app_key || true)"
    if [[ -n "$app_key" ]]; then
      set_env_var "$ENV_FILE" "APP_KEY" "$app_key"
      log_ok "APP_KEY berhasil dibuat via laravel-rust (key:generate) dan disimpan di .env"
    else
      set_env_var "$ENV_FILE" "APP_KEY" "$(generate_app_key)"
      log_warn "Gagal menjalankan key:generate di container; fallback membuat APP_KEY via openssl/urandom."
    fi
  fi

  if [[ -n "$ADMIN_PLAIN_PW" ]]; then
    log_info "Membuat scrypt ADMIN_PASSWORD_HASH dari container..."
    local hash_out scrypt_hash
    hash_out="$(
      printf '%s\n' "$ADMIN_PLAIN_PW" | \
        docker compose -f "$SCRIPT_DIR/docker-compose.yml" run --rm --no-deps -T \
          -e AUTH_ENABLED=false -e PGHOST= -e DATABASE_URL= \
          providence providence hash-credential hash --stdin 2>/dev/null || true
    )"
    scrypt_hash="$(printf '%s\n' "$hash_out" | extract_scrypt_hash || true)"
    if [[ -n "$scrypt_hash" ]]; then
      set_env_var "$ENV_FILE" "ADMIN_PASSWORD_HASH" "'$scrypt_hash'"
      set_env_var "$ENV_FILE" "ADMIN_PASSWORD" ""
      log_ok "ADMIN_PASSWORD_HASH tersimpan di .env (format single-quoted aman untuk dotenv)"
    else
      set_env_var "$ENV_FILE" "ADMIN_PASSWORD" "'$ADMIN_PLAIN_PW'"
      log_warn "Gagal ekstrak hash dari container; menyimpan ADMIN_PASSWORD sementara di .env."
    fi
  fi

  log_info "Menjalankan container postgres & providence..."
  docker compose -f "$SCRIPT_DIR/docker-compose.yml" up -d
  if docker buildx version >/dev/null 2>&1; then
    docker image prune -f >/dev/null 2>&1 || true
    docker builder prune --filter "until=168h" -f >/dev/null 2>&1 || true
  else
    docker image prune -f --filter "until=168h" >/dev/null 2>&1 || true
  fi

  if command -v curl >/dev/null 2>&1; then
    log_info "Menunggu healthcheck http://127.0.0.1:${FINAL_PORT}/healthz ..."
    local attempt
    for attempt in $(seq 1 30); do
      if curl -fsS --max-time 2 "http://127.0.0.1:${FINAL_PORT}/healthz" >/dev/null 2>&1; then
        log_ok "Container Providence sehat dan merespons di port ${FINAL_PORT}"
        return 0
      fi
      sleep 1
    done
    log_err "Container Providence gagal merespons healthcheck di http://127.0.0.1:${FINAL_PORT}/healthz setelah 30 detik."
    printf '--- Log terakhir container providence ---\n' >&2
    docker compose -f "$SCRIPT_DIR/docker-compose.yml" logs --tail=20 providence >&2 || true
    exit 1
  fi
}

ensure_native_build_deps() {
  local missing=()
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v cc >/dev/null 2>&1 || missing+=(build-essential)
  command -v pkg-config >/dev/null 2>&1 || missing+=(pkg-config)

  if (( ${#missing[@]} == 0 )); then
    return 0
  fi

  log_warn "Dependensi build belum lengkap (${missing[*]})."
  if (( NON_INTERACTIVE == 0 )) && command -v apt-get >/dev/null 2>&1; then
    local ans
    read -r -p "Pasang dependensi via apt-get sekarang? [Y/n]: " ans
    if [[ -z "${ans:-}" || "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
      sudo apt-get update && sudo apt-get install -y build-essential pkg-config libssl-dev curl
      return 0
    fi
  fi

  log_err "Silakan pasang paket berikut lalu jalankan ulang installer:"
  printf '  sudo apt-get update && sudo apt-get install -y build-essential pkg-config libssl-dev curl\n' >&2
  exit 1
}

ensure_rust_toolchain() {
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
  fi

  local need_install=0 current_ver=""
  if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
    current_ver="$(rustc --version | awk '{print $2}')"
    if version_ge "$current_ver" "$MIN_RUSTC_VERSION"; then
      log_ok "Rust toolchain sudah siap: rustc ${current_ver}"
      return 0
    fi
    log_warn "Versi rustc saat ini (${current_ver}) lebih lama dari syarat minimum ${MIN_RUSTC_VERSION} (apt cargo Ubuntu biasanya tertinggal di 1.75)."
    need_install=1
  else
    log_info "Rust/Cargo belum terpasang. Memasang toolchain resmi melalui rustup (bukan snap/apt)..."
    need_install=1
  fi

  if (( need_install == 1 )); then
    if command -v rustup >/dev/null 2>&1; then
      log_info "Memperbarui toolchain Rust via rustup..."
      rustup toolchain install stable
      rustup default stable
    else
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
      # shellcheck disable=SC1091
      source "$HOME/.cargo/env"
    fi
    current_ver="$(rustc --version | awk '{print $2}')"
    if ! version_ge "$current_ver" "$MIN_RUSTC_VERSION"; then
      log_err "Versi rustc (${current_ver}) masih di bawah ${MIN_RUSTC_VERSION}. Jalankan 'rustup update stable' dan cek PATH Anda."
      exit 1
    fi
    log_ok "Rust toolchain siap: rustc ${current_ver}"
  fi
}

install_native() {
  ensure_native_build_deps
  ensure_rust_toolchain

  log_info "Membangun binary release Providence (cargo build --release --locked)..."
  (
    cd "$SCRIPT_DIR"
    cargo build --release --locked
  )
  local bin_path="$SCRIPT_DIR/target/release/providence-rust"
  if [[ ! -x "$bin_path" ]]; then
    log_err "Binary release tidak ditemukan di $bin_path"
    exit 1
  fi
  log_ok "Build selesai: $bin_path"

  if (( NEED_APP_KEY == 1 )); then
    log_info "Membuat APP_KEY menggunakan laravel-rust (key:generate --show)..."
    local key_out app_key
    key_out="$(
      cd "$SCRIPT_DIR" && \
        AUTH_ENABLED=false PGHOST= DATABASE_URL= \
        "$bin_path" key:generate --show 2>/dev/null || true
    )"
    app_key="$(printf '%s\n' "$key_out" | extract_app_key || true)"
    if [[ -n "$app_key" ]]; then
      set_env_var "$ENV_FILE" "APP_KEY" "$app_key"
      log_ok "APP_KEY berhasil dibuat via laravel-rust (key:generate) dan disimpan di .env"
    else
      set_env_var "$ENV_FILE" "APP_KEY" "$(generate_app_key)"
      log_warn "Gagal menjalankan key:generate; fallback membuat APP_KEY via openssl/urandom."
    fi
  fi

  if [[ -n "$ADMIN_PLAIN_PW" ]]; then
    log_info "Membuat scrypt ADMIN_PASSWORD_HASH..."
    local hash_out scrypt_hash
    hash_out="$(
      cd "$SCRIPT_DIR" && \
        printf '%s\n' "$ADMIN_PLAIN_PW" | \
        AUTH_ENABLED=false PGHOST= DATABASE_URL= \
        "$bin_path" hash-credential hash --stdin 2>/dev/null || true
    )"
    scrypt_hash="$(printf '%s\n' "$hash_out" | extract_scrypt_hash || true)"
    if [[ -n "$scrypt_hash" ]]; then
      set_env_var "$ENV_FILE" "ADMIN_PASSWORD_HASH" "'$scrypt_hash'"
      set_env_var "$ENV_FILE" "ADMIN_PASSWORD" ""
      log_ok "ADMIN_PASSWORD_HASH tersimpan di .env"
    else
      set_env_var "$ENV_FILE" "ADMIN_PASSWORD" "'$ADMIN_PLAIN_PW'"
      log_warn "Gagal mengekstrak hash otomatis; menyimpan ADMIN_PASSWORD di .env."
    fi
  fi
}

detect_lan_ips() {
  if command -v hostname >/dev/null 2>&1 && hostname -I >/dev/null 2>&1; then
    hostname -I | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' || true
  elif command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true
  fi
}

print_summary() {
  printf '\n=== Instalasi Selesai ===\n'
  printf 'Akses lokal : http://localhost:%s\n' "$FINAL_PORT"

  local ip
  while IFS= read -r ip; do
    [[ -n "$ip" ]] || continue
    printf 'Akses LAN   : http://%s:%s\n' "$ip" "$FINAL_PORT"
  done < <(detect_lan_ips)

  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ufw 2>/dev/null; then
    log_warn "Firewall UFW aktif — izinkan port ${FINAL_PORT}/tcp agar bisa diakses dari perangkat LAN lain:"
    printf '  sudo ufw allow %s/tcp\n' "$FINAL_PORT"
  fi

  if [[ "$MODE" == "native" ]]; then
    printf '\nJalankan server dengan:\n'
    printf '  ./target/release/providence-rust\n'
    printf 'Atau via cargo:\n'
    printf '  source "$HOME/.cargo/env" && cargo run --release\n'
  else
    printf '\nPerintah manajemen Docker:\n'
    printf '  docker compose logs -f providence\n'
    printf '  docker compose restart providence\n'
  fi
}

main() {
  parse_args "$@"
  select_mode
  prepare_env
  if [[ "$MODE" == "docker" ]]; then
    install_docker
  else
    install_native
  fi
  print_summary
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
