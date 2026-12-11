# Providence AI Triage (Laravel for Rust)

Implementasi ulang **Providence AI Triage** menggunakan framework resmi [Laravel for Rust (`laravel-rust`)](https://github.com/laravel/rust) dengan paritas 1:1 terhadap seluruh endpoint HTTP API, SSE realtime stream, mesin triase Wazuh + Ollama, aturan exclusion AND-lock, manajemen user PostgreSQL (scrypt Node-compatible), serta antarmuka web `public/`.

## Fitur Utama

- **Framework Laravel-Rust (`laravel-rust` v0.1.5)**: Modular routing (`web.rs`, `api.rs`), dependency container, middleware stack, Artisan-style CLI (`hash-credential`), dan test harness (`#[laravel::test]`).
- **Wazuh Indexer Autonomous Worker**: Background scheduler, manual `poll_now`, `catch_up`, serta `reanalyze_ai` dengan dedup berbasis watermark & ID.
- **Ollama Micro-Batch Triage**: Klasifikasi `TRUE_POSITIVE`, `NEEDS_REVIEW`, `FALSE_POSITIVE` per-tenant dengan JSON Schema output, salvage parser untuk respons terpotong, retry otomatis + binary split saat timeout/format error.
- **Exclusion Engine**: Aturan AND-lock (`path`, `full_log`, `rule_id`, `src_ip`, `user_agent`, `referer`, `http_status`), saran aturan heuristik maupun AI, serta pruning `excludedAlertMap` saat aturan dihapus.
- **Isolated 24h Batch Pull**: Tarik alert historis (`15m`–`7d` atau rentang `custom`) dengan progress SSE `batch24h` dan pembatalan (`cancel`) tanpa memengaruhi antrean aktif maupun watermark.
- **Case Handoff & Audit History**: Promote ke Diptera IRIS dengan chunking payload (`MAX_ALERTS_PER_CASE`), token handoff cross-origin 192-bit (TTL 15 menit), dan fetch ulang detail dokumen Wazuh.
- **Autentikasi & RBAC Node-Compatible**: Hash `scrypt$<32-hex>$<128-hex>` identik dengan Node.js `crypto.scryptSync`, session cookie `providence_session`, rate limit login, serta backend PostgreSQL maupun in-memory.

## Instalasi Cepat (`install.sh`)

Untuk setup otomatis pada mesin baru (mengisi `.env`, membuat `APP_KEY` via perintah `key:generate --show` bawaan Laravel for Rust, hash password admin via `hash-credential`, dan memilih mode Docker atau Native Rust):

```bash
chmod +x install.sh
./install.sh          # Menu interaktif (Docker atau Native Rust)
./install.sh --docker # Langsung build & jalankan via Docker (tidak perlu Rust di host)
./install.sh --native # Install/update toolchain Rust resmi (rustup >= 1.99) & build release
```

## Menjalankan Lokal

```bash
cp .env.example .env
cargo run
```

Server berjalan default pada `http://0.0.0.0:9999`.

### CLI Utility (`hash-credential`)

Membuat hash password kompatibel Node/Rust untuk `ADMIN_PASSWORD_HASH`:

```bash
cargo run -- hash-credential hash "password-rahasia"
cargo run -- hash-credential verify "password-rahasia" "scrypt$..."
```

## Pengujian

```bash
cargo test
cargo clippy --all-targets
```

## Docker

```bash
cp .env.example .env
docker compose up -d --build
```

## Akses dari IP Private (LAN) & IP DHCP

Providence siap diakses dari perangkat lain di jaringan LAN (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`, `100.64.x.x`, maupun `.local`) tanpa perlu mengubah konfigurasi tiap kali IP DHCP server berganti:

1. **Bind semua interface (`0.0.0.0:9999`)**: Baik `cargo run` maupun `docker compose` otomatis listen di `0.0.0.0:9999` dan menampilkan `lan_urls` di log startup. Cek IP host saat ini via `hostname -I` lalu buka `http://<IP-LAN-SERVER>:9999` dari PC lain.
2. **Bebas pindah IP (DHCP-friendly)**:
   - Biarkan `PROVIDENCE_PUBLIC_URL` kosong (atau `auto`): `/config.js` dan handoff Diptera otomatis mengikuti header `Host` / `X-Forwarded-Host` yang sedang dipakai browser.
   - Untuk `DIPTERA_URL`, gunakan `http://{host}:8787` (jika Diptera berjalan di mesin yang sama) atau `http://localhost:8787` (browser pada klien LAN otomatis mengganti `localhost` dengan IP server yang dibuka).
   - Set `COOKIE_SECURE=auto` (atau `false`): login cookie tetap diterima browser lewat `http://<IP-LAN>:9999` biasa, dan otomatis memakai flag `Secure` jika nantinya diletakkan di belakang reverse proxy HTTPS.
   - Untuk Docker (`docker-compose.yml`), `host.docker.internal` sudah diarahkan ke gateway host (`host-gateway`) agar container bisa mengakses layanan lokal host (Ollama/Neuropetra/Diptera) walau IP DHCP host berubah.
3. **Firewall OS**: Jika port `9999` diblokir oleh firewall host, buka akses dari LAN:
   - UFW (Ubuntu/Debian): `sudo ufw allow 9999/tcp`
   - firewalld (RHEL/Fedora): `sudo firewall-cmd --add-port=9999/tcp --permanent && sudo firewall-cmd --reload`
4. **Opsional mDNS (`.local`)**: Jika `avahi-daemon` aktif di server Linux, klien LAN cukup membuka `http://<hostname>.local:9999` agar tidak perlu melacak perubahan IP DHCP.


 
