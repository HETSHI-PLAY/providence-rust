# Providence AI Triage (Laravel for Rust)

Implementasi ulang **Providence AI Triage** menggunakan framework resmi [Laravel for Rust (`laravel-rust`)](https://github.com/laravel/rust) dengan paritas 1:1 terhadap seluruh endpoint HTTP API, SSE realtime stream, mesin triase Wazuh + Ollama, aturan exclusion AND-lock, manajemen user PostgreSQL (scrypt Node-compatible), serta antarmuka web `public/`.

## Fitur Utama

- **Framework Laravel-Rust (`laravel-rust` v0.1.5)**: Modular routing (`web.rs`, `api.rs`), dependency container, middleware stack, Artisan-style CLI (`hash-credential`, `key:generate`), dan test harness (`#[laravel::test]`).
- **Wazuh Indexer Autonomous Worker**: Background scheduler, manual `poll_now`, `catch_up`, `reanalyze_ai`, serta mode **Tarik Historis (24 Jam)** terisolasi (`12h`, `24h`, `7d`, atau rentang kustom WIB) di dalam satu menu **AI Triage** tanpa mengubah watermark utama.
- **Routing Jalur & Agregasi (`lanes.rs`)**: Pembagian deterministik alert level 7+ ke **Dialihkan A** (Vulnerability), **Dialihkan B** (Agent Health), dan **Jalur 1–4** dengan korelasi lintas jalur 24 jam (`J2↔J4`), korelasi paket `dpkg` pada `J3`, serta pengaturan dinamis lewat **Pengaturan → Routing Jalur & Agregasi**.
- **Pre-Scoring, MISP / Neuropetra IP Risk Score, & Dedup Semantik (`bge-m3`)**: Penilaian risiko IP lokal Neuropetra maupun MISP IOC (`/attributes/restSearch`), deteksi lonjakan 7 hari, deduplikasi embedding `bge-m3` sebelum memanggil LLM, serta audit lengkap di tab **Filter & Jalur**.
- **Ollama Micro-Batch Triage & Proteksi GPU**: Klasifikasi `TRUE_POSITIVE`, `NEEDS_REVIEW`, `FALSE_POSITIVE` per-tenant dengan JSON Schema output, salvage parser, retry otomatis + binary split, pembatalan real-time (`CancelSignal`), dan **Ollama/GPU circuit breaker** agar worker tidak membebani VM GPU saat Ollama crash/timeout.
- **Exclusion Engine**: Aturan AND-lock (`path`, `full_log`, `rule_id`, `src_ip`, `user_agent`, `referer`, `http_status`), saran aturan heuristik maupun AI, pembatasan ukuran regex, serta pruning `excludedAlertMap` saat aturan dihapus.
- **Kontrol Outcome Manual & UX Terkonsolidasi**: Sidebar ringkas berisi **6 menu utama** + panduan pengguna baru (banner 3 langkah & modal `? Panduan`), tombol ubah outcome 1-klik di kartu / *Quick Log* drawer, dan centang massal (`Pilih Semua` / `Centang Jalur`).
- **Case Handoff & Audit History**: Promote ke Diptera IRIS dengan chunking payload (`MAX_ALERTS_PER_CASE`), token handoff cross-origin 192-bit (TTL 15 menit), dan fetch ulang detail dokumen Wazuh.
- **Keamanan, Autentikasi, & RBAC Node-Compatible**: Hash `scrypt$<32-hex>$<128-hex>` identik dengan Node.js `crypto.scryptSync`, session cookie `providence_session`, proteksi password spraying per-IP, admin RBAC untuk mutasi config/probe/purge (`require_admin_if_auth_enabled`), anti-eksfiltrasi kredensial lintas URL, header CSP, serta `--stdin` pada CLI `hash-credential`.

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

Membuat hash password kompatibel Node/Rust untuk `ADMIN_PASSWORD_HASH` (disarankan memakai `--stdin` agar password tidak tampil di `ps`/`/proc`):

```bash
printf '%s\n' "password-rahasia" | cargo run -- hash-credential hash --stdin
cargo run -- hash-credential verify "password-rahasia" "scrypt$..."
```

## Pengujian

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## Docker

`Dockerfile` memakai multi-stage build (`rust:1-bookworm` → `debian:bookworm-slim`) dengan split compile layer agar layer dependency ter-cache terpisah dari kode aplikasi (`src/`) dan file frontend (`public/`) disalin langsung di stage runtime (kompatibel *classic builder* maupun BuildKit):

```bash
cp .env.example .env
docker compose up -d --build && docker image prune -f
```

> **Catatan Ubuntu 24.04 (`noble`):** jika memakai repository bawaan Ubuntu, pasang `sudo apt-get install -y docker-compose-v2 docker-buildx` agar BuildKit aktif dan `docker image prune -f` tidak ikut menghapus cache builder. `docker-compose.yml` juga membatasi log container (`10m × 3` file per service).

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

## Dokumentasi Lengkap

- [docs/README.md](./docs/README.md) — Panduan utama, peta kode, dan checklist serah terima.
- [docs/ARCHITECTURE_AND_WORKFLOW.md](./docs/ARCHITECTURE_AND_WORKFLOW.md) — Arsitektur internal, pipeline jalur & AI, rumus scoring, keamanan, dan daftar API.
- [docs/LAPORAN_PEMETAAN_JALUR_RULES.md](./docs/LAPORAN_PEMETAAN_JALUR_RULES.md) — Hasil audit pemetaan rule Wazuh ke Jalur 1–4 & Dialihkan A/B.
- [docs/LAPORAN_AUDIT_KEAMANAN.md](./docs/LAPORAN_AUDIT_KEAMANAN.md) — Laporan audit keamanan & remediasi `F-01` s.d. `F-07`.
- [docs/PLAYBOOK2_GAP_AND_ROADMAP.md](./docs/PLAYBOOK2_GAP_AND_ROADMAP.md) — Status capaian dan backlog lanjutan.
- [docs/finding.md](./docs/finding.md) — Catatan troubleshooting Docker, disk cache, dan reset password admin web.
 
