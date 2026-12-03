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

## Menjalankan Lokal

```bash
cp .env.example .env
cargo run
```

Server berjalan default pada `http://0.0.0.0:8788`.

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

 
