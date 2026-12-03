# Design System Specification: Providence AI Triage (Pixel Dark UI)

## 1. Filosofi & Karakteristik Visual

Sistem desain untuk **Providence AI Triage** menggabungkan estetika **Sleek Dark-Mode SOC Telemetry** dengan **Node & Rule Pipeline Canvas**. Dirancang untuk ketahanan mata analis keamanan (*SOC Analyst T2*) selama pemantauan *alert* Wazuh bervolume tinggi dan inspeksi keputusan AI (Ollama) secara *realtime*.

* **High-Contrast Telemetry:** Latar belakang gelap pekat (`#090A0C` hingga `#16171B`) untuk mengurangi silau, dipadukan dengan kode warna semantik yang tajam untuk membedakan status triase (`TRUE_POSITIVE`, `NEEDS_REVIEW`, `FALSE_POSITIVE`).
* **Structured Density:** Garis batas tipis (`1px` *hairline borders*) dan angka tabular (`tabular-nums`) memastikan ribuan log, IP, skor, dan timestamp terbaca sejajar tanpa *drop-shadow* yang berat.
* **Ambient Focus:** Pencahayaan *radial glow* halus digunakan pada komponen alur kerja aktif seperti *Exclusion AND-Lock Builder* dan *Case Handoff Pipeline*.

---

## 2. Color Palette & Design Tokens

### A. Surface & Background
| Token | Hex | Penggunaan |
| :--- | :--- | :--- |
| `--bg-canvas` | `#090A0C` | Latar belakang kanvas utama (*Exclusion Rule Canvas* & *Deep Dark Viewport*) |
| `--bg-base` | `#111215` | Latar belakang utama aplikasi & tabel antrean triase |
| `--bg-sidebar` | `#0D0E11` | Panel navigasi kiri (*Tenant Selector* & modul utama) |
| `--bg-surface` | `#16171B` | Kartu KPI, panel log detail, dan *rule node container* |
| `--bg-surface-elevated` | `#1E2025` | *Hover state* baris alert, menu aktif, dan *input field* |
| `--bg-pill-active` | `#F4F4F6` | Tombol aksi utama (*Primary CTA*: `Promote to Diptera IRIS`, `+ Add Rule`) |

### B. Borders & Dividers
| Token | Value | Penggunaan |
| :--- | :--- | :--- |
| `--border-subtle` | `rgba(255, 255, 255, 0.06)` | Garis pemisah baris tabel alert, grid grafik, dan *divider* panel |
| `--border-default` | `rgba(255, 255, 255, 0.10)` | Border kartu, modal inspeksi dokumen Wazuh, dan *search input* |
| `--border-focus` | `rgba(37, 99, 235, 0.50)` | Border saat baris alert dipilih atau kondisi *AND-lock* aktif |

### C. Typography Colors
| Token | Hex | Penggunaan |
| :--- | :--- | :--- |
| `--text-primary` | `#F3F4F6` | Judul halaman, `rule.description`, angka metrik, nama tenant aktif |
| `--text-secondary` | `#8E929B` | Label navigasi, alasan singkat AI, metadata agent |
| `--text-muted` | `#565A64` | *Placeholder*, timestamp relatif, label sumbu grafik |
| `--text-inverse` | `#090A0C` | Teks di atas tombol aksi utama terang (`--bg-pill-active`) |

### D. SOC Triage & Semantic Accents
| Token | Hex | Penggunaan |
| :--- | :--- | :--- |
| `--status-tp` (Danger) | `#EF4444` | Klasifikasi `TRUE_POSITIVE`, kegagalan worker, tombol `Cancel Batch` |
| `--status-review` (Warning) | `#F59E0B` | Klasifikasi `NEEDS_REVIEW` (Zona Abu-abu), peringatan *salvage parser* |
| `--status-fp` (Emerald) | `#10B981` | Klasifikasi `FALSE_POSITIVE`, koneksi SSE aktif (`Live`), handoff sukses |
| `--accent-blue` | `#2563EB` | Indikator progres *Isolated 24h Batch Pull*, garis koneksi *AND-lock rule* |
| `--accent-indigo` | `#6366F1` | Segmen distribusi model Ollama, penanda *AI Rule Suggestion* |
| `--accent-slate` | `#526079` | Status `EXCLUDED` (*pruned/filtered*), data historis netral |

---

## 3. Tipografi

* **Primary UI Font:** `Inter`, `-apple-system`, `BlinkMacSystemFont`, sans-serif.
* **Monospace Font:** `JetBrains Mono`, `Fira Code`, monospace — **wajib** untuk `alert_id`, `rule_id`, `src_ip`, `http_status`, `full_log`, hash `scrypt$...`, dan token handoff.

### Skala Tipografi
* **Page Title (`H1`):** `22px` (1.375rem), `font-weight: 600`, `letter-spacing: -0.02em`
* **Section / Card Title (`H2`):** `15px` (0.9375rem), `font-weight: 500`, `color: --text-primary`
* **KPI Metric Value:** `20px`, `font-weight: 600`, `font-variant-numeric: tabular-nums`
* **Table Row / Alert Summary:** `13px` (0.8125rem), `font-weight: 400`
* **Log Payload & IOC (`Mono`):** `12px` (0.75rem), `font-family: monospace`, `line-height: 1.5`
* **Micro Label / Badge:** `11px` (0.6875rem), `font-weight: 500`, `letter-spacing: 0.03em`

---

## 4. Layout & Struktur Halaman (`public/`)

### A. Shell Utama (Persistent Navigation)
1. **Left Sidebar (`240px` fixed):**
   * **Brand Header:** Logo *Providence AI Triage* + indikator status koneksi SSE (`● SSE Connected` hijau `#10B981`).
   * **Tenant Switcher:** Dropdown/list tenant aktif (mis. `pradita`, dll.) dengan penghitung antrean masing-masing.
   * **Menu Utama:**
     * `Live Triage Queue` (dengan badge jumlah `NEEDS_REVIEW` & `TRUE_POSITIVE`).
     * `24h Batch Pull` (kontrol penarikan historis `15m`–`7d` / `custom`).
     * `Exclusion Rules` (manajemen aturan *AND-lock* & saran AI).
     * `Case Handoff History` (riwayat pengiriman ke Diptera IRIS).
   * **Footer Sidebar:** Menu `User & RBAC` (PostgreSQL `scrypt` users) dan informasi sesi (`providence_session`).

2. **Top Control Bar (`60px` height):**
   * **Global Filter Search:** Input kapsul (`rounded-full`) mendukung pencarian cepat berdasarkan `rule_id`, `src_ip`, `path`, atau kata kunci `full_log`.
   * **Worker Quick Actions:** Tombol *ghost* kompak untuk memicu `Poll Now`, `Catch Up`, dan `Reanalyze AI`.
   * **Profile Pill:** Nama analis aktif, role RBAC, dan tombol logout.

### B. Tampilan 1: Live Triage & Telemetry Dashboard
Mengadopsi struktur grid asimetris 2 kolom (`68%` kiri / `32%` kanan):

* **Top Telemetry Strip (4-Column KPI Box):**
  * `True Positive` (merah `#EF4444`), `Needs Review` (kuning `#F59E0B`), `False Positive` (hijau `#10B981`), dan `Auto-Excluded` (abu-abu `#8E929B`) — dipisahkan garis vertikal `1px solid --border-subtle`.
* **Kolom Kiri (Primary Triage Stream):**
  * **Tab Filter Klasifikasi:** `All Alerts`, `True Positive`, `Needs Review`, `False Positive`, `Excluded`.
  * **Alert Table:** Menampilkan checkbox multi-pilih (untuk *bulk promote* ke Diptera IRIS), `Timestamp`, `Rule ID` (mono), `Description + Path`, `Source IP`, `AI Confidence`, dan `Verdict Badge`.
  * **Slide-Over Log Drawer:** Saat baris diklik, membuka laci inspeksi detail dokumen mentah Wazuh (`full_log` dengan *syntax highlighting*), alasan keputusan Ollama, serta tombol aksi cepat `Exclude Similar` atau `Promote to IRIS`.
* **Kolom Kanan (Analytics & Worker Status):**
  * **Triage Distribution (Donut Chart):** Proporsi `TP` vs `Needs Review` vs `FP`.
  * **Ollama Micro-Batch Health:** Grafik batang latensi/throughput per batch, status *salvage parser*, dan antrean aktif.
  * **Isolated 24h Batch Pull Widget:** Panel kontrol rentang waktu (`15m`, `1h`, `24h`, `7d`, `Custom`), progress bar SSE `batch24h` berwarna `--accent-blue`, dan tombol `Cancel`.

### C. Tampilan 2: Exclusion Engine (`AND-Lock` Node Canvas)
Mengadopsi estetika *Node Pipeline Canvas* dengan latar belakang `#090A0C` dan efek *radial glow* biru (`rgba(37, 99, 235, 0.14)`):

* **Parent Rule Node (`340px`):** Menampilkan nama aturan exclusion, status aktif/nonaktif, jumlah alert yang tertangkap (`excludedAlertMap` count), serta tombol `AI Suggest Rule` (aksen Indigo `#6366F1`).
* **Connector Lines:** Garis bezier tipis menghubungkan *Parent Rule* ke kondisi-kondisi di bawahnya dengan label logika `AND` di titik percabangan.
* **Condition Cards (`240px` grid):** Kartu kondisi untuk atribut `path`, `full_log`, `rule_id`, `src_ip`, `user_agent`, `referer`, dan `http_status` dengan dropdown operator (`equals`, `contains`, `regex`) dan input nilai monospace.

### D. Tampilan 3: Diptera IRIS Case Handoff Modal
* Menampilkan ringkasan alert terpilih, otomatis dibagi menjadi visualisasi *chunk* (`MAX_ALERTS_PER_CASE`).
* Menampilkan status pembuatan *192-bit cross-origin handoff token* (dengan penghitung mundur TTL 15 menit) dan tombol eksekusi kirim ke **Diptera IRIS**.

---

## 5. Spesifikasi Komponen UI

### 1. Verdict & Status Pills
* **`TRUE_POSITIVE`:** `bg-[#EF4444]/15 text-[#EF4444] border border-[#EF4444]/30`
* **`NEEDS_REVIEW`:** `bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30`
* **`FALSE_POSITIVE`:** `bg-[#10B981]/15 text-[#10B981] border border-[#10B981]/30`
* **`EXCLUDED`:** `bg-[#526079]/20 text-[#9CA3AF] border border-white/10`

### 2. Action Buttons
* **Primary CTA (`Promote to IRIS`, `Save Rule`):**
  `bg-[#F4F4F6] text-[#090A0C] hover:bg-white font-medium text-xs px-3.5 py-2 rounded-lg transition`
* **Worker Action (`Poll Now`, `Catch Up`):**
  `bg-[#16171B] text-gray-200 border border-white/10 hover:border-white/20 text-xs px-3 py-1.5 rounded-lg`
* **Destructive / Abort (`Cancel Batch`, `Delete Rule`):**
  `bg-[#EF4444]/10 text-[#EF4444] border border-[#EF4444]/25 hover:bg-[#EF4444]/20 text-xs px-3 py-1.5 rounded-lg`

### 3. Log & Payload Code Block
* **Container:** `bg-[#090A0C] border border-white/[0.08] rounded-lg p-3 font-mono text-xs text-gray-300 overflow-x-auto`
* **Highlight Match:** Kata kunci yang memicu aturan atau IOC ditandai dengan `bg-blue-500/20 text-blue-300 px-1 rounded`.

---

## 6. Panduan Implementasi Frontend (`public/`)

Karena antarmuka disajikan langsung dari direktori `public/` pada server `laravel-rust` (`0.0.0.0:8788`), pastikan implementasi mengikuti aturan berikut:

1. **Zero-Build / Lightweight Assets:** Gunakan kelas utilitas yang konsisten dengan palet hex di atas agar berjalan ringan tanpa membebani *binary* Rust.
2. **SSE Stream Resilience:** Komponen indikator koneksi dan progress bar `batch24h` harus menangani *auto-reconnect* `EventSource` secara halus tanpa me-reset posisi *scroll* analis pada tabel alert.
3. **Tabular Alignment:** Seluruh kolom numerik (`rule_id`, `http_status`, `timestamp`, `confidence %`) wajib menggunakan `font-variant-numeric: tabular-nums` dan *font monospace*.