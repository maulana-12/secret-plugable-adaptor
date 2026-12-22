# Glossary

Istilah yang dipakai di seluruh dokumen. Sumber kebenaran definisi: PRD +
detail-plan; decision history untuk keputusan di baliknya.

| Istilah | Definisi |
|---|---|
| **Hub** | Core library (`secret/`) — penjaga secret + sandbox eksekusi generik. Enkripsi/isolasi/rotasi monopoli hub. |
| **Enclave** | Wilayah memori terisolasi di dalam hub tempat plaintext hidup sesaat (open/seal/op). |
| **Envelope (`spa1`)** | Format ciphertext milik hub: `spa1\|1\|keyid\|dekwrap\|nonce\|ct\|tag` (magic/versi literal, keyid teks, field biner base64url, pemisah `\|`). Backend hanya menyimpan blob ini. |
| **AAD** | Additional Authenticated Data — di-bind ke `key` (bukan adaptor): transplant lintas key ditolak; relay lintas backend untuk key yang sama sah. |
| **Vault adaptor** | Peran adaptor yang menghubungkan hub ↔ backend secret. Wajib `Name`+`Get` (ciphertext); opsional `Watcher`/`Versioner`/`Writer`/`Rotator`/`Pruner`. Dibuat pihak ketiga. |
| **Module adaptor (`OpAdaptor`)** | Peran adaptor yang mengeksekusi operasi berbentuk bisnis di dalam enclave scope — satu-satunya kode eksternal yang melihat plaintext. Dibuat pihak ketiga/BE. |
| **`CryptoAdaptor`** | Capability untuk kebutuhan envelope hub sendiri: `WrapDEK`/`UnwrapDEK`/`KDF` (Argon2id, KMS, RSA-wrap). Bukan layanan kripto aplikasi. |
| **`Execute`** | Jalur konsumsi operasi bisnis: `hub.Execute(ctx, ref, op, in)` — open → `OpAdaptor.Run` di enclave → wipe → hasil jadi ke BE. |
| **Operasi kripto generik** | Bawaan hub, gaya KMS: `Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`. BE tukar data; kunci tidak pernah keluar. |
| **Relay** | `hub.Relay(from, to)` — pindahkan ciphertext antar adaptor tanpa dekripsi (sync antar-vault, migrasi, backup). Zero-plaintext. |
| **Cache isolat** | Cache ciphertext + metadata di heap (TTL+LRU, bounded). Plaintext tidak pernah di-cache. Default TTL global 5m; integrasi notify menginvalidasi event-driven sehingga TTL jadi jaring pengaman. |
| **`Pruner` / `RetentionPolicy`** | Capability opsional module adaptor untuk retensi versi: `KeepVersions` (jendela jumlah) dan `MaxAge` (TTL umur), OR; dideklarasikan adaptor, dieksekusi Hub via `Prune`/ticker `WithPruneInterval`/CLI `prune`. Versi latest selalu dilindungi dari TTL; umur tak diketahui tidak dihapus; urutan `CreatedAt` mundur fail-closed (`ErrInvalidVersionOrder`). |
| **`SecretSpec` / `SecretSpecProvider`** | Capability opsional module adaptor (`OpAdaptor`) untuk mendeklarasikan kebutuhan secret yang dikonsumsinya: `EntropyBits` (> 0, kelipatan 8) + `Format` (`raw`/`hex`/`base64url`). Dibaca sekali saat `RegisterOp` (malformed fail-closed `ErrInvalidSecretSpec`); generasi material tetap monopoli Hub (`crypto/rand` → locked buffer → seal → fan-out) via `hub.RotateFor`/`RotateForOps` — multi-op mengambil `max(EntropyBits)`, format konflik fail-closed `ErrSecretSpecConflict`. Prioritas generator: `Generator` eksplisit > spec modul > config rotate CLI (`--op`) > default 256-bit/base64url. |
| **Spot** | Klaim kapasitas (RAM slot + antrian worker) sebelum kerja crypto: `Claim` (blocking) / `TryClaim` (fail-fast) / `Release`. |
| **Keyring / rewrap** | Kumpulan kunci envelope: satu `primary` (seal) + `retired[]` (open). Rewrap = rotasi kunci 3 fase (dual-read → reencrypt → retire). |
| **Transition period** | Window dual-read saat rotasi kunci. Policy per kelas: `immediate` (hard cut) atau `duration T`; precedence ref > adaptor > global. |
| **`KeyProvider`** | Kontrak sumber kunci envelope — milik integrator (keyfile/KMS mereka). Hub tidak pernah membaca env. |
| **Locked buffer** | Alokasi via `mmap+mlock` di luar heap Go: guard pages, canary, `MADV_DONTDUMP`, wipe anti-optimisasi. Fail-closed saat mlock gagal. |
| **`BestEffortDarwinOnly`** | Escape hatch testing di macOS: `secret.EnableBestEffortDarwinOnly()` (config CLI `best_effort_darwin_only`) menoleransi kegagalan mlock/guard/madvise; hanya darwin, eksplisit (tanpa env), harus sebelum alokasi pertama; secret bisa masuk swap/core dump. Default tetap fail-closed. |
| **Fail-closed** | Kegagalan mekanisme keamanan menghasilkan error (bukan fallback diam-diam): mlock gagal, budget RAM penuh, AAD mismatch. |
| **Ref** | Alamat secret: `{Adaptor, Key, Version}`; `Adaptor` kosong = default adaptor. |
| **Conformance kit** | `adaptortest` — test suite untuk memverifikasi adaptor pihak ketiga terhadap kontrak, tanpa kredensial produksi. |
| **General adaptor** | Prinsip: hub mendefinisikan kontrak, tidak membuat implementasi. Semua adaptor dibuat pihak ketiga. |
