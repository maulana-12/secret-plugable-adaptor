# Crypto & Capacity — Envelope, Rotasi Kunci, Spot

Status: v1 (terimplementasi) · Melengkapi `prd.md` dan `detail-plan.md`.

Keputusan dasar: **hub tidak pernah membaca env** — env/file/KMS adalah
domain BE yang mengintegrasikan (mereka yang mengaturnya). Hub hanya
menyediakan kontrak `KeyProvider` yang mereka implementasikan sendiri.

## 1. Apa yang dienkripsi & berapa byte (a)

Objek enkripsi: **nilai byte dari setiap `Ref`** (plaintext secret).
Metadata (ref, versi, adaptor asal) tetap plaintext di config/log.

| Kelas | Batas | Contoh | Perlakuan |
|---|---|---|---|
| S | ≤ 4 KiB | password, API key, DSN | inline, slot RAM kecil |
| M | ≤ 64 KiB | JWT (HS256 ~0.3–0.8 KiB, RS256 ~1–2 KiB, token ber-claim hingga ~8 KiB), signed blob | inline; base64 JWT dihitung sebagai byte |
| L | ≤ 1 MiB (cap default) | rantai sertifikat, keystore kecil | inline, alokasi dari pool besar |

- > cap → ditolak dengan error actionable. Envelope ber-chunk (streaming)
  adalah kandidat v2 (lihat §10).
- Payload dienkripsi **utuh** — struktur di dalamnya apa pun itu bukan
  urusan envelope; hub tidak menafsirkan isi.
- Nonce 96-bit acak per Seal; nomor versi format di header envelope untuk
  evolusi tanpa migrasi besar-besaran.

## 2. RSA vs AES (b)

| Peran | Algoritma | Kenapa |
|---|---|---|
| Nilai secret | **AES-256-GCM** (stdlib) | Cepat (AES-NI), AEAD, ukuran payload bebas sampai cap; satu-satunya cipher di core |
| Sub-key | **HKDF-SHA256** (stdlib) | Derive DEK per-ref dari master key |
| Wrap DEK | RSA-OAEP-SHA256 (stdlib), hanya mode provider | RSA **tidak pernah** mengenkripsi nilai (batas plaintext ~446 B @3072-bit, lambat) — hanya membungkus DEK 32 B |
| Cipher alternatif | ChaCha20-Poly1305 | Untuk mesin tanpa AES-NI — via crypto adaptor, bukan core |
| KDF passphrase | **Argon2id** | Memory-hard, tahan GPU — via CryptoAdaptor pihak ketiga (x/crypto), bukan core dan bukan repo kita; derivasi berjalan di dalam Spot claim (default m=64 MiB, t=3, p=4) |

Struktur envelope: `spa1|1|keyid|dekwrap|nonce|ct|tag` — magic dan versi
literal, `keyid` teks biasa, field biner (`dekwrap`/`nonce`/`ct`/`tag`)
base64url; `dekwrap` kosong
pada mode keyfile (DEK = HKDF(master, ref)), berisi DEK ter-wrap pada mode
provider. Dua mode ini menjaga core tetap stdlib-only; provider
(KMS/RSA/Argon2) tinggal colok.

## 3. Rotasi kunci & transition period (c)

Keyring di hub: `primary` (satu, dipakai Seal) + `retired[]` (dipakai Open
saja). Semua kunci hidup di locked buffer.

Tiga fase `rewrap`:

1. **Dual-read** — key baru jadi primary; envelope lama masih sah dibaca
   (keyid lama masih ada di keyring). Tulisan baru otomatis pakai key baru.
2. **Reencrypt** — job background per ref: `Open(old) → Seal(new)` → commit
   keyid baru; coalesce + aturan spot tetap berlaku.
3. **Retire** — setelah semua ref ter-reencrypt ATAU window `transition`
   habis, key lama jadi retired; setelah window lewat → key di-wipe dari
   keyring.

Unknown `keyid` saat Open → error terstruktur + counter metrik, bukan panic.

## 4. Secret yang tidak butuh transition period (d)

Policy per kelas, precedence: **ref > adaptor > global**.

| Policy | Arti | Cocok untuk |
|---|---|---|
| `immediate` | Hard cut: rotate → destroy value lama seketika, tanpa dual-read | Secret ephemeral/high-churn yang konsumennya selalu re-read (password DB hasil cron rotate) |
| `duration T` | Dual-read + reencrypt dalam window T | Secret dengan banyak konsumen yang rollout-nya bertahap |

`immediate` menghemat RAM (tidak ada slot lama+baru berdampingan) dan
menyederhanakan keyring; `duration` membeli kenyamanan rollout. Default
global = `duration 24h`, dioverride eksplisit di config.

Bentuk nilai secret hasil rotate push juga kini bisa dideklarasikan module
adaptor: capability `SecretSpecProvider` (`SecretSpec{EntropyBits, Format}`)
dibaca sekali saat `RegisterOp` dan dipakai `hub.RotateFor`/`RotateForOps`;
prioritas generator: `Generator` eksplisit > spec modul > config CLI
(`--op`) > default 256-bit/base64url. Generasi, seal, dan fan-out tetap
monopoli Hub (DEC-20261221-110531).

## 5. Queue & backpressure (CPU / RAM penuh)

Semua pekerjaan crypto (Open/Seal/rewrap/KDF) melewati worker pool:

- Pool: default `min(4, NumCPU)` worker; queue terbatas (default 1024).
- Job hanya membawa **ciphertext + ref + versi** — tidak ada plaintext di
  queue; plaintext hanya materialized di slot locked milik worker.
- **Coalesce**: banyak Open menunggu untuk ref+versi sama → satu job,
  hasil di-fan-out ke semua pemanggil.
- CPU tinggi (`loadavg 1m > threshold × NumCPU`, dari `/proc/loadavg`) →
  **background queue dijeda** (rewrap/refresh); jalur interaktif tetap jalan.
- Queue penuh: interaktif → pemanggil menunggu spot (§7); background → job
  dibuang + dijadwalkan ulang pada poll berikutnya, tidak menumpuk.

## 6. Budget RAM ≤ 75% dari free RAM

- Ceiling dinamis: `ceiling = min(max_locked_bytes_config, 0.75 ×
  MemAvailable(now))` — `/proc/meminfo`, cache 5 detik.
- Semua alokasi locked dihitung: `active Secrets` (dipegang aplikasi) +
  slot worker + slot KDF. Admission:
  `locked_in_use + requested ≤ ceiling`; jika tidak → masuk queue / claim
  gagal — **bukan** alokasi paksa (fail-closed).
- Cache ciphertext hidup di heap biasa (murah, tidak locked); locked budget
  hanya untuk plaintext sesaat. Plaintext **tidak pernah** di-cache — cache
  ciphertext + TTL/LRU mengurangi pemanggilan vault tanpa melebarkan
  permukaan plaintext.
- `doctor` memverifikasi `ulimit -l` ≥ budget dan menampilkan ceiling
  efektif saat ini.
- Lupa `Destroy` ditutup oleh finalizer + sweeper TTL opsional untuk cache.

## 7. Spot: request & claim (BE menunggu sampai tersedia)

Spot = klaim kapasitas (RAM slot + antrian worker) sebelum kerja crypto.

```go
spot, err := hub.Claim(ctx, secret.SpotRequest{
    Bytes:    n,
    Priority: secret.Interactive,
    Deadline: 30 * time.Second,
})
if err != nil { /* ctx habis / antrian tidak tergrant */ }
defer spot.Release()

out, err := hub.Execute(ctx, ref, op, in) // berjalan selama spot dipegang; plaintext tetap di enclave
```

- `Claim` (blocking, bounded oleh ctx/deadline) untuk jalur interaktif;
  FIFO dalam kelas prioritas + **aging** agar background tidak starvation.
- `TryClaim` (non-blocking) → `ErrCapacityExceeded` untuk BE yang prefer
  fail-fast; pola retry/backoff ditentukan BE sendiri.
- `Release` otomatis saat panic/ctx-cancel (recover di wrapper) — spot
  tidak pernah bocor.
- Spot juga dipakai KDF: `Claim(Bytes: 64 MiB)` sebelum Argon2id →
  derivasi ikut terhitung dalam budget §6.
- Metrik via expvar (stdlib): queue depth, wait p50/p99, grant/deny per
  kelas prioritas.

## 8. Crypto 3rd-party pluggable, hub tetap kecil

- Capability baru **`CryptoAdaptor`** (namespace terpisah dari secret
  adaptor): `WrapDEK` / `UnwrapDEK` / `KDF`. KMS, RSA-wrap, Argon2, atau
  vendor kripto milik tim lain cukup colok di sini.
- **Bukan layanan kripto aplikasi** — `CryptoAdaptor` hanya melayani
  envelope hub sendiri (wrap DEK, KDF kunci). Di luar envelope, hub
  menyediakan operasi kripto generik bawaan (`Encrypt`/`Decrypt`/`Sign`/
  `HMAC`/`Verify`, gaya KMS) dan `OpAdaptor` untuk operasi berbentuk bisnis
  yang berjalan di dalam enclave; hub tetap tidak mengenal arti operasi
  bisnis tersebut.
- Core tetap: AES-256-GCM + HKDF-SHA256 (**keduanya stdlib**) + envelope +
  policy. Tidak ada x/crypto di core; Argon2/KMS hidup di adaptor pihak
  ketiga — repo tidak menyertakan implementasinya. Default envelope tanpa
  `CryptoAdaptor` = keyfile + HKDF (stdlib murni).
- Hub kecil = kontrak kecil: envelope + keyring + spot/queue + admission;
  mekanika kripto berat semuanya di adaptor.

## 9. Acceptance criteria

1. Core tidak pernah memanggil `os.Getenv`/`os.LookupEnv` — CI guard test.
2. `immediate`: setelah rotate tidak ada dual-read; `duration`: kedua keyid
   sah selama window dan tidak sah setelahnya.
3. `rewrap` 3 fase: nilai lama ter-encrypt ulang ke keyid baru; keyid lama
   retire tepat waktu lalu di-wipe.
4. Simulasi MemAvailable rendah: alokasi ditolak/di-queue, proses tetap
   hidup (bukan OOM); pemanggil interaktif menerima grant setelah spot bebas.
5. Derivasi Argon2 (64 MiB) tercatat dalam `locked_in_use` selama berjalan.
6. Queue penuh: background drop+reschedule; interaktif menunggu ≤ deadline.
7. Coalesce: N pemanggil untuk ref+versi sama → tepat 1 kali Open.

## 10. Open questions (sudah dijawab)

- **Default perilaku BE saat kapasitas penuh:** fail-fast (`TryClaim`) sebagai
  default; `Claim` (bounded wait) tersedia untuk jalur interaktif yang
  sengaja memilih menunggu (DEC-20261217-090547).
- **Envelope ber-chunk untuk >1 MiB:** v1 tetap hard-cap 1 MiB
  (`DefaultMaxPayloadSize`); dukungan chunked adalah kandidat v2.
- **Fase-2 reencrypt:** dilakukan eksplisit lewat `hub.Rewrap` / CLI
  `rewrap` (mis. cron) per ref — tidak otomatis di belakang rotasi.
