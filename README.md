# secret-plugable-adaptor

**Module Go** (library) — CLI hanya opsional — yang menjadi **lapisan tunggal**
antara aplikasi dan secret manager pihak ketiga — Google Secret Manager,
HashiCorp Vault, atau custom vault-manager — melalui kontrak adaptor yang
sangat kecil. Vault yang rotate mandiri mengurus rotasinya sendiri; sebagian
vault butuh trigger manual dan itu bisa dari API modul atau cron via CLI
opsional. Core tidak bergantung pada framework maupun SDK backend; nilai
secret hidup di memori terkunci (locked RAM) dan dienkripsi/dekripsi di dalam
wilayah memori yang diisolasi.

> Status saat ini: **v1 terimplementasi** (rilis terakhir:
> [`v0.1.5`](https://github.com/maulana-12/secret-plugable-adaptor/releases/tag/v0.1.5))
> — core, locked-RAM enclave, CLI kit,
> dan suite milestone M1–M6 sudah ada; `go test -race ./...` hijau dan CI
> meng-enforce aturan bebas-SDK pada setiap push. Target timing NFR diukur
> pada build non-race (test timing di-skip di bawah `-race`). Adaptor produksi
> (GSM, Vault, custom) tetap dibuat pihak ketiga di module mereka. PRD, plan,
> keputusan, dan roadmap ada di `.knowledges/`. Lihat [Roadmap](#status--roadmap).

> **Membuat adaptor?** Panduan langkah-demi-langkah ada di
> [docs/custom-adaptor.md](docs/custom-adaptor.md) — cara membuat **custom
> vault adaptor** (`Adaptor` + capability opsional) dan **module adapter**
> (`OpAdaptor`), lengkap dengan conformance kit.

## What we do in here

Satu kontrak adaptor kecil, dua janji besar:

**1. Plug-anything, framework-free.** Menambah backend secret baru cukup
membuat satu package adaptor **di sisi pemilik backend** — repo ini tidak
menyertakan adaptor produksi apa pun; yang kami kirim hanya kontrak
general adaptor + fake/test kit + panduan. Untuk backend read-only,
kontraknya dua method:

```go
type Adaptor interface {
    Name() string
    Get(ctx context.Context, ref Ref) ([]byte, error) // "how to get": ciphertext envelope
}
```

Untuk operasi berbentuk bisnis ada peran kedua: `OpAdaptor` (`Name` + `Run`)
— satu-satunya kode yang melihat plaintext, dijalankan hub di dalam enclave;
BE hanya menerima hasil jadi. Module adaptor dapat mendeklarasikan kebutuhan
secret-nya (bit/format) lewat capability opsional `SecretSpecProvider` —
generasi, seal, dan fan-out tetap monopoli hub (`hub.RotateFor`).

Kemampuan lain bersifat opsional dan dideteksi otomatis (capability interface):

- `Watcher` — "how to notice rotate" via notify native (GSM Pub/Sub, webhook).
  Manager yang rotate mandiri tanpa notify? Adaptor tetap valid tanpa ini.
- `Versioner` — fallback polling versi.
- `Writer` — target rotasi push dari cron.
- `Rotator` — trigger rotasi vault-managed (backend menghasilkan versi baru).
- `Pruner` — primitif list/delete versi backend (`VersionInfo`: id + waktu
  dibuat) + deklarasi `RetentionPolicy()` milik module adaptor. Tiap module
  mengatur sendiri kebijakan retensinya (`KeepVersions` jumlah, `MaxAge` umur);
  Hub mengevaluasi dan mengeksekusi penghapusan lewat primitif tersebut —
  setelah Rotate/Relay sukses, lewat ticker `WithPruneInterval(d)`, atau
  `hub.Prune(ctx, ref, targets...)` manual/cron (CLI: `secret-adaptor prune`).
  Versi terbaru (latest) selalu dilindungi dari penghapusan karena umur; versi
  tanpa `CreatedAt` tidak pernah dihapus karena umur (fail-safe); urutan
  timestamp yang melanggar kontrak fail-closed (`ErrInvalidVersionOrder`).
  Tanpa `Pruner`, backend tidak pernah dihapus.

Core 100% stdlib Go. SDK backend hanya hidup di package adaptor
masing-masing, dan CI meng-*enforce* itu.

**2. Secret terisolasi — BE tidak pernah melihat plaintext.** Setiap nilai
dialokasikan lewat `mmap + mlock` (fail-closed: mlock gagal = error, bukan
fallback diam-diam), dikelilingi guard pages `PROT_NONE`, canary,
`MADV_DONTDUMP`, `RLIMIT_CORE=0`, dan wipe anti-optimisasi. BE mengonsumsi
secret hanya lewat operasi — plaintext hanya hidup di enclave untuk kode
op adaptor:

```go
mac, _ := hub.HMAC(ctx, ref, data) // BE terima hasil jadi; kunci tetap di enclave
```

## Yang lain di balik itu

| Fitur | Bentuknya |
|---|---|
| Banyak adaptor + default | `hub.Register(a)`, `hub.SetDefault("gsm")`; `Ref{Adaptor: ""}` jatuh ke default |
| Rotasi trigger manual | API modul `hub.Rotate(ctx, ref, gen, targets...)` — jalur utama; modul bisa mendeklarasikan kebutuhan bit/format lewat capability `SecretSpecProvider` dan merotasi lewat `hub.RotateFor(ctx, ref, op, targets...)` (multi-modul: `RotateForOps`, max bits / format konflik fail-closed); `targets` kosong memakai `ref.Adaptor`/default, daftar eksplisit untuk fan-out; CLI opsional `secret-adaptor rotate` (wrapper tipis, flag `--op`) untuk cron eksternal; exit-code friendly |
| Notifikasi rotate | `Watcher` menerjemahkan notify native jadi event hub → aplikasi menerima Event (metadata); ambil hasil terbaru via `Execute` |
| Cache isolat | Cache ciphertext di heap (TTL+LRU, bounded; default 1024 entri / TTL 5 menit) untuk mengurangi pemanggilan vault; plaintext tidak pernah di-cache; invalidasi event-driven atau eksplisit |
| Relay passthrough | `hub.Relay(from, to)` memindahkan ciphertext antar adaptor tanpa dekripsi — sync antar-vault, migrasi, backup: zero-plaintext |
| Retensi versi per ref | Tiap module adaptor mendeklarasikan `RetentionPolicy{KeepVersions, MaxAge}` via `Pruner`; Hub mengevaluasi dan menghapus versi di luar keep-N atau yang kedaluwarsa TTL setelah Rotate/Relay sukses, lewat ticker `WithPruneInterval(d)` (ref yang pernah dilihat Hub), atau `hub.Prune(ctx, ref, targets...)` / CLI `prune` manual/cron. Versi terbaru selalu dilindungi dari TTL; umur tak diketahui dan urutan tidak valid fail-safe. Tanpa policy aktif, tidak ada penghapusan |
| Envelope crypto | enc/dec adalah **monopoli Hub** — adaptor hanya kurir ciphertext; AAD di-bind ke key (transplant lintas key ditolak, relay lintas backend sah); kunci milik integrator via `KeyProvider` (hub tidak pernah membaca env) |
| Kripto sebagai layanan | `Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify` bawaan hub (gaya KMS) — BE tukar data, kunci tidak pernah keluar; operasi berbentuk bisnis = `OpAdaptor` |
| Kapasitas | budget RAM `≤ 75% × MemAvailable` (fail-closed), worker pool + queue dengan coalescing, Spot API (`Claim`/`TryClaim`) untuk BE yang menunggu atau fail-fast |
| Kripto pluggable | capability `CryptoAdaptor` (Argon2id, RSA-wrap, KMS — dibuat pihak ketiga) — core tetap hanya AES-256-GCM + HKDF dari stdlib |

## Arsitektur sekilas

```
┌────────────────────────────────────────────────────┐
│                      CORE (stdlib)                 │
│   Hub ── Registry ── Envelope codec ── locked RAM  │
│         │ (plaintext hanya hidup di sini)          │
└─────────┼──────────────────────────────────────────┘
          │ kontrak adaptor: payload lewat = opaque
   ┌──────────┴───────────────┬──────────────────┐
   ▼                          ▼                  ▼
vault adaptor (dibuat      vault adaptor      crypto adaptor
pihak ketiga): Get +       (dibuat pihak      (dibuat pihak
notify / poll / push       ketiga): polling   ketiga): WrapDEK/KDF
```

Dua mode rotasi (vault pihak ketiga adalah sumber kebenaran):

- **Vault-managed (default)** — vault rotate mandiri → notify native /
  polling → hub re-fetch (cache diperbarui) → subscriber dapat Event
  (metadata); konsumen ambil hasil via `Execute`. Aplikasi cukup `Execute`
  + `Subscribe`.
- **Trigger manual** — vault yang tidak self-rotate: API modul
  `hub.Rotate()` (jalur utama) atau CLI opsional `secret-adaptor rotate`
  (wrapper tipis untuk cron eksternal) → generate → seal → `Put` ciphertext
  → cache diperbarui → subscriber.

## CLI opsional (`secret-adaptor`)

`cmd/secret-adaptor` adalah main contoh perakitan kit `cli` (stdlib `flag` +
JSON, tanpa SDK backend); integrator mendaftarkan adaptor mereka di
`registerAdaptors()`. Semua command menerima `--config <path>`; flag global
`--key-id`/`--key-file` (dan `--rewrap-key-file` untuk rewrap) diletakkan
sebelum nama command. Exit code: `0` sukses, `1` error operasional, `2`
usage. Log hanya metadata (ref, versi, status) — tanpa nilai secret.

| Command | Fungsi |
|---|---|
| `rotate --ref ... [--target a,b] [--op name]` | generate → seal → push ke `Writer` target (default/`ref.Adaptor` atau daftar eksplisit); `--op` memakai `SecretSpec` modul |
| `refresh --ref ...` | paksa re-pull ciphertext dan update cache |
| `get --ref ... [--base64] [--out file] [--allow-plaintext]` | ambil blob opaque; plaintext hanya untuk ref break-glass + flag eksplisit |
| `relay --from ... --to ...` | pindahkan ciphertext antar adaptor tanpa dekripsi |
| `rewrap --ref ... [--key-id ...] [--immediate]` | rotasi kunci envelope tanpa mengubah nilai backend |
| `prune --ref ... [--target a,b]` | enforce `RetentionPolicy` target (`hub.Prune`) |
| `watch --ref ... --exec ... [--arg ...] [--poll-interval ...] [--exec-timeout ...] [--no-initial]` | daemon event rotasi; kirim plaintext ke stdin child |
| `doctor [--json] [--probe-ref ...]` | cek mlock/ulimit, budget RAM, keyfile, dan registrasi tanpa membaca nilai |

Detail flag tiap command ada di `--help` masing-masing; contoh systemd ada di
[examples/cron-rotate](examples/cron-rotate/README.md).

## Struktur repository

```
secret/                   core: Hub, registry, kontrak adaptor, KeyProvider,
                          cache ciphertext, rotasi/relay/rewrap, prune, spot
internal/locked/          locked buffer + enclave enc/dec (stdlib syscall per-OS,
                          tanpa dependency eksternal)
internal/envelope/        format ciphertext spa1 (pemisah "|") + rewrap
internal/capacity/        budget RAM dinamis (≤ 75% MemAvailable) + admission
adaptortest/              fake adaptor + fake op + conformance kit (bukan
                          backend produksi)
cli/                      kit CLI opsional (subcommand, config JSON, doctor)
cmd/secret-adaptor/       main contoh perakitan CLI: rotate | refresh | get |
                          relay | rewrap | watch | prune | doctor
docs/                     panduan custom vault adaptor & module adapter
examples/                 basic, cron-rotate, adaptor-trial (module pihak ketiga
                          di luar tree utama)
.knowledges/              PRD, detail plan, roadmap, decision history, glossary
.github/workflows/        CI (build/vet/test/race/adaptor trial/size) + fuzz
```

## Status & roadmap

Desain lengkap ada di knowledge base (buka dengan `knl-view`):

- `features/secret-plugable-adaptor/prd.md` — requirement, arsitektur, model keamanan, acceptance criteria
- `features/secret-plugable-adaptor/detail-plan.md` — API publik, implementasi locked buffer, trade-off
- `features/secret-plugable-adaptor/crypto-and-capacity.md` — envelope, rotasi kunci, transition period, queue/spot, budget RAM
- `features/secret-plugable-adaptor/benchmark-results.md` — hasil pengukuran & validasi target NFR (PRD §10)
- `features/secret-plugable-adaptor/security-review.md` — review keamanan internal (termasuk retensi versi)
- `features/secret-plugable-adaptor/remediation-plan.md` — tindak lanjut pasca-audit (status selesai)
- `docs/glossary.md` — definisi istilah
- `decisions/2026-12.md` — decision history append-only (DEC-*)
- `roadmap/README.md` — milestone M1–M6 dengan exit criteria:

1. **M1** Core & isolasi memori
2. **M2** Rotasi push + CLI cron + keyring/transition
3. **M3** Watch & subscriber
4. **M4** Kontrak adaptor & ekosistem
5. **M5** Hardening & dokumentasi
6. **M6** Kapasitas, Spot & crypto adaptor

## Kejujuran engineering

- Scope: hub = penjaga + sandbox eksekusi generik. Plaintext tidak pernah
  keluar dari enclave ke BE — yang melihatnya hanya kode op adaptor di
  dalam scope; kami tidak tahu dan tidak perlu tahu apa yang dihitungnya.
- Runtime Go bisa menyalin plaintext tanpa kontrol kita — bukan GC-nya (GC Go
  non-moving), melainkan pertumbuhan stack, spill register saat preemption,
  dan operasi pemakai (`string(plain)`, `append`, marshal) yang membuat
  salinan heap. Salinan paling berbahaya (heap → swap) ditiadakan dengan
  `mmap+mlock` di luar heap; eksekusi op di enclave (scope + wipe) + finalizer
  memperkecil sisa jendela —
  ini batas sistem, bukan jaminan absolut (PRD §8).
  **Pengecualian eksplisit: mode testing darwin**
  (`best_effort_darwin_only` di config CLI / `secret.EnableBestEffortDarwinOnly()`)
  — hanya aktif di macOS, harus di-set sebelum alokasi pertama, dan
  menoleransi kegagalan `mlock`/guard/madvise (secret bisa masuk swap/core
  dump). Bukan untuk produksi; platform lain tetap fail-closed.
- `mlock` dibatasi `ulimit -l` / butuh `CAP_IPC_LOCK` di container —
  `secret-adaptor doctor` memverifikasinya; gagal mlock = fail-closed.
- Nilai di backend adalah ciphertext envelope: tidak terbaca dari console
  backend kecuali ref ber-policy `plaintext` (break-glass, eksplisit di config).

## Non-goals

Bukan KMS/HSM replacement, bukan policy engine IAM, tanpa UI, tanpa sharing
secret antar-proses di v1.
