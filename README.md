# secret-plugable-adaptor

**Module Go** (library) — CLI hanya opsional — yang menjadi **lapisan tunggal**
antara aplikasi dan secret manager pihak ketiga — Google Secret Manager,
HashiCorp Vault, atau custom vault-manager — melalui kontrak adaptor yang
sangat kecil. Vault yang rotate mandiri mengurus rotasinya sendiri; sebagian
vault butuh trigger manual dan itu bisa dari API modul atau cron via CLI
opsional. Core tidak bergantung pada framework maupun SDK backend; nilai
secret hidup di memori terkunci (locked RAM) dan dienkripsi/dekripsi di dalam
wilayah memori yang diisolasi.

> Status saat ini: **v1 terimplementasi** — core, locked-RAM enclave, CLI kit,
> dan suite milestone M1–M6 sudah ada; `go test -race ./...` hijau dan CI
> meng-enforce aturan bebas-SDK pada setiap push. Adaptor produksi (GSM,
> Vault, custom) tetap dibuat pihak ketiga di module mereka. PRD, plan,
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
BE hanya menerima hasil jadi.

Kemampuan lain bersifat opsional dan dideteksi otomatis (capability interface):

- `Watcher` — "how to notice rotate" via notify native (GSM Pub/Sub, webhook).
  Manager yang rotate mandiri tanpa notify? Adaptor tetap valid tanpa ini.
- `Versioner` — fallback polling versi.
- `Writer` — target rotasi push dari cron.
- `Pruner` — primitif list/delete versi backend (`VersionInfo`: id + waktu
  dibuat) + deklarasi `RetentionPolicy()` milik module adaptor. Tiap module
  mengatur sendiri kebijakan bertahannya (`KeepVersions` jumlah, `MaxAge` umur);
  Hub yang mengevaluasi dan mengeksekusi penghapusan lewat primitif tersebut —
  setelah Rotate/Relay sukses, lewat ticker `WithPruneInterval(d)`, atau
  `hub.Prune(ctx, ref)` manual/cron (CLI: `secret-adaptor prune`). Versi
  terbaru (latest) selalu dilindungi dari penghapusan karena umur. Backend
  tetap bodoh. Versi yang tidak
  melaporkan waktu dibuat tidak pernah dihapus karena umur (fail-safe). Tanpa
  `Pruner`, backend tidak pernah dihapus.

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
| Rotasi trigger manual | API modul `hub.Rotate(ctx, ref, gen)` — jalur utama; CLI opsional `secret-adaptor rotate` (wrapper tipis) untuk cron eksternal; exit-code friendly, fan-out ke replica |
| Notifikasi rotate | `Watcher` menerjemahkan notify native jadi event hub → aplikasi menerima Event (metadata); ambil hasil terbaru via `Execute` |
| Cache isolat | Cache ciphertext di heap (TTL+LRU, bounded) untuk mengurangi pemanggilan vault; plaintext tidak pernah di-cache; invalidasi event-driven atau eksplisit |
| Relay passthrough | `hub.Relay(from, to)` memindahkan ciphertext antar adaptor tanpa dekripsi — sync antar-vault, migrasi, backup: zero-plaintext |
| Retensi versi per ref | Tiap module adaptor mendeklarasikan `RetentionPolicy{KeepVersions, MaxAge}` via `Pruner`; Hub mengevaluasi dan menghapus versi di luar keep-N atau yang kedaluwarsa TTL setelah Rotate/Relay sukses, lewat ticker `WithPruneInterval(d)` (ref yang pernah dilihat Hub), atau `hub.Prune(ctx, ref)` / CLI `prune` manual/cron. Versi terbaru selalu dilindungi dari TTL. Tanpa policy aktif, tidak ada penghapusan |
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

## Layout yang direncanakan

```
secret/                   core: Hub, registry, kontrak adaptor, KeyProvider
internal/locked/          locked buffer + enclave enc/dec (x/sys/unix)
internal/envelope/        format ciphertext spa1 + rewrap (monopoli core)
cmd/secret-adaptor/       CLI opsional (wrapper tipis): rotate | refresh |
                          get | relay | rewrap | watch | prune | doctor
adaptortest/              fake adaptor + conformance kit (bukan backend
                          produksi — adaptor dibuat pihak ketiga)
docs/                     panduan custom vault adaptor & module adapter
cli/ + cmd/               kit CLI opsional + main contoh perakitan
examples/                 basic, cron-rotate
```

## Status & roadmap

Desain lengkap ada di knowledge base (buka dengan `knl-view`):

- `features/secret-plugable-adaptor/prd.md` — requirement, arsitektur, model keamanan, acceptance criteria
- `features/secret-plugable-adaptor/detail-plan.md` — API publik, implementasi locked buffer, trade-off
- `features/secret-plugable-adaptor/crypto-and-capacity.md` — envelope, rotasi kunci, transition period, queue/spot, budget RAM
- `features/secret-plugable-adaptor/benchmark-results.md` — hasil pengukuran & validasi target NFR (PRD §10)
- `roadmap/README.md` — milestone M1–M6 dengan exit criteria:

1. **M1** Core & isolasi memori
2. **M2** Rotasi push + CLI cron + keyring/transition
3. **M3** Watch & subscriber
4. **M4** Adaptor bawaan (GSM, Vault, custom)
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
  alokasi di luar heap; eksekusi op di enclave (scope + wipe) + finalizer
  memperkecil sisa jendela —
  ini batas sistem, bukan jaminan absolut (PRD §8).
- `mlock` dibatasi `ulimit -l` / butuh `CAP_IPC_LOCK` di container —
  `secret-adaptor doctor` memverifikasinya; gagal mlock = fail-closed.
- Nilai di backend adalah ciphertext envelope: tidak terbaca dari console
  backend kecuali ref ber-policy `plaintext` (break-glass, eksplisit di config).

## Non-goals

Bukan KMS/HSM replacement, bukan policy engine IAM, tanpa UI, tanpa sharing
secret antar-proses di v1.
