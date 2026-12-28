# secret-plugable-adaptor

**Module Go** (library murni, tanpa CLI bawaan) yang menjadi **lapisan tunggal**
antara aplikasi dan secret manager pihak ketiga — Google Secret Manager,
HashiCorp Vault, atau custom vault-manager — melalui **dua kontrak ketat**:
**Vault Adaptor** (`Adaptor`) dan **Module Adaptor** (`OpAdaptor`).

> Status saat ini: **M7 terimplementasi** (keputusan `DEC-20261222-163331`,
> `DEC-20261222-163332`) — core 100% stdlib Go, locked-RAM enclave,
> `OpCall`/`WatchResult`, `OpRunner`, `RotateNotify`, `VersionStore`, dan
> guard CI bebas-SDK/env/jalur-ke-3. CLI bawaan, jalur kripto generik
> (`CryptoAdaptor`), `Watcher`/`Versioner`/`RotationWatcher`, `hub.Envelope()`,
> dan break-glass `Plaintext` sudah dihapus.

> **Membuat adaptor?** Panduan lengkap ada di
> [docs/custom-adaptor.md](docs/custom-adaptor.md).

## Arsitektur 2 Jalur (`BE ↔ Module ↔ Hub ↔ Vault`)

- **BE hanya berkomunikasi dengan Module Adaptor** (membuat `OpCall`, memanggil
  module, membaca hasil via `OpCall.WatchResult`). BE tidak pernah memanggil
  `hub.Execute`, tidak pernah menerima plaintext, dan tidak pernah mengambil
  blob ciphertext `spa1` mentah dari Hub.
- **Hub** memonopoli generasi secret (`crypto/rand` sesuai `SecretSpec`
  module), isolasi locked RAM (`mmap + mlock + guard pages + canary +
  MADV_DONTDUMP`), enkripsi/dekripsi envelope `spa1` (AAD terikat ke `Ref.Key`),
  evaluasi lifecycle (`TTL`, `MaxKeep`, `GraceTTL`), dan `RotateNotify()`.
- **Vault Adaptor** (`Name`, `Get`, `Put`, `Rotate`, plus optional
  `VersionStore`) hanya memindahkan ciphertext opaque — tidak pernah melihat
  plaintext, tidak pernah generate secret, dan tidak mendeklarasikan
  TTL/retensi.

### Kontrak Vault Adaptor

```go
type Adaptor interface {
    Name() string
    Get(ctx context.Context, ref Ref) ([]byte, error)
    Put(ctx context.Context, ref Ref, value *Buffer) error                // inisialisasi awal
    Rotate(ctx context.Context, ref Ref, value *Buffer) (string, error)   // penggantian versi (ciphertext Hub)
}

// Capability opsional untuk evaluasi TTL dan pruning:
type VersionStore interface {
    ListVersions(ctx context.Context, ref Ref) ([]VersionInfo, error)     // oldest -> newest
    DeleteVersion(ctx context.Context, ref Ref, version string) error
}
```

Key yang belum ada wajib mengembalikan error yang membungkus
`secret.ErrSecretNotFound` (dan slice `nil`).

### Kontrak Module Adaptor

```go
type OpAdaptor interface {
    Name() string               // identitas unik module
    Ref() Ref                   // eksklusif 1 module (duplikat → ErrDuplicateModuleRef)
    SecretSpec() SecretSpec     // wajib (EntropyBits & Format; di-generate Hub)
    Lifecycle() LifecyclePolicy // wajib (MaxKeep >= 1, TTL >= 0, GraceTTL > 0 bila MaxKeep > 1)
    Run(ctx context.Context, plain *Buffer, in []byte) ([]byte, error)
}
```

`hub.RegisterOp(mod)` mengembalikan `OpRunner` eksklusif yang terikat
permanen pada `mod.Ref()`. Setiap permintaan BE memakai satu instance
`OpCall` single-use (`secret.NewOpCall(ctx, in)` → `mod.Execute(call)` →
`call.WatchResult(fn)`), sehingga eksekusi konkuren tidak bisa tertukar tanpa
correlation ID global.

## API Hub utama

| API | Fungsi |
|---|---|
| `hub.Register(vault)` / `hub.SetDefault(name)` | Registrasi vault adaptor & default (menolak kolisi `ErrDuplicateModuleRef`) |
| `hub.RegisterOp(mod) (OpRunner, error)` | Validasi deklarasi wajib module & kembalikan runner eksklusif |
| `hub.RotateNotify(ctx)` | Pemicu cron/in-process: cek `TTL` via `VersionStore` → `Put`/`Rotate` (generate & seal Hub) → prune `MaxKeep`/`GraceTTL` |
| `hub.RotateFor(ctx, opName, targets...)` | Rotasi manual memakai `Ref` & `SecretSpec` milik module |
| `hub.Rotate(ctx, ref, gen, targets...)` | Rotasi manual untuk ref yang tidak dimiliki module terdaftar |
| `hub.Prune(ctx, ref, targets...)` | Evaluasi retensi `MaxKeep`/`GraceTTL` per target terhadap module pemiliknya |
| `hub.Relay(ctx, from, to)` | Pindahkan ciphertext `spa1` antar vault tanpa membuka enclave (zero-plaintext) |
| `hub.Refresh(ctx, ref)` | Paksa re-fetch ciphertext & perbarui cache |
| `hub.Rewrap(ctx, ref, opts)` | Rotasi kunci master envelope (`primary` + `retired[]`): envelope ter-enkripsi-ulang ditulis kembali ke vault sebagai versi baru (nilai secret tidak berubah) sebelum kunci baru dipromosikan; kegagalan tulis backend membatalkan transisi tanpa mengubah state |
| `hub.Subscribe(ref, fn)` | Event metadata-only saat rotasi terjadi |

## Struktur repository

```
secret/                   core: Hub, registry, OpCall/OpRunner, kontrak adaptor,
                          KeyProvider, cache ciphertext, RotateNotify, relay,
                          rewrap, prune, audit, spot
internal/locked/          locked buffer + enclave enc/dec (stdlib syscall per-OS)
internal/envelope/        format ciphertext spa1 (pemisah "|") + rewrap
internal/capacity/        budget RAM dinamis (≤ 75% MemAvailable) + admission
adaptortest/              fake adaptor + fake op + conformance kit
docs/                     panduan custom vault & module adaptor
examples/                 basic, adaptor-trial (module pihak ketiga out-of-tree)
.knowledges/              PRD, detail plan, roadmap, decision history, glossary
.github/workflows/        CI (build/vet/test/race/adaptor trial) + fuzz
```

## Dokumentasi & keputusan

- [docs/custom-adaptor.md](docs/custom-adaptor.md) — panduan lengkap vault & module adaptor
- [`.knowledges/roadmap/README.md`](.knowledges/roadmap/README.md) — milestone M1–M7
- [`.knowledges/decisions/2026-12.md`](.knowledges/decisions/2026-12.md) — decision history append-only (`DEC-*`)
- [`.knowledges/docs/`](.knowledges/docs/) — panduan ringkas & glossary

## Kejujuran engineering & non-goals

- Core 100% stdlib Go; tidak pernah memanggil `os.Getenv`/`LookupEnv`; gagal
  `mlock` = fail-closed (`ErrMlockFailed`).
- Pengecualian testing macOS: `secret.EnableBestEffortDarwinOnly()` (eksplisit,
  hanya darwin, sebelum alokasi pertama; bukan untuk produksi).
- Bukan KMS/HSM replacement, bukan policy engine IAM, tanpa UI, tanpa CLI
  bawaan (BE merakit CLI/cron sendiri dan memanggil `hub.RotateNotify(ctx)`),
  dan tidak menyertakan adaptor produksi di repo ini.
