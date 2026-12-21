# How to Make a Vault Adapter

Panduan untuk pemilik backend secret (GSM, HashiCorp Vault, custom
vault-manager, atau sembarang penyimpanan) yang ingin memasangkan
backends-nya ke `secret-plugable-adaptor`.

## 0. Prinsip sebelum menulis kode

1. **Adaptor = kurir ciphertext.** `Get` mengembalikan ciphertext envelope
   apa adanya; `Put` menulis ciphertext apa adanya. Kamu **tidak pernah**
   melihat plaintext, tidak perlu dekode, tidak perlu tahu format envelope.
2. **Repo hub tidak menyertakan adaptor** — kamu membuatnya di module
   milikmu sendiri dan meng-import kontrak dari module hub.
3. **Minimum read-only = 2 method** (`Name` + `Get`). Semua kemampuan lain
   opsional dan dideteksi otomatis (capability detection saat `Register`).

## 1. Setup package

```bash
mkdir yourvault-adaptor && cd yourvault-adaptor
go mod init github.com/you/yourvault-adaptor
go get github.com/maulana-12/secret-plugable-adaptor
```

## 2. Wajib: `Name` + `Get` (read-only)

```go
package yourvault

import (
    "context"

    "github.com/maulana-12/secret-plugable-adaptor/secret"
)

type Adaptor struct {
    client YourBackendClient // SDK backend-mu
}

func New(cfg Config) *Adaptor { return &Adaptor{client: newClient(cfg)} }

func (a *Adaptor) Name() string { return "yourvault" }

// Get mengembalikan ciphertext envelope apa adanya dari backend.
// Jangan dekode. Jangan log. Jangan modifikasi.
func (a *Adaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
    return a.client.Fetch(ctx, ref.Key, ref.Version) // []byte ciphertext
}
```

**Pemetaan `Ref`:** `ref.Key` → nama/path secret di backend-mu;
`ref.Version` → versi spesifik (kosong = latest). `ref.Adaptor` tidak
perlu kamu pedulikan — hub yang me-resolve ke adaptor yang tepat.

## 3. Opsional: capability sesuai kemampuan backend

Implement interface tambahan; hub mendeteksinya lewat type assertion saat
`Register`. Tidak ada registrasi terpisah.

| Capability | Interface | Kapan perlu |
|---|---|---|
| `Versioner` | `Version(ctx, ref) (string, error)` | Backend tanpa push notify → fallback polling versi; juga untuk dedupe event |
| `Watcher` | `Watch(ctx, ref) (events <-chan Event, stop func() error, err error)` | Backend punya notify native (Pub/Sub pull [direkomendasikan], push, webhook) |
| `Writer` | `Put(ctx, ref, value *secret.Buffer) error` | Ingin jadi target rotate push / relay |
| `Rotator` | `Rotate(ctx, ref) (string, error)` | Backend punya endpoint rotate mandiri yang bisa dipicu |
| `Pruner` | `RetentionPolicy() RetentionPolicy` + `ListVersions(ctx, ref) ([]VersionInfo, error)` + `DeleteVersion(ctx, ref, version string) error` | Ingin retensi versi dieksekusi Hub (opt-in; policy dideklarasikan module adaptor) |

### Watcher (notify native)

Terjemahkan notifikasi backend menjadi `Event` di channel. Hub yang
melakukan dedupe dan re-fetch — tugasmu hanya meneruskan sinyal:

```go
import "sync"

func (a *Adaptor) Watch(ctx context.Context, ref secret.Ref) (<-chan secret.Event, func() error, error) {
    ctx, cancel := context.WithCancel(ctx)
    sub, err := a.client.Subscribe(ctx, ref.Key) // mis. Pub/Sub pull / webhook client
    if err != nil {
        cancel()
        return nil, nil, err
    }
    ch := make(chan secret.Event, 8)
    go func() {
        defer close(ch)
        for ev := range sub.Events() {
            select {
            // Metadata saja: JANGAN pernah mengirim nilai secret.
            case ch <- secret.Event{Ref: ref, NewVersion: ev.Version, Reason: secret.EventNotify}:
            case <-ctx.Done():
                return
            }
        }
    }()
    var once sync.Once
    var stopErr error
    stop := func() error {
        once.Do(func() { // stop wajib idempoten (conformance memanggil 2x)
            cancel()
            stopErr = sub.Close()
        })
        return stopErr
    }
    return ch, stop, nil
}
```

`stop` wajib idempoten dan menghentikan pengiriman event; `ctx` batal juga
menghentikan `Watch`. Channel hanya membawa metadata (`Ref`, versi,
`Reason`) — tanpa nilai secret. Hub yang melakukan dedupe dan re-fetch.

**GSM — pola notifikasi:** pesan Pub/Sub berisi metadata (secret path,
version, tipe perubahan), bukan nilai. Dua pola yang didukung:

1. **Pull subscription (direkomendasikan)** — adaptor menarik pesan dari
   subscription (streaming/poll): tanpa endpoint publik, bekerja di belakang
   NAT/firewall, BE tidak tersentuh. Setiap pesan → `Event{Ref, NewVersion,
   Reason: EventNotify}` ke channel.
2. **Push / relai BE** — subscription push ke endpoint, atau subscription
   milik BE yang merelai pesan via `RotationWatcher.Notify(ctx, ref, version)`
   (atau webhook `RotationWatcher.NotifyHandler()`). Metadata saja — BE tidak
   menyentuh nilai secret.

Pattern webhook push: server `net/http` stdlib yang menerima POST notifikasi,
validasi (auth/HMAC sesuai backend), lalu emit ke channel. Panduan lengkap
ada di `docs/custom-adaptor.md` dan `detail-plan.md` §7.

### Writer (rotate push / relay target)

```go
func (a *Adaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
    var ct []byte
    if err := value.Reveal(func(raw []byte) error {
        // Salin keluar dari scope reveal sebelum operasi jaringan;
        // jangan retain raw setelah fn kembali.
        ct = append([]byte(nil), raw...)
        return nil
    }); err != nil {
        return err
    }
    return a.client.AddVersion(ctx, ref.Key, ct) // add-version, JANGAN overwrite-in-place
}
```

**Semantik `Put`:** selalu *add version baru* (GSM-style) bila backend
mendukung — history rotasi tetap tersedia dan rollback memungkinkan.

### Pruner (retensi versi)

`Pruner` bersifat opt-in. Module adaptor mendeklarasikan
`RetentionPolicy{KeepVersions, MaxAge}` (OR; nol = bound nonaktif) lewat
`RetentionPolicy()`, lalu menyediakan `ListVersions` (terurut
terlama→terbaru; `CreatedAt` non-decreasing, timestamp mundur →
`ErrInvalidVersionOrder` fail-closed) dan `DeleteVersion` (versi tak dikenal
gagal tanpa efek samping). Hub yang mengevaluasi policy dan menghapus versi
setelah Rotate/Relay sukses, lewat ticker `WithPruneInterval`, atau
`hub.Prune`/CLI `prune`. Versi latest dan versi tanpa `CreatedAt` tidak pernah
dihapus karena umur. Detail lengkap ada di `docs/custom-adaptor.md` §1.3.

## 4. Aturan keamanan (wajib)

1. **Buta total**: adaptor tidak pernah membuka/meng-parse envelope.
   Enkripsi adalah monopoli hub (`DEC-20261216-123327`).
2. **Log minimal**: hanya ref + status + versi — tidak ada ciphertext,
   tidak ada nilai, tidak ada kredensial di log/error.
3. **Error berkonteks**: bungkus error dengan `ref` (key + versi), tanpa
   isi payload.
4. **Context propagation**: semua call backend menerima `ctx`; hormati
   timeout/cancel.
5. **Idempoten & add-version** untuk `Put`; transaksi multi-versi tidak
   dibutuhkan — hub yang urus urutan fan-out.

## 5. Verifikasi: conformance kit

Jalankan conformance dari repo hub — memverifikasi semantik kontrak tanpa
kredensial produksi (memakai fake backend yang kamu sediakan):

```go
func TestConformance(t *testing.T) {
    adaptortest.Conformance(t, New(testConfig()))
}
```

Yang diperiksa: `Name`, `GetUnknownKey`, dan semantik capability yang
terdeteksi (`Writer` round-trip ciphertext, `Versioner`/`Rotator`/`Watcher`/
`Pruner` bila diimplementasikan). Adaptor read-only tanpa capability opsional
tetap valid. Test integration dengan kredensial produksi adalah tanggung
jawab repo adaptormu sendiri.

## 6. Registrasi

**Library (module-first):**

```go
hub, err := secret.New()
if err != nil { /* ... */ }
defer func() { _ = hub.Close() }()
if err := hub.Register(yourvault.New(cfg)); err != nil { /* ... */ } // peran vault
if err := hub.RegisterOp(myops.New()); err != nil { /* ... */ }    // peran module adaptor (opsional)
if err := hub.SetDefault("yourvault"); err != nil { /* ... */ }

out, err := hub.Execute(ctx, secret.Ref{Key: "db/password"}, "your-op", in)
```

**CLI (perakitan binary):** Go tidak memuat adaptor runtime — kamu merakit
binary sendiri dari kit `cli` dengan map type→constructor milikmu:

```go
// main.go milikmu
func main() {
    ctx := context.Background()
    opts := cli.Options{
        Adaptors: map[string]cli.AdaptorFactory{
            "yourvault": func(ctx context.Context, cfg cli.AdaptorConfig) (secret.Adaptor, error) {
                return New(parseConfig(cfg.Raw))
            },
        },
        KeyProvider: func(ctx context.Context, cfg cli.Config) (secret.KeyProvider, error) {
            return secret.NewFileKeyProvider("k1", "/etc/app/envelope.key")
        },
        // KeyProviderByID opsional untuk `rewrap --key-id`...
    }
    os.Exit(cli.Run(ctx, os.Args[1:], opts))
}
```

## Checklist akhir

- [ ] `Name` + `Get` (2 method minimum) ✓
- [ ] Tidak ada dekode/log ciphertext ✓
- [ ] `Put` add-version (bila diimplementasikan) ✓
- [ ] `adaptortest.Conformance` lulus ✓
- [ ] `go list -deps` module-mu: SDK backend hanya di package adaptor ✓
