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
| `Watcher` | `Watch(ctx, ref) (<-chan Event, stop func() error, error)` | Backend punya notify native (Pub/Sub pull [direkomendasikan], push, webhook) |
| `Writer` | `Put(ctx, ref, value *secret.Buffer) error` | Ingin jadi target rotate push / relay |
| `Rotator` | `Rotate(ctx, ref) error` | Backend punya endpoint rotate mandiri yang bisa dipicu |

### Watcher (notify native)

Terjemahkan notifikasi backend menjadi `Event` di channel. Hub yang
melakukan dedupe dan re-fetch — tugasmu hanya meneruskan sinyal:

```go
func (a *Adaptor) Watch(ctx context.Context, ref secret.Ref) (<-chan secret.Event, func() error, error) {
    ch := make(chan secret.Event, 8)
    sub := a.client.Subscribe(ctx, ref.Key) // mis. Pub/Sub push / webhook
    go func() {
        for ev := range sub {
            ch <- secret.Event{Ref: ref, NewVersion: ev.Version, Reason: secret.Notify}
        }
        close(ch)
    }()
    return ch, sub.Close, nil
}
```

**GSM — pola notifikasi:** pesan Pub/Sub berisi metadata (secret path,
version, tipe perubahan), bukan nilai. Dua pola yang didukung:

1. **Pull subscription (direkomendasikan)** — adaptor menarik pesan dari
   subscription (streaming/poll): tanpa endpoint publik, bekerja di belakang
   NAT/firewall, BE tidak tersentuh. Setiap pesan → `Event{Ref, NewVersion,
   Reason: Notify}` ke channel.
2. **Push / relai BE** — subscription push ke endpoint, atau subscription
   milik BE yang merelai pesan via `hub.Notify(ctx, ref, version)`. Metadata
   saja — BE tidak menyentuh nilai secret.

Pattern webhook push: server `net/http` stdlib yang menerima POST notifikasi,
validasi (auth/HMAC sesuai backend), lalu emit ke channel. Contoh lengkap
ada di panduan per-backend (lihat `detail-plan.md` §7).

### Writer (rotate push / relay target)

```go
func (a *Adaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
    ct, err := value.Bytes() // ciphertext envelope — jangan isi plaintext
    if err != nil { return err }
    return a.client.AddVersion(ctx, ref.Key, ct) // add-version, JANGAN overwrite-in-place
}
```

**Semantik `Put`:** selalu *add version baru* (GSM-style) bila backend
mendukung — history rotasi tetap tersedia dan rollback memungkinkan.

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

Yang diperiksa: round-trip ciphertext Get/Put, semantik versi, perilaku
error, dan (bila ada) Watch/Relay. Test integration dengan kredensial
produksi adalah tanggung jawab repo adaptormu sendiri.

## 6. Registrasi

**Library (module-first):**

```go
hub := secret.New()
hub.Register(yourvault.New(cfg))     // peran vault
hub.RegisterOp(myops.New())          // peran module adaptor (opsional)
hub.SetDefault("yourvault")

out, _ := hub.Execute(ctx, secret.Ref{Key: "db/password"}, "your-op", in)
```

**CLI (perakitan binary):** Go tidak memuat adaptor runtime — kamu merakit
binary sendiri dari kit `cli` dengan map type→constructor milikmu:

```go
// main.go mu
cli.Run(cli.Options{
    Adaptors: map[string]func(cfg json.RawMessage) (secret.Adaptor, error){
        "yourvault": func(raw json.RawMessage) (secret.Adaptor, error) { return New(parse(raw)) },
    },
})
```

## Checklist akhir

- [ ] `Name` + `Get` (2 method minimum) ✓
- [ ] Tidak ada dekode/log ciphertext ✓
- [ ] `Put` add-version (bila diimplementasikan) ✓
- [ ] `adaptortest.Conformance` lulus ✓
- [ ] `go list -deps` module-mu: SDK backend hanya di package adaptor ✓
