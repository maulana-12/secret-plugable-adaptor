# Panduan: Custom Vault Adaptor & Module Adapter

Panduan ini untuk dua orang yang berbeda:

| Peran | Interface | Melihat plaintext? | Dimiliki siapa |
|---|---|---|---|
| **Vault adaptor** | `secret.Adaptor` (+ capability opsional) | **Tidak** — hanya memindahkan ciphertext | Pemilik backend secret (GSM, Vault, vault-manager internal, …) |
| **Module adapter** | `secret.OpAdaptor` | **Ya** — tapi hanya di dalam scope `Run`, di enclave Hub | Pemilik logika bisnis (sign JWT, encrypt kolom DB, …) |

Repo ini **tidak menyertakan adaptor produksi apa pun** — yang kami kirim hanya
kontrak, fake/test kit (`adaptortest/`), dan panduan ini. SDK backend hidup di
package adaptor masing-masing; core 100% Go stdlib.

Pipa eksekusi `hub.Execute` secara sekilas — ini menjelaskan kenapa aturan di
bawah ada:

```
Execute(ctx, ref, op, in)
  → cache hit? kalau tidak: adaptor.Get(ref)          [ciphertext opaque]
  → buka envelope di locked RAM (mmap + mlock)        [plaintext lahir di sini]
  → op.Run(ctx, plain, in) di dalam scope reveal      [satu-satunya jendela plaintext]
  → destroy plain (panic-safe)                        [fail-closed]
  → caller hanya menerima hasil jadi                  [tanpa material mentah]
```

---

## Bagian 1 — Custom vault adaptor

### 1.1 Kontrak wajib: `Name` + `Get`

```go
type Adaptor interface {
    // Name adalah registry key yang dipakai Ref.Adaptor dan SetDefault.
    Name() string
    // Get mengambil ciphertext envelope yang opaque untuk ref.
    Get(ctx context.Context, ref Ref) ([]byte, error)
}
```

Aturan kontrak yang harus dipenuhi (di-enforce conformance kit bila relevan):

- `Name()` **non-empty dan bebas delimiter** — tidak boleh mengandung
  `|`, `\r`, `\n`, `\x00` (dipakai registry dan log value-free).
- `Get` mengembalikan **payload opaque apa adanya**. Jangan parse, dekripsi,
  dekompresi, atau mengubah satu byte pun: Hub-lah satu-satunya yang membuka
  envelope (format `spa1`) di locked RAM.
- Key yang tidak ada → **kembalikan error dengan payload nil** (conformance:
  `GetUnknownKey`).
- Hormati `ctx` (batal = error), dan bersifat aman dipanggil konkuren.

### 1.2 Contoh minimal: adaptor read-only

Contoh di bawah membungkus sebuah HTTP API fiktif `corp-vault` dengan stdlib
saja — polanya identik untuk SDK GSM/Vault mana pun:

```go
package corpvault

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// Adaptor membungkus corp-vault. Client/API SDK apa pun hidup di package
// ini; core tidak menyertakannya dan tidak boleh mengimpornya.
type Adaptor struct {
	baseURL string
	client  *http.Client
}

func New(baseURL string, client *http.Client) *Adaptor {
	return &Adaptor{baseURL: baseURL, client: client}
}

func (a *Adaptor) Name() string { return "corpvault" }

// Get mengambil ciphertext envelope apa adanya. Jangan interpretasi
// byte payload — Hub yang membukanya di locked RAM.
func (a *Adaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	url := fmt.Sprintf("%s/v1/secrets/%s/versions/%s",
		a.baseURL, ref.Key, versionOrLatest(ref.Version))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("corpvault: secret %q not found", ref.Key)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("corpvault: GET %q: status %d", ref.Key, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // opaque: jangan disentuh
}

func versionOrLatest(v string) string {
	if v == "" {
		return "latest" // Ref.Version kosong = versi terbaru
	}
	return v
}
```

Adaptor dua-method ini **sudah valid dan sudah bisa dipakai** — untuk backend
read-only tidak ada yang lain yang diwajibkan.

### 1.3 Capability opsional (dideteksi otomatis)

Semua capability bersifat opsional. Hub mendeteksinya lewat **type assertion**
saat `hub.Register` — Anda cukup menambahkan method pada tipe adaptor, tanpa
registrasi tambahan.

#### `Versioner` — fallback polling

Backend tanpa push native tetap bisa mendeteksi rotasi lewat polling versi:

```go
// Version melaporkan versi backend saat ini untuk ref.
func (a *Adaptor) Version(ctx context.Context, ref secret.Ref) (string, error) {
	// ... panggil endpoint metadata versi, kembalikan id versinya ...
}
```

Dipakai oleh `RotationWatcher.Poll` (dengan jitter, lihat §3.2) dan oleh Hub
untuk menandai versi pada `Refresh`/`Rotate`.

#### `Writer` — target `Rotate` dan `Relay`

```go
// Put menyimpan value (ciphertext opaque) sebagai versi baru ref.
func (a *Adaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
	if value == nil || value.IsDestroyed() {
		return secret.ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		// Salin keluar dari scope reveal sebelum operasi jaringan;
		// jangan retain raw setelah fn kembali.
		payload = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		return err
	}
	// POST/upload payload ke backend APA ADANYA — byte-identical.
	// Conformance menuntut: Get setelah Put mengembalikan byte yang sama.
	...
}
```

Implementasi `Writer` membuat adaptor Anda bisa menjadi target:

- `hub.Rotate(ctx, ref, gen, "corpvault")` — Hub yang generate, seal, lalu
  push ciphertext ke Anda; dan
- `hub.Relay(ctx, from, to)` — sync antar-vault tanpa dekripsi (butuh `Writer`
  di adaptor tujuan; key `from` dan `to` harus sama karena AAD envelope
  ter-bind ke `ref.Key`).

Tanpa `Writer`, adaptor tetap valid sebagai backend read-only murni.

#### `Pruner` — primitif retensi versi (kebijakan dipegang Hub)

Backend yang mengizinkan penghapusan versi lama menyediakan dua primitif dan
mendeklarasikan kebijakan retensinya sendiri lewat `RetentionPolicy()`.
**Module adaptor mengatur kebijakan; Hub yang mengevaluasi dan mengeksekusi
penghapusan** — setelah Rotate/Relay sukses, lewat ticker `WithPruneInterval(d)`,
atau `hub.Prune` / CLI `secret-adaptor prune` manual/cron — untuk menyisakan
versi terbaru (latest + versi transisi) dan menghapus yang kedaluwarsa.

```go
// RetentionPolicy adalah kebijakan versi yang dideklarasikan module adaptor.
// KeepVersions = jendela jumlah; MaxAge = TTL umur; keduanya OR.
// Nol berarti bound nonaktif; policy nol menonaktifkan pruning (fail-safe).
type RetentionPolicy struct {
    KeepVersions int
    MaxAge       time.Duration
}

// VersionInfo adalah metadata satu versi backend: id + waktu dibuat
// (CreatedAt boleh zero bila backend tidak menyediakannya — versi dengan
// umur tak diketahui tidak pernah dihapus karena umur, fail-safe).
type VersionInfo struct {
    ID        string
    CreatedAt time.Time
}

// RetentionPolicy mendeklarasikan policy module adaptor ini; Hub membacanya
// sekali saat Register (bound negatif ditolak).
func (a *Adaptor) RetentionPolicy() secret.RetentionPolicy

// ListVersions melaporkan versi backend ref, terlama lebih dulu dan
// terbaru terakhir. Key absen → error + slice nil.
func (a *Adaptor) ListVersions(ctx context.Context, ref secret.Ref) ([]secret.VersionInfo, error)

// DeleteVersion menghapus satu versi ref. Versi tak dikenal harus gagal
// tanpa efek samping.
func (a *Adaptor) DeleteVersion(ctx context.Context, ref secret.Ref, version string) error
```

Aturan `Pruner`:

- `RetentionPolicy` berasal dari konfigurasi module adaptor (mis. field di
  `Config`); Hub tidak punya policy global per ref.
- `RetentionPolicy()` dibaca sekali saat `Register`; bound negatif ditolak.
  Policy nol (`KeepVersions==0 && MaxAge==0`) menonaktifkan pruning.
- `ListVersions` terurut **terlama → terbaru**; id-nya harus bisa dipakai
  sebagai `Ref.Version` untuk pinned read.
- **Versi latest selalu dilindungi:** elemen terakhir (`ListVersions`) tidak
  pernah dihapus karena alasan umur (`MaxAge`), bahkan bila seluruh versi
  sudah melewati `MaxAge`. `KeepVersions` tetap menentukan jendela jumlah;
  tanpa perlindungan ini, key yang tidak berotasi dalam waktu lama bisa
  kehilangan nilai terakhirnya.
- **Urutan tidak valid = fail-closed:** bila `CreatedAt` dilaporkan dan
  waktunya mundur terhadap kontrak terlama→terbaru, Hub mengembalikan
  `ErrInvalidVersionOrder` dan tidak menghapus apa pun. Bila semua timestamp
  zero, urutan tetap mengandalkan kepatuhan adaptor terhadap kontrak (tidak
  bisa diverifikasi otomatis).
- **MaxAge vs rollout:** setel `MaxAge` lebih panjang dari jendela transisi
  envelope/rollout agar versi pinned yang masih dipakai tidak terhapus.
- `DeleteVersion` boleh berarti soft-delete (Vault KV) atau destroy (GSM) —
  dokumentasikan pilihan Anda; conformance hanya menuntut versi terhapus
  tidak ter-list lagi dan pinned read-nya gagal (fail-closed).
- Tanpa `Pruner`, adaptor tetap valid dan tidak akan pernah dihapus oleh Hub.

#### `Rotator` — rotasi vault-managed

Untuk backend yang **rotate mandiri** (vault yang punya mekanisme rotasi
sendiri):

```go
// Rotate meminta backend membuat versi baru ref dan melaporkan versinya.
func (a *Adaptor) Rotate(ctx context.Context, ref secret.Ref) (string, error) {
	// ... trigger rotasi di backend, kembalikan id versi yang dibuat ...
}
```

Conformance menuntut: `Version(ref)` setelah `Rotate` sukses harus
mengembalikan versi yang baru dilaporkan.

#### `Watcher` — "how to notice rotate" via push native

Untuk backend dengan notifikasi native (GSM Pub/Sub, webhook, NATS, …):

```go
// Watch meng-stream event rotasi metadata-only untuk ref sampai stop
// dipanggil atau ctx dibatalkan. Channel TIDAK boleh membawa nilai secret.
func (a *Adaptor) Watch(ctx context.Context, ref secret.Ref) (
	events <-chan secret.Event, stop func() error, err error,
) {
	ch := make(chan secret.Event, 16)

	// ... subscribe ke push native backend di sini; terjemahkan pesan
	// menjadi secret.Event{Ref, OldVersion, NewVersion, Reason} ...

	var once sync.Once
	stopFn := func() error {
		once.Do(func() { // stop harus idempoten (conformance memanggil 2x)
			// ... unsubscribe + close(ch) ...
		})
		return nil
	}
	if ctx != nil {
		go func() {
			<-ctx.Done() // ctx batal = berhenti otomatis
			_ = stopFn()
		}()
	}
	return ch, stopFn, nil
}
```

Aturan `Watcher`:

- Event **metadata-only**: hanya `Ref`, versi lama/baru, dan `EventReason`
  (`EventNotify` untuk push native). Tidak ada byte secret.
- Kirim non-blocking atau pakai buffer; subscriber lambat jangan sampai
  mem-blokir pipeline notifikasi backend Anda.
- `stop` idempoten; `ctx` batal juga menghentikan.

Tanpa `Watcher`, adaptor tetap valid — Hub menutupi dengan `Versioner`
polling atau `Refresh` on-demand.

### 1.4 Dari mana nilai di backend berasal?

Nilai yang `Get` kembalikan harus **envelope `spa1` yang sudah di-seal dengan
kunci yang bisa di-resolve Hub** (via `KeyProvider`). Ada tiga jalur:

1. **`hub.Rotate`** (jalur utama) — Hub generate plaintext baru, seal di
   enclave, lalu `Put` ciphertext ke setiap target `Writer` yang Anda sebut.
   Backend Anda tidak pernah melihat plaintext.
2. **`hub.Relay`** — salin ciphertext antar adaptor tanpa dekripsi (migrasi
   antar-vault, backup, replica).
3. **Seeding eksternal** — proses di luar Hub yang menulis envelope; gunakan
   hanya jika Anda benar-benar mengerti format `spa1` dan key id-nya.

> **Break-glass (jangan biasakan):** ref yang didaftarkan lewat
> `secret.WithPlaintextRefs(...)` menyimpan/menyajikan nilai **tanpa**
> envelope. Jalur ini eksplisit di config, untuk pembaca legacy, dan kelihatan
> sebagai plaintext di console backend.

### 1.5 Registrasi & pemakaian

```go
hub, err := secret.New(/* options, lihat §3.1 */)
// ...
if err := hub.Register(corpvault.New("https://vault.internal", client)); err != nil {
	log.Fatal(err) // ErrDuplicateAdaptor bila nama sudah dipakai
}
if err := hub.SetDefault("corpvault"); err != nil {
	log.Fatal(err)
}

// Ref.Adaptor kosong = pakai adaptor default.
ref := secret.Ref{Key: "service/jwt-key"}
_  = ref // Ref{Adaptor: "corpvault", Key: "...", Version: "v3"} juga valid
```

### 1.6 Uji conformance adaptor Anda

`adaptortest.Conformance` memverifikasi kontrak penuh tanpa kredensial
produksi — payload yang ditransitkan adalah envelope sintetis yang opaque:

```go
func TestConformance(t *testing.T) {
	a := corpvault.New("http://127.0.0.1:0/test", &http.Client{})
	adaptortest.Conformance(t, a) // Name, GetUnknownKey, + semua capability
	                              // yang terdeteksi (Writer/Versioner/Rotator/
	                              // Pruner/Watcher)
}
```

Untuk test aplikasi tanpa backend sungguhan, pakai `adaptortest.FakeAdaptor`
(in-memory, implement semua capability, bisa injek error lewat
`SetGetError`/`SetPutError`, merekam payload `Put`) dan
`adaptortest.NewReadOnlyAdaptor(inner)` untuk memaksa mode dua-method.

### 1.7 Checklist vault adaptor

- [ ] Payload `Get`/`Put` diperlakukan **opaque** — tidak di-parse, tidak diubah
- [ ] `Name()` non-empty, tanpa `| \r\n \x00`
- [ ] Key absen → error + payload nil; `ctx` selalu dihormati
- [ ] `Put` roundtrip **byte-identical**; `Version` sesudah `Rotate` konsisten
- [ ] `Pruner` (jika diimplementasikan): list terurut terlama→terbaru,
      delete versi tak dikenal gagal tanpa efek samping, kebijakan retensi
      dideklarasikan adaptor dan dieksekusi Hub
- [ ] Event `Watch` metadata-only; `stop` idempoten; `ctx` batal menghentikan
- [ ] SDK backend hanya hidup di package adaptor Anda
- [ ] Lolos `adaptortest.Conformance`

---

## Bagian 2 — Custom module adapter (`OpAdaptor`)

Module adapter adalah operasi berbentuk bisnis: **satu-satunya kode eksternal
yang pernah melihat plaintext**, dan hanya di dalam execution scope Hub
(di dalam enclave locked RAM).

### 2.1 Kontrak

```go
type OpAdaptor interface {
    // Name adalah registry key yang dipakai Hub.Execute.
    Name() string
    // Run menerima plain sebagai locked Buffer (baca via plain.Reveal,
    // scoped) dan in sebagai input non-secret dari caller. Wajib
    // mengembalikan hasil jadi — bukan plaintext mentah.
    Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error)
}
```

### 2.2 Aturan `Run`

1. **Akses plaintext hanya lewat `plain.Reveal`** — callback scoped; jangan
   retain slice `raw` setelah fn kembali. `plain.Len()` (metadata) boleh
   di luar scope.
2. **Jangan biarkan plaintext menyusup ke heap Go**: hindari
   `string(raw)`, `append` salinan, `json.Marshal(raw)`, fmt dengan `%s` pada
   raw, dsb. Semua salinan itu lolos dari locked RAM.
3. **Kembalikan hasil jadi.** Conformance menolak hasil yang mengandung byte
   plaintext sample — BE hanya boleh menerima output.
4. **Fail-closed terhadap buffer hancur**: `plain == nil ||
   plain.IsDestroyed()` → kembalikan `secret.ErrBufferDestroyed`, jangan
   pernah menghasilkan output.
5. **Hormati `ctx`.** Panic di `Run` di-recover Hub menjadi error, tapi
   plaintext buffer sudah di-destroy oleh caller-side defer di `Execute` —
   referensi yang disimpan membaca memori yang sudah di-wipe.

### 2.3 Contoh: op HMAC-SHA256

Pola paling umum — kunci tetap di enclave, caller menerima tag jadi:

```go
package hmacop

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// SignOp menghitung HMAC-SHA256 atas input memakai secret sebagai kunci.
type SignOp struct{}

func (SignOp) Name() string { return "hmac-sha256" }

func (SignOp) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}

	var tag []byte
	err := plain.Reveal(func(key []byte) error {
		mac := hmac.New(sha256.New, key) // kunci tidak pernah keluar dari sini
		_, _ = mac.Write(in)
		tag = mac.Sum(nil) // hasil jadi 32 byte — bukan plaintext
		return nil
	})
	if err != nil {
		return nil, err
	}
	return tag, nil
}
```

Referensi perilaku lain lihat `adaptortest.FakeOpAdaptor` (default-nya juga
HMAC-SHA256, plus mode `RecordPlaintext` untuk white-box test).

### 2.4 Registrasi & eksekusi

```go
if err := hub.RegisterOp(hmacop.SignOp{}); err != nil {
	log.Fatal(err) // ErrDuplicateOp bila nama sudah dipakai
}

tag, err := hub.Execute(
	context.Background(),
	secret.Ref{Key: "service/jwt-key"}, // adaptor default
	"hmac-sha256",                      // nama op
	[]byte("payload-yang-di-sign"),     // input non-secret
)
```

Yang terjadi di dalam `Execute`: resolve adaptor+op → `Get` (atau cache hit) →
buka envelope di locked RAM → `Run` di dalam scope → destroy plaintext
(bahkan saat panic) → hanya `tag` yang keluar.

Selain `Execute`, Hub juga menyediakan crypto sebagai layanan gaya KMS yang
bekerja dengan pola yang sama (kunci tidak pernah keluar):
`hub.Encrypt/Decrypt/Sign/HMAC/Verify(ctx, ref, data)`.

### 2.5 `SecretSpecProvider` — modul mendeklarasikan bit & format secret

Tiap module adaptor tahu kebutuhan secret-nya sendiri (mis. kunci HMAC 256-bit
raw vs API key 128-bit base64url). Implementasi capability opsional
`SecretSpecProvider` agar Hub memakai spesifikasi modul saat rotasi:

```go
type SecretSpec struct {
    EntropyBits int          // kelipatan 8; mis. 256 = 32 byte acak
    Format      SecretFormat // secret.SecretFormatRaw | SecretFormatHex | SecretFormatBase64URL
}

type SecretSpecProvider interface {
    SecretSpec() SecretSpec
}

func (SignOp) SecretSpec() secret.SecretSpec {
    return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}
}
```

Aturan:

- `SecretSpec()` dibaca **sekali saat `RegisterOp`**; spec malformed (bits
  bukan kelipatan 8, format tak dikenal, atau hanya salah satu field terisi)
  ditolak fail-closed dengan `secret.ErrInvalidSecretSpec`.
- Spec nol (`SecretSpec{}`) berarti tidak mendeklarasikan apa pun → fallback ke
  `DefaultGenerator` (256-bit entropy, base64url).
- Rotasi memakai modul: `hub.RotateFor(ctx, ref, "hmac-sha256", targets...)`.
  Untuk satu ref yang dikonsumsi beberapa modul pakai
  `hub.RotateForOps(ctx, ref, []string{"op-a", "op-b"}, targets...)` — spec
  kompatibel digabung dengan mengambil `max(EntropyBits)`; format berbeda
  fail-closed dengan `secret.ErrSecretSpecConflict`.
- Hub tetap yang menghasilkan `crypto/rand`, mengunci ke locked RAM,
  men-seal envelope, dan fan-out — modul hanya mendeklarasikan kebutuhan.
- Generator eksplisit tetap menang untuk format terstruktur:
  `hub.Rotate(ctx, ref, gen, targets...)` atau `secret.GeneratorForSpec(spec)`.
- Di CLI: `secret-adaptor rotate --ref ... --op hmac-sha256` memakai spec modul;
  tanpa `--op`, config `rotate.length`/`rotate.format` global tetap berlaku.
  Saat `--op` mengabaikan config rotate yang di-set eksplisit, CLI mencetak
  warning; `--op` kosong/whitespace ditolak sebagai usage error.

### 2.6 Uji conformance module adapter

```go
func TestConformanceOp(t *testing.T) {
	op := hmacop.SignOp{}
	adaptortest.ConformanceOp(t, op, []byte("sample-secret-material"))
	// Memeriksa: nama valid, hasil ada & bebas plaintext mentah,
	// dan Run pada buffer yang sudah di-destroy gagal (fail-closed).
}
```

### 2.7 Checklist module adapter

- [ ] Plaintext hanya disentuh di dalam `Reveal`; tidak ada salinan heap
- [ ] Hasil `Run` adalah **output jadi** — conformance menolak kebocoran
- [ ] Buffer nil/destroyed → `secret.ErrBufferDestroyed` (fail-closed)
- [ ] `ctx` dihormati; panic aman (Hub yang recover, tapi jangan mengandalkan)
- [ ] Bila butuh ukuran/format secret tertentu: implement `SecretSpec()` dan
      rotasi lewat `hub.RotateFor`/`hub.RotateForOps` (atau CLI `--op`)
- [ ] Lolos `adaptortest.ConformanceOp`

---

## Bagian 3 — Merakit semuanya

### 3.1 Wiring lengkap

```go
package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
	"github.com/you/corpvault" // adaptor milik pemilik backend (Bagian 1)
	"github.com/you/hmacop"    // module adapter milik aplikasi (Bagian 2)
)

func main() {
	// Kunci envelope milik integrator — Hub tidak pernah membaca env.
	keyProvider, err := secret.NewFileKeyProvider("env-1", "/etc/app/envelope.key")
	if err != nil { // keyfile wajib regular file mode 0600/0400, 32-byte raw
		log.Fatal(err) // atau hex 64 char
	}

	hub, err := secret.New(
		secret.WithKeyProvider(keyProvider),     // kunci envelope
		secret.WithCache(1024, 5*time.Minute),   // cache ciphertext (default)
		secret.WithMaxPayloadSize(1<<20),        // default 1 MiB
		secret.WithPruneInterval(10*time.Minute), // opsional: ticker prune
		                                         // in-process untuk policy yang
		                                         // dideklarasikan module adaptor
		secret.WithSubscriberTimeout(2*time.Second),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = hub.Close() }()

	if err := hub.Register(corpvault.New("https://vault.internal", &http.Client{})); err != nil {
		log.Fatal(err)
	}
	if err := hub.RegisterOp(hmacop.SignOp{}); err != nil {
		log.Fatal(err)
	}
	if err := hub.SetDefault("corpvault"); err != nil {
		log.Fatal(err)
	}

	tag, err := hub.Execute(context.Background(),
		secret.Ref{Key: "service/jwt-key"}, "hmac-sha256", []byte("payload"))
	if err != nil {
		log.Fatal(err)
	}
	_ = tag
}
```

Opsi lain: `secret.WithPlaintextRefs(refs...)` (break-glass) dan
`secret.WithAuditLogger(logger)` (audit trail).

### 3.2 Rotasi: dua mode, empat pintu

**Vault-managed (default)** — vault rotate mandiri. Adaptor Anda menyediakan
`Watcher` (push) atau `Versioner` (polling); pasang salah satu pintu:

```go
rw, err := secret.NewRotationWatcher(hub)
// ...
_ = rw.WatchNative(ctx, ref)                        // 1: Watcher adaptor
_ = rw.Poll(ctx, ref, 30*time.Second)               // 2: Versioner polling (jittered)
_ = rw.Notify(ctx, ref, "v42")                      // 3: injeksi eksternal
http.Handle("/secret-notify", rw.NotifyHandler())   // 4: webhook net/http
```

Semua pintu memasuki pipeline yang sama: dedupe versi → re-fetch ciphertext →
update cache → fan-out `Event` (metadata-only) ke subscriber:

```go
unsubscribe := hub.Subscribe(secret.Ref{Key: "service/jwt-key"}, func(ev secret.Event) {
	log.Printf("rotated: %s -> %s (%s)", ev.OldVersion, ev.NewVersion, ev.Reason)
})
defer unsubscribe()
```

**Trigger manual** — vault yang tidak self-rotate. Jalur utama adalah API
modul (CLI `secret-adaptor rotate` hanyalah wrapper tipis untuk cron):

```go
// Pilihan 1: modul mendeklarasikan kebutuhan secret-nya (SecretSpecProvider).
err := hub.RotateFor(ctx, secret.Ref{Key: "service/jwt-key"}, "hmac-sha256", "corpvault")

// Pilihan 2: generator default/eksplisit; gen nil -> DefaultGenerator().
err = hub.Rotate(ctx, secret.Ref{Key: "service/jwt-key"}, nil, "corpvault")
// targets opsional — kosong = ref.Adaptor atau default adaptor; sebut beberapa
// nama untuk fan-out eksplisit.
```

Urutan prioritas: `Generator` eksplisit > `SecretSpec` modul
(`RotateFor`/`RotateForOps` atau CLI `--op`) > config `rotate` CLI >
`DefaultGenerator` 256-bit/base64url.

Generator kustom (mis. menghasilkan API key berformat tertentu) tinggal
menyediakan `secret.Generator`: `func(ctx) (*secret.Buffer, error)` — buat
material lewat `secret.NewBuffer(b)` (ter-lock, dan `b` di-wipe), bukan heap.
Untuk secret acak berformat standar bisa juga pakai
`secret.GeneratorForSpec(spec)`.

### 3.3 Prasyarat runtime locked RAM

`mmap + mlock` bersifat **fail-closed**: tanpa kemampuan lock tidak ada
fallback heap. Pastikan `ulimit -l` cukup atau container punya `CAP_IPC_LOCK`;
`secret-adaptor doctor` memverifikasinya. Kegagalan mlock tampak sebagai
`secret.ErrMlockFailed`, bukan degradasi diam-diam.

---

## Referensi cepat

### API Hub yang relevan untuk adaptor

| API | Fungsi | Syarat adaptor |
|---|---|---|
| `hub.Register(a)` / `hub.RegisterOp(o)` | daftarkan adaptor/op | — |
| `hub.SetDefault(name)` | default `Ref.Adaptor = ""` | — |
| `hub.Execute(ctx, ref, op, in)` | jalankan module adapter | `Adaptor` + `OpAdaptor` |
| `hub.Refresh(ctx, ref)` | paksa re-pull + update cache | `Adaptor` |
| `hub.Rotate(ctx, ref, gen, targets...)` | generate→seal→push versi baru | `Writer` pada target |
| `hub.RotateFor(ctx, ref, op, targets...)` / `hub.RotateForOps(ctx, ref, ops, targets...)` | generate sesuai `SecretSpec` modul (fallback default), lalu seal→push | `Writer` pada target; `SecretSpecProvider` opsional pada op |
| `secret.GeneratorForSpec(spec)` | generator locked-RAM untuk spec (raw/hex/base64url) | — |
| `hub.Prune(ctx, ref, targets...)` | enforce `RetentionPolicy` yang dideklarasikan module target seketika (manual/cron; CLI `secret-adaptor prune`), kembalikan id versi terhapus; `targets` kosong = `ref.Adaptor`/default; versi latest selalu dilindungi dari TTL; `WithPruneInterval(d)` menjalankan ticker in-process | `Pruner` pada target |
| `hub.Relay(ctx, from, to)` | pindah ciphertext antar vault, zero-plaintext | `Writer` pada tujuan, key sama |
| `hub.Subscribe(ref, fn)` | langganan Event metadata-only | — |
| `hub.Encrypt/Decrypt/Sign/HMAC/Verify` | crypto-as-a-service gaya KMS | `Adaptor` |

### Sentinel errors (`errors.Is`)

| Error | Kapan |
|---|---|
| `ErrAdaptorNotFound` / `ErrOpNotFound` | nama tidak terdaftar |
| `ErrDuplicateAdaptor` / `ErrDuplicateOp` | nama bentrok saat registrasi |
| `ErrNoDefaultAdaptor` | `Ref.Adaptor` kosong tanpa default |
| `ErrBufferDestroyed` | locked Buffer dipakai setelah Destroy (fail-closed) |
| `ErrMlockFailed` | mlock gagal — tidak ada fallback heap |
| `ErrCapacityExceeded` | alokasi locked RAM melewati budget |
| `ErrPayloadTooLarge` | payload melebihi `WithMaxPayloadSize` |
| `ErrKeyNotFound` | key id envelope tak ter-resolve via `KeyProvider`/keyring |
| `ErrAADVerifyFailed` | ciphertext dipindah lintas key (transplant ditolak) |
| `ErrWriterNotSupported` | target Rotate/Relay tidak implement `Writer` |
| `ErrPrunerNotSupported` | target Prune tidak implement `Pruner` |
| `ErrRetentionPolicyNotConfigured` | Prune dipanggil tapi tidak ada target yang mendeklarasikan `RetentionPolicy` aktif |
| `ErrInvalidVersionOrder` | `ListVersions` melaporkan `CreatedAt` mundur (melanggar urutan terlama→terbaru) — fail-closed, tidak ada yang dihapus |
| `ErrInvalidSecretSpec` | `SecretSpec()` malformed (bits bukan kelipatan 8 / format tak dikenal / field tidak lengkap) |
| `ErrSecretSpecConflict` | `RotateForOps` menerima modul dengan format secret berbeda — fail-closed |
| `ErrHubClosed` | Hub dipakai setelah `Close` |

Adaptor dan op Anda bebas mengembalikan error sendiri — bungkus dengan
`fmt.Errorf("...: %w", err)` agar callable via `errors.Is`.
