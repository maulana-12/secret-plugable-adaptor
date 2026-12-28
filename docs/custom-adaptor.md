# Panduan Membuat Custom Adaptor (`secret-plugable-adaptor`)

Panduan ini mengikuti **kontrak M7** (`DEC-20261222-163331`,
`DEC-20261222-163332`). Proyek ini menegakkan **arsitektur 2 jalur ketat**:

```
BE  <-->  Module Adaptor (OpAdaptor)  <-->  Hub (enclave + keyring)  <-->  Vault Adaptor (Adaptor)
```

| Peran | Interface | Melihat plaintext? | Tanggung jawab |
|---|---|---|---|
| **Vault adaptor** | `secret.Adaptor` (+ optional `secret.VersionStore`) | **Tidak** (ciphertext `spa1` saja) | `Get`, `Put` (inisialisasi), `Rotate` (penggantian versi dengan ciphertext Hub), dan fakta versi (`ListVersions`/`DeleteVersion`). Tidak pernah generate secret atau menyimpan TTL/retensi. |
| **Module adaptor** | `secret.OpAdaptor` (+ `secret.OpRunner` dari `RegisterOp`) | **Ya** (hanya di dalam `plain.Reveal` pada `Run`) | Satu-satunya gerbang masuk/keluar BE (`OpCall` + `WatchResult`). Mendeklarasikan `Name`, `Ref` eksklusif, `SecretSpec`, `LifecyclePolicy`, dan menjalankan operasi bisnis atomik. |

Repo ini **tidak menyertakan adaptor produksi maupun CLI bawaan**. Core 100%
stdlib Go dan tidak pernah membaca `os.Getenv`.

---

## Bagian 1 — Custom Vault Adaptor (`secret.Adaptor`)

### 1.1 Kontrak wajib

```go
type Adaptor interface {
	// Name adalah key registry unik untuk Ref.Adaptor dan SetDefault.
	Name() string
	// Get mengambil ciphertext envelope spa1 apa adanya.
	// Key tidak ada wajib membungkus secret.ErrSecretNotFound (dan return nil).
	Get(ctx context.Context, ref secret.Ref) ([]byte, error)
	// Put menyimpan ciphertext hasil generate + seal Hub saat inisialisasi awal.
	Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error
	// Rotate menyimpan ciphertext hasil generate + seal Hub sebagai versi baru
	// dan mengembalikan ID versi yang dibuat.
	Rotate(ctx context.Context, ref secret.Ref, value *secret.Buffer) (newVersion string, err error)
}
```

### 1.2 Aturan wajib vault adaptor

1. **Buta total** — jangan pernah membuka, meng-parse, atau me-log ciphertext.
2. **Jangan generate plaintext** — seluruh generasi & sealing `spa1` adalah
   monopoli Hub sesuai `SecretSpec` module.
3. **Key tidak ada → wrap `secret.ErrSecretNotFound`** (baik di `Get` maupun
   `VersionStore.ListVersions`), agar Hub membedakan key kosong (aman untuk
   `Put` awal) dari gangguan/outage (fail-closed).
4. **Salin byte keluar dari `value.Reveal(...)`** sebelum I/O jaringan/disk;
   jangan retain slice `raw` setelah closure kembali.
5. **Buffer nil/destroyed** → kembalikan `secret.ErrBufferDestroyed`.
6. **Hormati `ctx`** pada setiap operasi.

### 1.3 Capability opsional: `secret.VersionStore`

Diperlukan agar Hub dapat mengevaluasi `TTL`, `MaxKeep`, dan `GraceTTL` pada
`RotateNotify`, `Prune`, dan rotasi:

```go
type VersionInfo struct {
	ID        string    // ID versi untuk Ref.Version
	CreatedAt time.Time // UTC; zero jika backend tidak menyediakan waktu buat
}

type VersionStore interface {
	// Terurut oldest -> newest. Key tidak ada wajib wrap secret.ErrSecretNotFound
	// dan mengembalikan slice nil. CreatedAt yang tersedia wajib non-decreasing
	// (urutan mundur -> fail-closed ErrInvalidVersionOrder).
	ListVersions(ctx context.Context, ref secret.Ref) ([]secret.VersionInfo, error)
	// Hapus satu versi; versi tidak ada wajib gagal tanpa efek samping.
	DeleteVersion(ctx context.Context, ref secret.Ref, version string) error
}
```

Aturan lifecycle pada Hub:
- Versi terbaru (elemen terakhir) **tidak pernah dihapus** oleh prune.
- Versi non-latest dengan `CreatedAt` zero tidak pernah dihapus oleh `GraceTTL`.
- Jika `TTL > 0` dan vault tidak mengimplementasikan `VersionStore` →
  fail-closed `ErrVersionStoreNotSupported`.
- Jika `TTL > 0` dan versi terbaru punya `CreatedAt` zero →
  fail-closed `ErrUnknownVersionAge`.

### 1.4 Uji conformance vault adaptor

```go
func TestConformance(t *testing.T) {
	adaptortest.Conformance(t, New(testConfig()))
}
```

`adaptortest.Conformance` memeriksa: `Name`, `GetUnknownKey` (wajib wrap
`secret.ErrSecretNotFound`), `PutAndGet`, `Rotate`, dan `VersionStore` (urutan
`CreatedAt`, delete, absent key wrap `ErrSecretNotFound`). Lihat contoh
out-of-tree di [`examples/adaptor-trial/`](../examples/adaptor-trial/adaptor.go).

---

## Bagian 2 — Custom Module Adaptor (`secret.OpAdaptor`)

Module adaptor adalah **satu-satunya pintu masuk dan keluar bagi BE**
(`BE ↔ Module ↔ Hub ↔ Vault`). BE tidak memanggil `Hub` langsung untuk
operasi secret.

### 2.1 Kontrak wajib

```go
type OpAdaptor interface {
	Name() string                      // key registry unik
	Ref() secret.Ref                   // eksklusif 1 module (duplikat -> ErrDuplicateModuleRef)
	SecretSpec() secret.SecretSpec     // wajib: EntropyBits (> 0, kelipatan 8) & Format
	Lifecycle() secret.LifecyclePolicy // wajib: MaxKeep >= 1, TTL >= 0, GraceTTL > 0 jika MaxKeep > 1
	Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error)
}

// Handle eksklusif milik module yang dikembalikan hub.RegisterOp(mod).
type OpRunner interface {
	Exec(call *secret.OpCall) error
}
```

Validasi fail-closed saat `hub.RegisterOp(mod)`:
- `Name` kosong/duplikat → error / `ErrDuplicateOp`.
- `Ref.Key` kosong/duplikat antar module (termasuk bentrok `""` vs default
  adaptor, baik saat `RegisterOp` maupun `SetDefault`) → `ErrDuplicateModuleRef`.
- `SecretSpec` kosong atau malformed → `ErrInvalidSecretSpec`.
- `Lifecycle`: `MaxKeep < 1`, `TTL < 0`, `GraceTTL < 0`, atau `MaxKeep > 1 &&
  GraceTTL == 0` → `ErrInvalidLifecyclePolicy`.

### 2.2 Isolasi per request (`OpCall` + `WatchResult`)

Setiap permintaan BE memakai satu instance `OpCall` single-use yang mengikat
1 request ↔ 1 lifecycle ↔ 1 slot hasil one-shot (`sync.Once` + `close(done)`),
sehingga 100 eksekusi paralel **tidak bisa tertukar** tanpa correlation ID
global:

```go
type JWTModule struct {
	runner secret.OpRunner
}

func (m *JWTModule) Name() string        { return "jwt-hs256" }
func (m *JWTModule) Ref() secret.Ref     { return secret.Ref{Key: "svc/jwt-key"} }
func (m *JWTModule) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}
}
func (m *JWTModule) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

// Satu-satunya pintu BE ke module:
func (m *JWTModule) Execute(call *secret.OpCall) error {
	return m.runner.Exec(call)
}

func (m *JWTModule) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	var tag []byte
	err := plain.Reveal(func(key []byte) error {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(in)
		tag = mac.Sum(nil) // hasil jadi — bukan plaintext
		return nil
	})
	return tag, err
}
```

### 2.3 Aturan wajib `Run`

1. **Baca plaintext hanya di dalam `plain.Reveal(...)`**; jangan retain slice.
2. **Return hasil jadi** — Hub memeriksa sebelum `plain.Destroy()` bahwa
   output tidak meng-alias `plain` dan tidak mengandung byte plaintext mentah.
3. **Stateless & concurrency-safe** — dilarang menyimpan `call`, `plain`, atau
   hasil di field struct module.
4. **Satu `OpCall` = satu eksekusi** — memakai ulang instance menghasilkan
   `ErrCallAlreadyExecuted`. `WatchResult` aman dipanggil sebelum, saat,
   atau sesudah `Execute`.
5. **Uji conformance**: `adaptortest.ConformanceOp(t, op, []byte("sample-secret-material"))`.

---

## Bagian 3 — Merakit Semuanya

### 3.1 Wiring lengkap (BE)

```go
hub, err := secret.New(secret.WithKeyProvider(kp))
if err != nil {
	log.Fatal(err)
}
defer func() { _ = hub.Close() }()

if err := hub.Register(myVault); err != nil {
	log.Fatal(err)
}
if err := hub.SetDefault(myVault.Name()); err != nil {
	log.Fatal(err)
}

jwtMod := &JWTModule{}
runner, err := hub.RegisterOp(jwtMod)
if err != nil {
	log.Fatal(err)
}
jwtMod.runner = runner

// Cron / in-process lifecycle trigger (cek TTL -> Put/Rotate -> prune):
if err := hub.RotateNotify(ctx); err != nil {
	log.Printf("rotate-notify: %v", err)
}

// Runtime request path (BE hanya bicara dengan module):
call := secret.NewOpCall(ctx, claimsBytes)
if err := jwtMod.Execute(call); err != nil {
	log.Fatal(err)
}
call.WatchResult(func(res secret.OpResult, err error) {
	// res.SecretVersion & res.Out terikat eksklusif pada call ini
})
```

Lihat contoh lengkap yang dapat dijalankan di [`examples/basic/main.go`](../examples/basic/main.go).

### 3.2 Prasyarat runtime locked RAM

`mmap + mlock` bersifat **fail-closed**: tanpa kemampuan lock tidak ada
fallback heap. Pastikan `ulimit -l` mencukupi atau container memiliki
`CAP_IPC_LOCK`; kegagalan muncul sebagai `secret.ErrMlockFailed`. Untuk
testing lokal di macOS saja tersedia escape hatch eksplisit
`secret.EnableBestEffortDarwinOnly()` (bukan untuk produksi).

---

## Referensi cepat (Kontrak M7 aktif)

### API Hub utama

| API | Fungsi | Syarat adaptor |
|---|---|---|
| `hub.Register(a)` | daftarkan vault adaptor (`Name`, `Get`, `Put`, `Rotate`) | — |
| `hub.RegisterOp(o) (OpRunner, error)` | validasi `Name`, `Ref` unik, `SecretSpec`, `Lifecycle`, `Run`; kembalikan runner eksklusif | `OpAdaptor` |
| `hub.SetDefault(name)` | default `Ref.Adaptor = ""` (menolak kolisi `ErrDuplicateModuleRef`) | — |
| `hub.RotateNotify(ctx)` | pemicu cron/in-process: cek `TTL` via `VersionStore` → `Put` (hanya `ErrSecretNotFound`/kosong) atau `Rotate` → prune `MaxKeep`/`GraceTTL` | `VersionStore` bila `TTL > 0` |
| `hub.RotateFor(ctx, opName, targets...)` | generate sesuai `SecretSpec` modul, seal→`Put`/`Rotate` | `Adaptor` (target milik module lain → `ErrDuplicateModuleRef`) |
| `hub.Rotate(ctx, ref, gen, targets...)` | rotasi manual untuk ref yang **tidak** dimiliki module terdaftar | `Adaptor` |
| `secret.GeneratorForSpec(spec)` | generator locked-RAM untuk spec (raw/hex/base64url) | — |
| `hub.Prune(ctx, ref, targets...)` | enforce `LifecyclePolicy` module pemilik per target | `VersionStore` pada target |
| `hub.Relay(ctx, from, to)` | pindah ciphertext `spa1` antar vault, zero-plaintext (key sama; destinasi milik module lain ditolak) | `Adaptor` |
| `hub.Refresh(ctx, ref)` | paksa re-pull + update cache | `Adaptor` |
| `hub.Rewrap(ctx, ref, opts)` | rotasi kunci master envelope (`primary` + `retired[]`): envelope ter-enkripsi-ulang ditulis kembali ke vault sebagai versi baru (nilai secret tidak berubah) sebelum kunci baru dipromosikan; kegagalan tulis backend = fail-closed tanpa perubahan state | `Adaptor` |
| `hub.Subscribe(ref, fn)` | langganan Event metadata-only | — |

### Sentinel errors (`errors.Is`)

| Error | Kapan |
|---|---|
| `ErrAdaptorNotFound` / `ErrOpNotFound` | nama tidak terdaftar |
| `ErrSecretNotFound` | key belum ada di vault (`Get` / `ListVersions`) |
| `ErrDuplicateAdaptor` / `ErrDuplicateOp` | nama bentrok saat registrasi |
| `ErrDuplicateModuleRef` | dua module berbeda berbagi `Ref`, `SetDefault` menimbulkan kolisi, atau target `Rotate`/`RotateFor`/`Relay` milik module lain |
| `ErrNoDefaultAdaptor` | `Ref.Adaptor` kosong tanpa default |
| `ErrBufferDestroyed` | locked Buffer dipakai setelah Destroy (fail-closed) |
| `ErrMlockFailed` | mlock gagal — tidak ada fallback heap |
| `ErrCapacityExceeded` | alokasi locked RAM melewati budget |
| `ErrPayloadTooLarge` | payload melebihi `WithMaxPayloadSize` |
| `ErrKeyNotFound` | key id envelope tak ter-resolve via `KeyProvider`/keyring |
| `ErrAADVerifyFailed` | ciphertext dipindah lintas key (transplant ditolak) |
| `ErrVersionStoreNotSupported` | evaluasi TTL/Prune pada vault tanpa `VersionStore` |
| `ErrUnknownVersionAge` | `TTL > 0` tetapi versi latest punya `CreatedAt` zero (fail-closed) |
| `ErrInvalidVersionOrder` | `ListVersions` melaporkan `CreatedAt` mundur — fail-closed |
| `ErrInvalidSecretSpec` | `SecretSpec()` kosong atau malformed |
| `ErrInvalidLifecyclePolicy` | `MaxKeep < 1`, `TTL`/`GraceTTL < 0`, atau `GraceTTL == 0` saat `MaxKeep > 1` |
| `ErrCallAlreadyExecuted` | instance `OpCall` dipakai ulang |
| `ErrHubClosed` | Hub dipakai setelah `Close` |
