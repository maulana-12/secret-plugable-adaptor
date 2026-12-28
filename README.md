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

> **Membuat adaptor?** Quick start ada di [Implementasi Adaptor](#implementasi-adaptor-quick-start-dan-hygiene) di bawah; kontrak lengkap & aturan detail di [docs/custom-adaptor.md](docs/custom-adaptor.md).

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

## Implementasi Adaptor: Quick Start dan Hygiene

Tiga langkah memasang secret-plugable-adaptor dengan adaptor buatan sendiri.
Semua kode di bawah terverifikasi kompilasi **dan dijalankan end-to-end**
(initial `RotateNotify` → `OpCall` sukses) terhadap API aktual. Impor yang
dipakai contoh: `bytes`, `context`, `crypto/hmac`, `crypto/sha256`, `fmt`,
`log`, `sync`, `time`, dan `github.com/maulana-12/secret-plugable-adaptor/secret`.
Kontrak lengkap & aturan detail: [docs/custom-adaptor.md](docs/custom-adaptor.md).

### Langkah 1 — Vault adaptor (`secret.Adaptor`)

Vault **hanya memindahkan ciphertext opaque `spa1`**: tidak pernah membuka,
mem-parse, men-generate, atau men-log isi blob. Generasi dan sealing adalah
monopoli Hub.

```go
type memVersion struct {
	id        string
	blob      []byte    // ciphertext spa1 opaque
	createdAt time.Time // UTC — VersionStore wajib non-decreasing
}

type memVault struct {
	name string
	mu   sync.RWMutex
	vers map[string][]memVersion // key -> versions, oldest -> newest
	seq  int
}

func (v *memVault) Name() string { return v.name }

func (v *memVault) Get(_ context.Context, ref secret.Ref) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	vers := v.vers[ref.Key]
	if len(vers) == 0 {
		// Hygiene inti: key absen WAJIB wrap ErrSecretNotFound agar Hub
		// membedakan "belum ada" (safe initial Put) dari outage (fail-closed).
		return nil, fmt.Errorf("%w: %q", secret.ErrSecretNotFound, ref.Key)
	}
	blob := vers[len(vers)-1].blob
	if ref.Version != "" {
		blob = nil
		for _, ver := range vers {
			if ver.id == ref.Version {
				blob = ver.blob
				break
			}
		}
		if blob == nil {
			return nil, fmt.Errorf("%w: %q@%s", secret.ErrSecretNotFound, ref.Key, ref.Version)
		}
	}
	return bytes.Clone(blob), nil // salinan — ciphertext tetap opaque
}

func (v *memVault) Put(_ context.Context, ref secret.Ref, value *secret.Buffer) error {
	_, err := v.append(ref.Key, ref.Version, value)
	return err
}

func (v *memVault) Rotate(_ context.Context, ref secret.Ref, value *secret.Buffer) (string, error) {
	return v.append(ref.Key, ref.Version, value) // WAJIB balikkan versi baru
}

func (v *memVault) append(key, ver string, value *secret.Buffer) (string, error) {
	if value == nil || value.IsDestroyed() {
		return "", secret.ErrBufferDestroyed
	}
	var blob []byte
	// Hygiene inti: salin byte DI DALAM Reveal; slice raw tidak boleh di-retain.
	if err := value.Reveal(func(raw []byte) error {
		blob = bytes.Clone(raw)
		return nil
	}); err != nil {
		return "", err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if ver == "" {
		v.seq++
		ver = fmt.Sprintf("v%d", v.seq)
	}
	v.vers[key] = append(v.vers[key], memVersion{id: ver, blob: blob, createdAt: time.Now().UTC()})
	return ver, nil
}

// VersionStore — wajib bila module punya TTL > 0 atau GraceTTL > 0:
// tanpa ini RotateNotify/Prune gagal fail-closed ErrVersionStoreNotSupported.

// ListVersions oldest -> newest; key absen WAJIB wrap ErrSecretNotFound
// (Hub memakainya untuk memutuskan Put awal via RotateNotify).
func (v *memVault) ListVersions(_ context.Context, ref secret.Ref) ([]secret.VersionInfo, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	vers := v.vers[ref.Key]
	if len(vers) == 0 {
		return nil, fmt.Errorf("%w: %q", secret.ErrSecretNotFound, ref.Key)
	}
	out := make([]secret.VersionInfo, 0, len(vers))
	for _, ver := range vers {
		out = append(out, secret.VersionInfo{ID: ver.id, CreatedAt: ver.createdAt})
	}
	return out, nil
}

// DeleteVersion: versi absen gagal tanpa efek samping.
func (v *memVault) DeleteVersion(_ context.Context, ref secret.Ref, version string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	vers := v.vers[ref.Key]
	for i, ver := range vers {
		if ver.id == version {
			v.vers[ref.Key] = append(vers[:i], vers[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%w: %q@%s", secret.ErrSecretNotFound, ref.Key, version)
}
```

> `memVault` di atas mengimplementasikan `VersionStore` karena module contoh
> punya `TTL > 0`; tanpa capability itu, `RotateNotify` dan `Prune` gagal
> fail-closed dengan `ErrVersionStoreNotSupported`. Contoh nyata:
> [`examples/adaptor-trial`](examples/adaptor-trial/adaptor.go),
> [`adaptortest/fake.go`](adaptortest/fake.go).

### Langkah 2 — Module adaptor (`secret.OpAdaptor`)

Module adaptor adalah satu-satunya gerbang BE: menerima plaintext hanya di
dalam `plain.Reveal(...)` dan mengembalikan **hasil jadi**, bukan plaintext.

```go
type HMACModule struct{ runner secret.OpRunner }

func (m *HMACModule) Name() string    { return "hmac-sha256" }
func (m *HMACModule) Ref() secret.Ref { return secret.Ref{Key: "svc/signing-key"} }
func (m *HMACModule) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}
}
func (m *HMACModule) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

// Satu-satunya pintu BE ke module:
func (m *HMACModule) Execute(call *secret.OpCall) error { return m.runner.Exec(call) }

func (m *HMACModule) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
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
		tag = mac.Sum(nil) // hasil jadi — plaintext tidak pernah keluar
		return nil
	})
	return tag, err
}
```

### Langkah 3 — Wiring BE

```go
kp, err := secret.NewFileKeyProvider("k1", "/etc/spa/master.key") // file 0600/0400
if err != nil {
	log.Fatal(err)
}
// AuditLogger value-free milik integrator — hanya metadata, tidak pernah nilai.
myLogger := secret.AuditLoggerFunc(func(_ context.Context, e secret.AuditEvent) {
	log.Printf("audit action=%s outcome=%s ref=%s", e.Action, e.Outcome, e.Ref)
})
hub, err := secret.New(
	secret.WithKeyProvider(kp),
	secret.WithAuditLogger(myLogger), // value-free: rotate/relay/rewrap/exec teraudit
)
if err != nil {
	log.Fatal(err)
}
defer func() { _ = hub.Close() }()

vault := &memVault{name: "mem", vers: map[string][]memVersion{}}
if err := hub.Register(vault); err != nil {
	log.Fatal(err)
}
if err := hub.SetDefault(vault.Name()); err != nil {
	log.Fatal(err)
}

mod := &HMACModule{}
runner, err := hub.RegisterOp(mod)
if err != nil {
	log.Fatal(err)
}
mod.runner = runner

// Cron / ticker in-process: cek TTL -> generate+seal -> Put/Rotate -> prune.
if err := hub.RotateNotify(ctx); err != nil {
	log.Print(err)
}

// Request path BE: satu OpCall per request (single-use).
call := secret.NewOpCall(ctx, []byte("payload"))
if err := mod.Execute(call); err != nil {
	log.Fatal(err)
}
call.WatchResult(func(res secret.OpResult, err error) {
	// res.SecretVersion + res.Out terikat eksklusif pada call ini
})
```

### Checklist clean & hygiene

**Vault adaptor**

- [ ] Ciphertext diperlakukan opaque: tidak di-parse, dibandingkan, atau di-log
- [ ] Key absen di `Get` & `ListVersions` → wrap `secret.ErrSecretNotFound` (bukan error telanjang), payload `nil`
- [ ] Byte disalin keluar dari `value.Reveal(...)`; slice `raw` tidak di-retain
- [ ] `value` nil/destroyed → `secret.ErrBufferDestroyed`
- [ ] Semua method hormati `ctx` dan aman dipanggil konkuren oleh Hub
- [ ] `ListVersions` oldest-first, `CreatedAt` UTC non-decreasing; `DeleteVersion` gagal tanpa efek samping
- [ ] Penulisan versi atomik: `Rotate` gagal tidak mengkorup versi existing
- [ ] Tidak ada policy (TTL/MaxKeep) di vault — policy milik module adaptor

**Module adaptor**

- [ ] Stateless & concurrency-safe: tidak ada field mutable yang menyimpan `call`, `plain`, atau hasil
- [ ] Plaintext hanya hidup di dalam `plain.Reveal(...)`; tidak pernah lewat log, error message, atau return value
- [ ] `Run` mengembalikan hasil jadi (HMAC, token, data ter-enkripsi milik module) — Hub menolak output yang meng-alias buffer atau mengandung byte plaintext mentah
- [ ] `ctx.Err()` dicek di awal `Run`
- [ ] `Ref` eksklusif per module (duplikat → `ErrDuplicateModuleRef` saat registrasi, fail-closed)
- [ ] `SecretSpec`/`Lifecycle` jujur sesuai kebutuhan, bukan di-inflate

**Wiring (BE)**

- [ ] BE hanya berkomunikasi via module + `OpCall` satu pakai per request — tidak pernah memanggil `Hub` langsung untuk operasi secret
- [ ] Master key via `KeyProvider` milik integrator (file 0600/0400 atau KMS sendiri); core tidak pernah membaca env vars
- [ ] `hub.Close()` selalu di-`defer` (menghentikan prune loop, wipe keyring/cache, menutup spot pool)
- [ ] `hub.RotateNotify(ctx)` dijadwalkan via cron/in-process ticker
- [ ] `secret.WithAuditLogger(...)` terpasang — jejak audit value-free untuk operasi keamanan-relevan
- [ ] `ulimit -l` / `CAP_IPC_LOCK` mencukupi — mlock bersifat fail-closed, tanpa fallback heap

### Anti-pattern (tanda implementasi kotor)

- Mem-parse prefix `spa1|` atau mencoba dekripsi di vault adaptor — Hub adalah satu-satunya pembuka envelope
- Menyimpan/meng-log plaintext, atau menaruhnya di `error.Error()` — error hanya metadata identitas
- `Run` stateful (cache hasil di field struct) — hasil bisa tertukar antar request konkuren
- Error "key tidak ada" tanpa chain `errors.Is` ke `ErrSecretNotFound` — Hub salah rute `Put` vs `Rotate` atau fail-closed tanpa perlu
- Dua module berbagi satu `Ref` — ditolak `ErrDuplicateModuleRef` (by design)
- Retain slice `raw` dari `Reveal` — plaintext lepas dari locked RAM
- Mengabaikan `ctx` — `Close`/shutdown dan cancel menggantung

### Uji sebelum dirilis

- `adaptortest.Conformance(t, myVault)` — kontrak vault lengkap (Get/Put/Rotate/VersionStore)
- `adaptortest.ConformanceOp(t, myOp, sampleSecret)` — kontrak module (spec, lifecycle, leak check)
- `go test -race ./...` hijau, termasuk conformance yang dijalankan dari module adaptor pihak ketiga (pola: [`examples/adaptor-trial`](examples/adaptor-trial/adaptor.go))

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
