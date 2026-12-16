# Detail Plan — Secret Plugable Adaptor

Status: draft v1 · Merujuk `prd.md` di folder yang sama. Desain crypto &
kapasitas (ukuran payload, RSA/AES, transition period, queue, spot, budget
RAM) ada di `crypto-and-capacity.md`.

## 1. Layout Package

```
/ (module github.com/maulana-12/secret-plugable-adaptor)
├── secret/                  CORE — stdlib only. Hub, Registry, Ref, Event,
│                            subscriber, cache ciphertext (TTL+LRU),
│                            capability detection, KeyProvider. Public contract.
├── internal/locked/         Isolasi RAM: locked buffer + Enclave enc/dec.
│                            Dep: golang.org/x/sys (bukan framework).
├── internal/envelope/       Format ciphertext `spa1` (keyid, dekwrap, nonce,
│                            ct, tag; AAD = Ref) + rewrap. Monopoli core —
│                            hanya Hub yang memanggil, adaptor tidak pernah.
├── cmd/secret-adaptor/      CLI OPSIONAL — wrapper tipis di atas API modul
│                            (tanpa logika sendiri): rotate | refresh | get |
│                            watch | rewrap | doctor. stdlib flag + json.
├── adaptor/
│   ├── gsm/                 Google Secret Manager (SDK google-cloud-go)
│   │                        Get + Watcher (Pub/Sub notify).
│   ├── hashivault/          HashiCorp Vault (SDK api)
│   │                        Get + Versioner (polling; vault tidak punya
│   │                        push-native untuk secret KV).
│   └── customvault/         Contoh adaptor custom + server webhook notify
│                            (net/http stdlib) sebagai referensi pembuat adaptor.
├── crypto/
│   └── argon2id/            Crypto adaptor referensi (x/crypto): passphrase
│                            → KEK via Argon2id; derivasi berjalan dalam
│                            Spot claim agar hormat budget RAM.
└── examples/
    ├── basic/               New → Register → SetDefault → Get → Reveal.
    └── cron-rotate/         Config + systemd timer + fan-out replica.
```

**Aturan dependensi (di-enforce dengan test):** `secret/` dan
`internal/locked/` dilarang import SDK backend. `adaptor/*` boleh import
`secret/` dan SDK-nya sendiri. Test CI memverifikasi via `go list -deps`.

## 2. Kontrak Public API (core)

```go
package secret

type Ref struct {
    Adaptor string // "" => default adaptor
    Key     string
    Version string // "" => latest
}

type EventReason string // "notify" | "poll" | "rotate-push"

type Event struct {
    Ref        Ref
    OldVersion string
    NewVersion string
    Reason     EventReason
}

type Hub struct{ /* registry, default, cache versi, subscribers */ }

func New() *Hub
func (h *Hub) Register(a Adaptor) error                    // duplikat nama -> error
func (h *Hub) SetDefault(name string) error                // tidak terdaftar -> error
func (h *Hub) Default() string
func (h *Hub) Get(ctx context.Context, ref Ref) (*Secret, error)
func (h *Hub) Refresh(ctx context.Context, ref Ref) (*Secret, bool, error) // paksa re-pull; bool = versi berubah
func (h *Hub) Subscribe(ref Ref, fn func(Event, *Secret)) (unsubscribe func())
func (h *Hub) Rotate(ctx context.Context, ref Ref, gen Generator) error // ke semua adaptor ber-Writer
```

Sumber kunci envelope pluggable — sepenuhnya milik integrator (BE mengatur
env/file/KMS mereka sendiri); hub tidak pernah membaca env:

```go
type KeyProvider interface {
    KeyID() string
    Load(ctx context.Context) (*Buffer, error) // sumber milik integrator, di-wipe setelah disalin
}
```

Alur data di Hub — adaptor tidak pernah melihat plaintext:

```text
Get:  cache ciphertext hit? ──ya──> envelope.Open (AAD = Ref) → *Secret (plaintext, locked)
      │ no
      └─> adaptor.Get (vault call) → simpan ciphertext di cache → Open → *Secret
Put:  Generator → plaintext (locked) → envelope.Seal (AAD = Ref) → adaptor.Put (ciphertext)
      → update cache + notify subscriber (reason: rotate-push)
```

`*Secret` membungkus `internal/locked.Buffer`:

```go
type Secret struct{ /* buffer terkunci + versi + adaptor asal */ }
func (s *Secret) Reveal(fn func(plain []byte) error) error // akses plaintext scopped
func (s *Secret) Destroy() error                           // wipe + munmap + clear finalizer
func (s *Secret) Version() string
// sengaja TIDAK ADA: String(), Bytes(), GoString() — mencegah secret lolos.
```

**Posisi: module dulu, CLI opsional.** Semua kemampuan (`Get`, `Refresh`,
`Rotate`, `Subscribe`, `Claim`) hidup di API modul — aplikasi yang meng-import
bisa memicu rotasi sendiri (cron in-process, admin hook). CLI hanya pembungkus
tipis — satu `main.go` yang memanggil fungsi modul yang sama — untuk cron/
systemd eksternal yang tidak bisa import Go module; tidak ada logika kedua.

**Buffer publik untuk pembuat adaptor di luar module:** `secret.NewBuffer(b []byte)`
menyalin `b` ke locked memori lalu meng-wipe `b`. Ini memungkinkan `Writer.Put`
diimplementasikan pihak ketiga tanpa membocorkan `internal/`.

## 3. internal/locked — Isolasi RAM

```go
// Region layout: [guard PROT_NONE][data RW, mlock][guard PROT_NONE]
func New(size int) (*Buffer, error)
  // 1. mmap total (data + 2 page guard) MAP_PRIVATE|MAP_ANONYMOUS
  // 2. mlock region -> gagal? return error (fail-closed, TIDAK fallback)
  // 3. mprotect guard pages PROT_NONE
  // 4. madvise(MADV_DONTDUMP) pada data
  // 5. tulis canary di tepi data

func (b *Buffer) Wipe() error
  // zeroing loop anti-optimisasi (pattern overwrite lalu zero,
  // fungsi bertanda //go:noinline) -> verifikasi canary -> munmap

type Enclave struct{ /* key: AES-256-GCM, hanya di locked buffer */ }
func NewEnclave(keyBytes []byte) (*Enclave, error) // key disalin ke locked, asal di-wipe
func (e *Enclave) Seal(p *Buffer) (*Buffer, error) // plaintext locked -> ciphertext locked
func (e *Enclave) Open(c *Buffer) (*Buffer, error) // ciphertext locked -> plaintext locked
```

Seal/Open menerima AAD kanonik dari `Ref` — ciphertext tidak bisa dipindah
antar ref/backend. `Rewrap(old, new)` = Open + Seal beruntun untuk rotasi
kunci envelope tanpa menyentuh backend. Rantai pemanggilan satu arah:
Hub → `internal/envelope` → `internal/locked`; adaptor hanya melihat hasil.

Keputusan: primitives buffer dibungkus `internal/locked` agar implementasi bisa
diganti (mis. suatu saat pakai `awnumar/memguard` yang battle-tested) tanpa
mengubah API publik. v1 implement sendiri dengan `x/sys/unix` — dependency
minimum, kontrol penuh, dan `memguard` bukan kerangka kerja (framework) sehingga
tidak melanggar requirement #4 bila nanti diadopsi.

Enclave dipakai untuk kebutuhan cache: snapshot ciphertext disimpan di heap
biasa, plaintext hanya muncul di locked buffer via `Open` saat dipakai — ini
jawaban untuk requirement "enc dan decr di-handle isolate".

## 4. Hub — Registry, Default, Watch

- `Register` menyimpan adaptor + hasil capability detection (type assertion
  ke `Watcher`, `Versioner`, `Writer`, `Rotator`) sekali saja.
- Resolusi `Ref`: `Adaptor == ""` → default; tidak ada default dan tidak
  dispesifikkan → error yang jelas (`ErrNoDefaultAdaptor`).
- **Watcher loop** (goroutine per ref yang di-watch): channel event dari
  adaptor → dedupe (`NewVersion == cached` → buang, Pub/Sub bisa double-fire)
  → `Get` ciphertext → `envelope.Open` (plaintext hanya di locked buffer) →
  swap referensi → fan-out ke subscriber → `Destroy` buffer lama.
- **Polling fallback**: adaptor tanpa `Watcher` tapi punya `Versioner` →
  loop interval (config, default 5m, +jitter) bandingkan versi, jalankan
  alur yang sama. Tanpa keduanya → hanya `Get`/`Refresh` on-demand (manager
  self-rotate tanpa notify).
- **Envelope di Hub**: `New(WithKeyProvider(p))` menginjeksi sumber kunci;
  codec envelope hanya ada di core. Policy `plaintext` per-ref hanya lewat
  config eksplisit (break-glass/interop) — default-nya semua ref
  ter-envelop.
- **Cache ciphertext (default on)**: entry = {ref, versi, ciphertext (heap),
  keyid, fetchedAt}; TTL + LRU bounded dari config. Hit → `envelope.Open`
  tanpa memanggil vault; miss → vault `Get` → simpan ciphertext → Open.
  Invalidasi: event notify (replace entry + fan-out subscriber), `Refresh`
  (paksa fetch), `Rotate` (simpan envelope yang baru di-seal), rewrap
  (perbarui entry yang ter-envelop ulang). **Plaintext tidak pernah masuk
  cache** — keamanan cache tidak bergantung pada kebersihan heap.
- Subscriber dipanggil synchron satu per satu dengan timeout per-call
  (config) agar satu subscriber lambat tidak menahan yang lain; panic di
  subscriber di-recover dan di-log.

## 5. Rotasi (push) + Generator

```go
type Generator func(ctx context.Context) (*Buffer, error)

func DefaultGenerator() Generator // crypto/rand 32 byte -> base64url, di locked buffer
```

Alur rotasi push — dipicu dari API modul (`hub.Rotate`, jalur utama) atau CLI
opsional (keduanya masuk fungsi core yang sama):
1. load config → build hub → register adaptor.
2. resolve `--ref` → adaptor default/`--target` list (fan-out).
3. `gen(ctx)` → locked buffer plaintext.
4. `envelope.Seal` (AAD = Ref) → untuk tiap target ber-`Writer`: `Put`
   ciphertext → catat hasil per target.
5. perbarui cache entry dengan envelope baru → notify subscriber
   (reason `rotate-push`).
6. exit code: 0 semua sukses; 1 ada gagal (cron terlihat); log per-target
   **tanpa nilai** (hanya ref + status + versi).

## 6. CLI & Config

```
secret-adaptor rotate  --config c.json --ref db/password [--target vault,custom]
secret-adaptor refresh --config c.json --ref db/password
secret-adaptor get     --config c.json --ref db/password          # stdout, warning pipe
secret-adaptor watch   --config c.json --ref db/password --exec /reload.sh  # daemon; nilai -> stdin child
secret-adaptor rewrap  --config c.json --key-id k2                # rotasi kunci envelope; backend tak tersentuh
secret-adaptor doctor  --config c.json                            # cek mlock ulimit, kredensial, konektivitas
```

Config (stdlib `encoding/json`):

```json
{
  "default": "gsm",
  "poll_interval": "5m",
  "rotate": { "length": 32, "format": "base64url" },
  "adaptors": {
    "gsm":   { "type": "gsm", "project": "my-proj", "notify_port": 8081 },
    "vault": { "type": "hashivault", "addr": "https://vault.internal:8200", "mount": "secret" }
  }
}
```

Type-string → constructor dijaga di package `adaptor` (bukan core) supaya
core tetap bebas SDK. Adaptor eksternal bisa register constructor-nya sendiri
kalau membangun binary custom.

## 7. Rencana Adaptor Bawaan

| Adaptor | Get | Notice rotate | Rotate push |
|---|---|---|---|
| `adaptor/gsm` | SDK GSM (latest/version) | `Watcher`: Pub/Sub push → endpoint `net/http` di `notify_port` | `Put` via `locations/*/secrets:versions` (add version) |
| `adaptor/hashivault` | SDK Vault KV v2 | `Versioner`: bandingkan `metadata.version` (polling) | `Put` = tulis versi baru KV |
| `adaptor/customvault` | HTTP client stdlib ke endpoint | `Watcher`: webhook push (contoh server disertakan) | `Put` sesuai kontrak custom |

Semua adaptor di atas memindahkan payload **opaque (ciphertext envelope)** —
tidak tahu isi dan tidak tahu kunci. Konsekuensi: nilai di backend tidak bisa
dibaca langsung dari console backend, kecuali ref ber-policy `plaintext`.

## 8. Testing Strategy

- **Unit**: registry duplikat, resolusi default, dedupe event, wipe
  (verifikasi region berubah jadi zero sebelum munmap via test hook),
  canary korup, `mlock` gagal → error.
- **Guard-page test**: jalankan di subprocess; akses out-of-bounds harus
  SIGSEGV (opt-in, tidak masuk CI default).
- **Integration fake adaptor** (in-memory, di `secret/`): rotate fan-out,
  notify → subscriber dapat buffer baru & lama ter-wipe, polling fallback.
- **Integration backend**: tag `integration`, butuh kredensial env (GSM,
  Vault) — tidak wajib di CI.
- **Race**: `go test -race` pada subscriber/watcher; subscriber panik/timeout.
- **Enforce dependency rule**: test yang mem-parsing `go list -deps ./secret`
  dan menolak SDK backend.

## 9. Keputusan & Trade-off

| Keputusan | Alternatif ditolak | Alasan |
|---|---|---|
| Capability interface + type assertion | Satu interface besar (god interface) | Adaptor read-only tetap 2 method; tambah kemampuan = tambah interface, core tidak berubah |
| Core stdlib murni, SDK di adaptor | Satu package semua SDK | Dependency backend tidak bocor ke pemakai yang tidak butuh; requirement #4 |
| `internal/locked` implementasi sendiri (x/sys) | Langsung `awnumar/memguard` | Kontrol penuh + dep minimum di v1; pembungkus menjadikannya swappable; memguard bukan framework sehingga adopsi nanti tidak melanggar requirement #4 |
| `Reveal` closure | `Bytes() []byte` / `String()` | Secret tidak bisa lolos diam-diam ke heap/log; tetap jujur soal batas GC (lihat PRD §8) |
| Config JSON stdlib | YAML/TOML + library parser | Nol dependency di CLI; YAML bisa jadi opsi v2 |
| Fail-closed pada `mlock` gagal | Fallback ke memori biasa + warning | Requirement #8 eksplisit; fallback diam-diam = pelanggaran kontrak keamanan |
| Nilai ke child process via stdin | env var / argv | `/proc/<pid>/environ` dan `/proc/<pid>/cmdline` terbaca proses lain di mesin yang sama |
| Envelope default-on di Hub (adaptor = kurir ciphertext) | Enkripsi di adaptor / plaintext | Satu titik kebenaran keamanan; adaptor tetap minimal ("cukup dapat data jadi"); harga: key bootstrap + break-glass via policy `plaintext` |
| Cache ciphertext di heap (bukan plaintext) | Cache plaintext / tanpa cache | Vault call mahal (latency, rate limit, biaya); ciphertext aman walau heap kena swap; plaintext tetap on-demand via enclave |

## 10. Milestone → `roadmap/README.md`

Rencana ini dieksekusi per milestone M1–M5; lihat `roadmap/README.md` untuk
exit criteria tiap milestone.
