# Detail Plan — Secret Plugable Adaptor

Status: v1 (terimplementasi) · Merujuk `prd.md` di folder yang sama. Desain
crypto & kapasitas (ukuran payload, RSA/AES, transition period, queue, spot,
budget RAM) ada di `crypto-and-capacity.md`.

## 1. Layout Package

```
/ (module github.com/maulana-12/secret-plugable-adaptor)
├── secret/                  CORE — stdlib only. Hub, Registry, Ref, Event,
│                            subscriber, cache ciphertext (TTL+LRU),
│                            capability detection, KeyProvider. Public contract.
├── internal/locked/         Isolasi RAM: locked buffer + Enclave enc/dec.
│                            Dep: Go stdlib `syscall` per-OS (zero external).
├── internal/envelope/       Format ciphertext `spa1` (field `|`: magic,
│                            versi, keyid, dekwrap, nonce, ct, tag; AAD =
│                            Ref.Key) + rewrap. Monopoli core — hanya Hub
│                            yang memanggil, adaptor tidak pernah.
├── internal/capacity/       Budget RAM dinamis (≤ 75% MemAvailable) +
│                            admission/lease untuk Spot/worker queue.
├── adaptortest/             Fake adaptor (in-memory) + fake op + conformance
│                            test kit untuk adaptor pihak ketiga. Bukan
│                            backend produksi.
├── cli/                     Kit CLI OPSIONAL (Run + subcommands, tanpa logika
│                            duplikat) — binary final dirakit BE dengan
│                            adaptor pilihan mereka.
├── cmd/secret-adaptor/      Main contoh perakitan CLI: rotate | refresh |
│                            get | relay | watch | rewrap | prune | doctor.
│                            stdlib flag + json.
├── docs/                    Panduan lengkap custom vault adaptor & module
│                            adapter (`custom-adaptor.md`).
└── examples/
    ├── basic/               New → Register/RegisterOp → SetDefault → Execute.
    ├── cron-rotate/         Config + systemd timer + fan-out replica.
    └── adaptor-trial/       Module pihak ketiga out-of-tree (uji conformance
                             tanpa menambah dependency core).
```

**Tidak ada adaptor produksi di repo ini.** Adaptor (GSM, HashiCorp Vault,
custom vault-manager, argon2id, KMS) dibuat pihak ketiga di module mereka —
repo hanya menyediakan kontrak, fake adaptor, conformance kit, dan panduan
implementasi (lihat §7).

**Aturan dependensi (di-enforce dengan test):** `secret/`, `internal/locked/`,
`internal/envelope/`, dan `adaptortest/` dilarang import SDK backend mana pun
— seluruh module bebas SDK pihak ketiga. Adaptor pihak ketiga boleh import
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

func New(opts ...Option) (*Hub, error)
func (h *Hub) Register(a Adaptor) error       // peran vault; duplikat nama -> error
func (h *Hub) RegisterOp(o OpAdaptor) error   // peran module adaptor; duplikat -> error
func (h *Hub) SetDefault(name string) error   // tidak terdaftar -> error
func (h *Hub) Default() string
func (h *Hub) Execute(ctx context.Context, ref Ref, op string, in []byte) ([]byte, error)
          // jalur konsumsi operasi bisnis: open -> OpAdaptor.Run di enclave -> wipe -> hasil
// Operasi kripto generik BAWAAN (fungsi hub sendiri, gaya KMS):
// BE tukar data - kunci tidak pernah keluar dari enclave.
func (h *Hub) Encrypt(ctx context.Context, ref Ref, plaintext []byte) ([]byte, error)
func (h *Hub) Decrypt(ctx context.Context, ref Ref, ciphertext []byte) ([]byte, error)
func (h *Hub) Sign(ctx context.Context, ref Ref, data []byte) ([]byte, error)
func (h *Hub) HMAC(ctx context.Context, ref Ref, data []byte) ([]byte, error)
func (h *Hub) Verify(ctx context.Context, ref Ref, candidate []byte) (bool, error)
func (h *Hub) Refresh(ctx context.Context, ref Ref) (changed bool, err error) // paksa re-pull cache
func (h *Hub) Subscribe(ref Ref, fn func(Event)) (unsubscribe func()) // metadata saja, tanpa nilai
func (h *Hub) Envelope(ctx context.Context, ref Ref) ([]byte, error)
          // blob opaque passthrough (tidak buka/tidak cache); break-glass didokumentasikan
// Inject event & webhook ada di RotationWatcher (metadata saja, jalur sama dengan Watcher):
//   rw, err := NewRotationWatcher(h)
//   rw.Notify(ctx, ref, newVersion) // door 3: injeksi eksternal (mis. relai Pub/Sub BE)
//   rw.WatchNative(ctx, ref)        // door 1: Watcher adaptor
//   rw.Poll(ctx, ref, interval)     // door 2/4: Versioner polling (jittered)
//   rw.NotifyHandler() http.HandlerFunc // webhook net/http
func (h *Hub) Rotate(ctx context.Context, ref Ref, gen Generator, targets ...string) error
          // targets kosong = ref.Adaptor/default; daftar eksplisit = fan-out Writer
func (h *Hub) Relay(ctx context.Context, from, to Ref) error
          // zero-plaintext: pindahkan ciphertext antar adaptor (sync/migrasi/backup) tanpa dekripsi
func (h *Hub) Prune(ctx context.Context, ref Ref, targets ...string) ([]string, error)
          // enforce RetentionPolicy yang dideklarasikan module adaptor target seketika
          // (manual/cron; CLI `prune`); targets kosong = ref.Adaptor/default; kembalikan
          // id versi terhapus. Versi terbaru (latest) selalu dilindungi dari umur;
          // urutan CreatedAt mundur fail-closed (ErrInvalidVersionOrder).
```

Retensi versi adalah capability opsional `Pruner`
(`RetentionPolicy()` + `ListVersions` + `DeleteVersion`): policy dideklarasikan
module adaptor, Hub yang mengevaluasi dan menghapus versi stale setelah
`Rotate`/`Relay` sukses, lewat ticker `WithPruneInterval(d)` (ref yang pernah
dilihat Hub), atau `Prune` manual/cron. Versi dengan `CreatedAt` zero tidak
pernah dihapus karena umur; urutan timestamp mundur fail-closed
(`ErrInvalidVersionOrder`); tanpa `Pruner`/policy aktif tidak ada penghapusan.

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
Execute: cache hit? ──ya──> envelope.Open (AAD = canonical Ref.Key) → op.Run(plain, in) di enclave
         │ no               → wipe plain → kembalikan hasil jadi ke BE
         └─> adaptor.Get (vault call) → simpan ciphertext di cache → Open → op.Run → wipe → hasil
Put:     Generator → plaintext (locked) → envelope.Seal (AAD = canonical Ref.Key) → adaptor.Put (ciphertext)
         → update cache + notify subscriber (metadata saja)
Relay:   adaptor.Get(from) ciphertext → adaptor.Put(to) ciphertext — enclave tidak dibuka
```

`*Secret` adalah tipe INTERNAL (tidak diekspor) — plaintext tidak pernah
menyentuh API publik:

```go
// internal: buffer terkunci + versi + adaptor asal
func (s *Secret) reveal(fn func(plain *Buffer) error) error // dipakai hub saja, untuk menjalankan OpAdaptor
func (s *Secret) destroy() error                            // wipe + munmap + clear finalizer
// *Secret sengaja tidak mengekspos Get/Reveal/String/Bytes/GoString publik;
// Buffer.Reveal adalah satu-satunya akses plaintext scoped untuk kode op/Writer.
```

**Lifecycle eksekusi (`Execute`):** `plain` di `OpAdaptor.Run` menunjuk
langsung ke region locked (bukan salinan heap) — plaintext ter-expose hanya
ke kode op adaptor, hanya selama op berjalan, dan byte tetap di halaman
terkunci. Setelah `Run` return (atau panic), hub wipe region: menahan
referensi di luar scope = membaca data yang sudah dihancurkan (fail-closed).
Op yang mengembalikan plaintext mentah = pelanggaran kontrak adapter
(terdeteksi review/conformance) — BE hanya berhak menerima hasil jadi.

**API `Buffer` untuk penulis OpAdaptor:** `plain.Reveal(func(raw []byte)
error) error` — akses scoped ke plaintext (zero-copy ke heap seminimal
mungkin). `Buffer` ber-plaintext hanya pernah ada di dalam `Run`; hub tidak
pernah menyerahkannya ke pemanggil BE. `secret.NewBuffer(b)` menyalin bytes
ke locked memori dan meng-wipe asalnya (untuk `Writer.Put`).

**Posisi: module dulu, CLI opsional.** Semua kemampuan (`Execute`,
`Refresh`, `Rotate`, `Subscribe`, `Claim`) hidup di API modul — aplikasi
yang meng-import bisa memicu rotasi sendiri (cron in-process, admin hook).
CLI hanya pembungkus tipis — satu `main.go` yang memanggil fungsi modul
yang sama — untuk cron/systemd eksternal yang tidak bisa import Go module;
tidak ada logika kedua.

**Scope: hub = penjaga + sandbox eksekusi generik.** BE tidak pernah
menerima plaintext: konsumsi hanya lewat operasi kripto generik bawaan
(`Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`, gaya KMS) atau `Execute` —
hub membuka enclave, menjalankan `OpAdaptor`/operasi kripto yang terdaftar,
wipe, mengembalikan hasil jadi. Hub tidak mengenal arti operasi (buffer
masuk/keluar opaque) dan tidak ada mekanisme (hook/telemetry) bagi kami
untuk mengetahui apa yang dilakukan op di dalam scope. Implementasi op =
module adaptor, dibuat pihak ketiga/BE sesuai general adaptor
(DEC-20261216-123332) — bukan repo.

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
func (e *Enclave) Seal(p *Buffer, aad []byte) (*Buffer, error) // plaintext locked -> ciphertext locked
func (e *Enclave) Open(c *Buffer, aad []byte) (*Buffer, error) // ciphertext locked -> plaintext locked
```

Seal/Open menerima AAD kanonik = `key` (logical key `Ref.Key`, dinormalisasi
`strings.TrimSpace` oleh `envelope.CanonicalKey`; bukan adaptor/versi) —
transplant lintas key ditolak; relay lintas backend untuk key yang sama sah
tanpa dekripsi. `envelope.Rewrap` = Open + Seal beruntun untuk rotasi
kunci envelope tanpa menyentuh backend. Rantai pemanggilan satu arah:
Hub → `internal/envelope` → `internal/locked`; adaptor hanya melihat hasil.

Keputusan: primitives buffer dibungkus `internal/locked` agar implementasi bisa
diganti (mis. suatu saat pakai `awnumar/memguard` yang battle-tested) tanpa
mengubah API publik. v1 implement sendiri dengan stdlib `syscall` per-OS
(`mmap`/`mlock`/`mprotect`/`madvise`) — zero dependency eksternal, kontrol
penuh, dan `memguard` bukan kerangka kerja (framework) sehingga tidak
melanggar requirement #4 bila nanti diadopsi.

Enclave dipakai untuk kebutuhan cache: snapshot ciphertext disimpan di heap
biasa, plaintext hanya muncul di locked buffer via `Open` saat dipakai — ini
jawaban untuk requirement "enc dan decr di-handle isolate".

**Alur notifikasi rotasi (backend self-rotate) — 4 pintu masuk event:**

```text
[Backend rotate mandiri]
  1. pull subscription  : OpAdaptor/Adaptor menarik pesan Pub/Sub (tanpa
                          endpoint publik — bekerja di belakang NAT) [direkomendasikan]
  2. push subscription  : POST ke notify_port (server net/http milik hub/adaptor)
  3. injeksi eksternal  : BE relai pesan (metadata) via rw.Notify(ctx, ref, ver)
  4. polling fallback   : hub poll loop — Versioner, interval+jitter
        └──────────────────┬──────────────────────────────┘
                           ▼
        channel secret.Event{Ref, NewVersion, Reason} / Notify()
                           ▼
[Hub watcher loop: dedupe versi → adaptor.Get ciphertext → ParseHeader
 (kecuali break-glass) → update cache ciphertext → fan-out Event (metadata,
 tanpa nilai) ke subscriber]
                           ▼
[BE: konsumen ambil hasil via Execute — enclave open ciphertext fresh]
```

GSM: pesan Pub/Sub berisi metadata (secret path, version, tipe perubahan) —
bukan nilai. Tanpa `Watcher` dan tanpa `Versioner` → hanya `Refresh`
on-demand + TTL cache; adaptor tetap valid.

- `Register`/`RegisterOp` menyimpan adaptor + hasil capability detection
  (type assertion ke `Watcher`, `Versioner`, `Writer`, `Rotator`,
  `Pruner`, `CryptoAdaptor`) sekali saja. **General adaptor, satu registry**: peran
  ditentukan capability — peran vault minimal `Get`, peran crypto minimal
  `WrapDEK`/`UnwrapDEK`, peran module (operation) minimal `Run`. Semua
  implementasi dibuat pihak ketiga; repo hanya menyertakan fake adaptor +
  `adaptortest` conformance kit.
- Resolusi `Ref`: `Adaptor == ""` → default; tidak ada default dan tidak
  dispesifikkan → error yang jelas (`ErrNoDefaultAdaptor`).
- **Watcher loop** (goroutine per ref yang di-watch): channel event dari
  adaptor → dedupe (`NewVersion == cached` → buang, Pub/Sub bisa double-fire)
  → `adaptor.Get` ciphertext → `ParseHeader` (kecuali ref break-glass) →
  `cache.put` ciphertext → fan-out Event (metadata) ke subscriber. Watcher
  tidak membuka envelope dan tidak memegang plaintext; `envelope.Open` hanya
  terjadi saat konsumsi (`Execute`/operasi kripto).
- **Polling fallback**: adaptor tanpa `Watcher` tapi punya `Versioner` →
  loop interval (config, default 5m, +jitter) bandingkan versi, jalankan
  alur yang sama. Tanpa keduanya → hanya `Refresh`/TTL cache on-demand
  (manager self-rotate tanpa notify).
- **Envelope di Hub**: `New(WithKeyProvider(p))` menginjeksi sumber kunci;
  codec envelope hanya ada di core. Policy `plaintext` per-ref hanya lewat
  config eksplisit (break-glass/interop) — default-nya semua ref
  ter-envelop.
- **Cache ciphertext (default on)**: entry = {ref, versi, ciphertext (heap),
  keyid, fetchedAt}; TTL + LRU bounded dari config (default 1024 entri, 5m;
  tanpa tabel TTL otomatis per jenis vault — DEC-20261221-090857). Hit → `envelope.Open`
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

// Module adaptor boleh mendeklarasikan kebutuhan bit/format lewat capability
// opsional SecretSpecProvider (dibaca sekali saat RegisterOp; malformed =
// ErrInvalidSecretSpec). Prioritas: Generator eksplisit > SecretSpec modul
// (hub.RotateFor / RotateForOps; multi-modul ambil max bits, format konflik =
// ErrSecretSpecConflict) > config rotate CLI (--op) > DefaultGenerator.
type SecretSpec struct {
    EntropyBits int          // kelipatan 8
    Format      SecretFormat // raw | hex | base64url
}
type SecretSpecProvider interface{ SecretSpec() SecretSpec }
func GeneratorForSpec(spec SecretSpec) (Generator, error)
func (h *Hub) RotateFor(ctx context.Context, ref Ref, op string, targets ...string) error
func (h *Hub) RotateForOps(ctx context.Context, ref Ref, ops []string, targets ...string) error
```

Alur rotasi push — dipicu dari API modul (`hub.Rotate`, jalur utama) atau CLI
opsional (keduanya masuk fungsi core yang sama):
1. load config → build hub → register adaptor.
2. resolve `--ref` → adaptor default/`--target` list (fan-out).
3. `gen(ctx)` → locked buffer plaintext.
4. `envelope.Seal` (AAD = canonical `Ref.Key`) → untuk tiap target ber-`Writer`: `Put`
   ciphertext → catat hasil per target.
5. perbarui cache entry dengan envelope baru → notify subscriber
   (reason `rotate-push`).
6. exit code: 0 semua sukses; 1 ada gagal (cron terlihat); log per-target
   **tanpa nilai** (hanya ref + status + versi).

## 6. CLI & Config

```
secret-adaptor rotate  --config c.json --ref db/password [--target vault,custom]
secret-adaptor refresh --config c.json --ref db/password
secret-adaptor get     --config c.json --ref db/password [--base64] [--out file] [--allow-plaintext]
secret-adaptor relay   --config c.json --from gsm:db/password --to vault:db/password
                       # zero-plaintext: sync/migrasi/backup lintas backend
secret-adaptor rewrap  --config c.json --ref db/password [--key-id k2] [--immediate]
                       # rotasi kunci envelope; backend tak tersentuh
secret-adaptor prune   --config c.json --ref db/password [--target vault,custom]
secret-adaptor watch   --config c.json --ref db/password --exec /reload.sh  # daemon; nilai -> stdin child
secret-adaptor doctor  --config c.json [--json] [--probe-ref db/password]
                       # cek mlock ulimit, budget, keyfile, konektivitas/versi
```

Flag global `--key-id`/`--key-file` (dan `--rewrap-key-file`) diletakkan
sebelum nama subcommand. Exit code: `0` sukses, `1` error operasional, `2`
usage/flag. Default `get` mengeluarkan ciphertext opaque; plaintext mentah
hanya untuk ref break-glass di `plaintext_refs` plus `--allow-plaintext`.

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

Type-string → constructor **tidak di-hardcode di repo** — map type→adaptor
disuplai BE saat merakit binary dari kit `cli` (Go tidak memuat adaptor
runtime). Repo tidak menyertakan adaptor mana pun, jadi core & CLI tetap
bebas SDK.

## 7. Panduan Implementasi Adaptor (dibuat pihak ketiga)

Repo ini TIDAK menyertakan adaptor produksi — pemilik backend yang membuat,
mengikuti panduan ini (semuanya memindahkan payload **opaque ciphertext**):

| Backend | Get | Notice rotate | Rotate push |
|---|---|---|---|
| GSM | SDK google-cloud-go (latest/version) | `Watcher`: Pub/Sub pull subscription (direkomendasikan) atau push webhook ke endpoint `net/http` (`notify_port`) | `Put` via `locations/*/secrets:versions` (add version) |
| HashiCorp Vault | SDK api, KV v2 | `Versioner`: bandingkan `metadata.version` (polling) | `Put` = tulis versi baru KV |
| Custom vault-manager | HTTP client stdlib ke endpoint | `Watcher`: webhook push (pola server notify ada di panduan) | `Put` sesuai kontrak custom |

Crypto adaptor (argon2id, KMS, RSA-wrap) mengikuti pola yang sama via
`CryptoAdaptor` — derivasi KDF berjalan dalam Spot claim agar hormat budget
RAM (lihat `crypto-and-capacity.md` §6–§8).

**Conformance:** pemilik adaptor menjalankan `adaptortest.Conformance(t, a)` —
memverifikasi semantik kontrak (Get/Put/version/notify/Pruner) tanpa kredensial
produksi. Nilai di backend adalah ciphertext envelope — tidak terbaca dari
console backend, kecuali ref ber-policy `plaintext`.

## 8. Testing Strategy

- **Unit**: registry duplikat, resolusi default, dedupe event, wipe
  (verifikasi region berubah jadi zero sebelum munmap via test hook),
  canary korup, `mlock` gagal → error.
- **Guard-page test**: jalankan di subprocess; akses out-of-bounds harus
  SIGSEGV (opt-in, tidak masuk CI default).
- **Integration fake adaptor** (in-memory, di `adaptortest/`): rotate
  fan-out, notify → subscriber dapat Event metadata dan cache ciphertext
  diperbarui tanpa plaintext; `Execute` → op melihat plaintext scoped, BE
  menerima hasil jadi, plaintext buffer ter-wipe setelah op selesai/panic,
  polling fallback.
- **Integration backend**: menjadi tanggung jawab repo adaptor masing-masing
  (butuh kredensial produksi) — di repo kita hanya conformance kit + fake.
- **Race**: `go test -race` pada subscriber/watcher; subscriber panik/timeout.
- **Enforce dependency rule**: test yang mem-parsing `go list -deps ./secret`
  dan menolak SDK backend.

## 9. Keputusan & Trade-off

| Keputusan | Alternatif ditolak | Alasan |
|---|---|---|
| Capability interface + type assertion | Satu interface besar (god interface) | Adaptor read-only tetap 2 method; tambah kemampuan = tambah interface, core tidak berubah |
| Core stdlib murni, SDK di adaptor | Satu package semua SDK | Dependency backend tidak bocor ke pemakai yang tidak butuh; requirement #4 |
| `internal/locked` implementasi sendiri (stdlib `syscall`) | Langsung `awnumar/memguard` | Kontrol penuh + zero dependency di v1; pembungkus menjadikannya swappable; memguard bukan framework sehingga adopsi nanti tidak melanggar requirement #4 |
| `OpAdaptor` scope + wipe (plaintext tidak pernah ke BE) | `Hub.Get` / `*Secret.Reveal` publik ke BE | API hub tidak pernah menyerahkan plaintext ke pemanggil; satu-satunya eksposur = kode op di dalam enclave scope via `Buffer.Reveal` (scoped), wiped otomatis (juga saat panic) |
| Config JSON stdlib | YAML/TOML + library parser | Nol dependency di CLI; YAML bisa jadi opsi v2 |
| Fail-closed pada `mlock` gagal | Fallback ke memori biasa + warning | Requirement #8 eksplisit; fallback diam-diam = pelanggaran kontrak keamanan |
| Nilai ke child process via stdin | env var / argv | `/proc/<pid>/environ` dan `/proc/<pid>/cmdline` terbaca proses lain di mesin yang sama |
| Envelope default-on di Hub (adaptor = kurir ciphertext) | Enkripsi di adaptor / plaintext | Satu titik kebenaran keamanan; adaptor tetap minimal ("cukup dapat data jadi"); harga: key bootstrap + break-glass via policy `plaintext` |
| Cache ciphertext di heap (bukan plaintext) | Cache plaintext / tanpa cache | Vault call mahal (latency, rate limit, biaya); ciphertext aman walau heap kena swap; plaintext tetap on-demand via enclave |
| Repo tanpa adaptor produksi (kontrak + fake + conformance kit saja) | Bundled adaptors (GSM/Vault/argon) | Nol SDK di seluruh modul & binary; hub kecil sesuai scope ("kita definisikan kontrak, mereka yang buat"); harga: BE merakit binary dengan adaptor pilihan mereka |

## 10. Milestone → `roadmap/README.md`

Rencana ini dieksekusi per milestone M1–M6; lihat `roadmap/README.md` untuk
exit criteria tiap milestone.
