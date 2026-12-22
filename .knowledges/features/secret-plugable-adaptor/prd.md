# PRD — Secret Plugable Adaptor

Status: v1 historis (sebagian digantikan M7 pada 2026-12-22 — lihat `DEC-20261222-163331`, `DEC-20261222-163332`, `README.md`, dan `roadmap/README.md`) · Tanggal: 2026-12-16 · Bahasa: ID

## 1. Ringkasan

`secret-plugable-adaptor` adalah **module Go** (library) — CLI hanya opsional —
yang menjadi **lapisan tunggal** antara aplikasi dan secret manager pihak
ketiga (Google Secret Manager, HashiCorp Vault, atau custom vault-manager)
melalui kontrak adaptor yang sangat kecil
("how to get" dan, opsional, "how to notice rotate").

Empat janji utama:

1. **Pluggable & bebas framework** — tambah adaptor = buat satu package baru,
   core tidak pernah diubah. Core 100% stdlib Go.
2. **Isolasi RAM & BE zero-plaintext** — secret hanya hidup di memori
   terkunci (locked RAM): tidak swap, tidak core-dump, tidak pernah jadi
   `string`; BE tidak pernah menerima plaintext/kunci — konsumsi hanya lewat
   `Execute` (OpAdaptor) yang menangani pertukaran data/kripto.
3. **Cache isolat, ciphertext-only** — panggilan ke vault pihak ketiga
   dikurangi cache ciphertext di heap (TTL+LRU); plaintext tidak pernah
   di-cache.
4. **Relay zero-plaintext** — sync/migrasi/backup antar adaptor berjalan
   tanpa membuka enclave sama sekali.

## 2. Masalah

- Ganti / tambah backend secret = rewrite kode aplikasi; tidak ada kontrak baku.
- Rotasi secret dilakukan manual atau tiap tim bikin cron sendiri.
- Notifikasi rotasi native dari manager (mis. GSM Pub/Sub notify) tidak
  dimanfaatkan, akibatnya aplikasi memakai secret basi sampai restart.
- Secret bocor lewat jalur samping: swap, core dump, log, `String()`, env var.
- Setiap library backend (SDK GSM, SDK Vault) "bocor" ke seluruh kode karena
  tidak ada pemisahan.

## 3. Goals & Non-Goals

### 3.1 Goals (pemetaan requirement → desain)

| # | Requirement | Jawaban desain |
|---|---|---|
| 1 | Bisa plug banyak adaptor | Registry tunggal di `Hub` (general adaptor); capability detection via type assertion (bukan interface "god"); implementasi dibuat pihak ketiga |
| 2 | Set default adaptor | `hub.SetDefault("gsm")` + field `default` di config; `Ref.Adaptor == ""` berarti pakai default |
| 3 | Trigger rotate manual (modul atau cron) | Jalur utama: API modul `hub.Rotate(ctx, ref, gen, targets...)`; CLI `secret-adaptor rotate` **opsional** = wrapper tipis untuk cron/systemd eksternal; capability `Writer`/`Rotator`; `targets` kosong memakai `ref.Adaptor`/default, daftar eksplisit untuk fan-out ke adaptor replica |
| 4 | Tidak bergantung framework | Core hanya stdlib; SDK backend hanya di package adaptor masing-masing; CLI pakai `flag`; webhook listener pakai `net/http` (stdlib, bukan framework) |
| 5 | Mudah digunakan | 3 langkah di library (`New → Register → RegisterOp → Execute`); satu config JSON; contoh siap jalan |
| 6 | Adaptor apa pun (GSM/Vault/custom) dibuat oleh pemiliknya | Kita hanya menyediakan kontrak general adaptor + conformance test kit + panduan implementasi; implementasi (SDK backend apa pun) dibuat pihak ketiga di module mereka — repo tidak menyertakan adaptor produksi |
| 7 | Adaptor menerima notifikasi rotate dari manager | Capability `Watcher` menerjemahkan notify native (GSM Pub/Sub pull [direkomendasikan] atau push webhook) → event hub; fallback polling via `Versioner`; jika manager rotate mandiri (self-rotating) → `Watcher` tidak wajib |
| 8 | Secret terisolasi di RAM | Locked buffer (mmap + mlock + guard page + canary), anti core-dump, wipe eksplisit + finalizer, enclave enc/dec terisolasi |
| 9 | Caching sementara (isolate) untuk mengurangi pemanggilan vault | Cache ciphertext di heap (aman karena ter-envelop), TTL+LRU bounded; plaintext tidak pernah di-cache; invalidasi event-driven (notify) / eksplisit (`Refresh`/`Rotate`) |

### 3.2 Non-Goals

- Bukan pengganti KMS/HSM dan tidak menyimpan secret sendiri (tanpa backend).
- Bukan policy engine IAM / authorization granular.
- Tidak ada UI/console web.
- Tidak mendukung sharing secret antar-proses (shared memory) di v1.
- Tidak menjamin proteksi absolut terhadap semua salinan GC Go (lihat §8.4 —
  kami jujur soal batas ini).

## 4. Pengguna & Skenario

| Persona | Skenario |
|---|---|
| Developer aplikasi Go | Import library, register adaptor + op, set default, `Execute` operasi (terima hasil jadi), subscribe event rotate (metadata) |
| DevOps/SRE | Cron/systemd timer → `secret-adaptor rotate` (CLI opsional) ATAU aplikasi memicu via `hub.Rotate()`; fan-out ke GSM + Vault + replica |
| Pembuat adaptor internal | Buat package `adaptor/<nama>` dengan ≤2 method untuk read-only backend, tanpa menyentuh core sama sekali |
| Platform tim | Jalankan `secret-adaptor watch --exec /reload.sh` sebagai daemon long-running (alternatif cron) |

## 5. Arsitektur Konsep

```
┌──────────────────────────────────────────────────────────────────┐
│                             CORE                                 │
│  ┌─────────────┐  ┌──────────────────┐  ┌─────────────────────┐  │
│  │  Hub        │  │  Registry        │  │  internal/locked    │  │
│  │  - default  │  │  capability det. │  │  locked buffer:     │  │
│  │  - Execute  │  └──────────────────┘  │  mlock+guard+canary │  │
│  │  - Refresh  │  ┌──────────────────┐  │  wipe + finalizer   │  │
│  │  - Rotate   │  │  Cache ciphertext│──│  Enclave enc/dec    │  │
│  │  - Subscribe│  │  heap: TTL + LRU │  │  (plaintext HANYA   │  │
│  │             │  │  invalidate:     │  │   hidup di dalam    │  │
│  └──────┬──────┘  │  notify/refresh  │  │   core)             │  │
│         │         └──────────────────┘  └─────────────────────┘  │
│         │         ┌──────────────────┐                          │
│         │         │  Envelope codec  │  (plaintext tidak pernah │
│         │         │  seal/open + AAD │  di-cache)               │
│         │         │  + KeyProvider   │                          │
│         │         └──────────────────┘                          │
│         │ kontrak adaptor: payload yang lewat = OPAQUE           │
└─────────┼────────────────────────────────────────────────────────┘
          │
   ┌──────┼──────────────────────────┬────────────────────────┐
   │      ▼                          ▼                        │
   │  vault adaptor (dibuat      module adaptor (OpAdaptor,   │
   │  pihak ketiga): Get +       dibuat pihak ketiga/BE):     │
   │  notify/poll/push           Run + Execute — pertukaran   │
   │                             data/kripto (Encrypt/Decrypt/ │
   │                             Sign/HMAC/Verify, dll.)       │
   └──────────────────────────────────────────────────────────┘
```

**Dua mode rotasi** (vault pihak ketiga adalah sumber kebenaran; sebagian
rotate sendiri, sebagian butuh trigger manual):

- **Mode A — vault-managed (default):** vault rotate mandiri → notice via 4
  pintu event (pull subscription Pub/Sub [direkomendasikan], push endpoint,
  injeksi eksternal `RotationWatcher.Notify` dari BE, atau polling
  `Versioner`) →
  hub re-fetch ciphertext (cache diperbarui) → subscriber menerima Event
  (metadata); konsumen ambil hasil via `Execute`. Aplikasi tidak melakukan
  apa-apa selain `Execute` + `Subscribe`.
- **Mode B — trigger manual:** sebagian vault tidak self-rotate (atau policy
  menuntut rotasi dari aplikasi). Dua pemicu, jalur core identik
  (`gen → seal → Put` → cache diperbarui → subscriber):
  1. **API modul** `hub.Rotate(ctx, ref, gen, targets...)` — jalur utama;
     aplikasi yang meng-import module memicu sendiri (cron in-process, admin
     hook). `targets` kosong memakai `ref.Adaptor`/default; sebut beberapa
     nama untuk fan-out eksplisit.
  2. **CLI `secret-adaptor rotate` (opsional)** — pembungkus tipis di atas
     fungsi modul yang sama, hanya untuk cron/systemd eksternal yang tidak
     bisa import Go module. Tidak ada logika kedua di CLI.

**Jalur ketiga — relay passthrough (zero-plaintext):** hub bisa memindahkan
ciphertext antar adaptor tanpa dekripsi sama sekali (`hub.Relay(ctx, from,
to)`): sync antar-vault, migrasi, backup. Karena envelope opaque dan AAD
di-bind ke key (bukan adaptor), blob yang sama sah disimpan di backend mana
pun. Di jalur ini lubang plaintext tidak pernah dibuka — hub murni router
terenkripsi (DEC-20261216-132500).

**Scope & tanggung jawab** — hub adalah penjaga secret + sandbox eksekusi
generik: enkripsi/envelope, isolasi, rotasi, dan menjalankan `OpAdaptor` di
dalam enclave. BE **tidak pernah menerima plaintext atau kunci** — konsumsi
hanya lewat `Execute` (module adaptor/OpAdaptor) yang menangani pertukaran
data termasuk `Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify` — dan mengembalikan
hasil jadi. Tidak ada operasi kripto generik bawaan hub. Hub tidak mengenal
arti operasi bisnis (buffer masuk/keluar opaque) dan tidak ada mekanisme
(hook/telemetry) bagi kami untuk mengetahui apa yang dilakukan op di dalam
scope; event hanya metadata ref+versi. Plaintext hanya ter-expose ke kode op
adaptor di dalam scope — satu-satunya pihak eksternal yang berhak, karena
merekalah yang menghitung hasil untuk BE (trust boundary dijelaskan di §8).

## 6. Kontrak Adaptor (ringkas)

```go
// WAJIB — cukup ini untuk adaptor read-only.
type Adaptor interface {
    Name() string
    Get(ctx context.Context, ref Ref) ([]byte, error) // "how to get": kembalikan ciphertext envelope
}

// OPSIONAL — "how to notice rotate" via notify native (GSM Pub/Sub, webhook).
type Watcher interface {
    Watch(ctx context.Context, ref Ref) (<-chan Event, stop func() error, error)
}

// OPSIONAL — metadata versi untuk fallback polling (tanpa notify native).
type Versioner interface {
    Version(ctx context.Context, ref Ref) (string, error)
}

// OPSIONAL — dibutuhkan jika ingin dipakai sebagai target cron `rotate`.
type Writer interface {
    Put(ctx context.Context, ref Ref, value *Buffer) error
}

// OPSIONAL — trigger rotasi vault-managed (backend membuat versi sendiri).
type Rotator interface {
    Rotate(ctx context.Context, ref Ref) (newVersion string, err error)
}

// OPSIONAL — retensi versi: policy dideklarasikan module adaptor, dieksekusi Hub.
type Pruner interface {
    RetentionPolicy() RetentionPolicy
    ListVersions(ctx context.Context, ref Ref) ([]VersionInfo, error)
    DeleteVersion(ctx context.Context, ref Ref, version string) error
}

// PERAN MODULE ADAPTOR — satu-satunya pihak eksternal yang melihat
// plaintext, di dalam scope eksekusi hub. BE hanya menerima hasil jadi.
type OpAdaptor interface {
    Name() string
    // plain: plaintext di locked buffer (baca via plain.Reveal, scoped).
    // in: input non-secret dari BE; return: hasil jadi (bukan plaintext mentah).
    Run(ctx context.Context, plain *Buffer, in []byte) ([]byte, error)
}

// OPSIONAL (module adaptor) — deklarasi kebutuhan secret yang dikonsumsi op:
// bit/format. Dibaca sekali saat RegisterOp (malformed fail-closed
// ErrInvalidSecretSpec). Generasi, seal, dan fan-out tetap monopoli hub:
// hub.RotateFor / RotateForOps (multi-op: max bits, format konflik =
// ErrSecretSpecConflict). Prioritas: Generator eksplisit > spec modul >
// config rotate CLI > DefaultGenerator.
type SecretSpecProvider interface {
    SecretSpec() SecretSpec // EntropyBits (kelipatan 8), Format raw|hex|base64url
}
```

**Pertukaran data & kripto** — semua operand BE (termasuk `Encrypt`/
`Decrypt`/`Sign`/`HMAC`/`Verify`) ditangani module adaptor (`OpAdaptor`)
lewat `hub.Execute`; kunci tidak pernah keluar dari enclave. Hub tidak
menyediakan operasi kripto generik bawaan.

Capability dideteksi dengan type assertion saat `Register`. Tidak ada adaptor
yang dipaksa mengimplementasikan semuanya. Jika manager melakukan rotate mandiri
(self-rotating) dan tidak ada notifikasi, `Watcher`/`Versioner` boleh tidak
ada — adaptor tetap valid.

**General adaptor — kita mendefinisikan kontraknya, kita TIDAK membuat
implementasinya.** Satu registry tunggal; peran adaptor ditentukan capability
yang diimplementasikan, bukan tipe yang kita buat:

| Peran | Capability penentu | Contoh implementasi (dibuat pihak ketiga) |
|---|---|---|
| Backend secret (vault) | wajib `Name` + `Get`; opsional `Watcher`, `Versioner`, `Writer`, `Rotator`, `Pruner` | GSM, HashiCorp Vault, custom vault-manager |
| Module adaptor (operasi & pertukaran data) | wajib `Name` + `Run`; opsional `SecretSpecProvider` (deklarasi bit/format secret) | op milik BE (contoh: `examples/basic`, Encrypt/Decrypt/Sign/HMAC/Verify) |

Repo ini hanya menyertakan: fake adaptor untuk test, conformance test kit,
dan panduan implementasi. Sisi *inward* (BE → hub) **bukan adaptor**: BE
mengimport module dan memakai API langsung (`Execute`, `Refresh`, `Rotate`,
`Prune`, `Envelope`, `Subscribe`, `Claim`) — mereka konsumen, bukan plug-in.
`CryptoAdaptor` dan operasi kripto generik bawaan hub sudah dihapus
(2026-12-22).

**Semantik payload:** yang lewat di `Get`/`Put` adalah payload opaque
(ciphertext envelope) — bukan plaintext. Hub-lah yang men-Seal sebelum `Put`
dan men-Open sesudah `Get`; backend tidak pernah tahu prosesnya, cukup
"menyimpan/mengambil data jadi". Escape hatch: policy `plaintext` per-ref
yang harus eksplisit di config (lihat §7).

## 7. Model Keamanan (Isolasi RAM)

1. **Locked buffer** — setiap nilai secret dialokasikan lewat `mmap`
   `MAP_PRIVATE|MAP_ANONYMOUS` lalu `mlock`. **Fail-closed**: jika `mlock`
   gagal (ulimit/privilege), operasi error — tidak ada fallback ke memori
   biasa yang diam-diam.
2. **Guard pages** — halaman `PROT_NONE` sebelum/sesudah data; akses
   out-of-bounds langsung SIGSEGV, bukan korupsi diam-diam.
3. **Canary** — nilai penjaga di tepi region; diverifikasi saat `Destroy`.
4. **Anti-dump** — `madvise(MADV_DONTDUMP)` pada region dan
   `RLIMIT_CORE=0` saat CLI start.
5. **Wipe** — `Destroy()` mengosongkan halaman (pola anti-optimisasi
   compiler) lalu `munmap`; `runtime.SetFinalizer` sebagai jaring pengaman,
   bukan pengganti wipe eksplisit.
6. **BE tidak pernah menerima plaintext atau kunci** — tidak ada `Hub.Get`
   atau akses plaintext publik; `*Secret` tidak diekspor dan `Buffer.Reveal`
   hanya scoped untuk kode `OpAdaptor`/`Writer`. Konsumsi BE di luar
   break-glass eksplisit hanya satu jalur: `hub.Execute` (module adaptor
   `OpAdaptor` di dalam enclave scope) — termasuk pertukaran data seperti
   `Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify` — buffer locked, tanpa salinan
   heap, wipe otomatis setelah selesai (juga saat panic). Hasil jadi yang
   kembali ke BE.
7. **Envelope di tangan Hub, bukan adaptor** — enc/dec adalah monopoli core.
   Sebelum `Put`, Hub men-Seal nilai di enclave; adaptor/SDK backend hanya
   memindahkan ciphertext. Sesudah `Get`, Hub men-Open di enclave dan
   plaintext hanya materialized di locked buffer. Backend tidak pernah tahu
   prosesnya — cukup "dapat data jadi".
8. **Format envelope + AAD** — `spa1|1|keyid|dekwrap|nonce|ciphertext|tag`
   (pemisah `|`; magic/versi literal, `keyid` teks biasa, field biner
   base64url; versi format), AAD di-bind ke `key` (bukan adaptor) sehingga
   transplant
   lintas key ditolak; lintas backend untuk key yang sama sah — itu dasar
   relay passthrough zero-plaintext. `keyid` mengaktifkan rotasi kunci
   envelope (`rewrap`) tanpa menyentuh backend. Sumber kunci sepenuhnya
   milik integrator via `KeyProvider` (keyfile/KMS milik mereka) — hub
   **tidak pernah membaca env**; env adalah domain BE yang mengintegrasikan.
   Rincian crypto & kapasitas (ukuran payload, RSA vs AES, transition
   period, queue, spot, budget RAM 75%): `crypto-and-capacity.md`.
9. **Escape hatch eksplisit** — policy `plaintext` per-ref untuk break-glass
   atau interoperabilitas (konsumer lain membaca backend langsung) harus
   dispesifikkan di config; default-nya semua ref ter-envelop.
10. **Cache isolat, ciphertext-only** — cache untuk mengurangi pemanggilan
    vault menyimpan ciphertext di heap (aman karena ter-envelop) + TTL + LRU;
    plaintext tidak pernah di-cache; invalidasi event-driven (notify) atau
    eksplisit (`Refresh`/`Rotate`).
11. **CLI hygiene** — nilai secret tidak pernah lewat env var atau argv
    (keduanya terbaca via `/proc`); didistribusikan lewat stdin pipe ke child
    process.

## 8. Risiko & Kejujuran Engineering

| Risiko | Mitigasi |
|---|---|
| `mlock` dibatasi `ulimit -l` / butuh `CAP_IPC_LOCK` di container | Fail-closed + pesan error actionable + dokumen setup; CLI punya `doctor` check |
| Runtime Go dapat menyalin plaintext tanpa kontrol kita — bukan GC memindah objek (GC Go non-moving), melainkan pertumbuhan stack (runtime menyalin stack lama tanpa wipe), spill register saat preemption, dan operasi pemakai (`string(plain)`, `append`, marshal) yang membuat salinan di heap; heap swappable dan memory freed tidak di-scrub | Plaintext hanya hidup di region `mmap+mlock` di luar heap (GC tidak menyentuhnya); eksekusi `OpAdaptor` di enclave scope membatasi jendela & mencegah salinan struktural; tanpa `String()`/`Bytes()`/marshal; finalizer wipe sebagai jaring pengaman; didokumentasikan sebagai batas sistem, bukan jaminan absolut |
| Plaintext ter-expose ke kode `OpAdaptor` di dalam scope eksekusi — bila BE menulis op sendiri, kode op mereka melihat plaintext secara scopped (kebutuhan fungsional); op yang mengembalikan plaintext mentah = pelanggaran kontrak | Scope + wipe otomatis (juga saat panic); tanpa salinan heap (`AllocsPerRun` = 0 di jalur internal); op pihak ketiga membuat BE buta total; kontrak "hasil jadi saja" diverifikasi review/conformance |
| Salinan di luar proses Go: syscall (`conn.Write`, file I/O) menyalin plaintext ke buffer kernel; stack growth & register spill runtime menghasilkan salinan sesaat di dalam proses | Jendela diperkecil: plaintext eksis hanya selama `OpAdaptor.Run` di dalam scope; tidak ada persistensi; threat model v1 tidak mencakup debugger/ptrace (same-UID) — didokumentasikan eksplisit |
| Notify native (GSM Pub/Sub) butuh infra subscriber | Dukung dua mode: push endpoint (net/http) dan polling fallback; adaptor custom cukup webhook |
| Memori terkunci membatasi jumlah/ukuran secret | Kapasitas dikonfigurasi; cache ciphertext + plaintext hanya saat dipakai |
| Pub/Sub double-fire / event basi | Dedupe berbasis versi di hub; event bawa `Old/NewVersion` |
| Key bootstrap: kunci envelope butuh tempat aman (chicken-and-egg) | Sumber kunci = tanggung jawab integrator via `KeyProvider` (keyfile/KMS milik mereka); hub hanya menyediakan provider referensi keyfile 0600 dan **tidak membaca env**; kunci hanya hidup di locked buffer |
| Break-glass: nilai di backend jadi ciphertext, tidak terbaca dari console manager | Policy `plaintext` per-ref yang eksplisit; prosedur break-glass didokumentasikan |

## 9. Acceptance Criteria

1. Register 3 adaptor + `SetDefault` → operasi dengan `Ref.Adaptor == ""`
   memakai default; nama duplikat ditolak.
2. `secret-adaptor rotate --ref db/password` dijalankan cron: exit 0, versi
   baru terlihat di backend, fan-out terjadi ke target `Writer` yang
   ditunjuk/daftar eksplisit (terbukti dengan fake adaptor di test).
3. Perubahan versi di backend memicu subscriber terpanggil dengan Event
   (metadata ref+versi, tanpa nilai); cache ciphertext diperbarui tanpa
   membuka plaintext; buffer plaintext di `Execute` di-wipe (termasuk saat
   panic).
4. `go list -deps` pada core menunjukkan **nol** SDK backend; menambah adaptor
   baru tidak mengubah satu baris pun di core.
5. Adaptor read-only baru = implement `Name` + `Get` saja, dan compiles tanpa
   capability lain.
6. Test keamanan: `mlock` gagal → error (bukan fallback); setelah `Destroy`,
   region bukan lagi milik proses dan isinya tak terbaca; tidak ada path publik
   yang mengembalikan `string`.
7. `go test -race` bersih pada jalur subscriber/watcher.
8. Adaptor tidak pernah menerima plaintext dari Hub: `Put` dipanggil dengan
   ciphertext, dan ciphertext dari `Get` hanya di-Open di dalam core
   (dibuktikan dengan fake adaptor yang merekam payload).
9. Blob yang dipindah ke Ref/backend lain ditolak (verifikasi AAD gagal).
10. `rewrap` mengganti kunci envelope tanpa mengubah nilai di backend.
11. Cache: hit tidak memanggil vault (fake adaptor menghitung call); entry
    hanya ciphertext + metadata (tanpa plaintext); TTL/notify/`Refresh`/
    `Rotate` menginvalidasi dengan benar.
12. Mode B: `hub.Rotate()` dan CLI `rotate` menjalankan jalur core yang
    identik (CLI tidak punya logika rotasi sendiri).
13. Repo tidak memuat adaptor produksi apa pun — hanya fake adaptor +
    conformance kit; seluruh module bebas SDK pihak ketiga.
14. Tidak ada path publik ke plaintext/kunci: `Execute` (module adaptor)
    mengembalikan hanya hasil; plaintext hanya tersedia di dalam
    `OpAdaptor.Run` (fake op membuktikan); `Subscribe` hanya metadata.
15. Relay antar adaptor berjalan tanpa membuka enclave (zero-plaintext);
    transplant ciphertext lintas key ditolak (AAD key-bound).
16. Retensi versi: `Pruner`/`RetentionPolicy` opt-in; Hub tidak pernah
    menghapus versi latest karena umur, tidak menghapus versi ber-`CreatedAt`
    zero karena umur, fail-closed `ErrInvalidVersionOrder` bila urutan
    timestamp melanggar kontrak, tanpa policy aktif/Pruner tidak ada
    penghapusan, dan CLI `prune` hanya mengeluarkan metadata versi.
17. Deklarasi secret module adaptor: `SecretSpecProvider` dibaca sekali saat
    `RegisterOp` (malformed fail-closed `ErrInvalidSecretSpec`);
    `hub.RotateFor` memakai spec modul, `hub.RotateForOps` mengambil
    `max(EntropyBits)` dan fail-closed `ErrSecretSpecConflict` bila format
    berbeda; spec/hasil encoded yang oversize ditolak sebelum push (hex 2×,
    base64url ~1.33×); CLI `rotate --op` whitespace-only ditolak usage error
    dan memberi warning bila mengabaikan `rotate.length`/`format` eksplisit.

## 10. Target Non-Fungsional (v1)

Target pengukuran — divalidasi benchmark di M5, **bukan jaminan**:

| Aspek | Target v1 | Cara ukur |
|---|---|---|
| Latency `Execute` (cache hit, op trivial) | overhead hub p50 < 1 ms, p99 < 10 ms | benchmark + expvar |
| Latency `Execute` (cache miss) | p99 ≤ vault RTT + 50 ms | fake-RTT benchmark |
| Throughput | ≥ 5.000 op/s per instance (op trivial, 4 worker) | load test |
| Memori | locked ≤ ceiling 75% MemAvailable; ciphertext cache ≤ `max_entries` × ukuran rata-rata | runtime stats + test |
| Startup | hub siap < 300 ms (tanpa network call) | benchmark |
| Ukuran binary CLI | < 15 MB static | build check |

Catatan: target timing (latency, throughput, startup) diukur pada build
non-race (`go test ./...`). Pada `go test -race ./...`, test timing NFR
di-skip karena instrumentasi race mengubah overhead; test korektness tetap
berjalan penuh.

## 11. Pertanyaan Terbuka (semua sudah dijawab)

- Format config: JSON (stdlib) disepakati v1 — apakah perlu dukungan YAML nanti?
- Apakah `rotate` perlu konsep "grace period" (versi lama masih valid N menit
  agar rollout dua arah aman)?
- Apakah CLI perlu mode `serve` (daemon watcher + endpoint webhook) sebagai
  satu proses tunggal di v1, atau dipisah?
- Break-glass: ref mana saja yang boleh ber-policy `plaintext`, dan siapa
  yang menyetujui perubahannya?
- Default perilaku BE saat kapasitas penuh: `Claim` (menunggu, bounded)
  atau `TryClaim` (fail-fast)? — lihat `crypto-and-capacity.md` §10.
- Default TTL cache per jenis vault: self-rotate + notify (cache sampai
  event datang) vs manual-trigger (TTL pendek) — berapa nilai defaultnya?

> **Status: resolved** (2026-12-21) — keenam pertanyaan di atas telah
> dijawab dan dicatat di `decisions/2026-12.md`:
> lima pertanyaan pertama → `DEC-20261217-090547`; default TTL cache →
> `DEC-20261221-090857` (default global 5 menit, tanpa tabel TTL otomatis
> per jenis vault; notify = invalidasi event-driven, manual-trigger = TTL
> pendek eksplisit dari integrator).
