# Roadmap

Milestone `secret-plugable-adaptor`. Detail teknis ada di
`features/secret-plugable-adaptor/detail-plan.md`.

## M1 — Core & Isolasi Memori

- `secret/`: `Ref`, `Event`, `Hub` (Register/RegisterOp/SetDefault/Execute/
  Subscribe), cache ciphertext (TTL+LRU — plaintext tidak pernah di-cache),
  capability detection, resolusi default adaptor, `KeyProvider`.
- `internal/locked/`: locked buffer (mmap+mlock+guard+canary+MADV_DONTDUMP),
  `Wipe` anti-optimisasi, fail-closed saat `mlock` gagal, `Enclave` enc/dec.
- `internal/envelope/`: format `spa1` + AAD `Ref.Key` (logical key
  kanonik); Hub men-Seal sebelum `Put` dan men-Open sesudah `Get` — adaptor
  hanya melihat ciphertext.
- `Execute` + `OpAdaptor`: plaintext tidak pernah keluar dari enclave;
  `Buffer.Reveal` scoped publik hanya untuk kode op/`Writer` (`*Secret`
  tetap internal, tanpa `Hub.Get` publik); BE hanya menerima hasil — tanpa
  akses plaintext publik.

**Exit criteria**: contoh `examples/basic` jalan dengan fake adaptor; test wipe
& fail-closed lulus; fake adaptor membuktikan payload yang lewat adalah
ciphertext; core bebas SDK backend (test dependency rule).

## M2 — Rotasi Push (Modul + CLI Opsional)

- Capability `Writer`/`Rotator`, `Generator` (crypto/rand).
- ~~Operasi kripto generik bawaan: `Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`~~
  **dihapus (Bagian 3, 2026-12-22)** — BE berhubungan dengan module adaptor
  (`OpAdaptor` via `hub.Execute`) untuk pertukaran data/kripto.
- API modul `hub.Rotate(ctx, ref, gen, targets...)` sebagai jalur utama
  trigger manual (`targets` kosong = `ref.Adaptor`/default; daftar eksplisit
  untuk fan-out);
  CLI opsional = kit (`cli` package + main contoh) yang dirakit BE dengan
  adaptor pilihan mereka — wrapper tipis, tanpa logika sendiri; rotate
  memperbarui cache + notify subscriber.
- Keyring kunci: `primary` + `retired[]`, rewrap 3 fase (dual-read →
  reencrypt → retire), policy `transition: immediate|duration`
  (precedence ref > adaptor > global).
- CLI `rotate` (fan-out target, exit-code cron-friendly), `refresh`,
  `get` (blob opaque; plaintext hanya break-glass + flag eksplisit),
  `relay` (zero-plaintext: pindah ciphertext antar adaptor untuk
  sync/migrasi/backup), `rewrap` (rotasi kunci envelope tanpa sentuh
  backend), `prune` (enforce retensi versi via `hub.Prune`), `doctor`;
  `watch` (daemon event rotasi); config JSON; logging tanpa nilai secret.
- Retensi versi per module adaptor: capability `Pruner` +
  `RetentionPolicy{KeepVersions, MaxAge}`; `hub.Prune`/ticker
  `WithPruneInterval(d)`; versi latest selalu dilindungi dari TTL; umur
  tidak diketahui aman dan urutan `CreatedAt` mundur fail-closed.
- Deklarasi kebutuhan secret module adaptor: capability `SecretSpecProvider`
  (`SecretSpec{EntropyBits, Format}` — dibaca sekali saat `RegisterOp`,
  malformed fail-closed `ErrInvalidSecretSpec`); API `hub.RotateFor(ctx, ref,
  op, targets...)` / `hub.RotateForOps` (multi-op: `max(EntropyBits)`, format
  konflik fail-closed `ErrSecretSpecConflict`); CLI `rotate --op` memakai
  spec modul.

**Exit criteria**: cron rotate end-to-end dengan fake adaptor; gagal
per-target → exit 1; `doctor` mendeteksi ulimit `mlock`; `prune` CLI
menghapus versi stale sesuai policy tanpa menyentuh versi latest;
`RotateFor`/`RotateForOps` mengikuti `SecretSpec` modul dengan
konflik/oversize fail-closed.

## M3 — Watch & Subscriber

- Capability `Watcher` + polling fallback (`Versioner`), dedupe versi,
  goroutine per ref, subscriber sync dengan timeout & recover.
- Invalidasi cache event-driven: notify → re-fetch → replace entry →
  fan-out subscriber.
- CLI `watch --exec <child>` (daemon long-running; mengirim plaintext via
  stdin child, bukan argv/env).

**Exit criteria**: perubahan versi backend → subscriber terpanggil dengan
Event metadata (tanpa nilai); cache ciphertext diperbarui tanpa membuka
enclave; plaintext buffer life-cycle ter-wipe; `go test -race` bersih.

## M4 — Kontrak Adaptor & Ekosistem

- Repo TIDAK menyertakan adaptor produksi (GSM/Vault/custom/argon dibuat
  pihak ketiga di module mereka).
- Yang kami kirim: fake adaptor untuk test, conformance test kit
  (`adaptortest.Conformance`), panduan implementasi per backend
  (GSM: Pub/Sub notify; Vault: polling KV; custom: webhook) + contoh
  main() perakitan CLI.

**Exit criteria**: conformance kit lulus untuk fake adaptor + minimal satu
adaptor pihak ketiga uji-coba; panduan "cara buat adaptor" (≤2 method untuk
read-only) selesai.

## M5 — Hardening & Dokumentasi

- `RLIMIT_CORE=0` di CLI, audit log, kapasitas memori terkunci dikonfigurasi,
  contoh `examples/cron-rotate` (systemd timer), security review internal,
  dokumen batas GC (kejujuran soal salinan), prosedur break-glass (policy
  `plaintext` per-ref) + setup keyfile kunci envelope.
- Benchmark target NFR (PRD §10): latency/throughput/memori/startup
  terukur dan ter-catat.

**Exit criteria**: checklist acceptance criteria PRD §9 terpenuhi semua.

## M6 — Kapasitas, Spot & Crypto Adaptor

- Budget RAM: ceiling `min(config_cap, 0.75 × MemAvailable)` (cache 5
  detik); alokasi yang melewati ceiling → queue/claim gagal, bukan OOM.
- Worker pool + queue terbatas: coalesce per ref+versi, prioritas
  interaktif vs background, background dijeda saat CPU load tinggi.
- Spot API: `Claim` (menunggu, bounded ctx) / `TryClaim` (fail-fast) /
  `Release`; release otomatis saat panic/cancel; aging anti-starvation.
- ~~Capability `CryptoAdaptor`~~ **dihapus (Bagian 3, 2026-12-22)**;
  core tetap AES-GCM + HKDF (stdlib) saja; hub tidak membaca env.

**Exit criteria**: simulasi MemAvailable rendah → job diqueue/ditolak
tanpa OOM; CI guard "core tidak memanggil os.Getenv"; contoh BE fail-fast
dan wait.

## M7 — Lifecycle TTL milik Module Adaptor (selesai 2026-12-22)

### Selesai

- **M1–M6** — baseline v1 selesai.
- **Bagian 3 (`CryptoAdaptor` / jalur kripto generik)** — sudah dihapus
  (2026-12-22).
- **M7 & Bagian 1, 2, 4, 6, 9, 10** — diimplementasikan (2026-12-22):
  - `OpAdaptor` wajib: `Name`, `Ref` (unik, tanpa merge), `SecretSpec`,
    `Lifecycle`, `Run`; `OpCall`/`WatchResult` (one-shot, isolated);
    `OpRunner` eksklusif dari `hub.RegisterOp`; `hub.Execute` & `RotateForOps`
    & `SecretSpecProvider` dihapus.
  - Vault `Adaptor` wajib: `Get`, `Put` (inisialisasi), `Rotate(ctx, ref, *Buffer)`
    (penggantian versi dengan ciphertext Hub); `Pruner` dipecah → `VersionStore`
    (`ListVersions`, `DeleteVersion`); `RotateNotify(ctx)` sebagai pemicu cron/in-process.
  - `Watcher`/`Versioner`/`RotationWatcher`, `hub.Envelope()`, `RefPolicy.Plaintext`/
    `WithPlaintextRefs`, dan CLI bawaan (`cli/`, `cmd/secret-adaptor/`,
    `examples/cron-rotate/`) dihapus.
  - `Bagian 5, 7, 8` dipertahankan.

Rancangan aturan (status: **terimplementasi 2026-12-22**, `DEC-20261222-163331`,
`DEC-20261222-163332`; bagian sub-rincian di bawah disimpan sebagai catatan
keputusan):

- **Module adaptor** (`OpAdaptor`) punya `Ref` unik sendiri, `SecretSpec`,
  dan lifecycle wajib (semua method wajib langsung di interface `OpAdaptor`,
  bukan optional capability terpisah):
  1. `Ref` — unik milik satu module adaptor; tidak ada merge antar module.
     Jika 2 module berbeda mendaftarkan `Ref` yang sama → error saat
     `RegisterOp` (fail-closed).
  2. `SecretSpec` — **wajib** dimiliki module adaptor (bukan lagi optional
     `SecretSpecProvider`); tanpa deklarasi valid → fail-closed saat
     `RegisterOp`.
  3. `MaxKeep` — batas jumlah versi tersimpan, wajib `>= 1`.
  4. `TTL` — umur maksimum secret aktif (pemicu rotasi); wajib ada di module
     adaptor, nilai `0` berarti **tidak ada batas waktu** (tanpa rotasi
     berkala/expiry).
  5. `GraceTTL` — masa tenggang versi lama sebelum boleh dihapus; **opsional**
     (`0` boleh) bila `MaxKeep == 1`, **wajib `> 0`** bila `MaxKeep > 1`;
     kosong berarti error validasi saat `RegisterOp` (fail-closed).
- Validasi lifecycle dilakukan sekali saat `RegisterOp` (pola sama dengan
  `SecretSpecProvider`).
- **Vault adaptor** menyediakan `Get`, `Put`, `Rotate` (kontrak vault;
  `Writer`/`Rotator` yang sekarang terpisah dilebur; `Rotator` yang selama
  ini dead di-wire di jalur ini). Vault tidak mendeklarasikan TTL/retensi
  dan **tidak pernah generate plaintext**. Semua generasi & sealing tetap
  tanggung jawab Hub sesuai `SecretSpec` module:
  - `Put` dipakai saat **inisialisasi / penyimpanan awal** (secret belum ada).
  - `Rotate` dipakai saat **penggantian versi** (TTL expired / rotasi manual),
    menerima ciphertext `*Buffer` hasil generate + seal Hub dan mengembalikan
    `newVersion string, err error`.
- **Hub** (`secret-plugable-adaptor`) memfasilitasi seluruh proses: validasi
  policy, evaluasi TTL versi terbaru, memicu rotasi (`Put` atau `Rotate`),
  mengevaluasi `MaxKeep`/`GraceTTL` untuk prune, dan menyediakan
  `rotateNotify()` sebagai pemicu cek expired.
- **`rotateNotify()`** — **bukan fungsi rotasi**, hanya pemicu/tick yang
  memberi instruksi ke Hub: **cek expired → jika ada expired → rotate**.
  Dipakai untuk cron, bisa di-embed di BE atau berjalan terpisah
  (CLI/systemd), tetap satu kesatuan: satu implementasi core dengan wrapper
  tipis.
- Rancangan ini **memperbaiki mismatch**: `RetentionPolicy` saat ini menempel
  di vault `Pruner`, padahal requirement menyebut module adaptor. Detail
  retensi di M2 digantikan oleh aturan M7 setelah disetujui.

### Status konfirmasi lifecycle M7 (milik module)

Terkonfirmasi milik module adaptor — sudah dicatat (`DEC-20261222-163331`) dan diimplementasikan:

- `Ref` **unik milik satu module adaptor**; **tidak ada merge** aturan antar
  module. Error (fail-closed) saat `RegisterOp` jika 2 module berbeda
  memiliki `Ref` yang sama.
- `SecretSpec` **wajib** dimiliki module adaptor (bukan optional
  `SecretSpecProvider`).
- `MaxKeep`, `TTL`, `GraceTTL` adalah deklarasi module adaptor.
- `TTL` **wajib** dimiliki module adaptor; nilai `0` berarti **tidak ada
  batas waktu** (tanpa rotasi berkala/expiry).
- `GraceTTL` **wajib `> 0`** jika `MaxKeep > 1`, **opsional** (`0` boleh) jika
  `MaxKeep == 1`.
- **Bentuk API terkonfirmasi**: `Ref`, `SecretSpec`, `LifecyclePolicy`, dan
  `Run` langsung sebagai method wajib di interface `OpAdaptor` (enforced
  compile-time, bukan optional capability terpisah).
- **Jalur komunikasi & eksekusi terkonfirmasi (M7)**:
  - **BE hanya berkomunikasi dengan Module** (request masuk lewat method
    Module, result keluar lewat `OpCall.WatchResult` — bukan BE memanggil
    `hub.Execute` langsung).
  - Setiap eksekusi diikat ke 1 instance **`OpCall`** (`abc := NewOpCall(ctx, in)`
    → `module.Execute(abc)` → `abc.WatchResult(fn)`), tanpa correlation ID
    global; satu `OpCall` hanya bisa dieksekusi sekali (fail-closed
    `ErrCallAlreadyExecuted`) dan commit result tepat sekali via `sync.Once`
    + `close(done)` (aman dipanggil sebelum/sesudah `Execute`).
  - `hub.RegisterOp(mod)` mengembalikan **`OpRunner`** eksklusif yang terikat
    permanen pada `mod.Ref()` (Module A tidak bisa mengakses `Ref` Module B).
  - Panduan lengkap ada di `docs/how-to-make-module-adapter.md` dan
    `<root>/docs/custom-adaptor.md` §2.8.

### Status konfirmasi `rotateNotify()`

Terkonfirmasi:

- `rotateNotify()` dipakai untuk **cron**.
- Bisa di-embed di BE (in-process) atau berjalan **terpisah** lewat CLI/cron
  milik BE (systemd timer), tetapi tetap **satu kesatuan**: satu implementasi
  core, wrapper cron hanya tipis.
- `rotateNotify()` **hanya memberi instruksi ke Hub**: cek expired → jika
  ada expired → rotate.
- `rotateNotify()` **bukan fungsi rotasi** dan bukan pengirim notifikasi
  ke BE/module; rotasi tetap dieksekusi jalur core Hub.

Belum diputuskan:

- Bentuk return/observability `rotateNotify()` (mis. apakah mengembalikan
  daftar ref/module yang dirotasi) — opsional.

### Konfirmasi penghapusan CLI bawaan

Terkonfirmasi: **CLI bawaan dihapus** — repo tidak mengirim CLI utuh
(`cli/` kit, `cmd/secret-adaptor`, contoh cron bawaan). Jika butuh cron/CLI,
**BE sendiri yang mengatur** CLI-nya dan memanggil `rotateNotify()`; tetap
satu kesatuan dengan core Hub (tanpa logika rotasi kedua di sisi BE/CLI).

Dampak penghapusan (selesai 2026-12-22):
- Hapus `cli/` + `cmd/secret-adaptor/` + `examples/cron-rotate/`; sesuaikan
  `secret/deps_guard_test.go`, `.github/workflows/ci.yml`, `README.md`,
  `docs/custom-adaptor.md`, `.knowledges/*` (PRD/detail-plan/security-review/
  benchmark/remediation/glossary/how-to), dan `.knowledges/.knl-data/cli/`.
- API Hub (`hub.Rotate`, `hub.RotateFor`, `hub.Prune`, `rotateNotify()`, dll.)
  tetap tersedia untuk dipanggil BE.

### Status pertanyaan M7

Semua pertanyaan wajib M7 **sudah terkonfirmasi** (tidak ada lagi blocker
desain; tinggal implementasi + DEC baru saat eksekusi).

Opsional (belum diputuskan): bentuk return/observability `rotateNotify()`.

Catatan: `SecretSpec` sudah terkonfirmasi **wajib** milik module
(menggantikan sifat opsional `SecretSpecProvider` di `DEC-20261221-110531`;
saat eksekusi wajib dicatat sebagai DEC baru yang me-supersede).

## Bagian yang ada tapi belum disebut di aturan M7

Inventaris ini memecah komponen di luar 4 aturan M7 menjadi beberapa bagian
agar bisa diputuskan/dikerjakan terpisah.

### Bagian 1 — Kontrak module & deklarasi kebutuhan (terkonfirmasi)

Status: **terkonfirmasi milik module** — jangan dihapus. Rujukan keputusan:
`DEC-20261221-110531` (SecretSpecProvider: modul mendeklarasikan bit/format
secret; Hub tetap generate), PRD §6/AC #17, detail-plan §5, glossary,
security-review §Review SecretSpecProvider & RotateFor, roadmap M2.

Yang sudah ada:
- `SecretSpecProvider` / `SecretSpec{EntropyBits, Format}` — deklarasi milik
  module adaptor, dibaca + divalidasi sekali saat `RegisterOp`
  (`ErrInvalidSecretSpec`, `ErrSecretSpecConflict`).
- `Generator`, `DefaultGenerator`, `GeneratorForSpec` (generate material tetap
  monopoli Hub: `crypto/rand` → locked RAM → seal → fan-out).
- Eksekusi **manual**: `RotateFor`/`RotateForOps` (satu-satunya caller
  produksi saat ini: `cli/cli.go:514` — akan hilang setelah CLI bawaan
  dihapus; caller menjadi API BE langsung).

Yang belum ada / sebab terasa "tidak ada eksekusi":
- `Execute` tidak menyentuh `SecretSpec` (hanya Get + buka envelope + `Run`).
- `Rotate` generik mengabaikan `SecretSpec` (pakai gen eksplisit/default).
- Tidak ada trigger otomatis/lifecycle (TTL/MaxKeep/GraceTTL) maupun mapping
  ref↔module; `RotateFor*` hanya jalan saat dipanggil manual.
- Tidak ada module nyata di repo yang implement `SecretSpecProvider` (hanya
  `specOp` di test `secret/hub_rotate_spec_test.go` dan `cliSpecOp` di
  `cli/cli_test.go`; `examples/basic` & `FakeOpAdaptor` belum).
- `RotateFor*` butuh target `Writer.Put`; tanpa itu gagal
  `ErrWriterNotSupported`.

Tindak lanjut M7: hubungkan deklarasi ini ke lifecycle module (TTL expired →
Hub generate sesuai `SecretSpec` → seal → `Put`/`Rotate` → `rotateNotify()`),
serta perbarui `docs/how-to-make-module-adapter.md` yang belum menyebut
`SecretSpec`/lifecycle. Jika suatu saat dihapus/diubah, wajib supersede
`DEC-20261221-110531` lewat DEC baru (decision history append-only).

### Bagian 2 — Kontrak vault, versi & rotasi (terkonfirmasi)

Prinsip: **kebijakan milik module, fakta storage milik vault, evaluasi/eksekusi
milik Hub.**

Pembagian terkonfirmasi:

- **Module**: `LifecyclePolicy{MaxKeep, TTL, GraceTTL}` + `SecretSpec`
  (dibaca & divalidasi saat `RegisterOp`). Tidak ada method versi di module.
- **Vault**: kontrak dasar `Get`, `Put`, `Rotate` (`Writer`/`Rotator` yang
  terpisah dilebur; `Rotator` yang dead di-wire). Primitif versi tetap di
  vault sebagai **optional capability** `VersionStore`:

  ```go
  type VersionInfo struct {
      ID        string
      CreatedAt time.Time // fakta dari vault; zero = tidak diketahui
  }
  type VersionStore interface {
      ListVersions(ctx context.Context, ref Ref) ([]VersionInfo, error) // oldest -> newest
      DeleteVersion(ctx context.Context, ref Ref, version string) error
  }
  ```

  Alasan: hanya vault yang menyimpan versi & tahu `CreatedAt`; module tidak
  boleh akses storage (model 2 jalur). `ListVersions`, `DeleteVersion`,
  `VersionInfo.CreatedAt` **tidak dipindah ke module**.
- **`Pruner` lama dipecah**:
  - `Pruner.RetentionPolicy()` **dihapus** dari vault → pindah ke module
    sebagai `LifecyclePolicy` (`MaxKeep`/`TTL`/`GraceTTL`).
  - `Pruner.ListVersions`/`DeleteVersion` → `VersionStore` (tetap vault).
  - `RetentionPolicy{KeepVersions, MaxAge}` diganti `LifecyclePolicy`.
- **Hub**: resolve policy module, evaluasi TTL dari versi terbaru +
  `CreatedAt`, prune sesuai `MaxKeep`/`GraceTTL`:
  - versi `latest` tidak pernah dihapus;
  - stale = di luar jendela `MaxKeep` **atau** umur > `GraceTTL` (semantik OR
    lama dipertahankan: `KeepVersions`→`MaxKeep`, `MaxAge`→`GraceTTL`);
  - urutan `CreatedAt` mundur fail-closed `ErrInvalidVersionOrder`;
  - `CreatedAt` zero tidak dihapus karena umur;
  - jika `TTL > 0` atau `GraceTTL > 0` tetapi vault tidak punya
    `VersionStore`/timestamp → fail-closed error/audit (tidak menebak).
- **`rotateNotify()`**: cek expired via `ListVersions` (versi terbaru +
  `CreatedAt`) → jika expired, Hub generate sesuai `SecretSpec` + seal →
  kirim ciphertext ke vault (`Put` untuk inisialisasi awal, `Rotate` untuk
  penggantian versi) → evaluasi/prune.
- **Dampak implementasi** (selesai 2026-12-22): registry menyimpan
  `opLifecycle`; `capsets` vault menyimpan `versionStore` (bukan `retention`);
  `FakeAdaptor` implement `VersionStore`, `FakeOpAdaptor`/test op implement
  `LifecyclePolicy`; test retensi disesuaikan; `DEC-20261221-090852`
  di-supersede DEC baru (rename + perbaikan kepemilikan + `Pruner` split);
  CLI sudah dihapus sehingga `prune` CLI hilang, `hub.Prune` +
  `WithPruneInterval` tetap API Hub.

### Bagian 3 — Jalur kripto generik (terkonfirmasi: DIHAPUS 2026-12-22)

Alasan: jalur ini langsung berhubungan dengan BE (API publik Hub, jalur
ke-3 di luar model 2 jalur). BE harus berhubungan dengan **module adaptor**
(`OpAdaptor` via `hub.Execute`) yang menangani pertukaran data termasuk
`Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`, dll.

Yang dihapus:
- `secret/hub_crypto.go`: `Encrypt`, `Decrypt`, `Sign`, `HMAC`, `Verify`,
  `keyForRef`, `mac`, `dataAAD`, `macSize`.
- `secret/crypto_adaptor.go`: `ClaimedKDF`, `ClaimedWrapDEK`,
  `ClaimedUnwrapDEK`, `deriveDataKey32`, `cryptoAdaptorFor`.
- `CryptoAdaptor` interface + registry capability detection + listing
  `CryptoAdaptor` di `doctor`.
- Audit action `encrypt`/`decrypt`/`sign`/`hmac`/`verify`; benchmark
  `BenchmarkGenericCryptoOps` + `TestNFRGenericCryptoOpsLatency`; test
  `crypto_adaptor_test.go`.
- Dokumen/README/PRD/detail-plan/glossary/benchmark yang menyebut jalur
  ketiga; `DEC-20261216-140500` di-supersede DEC baru.

Yang dipertahankan: `KeyProvider`/envelope `spa1` (monopoli Hub), `Execute`
+ `OpAdaptor`, vault adaptor. Pertukaran data/kripto oleh BE sekarang lewat
module adaptor.

### Bagian 4 — Notifikasi & watch (terkonfirmasi: disederhanakan)

- **Dipertahankan**: `Subscribe`/`Event` (metadata-only) dan
  `WithSubscriberTimeout` agar BE tetap dapat pemberitahuan saat rotasi
  terjadi.
- **Dihapus/dilebur ke `rotateNotify()`** (selesai 2026-12-22): `Watcher`
  (notify native), `Versioner` (metadata/polling), dan `RotationWatcher`
  (`WatchNative`, `Poll`, `Notify`, `NotifyHandler` webhook HTTP, dedupe),
  karena deteksi & pemicu rotasi dipusatkan di `rotateNotify()` +
  `LifecyclePolicy` milik module.
- CLI `watch` + `watchStdinOp` (stdin child) ikut terhapus bersama CLI
  bawaan.

### Bagian 5 — Envelope & manajemen kunci (terkonfirmasi: dipertahankan)

- **Dipertahankan seluruhnya** sebagai inti keamanan Hub (rotasi kunci
  envelope, terpisah dari rotasi nilai secret oleh `TTL`):
  - `internal/envelope` (format `spa1`, AAD `Ref.Key`), `KeyProvider`,
    `Keyring` (`primary` + `retired[]`).
  - `Rewrap`, `RewrapOptions`, `TransitionPolicy` (`immediate`/`duration`),
    `RefPolicy.Transition`.

### Bagian 6 — Pergerakan ciphertext & akses langsung (terkonfirmasi: sebagian)

- **Dipertahankan**: `Relay` (copy ciphertext vault→vault), `Refresh`, dan
  cache invalidation paths.
- **Dihapus** (selesai 2026-12-22): `Envelope()` publik agar BE tidak mengambil
  blob ciphertext mentah keluar dari Hub (migrasi/sync cukup lewat `Relay`).

### Bagian 7 — Cache & audit (terkonfirmasi: dipertahankan)

- **Dipertahankan seluruhnya**:
  - Cache ciphertext TTL+LRU (`cache.go`, `WithCache`, `cache_ttl`,
    `cache_max_entries`, `DefaultCacheTTL`).
  - Audit metadata-only (`AuditEvent`, `RecordAudit`, `AuditLogger`, audit
    actions).

### Bagian 8 — Memori, kapasitas & mode testing (terkonfirmasi: dipertahankan)

- **Dipertahankan seluruhnya**:
  - `internal/locked` (mmap+mlock+guard+canary+`MADV_DONTDUMP`, `Wipe`,
    `Enclave`), `Buffer`/`Secret`.
  - `internal/capacity`, budget RAM, `Spot` (`Claim`, `TryClaim`),
    `SubmitCoalesced`.
  - `BestEffortDarwinOnly` (tetap opt-in khusus testing di macOS; default
    Linux tetap fail-closed). Config CLI `best_effort_darwin_only` ikut
    terhapus bersama CLI bawaan.

### Bagian 9 — CLI & config surface (terkonfirmasi: CLI bawaan dihapus)

- **Terkonfirmasi dihapus**: `cli/` (kit CLI), `cmd/secret-adaptor/`,
  `examples/cron-rotate/`, config JSON/flag CLI, dan subcommand `rotate`,
  `refresh`, `get`, `relay`, `rewrap`, `doctor`, `prune`, `watch`.
- Alasan: repo tidak mengirim produk CLI utuh; BE merakit CLI/cron sendiri
  dan memanggil API Hub (`rotateNotify()`, `hub.Rotate*`, `hub.Prune`, dll.).
- **Perlu disesuaikan saat eksekusi**: `secret/deps_guard_test.go`,
  `.github/workflows/ci.yml`, `README.md`, `docs/custom-adaptor.md`,
  `.knowledges/*`, `.knl-data/cli/`.
- Catatan: `WithPruneInterval`/ticker Hub tetap ada sebagai fasilitas
  in-process; cron eksternal memanggil `hub.Prune`/`rotateNotify()`.

### Bagian 10 — Break-glass & opsi tambahan (terkonfirmasi: sebagian)

- **Dipertahankan**: `WithMaxPayloadSize` (payload limit) dan
  `WithSubscriberTimeout`.
- **Dihapus** (selesai 2026-12-22): `RefPolicy.Plaintext` dan
  `WithPlaintextRefs` (bertentangan dengan invarian *zero-plaintext* di vault
  dan tanggung jawab penuh Hub untuk seal `spa1`). CLI `get --allow-plaintext`
  ikut terhapus bersama CLI bawaan.

### Bagian 11 — Tooling, contoh & dokumentasi

- `adaptortest` (fake adaptor + `Conformance` test kit).
- `examples/basic`; `examples/cron-rotate` ikut dihapus bersama CLI bawaan
  (contoh cron diserahkan ke BE).
- Dokumen: `README.md`, PRD, `detail-plan.md`, `security-review.md`,
  `glossary.md`, `project-profile.md`, `decisions/2026-12.md`.
- Semua dokumen yang mengklaim fitur di Bagian 1–10 perlu disinkronkan
  setelah keputusan diambil.
