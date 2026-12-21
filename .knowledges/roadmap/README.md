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
- Operasi kripto generik bawaan: `Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`
  (KMS-style — BE tukar data, kunci tidak keluar dari enclave).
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
- Capability `CryptoAdaptor` (implementasi argon2id/KMS dibuat pihak
  ketiga; derivasi di dalam Spot); core tetap AES-GCM + HKDF (stdlib)
  saja; hub tidak membaca env.

**Exit criteria**: simulasi MemAvailable rendah → job diqueue/ditolak
tanpa OOM; CI guard "core tidak memanggil os.Getenv"; derivasi Argon2
terhitung dalam budget; contoh BE fail-fast dan wait.
