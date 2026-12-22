# Rencana Tindak Lanjut v1 (Pra-Release)

> **Catatan 2026-12-22:** Dokumen ini adalah snapshot historis v1 (2026-12-21)
> sebelum perubahan M7 (`DEC-20261222-163331`, `DEC-20261222-163332`) yang
> menghapus CLI bawaan (`cli/prune.go`), `Pruner`, `RetentionPolicy`, dan
> `ErrRetentionPolicyNotConfigured`.

Tanggal: 2026-12-21 · Status: **selesai** (lihat Status Eksekusi) · Basis: audit commit `18f08ea`
(fitur retensi versi) + verifikasi test/race/vet pada 2026-12-21.

## Ringkasan Kondisi

- `go vet ./...`, `go test ./...`, `go test -race ./secret ./cli ./adaptortest`
  hijau; tidak ada perubahan lokal; repo sinkron `origin/main`.
- M1–M6 selesai; security review v1 menyatakan 15/15 acceptance criteria PRD
  §9 lulus, lalu review retensi 2026-12-21 menambahkan AC #16 (total 16/16);
  benchmark NFR §10 PASS.
- Audit menemukan **satu bug keamanan data (P0)** pada fitur retensi versi
  terbaru (`18f08ea`), plus tiga celah kelengkapan (CLI, knowledge base,
  PRD §11).

## Status Eksekusi (2026-12-21)

- ✅ **P0-1** — `secret/hub_prune.go` tidak lagi memasukkan versi latest ke
  daftar stale karena umur; test regresi
  `TestPruneNeverRetiresLatestVersionForAge`; kontrak
  `Pruner`/`RetentionPolicy` + `docs/custom-adaptor.md` diperbarui;
  DEC-20261221-090852.
- ✅ **P1-1** — `cli/prune.go` + registrasi subcommand `prune` + test
  (`TestCLIPruneAppliesRetentionAndLogsMetadataOnly`,
  `TestCLIPruneErrorsAndUsage`); README/detail-plan/docs diperbarui.
- ✅ **P1-2** — DEC-20261221-090852 (retensi/Pruner + CLI prune) tercatat;
  PRD/detail-plan/roadmap/glossary sinkron dengan fitur retensi.
- ✅ **P1-3** — DEC-20261221-090857: default TTL cache global 5 menit, tanpa
  tabel TTL otomatis per jenis vault; bullet PRD §11 dipindah ke daftar
  resolved.
- ✅ **P2-1** — Hardening urutan `ListVersions`: Hub memvalidasi `CreatedAt`
  non-decreasing (termasuk sebagian zero) dan fail-closed
  `ErrInvalidVersionOrder` tanpa menghapus apa pun; test
  `TestPruneFailsClosedOnMisorderedVersionList`; conformance diperketat;
  kontrak `secret/adaptor.go` + `docs/custom-adaptor.md` diperjelas.
- ✅ **P2-2** — status `examples/adaptor-trial` di `security-review.md`
  diselaraskan.
- ✅ **P2-3** — Security review fitur retensi/CLI `prune` ditambahkan ke
  `security-review.md` (AC PRD #16, kontrol fail-safe, F3/F4, batas residual).
- ✅ **Follow-up CI (2026-12-21)** — CI commit `f1cbd8d` gagal di
  `go test -race ./...` karena test NFR latency/throughput ikut terukur di
  bawah instrumentasi race; test timing NFR kini di-skip hanya pada build
  `-race` (`raceEnabled` build tag), tetap diuji di `go test ./...` non-race.
- ✅ **Docs audit (2026-12-21)** — README dan seluruh dokumentasi
  (`docs/custom-adaptor.md`, `.knowledges/README.md`, `map.json`, roadmap,
  PRD, detail-plan, crypto-and-capacity, glossary, panduan adaptor) ditinjau
  dan disinkronkan dengan implementasi aktual (command CLI, format `spa1|1|…`,
  API `RotationWatcher.Notify`, `Pruner`, `New(opts...)`, stdlib `syscall`,
  M1–M6, tanpa placeholder/tautan basi).

## P0 — Wajib sebelum release

### P0-1. `MaxAge` menghapus versi `latest` dari backend

- **Lokasi:** `secret/hub_prune.go` → `pruneVersions`.
- **Masalah:** versi ditandai `stale` jika `beyondCount || expired`;
  `expired` dihitung murni dari `CreatedAt` tanpa mengecualikan elemen
  terakhir (`infos[len-1]`, yaitu latest). Bila policy hanya `MaxAge` (tanpa
  `KeepVersions`) atau seluruh versi sudah lebih tua dari `MaxAge`, versi
  latest — bahkan satu-satunya versi — ikut terhapus. Backend menjadi kosong
  dan `Get` gagal (`unknown key`).
- **Bukti (2026-12-21):** reproduksi dengan test sementara — policy
  `RetentionPolicy{MaxAge: time.Hour}`, satu versi tercatat 3 jam lalu →
  `deleted=[v1]` lalu `Get` gagal `latest value ... unknown key`.
  Bertentangan dengan dokumen `docs/custom-adaptor.md` dan pesan commit
  ("menyisakan versi terbaru / latest+transisi").
- **Fix:**
  1. Selalu pertahankan `infos[len(infos)-1]` dari penghapusan karena umur
     (jangan pernah masuk `stale`); `KeepVersions` tetap menentukan jendela
     jumlah.
  2. Tambah test regresi: `MaxAge`-only dengan latest yang sudah tua → tidak
     ada versi yang terhapus / latest tetap terbaca.
  3. Tambah test regresi: `DeleteVersion` gagal pada versi stale tidak
     menghentikan percobaan versi stale lain (pertahankan perilaku ikut
     `errors.Join` yang ada).
  4. Pastikan `RetentionPolicy.active()`/validasi registrasi dan dokumentasi
     `Pruner` menjelaskan invariant "latest tidak pernah dihapus karena umur".
- **Acceptance:** `go test -race ./secret` hijau, termasuk test regresi baru;
  audit prune hanya mencatat versi yang benar-benar stale; dokumen
  `docs/custom-adaptor.md`/`secret/adaptor.go` selaras.

## P1 — Kelengkapan rilis

### P1-1. Subcommand CLI `prune`

- **Masalah:** `hub.Prune` sudah ada dan README/docs menyebut jalur
  "manual/cron", tetapi `cli/` dan `cmd/secret-adaptor` belum punya
  subcommand `prune`. Cron satu-binary yang istilahnya dipakai di dokumen
  belum bisa dirakit tanpa menulis Go sendiri.
- **Rencana:**
  1. `cli/prune.go` — `runPrune` wrapper tipis ke `hub.Prune(ctx, ref,
     targets...)`, output daftar versi terhapus tanpa nilai secret, exit code
     cron-friendly (`ExitOK/ExitError/ExitUsage`).
  2. Registrasi di `cli.Run` + flag target/ref sesuai konvensi command lain.
  3. Test: sukses prune (fake adaptor), tanpa policy → error
     `ErrRetentionPolicyNotConfigured` → `ExitError`, usage salah →
     `ExitUsage`, log value-free.
  4. Update usage/README (daftar command `rotate | refresh | get | relay |
     rewrap | watch | prune | doctor`).

### P1-2. Sinkronisasi knowledge base untuk fitur retensi

- **Masalah:** belum ada DEC untuk fitur `Pruner`/retensi di
  `.knowledges/decisions/2026-12.md`; `prd.md`, `detail-plan.md`,
  `roadmap/README.md`, dan `glossary.md` belum menyebut `Pruner`/`Prune`/
  `RetentionPolicy` (baru README root + `docs/custom-adaptor.md`).
- **Rencana:**
  1. Catat DEC baru (append-only di `decisions/2026-12.md`) untuk kontrak
     `Pruner` + `RetentionPolicy{KeepVersions, MaxAge}` + invariant latest
     (setelah P0-1).
  2. Update `roadmap/README.md` (M2/M4: retensi versi per module adaptor) dan
     `detail-plan.md` (API `Prune`, opsi `WithPruneInterval`, capability
     `Pruner`).
  3. Update `docs/glossary.md` dengan istilah `Pruner`/`RetentionPolicy`/
     `KeepVersions`/`MaxAge`.
  4. Update `map.json` bila menambah dokumen baru.

### P1-3. Putuskan pertanyaan terbuka PRD §11 yang tersisa

- **Masalah:** setelah blok "Status: resolved", masih ada bullet menggantung:
  "Default TTL cache per jenis vault: self-rotate + notify vs manual-trigger —
  berapa nilai defaultnya?" Pertanyaan ini tidak tercakup
  `DEC-20261217-090547`.
- **Rencana:** putuskan nilai default (atau nyatakan non-goal), catat DEC
  baru, lalu rapikan format PRD §11 agar tidak ada pertanyaan di bawah status
  resolved.

## P2 — Opsional / Hardening Lanjutan

- **P2-1. Pengamanan urutan `ListVersions`:** kontrak mensyaratkan
  oldest-first, tetapi kesalahan implementasi adaptor pihak ketiga bisa
  menyebabkan Hub menghapus versi terbaru. Pertimbangkan pengamanan
  defensif di Hub atau test conformance tambahan untuk urutan
  (`adaptortest.Conformance`).
- **P2-2. Selaraskan status "out-of-tree" `examples/adaptor-trial`:** rujukan
  di `security-review.md` perlu diselaraskan dengan kenyataan repo (contoh
  adaptor pihak ketiga ada di `examples/adaptor-trial`).

## Urutan Eksekusi

1. **P0-1** fix bug TTL + test regresi.
2. **P1-1** CLI `prune` + test.
3. **P1-2** DEC + update PRD/detail-plan/roadmap/glossary.
4. **P1-3** putuskan default TTL cache + rapikan PRD §11.
5. **P2** hardening urutan `ListVersions` dan penyelarasan dokumen.

## Definition of Done

- `go vet ./...`, `go test ./...`, `go test -race ./...` hijau.
- Test regresi P0-1 ada dan gagal tanpa fix, lulus dengan fix.
- `go list -deps` core tetap tanpa SDK backend (guard CI lulus).
- Knowledge base sinkron dengan implementasi; `knl-view sources sync`
  dijalankan setelah edit kode.
