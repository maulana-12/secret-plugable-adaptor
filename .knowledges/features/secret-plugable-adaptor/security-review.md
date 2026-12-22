# Security Review Internal — v1

> **Catatan 2026-12-22:** Review ini adalah snapshot v1 (2026-12-17 / 2026-12-21)
> sebelum perubahan M7 (`DEC-20261222-163331`, `DEC-20261222-163332`) yang
> menghapus CLI bawaan, `Watcher`/`Versioner`/`RotationWatcher`, `Envelope()`,
> `WithPlaintextRefs`, `SecretSpecProvider`, `RotateForOps`, dan `Pruner`.

Tanggal: 2026-12-17 (v1) · Diperbarui: 2026-12-21 (review fitur retensi +
SecretSpecProvider)
Scope: core (`secret/`, `internal/`), CLI kit (`cli/`), `cmd/secret-adaptor`,
`adaptortest/` · Referensi: PRD §8 (model keamanan), §9 (acceptance
criteria), §10 (NFR), DEC-20261216-140500 (model konsumsi; digantikan
DEC-20261222-153346 — jalur kripto generik/CryptoAdaptor dihapus),
DEC-20261217-090547 (governance break-glass), DEC-20261217-090607 (CLI get),
DEC-20261221-090852 (retensi/Pruner), DEC-20261221-090857 (default TTL cache),
DEC-20261221-110531 (SecretSpecProvider).

## Verdict

**PASS dengan catatan.** Semua 17 acceptance criteria PRD §9 terbukti oleh
test otomatis; temuan minor bersifat dokumentasi/UX/catatan desain, bukan
celahan. CI sekarang meng-enforce guard inti pada setiap push. Review fitur
retensi versi (2026-12-21) ditambahkan di §Review Retensi Versi di bawah;
review SecretSpecProvider/RotateFor (2026-12-21) di §Review SecretSpecProvider.

## Mapping acceptance criteria PRD §9 → bukti

| # | AC | Bukti | Status |
|---|---|---|---|
| 1 | Register multi-adaptor + default; duplikat ditolak | `TestRegistryDefaultResolution`, `TestRegistryRegisterDuplicate` | ✅ |
| 2 | CLI rotate cron-friendly, fan-out Writer | `TestCLIRotateFanOutAndValueFreeLogs`; exit-code `ExitOK/ExitError/ExitUsage` | ✅ |
| 3 | Subscriber Event metadata-only; cache ciphertext diperbarui tanpa plaintext; plaintext buffer di `Execute` ter-wipe (termasuk panic) | `TestNotifyDoorDedupesAndFansOut`, `TestHubOpPanicRecoveredAndWiped` | ✅ |
| 4 | `go list -deps` core = nol SDK backend | `TestCoreHasNoThirdPartyDeps` + guard CI | ✅ |
| 5 | Adaptor read-only = 2 method saja | `adaptortest.NewReadOnlyAdaptor` + `adaptortest.Conformance`; uji-coba pihak ketiga `examples/adaptor-trial` | ✅ |
| 6 | mlock gagal = fail-closed; Destroy tak terbaca; tanpa publik string | `internal/locked` buffer/wipe tests; `Buffer` tanpa String/Bytes/Marshal; `TestNoPublicPlaintextAccessors` | ✅ |
| 7 | `go test -race` bersih jalur subscriber/watcher | dijalankan 2026-12-17: semua paket ok; kini langkah CI tetap | ✅ |
| 8 | Adaptor tak pernah menerima plaintext | `adaptortest` `AllPutPayloadsAreEnvelopes` (Put = ciphertext), conformance Get-opaque | ✅ |
| 9 | Transplant ciphertext lintas key ditolak (AAD) | `TestEnvelope_KeyBoundAAD_RelayAllowed_TransplantRejected`; Relay menuntut key sama | ✅ |
| 10 | Rewrap tanpa mengubah nilai backend | `TestCLIRefreshRelayAndRewrap` (blob byte-identical), `TestEnvelope_RewrapRotation` | ✅ |
| 11 | Cache: hit tanpa panggil vault; entry ciphertext; invalidasi benar | `TestCiphertextCache_RejectsPlaintextUnlessBreakGlass`, `TestCiphertextCache_TTLExpiryAndLRUEviction`, `TestCiphertextCache_ReplaceAndInvalidationPaths` | ✅ |
| 12 | CLI rotate = jalur core identik (tanpa logika sendiri) | `runRotate` → `hub.Rotate` wrapper tipis; generator builder cukup membungkus `secret.Generator` | ✅ |
| 13 | Repo tanpa adaptor produksi | `cmd/secret-adaptor.registerAdaptors()` kosong (hanya contoh komentar); guard deps | ✅ |
| 14 | Tanpa path publik ke plaintext/kunci | `TestNoPublicPlaintextAccessors`; `Execute` (module adaptor) mengembalikan hasil jadi; Subscribe metadata-only; jalur kripto generik dihapus 2026-12-22 | ✅ |
| 15 | Relay zero-plaintext; transplant ditolak | `TestCLIRefreshRelayAndRewrap` (relay byte-identical), guard key `hub_rotate.Relay` | ✅ |
| 16 | Retensi versi fail-safe (latest dilindungi, umur tak diketahui aman, urutan salah fail-closed, CLI metadata-only) | `TestPruneNeverRetiresLatestVersionForAge`, `TestPruneFailsClosedOnMisorderedVersionList`, `TestVersionTTLNeverDeletesUnknownAge`, `TestRegisterRejectsInvalidRetentionPolicy`, `TestPruneIntervalStopsOnClose`, `TestCLIPruneAppliesRetentionAndLogsMetadataOnly`, `TestCLIPruneErrorsAndUsage` | ✅ |
| 17 | Deklarasi secret module adaptor fail-closed (spec tervalidasi saat registrasi, multi-op reconcile, oversize ditolak sebelum push, CLI `--op` tegas) | `TestRegisterOpValidatesSecretSpec`, `TestRotateForUsesModuleSecretSpec`, `TestRotateForOpsReconcilesSpecs`, `TestRotateForRejectsOversizeDeclaredSpec`, `TestRotateForRejectsOversizeEncodedFormats`, `TestRotateForOpsFanOutToTargets`, `TestCLIRotateWithModuleSecretSpec`, `TestCLIRotateOpEmptyAndConfigOverrideWarning` | ✅ |

## Temuan & penanganan

**F1 (minor, terdokumentasi) — jalur plaintext eksplisit di CLI.** Dua
jalur CLI sengaja menyentuh plaintext karena memang itulah fungsinya:

1. `watch --exec` — menulis plaintext ke stdin proses anak di dalam reveal
   scope (`watchStdinPipeOp`); tidak pernah ke argv/env/log.
2. `get --allow-plaintext` (baru, DEC-20261217-090607) — raw plaintext hanya
   untuk ref break-glass terdaftar di config `plaintext_refs`, dengan double
   confirmation; output base64/`--out` 0600 tersedia untuk transport aman.

Penanganan: default ciphertext-only; refusal error eksplisit; status
`mode=plaintext` tercatat di stderr (bukan log nilai). Dokumen `docs/custom-adaptor.md`
dan `benchmark-results.md` tidak memuat nilai.

**F2 (minor, docs) — README status stale.** Status line masih "belum ada
kode produksi" padahal v1 terimplementasi. Diperbaiki pada commit yang sama
dengan review ini (status v1 + daftar command sesuai implementasi).

**F3 (minor, by design) — prune loop best-effort.** `WithPruneInterval`
menelan error per tick dan mencoba lagi tick berikutnya; kegagalan
`DeleteVersion` per versi tetap diaudit dan `hub.Prune` manual mengembalikan
error gabungan (`errors.Join`). Tidak ada kegagalan diam-diam pada jalur
manual/cron; jalur ticker terdokumentasi best-effort.

**F4 (minor, docs) — `MaxAge` vs rollout window.** `MaxAge` lebih pendek dari
jendela rollout/transisi dapat menghapus versi pinned yang masih dipakai;
didokumentasikan di `docs/custom-adaptor.md` aturan `Pruner`.

## Review Retensi Versi & CLI prune (2026-12-21)

Scope tambahan: `secret/hub_prune.go`, `secret/hub_prune_loop.go`,
`secret/errors.go` (`ErrInvalidVersionOrder`), `cli/prune.go`, test terkait.
Referensi: DEC-20261221-090852, PRD §9 AC #16.

Permukaan ancaman baru adalah **penghapusan versi** (ireversibel), sehingga
review fokus pada fail-safe dan otorisasi:

| Kontrol | Bukti / Implementasi |
|---|---|
| Opt-in murni: tanpa `Pruner` atau policy aktif (`KeepVersions==0 && MaxAge==0`) tidak ada penghapusan; `Prune` mengembalikan `ErrRetentionPolicyNotConfigured` | `TestPruneValidatesPolicyAndCapability`, `TestRotateWithoutPolicyNeverDeletes`, `TestCLIPruneErrorsAndUsage` |
| Bound negatif ditolak saat registrasi | `TestRegisterRejectsInvalidRetentionPolicy` |
| Versi latest (elemen terakhir) tidak pernah dihapus karena umur | `TestPruneNeverRetiresLatestVersionForAge` |
| Versi dengan `CreatedAt` zero (umur tak diketahui) tidak pernah dihapus karena umur | `TestVersionTTLNeverDeletesUnknownAge` |
| Urutan `ListVersions` yang melanggar kontrak (timestamp mundur) → fail-closed `ErrInvalidVersionOrder`, nol penghapusan | `TestPruneFailsClosedOnMisorderedVersionList`; conformance memeriksa `CreatedAt` non-decreasing (termasuk sebagian zero) |
| Background loop berhenti deterministik saat `Close` (cancel + tunggu `pruneDone`), tracker ref bounded (LRU 4096) | `TestPruneIntervalStopsOnClose`, `TestPruneIntervalRetiresTrackedExpiredVersions`, `TestRefTrackerBounded` |
| Audit prune value-free (hanya Ref + id versi + outcome; tanpa ciphertext/plaintext/key) | `TestRotateEnforcesMaxVersions`, `TestRelayEnforcesRetentionOnDestination`, `TestRotateRetentionFailureIsReported` |
| CLI `prune` tipis → `hub.Prune`, output metadata versi saja; payload/envelope tidak pernah tercetak | `TestCLIPruneAppliesRetentionAndLogsMetadataOnly` |
| Tidak menyentuh enclave/plaintext: prune hanya metadata versi + delete | review kode `hub_prune.go`/`prune.go` |

**Batas residual:** bila backend melaporkan semua `CreatedAt` zero, urutan
terlama→terbaru tidak bisa diverifikasi otomatis oleh Hub — tetap bergantung
pada kepatuhan adaptor terhadap kontrak (didokumentasikan di
`secret/adaptor.go` dan `docs/custom-adaptor.md`). Dengan timestamp tersedia,
pelanggaran urutan kini fail-closed.

## Review SecretSpecProvider & RotateFor (2026-12-21)

Scope tambahan: `secret/adaptor.go` (`SecretSpec`/`SecretSpecProvider`),
`secret/registry.go` (`opSecretSpec`), `secret/hub_rotate.go`
(`RotateFor`/`RotateForOps`), `secret/errors.go`
(`ErrInvalidSecretSpec`/`ErrSecretSpecConflict`), `cli/cli.go` (flag `--op`),
`secret/hub_rotate_spec_test.go`. Referensi: DEC-20261221-110531.

Permukaan ancaman baru adalah **modul menentukan bentuk secret yang
di-generate Hub**; review memastikan deklarasi tetap metadata dan semua
validasi bentuk/ukuran terjadi di sisi Hub:

| Kontrol | Bukti / Implementasi |
|---|---|
| Spec dibaca sekali saat `RegisterOp`; malformed (`EntropyBits` ≤ 0 / bukan kelipatan 8 / format tak dikenal) fail-closed `ErrInvalidSecretSpec` sebelum op masuk registry | `TestRegisterOpValidatesSecretSpec`; `registry.registerOp` → `validateSecretSpec` |
| Generasi material tetap monopoli Hub (`crypto/rand` → locked buffer → seal → fan-out); modul hanya deklarasi metadata | review kode `generatorForSpec`; `TestRotateForUsesModuleSecretSpec` |
| Prioritas deterministik: `Generator` eksplisit > spec modul > config rotate CLI > `DefaultGenerator` | `TestRotateForFallsBackToDefault` |
| Multi-op: `max(EntropyBits)`; format berbeda fail-closed `ErrSecretSpecConflict` | `TestRotateForOpsReconcilesSpecs` |
| Op tak dikenal fail-closed `ErrOpNotFound` dibungkus nama op (pemanggil `RotateForOps` tahu entri mana yang tak dikenal) | `TestRotateForUnknownOp`; `registry.opSecretSpec` |
| Oversize ditolak sebelum push: nilai hasil generate melebihi `WithMaxPayloadSize` → `ErrPayloadTooLarge`; panjang encoded (hex 2×, base64url ~1.33×) di-pre-check sebelum generasi | `TestRotateForRejectsOversizeDeclaredSpec`, `TestRotateForRejectsOversizeEncodedFormats` |
| Fan-out `RotateForOps` ke target eksplisit terverifikasi | `TestRotateForOpsFanOutToTargets` |
| CLI `--op`: whitespace-only ditolak usage error (bukan fallback diam-diam); warning eksplisit bila mengabaikan `rotate.length`/`format` yang di-set; config tervalidasi sebelum Hub dibangun | `TestCLIRotateWithModuleSecretSpec`, `TestCLIRotateOpEmptyAndConfigOverrideWarning` |

**Batas residual:** spec bersifat deklaratif — Hub memvalidasi bentuk
(bits/format) dan batas ukuran, bukan kesesuaian kebutuhan bisnis modul;
modul yang mendeklarasikan lebih kecil dari kebutuhan aslinya adalah risiko
milik modul tersebut. Validasi tetap fail-closed dan generasi material tidak
pernah keluar dari Hub.

## Invarian inti yang terverifikasi

- **Zero-plaintext default**: backend hanya memindahkan ciphertext opaque
  (`spa1`); envelope hanya dibuka di locked RAM oleh Hub; `Envelope()` baru
  murni passthrough blob (tidak membuka, tidak cache) dengan dokumentasi
  break-glass eksplisit.
- **Fail-closed**: mlock gagal → `ErrMlockFailed` (tanpa fallback heap);
  buffer destroyed → `ErrBufferDestroyed`; capacity → `ErrCapacityExceeded`;
  hub closed → `ErrHubClosed`.
- **Env-free**: core tidak pernah memanggil `os.Getenv`/`LookupEnv`
  (`TestCoreNeverReadsEnvironment`); kunci hanya via `KeyProvider` yang
  diinjeksi integrator; keyfile wajib 0600/0400 regular file.
- **RLIMIT_CORE=0** di startup CLI sebelum material disentuh.
- **Audit value-free**: `AuditEvent` tidak membawa plaintext/ciphertext/key
  (audit.go §doc).
- **Governance break-glass** (DEC-20261217-090547): `plaintext_refs` hanya
  dari config file; perubahan wajib approval tercatat; `doctor` menandai
  ref break-glass sebagai temuan warn.

## Fuzzing parser envelope (hardening lanjutan, direkomendasikan review ini)

Target fuzz Go-native di `internal/envelope/fuzz_test.go` — parser spa1
menghadapi byte backend yang dikontrol penyerang:

| Target | Properti | Hasil (2026-12-17) |
|---|---|---|
| `FuzzParseHeader` | arbitrary input tidak pernah panic; deterministik; setiap error adalah sentinel terdokumentasi; header valid ⇒ dalam cap | 60 s, 7,09M execs — PASS |
| `FuzzOpen` | arbitrary input tidak pernah panic; sukses ⇒ AEAD terverifikasi & panjang plaintext = `CiphertextLen`; gagal ⇒ sentinel | 60 s, 7,33M execs — PASS |
| `FuzzSealOpen` | Seal→Open round-trip byte-exact; master key salah ⇒ `ErrAADVerifyFailed`; AAD salah ⇒ `ErrAADVerifyFailed` | 90 s, 681k execs — PASS |

Total 15+ juta eksekusi tanpa crash. Seed corpus dijalankan otomatis sebagai
unit test di CI (`go test ./internal/envelope`); fuzzing mendalam mingguan
via workflow `fuzz.yml` (jadwal Senin 03:00 UTC + manual dispatch).

Ulangi secara lokal:

```sh
go test -run '^$' -fuzz FuzzSealOpen -fuzztime 120s -parallel 4 ./internal/envelope
```

Catatan: kegagalan `mlock` di bawah worker paralel adalah kondisi lingkungan
(fail-closed by design) — fuzz target men-skip input tersebut, bukan
menganggapnya kegagalan kripto.

## Best-effort darwin testing mode (escape hatch eksplisit)

`secret.EnableBestEffortDarwinOnly()` (config CLI: `best_effort_darwin_only`)
memungkinkan binary berjalan di macOS untuk testing dengan menoleransi
kegagalan `mlock`, guard `mprotect`, dan `MADV_DONTDUMP` (macOS tidak punya
padanan madvise tersebut). Batasan yang tetap berlaku:

- Hanya darwin: pemanggilan di platform lain ditolak (`ErrBestEffortDarwinUnsupported`).
- Harus sebelum alokasi `Buffer` pertama (`ErrModeAfterAllocation`); mode
  proses-wide dan immutable setelah ada locked memory.
- Eksplisit via config/API — tidak pernah dibaca dari environment.
- Konsekuensi yang diterima: secret bisa masuk swap dan core dump.
- Default `MemoryHardened` tidak berubah; `doctor` melaporkan
  `mlock_probe` sebagai `warn`, bukan `ok`, saat mode ini aktif.

## Batas review

Review ini statis + berbasis test suite, bukan penetration test dan bukan
audit kripto formal. Batas sistemik runtime Go (stack growth, spill
register, salinan heap oleh pemakai) tetap seperti PRD §8: dimitigasi, bukan
jaminan absolut. Rekomendasi tindak lanjut: security review ulang saat ada
perubahan model ancaman (mis. adaptor produksi pertama masuk). Fuzzing
parser envelope — rekomendasi awal review ini — sudah diimplementasi (lihat
§Fuzzing di atas).
