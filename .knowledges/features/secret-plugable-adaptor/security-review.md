# Security Review Internal — v1

Tanggal: 2026-12-17 · Scope: core (`secret/`, `internal/`), CLI kit (`cli/`),
`cmd/secret-adaptor`, `adaptortest/` · Referensi: PRD §8 (model keamanan),
§9 (acceptance criteria), §10 (NFR), DEC-20261216-140500 (model konsumsi),
DEC-20261217-090547 (governance break-glass), DEC-20261217-090607 (CLI get).

## Verdict

**PASS dengan catatan.** Semua 15 acceptance criteria PRD §9 terbukti oleh
test otomatis; dua temuan minor bersifat dokumentasi/UX, bukan celahan.
CI sekarang meng-enforce guard inti pada setiap push.

## Mapping acceptance criteria PRD §9 → bukti

| # | AC | Bukti | Status |
|---|---|---|---|
| 1 | Register multi-adaptor + default; duplikat ditolak | `TestRegistryDefaultResolution`, `TestRegistryRegisterDuplicate` | ✅ |
| 2 | CLI rotate cron-friendly, fan-out Writer | `TestCLIRotateFanOutAndValueFreeLogs`; exit-code `ExitOK/ExitError/ExitUsage` | ✅ |
| 3 | Subscriber Event metadata-only; buffer lama wiped | `TestNotifyDoorDedupesAndFansOut`, `TestSecretValue_LifecycleRevealAndPanicSafeDestroy` | ✅ |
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
| 14 | Tanpa path publik ke plaintext/kunci | `TestNoPublicPlaintextAccessors`; Execute/ops generik mengembalikan hasil jadi; Subscribe metadata-only | ✅ |
| 15 | Relay zero-plaintext; transplant ditolak | `TestCLIRefreshRelayAndRewrap` (relay byte-identical), guard key `hub_rotate.Relay` | ✅ |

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

## Batas review

Review ini statis + berbasis test suite, bukan penetration test dan bukan
audit kripto formal. Batas sistemik runtime Go (stack growth, spill
register, salinan heap oleh pemakai) tetap seperti PRD §8: dimitigasi, bukan
jaminan absolut. Rekomendasi tindak lanjut: security review ulang saat ada
perubahan model ancaman (mis. adaptor produksi pertama masuk). Fuzzing
parser envelope — rekomendasi awal review ini — sudah diimplementasi (lihat
§Fuzzing di atas).
