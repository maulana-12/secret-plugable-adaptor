# Glossary

Istilah yang dipakai di seluruh dokumen (selaras kontrak M7,
`DEC-20261222-163331`, `DEC-20261222-163332`).

| Istilah | Definisi |
|---|---|
| **Hub** | Core library (`secret/`) — memonopoli generasi secret, envelope `spa1`, isolasi locked RAM, evaluasi lifecycle (`RotateNotify`/`Prune`), dan audit metadata-only. |
| **Enclave** | Wilayah memori terisolasi (locked RAM) tempat plaintext dibuka sesaat untuk `OpAdaptor.Run`. |
| **Envelope (`spa1`)** | Format ciphertext milik hub: `spa1\|1\|keyid\|dekwrap\|nonce\|ct\|tag` (AAD terikat ke `Ref.Key`). Vault hanya menyimpan blob ini. |
| **Vault adaptor (`Adaptor`)** | Kontrak backend secret: wajib `Name`, `Get`, `Put` (inisialisasi awal), `Rotate(ctx, ref, *Buffer)` (penggantian versi dengan ciphertext Hub); opsional `VersionStore`. Tidak pernah generate plaintext atau mendeklarasikan TTL/retensi. |
| **`VersionStore`** | Capability opsional vault adaptor (pecahan dari `Pruner` lama): `ListVersions` (oldest→newest, wrap `ErrSecretNotFound` bila key kosong) dan `DeleteVersion`. |
| **Module adaptor (`OpAdaptor`)** | Satu-satunya pintu masuk & keluar bagi BE (`BE ↔ Module ↔ Hub ↔ Vault`) dan satu-satunya kode eksternal yang melihat plaintext. Wajib mendeklarasikan `Name`, `Ref` (eksklusif 1 module), `SecretSpec`, `Lifecycle`, dan `Run`. |
| **`OpCall` & `WatchResult`** | Handle single-use per permintaan (`secret.NewOpCall(ctx, in)`) yang mengikat 1 lifecycle ↔ 1 slot hasil one-shot (`sync.Once` + `close(done)`), bebas tertukar pada eksekusi konkuren tanpa correlation ID global. |
| **`OpRunner`** | Handle eksklusif yang dikembalikan `hub.RegisterOp(mod)` dan terikat permanen pada `mod.Ref()`. Dipanggil internal oleh module lewat `runner.Exec(call)`. |
| **`SecretSpec`** | Deklarasi wajib di `OpAdaptor`: `EntropyBits` (> 0, kelipatan 8) + `Format` (`raw`/`hex`/`base64url`). Hub yang men-generate materialnya. |
| **`LifecyclePolicy`** | Deklarasi wajib di `OpAdaptor`: `MaxKeep >= 1`, `TTL >= 0` (`0` = tanpa expiry), `GraceTTL > 0` bila `MaxKeep > 1`. |
| **`RotateNotify`** | `hub.RotateNotify(ctx)` — pemicu cron/in-process: cek `TTL` via `VersionStore` → inisialisasi via `Put` (hanya pada `ErrSecretNotFound`/list kosong) atau ganti versi via `Rotate` → prune `MaxKeep`/`GraceTTL`. |
| **Relay** | `hub.Relay(from, to)` — salin ciphertext `spa1` antar vault tanpa dekripsi (zero-plaintext). |
| **Cache isolat** | Cache ciphertext + metadata di heap (TTL+LRU, bounded; default 1024 entri / TTL 5m). Plaintext selalu ditolak. |
| **Keyring / rewrap** | Kumpulan kunci envelope: satu `primary` (seal) + `retired[]` (open). Rewrap = rotasi kunci 3 fase (`immediate` atau `duration`). |
| **`KeyProvider`** | Kontrak sumber kunci master envelope milik integrator. Hub tidak pernah membaca env. |
| **Locked buffer** | Alokasi `mmap+mlock` di luar heap Go: guard pages, canary, `MADV_DONTDUMP`, wipe anti-optimisasi. Fail-closed saat `mlock` gagal. |
| **`BestEffortDarwinOnly`** | Escape hatch testing khusus macOS (`secret.EnableBestEffortDarwinOnly()`), eksplisit & sebelum alokasi pertama. |
| **Spot** | Klaim kapasitas (RAM slot + antrian worker): `Claim` / `TryClaim` / `Release`. |
| **Fail-closed** | Kegagalan keamanan menghasilkan error (`ErrMlockFailed`, `ErrDuplicateModuleRef`, `ErrVersionStoreNotSupported`, `ErrUnknownVersionAge`, `ErrInvalidVersionOrder`, `ErrCallAlreadyExecuted`). |
| **Conformance kit** | `adaptortest` — test suite untuk memverifikasi vault & module adaptor tanpa kredensial produksi. |
