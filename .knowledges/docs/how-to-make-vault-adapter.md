# How to Make a Vault Adapter

Panduan untuk pemilik backend secret (GSM, HashiCorp Vault, custom
vault-manager) yang ingin memasangkan backend-nya ke `secret-plugable-adaptor`
(kontrak M7, `DEC-20261222-163332`).

## 0. Prinsip

1. **Adaptor = kurir ciphertext.** `Get` mengembalikan ciphertext `spa1` apa
   adanya; `Put` (inisialisasi awal) dan `Rotate` (penggantian versi) menerima
   ciphertext `*secret.Buffer` hasil generate + seal Hub.
2. **Tidak pernah generate plaintext dan tidak mendeklarasikan TTL/retensi.**
   `SecretSpec` dan `LifecyclePolicy` dimiliki module adaptor; Hub yang
   mengeksekusi seluruh generasi, sealing, evaluasi TTL, dan pruning.
3. **Key tidak ditemukan wajib membungkus `secret.ErrSecretNotFound`** (baik di
   `Get` maupun `VersionStore.ListVersions`), agar Hub membedakan key kosong
   (aman untuk `Put` awal) dari error operasional/outage (fail-closed).

## 1. Kontrak wajib (`secret.Adaptor`)

```go
type Adaptor interface {
    Name() string
    Get(ctx context.Context, ref secret.Ref) ([]byte, error)
    Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error
    Rotate(ctx context.Context, ref secret.Ref, value *secret.Buffer) (newVersion string, err error)
}
```

- **`Put`**: penyimpanan awal saat secret belum ada di vault.
- **`Rotate`**: penggantian versi saat `TTL` expired atau rotasi manual,
  menerima ciphertext hasil generate + seal Hub dan mengembalikan versi baru.
- Salin byte dari `value.Reveal(...)` di dalam closure sebelum operasi I/O;
  jangan retain slice setelah closure selesai.

## 2. Capability opsional (`secret.VersionStore`)

Diperlukan agar Hub dapat mengevaluasi `TTL`, `MaxKeep`, dan `GraceTTL` pada
`RotateNotify`, `Prune`, dan rotasi:

```go
type VersionStore interface {
    // Oldest first, newest last. Key tidak ada → wrap secret.ErrSecretNotFound.
    ListVersions(ctx context.Context, ref secret.Ref) ([]secret.VersionInfo, error)
    DeleteVersion(ctx context.Context, ref secret.Ref, version string) error
}
```

- Jika `CreatedAt` tersedia, urutan wajib non-decreasing; timestamp mundur
  fail-closed dengan `ErrInvalidVersionOrder`.
- Versi terbaru (elemen terakhir) tidak pernah dihapus oleh prune.
- Jika `TTL > 0` dan `VersionStore` tidak ada → `ErrVersionStoreNotSupported`;
  jika `latest.CreatedAt` zero → `ErrUnknownVersionAge` (fail-closed).

## 3. Verifikasi & registrasi

```go
func TestConformance(t *testing.T) {
    adaptortest.Conformance(t, New(testConfig()))
}
```

Registrasi dilakukan di kode aplikasi BE:

```go
hub, err := secret.New(secret.WithKeyProvider(kp))
if err := hub.Register(yourvault.New(cfg)); err != nil { /* ... */ }
if err := hub.SetDefault("yourvault"); err != nil { /* ... */ }
```

CLI bawaan sudah dihapus; bila butuh cron/CLI eksternal, BE merakit sendiri
dan memanggil `hub.RotateNotify(ctx)`.

## Checklist

- [ ] `Name`, `Get`, `Put`, `Rotate` diimplementasikan ✓
- [ ] `Get` & `ListVersions` membungkus `secret.ErrSecretNotFound` saat key belum ada ✓
- [ ] Tidak ada dekode/log ciphertext maupun generasi plaintext di vault ✓
- [ ] `adaptortest.Conformance` lulus ✓
