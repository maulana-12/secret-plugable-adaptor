# How to Make a Module Adapter (OpAdaptor)

Panduan untuk menulis **module adaptor** — operasi yang dieksekusi hub di
dalam enclave scope. Op adaptor adalah **satu-satunya kode eksternal yang
melihat plaintext**; BE hanya menerima hasil jadi.

## 0. Kapan perlu (dan kapan tidak)

| Kebutuhan | Pakai apa |
|---|---|
| Encrypt/Decrypt/Sign/HMAC/Verify generik | **Tidak perlu op adaptor** — sudah bawaan hub (gaya KMS): `hub.Encrypt/Decrypt/Sign/HMAC/Verify` |
| Operasi berbentuk bisnis (verify password user, sign token internal, auth ke sistem khusus, dll.) | **OpAdaptor** |

Prinsip: kalau operasinya bisa dinyatakan sebagai "kunci + bytes masuk →
bytes keluar", itu kemungkinan sudah bawaan. Kalau butuh tahu bisnis,
tulis OpAdaptor.

## 1. Kontrak

```go
type OpAdaptor interface {
    Name() string
    // plain: plaintext secret di locked buffer — baca via plain.Reveal (scoped).
    // in:    input non-secret dari BE (payload, kandidat, parameter).
    // return: hasil jadi — BUKAN plaintext mentah (pelanggaran kontrak jika mentah).
    Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error)
}
```

## 2. Cara adaptor mengonsumsi plaintext

`plain` menunjuk langsung ke region locked (`mmap+mlock`, bukan salinan
heap). Baca lewat `Reveal` — scoped, plaintext tidak lolos dari closure:

```go
func (o *VerifyOp) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
    var ok bool
    err := plain.Reveal(func(stored []byte) error {
        ok = argon2idVerify(in, stored) // pakai raw langsung di sini
        return nil
    })
    if err != nil { return nil, err }
    if ok { return []byte{1}, nil }
    return []byte{0}, nil
}
```

Yang hub jamin di sekitar panggilan `Run`:

1. **Sebelum**: enclave terbuka, `plain` di locked buffer, `in` dari BE.
2. **Selama**: kode kamu berjalan dengan plaintext — gunakan langsung,
   jangan salin ke heap seminimal mungkin, jangan log, jangan simpan.
3. **Setelah** (return ATAU panic — hub recover): plaintext di-wipe,
   referensi yang ditahan di luar scope membaca data yang sudah hancur
   (fail-closed). Hasil jadi dikembalikan ke BE.

## 3. Contoh lengkap: JWT sign (encapsulated usage)

```go
package myops

import (
    "context"
    "time"

    "github.com/maulana-12/secret-plugable-adaptor/secret"
)

type JWTSignOp struct{ TTL time.Duration }

func (o *JWTSignOp) Name() string { return "jwt-hs256-sign" }

// plain = kunci signing HS256 (dari vault); in = payload claims (dari BE).
// Token keluar sebagai hasil jadi — data yang memang dikirim lewat kawat.
// Kunci tetap di enclave.
func (o *JWTSignOp) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
    var token []byte
    err := plain.Reveal(func(key []byte) error {
        t, err := hs256Sign(key, in, o.TTL) // library JWT-mu
        if err != nil { return err }
        token = t
        return nil
    })
    return token, err
}
```

## 4. Aturan (wajib)

1. **Return hasil jadi** — mengembalikan plaintext mentah = pelanggaran
   kontrak adapter (terdeteksi review/conformance).
2. **Tidak ada persistensi** — jangan tulis plaintext ke disk/log/telemetry;
   tidak ada goroutine yang menahan `plain` melewati `Run`.
3. **Hormati `ctx`** — batalkan pekerjaan saat ctx cancel.
4. **Deterministik & idempoten** — op bisa dipanggil ulang oleh hub.
5. **Bebas efekt**: op boleh import library apa pun (argon2, JWT, driver) —
   SDK-nya hidup di package op-mu, bukan di hub.

## 5. Registrasi & pemanggilan

```go
hub := secret.New()
hub.Register(yourvault.New(cfg)) // peran vault (ciphertext courier)
hub.RegisterOp(myops.JWTSignOp{TTL: 15 * time.Minute})
hub.RegisterOp(myops.VerifyOp{})

// BE — hanya hasil jadi:
tok, _ := hub.Execute(ctx, secret.Ref{Key: "svc/jwt-key"}, "jwt-hs256-sign", claimsBytes)
ok, _ := hub.Execute(ctx, secret.Ref{Key: "users/alice/hash"}, "argon2-verify", candidate)
```

## 6. Verifikasi

`adaptortest.ConformanceOp(t, op, fakeSecret)` — memverifikasi: plaintext
yang diterima benar, hasil sesuai, tidak ada panic bocor, wipe berjalan.
Integration test dengan backend asli = tanggung jawab repo op-mu.

## Checklist akhir

- [ ] `Name` + `Run` ✓
- [ ] Plaintext hanya via `plain.Reveal` di dalam scope ✓
- [ ] Return hasil jadi, bukan plaintext mentah ✓
- [ ] Tanpa log/persistensi plaintext ✓
- [ ] `ConformanceOp` lulus ✓
