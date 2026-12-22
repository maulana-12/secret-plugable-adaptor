# How to Make a Module Adapter (`OpAdaptor`)

Panduan menulis **module adaptor** (kontrak M7, `DEC-20261222-163331`):
**satu-satunya gerbang komunikasi BE** (`BE ↔ Module ↔ Hub ↔ Vault`) dan
satu-satunya kode eksternal yang melihat plaintext di dalam enclave Hub.

## 1. Kontrak wajib (`OpAdaptor`, `OpRunner`, `OpCall`)

```go
type OpAdaptor interface {
    Name() string               // identitas unik module
    Ref() Ref                   // eksklusif 1 module (duplikat → ErrDuplicateModuleRef)
    SecretSpec() SecretSpec     // wajib: EntropyBits (> 0, kelipatan 8) & Format
    Lifecycle() LifecyclePolicy // wajib: MaxKeep >= 1, TTL >= 0, GraceTTL > 0 bila MaxKeep > 1
    Run(ctx context.Context, plain *Buffer, in []byte) ([]byte, error)
}

type OpRunner interface {
    Exec(call *OpCall) error
}
```

- `hub.RegisterOp(mod)` memvalidasi seluruh deklarasi wajib (fail-closed) dan
  mengembalikan `OpRunner` eksklusif yang terikat permanen ke `mod.Ref()`.
- `BE` tidak memanggil `hub.Execute` (sudah dihapus). `BE` membuat instance
  `OpCall` single-use (`secret.NewOpCall(ctx, in)`), memanggil method Module,
  dan mengamati hasil lewat `call.WatchResult(fn)`.

## 2. Contoh pemakaian

```go
type JWTModule struct {
    runner secret.OpRunner
}

func (m *JWTModule) Name() string        { return "jwt-hs256-sign" }
func (m *JWTModule) Ref() secret.Ref     { return secret.Ref{Key: "svc/jwt-key"} }
func (m *JWTModule) SecretSpec() secret.SecretSpec {
    return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}
}
func (m *JWTModule) Lifecycle() secret.LifecyclePolicy {
    return secret.LifecyclePolicy{MaxKeep: 2, TTL: 24 * time.Hour, GraceTTL: time.Hour}
}

// BE memanggil method Module (bukan Hub langsung):
func (m *JWTModule) Execute(call *secret.OpCall) error {
    return m.runner.Exec(call)
}

func (m *JWTModule) Run(ctx context.Context, plain *secret.Buffer, in []byte) ([]byte, error) {
    if err := ctx.Err(); err != nil { return nil, err }
    if plain == nil || plain.IsDestroyed() { return nil, secret.ErrBufferDestroyed }
    var token []byte
    err := plain.Reveal(func(key []byte) error {
        t, err := hs256Sign(key, in)
        if err != nil { return err }
        token = t
        return nil
    })
    return token, err
}

// Startup:
runner, err := hub.RegisterOp(jwtMod)
jwtMod.runner = runner

// Runtime (100 call paralel = 100 instance OpCall terpisah):
call := secret.NewOpCall(ctx, claims)
if err := jwtMod.Execute(call); err != nil { return err }
call.WatchResult(func(res secret.OpResult, err error) {
    // res.Out & res.SecretVersion terikat eksklusif pada call ini
})
```

## 3. Aturan wajib

1. **Return hasil jadi** — Hub menolak output yang meng-alias `plain` atau
   mengandung byte plaintext mentah sebelum `plain.Destroy()`.
2. **Stateless & concurrency-safe** — dilarang menyimpan `call`, `plain`, atau
   hasil di field struct module.
3. **Plaintext hanya di dalam `plain.Reveal(...)`** — tanpa log, persistensi,
   atau salinan heap.
4. **Satu `OpCall` = satu eksekusi** (`ErrCallAlreadyExecuted` jika dipakai
   ulang); `WatchResult` aman dipanggil sebelum, saat, atau sesudah `Exec`.
5. **Verifikasi** dengan `adaptortest.ConformanceOp(t, op, sampleSecret)`.
