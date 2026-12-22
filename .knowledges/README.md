# Secret Plugable Adaptor

**Module Go** (library murni, tanpa CLI bawaan) yang menjadi lapisan tunggal
antara aplikasi dan secret manager pihak ketiga (Google Secret Manager,
HashiCorp Vault, custom vault-manager) melalui **dua kontrak ketat**:
**Vault Adaptor** (`Adaptor`: `Name`, `Get`, `Put`, `Rotate`, plus optional
`VersionStore`) dan **Module Adaptor** (`OpAdaptor`: `Name`, `Ref` unik,
`SecretSpec` wajib, `Lifecycle` wajib, `Run`). **BE hanya berkomunikasi lewat
Module Adaptor** (`OpCall` + `WatchResult`) dan tidak pernah melihat
plaintext, kunci master, ataupun ciphertext `spa1`. Hub memonopoli generasi
secret, envelope `spa1`, locked RAM, `RotateNotify()`, dan lifecycle pruning.
Kunci milik integrator via `KeyProvider` — hub tidak pernah membaca env.

## How to read

- `roadmap/`: milestone dan arah pengembangan (M1–M7).
- `features/secret-plugable-adaptor/`: PRD, detail plan, crypto & capacity,
  benchmark NFR, security review, dan remediation plan.
- `docs/`: panduan ringkas — how-to-make-vault-adapter,
  how-to-make-module-adapter, glossary. Panduan lengkap: `docs/custom-adaptor.md`
  di root repo.
- `project-profile.md`: Tier 0 Project Profile & Principles Constitution.
- `decisions/`: decision history append-only (`DEC-*`).
