# Secret Plugable Adaptor

**Module Go** (library; CLI opsional sebagai kit) yang menjadi lapisan tunggal
antara aplikasi dan secret manager pihak ketiga (Google Secret Manager,
HashiCorp Vault, custom vault-manager) melalui kontrak general adaptor yang
tipis. **BE tidak pernah melihat plaintext atau kunci**: konsumsi hanya lewat
operasi kripto generik bawaan (`Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`,
gaya KMS) atau `Execute` yang menjalankan `OpAdaptor` di dalam enclave —
locked RAM, fail-closed, wipe otomatis. Relay/sync antar-vault berjalan
ciphertext murni tanpa membuka enclave. Kunci milik integrator via
`KeyProvider` — hub tidak pernah membaca env.

## How to read

- `roadmap/`: milestone dan arah pengembangan (M1–M6).
- `features/secret-plugable-adaptor/`: PRD utama, detail plan, crypto & capacity,
  benchmark NFR, security review, dan remediation plan (tindak lanjut pasca-audit).
- `docs/`: panduan ringkas — how-to-make-vault-adapter,
  how-to-make-module-adapter, glossary. Panduan lengkap: `docs/custom-adaptor.md`
  di root repo.
- `project-profile.md`: Tier 0 Project Profile & Principles Constitution.
- `decisions/`: decision history append-only (DEC-*).

Tambahkan/ubah `map.json` di folder ini untuk mengatur label dan urutan menu
tanpa memindahkan file. Lihat skill `knl-view` untuk format lengkap.
