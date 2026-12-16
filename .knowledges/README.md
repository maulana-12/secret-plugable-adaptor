# Secret Plugable Adaptor

Library + CLI Go untuk berinteraksi dengan secret manager apa pun (Google Secret
Manager, HashiCorp Vault, custom vault-manager) melalui satu kontrak adaptor yang
tipis. Core tidak bergantung pada framework maupun SDK backend mana pun; nilai
secret hidup di memori terkunci (locked RAM), tidak pernah terekspos sebagai
string, tidak pernah ditulis ke disk/swap, dan operasi enkripsi/dekripsi dijalankan
di dalam wilayah memori terisolasi. Rotasi bisa dipicu cron (push) maupun notifikasi
native dari backend (pull).

## How to read

- `roadmap/`: milestone dan arah pengembangan (M1–M5).
- `features/secret-plugable-adaptor/`: PRD utama + detail plan implementasi.
- `docs/`: dokumen umum (placeholder untuk saat ini).

Tambahkan `map.json` di folder ini untuk mengatur label dan urutan menu tanpa
memindahkan file. Lihat skill `knl-view` untuk format lengkap.
