# Hasil Benchmark & Validasi NFR (PRD §10)

Rekaman hasil pengukuran target non-fungsional v1. Target di PRD §10
adalah target validasi **bukan jaminan**; angka di bawah bergantung
lingkungan pengukuran (lihat §Lingkungan) dan diukur ulang setiap kali
`go test` dijalankan karena test NFR berupa test biasa yang menolak
kode di atas target.

## Lingkungan pengukuran

| Aspek | Nilai |
|---|---|
| Tanggal | 2026-12-17 |
| CPU | 11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz (8 thread) |
| OS | Linux (workstation, bukan mesin dedicated — ada noise) |
| Go | go1.27.5 linux/amd64 |
| `ulimit -l` | 8192 KB |
| Ukuran binary CLI | *(dihapus pada M7, 2026-12-22 — CLI bawaan tidak lagi dikirim)* |

## Metodologi

- Validasi target: `go test -run TestNFR -v ./secret` — enam test NFR
  (`TestNFRExecuteCacheHitLatency`, `TestNFRExecuteCacheMissLatency`,
  `TestNFRGenericCryptoOpsLatency`, `TestNFRThroughput4Workers`,
  `TestNFRAllocationsPerRun`, `TestNFRStartupLatency`) membandingkan hasil
  ukur langsung terhadap ambang PRD §10 dan gagal bila melewati target.
- Benchmark standar: `go test -run '^$' -bench . -benchmem ./secret`
  (ns/op, B/op, allocs/op, p50/p99 via `ReportMetric`).
- Cache-miss diukur dengan RTT backend tersimulasi 2 ms (fake RTT).
- Pada build `-race`, test NFR berbasis timing (latency/throughput/startup)
  di-skip karena instrumentasi race mengubah overhead secara signifikan;
  target tetap divalidasi di langkah CI `go test ./...` (non-race).
  `TestNFRAllocationsPerRun` tetap berjalan di kedua mode.

## Hasil vs target (semua PASS)

| Target PRD §10 | Ambang | Hasil ukur | Margin |
|---|---|---|---|
| `Execute` cache-hit p50 | < 1 ms | **55 µs** (57884 ns/op, 4024 B/op, 50 allocs/op) | 18× |
| `Execute` cache-hit p99 | < 10 ms | **102 µs** | 97× |
| `Execute` cache-miss p99 | ≤ RTT + 50 ms | **2.48 ms** (budget 52 ms @ rtt 2 ms) | 20× |
| Throughput 4 worker | ≥ 5000 op/s | **20 305 op/s** (49331 ns/op) | 4× |
| Startup hub (cold, tanpa network) | < 300 ms | **7.9 µs** (15218 ns/op, 17 allocs/op) | ~19 000× |
| Locked RAM | ≤ ceiling 75% × MemAvailable | di-enforce runtime oleh admission (`internal/capacity`), fail-closed `ErrCapacityExceeded` | — |
| Ukuran binary CLI | < 15 MB | **7.7 MB** | 1.9× |

Detail alokasi per operasi (`-benchmem`, cache-hit):

| Operasi | ns/op | B/op | allocs/op |
|---|---|---|---|
| Execute cache-hit | 57 884 | 4024 | 50 |
| Execute cache-miss (rtt fake) | 57 221 | 3928 | 49 |
| Hub startup | 15 218 | 133 264 | 17 |

> Catatan 2026-12-22 (M7): operasi kripto generik bawaan Hub
> (`Encrypt`/`Decrypt`/`Sign`/`HMAC`/`Verify`), `CryptoAdaptor`, dan CLI
> bawaan (`cmd/secret-adaptor`) sudah dihapus. `TestNFRAllocationsPerRun`
> mengukur jalur `OpCall`/`OpRunner.Exec` dengan `nfrExecuteCacheHitMaxAlloc = 96.0`
> (menampung isolasi `OpCall`, validasi alias/raw-plaintext output, dan
> normalisasi cache key M7).

## Kesimpulan

Seluruh target NFR v1 terpenuhi dengan margin lebar. Test NFR ikut
berjalan di CI (workflow CI menjalankan `go test ./...` penuh), sehingga
regresi performa yang menembus ambang PRD §10 akan gagal CI, bukan
lolos diam-diam.

## Cara mengukur ulang

```sh
go test -run TestNFR -v ./secret          # validasi target (pass/fail)
go test -run '^$' -bench . -benchmem ./secret  # ns/op + memori
```
