# internal/envelope/fuzz_test.go

- imports: 0 exact, 12 lazy (5 specifiers unresolved)
- `fuzzSeedEnvelope` (function, line 26) calls 3 linked, 7 skipped (local-receiver 6, external-callee 1)
- `assertEnvelopeSentinel` (function, line 57) calls 0 linked, 3 skipped (local-receiver 2, external-callee 1)
- `environmentalErr` (function, line 74) calls 0 linked, 1 skipped (external-callee 1)
- `FuzzParseHeader` (function, line 78) calls 5 linked, 18 skipped (local-receiver 17, external-callee 1)
- `FuzzOpen` (function, line 120) calls 6 linked, 15 skipped (external-callee 3, local-receiver 12)
- `FuzzSealOpen` (function, line 159) calls 14 linked, 41 skipped (local-receiver 28, external-callee 13)
