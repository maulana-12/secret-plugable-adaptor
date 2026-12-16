# internal/locked/enclave_test.go

- imports: 0 exact, 0 lazy (5 specifiers unresolved)
- `mustTestKey` (function, line 11) calls 0 linked, 4 skipped (local-receiver 2, external-callee 2)
- `TestEnclave_SealOpenRoundTripAndKeyWipe` (function, line 20) calls 3 linked, 31 skipped (local-receiver 24, external-callee 7)
- `TestEnclave_EmptyPlaintextRoundTrip` (function, line 89) calls 3 linked, 16 skipped (local-receiver 16)
- `TestEnclave_RejectsWrongAADAndTamperedCiphertext` (function, line 123) calls 4 linked, 25 skipped (local-receiver 20, external-callee 5)
- `TestEnclave_FailClosedLifecycleAndErrors` (function, line 180) calls 4 linked, 21 skipped (external-callee 3, local-receiver 18)
- `TestEnclave_ConcurrentSealOpen` (function, line 228) calls 3 linked, 17 skipped (local-receiver 15, external-callee 2)
