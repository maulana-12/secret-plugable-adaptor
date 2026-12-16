# secret/hub_rotate_test.go

- imports: 0 exact, 0 lazy (8 specifiers unresolved)
- `writableFakeVault` (type, line 15)
- `newWritableFakeVault` (function, line 23) calls 0 linked, 1 skipped (external-callee 1)
- `writableFakeVault.Put` (method, line 32) calls 0 linked, 6 skipped (local-receiver 5, external-callee 1)
- `writableFakeVault.Version` (method, line 53) calls 0 linked, 3 skipped (local-receiver 2, external-callee 1)
- `TestDefaultGeneratorProducesLockedBase64URLSecret` (function, line 59) calls 1 linked, 17 skipped (external-callee 5, local-receiver 12)
- `TestHubRotateFanOutUpdatesCacheAndNotifies` (function, line 99) calls 14 linked, 38 skipped (local-receiver 27, external-callee 11)
- `TestHubRotateRejectsReadOnlyTarget` (function, line 199) calls 6 linked, 6 skipped (local-receiver 4, external-callee 2)
- `TestHubRelayZeroPlaintextPassthrough` (function, line 221) calls 10 linked, 15 skipped (external-callee 5, local-receiver 10)
- `countingKeyProvider` (type, line 273)
- `countingKeyProvider.KeyID` (method, line 279)
- `countingKeyProvider.Load` (method, line 281) calls 1 linked, 2 skipped (local-receiver 1, external-callee 1)
