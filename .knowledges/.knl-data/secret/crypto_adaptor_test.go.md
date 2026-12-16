# secret/crypto_adaptor_test.go

- imports: 0 exact, 0 lazy (5 specifiers unresolved)
- `fakeCryptoAdaptor` (type, line 13)
- `fakeCryptoAdaptor.Name` (method, line 19)
- `fakeCryptoAdaptor.Get` (method, line 21) calls 1 linked, 0 skipped
- `fakeCryptoAdaptor.WrapDEK` (method, line 25) calls 0 linked, 1 skipped (external-callee 1)
- `fakeCryptoAdaptor.UnwrapDEK` (method, line 29) calls 2 linked, 3 skipped (external-callee 3)
- `fakeCryptoAdaptor.KDF` (method, line 40) calls 0 linked, 5 skipped (local-receiver 2, external-callee 3)
- `newCryptoAdaptorFixture` (function, line 51) calls 5 linked, 5 skipped (local-receiver 5)
- `TestClaimedKDFRoutesThroughCapability` (function, line 68) calls 4 linked, 9 skipped (external-callee 4, local-receiver 5)
- `TestClaimedDEKRoundTrip` (function, line 95) calls 4 linked, 11 skipped (external-callee 6, local-receiver 5)
- `TestClaimedKDFGuards` (function, line 122) calls 5 linked, 11 skipped (external-callee 1, local-receiver 10)
- `TestDeriveDataKey32FallsBackToStdlib` (function, line 150) calls 6 linked, 14 skipped (local-receiver 7, external-callee 7)
