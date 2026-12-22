# examples/basic/main.go

- imports: 0 exact, 39 lazy (5 specifiers unresolved)
- `staticKeyProvider` (type, line 18)
- `staticKeyProvider.KeyID` (method, line 23)
- `staticKeyProvider.Load` (method, line 24) calls 1 linked, 1 skipped (external-callee 1)
- `reportModule` (type, line 29)
- `reportModule.Name` (method, line 33)
- `reportModule.Ref` (method, line 34)
- `reportModule.SecretSpec` (method, line 37)
- `reportModule.Lifecycle` (method, line 40)
- `reportModule.Execute` (method, line 45) calls 0 linked, 1 skipped (local-receiver 1)
- `reportModule.Run` (method, line 49) calls 0 linked, 4 skipped (local-receiver 2, external-callee 2)
- `main` (function, line 57) calls 8 linked, 17 skipped (external-callee 14, ambiguous-callee 1, local-receiver 2)
