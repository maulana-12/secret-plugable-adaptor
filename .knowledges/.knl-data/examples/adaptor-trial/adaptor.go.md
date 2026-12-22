# examples/adaptor-trial/adaptor.go

- imports: 0 exact, 35 lazy (8 specifiers unresolved)
- `storedVersion` (type, line 23)
- `Adaptor` (type, line 29)
- `New` (function, line 39) calls 0 linked, 5 skipped (self-call 2, external-callee 3)
- `Adaptor.Name` (method, line 57)
- `Adaptor.path` (method, line 59) calls 0 linked, 3 skipped (external-callee 3)
- `Adaptor.Get` (method, line 64) calls 1 linked, 12 skipped (local-receiver 4, external-callee 8)
- `Adaptor.writeVersion` (method, line 99) calls 1 linked, 11 skipped (local-receiver 5, external-callee 6)
- `Adaptor.Put` (method, line 130) calls 1 linked, 0 skipped
- `Adaptor.Rotate` (method, line 136) calls 1 linked, 0 skipped
- `Adaptor.ListVersions` (method, line 141) calls 0 linked, 6 skipped (local-receiver 2, external-callee 4)
- `Adaptor.DeleteVersion` (method, line 156) calls 1 linked, 5 skipped (local-receiver 2, external-callee 3)
- `ReportOp` (type, line 171)
- `ReportOp.Name` (method, line 173)
- `ReportOp.Ref` (method, line 174)
- `ReportOp.SecretSpec` (method, line 175)
- `ReportOp.Lifecycle` (method, line 178)
- `ReportOp.Run` (method, line 182) calls 0 linked, 4 skipped (local-receiver 2, external-callee 2)
