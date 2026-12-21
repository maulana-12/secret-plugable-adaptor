# examples/basic/main.go

- imports: 0 exact, 38 lazy (3 specifiers unresolved)
- `inMemoryAdaptor` (type, line 20)
- `inMemoryAdaptor.Name` (method, line 24)
- `inMemoryAdaptor.Get` (method, line 26) calls 0 linked, 1 skipped (external-callee 1)
- `upperOp` (type, line 36)
- `upperOp.Name` (method, line 38)
- `upperOp.Run` (method, line 40) calls 0 linked, 6 skipped (local-receiver 2, external-callee 4)
- `main` (function, line 52) calls 6 linked, 9 skipped (ambiguous-callee 1, external-callee 8)
