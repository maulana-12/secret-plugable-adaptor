# secret/watcher_dedupe.go

- imports: 0 exact, 0 lazy (1 specifier unresolved)
- `versionTracker` (type, line 9)
- `newVersionTracker` (function, line 14) calls 0 linked, 1 skipped (external-callee 1)
- `versionTracker.observe` (method, line 22) calls 0 linked, 2 skipped (local-receiver 2)
- `versionTracker.current` (method, line 38) calls 0 linked, 2 skipped (local-receiver 2)
- `versionTracker.forget` (method, line 48) calls 0 linked, 3 skipped (local-receiver 2, external-callee 1)
- `versionTracker.size` (method, line 56) calls 0 linked, 3 skipped (local-receiver 2, external-callee 1)
- `eventDeduper` (type, line 65)
- `newEventDeduper` (function, line 69) calls 1 linked, 0 skipped
- `eventDeduper.accept` (method, line 75) calls 0 linked, 1 skipped (local-receiver 1)
- `eventDeduper.forget` (method, line 80) calls 0 linked, 1 skipped (local-receiver 1)
