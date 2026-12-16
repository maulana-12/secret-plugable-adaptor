# secret/hub_watch.go

- imports: 0 exact, 2 lazy (5 specifiers unresolved)
- `RotationWatcher` (type, line 22)
- `NewRotationWatcher` (function, line 28) calls 1 linked, 1 skipped (external-callee 1)
- `RotationWatcher.Notify` (method, line 39) calls 1 linked, 0 skipped
- `RotationWatcher.process` (method, line 45) calls 4 linked, 11 skipped (local-receiver 9, external-callee 2)
- `RotationWatcher.WatchNative` (method, line 90) calls 3 linked, 9 skipped (local-receiver 6, external-callee 3)
- `RotationWatcher.Poll` (method, line 119) calls 4 linked, 9 skipped (external-callee 3, local-receiver 6)
- `jittered` (function, line 151)
- `notifyPayload` (type, line 160)
- `RotationWatcher.NotifyHandler` (method, line 169) calls 1 linked, 7 skipped (external-callee 4, local-receiver 3)
