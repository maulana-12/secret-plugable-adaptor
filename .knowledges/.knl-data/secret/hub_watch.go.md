# secret/hub_watch.go

- imports: 0 exact, 3 lazy (5 specifiers unresolved)
- `RotationWatcher` (type, line 22)
- `NewRotationWatcher` (function, line 28) calls 1 linked, 1 skipped (external-callee 1)
- `RotationWatcher.Notify` (method, line 39) calls 1 linked, 0 skipped
- `RotationWatcher.process` (method, line 45) calls 9 linked, 14 skipped (local-receiver 11, external-callee 3)
- `RotationWatcher.WatchNative` (method, line 96) calls 5 linked, 7 skipped (local-receiver 4, external-callee 3)
- `RotationWatcher.Poll` (method, line 125) calls 6 linked, 7 skipped (external-callee 3, local-receiver 4)
- `jittered` (function, line 157)
- `notifyPayload` (type, line 166)
- `RotationWatcher.NotifyHandler` (method, line 175) calls 1 linked, 7 skipped (external-callee 4, local-receiver 3)
