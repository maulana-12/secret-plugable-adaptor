# cli/doctor.go

- imports: 0 exact, 33 lazy (11 specifiers unresolved)
- `DoctorCheckResult` (type, line 21)
- `DoctorReport` (type, line 29)
- `runDoctor` (function, line 34) calls 2 linked, 8 skipped (local-receiver 4, external-callee 4)
- `evaluateDoctor` (function, line 65) calls 8 linked, 78 skipped (external-callee 65, local-receiver 13)
- `readLinuxMemlockLimit` (function, line 215) calls 2 linked, 1 skipped (local-receiver 1)
- `parseProcSelfLimits` (function, line 224) calls 0 linked, 13 skipped (external-callee 10, local-receiver 3)
- `readLinuxMemAvailable` (function, line 251) calls 2 linked, 1 skipped (local-receiver 1)
- `parseMemAvailable` (function, line 260) calls 0 linked, 14 skipped (external-callee 11, local-receiver 3)
- `describeAdaptorCapabilities` (function, line 298) calls 0 linked, 6 skipped (external-callee 6)
