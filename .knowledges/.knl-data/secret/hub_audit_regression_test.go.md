# secret/hub_audit_regression_test.go

- imports: 0 exact, 0 lazy (5 specifiers unresolved)
- `aliasOrPanicOp` (type, line 11)
- `aliasOrPanicOp.Name` (method, line 19)
- `aliasOrPanicOp.Ref` (method, line 20)
- `aliasOrPanicOp.SecretSpec` (method, line 21)
- `aliasOrPanicOp.Lifecycle` (method, line 22)
- `aliasOrPanicOp.Run` (method, line 25) calls 0 linked, 3 skipped (external-callee 2, local-receiver 1)
- `TestSetDefaultAfterRegisterOpRejectsDuplicateRef` (function, line 41) calls 3 linked, 11 skipped (local-receiver 10, external-callee 1)
- `TestExecOpCallRejectsAliasPlaintextAndSanitizesPanic` (function, line 60) calls 13 linked, 15 skipped (local-receiver 9, external-callee 6)
- `TestCacheAliasEmptyAdaptorSeesRotateNotify` (function, line 90) calls 11 linked, 17 skipped (local-receiver 12, external-callee 5)
- `TestHasExistingSecretFailsClosedOnTransientError` (function, line 132) calls 8 linked, 4 skipped (external-callee 2, local-receiver 2)
- `TestZeroOpRunnerFinishesCallWithoutDeadlock` (function, line 151) calls 1 linked, 10 skipped (external-callee 5, local-receiver 5)
