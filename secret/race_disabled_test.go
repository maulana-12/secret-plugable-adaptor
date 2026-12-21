//go:build !race

package secret

// raceEnabled reports whether the race detector is active in this test
// binary. Timing-based NFR targets are measured on non-race builds only.
const raceEnabled = false
