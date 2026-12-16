package capacity

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

func newTestMonitor(t *testing.T, memAvail uint64, load1m float64) (*Monitor, func(uint64, float64)) {
	t.Helper()
	var mu sync.Mutex
	curMem := memAvail
	curLoad := load1m

	mon, err := NewMonitor(MonitorConfig{
		DisableCache: true,
		Provider: FuncProvider(func(ctx context.Context) (Stats, error) {
			mu.Lock()
			defer mu.Unlock()
			return Stats{
				MemAvailableBytes: curMem,
				LoadAvg1m:         curLoad,
				NumCPU:            4,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewMonitor failed: %v", err)
	}
	update := func(m uint64, l float64) {
		mu.Lock()
		curMem = m
		curLoad = l
		mu.Unlock()
	}
	return mon, update
}

func TestLedgerAdmissionBudgetAndFailClosed(t *testing.T) {
	// 1000 bytes MemAvailable -> 75% ceiling = 750 bytes
	mon, updateStats := newTestMonitor(t, 1000, 0.5)
	ledger, err := NewLedger(LedgerConfig{Monitor: mon})
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}
	defer ledger.Close()

	ctx := context.Background()
	l1, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 500, Priority: PriorityInteractive})
	if err != nil {
		t.Fatalf("TryClaim 500 failed: %v", err)
	}
	if ledger.LockedInUse() != 500 {
		t.Fatalf("LockedInUse = %d, want 500", ledger.LockedInUse())
	}

	// 500 + 300 = 800 > 750 ceiling -> fail-closed ErrCapacityExceeded
	if _, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 300, Priority: PriorityInteractive}); !errors.Is(err, secret.ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded, got %v", err)
	}

	// Simulate low-RAM drop: MemAvailable drops to 400 -> ceiling = 300 bytes
	updateStats(400, 0.5)
	if _, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 100, Priority: PriorityInteractive}); !errors.Is(err, secret.ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded under low RAM, got %v", err)
	}

	// Idempotent Release restores budget
	l1.Release()
	l1.Release()
	if ledger.LockedInUse() != 0 {
		t.Fatalf("LockedInUse after double release = %d, want 0", ledger.LockedInUse())
	}

	l2, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 250, Priority: PriorityInteractive})
	if err != nil {
		t.Fatalf("TryClaim after release failed: %v", err)
	}
	l2.Release()
}

func TestLedgerPriorityOrderingAndBlockingClaim(t *testing.T) {
	// 1000 bytes MemAvailable -> 750 bytes ceiling
	mon, _ := newTestMonitor(t, 1000, 0.5)
	ledger, err := NewLedger(LedgerConfig{
		Monitor:        mon,
		AgingThreshold: 10 * time.Second, // keep aging inactive so priority strictly orders
	})
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}
	defer ledger.Close()

	ctx := context.Background()
	// Hold entire 750-byte budget
	holder, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 750, Priority: PriorityInteractive})
	if err != nil {
		t.Fatalf("initial TryClaim failed: %v", err)
	}

	var orderMu sync.Mutex
	var grantOrder []string
	record := func(tag string) {
		orderMu.Lock()
		grantOrder = append(grantOrder, tag)
		orderMu.Unlock()
	}

	var wg sync.WaitGroup
	// Enqueue Background waiter first
	wg.Add(1)
	go func() {
		defer wg.Done()
		l, err := ledger.Claim(ctx, ClaimRequest{Bytes: 400, Priority: PriorityBackground, Deadline: 3 * time.Second})
		if err != nil {
			t.Errorf("background Claim failed: %v", err)
			return
		}
		record("background")
		l.Release()
	}()

	// Wait until background waiter is queued
	deadline := time.Now().Add(time.Second)
	for ledger.Metrics().Snapshot().QueueDepthBackground != 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := ledger.Metrics().Snapshot().QueueDepthBackground; got != 1 {
		t.Fatalf("QueueDepthBackground = %d, want 1", got)
	}

	// Enqueue Interactive waiter second
	wg.Add(1)
	go func() {
		defer wg.Done()
		l, err := ledger.Claim(ctx, ClaimRequest{Bytes: 400, Priority: PriorityInteractive, Deadline: 3 * time.Second})
		if err != nil {
			t.Errorf("interactive Claim failed: %v", err)
			return
		}
		record("interactive")
		l.Release()
	}()

	deadline = time.Now().Add(time.Second)
	for ledger.Metrics().Snapshot().QueueDepthInteractive != 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	// Release initial holder -> Interactive must win ahead of Background
	holder.Release()
	wg.Wait()

	orderMu.Lock()
	defer orderMu.Unlock()
	if len(grantOrder) != 2 || grantOrder[0] != "interactive" || grantOrder[1] != "background" {
		t.Fatalf("grantOrder = %v, want [interactive background]", grantOrder)
	}
}

func TestLedgerAntiStarvationAging(t *testing.T) {
	mon, _ := newTestMonitor(t, 1000, 0.5) // 750 ceiling
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)

	ledger, err := NewLedger(LedgerConfig{
		Monitor:        mon,
		AgingThreshold: 100 * time.Millisecond,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}
	defer ledger.Close()

	ctx := context.Background()
	holder, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 750, Priority: PriorityInteractive})
	if err != nil {
		t.Fatal(err)
	}

	var orderMu sync.Mutex
	var grantOrder []string
	var wg sync.WaitGroup

	// Enqueue Background waiter at t=0
	wg.Add(1)
	go func() {
		defer wg.Done()
		l, err := ledger.Claim(ctx, ClaimRequest{Bytes: 400, Priority: PriorityBackground, Deadline: 3 * time.Second})
		if err != nil {
			t.Errorf("aged background Claim failed: %v", err)
			return
		}
		orderMu.Lock()
		grantOrder = append(grantOrder, "aged-background")
		orderMu.Unlock()
		l.Release()
	}()

	deadline := time.Now().Add(time.Second)
	for ledger.Metrics().Snapshot().QueueDepthBackground != 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	// Advance virtual clock by 150ms (> 100ms AgingThreshold) before Interactive arrives
	mu.Lock()
	now = now.Add(150 * time.Millisecond)
	mu.Unlock()

	wg.Add(1)
	go func() {
		defer wg.Done()
		l, err := ledger.Claim(ctx, ClaimRequest{Bytes: 400, Priority: PriorityInteractive, Deadline: 3 * time.Second})
		if err != nil {
			t.Errorf("interactive Claim failed: %v", err)
			return
		}
		orderMu.Lock()
		grantOrder = append(grantOrder, "interactive")
		orderMu.Unlock()
		l.Release()
	}()

	deadline = time.Now().Add(time.Second)
	for ledger.Metrics().Snapshot().QueueDepthTotal != 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	holder.Release()
	wg.Wait()

	orderMu.Lock()
	defer orderMu.Unlock()
	if len(grantOrder) != 2 || grantOrder[0] != "aged-background" || grantOrder[1] != "interactive" {
		t.Fatalf("grantOrder = %v, want [aged-background interactive]", grantOrder)
	}
	if snap := ledger.Metrics().Snapshot(); snap.AgedPromotions < 1 {
		t.Fatalf("AgedPromotions = %d, want >= 1", snap.AgedPromotions)
	}
}

func TestLedgerQueueFullHighCPUAndExpvarMetrics(t *testing.T) {
	// High CPU: load 3.8 > 0.85 * 4 CPUs = 3.40
	mon, updateStats := newTestMonitor(t, 1000, 3.8)
	ledger, err := NewLedger(LedgerConfig{
		Monitor:                mon,
		MaxQueueDepth:          1,
		PauseBackgroundHighCPU: true,
	})
	if err != nil {
		t.Fatalf("NewLedger failed: %v", err)
	}
	defer ledger.Close()

	ctx := context.Background()

	// Background TryClaim fails closed while CPU load is high
	if _, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 100, Priority: PriorityBackground}); !errors.Is(err, secret.ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded for background under high CPU, got %v", err)
	}

	// Interactive still succeeds even under high CPU
	holder, err := ledger.TryClaim(ctx, ClaimRequest{Bytes: 750, Priority: PriorityInteractive})
	if err != nil {
		t.Fatalf("interactive TryClaim should succeed under high CPU: %v", err)
	}

	// Fill queue (MaxQueueDepth = 1) with one blocked interactive waiter
	var blockedDone atomic.Bool
	go func() {
		l, err := ledger.Claim(ctx, ClaimRequest{Bytes: 100, Priority: PriorityInteractive, Deadline: 2 * time.Second})
		if err == nil {
			l.Release()
		}
		blockedDone.Store(true)
	}()

	deadline := time.Now().Add(time.Second)
	for ledger.Metrics().Snapshot().QueueDepthTotal != 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	// Second queued arrival hits MaxQueueDepth=1 -> fail-closed ErrCapacityExceeded
	if _, err := ledger.Claim(ctx, ClaimRequest{Bytes: 100, Priority: PriorityBackground, Deadline: time.Second}); !errors.Is(err, secret.ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded when queue full, got %v", err)
	}

	// Short deadline timeout removes waiter cleanly and records deny metric
	updateStats(1000, 0.5)
	holder.Release()

	deadline = time.Now().Add(time.Second)
	for !blockedDone.Load() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !blockedDone.Load() {
		t.Fatal("blocked interactive waiter did not complete after holder release")
	}

	snap := ledger.Metrics().Snapshot()
	if snap.GrantInteractive < 2 {
		t.Fatalf("GrantInteractive = %d, want >= 2", snap.GrantInteractive)
	}
	if snap.DenyBackground < 2 {
		t.Fatalf("DenyBackground = %d, want >= 2", snap.DenyBackground)
	}
	if snap.WaitCountInteractive < 1 {
		t.Fatalf("WaitCountInteractive = %d, want >= 1", snap.WaitCountInteractive)
	}
	if ledger.Metrics().Var().Get("locked_in_use_bytes") == nil {
		t.Fatal("expected expvar map to expose locked_in_use_bytes")
	}
}
