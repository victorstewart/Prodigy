// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package neuronhub

import (
	"errors"
	"runtime"
	"testing"
)

// The helpers on the test's own cpuset: a locked thread pins to the last index
// and reads back exactly that core, and an index past the range is refused.
func TestContainerCPURangePinsToAnIndexOfTheCurrentRange(t *testing.T) {
	cpuRange, err := CurrentContainerCPURange()
	if errors.Is(err, ErrCPURangeNotContiguous) {
		t.Skip("this host's cpuset is not one contiguous range")
	}
	if err != nil || cpuRange.LowCPU < 0 || cpuRange.HighCPU < cpuRange.LowCPU {
		t.Fatalf("current range %+v unreadable: %v", cpuRange, err)
	}
	done := make(chan error, 1)
	go func() {
		// Never unlocked: the pinned thread is retired with this goroutine.
		runtime.LockOSThread()
		last := uint32(cpuRange.HighCPU - cpuRange.LowCPU)
		cpu, err := PinThisThreadToContainerCPUIndex(last)
		if err != nil || cpu != cpuRange.HighCPU {
			done <- errors.New("pinning to the last index did not pin to the last core")
			return
		}
		mask, err := threadAffinity()
		want := cpuSet{}
		want[cpu/64] = uint64(1) << (cpu % 64)
		if err != nil || mask != want {
			done <- errors.New("the pinned thread is not on exactly its core")
			return
		}
		if again, err := CurrentContainerCPURange(); err != nil || again != cpuRange {
			done <- errors.New("a pinned thread no longer reads the whole range")
			return
		}
		if _, err := PinThisThreadToContainerCPUIndex(last + 1); !errors.Is(err, ErrCPUIndexOutOfRange) {
			done <- errors.New("an index past the range was not refused")
			return
		}
		done <- nil
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
