// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package neuronhub

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

// ContainerCPURange is a dedicated-CPU container's cores as the kernel holds
// them now. ContainerParameters.LowCPU and HighCPU are only the cores the
// container launched on: the Neuron may move them while it runs (a defrag
// shifts them, an in-place step extends them) and re-pins every pinned
// thread to the same index.
type ContainerCPURange struct {
	LowCPU  int32
	HighCPU int32
}

// cpu_set_t: 1024 bits.
type cpuSet [16]uint64

func setThreadAffinity(mask *cpuSet) error {
	// pid 0 is the calling thread.
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, unsafe.Sizeof(*mask), uintptr(unsafe.Pointer(mask))); errno != 0 {
		return errno
	}
	return nil
}

func threadAffinity() (cpuSet, error) {
	var mask cpuSet
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 0, unsafe.Sizeof(mask), uintptr(unsafe.Pointer(&mask))); errno != 0 {
		return mask, errno
	}
	return mask, nil
}

// CurrentContainerCPURange returns the container's current cores, one
// contiguous range. Containers do not mount cgroupfs: a goroutine locked to
// its own OS thread asks for every CPU and the kernel clamps the request to
// the container's cpuset; the thread exits with the goroutine. A shared-CPU
// container may not set its affinity, so it reads the shared cores it
// already has.
func CurrentContainerCPURange() (ContainerCPURange, error) {
	type probed struct {
		mask cpuSet
		err  error
	}
	result := make(chan probed, 1)
	go func() {
		// Never unlocked: the runtime retires this thread when the goroutine
		// returns, so its affinity reaches no other goroutine.
		runtime.LockOSThread()
		every := cpuSet{}
		for index := range every {
			every[index] = ^uint64(0)
		}
		_ = setThreadAffinity(&every)
		mask, err := threadAffinity()
		result <- probed{mask, err}
	}()
	granted := <-result
	if granted.err != nil {
		return ContainerCPURange{}, granted.err
	}
	cpuRange := ContainerCPURange{LowCPU: -1, HighCPU: -1}
	for cpu := int32(0); cpu < 1024; cpu++ {
		if granted.mask[cpu/64]&(uint64(1)<<(cpu%64)) == 0 {
			continue
		}
		if cpuRange.LowCPU < 0 {
			cpuRange.LowCPU = cpu
		} else if cpu != cpuRange.HighCPU+1 {
			return ContainerCPURange{}, ErrCPURangeNotContiguous
		}
		cpuRange.HighCPU = cpu
	}
	if cpuRange.LowCPU < 0 {
		return ContainerCPURange{}, ErrCPURangeNotContiguous
	}
	return cpuRange, nil
}

// ErrCPURangeNotContiguous: the container's cores are not one contiguous range.
var ErrCPURangeNotContiguous = errors.New("the container's cores are not one contiguous range")

// ErrCPUIndexOutOfRange: the index is past the container's last core.
var ErrCPUIndexOutOfRange = errors.New("the index is past the container's last core")

// PinThisThreadToContainerCPUIndex pins the calling OS thread to the
// index-th core of the container's current range, then reads the range
// again: if the Neuron moved the cores in between, it pins again on the new
// range. It returns the core. Call runtime.LockOSThread first, or the
// goroutine may move to another thread. A move after this returns is the
// Neuron's to follow.
func PinThisThreadToContainerCPUIndex(index uint32) (int32, error) {
	for attempt := 0; attempt < 16; attempt++ {
		before, err := CurrentContainerCPURange()
		if err != nil {
			return -1, err
		}
		if int64(index) > int64(before.HighCPU-before.LowCPU) {
			return -1, ErrCPUIndexOutOfRange
		}
		cpu := before.LowCPU + int32(index)
		mask := cpuSet{}
		mask[cpu/64] |= uint64(1) << (cpu % 64)
		if err := setThreadAffinity(&mask); err != nil {
			// EINVAL: the core left the container between the read and the pin.
			if errors.Is(err, syscall.EINVAL) {
				continue
			}
			return -1, err
		}
		after, err := CurrentContainerCPURange()
		if err != nil {
			return -1, err
		}
		if after == before {
			return cpu, nil
		}
	}
	return -1, syscall.EAGAIN
}
