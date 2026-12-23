// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && amd64

package statefile

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func init() {
	if len(os.Args) != 4 || os.Args[1] != "--sync-child" {
		return
	}
	// Only the initial OS thread is traced, so publication must stay on it.
	runtime.LockOSThread()
	path, raw := os.Args[3], []byte("complete")
	write := map[string]func() error{
		"PublishNew":  func() error { return PublishNew(path, raw, 0600) },
		"WriteSynced": func() error { return WriteSynced(path, raw) },
	}[os.Args[2]]
	if write == nil || write() != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

type syncTarget struct {
	path string
	mode os.FileMode
}

func TestPublishNewDefaultSyncs(t *testing.T) {
	for writer, test := range map[string]struct {
		temporary string
		syncs     int
	}{
		"PublishNew":  {".signed.cose.", 2},
		"WriteSynced": {"signed.cose" + tempSuffix + ".", 1},
	} {
		t.Run(writer, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "signed.cose")
			directory := filepath.Dir(path)
			targets := syncsOf(t, writer, path)
			if len(targets) != test.syncs ||
				!targets[0].mode.IsRegular() || filepath.Dir(targets[0].path) != directory ||
				!strings.HasPrefix(filepath.Base(targets[0].path), test.temporary) ||
				test.syncs == 2 && (!targets[1].mode.IsDir() || targets[1].path != directory) {
				t.Fatalf("want %d fsyncs, the temporary file's and then the directory's, observed %+v", test.syncs, targets)
			}
			if body, err := os.ReadFile(path); err != nil || string(body) != "complete" {
				t.Fatalf("published bytes %q: %v", body, err)
			}
		})
	}
}

// syncsOf returns what a child that writes path synced, by the names it had then.
func syncsOf(t *testing.T, writer, path string) (targets []syncTarget) {
	t.Helper()
	// ptrace commands must come from the same OS thread that started the trace.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child := exec.Command(os.Args[0], "--sync-child", writer, path)
	child.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	reaped := false
	defer func() {
		if !reaped {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			var status syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &status, 0, nil)
		}
		_ = child.Process.Release()
	}()
	var status syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil || !status.Stopped() {
		t.Fatalf("traced publisher did not stop at exec: %v, %v", status, err)
	}
	if err := syscall.PtraceSetOptions(pid, syscall.PTRACE_O_TRACESYSGOOD); err != nil {
		t.Fatal(err)
	}
	entering := true
	signal := 0
	for {
		if err := syscall.PtraceSyscall(pid, signal); err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil {
			t.Fatal(err)
		}
		if status.Exited() || status.Signaled() {
			reaped = true
			if !status.Exited() || status.ExitStatus() != 0 {
				t.Fatalf("publisher exited before success: %v", status)
			}
			break
		}
		signal = 0
		switch status.StopSignal() {
		case syscall.SIGTRAP | 0x80:
			var regs syscall.PtraceRegs
			if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
				t.Fatal(err)
			}
			if entering && regs.Orig_rax == syscall.SYS_FSYNC {
				descriptor := fmt.Sprintf("/proc/%d/fd/%d", pid, regs.Rdi)
				info, err := os.Stat(descriptor)
				if err != nil {
					t.Fatalf("stat synced descriptor %s: %v", descriptor, err)
				}
				name, err := os.Readlink(descriptor)
				if err != nil {
					t.Fatalf("read synced descriptor %s: %v", descriptor, err)
				}
				targets = append(targets, syncTarget{name, info.Mode()})
			}
			entering = !entering
		case syscall.SIGTRAP:
		default:
			signal = int(status.StopSignal())
		}
	}
	return targets
}
