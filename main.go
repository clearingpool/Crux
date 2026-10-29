package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("Config error: %v", err)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	objs := monitorObjects{}
	if err := loadMonitorObjects(&objs, nil); err != nil {
		log.Fatalf("bpf load error: %v", err)
	}
	defer objs.Close()

	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.TraceExecveEnter, nil)
	if err != nil {
		log.Fatalf("Tracepoint error: %v", err)
	}
	defer tp.Close()

	lsmObjs := lsmObjects{}
	if err := loadLsmObjects(&lsmObjs, nil); err != nil {
		log.Fatalf("lsm load error: %v", err)
	}
	defer lsmObjs.Close()

	myPid := uint32(os.Getpid())
	lsmObjs.ProtectedPids.Put(myPid, uint8(1))

	lsmPtrace, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.PtraceAccessHook})
	if err != nil {
		log.Fatalf("lsm ptrace error: %v", err)
	}
	defer lsmPtrace.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatal(err)
	}
	defer rd.Close()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		rd.Close()
	}()

	fmt.Printf("[EVENT] Crux started. Mode: %s. Protected PID: %d\n", cfg.Mode, myPid)

	for {
		record, err := rd.Read()
		if err != nil {
			break
		}

		var e struct {
			Pid       uint32
			Ppid      uint32
			Uid       uint32
			Filename  [128]byte
			Timestamp uint64
		}

		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &e); err != nil {
			continue
		}

		rawImage := cstr(e.Filename[:])

		image := rawImage
		if !strings.HasPrefix(image, "/") {
			cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", e.Pid))
			if err == nil {
				image = filepath.Clean(filepath.Join(cwd, rawImage))
			}
		}

		skip := false
		for _, ex := range cfg.ExcludeImage {
			if image == ex {
				skip = true
				break
			}
		}
		if skip {
			continue
		}

		cmdline := getCmdline(e.Pid)
		parentImage := getParentImage(e.Ppid)

		for _, rule := range cfg.Rules {
			if matchRule(rule, image, parentImage, cmdline) {
				fmt.Printf("[ALERT] Name: %s; Image: %s; Parent: %s;", rule.Name, image, parentImage)

				if rule.Action == "block" && cfg.Mode == "protect" {
					fmt.Printf(" (Blocking PID %d via crux)\n", e.Pid)
					syscall.Kill(int(e.Pid), syscall.SIGKILL)
				}
				break
			}
		}
	}
}

func getCmdline(pid uint32) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}

func getParentImage(ppid uint32) string {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", ppid))
	if err != nil {
		return "unknown"
	}
	return exe
}

func matchRule(r Rule, image, parent, cmdline string) bool {
	if len(r.PathPrefix) > 0 {
		ok := false
		for _, p := range r.PathPrefix {
			if strings.HasPrefix(image, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.ParentImage) > 0 {
		ok := false
		for _, p := range r.ParentImage {
			if strings.HasSuffix(parent, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.CmdlineContains) > 0 {
		ok := false
		for _, c := range r.CmdlineContains {
			if strings.Contains(cmdline, c) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
