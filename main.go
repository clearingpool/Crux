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
	if os.Geteuid() != 0 {
		log.Fatalf("%s Root privilleges required.", Ftl)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--install":
			RunInstall()
			return
		default:
			return
		}
	}
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("%s Config error: %v", Ftl, err)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	objs := monitorObjects{}
	if err := loadMonitorObjects(&objs, nil); err != nil {
		log.Fatalf("%s bpf load error: %v", Ftl, err)
	}
	defer objs.Close()

	tp, err := link.Tracepoint("sched", "sched_process_exec", objs.TraceExec, nil)
	if err != nil {
		log.Fatalf("%s Tracepoint error: %v", Ftl, err)
	}
	defer tp.Close()

	lsmObjs := lsmObjects{}
	if err := loadLsmObjects(&lsmObjs, nil); err != nil {
		log.Fatalf("%s lsm load error: %v", Ftl, err)
	}
	defer lsmObjs.Close()
	getInode := func(path string) (uint64, error) {
		fi, err := os.Stat(path)
		if err != nil {
			return 0, err
		}
		st := fi.Sys().(*syscall.Stat_t)
		return st.Ino, nil
	}

	protectedFiles := []string{
		"/usr/local/bin/crux",
		"/etc/crux/config.json",
		"/etc/systemd/system/crux.service",
		"/etc/polkit-1/rules.d/49-crux.rules",
	}

	var key uint32
	var val uint8
	iter := lsmObjs.ProtectedPids.Iterate()
	for iter.Next(&key, &val) {
		lsmObjs.ProtectedPids.Delete(key)
	}

	for _, file := range protectedFiles {
		ino, err := getInode(file)
		if err != nil {
			log.Printf("%s Protect error %s: %v", Ftl, file, err)
			continue
		}
		err = lsmObjs.ProtectedInodes.Put(ino, uint8(1))
		if err != nil {
			log.Fatalf("%s Inode protect error: %v", Ftl, err)
		}
		fmt.Printf("%s Protected file: %s (inode %d)\n", Evnt, file, ino)
	}
	lsmFileOpen, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.FileOpenHook})
	if err != nil {
		log.Fatalf("%s lsm file_open error: %v", Ftl, err)
	}
	defer lsmFileOpen.Close()

	lsmUnlink, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.InodeUnlinkHook})
	if err != nil {
		log.Fatalf("%s lsm inode_unlink error: %v", Ftl, err)
	}
	defer lsmUnlink.Close()

	lsmRename, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.InodeRenameHook})
	if err != nil {
		log.Fatalf("%s lsm inode_rename error: %v", Ftl, err)
	}
	defer lsmRename.Close()

	lsmSetattr, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.InodeSetattrHook})
	if err != nil {
		log.Fatalf("%s lsm inode_setattr error: %v", Ftl, err)
	}
	defer lsmSetattr.Close()

	myPid := uint32(os.Getpid())
	if err := lsmObjs.ProtectedPids.Put(myPid, uint8(1)); err != nil {
		log.Fatalf("%s failed to protect own PID %d: %v", Ftl, myPid, err)
	}

	lsmPtrace, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.PtraceAccessHook})
	if err != nil {
		log.Fatalf("lsm ptrace error: %v", err)
	}
	defer lsmPtrace.Close()

	lsmKill, err := link.AttachLSM(link.LSMOptions{Program: lsmObjs.TaskKillHook})
	if err != nil {
		log.Fatalf("%s lsm kill error: %v", Ftl, err)
	}
	defer lsmKill.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatal(err)
	}
	defer rd.Close()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)

		<-sig
		fmt.Printf("\n %s Collected off signal; Exiting... \n", Evnt)
		rd.Close()
	}()

	fmt.Printf("%s Crux EDR started. Protected PID: %d\n", Evnt, myPid)

	for {
		record, err := rd.Read()
		if err != nil {
			break
		}

		var e struct {
			Pid        uint32
			Ppid       uint32
			Uid        uint32
			Comm       [16]byte
			ParentComm [16]byte
			Filename   [256]byte
			Pad        [4]byte
			Timestamp  uint64
		}

		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &e); err != nil {
			continue
		}

		comm := cstr(e.Comm[:])
		parentComm := cstr(e.ParentComm[:])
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

		for _, rule := range cfg.Rules {
			if matchRule(rule, image, comm, parentComm, cmdline) {
				fmt.Print(Lrt)
				if rule.Action == "kill" {

					if err = syscall.Kill(int(e.Pid), syscall.SIGKILL); err != nil {
						fmt.Printf(" Kill %d failed %v", e.Pid, err)
					} else {
						fmt.Printf(" Kill PID %d", e.Pid)
					}
				}
				fmt.Printf(" Name: %s; Image: %s; Parent: %s; Cmdline: %s\n", rule.Name, image, parentComm, cmdline)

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

func matchRule(r Rule, image, comm, parent, cmdline string) bool {
	if len(r.ParentComm) == 0 && len(r.PathPrefix) == 0 && len(r.CmdlineContains) == 0 && len(r.TargetComm) == 0 {
		return false
	}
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

	if len(r.ParentComm) > 0 {
		ok := false
		for _, p := range r.ParentComm {
			if strings.HasSuffix(parent, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.TargetComm) > 0 {
		ok := false
		for _, tc := range r.TargetComm {
			if comm == tc {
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
