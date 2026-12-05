//go:build root

// Real tun devices prove the namespace check (OpenHolder) and the reader that uses it: a tun the
// test creates in its own network namespace is evidence, and so is one a child holds in the same
// namespace; a tun named tailscale0 that a child creates in a new network namespace and passes
// back over a unix socket (the forgery of the 5.1 review) is not, though its fdinfo names
// tailscale0, and neither is a tun a child holds in a namespace of its own. Root (CAP_NET_ADMIN)
// is needed to create the devices. Run from the repository root:
//
//	sudo env "PATH=$PATH" go test -tags root -count=1 -v -run SameNetns ./internal/tunnel
//
// It creates two interfaces in the host namespace, snitch<n> (n the test's pid modulo 10^7) and
// snitchc<m> (m the pid modulo 10^6), which go away when the test and its child close their
// descriptors, and two in children's namespaces, which go away with their descriptors and
// namespaces.
package tunnel

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const helperEnv = "SNITCH_TUNNEL_FORGE_HELPER"

func TestSameNetnsRealDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if os.Getenv(helperEnv) != "" {
		t.Skip("running as the helper")
	}
	self := uint32(os.Getpid())
	name := fmt.Sprintf("snitch%d", os.Getpid()%10000000)
	own := openTun(t, name)
	defer func() { _ = unix.Close(own) }()
	forged := forgedTun(t)
	defer func() { _ = unix.Close(forged) }()
	if got := fdinfoName(t, forged); got != "tailscale0" {
		t.Fatalf("the forged descriptor's fdinfo names %q, want tailscale0", got)
	}
	if !check(self, own) {
		t.Errorf("a tun created in this namespace (%s) is not evidence", name)
	}
	if check(self, forged) {
		t.Error("a tun created in another namespace and passed here is evidence")
	}
	checkChildren(t)
	checkNotTun(t, self)
	procs, err := ProcTable(ProcReader{Root: "/proc", Open: OpenHolder, Now: time.Now})()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(procs, func(p Process) bool { return p.Pid == self })
	if i < 0 || !slices.Equal(procs[i].Tun, []string{name}) {
		t.Errorf("the reader saw this process as %+v, want the tun %s only", procs[max(i, 0)], name)
	}
}

// check is one check through a holder that is closed afterwards.
func check(pid uint32, fd int) bool {
	h := OpenHolder(pid)
	defer h.Close()
	return h.SameNet(fd)
}

// checkChildren: a child holding a tun in this namespace is evidence, one holding a tun in a
// namespace of its own is not.
func checkChildren(t *testing.T) {
	t.Helper()
	same := fmt.Sprintf("snitchc%d", os.Getpid()%1000000)
	if pid, fd := holdingChild(t, same, 0); !check(pid, fd) {
		t.Errorf("a child holding %s in this namespace is not evidence", same)
	}
	if pid, fd := holdingChild(t, "tailscale0", syscall.CLONE_NEWNET); check(pid, fd) {
		t.Error("a child holding a tun in a namespace of its own is evidence")
	}
}

// checkNotTun: a descriptor that is not a tun device, and a process that is gone, answer false.
func checkNotTun(t *testing.T, self uint32) {
	t.Helper()
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) }()
	if check(self, p[0]) {
		t.Error("a pipe is evidence")
	}
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if check(uint32(cmd.Process.Pid), 0) {
		t.Error("a process that is gone is evidence")
	}
}

// holdingChild starts the hold helper with the given clone flags; it creates the tun name and
// holds it until the test ends. It returns the child's pid and the descriptor number.
func holdingChild(t *testing.T, name string, flags uintptr) (uint32, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSameNetnsHoldHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), helperEnv+"=hold", helperEnv+"_NAME="+name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	fd, convErr := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || convErr != nil {
		t.Fatalf("the hold helper said %q: %v %v", line, err, convErr)
	}
	return uint32(cmd.Process.Pid), fd
}

// TestSameNetnsHoldHelper is the child of holdingChild: it creates a tun, prints its descriptor
// number and holds it until its standard input closes.
func TestSameNetnsHoldHelper(t *testing.T) {
	if os.Getenv(helperEnv) != "hold" {
		t.Skip("only the helper of TestSameNetnsRealDevices")
	}
	fd := openTun(t, os.Getenv(helperEnv+"_NAME"))
	fmt.Println(fd)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestSameNetnsForgeHelper is the child of forgedTun, started in a new network namespace with
// a unix socket as fd 3: it creates tailscale0 there and sends the descriptor back.
func TestSameNetnsForgeHelper(t *testing.T) {
	if os.Getenv(helperEnv) != "forge" {
		t.Skip("only the helper of TestSameNetnsRealDevices")
	}
	fd := openTun(t, "tailscale0")
	if err := unix.Sendmsg(3, []byte("x"), unix.UnixRights(fd), nil, 0); err != nil {
		t.Fatal(err)
	}
}

func openTun(t *testing.T, name string) int {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("TUNSETIFF %s: %v", name, err)
	}
	return fd
}

// forgedTun runs the helper in a new network namespace and receives its tun descriptor.
func forgedTun(t *testing.T) int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pair[0]) }()
	child := os.NewFile(uintptr(pair[1]), "forge")
	cmd := exec.Command(os.Args[0], "-test.run=^TestSameNetnsForgeHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), helperEnv+"=forge")
	cmd.ExtraFiles = []*os.File{child}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	_ = child.Close()
	if err != nil {
		t.Fatalf("the helper failed: %v\n%s", err, out)
	}
	buf, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(pair[0], buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("control messages %v: %v", msgs, err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("rights %v: %v", fds, err)
	}
	return fds[0]
}

func fdinfoName(t *testing.T, fd int) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("/proc/self/fdinfo", strconv.Itoa(fd)))
	if err != nil {
		t.Fatal(err)
	}
	name, _ := interfaceOf(b)
	return name
}
