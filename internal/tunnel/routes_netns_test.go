package tunnel

// The real readers end to end, unprivileged: the test runs its helper in a new user and network
// namespace (unshare -rn), where the helper is root over its own namespace only, builds a
// Tailscale-like policy (table 52 behind a fwmark rule, as `ip rule` shows it on a host running
// tailscaled, with an exit node's default route and throw routes for the local subnets, which
// tailscaled adds so that rule 5270 does not send them into the tunnel), a tap device and
// a kernel WireGuard device, and checks Via, the facts and the watcher against them. Where user
// namespaces are refused (unshare fails), the test is skipped. The helper refuses to run in the
// network namespace its parent was in, so it never changes the host's links.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const routesNetnsEnv = "SNITCH_TUNNEL_ROUTES_NETNS"

func netnsInode(t *testing.T) uint64 {
	t.Helper()
	var st unix.Stat_t
	must(t, unix.Stat("/proc/self/ns/net", &st))
	return st.Ino
}

func TestRealReadersInAPrivateNamespace(t *testing.T) {
	if os.Getenv(routesNetnsEnv) != "" {
		t.Skip("running as the helper")
	}
	unshare, err := exec.LookPath("unshare")
	if _, ipErr := exec.LookPath("ip"); err != nil || ipErr != nil {
		t.Skip("needs unshare and ip")
	}
	if out, err := exec.Command(unshare, "-rn", "true").CombinedOutput(); err != nil {
		t.Skipf("no user namespace for this user: %v %s", err, out)
	}
	cmd := exec.Command(unshare, "-rn", os.Args[0], "-test.run", "^TestRoutesNetnsHelper$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), routesNetnsEnv+"="+strconv.FormatUint(netnsInode(t), 10))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestRoutesNetnsHelper") {
		t.Fatalf("helper: %v\n%s", err, out)
	}
}

func TestRoutesNetnsHelper(t *testing.T) {
	parent := os.Getenv(routesNetnsEnv)
	if parent == "" {
		t.Skip("only as the helper of TestRealReadersInAPrivateNamespace")
	}
	buildPolicy(t, parent)
	changed, closeFn, err := RouteChanges()
	must(t, err)
	defer closeFn()
	changed()
	r := NewRoutes(RouteSources{Route: LookupRoute, Links: ReadLinks, Changed: changed, Now: time.Now})
	r.Refresh()
	f := r.Facts()
	if !slices.Equal(f.Tunnels, []string{"ts0", "wg0"}) || !slices.Equal(f.WireGuard, []string{"wg0"}) || f.Note == "" || len(f.Problems) != 0 {
		t.Fatalf("facts %+v: want ts0 and wg0, wg0 as kernel WireGuard with the note, no tap0", f)
	}
	checkVia(t, r, map[string]string{
		"198.51.100.1": "ts0", "::ffff:198.51.100.1": "ts0", "100.64.0.7": "ts0", "10.7.0.1": "wg0",
		"2001:db8:2::1": "ts0", "fd7a:115c:a1e0::5": "ts0", "192.0.2.7": "", "10.8.0.1": "", "127.0.0.1": "", "::1": "",
	})
	if out := ipOut(t, "route get 198.51.100.1 mark 0x80000"); !strings.Contains(out, "dev d0") {
		t.Errorf("a marked lookup does not leave through d0: %s", out)
	}
	checkChanges(t, r)
	checkSenderAndOverflow(t)
}

// checkSenderAndOverflow needs CAP_NET_ADMIN, which the helper has over its namespace: a message
// from another socket is refused by receive, and a watcher whose queue overflowed (ENOBUFS, which
// the kernel reports before the queued messages) reports a change.
func checkSenderAndOverflow(t *testing.T) {
	to, from := portOf(t), portOf(t)
	sa, err := unix.Getsockname(to)
	must(t, err)
	msg := routeReply(1, unix.AF_INET, attr(unix.RTA_OIF, u32(1)))
	must(t, unix.Sendto(from, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: sa.(*unix.SockaddrNetlink).Pid}))
	if b, err := receive(to, make([]byte, maxReply)); !errors.Is(err, errReply) {
		t.Errorf("a message from another socket gave %d bytes, %v; want errReply", len(b), err)
	}
	w, err := openNetlink(1<<(unix.RTNLGRP_IPV4_ROUTE-1), 0)
	must(t, err)
	defer func() { _ = unix.Close(w) }()
	must(t, unix.SetsockoptInt(w, unix.SOL_SOCKET, unix.SO_RCVBUF, 1))
	overflow(t, 0)
	if _, _, err := unix.Recvfrom(w, make([]byte, maxReply), unix.MSG_DONTWAIT); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("the watcher's queue did not overflow: %v", err)
	}
	// The receive above took the first report. While the queue stayed full a second overflow was
	// not reported (observed here, round 2 of the review), so empty it, overflow it again, and
	// drain must meet that report before any message.
	for n := 0; n < 4096; n++ {
		if _, _, err := unix.Recvfrom(w, make([]byte, maxReply), unix.MSG_DONTWAIT); err != nil {
			break
		}
	}
	overflow(t, 1)
	if !drain(w, make([]byte, maxReply)) {
		t.Error("an overflowed watcher reported no change")
	}
}

// buildPolicy builds the links and the policy the helper checks: d0 as the physical interface,
// ts0 a layer-3 tun with Tailscale's rules and table 52, tap0 a tap, wg0 kernel WireGuard.
func buildPolicy(t *testing.T, parent string) {
	t.Helper()
	if strconv.FormatUint(netnsInode(t), 10) == parent {
		t.Fatal("in the parent's network namespace: refusing to change its links")
	}
	ip(t, "link set lo up", "link add d0 type dummy", "addr add 192.0.2.1/24 dev d0", "link set d0 up",
		"route add default via 192.0.2.254", "-6 addr add 2001:db8:1::1/64 dev d0 nodad",
		"-6 route add default via 2001:db8:1::fe dev d0",
		"tuntap add mode tun ts0", "link set ts0 up", "tuntap add mode tap tap0", "link set tap0 up",
		"route add 10.8.0.0/16 dev tap0", "link add wg0 type wireguard", "link set wg0 up", "route add 10.7.0.0/16 dev wg0",
		"route add default dev ts0 table 52", "route add 100.64.0.7 dev ts0 table 52", "route add throw 192.0.2.0/24 table 52",
		"route add throw 10.8.0.0/16 table 52", "route add throw 10.7.0.0/16 table 52",
		"-6 route add default dev ts0 table 52", "-6 route add fd7a:115c:a1e0::/48 dev ts0 table 52",
		"rule add pref 5210 fwmark 0x80000/0xff0000 lookup main", "rule add pref 5270 lookup 52",
		"-6 rule add pref 5210 fwmark 0x80000/0xff0000 lookup main", "-6 rule add pref 5270 lookup 52")
}

// checkChanges switches the exit node off, which the watcher reports, and removes wg0, which the
// next link read shows.
func checkChanges(t *testing.T, r *Routes) {
	t.Helper()
	ip(t, "route del default dev ts0 table 52")
	checkVia(t, r, map[string]string{"198.51.100.1": "", "100.64.0.7": "ts0"})
	ip(t, "link del wg0")
	r.Refresh()
	if f := r.Facts(); !slices.Equal(f.Tunnels, []string{"ts0"}) || f.Note != "" {
		t.Errorf("after wg0 is gone: facts %+v", f)
	}
	checkVia(t, r, map[string]string{"10.7.0.1": ""})
	if oif, err := LookupRoute(netip.MustParseAddr("198.51.100.1")); err != nil || oif != ifIndex(t, "d0") {
		t.Errorf("LookupRoute without the exit node = %d, %v; want d0", oif, err)
	}
}

// overflow adds 400 host routes through d0 in one ip process, far more notifications than a
// minimal receive buffer holds.
func overflow(t *testing.T, round int) {
	t.Helper()
	var batch strings.Builder
	for i := range 400 {
		fmt.Fprintf(&batch, "route add 10.%d.%d.%d/32 dev d0\n", 60+round, i/256, i%256)
	}
	cmd := exec.Command("ip", "-batch", "-")
	cmd.Stdin = strings.NewReader(batch.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ip -batch: %v %s", err, out)
	}
}

func checkVia(t *testing.T, r *Routes, want map[string]string) {
	t.Helper()
	for a, w := range want {
		if got, ok := r.Via(netip.MustParseAddr(a)); got != w || ok != (w != "") {
			t.Errorf("Via(%s) = %q, %v; want %q", a, got, ok, w)
		}
	}
}

func ip(t *testing.T, cmds ...string) {
	t.Helper()
	for _, c := range cmds {
		ipOut(t, c)
	}
}

func ipOut(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("ip", strings.Fields(cmd)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v %s", cmd, err, out)
	}
	return string(out)
}

func ifIndex(t *testing.T, name string) int32 {
	t.Helper()
	i, err := net.InterfaceByName(name)
	must(t, err)
	return int32(i.Index)
}
