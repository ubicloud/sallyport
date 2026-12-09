// This is a fixture for the benchmarks of SSH: a WireGuard peer that has
// OpenSSH's sshd behind it, on the TCP of the Linux kernel. That is what
// a host behind a tunnel has.
//
// It is kernelpeer with sshd in place of the forwarder. It makes a
// network namespace of its own with a TUN device in it, which
// wireguard-go serves, and starts sshd in the namespace. sshd listens
// on port 22 of 10.7.0.2 and fd07::2.
//
// The UDP socket stays in the namespace that the fixture was started in,
// where the tunnel reaches it on the loopback interface. The fixture has
// a keepalive, and so begins the handshake. It ends when sshd ends, and
// it stops sshd when it gets SIGTERM or SIGINT.
//
// It needs root and /dev/net/tun. When it is up it prints "ready 6", or
// "ready 4" where the kernel has no IPv6.
//
//	sshpeer PRIVATE-KEY PEER-PUBLIC-KEY PEER-ENDPOINT SSHD SSHD-ARG...
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	ours   = map[int]string{4: "10.7.0.2/32", 6: "fd07::2/128"}
	theirs = map[int]string{4: "10.7.0.1", 6: "fd07::1"}
)

func key(text string) string {
	bytes, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(bytes) != 32 {
		log.Fatalf("bad key %q", text)
	}
	return hex.EncodeToString(bytes)
}

type inside struct {
	tun    tun.Device
	sshd   *exec.Cmd
	family int
}

// enter moves the calling thread into a new network namespace for good,
// and makes the TUN device there. Then it starts sshd from this thread,
// so that sshd is in the namespace too.
func enter(made chan<- inside, args []string) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		log.Fatalf("unshare: %v", err)
	}
	loopback, err := netlink.LinkByName("lo")
	if err == nil {
		err = netlink.LinkSetUp(loopback)
	}
	if err != nil {
		log.Fatalf("loopback: %v", err)
	}
	device, err := tun.CreateTUN("sallyport%d", 1420)
	if err != nil {
		log.Fatalf("tun: %v", err)
	}
	name, _ := device.Name()
	link, err := netlink.LinkByName(name)
	if err != nil {
		log.Fatal(err)
	}
	family := 4
	for _, f := range []int{4, 6} {
		address, _ := netlink.ParseAddr(ours[f])
		if f == 6 {
			address.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(link, address); err != nil {
			if f == 4 {
				log.Fatalf("address: %v", err)
			}
			log.Printf("no IPv6 here: %v", err)
			continue
		}
		family = f
	}
	if err := netlink.LinkSetUp(link); err != nil {
		log.Fatal(err)
	}
	for f := 4; f <= family; f += 2 {
		_, to, _ := net.ParseCIDR(theirs[f] + map[int]string{4: "/32", 6: "/128"}[f])
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: to}); err != nil {
			log.Fatalf("route: %v", err)
		}
	}
	// A process that is forked from this thread is in its namespace.
	sshd := exec.Command(args[0], args[1:]...)
	sshd.Stdout, sshd.Stderr = os.Stderr, os.Stderr
	sshd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := sshd.Start(); err != nil {
		log.Fatalf("sshd: %v", err)
	}
	made <- inside{device, sshd, family}
	// The thread stays locked and never returns to the pool, so that the
	// child's death signal stays tied to a live thread.
	select {}
}

func main() {
	if len(os.Args) < 5 {
		log.Fatal("usage: sshpeer PRIVATE-KEY PEER-PUBLIC-KEY PEER-ENDPOINT SSHD SSHD-ARG...")
	}
	made := make(chan inside)
	go enter(made, os.Args[4:])
	in := <-made

	logger := &device.Logger{Verbosef: func(string, ...any) {}, Errorf: log.Printf}
	dev := device.NewDevice(in.tun, conn.NewDefaultBind(), logger)
	err := dev.IpcSet(fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s/128\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
		key(os.Args[1]), key(os.Args[2]), os.Args[3], theirs[6], theirs[4]))
	if err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	// sshd takes a moment to listen after it starts.
	time.Sleep(200 * time.Millisecond)
	fmt.Println("ready", in.family)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	ended := make(chan error, 1)
	go func() { ended <- in.sshd.Wait() }()
	select {
	case <-signals:
		in.sshd.Process.Signal(syscall.SIGTERM)
		<-ended
	case err := <-ended:
		log.Printf("sshd ended: %v", err)
	}
	dev.Close()
}
