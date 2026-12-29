//go:build linux

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	solPacket        = 263 // SOL_PACKET
	packetAddMember  = 1   // PACKET_ADD_MEMBERSHIP
	packetStatistics = 6   // PACKET_STATISTICS
	packetMrPromisc  = 1   // PACKET_MR_PROMISC
	ethPAll          = 3   // ETH_P_ALL
)

type packetMreq struct {
	ifindex int32
	typ     uint16
	alen    uint16
	addr    [8]byte
}

type tpacketStats struct {
	Packets uint32
	Drops   uint32
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func isPrivileged() bool {
	if os.Geteuid() == 0 {
		return true
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			if v, err := strconv.ParseUint(hexStr, 16, 64); err == nil {
				const capNetRaw = 1 << 13
				return v&capNetRaw != 0
			}
		}
	}
	return false
}

type linuxSock struct {
	mu     sync.Mutex
	fd     int
	pipeR  int
	pipeW  int
	closed bool
	stop   atomic.Bool
	recv   uint64
	drop   uint64
}

func (s *linuxSock) Read(buf []byte) (int, int, time.Time, error) {
	for {
		if s.stop.Load() {
			return 0, 0, time.Time{}, io.EOF
		}
		fds := []unix.PollFd{
			{Fd: int32(s.fd), Events: unix.POLLIN},
			{Fd: int32(s.pipeR), Events: unix.POLLIN},
		}
		nReady, err := unix.Poll(fds, 250)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return 0, 0, time.Time{}, err
		}
		if s.stop.Load() || fds[1].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) != 0 {
			return 0, 0, time.Time{}, io.EOF
		}
		if nReady == 0 || fds[0].Revents&unix.POLLIN == 0 {
			return 0, 0, time.Time{}, nil
		}
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR {
				return 0, 0, time.Time{}, nil
			}
			return 0, 0, time.Time{}, err
		}
		return n, n, time.Now(), nil
	}
}

func (s *linuxSock) Stats() (capStats, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return capStats{KernelRecv: s.recv, KernelDrop: s.drop}, true
	}
	var st tpacketStats
	slen := uint32(unsafe.Sizeof(st))
	_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(s.fd), solPacket, packetStatistics,
		uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&slen)), 0)
	if e != 0 {
		return capStats{}, false
	}
	// PACKET_STATISTICS zera os contadores no kernel a cada leitura.
	s.recv += uint64(st.Packets)
	s.drop += uint64(st.Drops)
	return capStats{KernelRecv: s.recv, KernelDrop: s.drop}, true
}

func (s *linuxSock) Interrupt() {
	s.stop.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && s.pipeW >= 0 {
		var b [1]byte
		_, _ = unix.Write(s.pipeW, b[:])
	}
}

func (s *linuxSock) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	_ = unix.Close(s.fd)
	_ = unix.Close(s.pipeR)
	_ = unix.Close(s.pipeW)
	s.fd, s.pipeR, s.pipeW = -1, -1, -1
	return nil
}

// Abre um socket AF_PACKET nativo na interface com pipe de cancelamento instantâneo.
func openCapture(ifc *net.Interface, promisc bool) (capSource, int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		if err == unix.EPERM || err == unix.EACCES {
			return nil, 0, errors.New("Sem permissão para capturar pacotes. Execute como root (sudo) ou conceda: sudo setcap cap_net_raw,cap_net_admin=eip ./netscan")
		}
		return nil, 0, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifc.Index}); err != nil {
		_ = unix.Close(fd)
		return nil, 0, err
	}
	if promisc {
		mreq := packetMreq{ifindex: int32(ifc.Index), typ: packetMrPromisc}
		_, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), solPacket, packetAddMember,
			uintptr(unsafe.Pointer(&mreq)), unsafe.Sizeof(mreq), 0)
		if e != 0 {
			_ = unix.Close(fd)
			return nil, 0, errors.New("Não foi possível ativar o modo promíscuo: " + e.Error())
		}
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4*1024*1024)
	_ = unix.SetNonblock(fd, true)

	var pfd [2]int
	if err := unix.Pipe2(pfd[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		_ = unix.Close(fd)
		return nil, 0, err
	}

	link := linkEthernet
	if b, err := os.ReadFile("/sys/class/net/" + ifc.Name + "/type"); err == nil {
		switch strings.TrimSpace(string(b)) {
		case "1", "772": // Ethernet, loopback
		default: // tun/wireguard/ppp...: pacotes IP sem cabeçalho Ethernet
			link = linkRaw
		}
	}
	return &linuxSock{fd: fd, pipeR: pfd[0], pipeW: pfd[1]}, link, nil
}
