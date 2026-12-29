//go:build windows

package main

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sioRcvAll     = 0x98000001 // SIO_RCVALL
	rcvAllOn      = 1          // RCVALL_ON (todos os pacotes IPv4 na interface)
	rcvAllIPLevel = 3          // RCVALL_IPLEVEL (sem modo promíscuo de placa)
)

func isPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

type winSock struct {
	fd   windows.Handle
	stop atomic.Bool
}

func (s *winSock) Read(buf []byte) (int, int, time.Time, error) {
	if s.stop.Load() {
		return 0, 0, time.Time{}, io.EOF
	}
	n, _, err := windows.Recvfrom(s.fd, buf, 0)
	if err != nil {
		if s.stop.Load() {
			return 0, 0, time.Time{}, io.EOF
		}
		if en, ok := err.(syscall.Errno); ok && (en == windows.WSAETIMEDOUT || en == windows.WSAEWOULDBLOCK) {
			return 0, 0, time.Time{}, nil
		}
		return 0, 0, time.Time{}, err
	}
	return n, n, time.Now(), nil
}

func (s *winSock) Stats() (capStats, bool) { return capStats{}, false }
func (s *winSock) Interrupt()              { s.stop.Store(true) }
func (s *winSock) Close() error            { return windows.Closesocket(s.fd) }

// Fallback nativo Windows via socket raw + SIO_RCVALL (100% embutido no Windows).
// Requer Administrador. Limitações: apenas IPv4 (sem ARP/Ethernet/IPv6/Loopback).
func openCapture(ifc *net.Interface, promisc bool) (capSource, int, error) {
	var ip net.IP
	addrs, _ := ifc.Addrs()
	for _, ad := range addrs {
		if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() != nil {
			ip = ipn.IP.To4()
			break
		}
	}
	if ip == nil {
		return nil, 0, errors.New("A interface não tem endereço IPv4.")
	}
	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP)
	if err != nil {
		return nil, 0, errors.New("Sem permissão para abrir socket raw. Execute o programa como Administrador: " + err.Error())
	}
	var a [4]byte
	copy(a[:], ip)
	if err := windows.Bind(fd, &windows.SockaddrInet4{Addr: a}); err != nil {
		windows.Closesocket(fd)
		return nil, 0, err
	}
	_ = windows.SetsockoptInt(fd, windows.SOL_SOCKET, windows.SO_RCVBUF, 4*1024*1024)
	_ = windows.SetsockoptInt(fd, windows.SOL_SOCKET, windows.SO_RCVTIMEO, 150)

	// RCVALL_SOCKETLEVELONLY (2) retorna WSAEINVAL em muitos drivers modernos.
	// Com promisc=false tentamos RCVALL_IPLEVEL (3) e, se falhar, caímos para RCVALL_ON (1).
	modes := []uint32{rcvAllOn}
	if !promisc {
		modes = []uint32{rcvAllIPLevel, rcvAllOn}
	}
	var lastErr error
	for _, m := range modes {
		mode := m
		var ret uint32
		if err := windows.WSAIoctl(fd, sioRcvAll, (*byte)(unsafe.Pointer(&mode)), 4, nil, 0, &ret, nil, 0); err == nil {
			return &winSock{fd: fd}, linkRaw, nil
		} else {
			lastErr = err
		}
	}
	windows.Closesocket(fd)
	return nil, 0, errors.New("Não foi possível ativar a captura (SIO_RCVALL). Execute como Administrador: " + lastErr.Error())
}
