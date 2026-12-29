//go:build !linux && !windows

package main

import (
	"errors"
	"net"
)

func isPrivileged() bool { return false }

func openCapture(ifc *net.Interface, promisc bool) (capSource, int, error) {
	return nil, 0, errors.New("A captura de pacotes está disponível apenas em Linux e Windows.")
}
