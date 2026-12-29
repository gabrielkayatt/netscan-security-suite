//go:build !windows || !amd64

package main

import "errors"

func etwAvailable() bool { return false }

func openETW(ifIndex uint32) (capSource, int, error) {
	return nil, 0, errors.New("NDIS-PacketCapture (ETW) está disponível apenas no Windows amd64.")
}
