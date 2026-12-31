package main

import (
	"net"
	"testing"
)

func TestMapVulnsHonestExposureVsConfirmed(t *testing.T) {
	ports := []PortDetail{
		{Porta: 445, Service: "SMB", Banner: "SMB Active Service"},
		{Porta: 21, Service: "FTP", Banner: "220 (vsFTPd 2.3.4)"},
		{Porta: 21, Service: "FTP", Banner: "220 FileZilla Server"},
		{Porta: 80, Service: "HTTP", Banner: "nginx"},
		{Porta: 23, Service: "Telnet", Banner: "Telnet"},
	}
	vs := mapVulns(ports)
	if len(vs) != 5 {
		t.Fatalf("expected 5 findings, got %d", len(vs))
	}
	// SMB without version proof must be Médio/EXPOSIÇÃO, not EternalBlue Alto.
	if vs[0].CVE != "EXPOSIÇÃO" || vs[0].Severity != "Médio" {
		t.Fatalf("expected SMB exposure Médio, got %+v", vs[0])
	}
	// Confirmed vsftpd 2.3.4 banner -> CVE-2011-2523 Alto.
	if vs[1].CVE != "CVE-2011-2523" || vs[1].Severity != "Alto" {
		t.Fatalf("expected vsftpd 2.3.4 Alto, got %+v", vs[1])
	}
	// Generic FTP -> EXPOSIÇÃO Médio.
	if vs[2].CVE != "EXPOSIÇÃO" || vs[2].Severity != "Médio" {
		t.Fatalf("expected generic FTP Médio, got %+v", vs[2])
	}
	// HTTP -> Baixo.
	if vs[3].Severity != "Baixo" {
		t.Fatalf("expected HTTP Baixo, got %+v", vs[3])
	}
	// Telnet -> Alto.
	if vs[4].Severity != "Alto" {
		t.Fatalf("expected Telnet Alto, got %+v", vs[4])
	}
}

func TestEnumerateSubnet(t *testing.T) {
	ips24 := enumerateSubnet(net.IPv4(192, 168, 15, 0).To4(), net.CIDRMask(24, 32))
	if len(ips24) != 254 || ips24[0] != "192.168.15.1" || ips24[253] != "192.168.15.254" {
		t.Fatalf("unexpected /24 enumeration: len=%d first=%q last=%q", len(ips24), ips24[0], ips24[len(ips24)-1])
	}
	ips23 := enumerateSubnet(net.IPv4(10, 0, 0, 0).To4(), net.CIDRMask(23, 32))
	if len(ips23) != 510 || ips23[0] != "10.0.0.1" || ips23[509] != "10.0.1.254" {
		t.Fatalf("unexpected /23 enumeration: len=%d", len(ips23))
	}
}
