//go:build windows && amd64

package main

// Captura real em Camada 2 (Ethernet II, MACs, ARP, VLAN, IPv4, IPv6, TCP, UDP, DNS, HTTP, TLS...)
// 100% nativa do Windows, usando o driver Microsoft-Windows-NDIS-PacketCapture (ndiscap.sys)
// já embutido no sistema operacional via ETW (advapi32.dll).
// Zero Npcap, zero Wireshark/dumpcap, zero DLLs ou programas externos.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	etwSessionName          = "NetScanNDISCapture"
	wnodeFlagTracedGUID     = 0x00020000
	eventTraceRealTimeMode  = 0x00000100
	eventTraceControlQuery  = 0
	eventTraceControlStop   = 1
	eventControlCodeDisable = 0
	eventControlCodeEnable  = 1
	traceLevelInfo          = 4
	processTraceModeEventRc = 0x10000000

	ndisEventPacketFragment = 1001
	ndisKwTunnel            = uint64(0x8000)
	ndisKwPacketStart       = uint64(0x40000000)
	ndisKwPacketEnd         = uint64(0x80000000)
)

// GUID oficial do provider Microsoft-Windows-NDIS-PacketCapture ({2ed6006e-4729-4609-b423-3ee7bcd678ef}).
var ndisCapGUID = windows.GUID{
	Data1: 0x2ed6006e,
	Data2: 0x4729,
	Data3: 0x4609,
	Data4: [8]byte{0xb4, 0x23, 0x3e, 0xe7, 0xbc, 0xd6, 0x78, 0xef},
}

var (
	modAdvapi32     = windows.NewLazySystemDLL("advapi32.dll")
	procStartTrace  = modAdvapi32.NewProc("StartTraceW")
	procControlTrc  = modAdvapi32.NewProc("ControlTraceW")
	procEnableTrc2  = modAdvapi32.NewProc("EnableTraceEx2")
	procOpenTrace   = modAdvapi32.NewProc("OpenTraceW")
	procProcessTrc  = modAdvapi32.NewProc("ProcessTrace")
	procCloseTrace  = modAdvapi32.NewProc("CloseTrace")
)

/* ---------- Structs ABI Win32 x64 (verificadas em capture_etw_windows_test.go) ---------- */

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type etwSessionProps struct {
	props eventTraceProperties
	name  [1024]uint16
}

type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Version        uint32
	ThreadId       uint32
	ProcessId      uint32
	TimeStamp      int64
	Guid           windows.GUID
	KernelTime     uint32
	UserTime       uint32
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceId       uint32
	ParentInstanceId uint32
	ParentGuid       windows.GUID
	MofData          uintptr
	MofLength        uint32
	BufferContext    uint32
}

type etwSystemTime struct {
	Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds uint16
}

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate etwSystemTime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate etwSystemTime
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	StartBuffers       uint32
	PointerSize        uint32
	EventsLost         uint32
	CpuSpeedInMHz      uint32
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfileW struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      windows.GUID
	EventDescriptor eventDescriptor
	KernelTime      uint32
	UserTime        uint32
	ActivityId      windows.GUID
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

/* ---------- Callback ETW único e parser de Evento 1001 ---------- */

var (
	etwCallbackOnce sync.Once
	etwCallbackPtr  uintptr
	activeETW       atomic.Pointer[etwSource]
)

func initETWCallback() {
	etwCallbackOnce.Do(func() {
		etwCallbackPtr = syscall.NewCallback(etwRecordDispatch)
	})
}

func etwRecordDispatch(evPtr uintptr) uintptr {
	s := activeETW.Load()
	if s == nil || evPtr == 0 {
		return 0
	}
	var ev *eventRecord
	*(*uintptr)(unsafe.Pointer(&ev)) = evPtr

	if ev.EventHeader.ProviderId != ndisCapGUID || ev.EventHeader.EventDescriptor.Id != ndisEventPacketFragment {
		return 0
	}
	if ev.UserData == 0 || ev.UserDataLength < 12 {
		return 0
	}
	var udPtr *byte
	*(*uintptr)(unsafe.Pointer(&udPtr)) = ev.UserData
	ud := unsafe.Slice(udPtr, int(ev.UserDataLength))

	ts := filetimeToTime(ev.EventHeader.TimeStamp)
	s.handleNDIS1001(ud, ev.EventHeader.EventDescriptor.Keyword, ts)
	return 0
}

func filetimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Now()
	}
	u := uint64(ft)
	f := windows.Filetime{
		LowDateTime:  uint32(u & 0xffffffff),
		HighDateTime: uint32(u >> 32),
	}
	return time.Unix(0, f.Nanoseconds())
}

// wrapTunnelAsEthernet encapsula um pacote IP (sem L2) em um frame Ethernet sintético
// para manter consistência com DLT_EN10MB na exibição e na exportação .pcap.
func wrapTunnelAsEthernet(ip []byte) []byte {
	et := uint16(0x0800)
	if len(ip) > 0 && ip[0]>>4 == 6 {
		et = 0x86dd
	}
	out := make([]byte, 14+len(ip))
	binary.BigEndian.PutUint16(out[12:14], et)
	copy(out[14:], ip)
	return out
}

// parseNDIS1001Event extrai e remonta fragmentos do evento 1001 do provider
// Microsoft-Windows-NDIS-PacketCapture. Retorna o frame completo (quando disponível)
// e ok=true quando um pacote inteiro foi concluído.
func parseNDIS1001Event(ud []byte, kw uint64, targetIfIndex uint32, reasm *[]byte, reasmIf *uint32, reasmTunnel *bool) ([]byte, bool) {
	if len(ud) < 12 {
		return nil, false
	}
	miniportIf := binary.LittleEndian.Uint32(ud[0:4])
	lowerIf := binary.LittleEndian.Uint32(ud[4:8])
	fragSize := int(binary.LittleEndian.Uint32(ud[8:12]))
	if fragSize <= 0 || 12+fragSize > len(ud) {
		return nil, false
	}
	if targetIfIndex != 0 && miniportIf != targetIfIndex && lowerIf != targetIfIndex {
		return nil, false
	}
	frag := ud[12 : 12+fragSize]
	isStart := kw&ndisKwPacketStart != 0
	isEnd := kw&ndisKwPacketEnd != 0
	isTunnel := kw&ndisKwTunnel != 0

	// Caso mais comum: pacote cabe em um único evento.
	if (isStart && isEnd) || (!isStart && !isEnd && len(*reasm) == 0) {
		var frame []byte
		if isTunnel {
			frame = wrapTunnelAsEthernet(frag)
		} else {
			frame = make([]byte, len(frag))
			copy(frame, frag)
		}
		return frame, true
	}

	if isStart {
		*reasm = (*reasm)[:0]
		*reasmIf = miniportIf
		*reasmTunnel = isTunnel
	} else if *reasmIf != miniportIf {
		// Fragmento fora de ordem / de outra interface.
		return nil, false
	}

	if len(*reasm)+len(frag) <= snapLen {
		*reasm = append(*reasm, frag...)
	} else if len(*reasm) < snapLen {
		*reasm = append(*reasm, frag[:snapLen-len(*reasm)]...)
	}

	if isEnd {
		var frame []byte
		if *reasmTunnel {
			frame = wrapTunnelAsEthernet(*reasm)
		} else {
			frame = make([]byte, len(*reasm))
			copy(frame, *reasm)
		}
		*reasm = (*reasm)[:0]
		return frame, true
	}
	return nil, false
}

/* ---------- Fonte capSource baseada em ETW ---------- */

type etwPacket struct {
	data []byte
	ts   time.Time
}

type etwSource struct {
	targetIfIndex uint32
	sessionHandle uintptr
	traceHandle   uintptr
	sessionName   *uint16

	ch       chan etwPacket
	stopCh   chan struct{}
	procDone chan struct{}
	stopOnce sync.Once
	closed   atomic.Bool
	dropped  atomic.Uint64

	// Estado de remontagem de fragmentos (acessado apenas pela thread do ProcessTrace).
	reasm       []byte
	reasmIf     uint32
	reasmTunnel bool
}

func (s *etwSource) handleNDIS1001(ud []byte, kw uint64, ts time.Time) {
	if s.closed.Load() {
		return
	}
	frame, ok := parseNDIS1001Event(ud, kw, s.targetIfIndex, &s.reasm, &s.reasmIf, &s.reasmTunnel)
	if !ok || len(frame) == 0 {
		return
	}
	select {
	case s.ch <- etwPacket{data: frame, ts: ts}:
	default:
		s.dropped.Add(1)
	}
}

func newETWSessionProps() *etwSessionProps {
	p := &etwSessionProps{}
	p.props.Wnode.BufferSize = uint32(unsafe.Sizeof(*p))
	p.props.Wnode.ClientContext = 1 // QPC clock resolution
	p.props.Wnode.Flags = wnodeFlagTracedGUID
	p.props.BufferSize = 64
	p.props.MinimumBuffers = 8
	p.props.MaximumBuffers = 64
	p.props.LogFileMode = eventTraceRealTimeMode
	p.props.FlushTimer = 1
	p.props.LoggerNameOffset = uint32(unsafe.Sizeof(p.props))
	nameUTF16, _ := windows.UTF16FromString(etwSessionName)
	copy(p.name[:], nameUTF16)
	return p
}

func etwAvailable() bool { return true }

func openETW(ifIndex uint32) (capSource, int, error) {
	initETWCallback()
	namePtr, err := windows.UTF16PtrFromString(etwSessionName)
	if err != nil {
		return nil, 0, err
	}

	// Para qualquer sessão órfã anterior com o mesmo nome.
	stopProps := newETWSessionProps()
	_, _, _ = procControlTrc.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(stopProps)), eventTraceControlStop)

	props := newETWSessionProps()
	var sessHandle uintptr
	rc, _, _ := procStartTrace.Call(
		uintptr(unsafe.Pointer(&sessHandle)),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(props)),
	)
	if rc != 0 {
		if rc == uintptr(windows.ERROR_ACCESS_DENIED) {
			return nil, 0, errors.New("Sem permissão para iniciar captura nativa NDIS (ETW). Execute o programa como Administrador.")
		}
		return nil, 0, fmt.Errorf("StartTraceW (NDIS-PacketCapture) falhou: %w", syscall.Errno(rc))
	}

	// Ativa Microsoft-Windows-NDIS-PacketCapture na sessão.
	rc, _, _ = procEnableTrc2.Call(
		sessHandle,
		uintptr(unsafe.Pointer(&ndisCapGUID)),
		eventControlCodeEnable,
		traceLevelInfo,
		^uintptr(0), // MatchAnyKeyword: todos os tipos de pacote (Ethernet, Wi-Fi, Tunnel, VMSwitch)
		0,
		0,
		0,
	)
	if rc != 0 {
		_, _, _ = procControlTrc.Call(sessHandle, 0, uintptr(unsafe.Pointer(newETWSessionProps())), eventTraceControlStop)
		return nil, 0, fmt.Errorf("EnableTraceEx2 (NDIS-PacketCapture) falhou: %w", syscall.Errno(rc))
	}

	s := &etwSource{
		targetIfIndex: ifIndex,
		sessionHandle: sessHandle,
		sessionName:   namePtr,
		ch:            make(chan etwPacket, 4096),
		stopCh:        make(chan struct{}),
		procDone:      make(chan struct{}),
	}
	activeETW.Store(s)

	var logFile eventTraceLogfileW
	logFile.LoggerName = namePtr
	logFile.ProcessTraceMode = eventTraceRealTimeMode | processTraceModeEventRc
	logFile.EventRecordCallback = etwCallbackPtr

	th, _, lastErr := procOpenTrace.Call(uintptr(unsafe.Pointer(&logFile)))
	runtime.KeepAlive(namePtr)
	const invalidTraceHandle = ^uintptr(0)
	if th == invalidTraceHandle {
		activeETW.CompareAndSwap(s, nil)
		_, _, _ = procEnableTrc2.Call(sessHandle, uintptr(unsafe.Pointer(&ndisCapGUID)), eventControlCodeDisable, 0, 0, 0, 0, 0)
		_, _, _ = procControlTrc.Call(sessHandle, 0, uintptr(unsafe.Pointer(newETWSessionProps())), eventTraceControlStop)
		return nil, 0, fmt.Errorf("OpenTraceW (NDIS-PacketCapture) falhou: %v", lastErr)
	}
	s.traceHandle = th

	go func() {
		defer close(s.procDone)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		h := s.traceHandle
		_, _, _ = procProcessTrc.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	}()

	return s, linkEthernet, nil
}

func (s *etwSource) Read(buf []byte) (int, int, time.Time, error) {
	select {
	case <-s.stopCh:
		return 0, 0, time.Time{}, io.EOF
	case pkt := <-s.ch:
		n := copy(buf, pkt.data)
		return n, len(pkt.data), pkt.ts, nil
	case <-s.procDone:
		select {
		case pkt := <-s.ch:
			n := copy(buf, pkt.data)
			return n, len(pkt.data), pkt.ts, nil
		default:
			return 0, 0, time.Time{}, io.EOF
		}
	case <-time.After(150 * time.Millisecond):
		return 0, 0, time.Time{}, nil
	}
}

func (s *etwSource) Stats() (capStats, bool) {
	drops := s.dropped.Load()
	if s.sessionHandle != 0 && !s.closed.Load() {
		q := newETWSessionProps()
		rc, _, _ := procControlTrc.Call(s.sessionHandle, 0, uintptr(unsafe.Pointer(q)), eventTraceControlQuery)
		if rc == 0 {
			drops += uint64(q.props.EventsLost) + uint64(q.props.RealTimeBuffersLost)
		}
	}
	return capStats{KernelDrop: drops}, true
}

func (s *etwSource) Interrupt() {
	s.stopOnce.Do(func() {
		s.closed.Store(true)
		close(s.stopCh)
		if s.sessionHandle != 0 {
			_, _, _ = procEnableTrc2.Call(s.sessionHandle, uintptr(unsafe.Pointer(&ndisCapGUID)), eventControlCodeDisable, 0, 0, 0, 0, 0)
			_, _, _ = procControlTrc.Call(s.sessionHandle, 0, uintptr(unsafe.Pointer(newETWSessionProps())), eventTraceControlStop)
		}
		if s.traceHandle != 0 {
			_, _, _ = procCloseTrace.Call(s.traceHandle)
		}
	})
}

func (s *etwSource) Close() error {
	s.Interrupt()
	select {
	case <-s.procDone:
	case <-time.After(3 * time.Second):
	}
	activeETW.CompareAndSwap(s, nil)
	return nil
}
