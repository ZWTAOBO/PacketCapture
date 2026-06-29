//go:build windows

package redirect

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinDivert constants
const (
	WindivertLayerNetwork = 0
	WindivertLayerFlow    = 2

	WindivertParamQueueLen  = 0
	WindivertParamQueueTime = 1
	WindivertParamQueueSize = 2
)

// WindivertAddress is the WINDIVERT_ADDRESS structure (80 bytes).
//
// Actual C layout for NETWORK layer:
//   Offset 0:  Timestamp (INT64)     8 bytes
//   Offset 8:  Layer/Event/flags     4 bytes (bitfield)
//   Offset 12: Reserved2             4 bytes
//   Offset 16: IfIdx (union start)   4 bytes
//   Offset 20: SubIfIdx              4 bytes
//   Offset 24: (rest of 64-byte union padding) 56 bytes
// Total: 80 bytes
//
// ProcessId is NOT available at NETWORK layer — it's only in FLOW/SOCKET layers.
// We use TCP table lookup instead (see process.go).
type WindivertAddress struct {
	Timestamp int64
	_         uint32   // Layer/Event/flags bitfield
	_         uint32   // Reserved2
	IfIdx     uint32   // union (NETWORK)
	SubIfIdx  uint32   // union (NETWORK)
	_         [56]byte // rest of 64-byte union padding
}

var (
	modWinDivert *windows.DLL

	procOpen     *windows.Proc
	procRecv     *windows.Proc
	procSend     *windows.Proc
	procShutdown *windows.Proc
	procSetParam *windows.Proc
)

// LoadWinDivert loads the WinDivert DLL and finds required function addresses.
func LoadWinDivert(dllPath string) error {
	var err error
	modWinDivert, err = windows.LoadDLL(dllPath)
	if err != nil {
		return fmt.Errorf("failed to load %s: %w", dllPath, err)
	}

	procOpen, _ = modWinDivert.FindProc("WinDivertOpen")
	procRecv, _ = modWinDivert.FindProc("WinDivertRecv")
	procSend, _ = modWinDivert.FindProc("WinDivertSend")
	procShutdown, _ = modWinDivert.FindProc("WinDivertShutdown")
	procSetParam, _ = modWinDivert.FindProc("WinDivertSetParam")
	return nil
}

// UnloadWinDivert releases the WinDivert DLL.
func UnloadWinDivert() {
	if modWinDivert != nil {
		modWinDivert.Release()
	}
}

// Open opens a new WinDivert handle with the given filter.
func Open(filter string, layer int, priority int16, flags uint64) (uintptr, error) {
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	ret, _, callErr := procOpen.Call(
		uintptr(unsafe.Pointer(f)),
		uintptr(layer),
		uintptr(priority),
		uintptr(flags),
	)
	if ret == 0 || ret == ^uintptr(0) {
		if callErr != nil {
			return 0, callErr
		}
		return 0, fmt.Errorf("WinDivertOpen returned invalid handle")
	}
	return ret, nil
}

// Recv receives a packet from WinDivert. Returns the number of bytes received.
func Recv(handle uintptr, packet []byte, addr *WindivertAddress) (int, error) {
	if len(packet) == 0 {
		return 0, fmt.Errorf("packet buffer is empty")
	}
	var recvLen int
	ret, _, callErr := procRecv.Call(
		handle,
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if ret == 0 {
		if callErr != nil {
			return 0, callErr
		}
		return 0, fmt.Errorf("WinDivertRecv failed")
	}
	if handle == 0 {
		return 0, fmt.Errorf("invalid WinDivert handle (0)")
	}
	return recvLen, nil
}

// Send sends a packet via WinDivert.
func Send(handle uintptr, packet []byte, addr *WindivertAddress) error {
	if len(packet) == 0 {
		return nil // nothing to send
	}
	if handle == 0 {
		return fmt.Errorf("cannot send: WinDivert handle is 0")
	}
	var sendLen int
	ret, _, callErr := procSend.Call(
		handle,
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if ret == 0 {
		if callErr != nil {
			return callErr
		}
		return fmt.Errorf("WinDivertSend failed")
	}
	return nil
}

// Shutdown closes a WinDivert handle.
func Shutdown(handle uintptr) error {
	if handle == 0 {
		return nil
	}
	ret, _, callErr := procShutdown.Call(handle, 0)
	if ret == 0 {
		if callErr != nil {
			return callErr
		}
		return fmt.Errorf("WinDivertShutdown failed")
	}
	return nil
}

// SetParam sets a WinDivert parameter value.
func SetParam(handle uintptr, param int, value uint64) error {
	if handle == 0 {
		return nil
	}
	ret, _, callErr := procSetParam.Call(
		handle,
		uintptr(param),
		uintptr(value),
	)
	if ret == 0 {
		if callErr != nil {
			return callErr
		}
		return fmt.Errorf("WinDivertSetParam failed")
	}
	return nil
}

// Packet header offsets (IPv4)
const (
	ipVersionIhl = 0  // 1 byte
	ipTotalLen   = 2  // 2 bytes
	ipChecksum   = 10 // 2 bytes
	ipSrcAddr    = 12 // 4 bytes
	ipDstAddr    = 16 // 4 bytes
)

// TCP header offsets (relative to TCP header start)
const (
	tcpSrcPort  = 0 // 2 bytes
	tcpDstPort  = 2 // 2 bytes
	tcpChecksum = 16
)

// IsIPv4TCP returns true if the packet is an IPv4 TCP packet.
func IsIPv4TCP(packet []byte) bool {
	if len(packet) < 20 {
		return false
	}
	if packet[ipVersionIhl]>>4 != 4 {
		return false
	}
	if packet[9] != 6 {
		return false
	}
	return true
}

// ModifyDst rewrites the destination IP and port in the packet.
// Returns the original destination (IP, port) for connection tracking.
func ModifyDst(packet []byte, dstIP []byte, dstPort uint16) (origIP []byte, origPort uint16) {
	ihl := int(packet[ipVersionIhl]&0x0F) * 4
	if ihl < 20 || ihl+20 > len(packet) {
		return nil, 0
	}

	origIP = make([]byte, 4)
	copy(origIP, packet[ipDstAddr:ipDstAddr+4])
	origPort = uint16(packet[ihl+tcpDstPort])<<8 | uint16(packet[ihl+tcpDstPort+1])

	copy(packet[ipDstAddr:ipDstAddr+4], dstIP[:4])

	packet[ihl+tcpDstPort] = byte(dstPort >> 8)
	packet[ihl+tcpDstPort+1] = byte(dstPort)

	binaryBigEndianPutUint16(packet[ipChecksum:ipChecksum+2], 0)
	ipSum := ipChecksum4(packet[:ihl])
	binaryBigEndianPutUint16(packet[ipChecksum:ipChecksum+2], ipSum)

	// Zero and recalculate TCP checksum. WinDivert auto-recalculates
	// checksums on Send, but some NICs or the TCP stack may drop
	// packets with invalid TCP checksums before WinDivert gets to
	// recalculate them (especially for self-addressed loopback
	// packets). Doing it explicitly is safer.
	tcpLen := int(packet[2])<<8 | int(packet[3])
	tcpStart := ihl
	tcpEnd := ihl + tcpLen - ihl
	if tcpEnd > len(packet) {
		tcpEnd = len(packet)
	}
	binaryBigEndianPutUint16(packet[tcpStart+tcpChecksum:tcpStart+tcpChecksum+2], 0)
	tcpSum := tcpChecksum4(packet, ihl, tcpStart, tcpEnd)
	binaryBigEndianPutUint16(packet[tcpStart+tcpChecksum:tcpStart+tcpChecksum+2], tcpSum)

	return origIP, origPort
}

// ModifySrc rewrites the source IP and port in the packet (for inbound NAT).
func ModifySrc(packet []byte, srcIP []byte, srcPort uint16) {
	ihl := int(packet[ipVersionIhl]&0x0F) * 4
	if ihl < 20 || ihl+20 > len(packet) {
		return
	}

	copy(packet[ipSrcAddr:ipSrcAddr+4], srcIP[:4])

	packet[ihl+tcpSrcPort] = byte(srcPort >> 8)
	packet[ihl+tcpSrcPort+1] = byte(srcPort)

	binaryBigEndianPutUint16(packet[ipChecksum:ipChecksum+2], 0)
	ipSum := ipChecksum4(packet[:ihl])
	binaryBigEndianPutUint16(packet[ipChecksum:ipChecksum+2], ipSum)

	// Recalculate TCP checksum (see ModifyDst for rationale).
	tcpLen := int(packet[2])<<8 | int(packet[3])
	tcpStart := ihl
	tcpEnd := ihl + tcpLen - ihl
	if tcpEnd > len(packet) {
		tcpEnd = len(packet)
	}
	binaryBigEndianPutUint16(packet[tcpStart+tcpChecksum:tcpStart+tcpChecksum+2], 0)
	tcpSum := tcpChecksum4(packet, ihl, tcpStart, tcpEnd)
	binaryBigEndianPutUint16(packet[tcpStart+tcpChecksum:tcpStart+tcpChecksum+2], tcpSum)
}

// tcpChecksum4 computes the TCP checksum including the pseudo-header
// (src IP, dst IP, protocol=6, TCP segment length). The caller must
// have zeroed the TCP checksum field before calling.
func tcpChecksum4(packet []byte, ihl, tcpStart, tcpEnd int) uint16 {
	tcpSegLen := tcpEnd - tcpStart
	pseudoLen := 12 + tcpSegLen

	// Build pseudo-header + TCP segment in a contiguous buffer.
	// For performance we could compute in-place if needed.
	buf := make([]byte, pseudoLen)
	copy(buf[0:4], packet[ipSrcAddr:ipSrcAddr+4])   // src IP
	copy(buf[4:8], packet[ipDstAddr:ipDstAddr+4])   // dst IP
	buf[8] = 0                                          // zero
	buf[9] = 6                                          // protocol (TCP)
	buf[10] = byte(tcpSegLen >> 8)                      // TCP segment length
	buf[11] = byte(tcpSegLen)
	copy(buf[12:], packet[tcpStart:tcpEnd])             // TCP segment

	return ipChecksum4(buf)
}

func ipChecksum4(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func binaryBigEndianPutUint16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}
