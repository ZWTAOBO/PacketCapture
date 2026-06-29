//go:build windows

package redirect

import (
	"encoding/binary"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 API constants for GetExtendedTcpTable
const (
	tcpTableOwnerPidAll = 5 // TCP_TABLE_OWNER_PID_ALL

	// MIB_TCPROW_OWNER_PID layout (24 bytes):
	//   0: dwState       (DWORD)
	//   4: dwLocalAddr   (DWORD)
	//   8: dwLocalPort   (DWORD, network byte order, first 2 bytes used)
	//  12: dwRemoteAddr  (DWORD)
	//  16: dwRemotePort  (DWORD, network byte order)
	//  20: dwOwningPid   (DWORD)
)

var (
	modIphlpapi  = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
)

// tcpRowSize is sizeof(MIB_TCPROW_OWNER_PID) = 24 bytes:
//
//	DWORD dwState        (4)
//	DWORD dwLocalAddr    (4)
//	DWORD dwLocalPort    (4, network byte order)
//	DWORD dwRemoteAddr   (4)
//	DWORD dwRemotePort   (4, network byte order)
//	DWORD dwOwningPid    (4)
const tcpRowSize = 24

// cachedTCPTable caches a port→PID mapping, refreshed by running netstat.
// GetExtendedTcpTable is avoided because its row format varies unpredictably
// across Windows 10/11 builds, making struct parsing unreliable.
type cachedTCPTable struct {
	mu      sync.Mutex
	portPID map[uint16]uint32 // local port (host order) → PID
}

func newCachedTCPTable() *cachedTCPTable {
	return &cachedTCPTable{
		portPID: make(map[uint16]uint32),
	}
}

// refresh runs netstat -ano and builds port→PID mapping.
func (c *cachedTCPTable) refresh() {
	out, err := exec.Command("netstat.exe", "-ano", "-p", "TCP").Output()
	if err != nil {
		log.Printf("[tcpTable] netstat failed: %v", err)
		return
	}

	table := make(map[uint16]uint32, 128)
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		if !strings.HasPrefix(line, "  TCP") && !strings.HasPrefix(line, "TCP") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		localAddr := fields[1]
		var portStr string
		if strings.HasPrefix(localAddr, "[") {
			// IPv6: [::1]:port
			idx := strings.LastIndex(localAddr, "]:")
			if idx < 0 {
				continue
			}
			portStr = localAddr[idx+2:]
		} else {
			// IPv4: IP:port
			parts := strings.Split(localAddr, ":")
			if len(parts) < 2 {
				continue
			}
			portStr = parts[len(parts)-1]
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			continue
		}
		pid, err := strconv.ParseUint(fields[len(fields)-1], 10, 32)
		if err != nil {
			continue
		}
		table[uint16(port)] = uint32(pid)
	}

	c.mu.Lock()
	c.portPID = table
	c.mu.Unlock()
}

// lookup returns the PID for the given local port (host byte order).
// Returns 0 if not found (system ports, short-lived connections, etc.).
func (c *cachedTCPTable) lookup(port uint16) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.portPID[port]
}

// lookupPID is a direct fallback using GetExtendedTcpTable when the
// cached lookup misses. It makes a single Win32 API call (<1ms) instead
// of spawning netstat (~100ms). Returns 0 if the port is not found.
//
// GetExtendedTcpTable returns MIB_TCPROW_OWNER_PID entries where the
// local port is in network byte order. We match against the given
// host-byte-order port.
func lookupPID(port uint16) uint32 {
	// Get required buffer size (call with nil buffer to get size)
	var bufSize uint32
	procGetExtTcpTable.Call(0, uintptr(unsafe.Pointer(&bufSize)), 0, windows.AF_INET, tcpTableOwnerPidAll, 0)
	if bufSize == 0 {
		return 0
	}

	buf := make([]byte, bufSize)
	r1, _, _ := procGetExtTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufSize)),
		0, // bOrder = false
		windows.AF_INET,
		tcpTableOwnerPidAll,
		0,
	)
	if r1 != 0 { // NO_ERROR = 0
		return 0
	}

	// First 4 bytes = number of entries (DWORD)
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	portBE := make([]byte, 2)
	binary.BigEndian.PutUint16(portBE, port) // network byte order for comparison

	for i := uint32(0); i < numEntries; i++ {
		row := buf[4+int(i)*tcpRowSize:]
		if len(row) < tcpRowSize {
			break
		}
		// Local port at offset 8 (after dwState(4)+dwLocalAddr(4))
		if row[8] == portBE[0] && row[9] == portBE[1] {
			// Owner PID at offset 20
			return binary.LittleEndian.Uint32(row[20:24])
		}
	}
	return 0
}

// findPIDsByName returns all process IDs matching the given executable name.
// Matches case-insensitively; .exe extension is optional on both sides.
func findPIDsByName(name string) ([]uint32, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))

	if err := windows.Process32First(h, &pe); err != nil {
		return nil, err
	}

	name = strings.ToLower(strings.TrimSuffix(name, ".exe"))

	var pids []uint32
	for {
		exeFile := strings.ToLower(strings.TrimSuffix(windows.UTF16ToString(pe.ExeFile[:]), ".exe"))
		if exeFile == name {
			pids = append(pids, pe.ProcessID)
		}
		if err := windows.Process32Next(h, &pe); err != nil {
			break
		}
	}

	return pids, nil
}
