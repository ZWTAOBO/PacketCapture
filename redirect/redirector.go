//go:build windows

package redirect

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	packetBufSize      = 65535
	dllDefaultName     = "WinDivert64.dll"
	pidRefreshEvery    = 5 * time.Second
	tcpTableRefresh    = 1 * time.Second
	natCleanupEvery    = 60 * time.Second
)



// natEntry tracks a redirected TCP connection.
type natEntry struct {
	origDstIP   [4]byte
	origDstPort uint16
	created     time.Time
}

// Redirector redirects TCP traffic from a target process to a local proxy
// using full bidirectional NAT via WinDivert.
type Redirector struct {
	processName string
	httpProxy   string
	tlsProxy    string
	dllPath     string

	proxyIP  [4]byte
	httpPort atomic.Uint32
	tlsPort  atomic.Uint32

	hOutbound uintptr
	hInbound  uintptr

	targetPIDs map[uint32]struct{}
	pidMu      sync.RWMutex

	tcpTable *cachedTCPTable

	natMu sync.RWMutex
	nat   map[string]*natEntry

	cancel context.CancelFunc
	wg     sync.WaitGroup

	dllLoaded bool
	started   bool
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func New(processName, httpProxy, tlsProxy, dllPath string) *Redirector {
	if dllPath == "" {
		dllPath = filepath.Join(exeDir(), dllDefaultName)
	}
	return &Redirector{
		processName: processName,
		httpProxy:   httpProxy,
		tlsProxy:    tlsProxy,
		dllPath:     dllPath,
		targetPIDs:  make(map[uint32]struct{}),
		tcpTable:    newCachedTCPTable(),
		nat:         make(map[string]*natEntry),
		proxyIP:     [4]byte{127, 0, 0, 1},
		httpPort:    atomic.Uint32{},
		tlsPort:     atomic.Uint32{},
	}
}

func (r *Redirector) Start() error {
	if r.started {
		return fmt.Errorf("redirector already started")
	}

	r.httpPort.Store(uint32(portFromAddr(r.httpProxy, 8080)))
	r.tlsPort.Store(uint32(portFromAddr(r.tlsProxy, 8081)))

	if err := LoadWinDivert(r.dllPath); err != nil {
		return fmt.Errorf("failed to load %s: %w\nDownload from: https://github.com/basil00/Divert/releases", r.dllPath, err)
	}
	r.dllLoaded = true

	// Detect the machine's LAN IP to use as the redirect target.
	// IMPORTANT: We must NOT use 127.0.0.1 here. WinDivert captures at
	// LAYER_NETWORK (after routing). If we redirect to 127.0.0.1, the
	// reinjected packet has already passed routing — it goes to the
	// physical NIC and is dropped as a martian packet (RFC 1122 §3.2.1.3).
	// Using the LAN IP, the packet goes out the NIC, loops back as
	// inbound, and reaches the proxy normally.
	lanIP := detectLANIP()
	r.proxyIP = lanIP

	r.refreshPIDs()
	go r.tcpTable.refresh() // async warm-up — never block startup on netstat
	// Loopback (127.0.0.1) excluded to avoid interfering with Web UI
	// and other local services.
	//
	// In the same loop we handle TWO cases:
	//   1. Proxy responses (src=*:8080/8081) → rewrite src to
	//      original destination IP:port (NAT reverse)
	//   2. Other traffic → identify target process via TCP table,
	//      redirect to proxy
	h, err := Open("outbound and tcp and ip.DstAddr != 127.0.0.1",
		WindivertLayerNetwork, 0, 0)
	if err != nil {
		r.cleanup()
		return fmt.Errorf("failed to open WinDivert(outbound): %w\n\nPossible fixes:\n"+
			"  1. Run this program AS ADMINISTRATOR (first run installs the WinDivert driver)\n"+
			"  2. Make sure WinDivert64.dll is the correct version for your OS (x64)\n"+
			"  3. Download the latest WinDivert from: https://github.com/basil00/Divert/releases\n"+
			"  4. Reboot after first admin run to complete driver installation", err)
	}
	r.hOutbound = h
	r.hInbound = 0 // single-handle mode, hInbound unused
	SetParam(h, WindivertParamQueueLen, 16384)
	SetParam(h, WindivertParamQueueTime, 4096)

	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel

	r.wg.Add(4)
	go r.processOutbound(ctx)
	go r.natCleanupLoop(ctx)
	go r.pidRefreshLoop(ctx)
	go r.tcpTableRefreshLoop(ctx)

	r.started = true
	fmt.Printf("劫持目标: %s → HTTP:%d TLS:%d\n",
		r.processName, r.httpPort.Load(), r.tlsPort.Load())
	return nil
}

func (r *Redirector) Stop() {
	if !r.started {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()

	if r.hOutbound != 0 {
		Shutdown(r.hOutbound)
		r.hOutbound = 0
	}
	r.cleanup()
	r.started = false
	log.Printf("[redirect] 已停止")
}

func (r *Redirector) cleanup() {
	if r.dllLoaded {
		UnloadWinDivert()
		r.dllLoaded = false
	}
}

func (r *Redirector) processOutbound(ctx context.Context) {
	defer r.wg.Done()
	buf := make([]byte, packetBufSize)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		addr := &WindivertAddress{}
		n, err := Recv(r.hOutbound, buf, addr)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		packet := buf[:n]

		if n == 0 {
			continue
		}

		if !IsIPv4TCP(packet) {
			r.sendOutbound(packet, addr)
			continue
		}

		ihl := int(packet[ipVersionIhl]&0x0F) * 4
		if ihl < 20 || ihl+20 > len(packet) {
			r.sendOutbound(packet, addr)
			continue
		}

		// Read packet fields
		srcIP := packet[ipSrcAddr : ipSrcAddr+4]
		srcPort := uint16(packet[ihl+tcpSrcPort])<<8 | uint16(packet[ihl+tcpSrcPort+1])
		dstIP := packet[ipDstAddr : ipDstAddr+4]
		dstPort := uint16(packet[ihl+tcpDstPort])<<8 | uint16(packet[ihl+tcpDstPort+1])

		// ─────────────────────────────────────────────────────────
		// CASE 1: Proxy response (src=*:8080/8081)
		// Rewrite src back to original destination so the target
		// process sees packets from the real server, not the proxy.
		// We match by srcPort ONLY, because:
		//   - HTTP proxy (8080): goproxy sends from 127.0.0.1 when
		//     a local client connects, but from the LAN IP when a
		//     redirected target app connects.
		//   - TLS proxy (8081): transparent proxy always sends from
		//     the LAN IP (or whatever interface it bound to).
		// Checking srcIP would miss the LAN IP cases.
		// ─────────────────────────────────────────────────────────
		if srcPort == uint16(r.httpPort.Load()) || srcPort == uint16(r.tlsPort.Load()) {
			// Look up NAT by DESTINATION (target process IP:port)
			key := connKey(dstIP, dstPort)
			r.natMu.RLock()
			entry, ok := r.nat[key]
			r.natMu.RUnlock()
			if ok {
				log.Printf("[redirect] NAT reverse: %s → %s:%d",
					key, entry.origDstIP, entry.origDstPort)
				ModifySrc(packet, entry.origDstIP[:], entry.origDstPort)
			}
			// If no NAT entry, pass through (e.g., Web UI response)
			r.sendOutbound(packet, addr)
			continue
		}

		// ─────────────────────────────────────────────────────────
		// CASE 2: Target process traffic
		// Check if this connection is being NAT'd, or if it's a new
		// SYN from the target process that needs to be redirected.
		// ─────────────────────────────────────────────────────────
		key := connKey(srcIP, srcPort)
		r.natMu.RLock()
		_, tracked := r.nat[key]
		r.natMu.RUnlock()

		if !tracked {
			isSyn := (packet[ihl+13] & 0x02) != 0
			if !isSyn {
				// Unknown non-SYN — pass through
				r.sendOutbound(packet, addr)
				continue
			}

			// Check if this SYN is from our target process.
			// First try the cached TCP table (fast path). On cache miss,
			// fall back to a direct GetExtendedTcpTable call (<1ms).
			// We avoid spawning netstat here (~100ms) to prevent packet drops.
			pid := r.tcpTable.lookup(srcPort)
			if pid == 0 {
				pid = lookupPID(srcPort)
			}
			if !r.isTargetPID(pid) {
				r.sendOutbound(packet, addr)
				continue
			}

			log.Printf("[redirect] TARGET: src=%.0d.%.0d.%.0d.%.0d:%d dst=%.0d.%.0d.%.0d.%.0d:%d pid=%d",
				srcIP[0], srcIP[1], srcIP[2], srcIP[3], srcPort,
				dstIP[0], dstIP[1], dstIP[2], dstIP[3], dstPort, pid)

			// New target connection — create NAT entry
			r.natMu.Lock()
			r.nat[key] = &natEntry{
				origDstPort: dstPort,
				created:     time.Now(),
			}
			copy(r.nat[key].origDstIP[:], dstIP)
			r.natMu.Unlock()
		}

		// Redirect to the local proxy
		targetPort := uint16(r.httpPort.Load())
		if dstPort == 443 {
			targetPort = uint16(r.tlsPort.Load())
		}
		ModifyDst(packet, r.proxyIP[:], targetPort)
		r.sendOutbound(packet, addr)
	}
}

func (r *Redirector) natCleanupLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(natCleanupEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.natMu.Lock()
			now := time.Now()
			for key, entry := range r.nat {
				if now.Sub(entry.created) > 2*natCleanupEvery {
					delete(r.nat, key)
				}
			}
			if len(r.nat) > 20000 {
				r.nat = make(map[string]*natEntry)
			}
			r.natMu.Unlock()
		}
	}
}

func (r *Redirector) tcpTableRefreshLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(tcpTableRefresh)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.tcpTable.refresh()
		}
	}
}

func (r *Redirector) pidRefreshLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(pidRefreshEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.refreshPIDs()
		}
	}
}

func (r *Redirector) refreshPIDs() {
	pids, err := findPIDsByName(r.processName)
	if err != nil {
		return
	}
	r.pidMu.Lock()
	defer r.pidMu.Unlock()
	for k := range r.targetPIDs {
		delete(r.targetPIDs, k)
	}
	for _, pid := range pids {
		r.targetPIDs[pid] = struct{}{}
	}
}

func (r *Redirector) isTargetPID(pid uint32) bool {
	r.pidMu.RLock()
	defer r.pidMu.RUnlock()
	_, ok := r.targetPIDs[pid]
	return ok
}

func (r *Redirector) TargetProcessPIDs() []uint32 {
	r.pidMu.RLock()
	defer r.pidMu.RUnlock()
	pids := make([]uint32, 0, len(r.targetPIDs))
	for pid := range r.targetPIDs {
		pids = append(pids, pid)
	}
	return pids
}

// ProxyIP returns the proxy IP address used for redirect targets.
func (r *Redirector) ProxyIP() string {
	return fmt.Sprintf("%d.%d.%d.%d", r.proxyIP[0], r.proxyIP[1], r.proxyIP[2], r.proxyIP[3])
}

func (r *Redirector) sendOutbound(packet []byte, addr *WindivertAddress) {
	if err := Send(r.hOutbound, packet, addr); err != nil {
		log.Printf("[redirect] 发送出站数据错误: %v", err)
	}
}

// ---- Helpers ----

func connKey(ip []byte, port uint16) string {
	return fmt.Sprintf("%d.%d.%d.%d:%d", ip[0], ip[1], ip[2], ip[3], port)
}

func isLocalhost(ip []byte) bool {
	return len(ip) >= 4 && ip[0] == 127
}

func portFromAddr(addr string, defaultPort uint16) uint16 {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return defaultPort
	}
	if p, err := net.LookupPort("tcp", portStr); err == nil {
		return uint16(p)
	}
	return defaultPort
}
