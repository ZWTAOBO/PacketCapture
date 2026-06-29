//go:build windows

package redirect

import (
	"fmt"
	"log"
	"net"
)

// detectLANIP returns the machine's primary LAN IPv4 address.
// Strategy:
//  1. Open a UDP socket to determine the outbound interface IP.
//     This is the most reliable method — it gives us the IP that
//     the system routing table chooses for external traffic.
//     (The socket is opened but no data is actually sent.)
//  2. Fallback: iterate non-loopback, non-link-local interfaces.
//
// The returned IP is used as the WinDivert redirect target. It MUST
// be on a real (physical) interface that supports NIC loopback, NOT
// a virtual adapter (VPN, VM, WSL) that may not loop back packets.
func detectLANIP() [4]byte {
	// Strategy 1: Determine outbound interface IP via UDP route resolution.
	// This picks the actual interface used for internet traffic.
	if ip := detectViaUDP(); ip != nil {
		log.Printf("[redirect] detectLANIP: using %s (via UDP route)", fmtIP(*ip))
		return *ip
	}

	// Strategy 2: Scan interfaces, preferring physical ones.
	if ip := scanInterfaces(); ip != nil {
		log.Printf("[redirect] detectLANIP: using %s (via interface scan)", fmtIP(*ip))
		return *ip
	}

	log.Printf("[redirect] detectLANIP: no suitable IPv4 found, falling back to 127.0.0.1")
	return [4]byte{127, 0, 0, 1}
}

// detectViaUDP opens a UDP "connection" to resolve the outbound route.
// net.Dial("udp", ...) resolves the route without sending any packets.
func detectViaUDP() *[4]byte {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return nil
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	ipv4 := localAddr.IP.To4()
	if ipv4 == nil {
		return nil
	}
	var result [4]byte
	copy(result[:], ipv4)
	return &result
}

// scanInterfaces enumerates network interfaces and returns the best
// suitable non-loopback, non-link-local IPv4 address, preferring
// physical interfaces (WiFi, Ethernet) over virtual ones.
func scanInterfaces() *[4]byte {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	// Virtual interface name keywords (lowercase)
	virtualKeywords := []string{
		"virtual", "vpn", "vmware", "vbox", "hyper-v",
		"vEthernet", "veth", "docker", "hamachi",
		"tunnel", "wgcf", "zerotier", "tailscale",
		"cloudflare", "nordlynx",
	}

	bestIP := (*[4]byte)(nil)
	bestScore := -1

	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		// Determine if this is likely a virtual interface
		isVirtual := false
		nameLower := toLower(iface.Name)
		for _, kw := range virtualKeywords {
			if contains(nameLower, kw) {
				isVirtual = true
				break
			}
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ipv4 := ipnet.IP.To4()
			if ipv4 == nil {
				continue
			}
			// Skip link-local (169.254.x.x)
			if ipv4[0] == 169 && ipv4[1] == 254 {
				continue
			}

			// Score: prefer physical interfaces, prefer common LAN ranges
			score := 0
			if !isVirtual {
				score += 10
			}
			// Prefer common private LAN ranges
			if ipv4[0] == 192 && ipv4[1] == 168 {
				score += 5
			} else if ipv4[0] == 10 {
				score += 4
			} else if ipv4[0] == 172 && ipv4[1] >= 16 && ipv4[1] <= 31 {
				score += 3
			}
			// Prefer interfaces with broadcast support (more likely physical)
			if iface.Flags&net.FlagBroadcast != 0 {
				score += 1
			}

			if score > bestScore {
				var result [4]byte
				copy(result[:], ipv4)
				bestIP = &result
				bestScore = score
			}
		}
	}

	return bestIP
}

func fmtIP(ip [4]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
}

// toLower converts a string to lowercase.
func toLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}

// contains reports whether substr is within s.
func contains(s, substr string) bool {
	return len(s) >= len(substr) && findSubstring(s, substr) >= 0
}

// findSubstring returns the index of substr in s, or -1 if not found.
func findSubstring(s, substr string) int {
	if len(substr) == 0 {
		return 0
	}
	if len(substr) > len(s) {
		return -1
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			if s[i+j] != substr[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
