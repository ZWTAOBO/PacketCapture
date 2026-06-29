package transparent

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"packetcap/proxy"
)

// Proxy is a transparent TLS MITM proxy. It accepts TCP connections, detects
// TLS vs plain HTTP, terminates TLS with on-the-fly certificate generation,
// and forwards decrypted HTTP to goproxy as explicit HTTP proxy requests.
type Proxy struct {
	caCert     *x509.Certificate
	caKey      interface{}
	proxyAddr  string // goproxy address, e.g., "127.0.0.1:8080"
	httpClient *http.Client
}

// New creates a new transparent proxy.
func New(caCert *x509.Certificate, caKey interface{}, proxyAddr string) *Proxy {
	return &Proxy{
		caCert:    caCert,
		caKey:     caKey,
		proxyAddr: proxyAddr,
		httpClient: &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(&url.URL{
					Scheme: "http",
					Host:   proxyAddr,
				}),
				TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
				DisableCompression: true,
				DisableKeepAlives:  true,
			},
			Timeout: 60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Serve starts the transparent proxy listener on the given addr.
// If the port is occupied, it falls back to an OS-assigned port.
// Returns the actual address it's listening on.
func (p *Proxy) Serve(addr string) (string, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		// Port in use — try OS-assigned port
		listener, err = net.Listen("tcp", ":0")
		if err != nil {
			return "", fmt.Errorf("无法找到可用端口: %w", err)
		}
		actual := listener.Addr().(*net.TCPAddr).Port
		log.Printf("[transparent] 端口 %s 被占用，已切换到端口 %d", addr, actual)
		addr = fmt.Sprintf(":%d", actual)
	}
	log.Printf("[transparent] 监听在 %s，转发到 goproxy %s", addr, p.proxyAddr)

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				continue
			}
			go p.handleConn(conn)
		}
	}()

	return addr, nil
}

// handleConn detects protocol and dispatches to the appropriate handler.
func (p *Proxy) handleConn(conn net.Conn) {
	defer conn.Close()

	// Read first byte for protocol detection
	header := make([]byte, 1)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, header); err != nil {
		log.Printf("[transparent] 连接处理: 读取首字节错误: %v", err)
		return
	}
	conn.SetReadDeadline(time.Time{})

	// Wrap connection to replay the first byte
	pc := &peekConn{Conn: conn, buf: header}

	log.Printf("[transparent] 接受来自 %s 的连接 (协议=%s)", conn.RemoteAddr(),
		map[bool]string{true: "TLS", false: "HTTP"}[header[0] == 0x16])

	if header[0] == 0x16 {
		// TLS ClientHello
		p.handleTLS(pc)
	} else {
		// Plain HTTP — forward through goproxy
		p.handleHTTP(pc, header[0])
	}
}

// handleTLS terminates TLS with MITM, reads decrypted HTTP requests,
// and forwards them to goproxy.
func (p *Proxy) handleTLS(conn net.Conn) {
	log.Printf("[transparent] TLS 处理开始")

	tlsConfig := &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			if info.ServerName == "" {
				return nil, fmt.Errorf("no SNI")
			}
			cert, err := proxy.GenerateCert(p.caCert, p.caKey, info.ServerName)
			if err != nil {
				return nil, fmt.Errorf("generate cert for %s: %w", info.ServerName, err)
			}
			return &tls.Config{
				Certificates: []tls.Certificate{*cert},
				NextProtos:   []string{"http/1.1"},
			}, nil
		},
	}

	tlsConn := tls.Server(conn, tlsConfig)
	// Set a 30-second deadline for the TLS handshake
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[transparent] TLS 握手错误来自 %s: %v", conn.RemoteAddr(), err)
		return
	}
	conn.SetDeadline(time.Time{})
	defer tlsConn.Close()

	sni := tlsConn.ConnectionState().ServerName
	if sni == "" {
		log.Printf("[transparent] TLS 握手成功来自 %s 但 SNI 为空", conn.RemoteAddr())
		return
	}

	// Read HTTP/1.x requests from the decrypted connection
	br := bufio.NewReader(tlsConn)
	for {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		req, err := http.ReadRequest(br)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			log.Printf("[transparent] 读取请求错误: %v", err)
			break
		}

		p.forwardRequest(tlsConn, req, sni)

		if req.Close {
			break
		}
	}
}

// handleHTTP reads a plain HTTP request and forwards it to goproxy.
func (p *Proxy) handleHTTP(conn net.Conn, firstByte byte) {
	br := bufio.NewReader(conn)

	// Read the first line to determine the method
	// We need to read the full request via http.ReadRequest
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	// Extract host from the request (relative URI = transparent mode)
	host := req.Host
	if host == "" {
		return
	}

	// Strip port from host for SNI-like functionality
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	p.forwardRequest(conn, req, host)
}

// forwardRequest sends the decrypted HTTP request through goproxy as an
// explicit HTTP proxy request, then relays the response back to the client.
func (p *Proxy) forwardRequest(conn net.Conn, req *http.Request, sni string) {
	// Build absolute URI for explicit HTTP proxy request
	scheme := "https"
	targetPort := "443"
	// If the original request has a non-standard port, use it
	if strings.Contains(req.Host, ":") {
		if _, port, err := net.SplitHostPort(req.Host); err == nil && port != "" {
			targetPort = port
		}
	}
	// For non-TLS HTTP (port 80), use http scheme
	if targetPort == "80" {
		scheme = "http"
	}

	targetURL := &url.URL{
		Scheme:   scheme,
		Host:     net.JoinHostPort(sni, targetPort),
		Opaque:   req.URL.Opaque,
		Path:     req.URL.Path,
		RawPath:  req.URL.RawPath,
		RawQuery: req.URL.RawQuery,
		Fragment: req.URL.Fragment,
	}

	proxyReq, err := http.NewRequest(req.Method, targetURL.String(), req.Body)
	if err != nil {
		log.Printf("[transparent] 转发请求: 新建请求错误: %v", err)
		return
	}

	// Copy headers
	for k, v := range req.Header {
		proxyReq.Header[k] = v
	}
	proxyReq.Host = sni

	log.Printf("[transparent] 转发: %s %s → 代理", proxyReq.Method, targetURL.String())

	// Send to goproxy
	resp, err := p.httpClient.Do(proxyReq)
	if err != nil {
		log.Printf("[transparent] 转发: 代理请求失败: %v", err)
		return
	}
	defer resp.Body.Close()

	log.Printf("[transparent] 转发: %s %s → %d", proxyReq.Method, targetURL.String(), resp.StatusCode)

	// Write response back to the client connection
	if err := resp.Write(conn); err != nil {
		log.Printf("[transparent] 写入响应: %v", err)
	}
}

// peekConn wraps a net.Conn to replay a buffered byte on the first Read.
type peekConn struct {
	net.Conn
	buf  []byte
	done bool
}

func (c *peekConn) Read(b []byte) (int, error) {
	if !c.done && len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		if len(c.buf) == 0 {
			c.done = true
		}
		return n, nil
	}
	return c.Conn.Read(b)
}


