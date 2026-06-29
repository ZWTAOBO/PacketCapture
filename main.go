//go:build windows

package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"packetcap/config"
	"packetcap/license"
	"packetcap/proxy"
	"packetcap/redirect"
	"packetcap/storage"
	"packetcap/transparent"
	"packetcap/web"
)

func main() {
	port := flag.Int("port", 8080, "Proxy and web server port")
	maxRequests := flag.Int("max-requests", 1000, "Maximum number of captured requests in memory")
	redirectName := flag.String("redirect", "", "Process name to redirect (e.g., myapp.exe)")
	redirectHTTPPort := flag.Int("redirect-http-port", 8080, "Port for redirected HTTP traffic (same as -port by default)")
	redirectTLSPort := flag.Int("redirect-tls-port", 8081, "Port for redirected HTTPS/TLS traffic")
	flag.Parse()

	// Track which flags were explicitly set (not just default values)
	setFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	// Load config file, then apply CLI overrides
	cfg := config.LoadConfig()
	cfg.ApplyCLI(setFlags, port, maxRequests, redirectName, redirectHTTPPort, redirectTLSPort)

	// RedirectHTTPPort defaults to the main proxy port if not explicitly set
	if cfg.RedirectHTTPPort == 0 {
		cfg.RedirectHTTPPort = cfg.Port
	}

	addr := fmt.Sprintf(":%d", cfg.Port)

	// Author banner
	fmt.Println("╔══════════════════════════════════════════════════╗")
	fmt.Println("║           PacketCapture v1.0.0                   ║")
	fmt.Println("║         HTTP/HTTPS Packet Capture Tool           ║")
	fmt.Println("║                                                  ║")
	fmt.Println("║  作者: TAOBO                                     ║")
	fmt.Println("║  网站: https://zwtaobo.pages.dev                 ║")
	fmt.Println("╚══════════════════════════════════════════════════╝")
	fmt.Println("")

	// ─── License initialization ──────────────────────────────
	workerURL := os.Getenv("LICENSE_WORKER_URL")
	if workerURL == "" {
		workerURL = cfg.LicenseServerURL
	}
	lic := license.New(workerURL)
	fmt.Printf("License 服务器: %s\n", workerURL)

	// ─── Redirect gating (Pro feature) ───────────────────────
	if cfg.Redirect != "" {
		fmt.Println("═══════════════════════════════════════════════════════")
		fmt.Println("⚠  进程流量重定向会解密目标程序的所有 HTTPS 流量。")
		fmt.Println("   请确保您有权监控该程序的网络通信。")
		fmt.Println("   仅用于调试您自己开发的程序。")
		fmt.Println("═══════════════════════════════════════════════════════")
		if err := lic.Check(); err != nil || !lic.Can(license.FeatureRedirect) {
			fmt.Println("⚠ 授权验证失败（免费版不支持进程劫持），跳过 -redirect")
			cfg.Redirect = ""
		}
	}

	// ─── Free tier startup guide ────────────────────────────
	if err := lic.Check(); err == nil && lic.Tier() == "free" && cfg.Redirect == "" {
		fmt.Println("────────────────────────────────────────────")
		fmt.Println("🌐 手动设置代理（免费版）:")
		fmt.Println("   方式一：抓浏览器数据。需安装插件 SwitchyOmega → 设置HTTP 127.0.0.1:" + fmt.Sprintf("%d", cfg.Port))
		fmt.Println("   方式二: 抓所有数据（仅支持接受系统代理的软件）。Windows 设置 → 网络 → 代理 → 127.0.0.1:" + fmt.Sprintf("%d", cfg.Port))
		fmt.Println("   (注意: 不抓包时记得关掉系统代理)")
		fmt.Println()
		fmt.Println("🔥 指定软件劫持进程 (Pro 付费版): packetcap.exe -redirect 进程名.exe")
		fmt.Printf("🏆 了解升级到 Pro 地址: %s\n", lic.PurchaseURL())
		fmt.Println("────────────────────────────────────────────")
		fmt.Println()
	}

	// Step 1: Generate/load CA certificate
	caTLS, caCert, err := proxy.GenerateCA()
	if err != nil {
		log.Fatalf("CA 证书生成失败: %v", err)
	}

	// Step 2: Create request store
	store := storage.NewRequestStore(cfg.MaxRequests)

	// Step 3: Create proxy recorder
	recorder := &proxy.Recorder{
		OnRequest: func(record *storage.RequestRecord) {
			store.Add(record)
		},
		OnResponse: func(record *storage.RequestRecord) {
			store.NotifyResponse(record)
		},
		Lic: lic,
	}

	// Step 4: Create MITM proxy
	p, err := proxy.New(caTLS, caCert, recorder)
	if err != nil {
		log.Fatalf("代理创建失败: %v", err)
	}

	// Step 5: Create web server
	ws := web.NewServer(store, lic, recorder)

	// Shutdown channel for /api/shutdown endpoint
	shutdownCh := make(chan struct{}, 1)
	ws.API.SetShutdownCh(shutdownCh)
	go func() {
		<-shutdownCh
		fmt.Println("\n正在关闭...")
		os.Exit(0)
	}()

	// Step 6: Combined handler — routes web UI vs proxy traffic
	webHandler := ws.Handler()
	combined := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CONNECT = HTTPS proxy tunnel -> proxy
		if r.Method == http.MethodConnect {
			p.Handler().ServeHTTP(w, r)
			return
		}

		// Absolute URI = HTTP proxy request -> proxy
		if r.URL.IsAbs() {
			p.Handler().ServeHTTP(w, r)
			return
		}

		// Redirected HTTP traffic: relative URI with non-local Host → proxy
		// goproxy requires an absolute URL for proxy forwarding, so we
		// reconstruct it from the Host header.
		if r.Host != "" && !strings.HasPrefix(r.Host, "localhost") &&
			!strings.HasPrefix(r.Host, "127.0.0.1") {
			r.URL.Scheme = "http"
			r.URL.Host = r.Host
			p.Handler().ServeHTTP(w, r)
			return
		}

		// API paths → web server
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/events" {
			webHandler.ServeHTTP(w, r)
			return
		}

		// Everything else → try web server (SPA handles unknown paths)
		webHandler.ServeHTTP(w, r)
	})

	// Print certificate info and install guide (only if not already installed)
	exePath, _ := os.Executable()
	if !proxy.IsCAInstalled() {
		certFile := filepath.Join(filepath.Dir(exePath), "certs", "packetcap-ca.pem")
		fmt.Printf("生成本地证书: %s\n\n", certFile)
		fmt.Print(proxy.InstallCertGuide())
	}

	// Step 7: Start traffic redirector (optional)
	if cfg.Redirect != "" {
		startRedirect(cfg.Redirect, cfg.RedirectHTTPPort, cfg.RedirectTLSPort, "", caTLS, caCert)
	}

	// Step 8: Signal handling for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\n正在关闭...")
		os.Exit(0)
	}()

	// Start combined server — auto-fallback to next available port
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		// Port in use — try OS-assigned port
		listener, err = net.Listen("tcp", ":0")
		if err != nil {
			log.Fatalf("无法找到可用端口: %v", err)
		}
		cfg.Port = listener.Addr().(*net.TCPAddr).Port
		addr = fmt.Sprintf(":%d", cfg.Port)
		log.Printf("端口被占用，已切换到端口 %d", cfg.Port)
		log.Printf("请相应修改代理设置和访问地址")
	}
	log.Printf("浏览器打开地址，启动在 http://localhost:%d", cfg.Port)
	if err := http.Serve(listener, combined); err != nil {
		log.Fatalf("服务器错误: %v", err)
	}
}

func startRedirect(processName string, httpPort, tlsPort int, dllPath string, caTLS *tls.Certificate, caCert *x509.Certificate) {
	httpProxy := fmt.Sprintf("127.0.0.1:%d", httpPort)
	tlsProxy := fmt.Sprintf(":%d", tlsPort)

	// Start transparent TLS proxy FIRST to get the actual listening port
	// (may be different if the configured port is occupied — auto-fallback).
	tp := transparent.New(caCert, caTLS.PrivateKey, httpProxy)
	actualTLSAddr, err := tp.Serve(tlsProxy)
	if err != nil {
		log.Printf("[transparent] TLS 代理启动失败: %v", err)
		return
	}
	if actualTLSAddr != tlsProxy {
		_, tlsPortStr, _ := net.SplitHostPort(actualTLSAddr)
		if p, err := net.LookupPort("tcp", tlsPortStr); err == nil {
			tlsPort = p
			tlsProxy = actualTLSAddr
		}
	}

	// Then start WinDivert traffic redirector with the correct TLS address.
	rd := redirect.New(processName, httpProxy, tlsProxy, dllPath)
	if err := rd.Start(); err != nil {
		log.Fatalf("[redirect] 启动失败: %v", err)
	}

	lanIP := rd.ProxyIP()
	fmt.Printf("劫持: %s → %s:%d / %s:%d\n", processName, lanIP, httpPort, lanIP, tlsPort)
	fmt.Printf("TLS 代理 (用于劫持的 HTTPS): http://%s:%d\n\n", lanIP, tlsPort)
}
