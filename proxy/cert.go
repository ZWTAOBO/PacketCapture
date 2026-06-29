package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// exeDir returns the directory of the current executable.
func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

var (
	caCertFile = filepath.Join(exeDir(), "certs", "packetcap-ca.pem")
	caKeyFile  = filepath.Join(exeDir(), "certs", "packetcap-ca.key")
)

// GenerateCA generates a self-signed CA certificate and saves it to disk.
// If the files already exist, it loads and returns them instead.
func GenerateCA() (*tls.Certificate, *x509.Certificate, error) {
	// If CA files exist, load them
	if _, err := os.Stat(caCertFile); err == nil {
		if _, err := os.Stat(caKeyFile); err == nil {
			return loadCA()
		}
	}

	// Generate CA key
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}

	// Generate CA certificate template
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	subjectKeyID := sha1.New()
	subjectKeyID.Write(key.N.Bytes())

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "PacketCapture CA",
			Organization: []string{"PacketCapture"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		SubjectKeyId:          subjectKeyID.Sum(nil),
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	// Ensure certs directory exists
	os.MkdirAll(filepath.Dir(caCertFile), 0755)

	// Save CA certificate
	certOut, err := os.Create(caCertFile)
	if err != nil {
		return nil, nil, fmt.Errorf("save CA cert: %w", err)
	}
	defer certOut.Close()
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	// Save CA key
	keyOut, err := os.Create(caKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("save CA key: %w", err)
	}
	defer keyOut.Close()
	pem.Encode(keyOut, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}

	fmt.Printf("[INFO] 已在 %s 生成 CA 证书\n", caCertFile)
	fmt.Println("[INFO] 运行 install-ca.bat 安装到系统信任区后可解密 HTTPS")
	fmt.Println("[INFO] 卸载请运行 uninstall-ca.bat")

	return tlsCert, cert, nil
}

func loadCA() (*tls.Certificate, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(caKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("decode CA key PEM")
	}
	_, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA key: %w", err)
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("load TLS key pair: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}

	return &tlsCert, cert, nil
}

// GenerateCert generates a TLS certificate for a given hostname signed by the CA.
func GenerateCert(caCert *x509.Certificate, caKey interface{}, hostname string) (*tls.Certificate, error) {
	// Generate leaf key
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	// Parse hostname to determine SANs
	hosts := strings.Split(hostname, ",")
	var dnsNames []string
	var ipAddresses []net.IP
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if ip := net.ParseIP(h); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"PacketCapture"},
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create leaf certificate: %w", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}

// Windows CryptoAPI constants for certificate store operations.
const (
	certStoreProvSystem         = 10
	certSystemStoreCurUser      = 0x00010000
	certSystemStoreLocalMachine = 0x00020000
	certStoreReadonlyFlag       = 0x00008000
	certEncodingType            = 0x0000FFFF // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
)

// IsCAInstalled checks whether the PacketCapture CA certificate is already
// installed in either the CurrentUser or LocalMachine trusted root store.
// Uses Windows CryptoAPI (crypt32.dll) directly — no external processes.
func IsCAInstalled() bool {
	crypt32 := syscall.NewLazyDLL("crypt32.dll")
	openStore := crypt32.NewProc("CertOpenStore")
	findCert := crypt32.NewProc("CertFindCertificateInStore")
	freeCert := crypt32.NewProc("CertFreeCertificateContext")
	closeStore := crypt32.NewProc("CertCloseStore")
	getName := crypt32.NewProc("CertGetNameStringW")

	storeName, _ := syscall.UTF16PtrFromString("Root")

	// Check both CurrentUser and LocalMachine root stores
	locations := []uintptr{
		certSystemStoreCurUser | certStoreReadonlyFlag,
		certSystemStoreLocalMachine | certStoreReadonlyFlag,
	}

	for _, flags := range locations {
		store, _, _ := openStore.Call(
			certStoreProvSystem,
			0,
			0,
			flags,
			uintptr(unsafe.Pointer(storeName)),
		)
		if store == 0 {
			continue
		}

		// Enumerate all certs and check subject manually via CertGetNameStringW
		// (CERT_FIND_SUBJECT_STR has unreliable string matching behavior)
		var prev uintptr
		for {
			cert, _, _ := findCert.Call(
				store,
				certEncodingType,
				0,
				0, // CERT_FIND_ANY
				0,
				prev,
			)
			if cert == 0 {
				break
			}
			prev = cert // prev freed by next findCert call automatically

			// Get subject display name (CERT_NAME_SIMPLE_DISPLAY_TYPE = 4)
			var buf [256]uint16
			ret, _, _ := getName.Call(cert, 4, 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if ret > 0 {
				name := syscall.UTF16ToString(buf[:ret])
				// CERT_NAME_SIMPLE_DISPLAY_TYPE can return either O ("PacketCapture")
				// or CN ("PacketCapture CA") depending on Windows version / locale.
				if strings.Contains(name, "PacketCapture") {
					// Found it — free the last context and close store
					freeCert.Call(cert)
					closeStore.Call(store, 0)
					return true
				}
			}
		}
		// Free last cert context if any
		if prev != 0 {
			freeCert.Call(prev)
		}
		closeStore.Call(store, 0)
	}

	return false
}

// InstallCertGuide returns instructions for installing the CA certificate on Windows.
func InstallCertGuide() string {
	return `=== CA 证书安装 ===

⚠ 安装此证书后，PacketCapture 可以解析您设备的 HTTPS 流量。
  请仅用于合法的开发调试目的，不要安装在不信任的环境中。

安装 PacketCapture CA 证书到 Windows：

方法一 — 使用安装脚本（推荐）:
  1. 双击 install-ca.bat（不需管理员权限）
  2. 输入 Y 确认

方法二 — 手动安装:
  1. 按 Win+R，输入 "certmgr.msc" 后回车
  2. 导航到 "受信任的根证书颁发机构" → "证书"
  3. 右键 → "所有任务" → "导入..."
  4. 浏览到 ` + caCertFile + `
  5. 完成向导

安装后即时生效，无需重启。
`
}
