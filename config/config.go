package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Config holds all configurable parameters for PacketCapture.
// Zero values mean "not set" — ApplyCLI will not overwrite them.
type Config struct {
	Port             int    `json:"port"`
	MaxRequests      int    `json:"max_requests"`
	Redirect         string `json:"redirect"`
	RedirectHTTPPort int    `json:"redirect_http_port"`
	RedirectTLSPort  int    `json:"redirect_tls_port"`
	// LicenseServerURL overrides the built-in DefaultWorkerURL.
	// Allows users to point to a different license server without recompiling.
	LicenseServerURL string `json:"license_server_url"`

	// ConfigFile records the path of the loaded config file, if any.
	ConfigFile string `json:"-"`
}

// exeDir returns the directory of the current executable.
func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

// defaultConfig returns a Config with hard-coded defaults.
func defaultConfig() Config {
	return Config{
		Port:             8080,
		MaxRequests:      1000,
		RedirectHTTPPort: 0, // 0 表示未设置，main.go 中回退到 cfg.Port
		RedirectTLSPort:  8081,
	}
}

// LoadConfig searches for packetcap.json in the exe directory and the current
// working directory (in that order). If found, it parses and returns the
// config merged over hard defaults. If not found, returns default config.
func LoadConfig() Config {
	cfg := defaultConfig()

	// Search paths: exe dir first (portable), then working dir (development)
	paths := []string{
		filepath.Join(exeDir(), "packetcap.json"),
		"packetcap.json",
	}

	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var fileCfg Config
		// Strip UTF-8 BOM if present (PowerShell's Set-Content -Encoding UTF8 adds it)
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		if err := json.Unmarshal(data, &fileCfg); err != nil {
			fmt.Fprintf(os.Stderr, "警告: 配置文件 %s 解析错误: %v\n", p, err)
			continue
		}
		// Apply non-zero values from file over defaults
		if fileCfg.Port > 0 {
			cfg.Port = fileCfg.Port
		}
		if fileCfg.MaxRequests > 0 {
			cfg.MaxRequests = fileCfg.MaxRequests
		}
		if fileCfg.Redirect != "" {
			cfg.Redirect = fileCfg.Redirect
		}
		if fileCfg.RedirectHTTPPort > 0 {
			cfg.RedirectHTTPPort = fileCfg.RedirectHTTPPort
		}
		if fileCfg.RedirectTLSPort > 0 {
			cfg.RedirectTLSPort = fileCfg.RedirectTLSPort
		}
		if fileCfg.LicenseServerURL != "" {
			cfg.LicenseServerURL = fileCfg.LicenseServerURL
		}
		cfg.ConfigFile = p
		fmt.Println()
		fmt.Printf("配置文件: %s\n", p)
		fmt.Println()
		break // use first found
	}

	return cfg
}

// ApplyCLI overrides config fields with CLI values that were explicitly set.
// setFlags should contain the names of flags that the user explicitly passed.
func (cfg *Config) ApplyCLI(setFlags map[string]bool, cliPort, cliMaxRequests *int, cliRedirect *string, cliRedirectHTTPPort, cliRedirectTLSPort *int) {
	if cliPort != nil && setFlags["port"] {
		cfg.Port = *cliPort
	}
	if cliMaxRequests != nil && setFlags["max-requests"] {
		cfg.MaxRequests = *cliMaxRequests
	}
	if cliRedirect != nil && setFlags["redirect"] {
		cfg.Redirect = *cliRedirect
	}
	if cliRedirectHTTPPort != nil && setFlags["redirect-http-port"] {
		cfg.RedirectHTTPPort = *cliRedirectHTTPPort
	}
	if cliRedirectTLSPort != nil && setFlags["redirect-tls-port"] {
		cfg.RedirectTLSPort = *cliRedirectTLSPort
	}
}
