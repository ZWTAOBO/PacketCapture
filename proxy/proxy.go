package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"image"
	_ "image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/elazarl/goproxy"
	"golang.org/x/image/draw"
	"golang.org/x/image/webp"

	"packetcap/license"
	"packetcap/storage"
)

const maxThumbWidth = 200

const maxBodySize = 1 * 1024 * 1024

type Recorder struct {
	OnRequest    func(record *storage.RequestRecord)
	OnResponse   func(record *storage.RequestRecord)
	requestCount atomic.Int32
	Lic          *license.License
}

// ResetRequestCount resets the request counter so the free tier can
// continue recording after the user clears the list.
func (r *Recorder) ResetRequestCount() {
	r.requestCount.Store(0)
}

type Proxy struct {
	server   *goproxy.ProxyHttpServer
	recorder *Recorder
}

func New(caTLS *tls.Certificate, caCert *x509.Certificate, recorder *Recorder) (*Proxy, error) {
	p := &Proxy{
		server:   goproxy.NewProxyHttpServer(),
		recorder: recorder,
	}
	p.server.Verbose = false

	// Build a custom ConnectAction using our CA certificates
	customAction := &goproxy.ConnectAction{
		Action:    goproxy.ConnectMitm,
		TLSConfig: goproxy.TLSConfigFromCA(caTLS),
	}

	// CONNECT handler: sets UserData so request handler can detect MITM
	p.server.OnRequest().HandleConnect(
		goproxy.FuncHttpsHandler(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
			record := storage.NewRequestRecord()
			record.IsHTTPS = true
			record.Scheme = "https"
			if h, _, err := netSplitHostPort(host); err == nil {
				host = h
			}
			record.Host = host
			record.URL = "https://" + host
			ctx.UserData = record
			return customAction, host
		}),
	)

	// Request handler: captures all HTTP requests (including MITM-decrypted HTTPS)
	p.server.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		if req == nil {
			return req, nil
		}

		// Capture request data
		record := captureRequest(req)

		// Check if this is an MITM-decrypted HTTPS request (UserData was set by CONNECT handler)
		if existing, ok := ctx.UserData.(*storage.RequestRecord); ok && existing.IsHTTPS {
			record.IsHTTPS = true
			record.Scheme = "https"
			record.Host = existing.Host
			if req.URL.Scheme == "" {
				record.URL = "https://" + req.Host + req.URL.RequestURI()
			}
		}

		ctx.UserData = record
		if p.recorder != nil && p.recorder.OnRequest != nil {
			p.recorder.OnRequest(record)
		}
		return req, nil
	})

	// Response handler: captures all HTTP responses (including MITM-decrypted)
	p.server.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil || ctx == nil {
			return resp
		}
		record, ok := ctx.UserData.(*storage.RequestRecord)
		if !ok || record == nil {
			return resp
		}

		// Check request count limit for free tier
		if p.recorder != nil && p.recorder.Lic != nil {
			if !p.recorder.Lic.Can(license.FeatureUnlimited) {
				count := p.recorder.requestCount.Load()
				if count >= int32(license.FreeRequestLimit) {
					if count == int32(license.FreeRequestLimit) {
						log.Println("免费版已达上限（20条），后续请求不再记录。购买 Pro 解锁。")
					}
					// Still proxy the request, just don't record it
					return resp
				}
			}
			p.recorder.requestCount.Add(1)
		}

		captureResponse(record, resp)
		if p.recorder != nil && p.recorder.OnResponse != nil {
			p.recorder.OnResponse(record)
		}
		return resp
	})

	return p, nil
}

func (p *Proxy) Handler() http.Handler {
	return p.server
}

func (p *Proxy) Start(addr string) error {
	fmt.Printf("代理监听在 %s\n", addr)
	return http.ListenAndServe(addr, p.server)
}

func captureRequest(req *http.Request) *storage.RequestRecord {
	record := storage.NewRequestRecord()
	scheme := req.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	record.Method = req.Method
	record.URL = req.URL.String()
	record.Scheme = scheme
	record.Host = req.Host
	record.Path = req.URL.Path
	record.Query = req.URL.RawQuery
	record.RequestHeaders = req.Header

	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err == nil {
			if len(body) > maxBodySize {
				record.RequestBody = string(body[:maxBodySize]) + "\n... [已截断]"
			} else {
				record.RequestBody = string(body)
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	return record
}

func captureResponse(record *storage.RequestRecord, resp *http.Response) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("[captureResponse] 异常恢复: %v\n", r)
		}
	}()
	if resp == nil {
		return
	}
	record.StatusCode = resp.StatusCode
	record.StatusText = storage.StatusText(resp.StatusCode)
	record.ResponseHeaders = resp.Header
	if ct, ok := resp.Header["Content-Type"]; ok && len(ct) > 0 {
		record.ContentType = ct[0]
	}
	if resp.Body != nil {
		body, err := io.ReadAll(resp.Body)
		if err == nil {
			// Decompress body before thumbnail generation / storage.
			// The original compressed body is still forwarded to the client
			// (resp.Body is replaced below with the original compressed bytes).
			// Go's http.Transport does NOT auto-decompress when the client
			// sends Accept-Encoding (browsers always do), so the raw body
			// from RoundTrip is still compressed.
			decoded := decompressBody(body, resp.Header)

			if thumbnail := makeThumbnail(decoded, record.ContentType); thumbnail != nil {
				record.ThumbnailData = thumbnail
				record.ResponseBody = ""
			} else {
				storeBody(record, decoded)
			}
			// Forward original compressed body to client (Content-Encoding header intact)
			resp.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	record.Duration = time.Since(record.Timestamp).Milliseconds()
}

// storeBody stores a response body with truncation to limit memory usage.
func storeBody(record *storage.RequestRecord, body []byte) {
	if len(body) > maxBodySize {
		record.ResponseBody = string(body[:maxBodySize]) + "\n... [truncated]"
	} else {
		record.ResponseBody = string(body)
	}
}

// decompressBody decompresses the response body if Content-Encoding is set.
// Go's http.Transport does not auto-decompress when the client (browser) sends
// Accept-Encoding, so we must handle it here for thumbnail generation.
func decompressBody(body []byte, headers http.Header) []byte {
	switch headers.Get("Content-Encoding") {
	case "gzip":
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		defer reader.Close()
		decoded, err := io.ReadAll(reader)
		if err != nil {
			return body
		}
		return decoded
	case "deflate":
		reader := flate.NewReader(bytes.NewReader(body))
		defer reader.Close()
		decoded, err := io.ReadAll(reader)
		if err != nil {
			return body
		}
		return decoded
	default:
		return body // brotli etc. — pass through
	}
}

// makeThumbnail tries to decode an image response and resize it to maxThumbWidth.
// Returns the JPEG-encoded thumbnail bytes, or nil on failure.
func makeThumbnail(body []byte, contentType string) []byte {
	if len(body) == 0 {
		return nil
	}
	// If Content-Type doesn't indicate an image, sniff from body bytes.
	// Many servers return application/octet-stream or no Content-Type for images.
	if !strings.HasPrefix(contentType, "image/") {
		sniffed := http.DetectContentType(body)
		if !strings.HasPrefix(sniffed, "image/") {
			return nil
		}
		contentType = sniffed
	}

	var src image.Image
	var err error
	reader := bytes.NewReader(body)

	switch {
	case contentType == "image/jpeg" || contentType == "image/jpg":
		src, err = jpeg.Decode(reader)
	case contentType == "image/png":
		src, err = png.Decode(reader)
	case contentType == "image/webp":
		src, err = webp.Decode(reader)
	default:
		// GIF, BMP, TIFF etc. via registered image decoders
		src, _, err = image.Decode(reader)
	}

	if err != nil || src == nil {
		return nil
	}

	bounds := src.Bounds()
	wdt := bounds.Dx()
	hgt := bounds.Dy()
	if wdt <= 0 || hgt <= 0 {
		return nil
	}
	if wdt > maxThumbWidth {
		hgt = hgt * maxThumbWidth / wdt
		wdt = maxThumbWidth
	}

	dst := image.NewRGBA(image.Rect(0, 0, wdt, hgt))
	draw.BiLinear.Scale(dst, dst.Bounds(), src, src.Bounds(), draw.Over, nil)

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, dst, nil); err != nil {
		return nil
	}
	return buf.Bytes()
}

func netSplitHostPort(hostport string) (host, port string, err error) {
	colon := strings.LastIndexByte(hostport, ':')
	if colon == -1 {
		return hostport, "", nil
	}
	if hostport[0] == '[' {
		bracket := strings.IndexByte(hostport, ']')
		if bracket == -1 || bracket > colon {
			return "", "", fmt.Errorf("invalid hostport: %s", hostport)
		}
		return hostport[1:bracket], hostport[colon+1:], nil
	}
	return hostport[:colon], hostport[colon+1:], nil
}
