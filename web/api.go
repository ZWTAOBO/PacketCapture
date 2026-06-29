package web

import (
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/image/draw"
	"golang.org/x/image/webp"

	"packetcap/license"
	"packetcap/proxy"
	"packetcap/storage"
)

const maxThumbWidth = 200

// API handles REST API endpoints for the web UI.
type API struct {
	store      *storage.RequestStore
	lic        *license.License
	recorder   *proxy.Recorder
	shutdownCh chan<- struct{}
}

// SetShutdownCh sets the channel to signal when the server should shut down.
func (a *API) SetShutdownCh(ch chan<- struct{}) {
	a.shutdownCh = ch
}

// NewAPI creates a new API handler.
func NewAPI(store *storage.RequestStore, lic *license.License, recorder *proxy.Recorder) *API {
	return &API{store: store, lic: lic, recorder: recorder}
}

// RegisterRoutes registers all API routes on the given mux.
func (a *API) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/requests", a.handleRequests)
	mux.HandleFunc("/api/requests/", a.handleRequestByID)  // /api/requests/{id}
	mux.HandleFunc("GET /api/requests/{id}/thumbnail", a.handleThumbnail)
	mux.HandleFunc("GET /api/requests/{id}/raw", a.handleRawBody)
	mux.HandleFunc("/api/config", a.handleGetConfig)
	mux.HandleFunc("/api/resend", a.handleResend)
	mux.HandleFunc("/api/export/har", a.handleExportHAR)
	mux.HandleFunc("GET /api/license", a.handleLicenseStatus)
	mux.HandleFunc("POST /api/license", a.handleLicenseRefresh)
	mux.HandleFunc("POST /api/redeem", a.handleRedeem)
	mux.HandleFunc("POST /api/shutdown", a.handleShutdown)
	mux.HandleFunc("/events", a.handleSSE)
}

// handleRequests handles GET and DELETE /api/requests
func (a *API) handleRequests(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.listRequests(w, r)
	case http.MethodDelete:
		a.clearRequests(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// listRequests returns all captured requests as JSON.
// Records that were stored but never fully captured (StatusCode == 0) are
// filtered out — these are requests that exceeded the free tier limit or
// are still in-flight. Without this filter, a burst of concurrent requests
// would all pass the limit check in the request handler (since the counter
// only increments after each response completes) and clutter the UI.
func (a *API) listRequests(w http.ResponseWriter, r *http.Request) {
	records := a.store.GetAll()
	if records == nil {
		records = make([]*storage.RequestRecord, 0)
	}
	filtered := make([]*storage.RequestRecord, 0, len(records))
	for _, rec := range records {
		if rec.StatusCode > 0 {
			filtered = append(filtered, rec)
		}
	}
	writeJSON(w, http.StatusOK, filtered)
}

// handleRequestByID handles GET /api/requests/{id}
func (a *API) handleRequestByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse ID from path: /api/requests/{id}
	id := strings.TrimPrefix(r.URL.Path, "/api/requests/")
	if id == "" {
		http.Error(w, "Missing request ID", http.StatusBadRequest)
		return
	}

	record := a.store.GetByID(id)
	if record == nil {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	writeJSON(w, http.StatusOK, record)
}

// clearRequests handles DELETE /api/requests
func (a *API) clearRequests(w http.ResponseWriter, _ *http.Request) {
	a.store.Clear()
	if a.recorder != nil {
		a.recorder.ResetRequestCount()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

// handleGetConfig returns the server configuration.
func (a *API) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{
		"max_requests":  a.store.MaxSize(),
		"request_limit": a.lic.RequestLimit(),
	})
}

// handleExportHAR handles GET /api/export/har
func (a *API) handleExportHAR(w http.ResponseWriter, r *http.Request) {
	if !a.lic.Can(license.FeatureHARExport) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":      "HAR 导出需要 Pro 版本",
			"upgrade":    "https://" + a.lic.WorkerURL(),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=capture.har")

	records := a.store.GetAll()
	har := storage.ToHAR(records)

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(har)
}

// handleLicenseStatus returns the current license state for the frontend.
func (a *API) handleLicenseStatus(w http.ResponseWriter, r *http.Request) {
	a.lic.Check() // use cached result (up to 5 min) — no unnecessary network
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tier":          a.lic.Tier(),
		"features":      a.lic.Features(),
		"upgrade_url":   a.lic.PurchaseURL(),
		"machine_id":    license.GetMachineID(),
		"request_limit": a.lic.RequestLimit(),
	})
}

// handleLicenseRefresh forces a fresh license check from the server.
// Used by the "检测激活" button in the frontend.
func (a *API) handleLicenseRefresh(w http.ResponseWriter, r *http.Request) {
	a.lic.Refresh()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tier":          a.lic.Tier(),
		"features":      a.lic.Features(),
		"upgrade_url":   a.lic.PurchaseURL(),
		"machine_id":    license.GetMachineID(),
		"request_limit": a.lic.RequestLimit(),
	})
}

// redeemRequest is the body for POST /api/redeem.
type redeemRequest struct {
	Code string `json:"code"`
}

// handleRedeem proxies a code redemption to the license Worker.
func (a *API) handleRedeem(w http.ResponseWriter, r *http.Request) {
	var req redeemRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}
	if req.Code == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "code is required"})
		return
	}

	mid := license.GetMachineID()
	body, _ := json.Marshal(map[string]string{"code": req.Code, "mid": mid})

	workerURL := a.lic.WorkerURL()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(workerURL+"/redeem", "application/json", strings.NewReader(string(body)))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "License server unreachable"})
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	// Forward the Worker's response as-is (status + body)
	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	writeJSON(w, resp.StatusCode, result)

	// On success: set local license to Pro directly.
	// We do NOT call /verify here because Cloudflare KV is eventually consistent —
	// a read immediately after a write may still see the old value.
	if resp.StatusCode == http.StatusOK {
		a.lic.ActivatePro()
	}
}

// handleShutdown handles POST /api/shutdown — triggers graceful server exit.
func (a *API) handleShutdown(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	if a.shutdownCh != nil {
		select {
		case a.shutdownCh <- struct{}{}:
		default:
		}
	}
}

// handleSSE handles Server-Sent Events for real-time request updates.
func (a *API) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// Send initial connected event
	fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"connected\"}\n\n")
	flusher.Flush()

	// Channel for completed request notifications (response received)
	notify := make(chan *storage.RequestRecord, 100)
	unregister := a.store.OnResponse(func(record *storage.RequestRecord) {
		select {
		case notify <- record:
		default:
		}
	})
	defer unregister()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case record := <-notify:
			data, err := json.Marshal(record)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}

type resendRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type resendResponse struct {
	StatusCode       int                 `json:"status_code"`
	StatusText       string              `json:"status_text"`
	ResponseHeaders  map[string][]string `json:"response_headers"`
	ResponseBody     string              `json:"response_body"`
	DurationMs       int64               `json:"duration_ms"`
}

func (a *API) handleResend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !a.lic.Can(license.FeatureResend) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":      "接口调试需要 Pro 版本",
			"upgrade":    "https://" + a.lic.WorkerURL(),
		})
		return
	}

	var req resendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}

	if req.URL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url is required"})
		return
	}

	if req.Method == "" {
		req.Method = http.MethodGet
	}

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}

	httpReq, err := http.NewRequest(req.Method, req.URL, bodyReader)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request: " + err.Error()})
		return
	}

	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	fmt.Printf("[resend] %s %s\n", req.Method, req.URL)

	client := &http.Client{Timeout: 30 * time.Second}
	start := time.Now()
	resp, err := client.Do(httpReq)
	duration := time.Since(start).Milliseconds()

	if err != nil {
		errMsg := err.Error()
		status := http.StatusBadGateway
		fmt.Printf("[resend] FAILED: %s (%dms)\n", errMsg, duration)
		writeJSON(w, status, map[string]string{"error": errMsg})
		return
	}
	defer resp.Body.Close()

	respBodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Printf("[resend] read body error: %s\n", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Failed to read response body"})
		return
	}

	fmt.Printf("[resend] %d %s (%dms)\n", resp.StatusCode, resp.Status, duration)

	result := resendResponse{
		StatusCode:      resp.StatusCode,
		StatusText:      resp.Status,
		ResponseHeaders: resp.Header,
		ResponseBody:    string(respBodyBytes),
		DurationMs:      duration,
	}

	writeJSON(w, http.StatusOK, result)
}

// writeJSON writes a JSON response.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// handleThumbnail handles GET /api/requests/{id}/thumbnail
func (a *API) handleThumbnail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "Missing request ID", http.StatusBadRequest)
		return
	}

	record := a.store.GetByID(id)
	if record == nil {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	// Fast path: serve pre-generated thumbnail directly (captured at proxy time)
	if len(record.ThumbnailData) > 0 {
		w.Header().Set("Content-Type", "image/jpeg")
		w.WriteHeader(http.StatusOK)
		w.Write(record.ThumbnailData)
		return
	}

	body := []byte(record.ResponseBody)
	if len(body) == 0 {
		// Return 1x1 transparent pixel
		w.Header().Set("Content-Type", "image/gif")
		w.WriteHeader(http.StatusOK)
		// Base64-encoded 1x1 transparent GIF
		w.Write([]byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b})
		return
	}

	// Sniff content type from body if record doesn't have one
	ct := record.ContentType
	if ct == "" || ct == "application/octet-stream" {
		ct = http.DetectContentType(body)
	}

	// Try to decode known formats; on failure serve raw bytes
	var src image.Image
	var err error
	switch {
	case ct == "image/jpeg" || ct == "image/jpg":
		src, err = jpeg.Decode(strings.NewReader(record.ResponseBody))
	case ct == "image/png":
		src, err = png.Decode(strings.NewReader(record.ResponseBody))
	case ct == "image/webp":
		src, err = webp.Decode(strings.NewReader(record.ResponseBody))
	case ct == "image/gif":
		// GIF: serve raw bytes without resizing (preserve animation)
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		w.Write(body)
		return
	default:
		src, ct, err = image.Decode(strings.NewReader(record.ResponseBody))
	}
	if err != nil {
		// Unsupported or failed → serve raw bytes with detected/sniffed type
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		w.Write(body)
		return
	}

	// Calculate scaled dimensions (max 200px wide)
	bounds := src.Bounds()
	wdt := bounds.Dx()
	hgt := bounds.Dy()
	if wdt > maxThumbWidth {
		hgt = hgt * maxThumbWidth / wdt
		wdt = maxThumbWidth
	}

	// Resize
	dst := image.NewRGBA(image.Rect(0, 0, wdt, hgt))
	draw.BiLinear.Scale(dst, dst.Bounds(), src, src.Bounds(), draw.Over, nil)

	// Encode as JPEG
	w.Header().Set("Content-Type", "image/jpeg")
	w.WriteHeader(http.StatusOK)
	jpeg.Encode(w, dst, nil)
}

// handleRawBody re-fetches the original image from the captured URL using the
// original request headers (cookies, auth, etc.) and streams it to the browser.
// Falls back to the thumbnail if the original URL is unavailable.
func (a *API) handleRawBody(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "Missing request ID", http.StatusBadRequest)
		return
	}

	record := a.store.GetByID(id)
	if record == nil {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	// Try to re-fetch from the original URL using captured request headers,
	// so that cookies, authorization, etc. are forwarded.
	if record.URL != "" {
		upReq, err := http.NewRequest("GET", record.URL, nil)
		if err == nil {
			// Forward captured request headers (cookies, auth, referer, etc.)
			for k, vals := range record.RequestHeaders {
				for _, v := range vals {
					upReq.Header.Add(k, v)
				}
			}
			// Remove hop-by-hop headers that should not be forwarded
			upReq.Header.Del("Proxy-Connection")
			upReq.Header.Del("Proxy-Authorization")
			upReq.Header.Del("Transfer-Encoding")

			client := &http.Client{
				Timeout: 30 * time.Second,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 5 {
						return fmt.Errorf("too many redirects")
					}
					return nil
				},
			}

			upResp, err := client.Do(upReq)
			if err == nil {
				defer upResp.Body.Close()
				// Forward response headers then stream body
				for k, vals := range upResp.Header {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(upResp.StatusCode)
				io.Copy(w, upResp.Body)
				return
			}
		}
	}

	// Fallback to thumbnail when re-fetch fails
	if len(record.ThumbnailData) > 0 {
		w.Header().Set("Content-Type", "image/jpeg")
		w.WriteHeader(http.StatusOK)
		w.Write(record.ThumbnailData)
		return
	}

	http.Error(w, "Image not available", http.StatusNotFound)
}
