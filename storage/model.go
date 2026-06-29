package storage

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

// RequestRecord holds the full capture data for a single HTTP request/response.
type RequestRecord struct {
	ID              string              `json:"id"`
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	Scheme          string              `json:"scheme"`
	Host            string              `json:"host"`
	Path            string              `json:"path"`
	Query           string              `json:"query"`
	RequestHeaders  map[string][]string `json:"request_headers"`
	RequestBody     string              `json:"request_body"`
	StatusCode      int                 `json:"status_code"`
	StatusText      string              `json:"status_text"`
	ResponseHeaders map[string][]string `json:"response_headers"`
	ResponseBody    string              `json:"response_body"`
	ContentType     string              `json:"content_type"`
	Duration        int64               `json:"duration_ms"`
	Timestamp       time.Time           `json:"timestamp"`
	IsHTTPS         bool                `json:"is_https"`
	ThumbnailData   []byte              `json:"-"` // resized JPEG thumbnail, not serialized to JSON
}

// NewRequestRecord creates a new RequestRecord with a generated ID.
func NewRequestRecord() *RequestRecord {
	return &RequestRecord{
		ID:        uuid.New().String(),
		Timestamp: time.Now(),
	}
}

// HAREntry represents a single entry in a HAR 1.2 export.
type HAREntry struct {
	StartedDateTime string     `json:"startedDateTime"`
	Time            float64    `json:"time"`
	Request         HARRequest `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           struct{}   `json:"cache"`
	Timings         struct{}   `json:"timings"`
}

// HARRequest represents the request part of a HAR entry.
type HARRequest struct {
	Method      string     `json:"method"`
	URL         string     `json:"url"`
	HTTPVersion string     `json:"httpVersion"`
	Headers     []HARNameValue `json:"headers"`
	QueryString []HARNameValue `json:"queryString"`
	PostData    *HARPostData  `json:"postData,omitempty"`
	HeadersSize int           `json:"headersSize"`
	BodySize    int           `json:"bodySize"`
}

// HARResponse represents the response part of a HAR entry.
type HARResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []HARNameValue `json:"headers"`
	Content     HARContent     `json:"content"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int            `json:"bodySize"`
}

// HARNameValue is a key-value pair used in HAR headers and query strings.
type HARNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HARPostData represents POST/PUT request body in HAR.
type HARPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

// HARContent represents response content in HAR.
type HARContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

// HARLog is the top-level HAR 1.2 log structure.
type HARLog struct {
	Log HARLogEntries `json:"log"`
}

// HARLogEntries contains version and entries for HAR export.
type HARLogEntries struct {
	Version string     `json:"version"`
	Creator HARCreator `json:"creator"`
	Comment string     `json:"comment,omitempty"`
	Entries []HAREntry `json:"entries"`
}

// HARCreator identifies the tool that generated the HAR.
type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ToHAREntry converts a RequestRecord to a HAR 1.2 entry.
func (r *RequestRecord) ToHAREntry() HAREntry {
	started := r.Timestamp.Format("2006-01-02T15:04:05.000-07:00")
	timeMs := float64(r.Duration)

	// Build request headers
	reqHeaders := make([]HARNameValue, 0)
	for k, vals := range r.RequestHeaders {
		for _, v := range vals {
			reqHeaders = append(reqHeaders, HARNameValue{Name: k, Value: v})
		}
	}

	// Build query string
	queryParams := make([]HARNameValue, 0)
	if r.Query != "" {
		// Simplified: store raw query as single param
		queryParams = append(queryParams, HARNameValue{Name: "query", Value: r.Query})
	}

	// Build response headers
	respHeaders := make([]HARNameValue, 0)
	for k, vals := range r.ResponseHeaders {
		for _, v := range vals {
			respHeaders = append(respHeaders, HARNameValue{Name: k, Value: v})
		}
	}

	// Build request
	harReq := HARRequest{
		Method:      r.Method,
		URL:         r.URL,
		HTTPVersion: "HTTP/1.1",
		Headers:     reqHeaders,
		QueryString: queryParams,
		HeadersSize: -1,
		BodySize:    len(r.RequestBody),
	}

	if r.RequestBody != "" && (r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH") {
		mimeType := ""
		if ct, ok := r.RequestHeaders["Content-Type"]; ok && len(ct) > 0 {
			mimeType = ct[0]
		}
		harReq.PostData = &HARPostData{
			MimeType: mimeType,
			Text:     r.RequestBody,
		}
	}

	// Build response
	harResp := HARResponse{
		Status:     r.StatusCode,
		StatusText: r.StatusText,
		HTTPVersion: "HTTP/1.1",
		Headers:    respHeaders,
		Content: HARContent{
			Size:     len(r.ResponseBody),
			MimeType: r.ContentType,
			Text:     r.ResponseBody,
		},
		HeadersSize: -1,
		BodySize:    len(r.ResponseBody),
	}

	// Text is omitted for binary content (not set, not empty string)
	if r.ContentType == "" {
		harResp.Content.Text = ""
		harResp.Content.MimeType = "application/octet-stream"
	}

	return HAREntry{
		StartedDateTime: started,
		Time:            timeMs,
		Request:         harReq,
		Response:        harResp,
		Cache:           struct{}{},
		Timings:         struct{}{},
	}
}

// ToHAR converts all records to HAR 1.2 format.
func ToHAR(records []*RequestRecord) HARLog {
	entries := make([]HAREntry, len(records))
	for i, r := range records {
		entries[i] = r.ToHAREntry()
	}

	return HARLog{
		Log: HARLogEntries{
			Version: "1.2",
			Creator: HARCreator{
				Name:    "PacketCapture",
				Version: "1.0",
			},
			Comment: "本数据由 PacketCapture 捕获，仅供合法的开发调试目的使用。未经授权请勿拦截他人通信。",
			Entries: entries,
		},
	}
}

// HTTP status text lookup
var statusTextMap = map[int]string{
	100: "Continue", 101: "Switching Protocols",
	200: "OK", 201: "Created", 204: "No Content",
	301: "Moved Permanently", 302: "Found", 304: "Not Modified",
	400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
	404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout",
	500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
}

func StatusText(code int) string {
	if s, ok := statusTextMap[code]; ok {
		return s
	}
	return fmt.Sprintf("Status %d", code)
}
