package storage

import (
	"encoding/json"
	"os"
	"sync"
)

const defaultMaxSize = 1000

// RequestStore is a thread-safe in-memory ring buffer for captured requests.
type RequestStore struct {
	mu             sync.RWMutex
	requests       []*RequestRecord
	maxSize        int
	newReqListeners  []func(*RequestRecord) // fired when request starts
	respListeners    []func(*RequestRecord) // fired when response completes
}

// NewRequestStore creates a new store with the given max capacity.
func NewRequestStore(maxSize int) *RequestStore {
	if maxSize <= 0 {
		maxSize = defaultMaxSize
	}
	return &RequestStore{
		requests:         make([]*RequestRecord, 0, maxSize),
		maxSize:          maxSize,
		newReqListeners:  make([]func(*RequestRecord), 0),
		respListeners:    make([]func(*RequestRecord), 0),
	}
}

// Add inserts a new request record. If the store is full, the oldest is evicted.
func (s *RequestStore) Add(record *RequestRecord) {
	s.mu.Lock()
	s.requests = append(s.requests, record)
	if len(s.requests) > s.maxSize {
		s.requests = s.requests[1:]
	}
	// Copy new-request listeners list under lock
	newReqListeners := make([]func(*RequestRecord), len(s.newReqListeners))
	copy(newReqListeners, s.newReqListeners)
	s.mu.Unlock()

	// Notify new-request listeners outside the lock
	for _, l := range newReqListeners {
		if l != nil {
			l(record)
		}
	}
}

// NotifyResponse notifies listeners that a request's response has been captured.
// Should be called after the response is fully captured (e.g., in OnResponse callback).
func (s *RequestStore) NotifyResponse(record *RequestRecord) {
	s.mu.RLock()
	respListeners := make([]func(*RequestRecord), len(s.respListeners))
	copy(respListeners, s.respListeners)
	s.mu.RUnlock()

	for _, l := range respListeners {
		if l != nil {
			l(record)
		}
	}
}

// GetAll returns a copy of all stored request records.
func (s *RequestStore) GetAll() []*RequestRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*RequestRecord, len(s.requests))
	copy(result, s.requests)
	return result
}

// GetByID returns a single request record by its ID.
func (s *RequestStore) GetByID(id string) *RequestRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.requests {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// GetRange returns a range of records (for pagination).
func (s *RequestStore) GetRange(offset, limit int) []*RequestRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if offset >= len(s.requests) {
		return nil
	}
	end := offset + limit
	if end > len(s.requests) {
		end = len(s.requests)
	}
	result := make([]*RequestRecord, end-offset)
	copy(result, s.requests[offset:end])
	return result
}

// MaxSize returns the maximum capacity of the store.
func (s *RequestStore) MaxSize() int {
	return s.maxSize
}

// Len returns the current number of records.
func (s *RequestStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.requests)
}

// Clear removes all records from the store.
func (s *RequestStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = make([]*RequestRecord, 0, s.maxSize)
}

// OnNewRequest registers a callback for new request notifications (request starts).
// Returns an unregister function to remove the listener.
func (s *RequestStore) OnNewRequest(callback func(*RequestRecord)) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newReqListeners = append(s.newReqListeners, callback)
	idx := len(s.newReqListeners) - 1
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.newReqListeners[idx] = nil
	}
}

// OnResponse registers a callback for response completion notifications.
// Returns an unregister function to remove the listener.
func (s *RequestStore) OnResponse(callback func(*RequestRecord)) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.respListeners = append(s.respListeners, callback)
	idx := len(s.respListeners) - 1
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.respListeners[idx] = nil
	}
}

// SaveToHAR exports all stored records as a HAR 1.2 file.
func (s *RequestStore) SaveToHAR(filepath string) error {
	records := s.GetAll()
	har := ToHAR(records)
	data, err := json.MarshalIndent(har, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath, data, 0644)
}

// ToJSON returns all records as formatted JSON.
func (s *RequestStore) ToJSON() ([]byte, error) {
	records := s.GetAll()
	return json.MarshalIndent(records, "", "  ")
}
