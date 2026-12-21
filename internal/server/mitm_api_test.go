package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeMITMController implements MITMController for tests.
type fakeMITMController struct {
	enabled bool
	inPath  bool
}

func (f *fakeMITMController) MITMEnabled() bool { return f.enabled }
func (f *fakeMITMController) MITMInPath() bool  { return f.inPath }
func (f *fakeMITMController) SetMITMInPath(v bool) {
	f.inPath = v
}

func loopbackRequest(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	return req
}

func newMITMTestMux(ctrl MITMController) *http.ServeMux {
	mux := http.NewServeMux()
	NewMITMAPI(ctrl).Register(mux)
	return mux
}

func TestMITMAPI_StateReturnsEnabledAndInPath(t *testing.T) {
	mux := newMITMTestMux(&fakeMITMController{enabled: true, inPath: true})
	req := loopbackRequest("GET", "/api/mitm/state", "")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var got map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got["enabled"] {
		t.Error("enabled = false, want true")
	}
	if !got["inPath"] {
		t.Error("inPath = false, want true")
	}
}

func TestMITMAPI_PostInPathUpdatesState(t *testing.T) {
	ctrl := &fakeMITMController{enabled: true, inPath: false}
	mux := newMITMTestMux(ctrl)

	resp := httptest.NewRecorder()
	req := loopbackRequest("POST", "/api/mitm/inpath", `{"inPath":true}`)
	mux.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.Code)
	}
	var got map[string]bool
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["inPath"] != true {
		t.Error("inPath = false after toggle, want true")
	}
}

func TestMITMAPI_PostInPathWithoutBodyReturns400(t *testing.T) {
	mux := newMITMTestMux(&fakeMITMController{})
	req := loopbackRequest("POST", "/api/mitm/inpath", "")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestMITMAPI_RemoteCallerGets403(t *testing.T) {
	mux := newMITMTestMux(&fakeMITMController{enabled: true, inPath: false})
	req := httptest.NewRequest(http.MethodPost, "/api/mitm/inpath", strings.NewReader(`{"inPath":true}`))
	req.RemoteAddr = "10.0.0.5:5555"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for remote caller", rec.Code)
	}
}
