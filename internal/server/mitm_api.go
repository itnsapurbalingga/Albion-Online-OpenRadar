package server

import (
	"encoding/json"
	"net/http"
)

// MITMController is the subset of App used by MITMAPI to read and toggle
// MITM proxy state. It is implemented by *appcore.App.
type MITMController interface {
	MITMEnabled() bool
	MITMInPath() bool
	SetMITMInPath(v bool)
}

// MITMAPI exposes MITM proxy state and in-path toggle over HTTP.
type MITMAPI struct {
	ctrl MITMController
}

// NewMITMAPI creates an MITMAPI bound to the given controller.
func NewMITMAPI(ctrl MITMController) *MITMAPI {
	return &MITMAPI{ctrl: ctrl}
}

// Register installs MITM API endpoints on the given mux.
func (a *MITMAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mitm/state", a.handleGetState)
	mux.HandleFunc("POST /api/mitm/inpath", hostOnly(a.handlePostInPath))
}

// mitmState is the JSON shape returned by GET /api/mitm/state.
type mitmState struct {
	Enabled bool `json:"enabled"`
	InPath  bool `json:"inPath"`
}

// handleGetState returns the current MITM proxy state.
func (a *MITMAPI) handleGetState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, mitmState{
		Enabled: a.ctrl.MITMEnabled(),
		InPath:  a.ctrl.MITMInPath(),
	})
}

type inPathPatch struct {
	InPath *bool `json:"inPath"`
}

// handlePostInPath enables or disables in-path interception at runtime.
func (a *MITMAPI) handlePostInPath(w http.ResponseWriter, r *http.Request) {
	var patch inPathPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if patch.InPath == nil {
		http.Error(w, "inPath is required", http.StatusBadRequest)
		return
	}
	a.ctrl.SetMITMInPath(*patch.InPath)
	writeJSON(w, http.StatusOK, mitmState{
		Enabled: a.ctrl.MITMEnabled(),
		InPath:  a.ctrl.MITMInPath(),
	})
}
