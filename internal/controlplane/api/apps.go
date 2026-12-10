package api

import (
	"encoding/json"
	"net/http"

	"github.com/MainBank5/zt-edge-network/internal/controlplane/store"
	"github.com/MainBank5/zt-edge-network/internal/shared/pki"
)

type createAppReq struct {
	Hostname  string `json:"hostname"`
	OriginURL string `json:"origin_url"`
	TunnelID  string `json:"tunnel_id"`
}

func (s *Server) createApp(w http.ResponseWriter, r *http.Request) {
	var req createAppReq
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := validateHostname(req.Hostname); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	// Exactly one way to reach the app: directly (origin_url) or through a tunnel (tunnel_id).
	if (req.OriginURL == "") == (req.TunnelID == "") {
		writeErr(w, http.StatusUnprocessableEntity, "exactly one of origin_url or tunnel_id is required")
		return
	}
	if req.OriginURL != "" {
		if err := validateOrigin(req.OriginURL, s.AllowLoopbackOrigins); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	} else if !pki.ValidTunnelID(req.TunnelID) {
		writeErr(w, http.StatusUnprocessableEntity, "tunnel_id is not a valid tunnel identifier")
		return
	}
	app, err := s.Store.CreateApp(r.Context(),
		store.App{Hostname: req.Hostname, OriginURL: req.OriginURL, TunnelID: req.TunnelID, Enabled: true}, actor(r))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	s.Bcast.Notify()
	writeJSON(w, http.StatusCreated, app)
}

func (s *Server) listApps(w http.ResponseWriter, r *http.Request) {
	apps, err := s.Store.ListApps(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request) {
	app, err := s.Store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (s *Server) patchApp(w http.ResponseWriter, r *http.Request) {
	var p store.AppPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if p.OriginURL != nil {
		if err := validateOrigin(*p.OriginURL, s.AllowLoopbackOrigins); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	app, err := s.Store.UpdateApp(r.Context(), r.PathValue("id"), p, actor(r))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	s.Bcast.Notify()
	writeJSON(w, http.StatusOK, app)
}

func (s *Server) deleteApp(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DeleteApp(r.Context(), r.PathValue("id"), actor(r)); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Bcast.Notify()
	w.WriteHeader(http.StatusNoContent)
}
