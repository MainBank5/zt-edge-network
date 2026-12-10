package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

const longPollTimeout = 30 * time.Second

// GET /v1/edge/config?since=<version>
// Returns a signed snapshot immediately if version > since, otherwise holds the
// request until config changes or the timeout passes (then 304).
func (s *Server) edgeConfig(w http.ResponseWriter, r *http.Request) {
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || since < 0 {
		since = 0
	}

	timeout := time.NewTimer(longPollTimeout)
	defer timeout.Stop()

	for {
		// Grab the wake-up channel BEFORE reading the version. Otherwise a change
		// landing between the read and the wait would be missed until the timeout.
		wake := s.Bcast.Wait()

		cur, err := s.Store.CurrentVersion(r.Context())
		if err != nil {
			s.storeErr(w, err)
			return
		}
		if cur > since {
			s.sendSnapshot(w, r)
			return
		}

		select {
		case <-wake:
			if !s.recheckEdge(w, r) {
				return
			}
		case <-timeout.C:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// recheckEdge re-validates the caller's credential after a held long-poll wakes.
// Authentication happens when a request starts, but a poll can be held for up to 30s;
// without this, an edge revoked mid-poll would still receive the next snapshot.
// It returns false after writing the response (401 for a revoked edge, 500 for a
// backend failure) or silently when the client has already gone away.
func (s *Server) recheckEdge(w http.ResponseWriter, r *http.Request) bool {
	if r.Context().Err() != nil {
		return false
	}
	tok, ok := bearer(r)
	if !ok {
		s.deny(w, r, "edge", "missing_bearer", nil)
		return false
	}
	if _, err := s.Store.EdgeByTokenHash(r.Context(), hashToken(tok)); err != nil {
		s.deny(w, r, "edge", "revoked_or_unknown", err)
		return false
	}
	return true
}

func (s *Server) sendSnapshot(w http.ResponseWriter, r *http.Request) {
	snap, err := s.Store.Snapshot(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	snap.IssuedAt = time.Now().UTC()
	env, err := signing.Seal(s.Signer, snap)
	if err != nil {
		s.Log.Error("sign snapshot", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, env)
}

type heartbeatReq struct {
	AppliedVersion int64 `json:"applied_version"`
}

func (s *Server) edgeHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req heartbeatReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	e := edgeFrom(r)
	if err := s.Store.RecordHeartbeat(r.Context(), e.ID, req.AppliedVersion); err != nil {
		s.storeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
