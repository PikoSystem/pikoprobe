// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/PikoSystem/pikoprobe/internal/store"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TTLHours int `json:"ttl_hours"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, w, 4<<10, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.TTLHours == 0 {
		req.TTLHours = 24
	}
	if req.TTLHours < 1 || req.TTLHours > 720 {
		writeError(w, http.StatusBadRequest, "ttl_hours must be 1 to 720")
		return
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		s.internalError(w, err)
		return
	}
	token := "ppe_" + base64.RawURLEncoding.EncodeToString(b)
	exp := s.now().UTC().Add(time.Duration(req.TTLHours) * time.Hour)
	if err := s.meta.CreateEnrollToken(r.Context(), hashToken(token), exp); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "expires_at": exp})
}

// adminProbe includes the fields hidden from the public API.
type adminProbe struct {
	store.Probe
	IP     string `json:"ip"`
	Online bool   `json:"online"`
}

func (s *Server) handleAdminProbes(w http.ResponseWriter, r *http.Request) {
	probes, err := s.meta.ListProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]adminProbe, 0, len(probes))
	for _, p := range probes {
		out = append(out, adminProbe{Probe: p, IP: p.IP, Online: s.online(p)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteProbe(w http.ResponseWriter, r *http.Request) {
	s.deleted(w, s.meta.DeleteProbe(r.Context(), r.PathValue("id")))
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	ts, err := s.meta.ListTargets(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if ts == nil {
		ts = []store.Target{}
	}
	writeJSON(w, http.StatusOK, ts)
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var t store.Target
	if err := decodeJSON(r, w, 16<<10, &t); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t.QType = strings.ToUpper(t.QType)
	switch t.Kind {
	case proto.KindPing:
		t.Count = defaultInt(t.Count, 5)
		t.Interval = defaultInt(t.Interval, 60)
		t.Timeout = defaultInt(t.Timeout, 2)
	case proto.KindDNS:
		t.QType = defaultStr(t.QType, "A")
		fallthrough
	default:
		t.Interval = defaultInt(t.Interval, 300)
		t.Timeout = defaultInt(t.Timeout, 5)
	}
	name, ok := cleanText(t.Name, 64)
	if !ok {
		writeError(w, http.StatusBadRequest, "name must be printable and at most 64 characters")
		return
	}
	t.Name = defaultStr(name, t.Target)
	t.ID = newID("t", 6)
	t.CreatedAt = s.now().UTC()
	if err := s.opt.Policy.Validate(targetMeasurement(t)); err != nil {
		writeError(w, http.StatusBadRequest, "target refused by policy: "+err.Error())
		return
	}
	if err := s.meta.CreateTarget(r.Context(), t); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	s.deleted(w, s.meta.DeleteTarget(r.Context(), r.PathValue("id")))
}

func (s *Server) deleted(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case err != nil:
		s.internalError(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func defaultInt(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func defaultStr(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
