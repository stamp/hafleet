package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/stamp/hafleet/internal/server/notify"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
)

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	f := store.AlertFilter{HostID: r.URL.Query().Get("host"), OpenOnly: true, Limit: 500}
	if v := r.URL.Query().Get("closed_since"); v != "" {
		d, err := status.ParseDuration(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.OpenOnly, f.ClosedSince = false, s.now().Add(-d)
	}
	list, err := s.store.ListAlerts(r.Context(), f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []store.Alert{}
	}
	writeJSON(w, http.StatusOK, list)
}

// doAlertAction applies ack, unack or snooze (duration like "1d").
func (s *Server) doAlertAction(r *http.Request, id int64, action, duration string) (store.Alert, int, error) {
	var a store.Alert
	var err error
	switch action {
	case "ack":
		a, err = s.alerts.Ack(r.Context(), id)
	case "unack":
		a, err = s.alerts.Unack(r.Context(), id)
	case "snooze":
		d, perr := status.ParseDuration(duration)
		if perr != nil {
			return a, http.StatusBadRequest, perr
		}
		a, err = s.alerts.Snooze(r.Context(), id, d)
	default:
		return a, http.StatusNotFound, errors.New("unknown action")
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return a, http.StatusNotFound, err
	case err != nil:
		return a, http.StatusConflict, err
	}
	return a, http.StatusOK, nil
}

func (s *Server) alertAction(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	var body struct {
		Duration string `json:"duration"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, maxSmallBody, &body) {
		return
	}
	a, code, err := s.doAlertAction(r, id, r.PathValue("action"), body.Duration)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Notifier == nil {
		writeError(w, http.StatusConflict, "no notification channels configured")
		return
	}
	ev := notify.Event{Kind: notify.KindTest, Level: "info", Title: "hafleet test notification",
		Body: "If you can read this, notifications work.", Time: s.now()}
	if err := s.cfg.Notifier.Send(r.Context(), ev); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"sent_to": s.cfg.Notifier.Name(), "at": s.now().Format(time.RFC3339)})
}
