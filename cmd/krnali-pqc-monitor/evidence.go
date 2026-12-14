package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

type evidence struct {
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Owner      string    `json:"owner"`
	Reference  string    `json:"reference"`
	Status     string    `json:"status"`
	ObservedAt time.Time `json:"observedAt"`
	ReviewBy   time.Time `json:"reviewBy"`
}

var shortRef = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,23}$`)

func (e evidence) id() string { return "inventory:" + e.Kind + ":" + e.Name }

func readEvidence(path string) ([]evidence, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := readFile(path, 64<<10)
	if err != nil {
		return nil, errors.New("cannot read evidence file")
	}
	var rows []json.RawMessage
	if object(raw, map[string]any{"records": &rows}) != nil || len(rows) < 1 || len(rows) > 16 {
		return nil, errors.New("expected 1 to 16 evidence records")
	}
	result := make([]evidence, 0, len(rows))
	seen := map[string]bool{}
	for i, row := range rows {
		var e evidence
		err = object(row, map[string]any{
			"kind": &e.Kind, "name": &e.Name, "version": &e.Version, "owner": &e.Owner,
			"reference": &e.Reference, "status": &e.Status, "observedAt": &e.ObservedAt, "reviewBy": &e.ReviewBy,
		})
		bad := fmt.Errorf("invalid or duplicate evidence record %d", i+1)
		if err != nil || seen[e.id()] || !label.MatchString(e.Name) || len(e.Name) > 32 ||
			!shortRef.MatchString(e.Version) || !shortRef.MatchString(e.Owner) || !shortRef.MatchString(e.Reference) ||
			e.ObservedAt.IsZero() || !e.ReviewBy.After(e.ObservedAt) || e.ReviewBy.Sub(e.ObservedAt) > 31*24*time.Hour {
			return nil, bad
		}
		switch e.Kind {
		case "vpn", "ssh", "signing", "backup", "app", "provider":
		default:
			return nil, bad
		}
		switch e.Status {
		case "verified", "classical", "supported", "unsupported", "unknown":
		default:
			return nil, bad
		}
		seen[e.id()] = true
		result = append(result, e)
	}
	return result, nil
}

// Inventory is operator-supplied and cannot change TLS observations.
func (s *snapshot) attachEvidence(rows []evidence) {
	for _, e := range rows {
		switch {
		case e.ObservedAt.After(s.FinishedAt):
			e.Status = "unknown"
		case !s.FinishedAt.Before(e.ReviewBy):
			e.Status = "stale"
		}
		switch e.Status {
		case "unknown", "stale", "supported":
			s.Status = "degraded"
		}
		s.Inventory = append(s.Inventory, e)
	}
}
