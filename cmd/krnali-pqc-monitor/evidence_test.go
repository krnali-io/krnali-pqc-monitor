package main

import (
	"encoding/json"

	"strings"
	"testing"
	"time"
)

func inventoryRow(at time.Time) evidence {
	return evidence{Kind: "vpn", Name: "api", Version: "3.1", Owner: "team", Reference: "test-1", Status: "unsupported", ObservedAt: at.Add(-time.Hour), ReviewBy: at.Add(time.Hour)}
}

func TestEvidenceInput(t *testing.T) {
	raw, _ := json.Marshal(inventoryRow(time.Now().UTC()))
	parse := func(rows string) ([]evidence, error) {
		return readEvidence(file(t, `{"records":[`+rows+`]}`))
	}
	good := string(raw)
	if got, err := parse(good); err != nil || len(got) != 1 {
		t.Fatal(err)
	}
	for _, bad := range []string{"", good + "," + good, strings.Replace(good, "vpn", "tls", 1), strings.Replace(good, "unsupported", "pass", 1), strings.Replace(good, "test-1", "https://invalid", 1), strings.Replace(good, "team", "", 1), strings.Replace(good, "{", `{"name":"edge",`, 1)} {
		if _, err := parse(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	e := inventoryRow(time.Now().UTC())
	e.ReviewBy = e.ObservedAt.Add(32 * 24 * time.Hour)
	b, _ := json.Marshal(e)
	if _, err := parse(string(b)); err == nil {
		t.Error("accepted expired review window")
	}
}

func TestInventoryScopeAndFreshness(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		input, want, survey string
		offset              time.Duration
	}{
		{"verified", "verified", "completed", 0},
		{"unsupported", "unsupported", "completed", 0},
		{"classical", "classical", "completed", 0},
		{"unknown", "unknown", "degraded", 0},
		{"supported", "supported", "degraded", 0},
		{"verified", "stale", "degraded", -time.Hour},
		{"verified", "unknown", "degraded", 2 * time.Hour},
	} {
		s := snapshot{FinishedAt: now, Status: "completed", Observations: []observation{{Name: "api", Outcome: classical}}}
		row := inventoryRow(now.Add(tc.offset))
		row.Status = tc.input
		s.attachEvidence([]evidence{row})
		if len(s.Inventory) != 1 || s.Inventory[0].Status != tc.want || s.Status != tc.survey || s.Observations[0].Outcome != classical {
			t.Fatalf("unexpected result for %+v: %+v", tc, s)
		}
	}
}
