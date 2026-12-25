package entra

import (
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

func TestCredentialState(t *testing.T) {
	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	tests := []struct {
		name       string
		start, end *time.Time
		want       record.CredentialState
	}{
		{"within its window", &past, &future, record.CredentialActive},
		{"expired", &past, &past, record.CredentialInactive},
		{"not started yet", &future, &future, record.CredentialInactive},
		{"not started yet, no end", &future, nil, record.CredentialInactive},
		{"started, no end", &past, nil, record.CredentialStateUnknown},
		{"no window at all", nil, nil, record.CredentialStateUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := credentialState(tt.start, tt.end, now); got != tt.want {
				t.Errorf("state = %s, want %s", got, tt.want)
			}
		})
	}
}
