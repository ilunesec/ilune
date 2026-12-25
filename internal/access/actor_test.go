package access_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
)

func TestParseActorReversesActor(t *testing.T) {
	for _, p := range []access.Principal{
		{Kind: access.KindAPIToken, TokenID: uuid.New()},
		{Kind: access.KindSystem, Name: "scheduler"},
		{Kind: access.KindUser, Issuer: "https://ilune.example/dex", Subject: "Cg#with#hashes"},
	} {
		got, ok := access.ParseActor(p.Actor())
		if !ok || got.Actor() != p.Actor() {
			t.Errorf("ParseActor(%q) = %+v, %v; want %+v", p.Actor(), got, ok, p)
		}
	}
}

func TestParseActorRefusesOtherText(t *testing.T) {
	for _, actor := range []string{
		"", "api_token:not-a-uuid", "system:", "user:https://issuer", "user:#subject",
		"user:https://issuer#", "robot:1",
	} {
		if got, ok := access.ParseActor(actor); ok {
			t.Errorf("ParseActor(%q) = %+v, want it refused", actor, got)
		}
	}
}
