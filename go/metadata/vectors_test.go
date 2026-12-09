package metadata_test

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cB-Sigma/oauth-wag/go/metadata"
)

type mcase struct {
	ID    string          `json:"id"`
	Kind  string          `json:"kind"`
	Input json.RawMessage `json:"input"`
	// Expect is the exact document or {"error": "invalid_argument"}.
	Expect json.RawMessage `json:"expect"`
}

func run(t *testing.T, c mcase) {
	t.Helper()
	var in struct {
		Issuer               string         `json:"issuer"`
		TokenEndpoint        string         `json:"token_endpoint"`
		Base                 map[string]any `json:"base"`
		Profiles             []string       `json:"profiles"`
		CIMD                 bool           `json:"cimd"`
		Resource             string         `json:"resource"`
		AuthorizationServers []string       `json:"authorization_servers"`
		ScopesSupported      []string       `json:"scopes_supported"`
		ResourceName         string         `json:"resource_name"`
	}
	if err := json.Unmarshal(c.Input, &in); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	var err error
	if c.Kind == "protected_resource" {
		doc, err = metadata.ProtectedResource(in.Resource, in.AuthorizationServers,
			metadata.PROptions{ScopesSupported: in.ScopesSupported, ResourceName: in.ResourceName})
	} else {
		doc, err = metadata.AuthorizationServer(in.Issuer, in.TokenEndpoint,
			metadata.ASOptions{Base: in.Base, Profiles: in.Profiles, CIMD: in.CIMD})
	}
	var want map[string]any
	if err := json.Unmarshal(c.Expect, &want); err != nil {
		t.Fatal(err)
	}
	if e, ok := want["error"]; ok && len(want) == 1 {
		if !errors.Is(err, metadata.ErrInvalidArgument) {
			t.Fatalf("got %v, %v; want %s", doc, err, e)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(doc)
	wantB, _ := json.Marshal(want)
	var g any
	_ = json.Unmarshal(got, &g)
	gotB, _ := json.Marshal(g)
	if string(gotB) != string(wantB) {
		t.Fatalf("got  %s\nwant %s", gotB, wantB)
	}
}

func TestMetadataVectors(t *testing.T) {
	b, err := os.ReadFile("../../spec/vectors/metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Cases []mcase }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) { run(t, c) })
	}
}

func TestIdJagMetadataVectors(t *testing.T) {
	b, err := os.ReadFile("../../spec/vectors/idjag.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Metadata []mcase `json:"metadata"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Metadata) == 0 {
		t.Fatal("no metadata cases")
	}
	for _, c := range f.Metadata {
		c.Kind = "authorization_server"
		t.Run(c.ID, func(t *testing.T) { run(t, c) })
	}
}
