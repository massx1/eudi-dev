// Copyright 2026 Dominik Schlosser
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package wallet

import (
	"crypto/ecdsa"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/idfoundry/fapigo/federation"

	"strings"
	"testing"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/jws"

	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
)

// Debug mode presents a credential outside the query's trusted_authorities
// (OpenID4VP 1.0 §6.1). The response then reports it as a finding.
func TestAPresentationOutsideTheTrustedAuthoritiesIsAFinding(t *testing.T) {
	w := pidBaselineWallet(t)
	matches := evaluateDCQL(t, w, map[string]any{"credentials": []any{consentPIDQuery("pid", "dc+sd-jwt")}})
	if len(matches) == 0 {
		t.Fatal("no match for the PID query")
	}
	matches = matches[:1]
	matches[0].UntrustedAuthority = true
	params := &oid4vp.Request{AuthorizationRequest: oid4vc.AuthorizationRequest{Nonce: "n", ClientID: "https://verifier.example"}}
	if _, err := w.createVPTokenMap(matches, params); err != nil {
		t.Fatal(err)
	}
	if len(params.Findings) != 1 || !strings.Contains(params.Findings[0].String(), "matches none of the trusted_authorities of query "+matches[0].QueryID) {
		t.Errorf("findings %v, want the trusted_authorities finding", params.Findings)
	}
}

func TestFederationPresentationDiagnostic(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	ta, rp := srv.URL+"/ta", srv.URL+"/rp"
	anchor, leaf, signer := testKey(t), testKey(t), testKey(t)
	jwks := func(key *ecdsa.PrivateKey) jose.JSONWebKeySet {
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "key", Algorithm: "ES256", Use: "sig"}}}
	}
	sign := func(t *testing.T, typ string, claims map[string]any, key *ecdsa.PrivateKey) string {
		t.Helper()
		raw, err := jws.Sign(map[string]any{"typ": typ, "alg": "ES256", "kid": "key"}, claims, key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Now()
	statement := func(path, iss, sub string, key, subject *ecdsa.PrivateKey, claims map[string]any) {
		t.Helper()
		claims["iss"], claims["sub"], claims["jwks"] = iss, sub, jwks(subject)
		claims["iat"], claims["exp"] = now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix()
		token := sign(t, "entity-statement+jwt", claims, key)
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { federation.WriteEntityStatement(w, token) })
	}
	statement("/ta"+federation.WellKnownPath, ta, ta, anchor, anchor, map[string]any{
		"metadata": map[string]any{"federation_entity": map[string]string{"federation_fetch_endpoint": srv.URL + "/fetch"}},
	})
	statement("/fetch", ta, rp, anchor, leaf, map[string]any{})
	statement("/rp"+federation.WellKnownPath, rp, rp, leaf, leaf, map[string]any{
		"authority_hints": []string{ta},
		"metadata":        map[string]any{"openid_credential_verifier": map[string]any{"jwks": jwks(signer)}},
	})
	verifier, err := oid4vp.NewFederationVerifier(oid4vp.FederationConfig{
		TrustAnchors:   []federation.TrustAnchor{{EntityID: ta, JWKS: []byte(mustJSON(t, jwks(anchor)))}},
		AllowedOrigins: []string{srv.URL}, AllowLoopbackHTTPS: true,
		TLSCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
	})
	if err != nil {
		t.Fatal(err)
	}
	id := "openid_federation:" + rp
	for _, tc := range []struct {
		name          string
		strict, valid bool
	}{
		{"verified", false, true}, {"invalid debug", false, false}, {"invalid strict", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := generateTestWallet(t)
			w.OpenIDFederation, w.FederationVerifier = true, verifier
			if tc.strict {
				w.ValidationMode = ValidationModeStrict
			}
			key := signer
			if !tc.valid {
				key = leaf
			}
			raw := sign(t, format.TypeRequestObject, map[string]any{
				"client_id": id, "response_type": "vp_token", "response_mode": "direct_post",
				"response_uri": srv.URL + "/response", "nonce": "nonce", "aud": "https://self-issued.me/v2",
				"dcql_query": map[string]any{"credentials": []any{consentPIDQuery("pid", "dc+sd-jwt")}},
			}, key)
			req, err := oid4vp.ParseRequest(url.Values{"client_id": {id}, "request": {raw}}, oid4vc.ParseOptions{})
			if err != nil {
				t.Fatal(err)
			}
			out := w.evaluatePresentationRequest(req, presentationEntry{action: "presentation", interactive: true})
			var authenticated *oid4vp.AuthenticatedRefusal
			if !errors.Is(out.invalid, errFederationDiagnosticOnly) || errors.As(out.invalid, &authenticated) ||
				out.invalidCode != oid4vp.ErrorInvalidRequest || out.refusal != nil || out.options != nil || len(out.matches) != 0 {
				t.Fatalf("expected refusal only to caller, got %v", out.invalid)
			}
			verified, failed := false, false
			failureEvent := "authorization_request_finding"
			if tc.strict {
				failureEvent = "authorization_request_refused"
			}
			for _, entry := range w.GetLog() {
				if entry.Details["event"] == "federation_signature_verified" && entry.Success {
					verified = true
				}
				for _, finding := range entry.FindingDetails {
					if strings.Contains(finding.Text, "Federation Request Object signature was not verified") {
						if entry.Details["event"] != failureEvent || (!tc.strict && entry.Severity != severityWarning) {
							t.Fatal("wrong diagnostic event or severity")
						}
						failed = true
					}
				}
			}
			if verified != tc.valid || failed != !tc.valid || req.FederationSignatureVerified != tc.valid {
				t.Fatalf("verified=%v failure finding=%v", verified, failed)
			}
		})
	}
}

func TestFederationEnabledDuringConsent(t *testing.T) {
	w := pidBaselineWallet(t)
	req := &oid4vp.Request{AuthorizationRequest: oid4vc.AuthorizationRequest{
		ClientID: "openid_federation:https://rp.example", ResponseType: "vp_token id_token",
		ResponseMode: "direct_post", ResponseURI: "https://rp.example/response", Nonce: "nonce",
		DCQLQuery: map[string]any{"credentials": []any{consentPIDQuery("pid", "dc+sd-jwt")}},
	}}
	out := w.evaluatePresentationRequest(req, presentationEntry{action: "presentation", interactive: true})
	if len(out.matches) == 0 || out.invalid != nil || out.refusal != nil {
		t.Fatalf("expected native debug consent, got %v", out.invalid)
	}
	_, matches, denial, answered, err := w.askPresentationConsent(t.Context(), consent.TypePresentation, "", req.ClientID, req, out, time.Second, func(r *consent.Request) {
		settings := w.Conformance()
		settings.OpenIDFederation = true
		w.SetConformance(settings)
		if _, ok := w.Consents().Resolve(r.ID, consent.StatusApproved); !ok {
			t.Fatal("consent was not pending")
		}
		r.ResultCh <- consent.Result{Approved: true}
	})
	if err != nil || !answered || denial != nil || len(matches) == 0 {
		t.Fatalf("expected approved consent, got %v", err)
	}
	if p, err := w.preparePresentation(req, matches); p != nil || !errors.Is(err, errFederationDiagnosticOnly) {
		t.Fatalf("preparing presentation: %v", err)
	}
	vp := &VPTokenMapResult{TokenMap: map[string][]string{"pid": {"vp"}}}
	if response, err := w.buildAuthorizationResponse(vp, "id", "state", req); response != nil || !errors.Is(err, errFederationDiagnosticOnly) {
		t.Fatalf("building response: %v", err)
	}
	if response, err := w.buildAuthorizationErrorResponse(oid4vp.ErrorAccessDenied, "", "state", req); response != nil || !errors.Is(err, errFederationDiagnosticOnly) {
		t.Fatalf("building error: %v", err)
	}
}
