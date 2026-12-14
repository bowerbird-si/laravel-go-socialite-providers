package socialiteproviders_test

import (
	"context"
	"errors"
	"fmt"
	"sync"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

type oauthFlowRecord struct {
	Driver   string
	Issuer   string
	State    string
	Verifier string
}

// atomicFlowStore models an atomic server-side session store holding one login
// transaction per session ID so concurrent callbacks cannot race or split state/verifier.
type atomicFlowStore struct {
	mu    sync.Mutex
	flows map[string]oauthFlowRecord
}

func (s *atomicFlowStore) Put(sessionID string, rec oauthFlowRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows[sessionID] = rec
}

func (s *atomicFlowStore) Take(sessionID string) (oauthFlowRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.flows[sessionID]
	delete(s.flows, sessionID)
	return rec, ok
}

// Example runs a complete Google sign-in with CSRF state and PKCE S256 against an
// offline stub transport, demonstrating single-record atomic session consumption
// and replay rejection.
func Example() {
	stub := sp.TransportFunc(func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GoogleTokenURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"stub-access-token","expires_in":3599,"scope":"openid profile email"}`),
			}, nil
		case sp.GoogleUserURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"sub":"110169484474386276334","name":"Ada Lovelace","email":"email-placeholder","email_verified":true}`),
			}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404, Body: []byte(`{"error":"not_found"}`)}, nil
		}
	})

	manager := sp.NewManagerWithTransport(stub)
	manager.Configure("google", sp.NewDriverConfig(
		"google-client-id",
		"google-client-secret",
		"https://app.example.test/login/service/google/callback",
	))
	google, err := manager.OAuth2("google")
	if err != nil {
		fmt.Println(err)
		return
	}

	store := &atomicFlowStore{flows: make(map[string]oauthFlowRecord)}
	const sessionID = "sess-1"

	// 1. Redirect route: store state, verifier, driver, and issuer in one atomic record.
	auth, err := google.AuthorizationRequest()
	if err != nil {
		fmt.Println(err)
		return
	}
	store.Put(sessionID, oauthFlowRecord{
		Driver:   "google",
		Issuer:   "https://accounts.google.com",
		State:    auth.State.Value(),
		Verifier: auth.PKCEVerifier.Value(),
	})

	// 2. Callback route: atomically consume the record BEFORE ExchangeCode.
	handleCallback := func(sid, code, browserState string) (*sp.SocialUser, error) {
		rec, ok := store.Take(sid)
		if !ok || rec.Driver != "google" {
			return nil, sp.ErrStateMismatch
		}
		return google.ExchangeCode(context.Background(), code, browserState, rec.State, rec.Verifier)
	}

	// The browser sends back the state query parameter from the redirect URL.
	browserCallbackState := auth.State.Value()
	user, err := handleCallback(sessionID, "code-from-google", browserCallbackState)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("Signed in %s (%s, verified=%t)\n", user.Name, user.Email, user.EmailVerified != nil && *user.EmailVerified)

	// 3. Replaying the same callback fails because Take already consumed the record.
	_, replayErr := handleCallback(sessionID, "code-from-google", browserCallbackState)
	fmt.Printf("Replay rejected: %t\n", errors.Is(replayErr, sp.ErrStateMismatch))

	// Output:
	// Signed in Ada Lovelace (email-placeholder, verified=true)
	// Replay rejected: true
}
