package socialiteproviders_test

import (
	"context"
	"errors"
	"fmt"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

// Example runs a complete Google sign-in with CSRF state and PKCE S256 against an
// offline stub transport, demonstrating atomic session consumption and replay rejection.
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

	// 1. Redirect route: store state and PKCE verifier in an atomic server-side session.
	auth, err := google.AuthorizationRequest()
	if err != nil {
		fmt.Println(err)
		return
	}
	session := map[string]string{
		"oauth_state":    auth.State.Value(),
		"oauth_verifier": auth.PKCEVerifier.Value(),
	}

	// 2. Callback route: remove stored values BEFORE calling ExchangeCode.
	handleCallback := func(code, callbackState string) (*sp.SocialUser, error) {
		expectedState := session["oauth_state"]
		verifier := session["oauth_verifier"]
		delete(session, "oauth_state")
		delete(session, "oauth_verifier")
		return google.ExchangeCode(context.Background(), code, callbackState, expectedState, verifier)
	}

	callbackState := auth.State.Value()
	user, err := handleCallback("code-from-google", callbackState)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("Signed in %s (%s, verified=%t)\n", user.Name, user.Email, user.EmailVerified != nil && *user.EmailVerified)

	// 3. Replaying the same callback fails because state and verifier were already consumed.
	_, replayErr := handleCallback("code-from-google", callbackState)
	fmt.Printf("Replay rejected: %t\n", errors.Is(replayErr, sp.ErrStateMismatch))

	// Output:
	// Signed in Ada Lovelace (email-placeholder, verified=true)
	// Replay rejected: true
}
