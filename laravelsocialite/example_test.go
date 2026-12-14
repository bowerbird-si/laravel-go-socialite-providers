package laravelsocialite_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

func ExampleNew() {
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY":           "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":           "https://app.example.test",
			"SESSION_DRIVER":    "memory",
			"CACHE_STORE":       "memory",
			"QUEUE_CONNECTION":  "sync",
			"GITHUB_APP_ID":     "gh-client-id",
			"GITHUB_APP_SECRET": "gh-client-secret",
		}),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{laravelsocialite.New()},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer app.Close()

	ctx := app.Context(context.Background())
	github, err := laravelsocialite.OAuth2From(ctx, "github")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(github.Name(), github.GetScopes())
	// Output: github [user:email]
}
