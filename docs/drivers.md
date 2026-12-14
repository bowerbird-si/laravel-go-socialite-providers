# Built-in drivers

Reference for all 11 built-in OAuth 2.0 and OAuth 1.0a drivers: default scopes, PKCE defaults, `EmailVerified` semantics, and driver options.

## Driver summary

| Driver | Protocol | Default PKCE | Default scopes | `EmailVerified` | Driver options (`DriverConfig.WithOption`) |
| --- | --- | --- | --- | --- | --- |
| `google` | OAuth 2.0 | On (`S256`) | `openid`, `profile`, `email` | `*bool` (`email_verified`) | `select_account`, `hd` |
| `github` | OAuth 2.0 | On (`S256`) | `user:email` | `nil` (uses primary verified `/user/emails`) | — |
| `slack` | OAuth 2.0 | Off | `identity.basic`, `identity.email`, `identity.team`, `identity.avatar` | `nil` | `as_bot_user` |
| `slack-openid` | OAuth 2.0 | On (`S256`) | `openid`, `email`, `profile` | `*bool` (`email_verified`) | — |
| `facebook` | OAuth 2.0 | Off | `email` | `nil` | `graph_version`, `as_popup`, `re_request` |
| `azure` | OAuth 2.0 | On (`S256`) | `User.Read` | `nil` (tenant-controlled UPN) | `tenant`, `graph_url` |
| `okta` | OAuth 2.0 | On (`S256`) | `openid`, `profile`, `email` | `*bool` (`email_verified`) | `base_url`, `auth_server_id` |
| `gitlab` | OAuth 2.0 | On (`S256`) | `read_user` | `nil` | `instance_uri` (alias `host`) |
| `twitch` | OAuth 2.0 | Off | `user:read:email` | `nil` | — |
| `discord` | OAuth 2.0 | On (`S256`) | `identify`, `email` | `*bool` (`verified`) | `with_consent`, `allow_gif_avatars`, `avatar_default_extension` |
| `twitter` | OAuth 1.0a | N/A | *(none)* | `nil` | `scope` |

Use `manager.OAuth2(name)` for the 10 OAuth 2.0 drivers and `manager.OAuth1("twitter")` for Twitter. Calling the wrong protocol accessor returns `*ProtocolMismatchError` matching `ErrProtocolMismatch`.

## Driver-specific notes

### Google (`google`)

- Set `GOOGLE_SELECT_ACCOUNT=true` (`select_account`) or `NewGoogle(creds).SelectAccount(true)` to send `prompt=select_account`.
- Set `GOOGLE_HD=example.org` (`hd`) or `HostedDomain("example.org")` to hint a Google Workspace domain. Always verify the returned domain and `user.EmailVerified != nil && *user.EmailVerified` server-side.
- `RefreshToken` preserves the previous refresh token when Google omits it from the refresh response.
- `user.Raw` preserves Google's original JSON without injecting deprecated Socialite 4.0 `id`, `verified_email`, or `link` keys.

### GitHub (`github`)

- Sends `Accept: application/vnd.github.v3+json`, `Authorization: token <token>`, and `User-Agent`.
- When `user:email` is requested (the default), replaces `email` with the `/user/emails` entry where both `primary` and `verified` are JSON `true`, or empty when none exists or `/user/emails` fails.
- `user.EmailVerified` remains `nil` because GitHub does not return a standard verification boolean on `/user`.

### Slack (`slack` and `slack-openid`)

- Prefer `slack-openid` for new Sign in with Slack integrations (`openid`, `email`, `profile`, PKCE `S256` enabled by default, explicit `EmailVerified`).
- `slack` uses `user_scope` with empty `scope=""` and unwraps `authed_user` from the token response unless `SLACK_AS_BOT_USER=true` (`AsBotUser()`) is set.
- Key Slack accounts on both workspace/team ID and user ID (`user.Raw`), because Slack user IDs are workspace-scoped.

### Facebook (`facebook`)

- Defaults to Graph API `v23.0` and fields `name,email,gender,verified,link,picture.width(1920)`.
- Computes `appsecret_proof = HMAC-SHA256(client_secret, access_token)` automatically on Graph `/me` requests.
- Supports `GraphVersion`, `Fields`, `AsPopup`, `ReRequest`, and `expires` fallback when `expires_in` is absent.

### Microsoft Azure / Entra ID (`azure`)

- `AZURE_TENANT` defaults to `"common"`. For single-tenant apps, pin your exact tenant ID or domain (validated against `[A-Za-z0-9._-]`).
- Maps `Email` from `userPrincipalName` only (`mail` remains in `user.Raw`) and keeps `user.EmailVerified == nil`. `user.Raw` is the Microsoft Graph `/me` response and has no `tid` claim by default; for multi-tenant apps restricting allowed tenants, verify `tid` from a validated OIDC ID token.
- Build a logout URL with `NewAzure(creds).Tenant(tenant).LogoutURL(postLogoutRedirectURI)`.

### Okta (`okta`)

- Requires an HTTPS `OKTA_BASE_URL` (`base_url`) without userinfo, query strings, fragments, or path traversal.
- Optional `OKTA_AUTH_SERVER_ID` (`auth_server_id`) switches from `/oauth2/v1/...` to `/oauth2/{id}/v1/...`.
- `RefreshToken` authenticates with HTTP Basic Auth and includes `scope` in the form body.
- Build a logout URL with `NewOkta(creds, baseURL).AuthServerID(id).LogoutURL(idTokenHint, postLogoutRedirectURI, state)`.

### GitLab (`gitlab`)

- Defaults to `https://gitlab.com/`. Set `GITLAB_BASE_URI` (`instance_uri` or `host`) for a self-hosted HTTPS instance.
- When supporting multiple GitLab instances, key accounts on `(driver, instance_uri, user.ID)` so independent instances' numeric IDs cannot collide.

### Twitch (`twitch`)

- Sends the required `Client-Id` header alongside `Authorization: Bearer` on `/helix/users` and extracts `data[0]`, returning `ErrInvalidUserResponse` when `data` is missing or empty.

### Discord (`discord`)

- Sends `prompt=none` by default unless `DISCORD_WITH_CONSENT=true` (`WithConsent()`) is set.
- Validates `id` and `avatar` segments before building `https://cdn.discordapp.com/avatars/{id}/{hash}.{ext}`.
- Respects explicit `allow_gif_avatars=false` (using `avatar_default_extension`, default `jpg`, instead of `gif`).
- Formats `Nickname` as `username#discriminator` when `discriminator` is non-empty and not `"0"`.

### Twitter (`twitter`, OAuth 1.0a RFC 5849)

- Signs requests with RFC 5849 HMAC-SHA1 and a 16-byte OS CSPRNG `oauth_nonce`.
- Requires `oauth_callback_confirmed=true` from `RequestToken` (`ErrCallbackNotConfirmed`).
- `UserFromCallback` compares `oauth_token` in constant time (`ErrStateMismatch`) and clears the passed `*OAuth1RequestToken` before returning.

## Next steps

- Copy complete flows from the [Cookbook](cookbook.md).
- Review security controls and application obligations in [Security](security.md).
- Diagnose error sentinels in [Troubleshooting](troubleshooting.md).
