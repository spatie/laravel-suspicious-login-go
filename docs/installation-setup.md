---
title: Installation & setup
weight: 4
---

You can install the package with Go:

```sh
go get github.com/spatie/laravel-suspicious-login-go@v0.1.1
```

## Register the package

Add the package to `laravel.Options.Packages` in `bootstrap/app.go`. Explicit configuration callbacks run after typed environment defaults:

```go
import (
    "context"

    "github.com/spatie/laravel-suspicious-login-go"
    laravel "go.laravel.com"
    "go.laravel.com/db"
    "go.laravel.com/model"

    "app/models"
)

func Options() laravel.Options {
    return laravel.Options{
        Packages: []laravel.Package{
            suspiciouslogin.New(func(cfg *suspiciouslogin.Config) {
                cfg.Email = func(ctx context.Context, user suspiciouslogin.User) (string, error) {
                    if user.Type != model.MorphName[models.User]() || user.ID == "" {
                        return "", nil
                    }
                    account, err := model.Find[models.User](ctx, user.ID)
                    if db.IsNotFound(err) {
                        return "", nil
                    }
                    return account.Email, err
                }
            }),
        },
    }
}
```

`models.User` is your application's user type. `Email` resolves the current recipient, skipping deleted users and empty addresses. Without this callback, `NotifyUserAction` has no recipient and sends nothing.

Native identity defaults to `model.MorphName[models.User]()`, usually `"user"`, not the table name. To keep existing rows that use `"users"`, declare `func (User) MorphName() string { return "users" }` on your model. Keep the same alias in custom stores and email resolvers.

## Create the migration

Add an application-owned migration to your `migrations.All` slice, already wired into `Options.Migrations`:

```go
db.Migration{Name: "create_login_attempts", Run: suspiciouslogin.CreateTable},
```

Run the application's migrations before recording logins:

```sh
go run . migrate
```

The package does not automatically register the table. Applications [replacing the model](/docs/laravel-suspicious-login-go/v1/advanced-usage/using-your-own-model) own the replacement schema instead. There is no PHP install command or config-publishing step.

## Add browser middleware and authentication

Append the device middleware to the web group, inside Laravel's `EncryptCookies`. Keep the normal web middleware and add session authentication once:

```go
Middleware: func(m *laravel.Middleware, _ *config.Config) {
    m.Web.Append(auth.Session[models.User]{}, suspiciouslogin.DeviceCookie{})
},
```

Import `go.laravel.com/auth` and `go.laravel.com/config` for this callback. Do not add the device cookie to encryption exceptions or install `DeviceCookie` globally. Configure trusted proxies correctly when HTTPS terminates at a proxy. Stateless apps can [choose user-agent fingerprinting](/docs/laravel-suspicious-login-go/v1/advanced-usage/device-fingerprints) instead.

Laravel Go v0.1.0 emits no authentication events. Replace session calls to `auth.Attempt` and `auth.Login` with the package's `Authenticator` helpers. See [getting started](/docs/laravel-suspicious-login-go/v1/basic-usage/getting-started) for the handler. Restored remember-me sessions are not new logins and are not recorded.

## The config

Code callbacks can replace every integration dependency:

| Field | Default |
| --- | --- |
| `Enabled` | `true`, controls `Authenticator` recording only |
| `Preset` | `DefaultPreset()` |
| `DeterminePreset` | nil, uses `Preset` |
| `Properties` | nil |
| `Store` | `ModelStore{}` |
| `Fingerprinter` | `CookieFingerprinter{}` |
| `Geolocation` | `IPInfoDriver{Token: ...}` |
| `Reputation` | `NullReputation{}` |
| `LocationTTL`, `ReputationTTL` | One week and one day |
| `PruneAfterDays` | 365 |
| `Email` | nil, skips warning delivery |
| `Mailable` | Factory for `SuspiciousLoginMail` |
| `Mailer`, `QueueConnection`, `Queue` | Empty, uses Laravel defaults |

These environment settings are read at registration:

| Variable | Default |
| --- | --- |
| `SUSPICIOUS_LOGIN_ENABLED` | `true` |
| `SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD` | `40` |
| `SUSPICIOUS_LOGIN_HIGH_THRESHOLD` | `70` |
| `SUSPICIOUS_LOGIN_LOCATION_TTL` | `604800` seconds |
| `SUSPICIOUS_LOGIN_REPUTATION_TTL` | `86400` seconds |
| `SUSPICIOUS_LOGIN_PRUNE_AFTER_DAYS` | `365` |
| `SUSPICIOUS_LOGIN_MAILER` | Empty |
| `SUSPICIOUS_LOGIN_QUEUE_CONNECTION` | Empty |
| `SUSPICIOUS_LOGIN_QUEUE` | Empty |
| `IPINFO_TOKEN` | Empty |

The two threshold environment settings configure the initial default preset. A replacement preset supplies its own values. Invalid thresholds or negative retention and cache durations stop startup. A cache TTL of zero bypasses that per-IP cache. Treat the final configuration as immutable after registration.

## Geolocation

The default IPInfo driver sends public IP addresses to ipinfo.io without requiring a token. Results are cached per IP for a week. Requests are subject to ipinfo's limits. Failed lookups leave the country and coordinates unknown, and checks that need that data pass.

To avoid sending IP addresses to an external service:

```go
cfg.Geolocation = suspiciouslogin.NullGeolocation{}
```

Previously cached locations remain until expiry. Set `LocationTTL` to zero or forget the per-IP cache key when you need the change to take effect immediately. See [geolocation drivers](/docs/laravel-suspicious-login-go/v1/advanced-usage/geolocation-drivers).

## Pruning old login attempts

Login attempts pile up. Schedule a daily callback in your application's schedule:

```go
s.Call("prune-login-attempts", func(ctx context.Context) error {
    _, err := suspiciouslogin.From(ctx).Prune(ctx)
    return err
}).Daily()
```

`s` is Laravel's `*schedule.Schedule`. Configure the host scheduler as usual. `Prune` deletes attempts at or before the retention cutoff using the configured store. Pruning very aggressively makes known devices and countries unfamiliar again.

## Agent guidance

The repository includes the Spatie Go package skill and version-matched Laravel Go skills under `.agents/skills/`. Read `AGENTS.md` when contributing. PHP's Laravel Boost installation and vendor publishing commands do not apply to Go.
