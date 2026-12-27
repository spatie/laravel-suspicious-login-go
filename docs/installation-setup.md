---
title: Installation & setup
weight: 4
---

## Upgrading to v0.1.5

Upgrade Laravel Go to v0.7.0 with this package. Apply the [v0.6 and v0.7 migration steps](https://github.com/laravel/go-framework/blob/v0.7.0/docs/upgrade.md) in order. Check inferred table and resource parameter names, custom commands and jobs, and decimal comparisons before deploying. Laravel now throttles `auth.Attempt` and `auth.Validate` automatically. `Authenticator.Attempt` inherits the five-attempts-per-minute limit for each login and client network. Remove duplicate application throttles and expect HTTP 429 for throttled JSON logins. Throttled requests do not check a password or add a login-history record.

You can install the package with Go:

```sh
go get github.com/spatie/laravel-suspicious-login-go@v0.1.5
```

## Register the package

Add the package to `laravel.Options.Packages` in `bootstrap/app.go`:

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

The user's identity comes from the model's primary key and morph name. Keep the same morph name in custom stores and email resolvers.

## Create the migration

Add an application-owned migration to your `migrations.All` slice, already wired into `Options.Migrations`:

```go
db.Migration{Name: "create_login_attempts", Run: suspiciouslogin.CreateTable},
```

Run the application's migrations before recording logins:

```sh
go run . migrate
```

Applications [replacing the model](/docs/laravel-suspicious-login-go/v1/advanced-usage/using-your-own-model) create their own table instead.

## Add browser middleware and authentication

Append the device middleware to the web group, inside Laravel's `EncryptCookies`. Keep the normal web middleware and add session authentication once:

```go
Middleware: func(m *laravel.Middleware, _ *config.Config) {
    m.Web.Append(auth.Session[models.User]{}, suspiciouslogin.DeviceCookie{})
},
```

Import `go.laravel.com/auth` and `go.laravel.com/config` for this callback. Do not add the device cookie to encryption exceptions or install `DeviceCookie` globally. Configure trusted proxies correctly when HTTPS terminates at a proxy. Stateless apps can [choose user-agent fingerprinting](/docs/laravel-suspicious-login-go/v1/advanced-usage/device-fingerprints) instead.

Your user type must implement Laravel Go v0.3's `auth.Authenticatable` with value-receiver methods `AuthIdentifier() string`, `AuthPassword() string` and `AuthRememberToken() string`. Return the password hash from `AuthPassword` and an empty string when there is no remember token. Keep `AuthIdentifier` equal to the previous textual ID to preserve existing sessions and remember cookies. Follow the framework's version-matched `docs/upgrade.md` for the full user-model migration.

Laravel Go's authentication events do not record this package's login history automatically. Replace session calls to `auth.Attempt` and `auth.Login` with the package's `Authenticator` helpers. See [getting started](/docs/laravel-suspicious-login-go/v1/basic-usage/getting-started) for the handler. Restored remember-me sessions are not new logins and are not recorded.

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

The two threshold environment settings configure the default preset. A replacement preset supplies its own values.

## Geolocation

The default IPInfo driver sends public IP addresses to ipinfo.io without requiring a token. Results are cached per IP for a week. Requests are subject to ipinfo's limits. Failed lookups leave the country and coordinates unknown, and checks that need that data pass.

To avoid sending IP addresses to an external service:

```go
cfg.Geolocation = suspiciouslogin.NullGeolocation{}
```

Previously cached locations remain until expiry. See [geolocation drivers](/docs/laravel-suspicious-login-go/v1/advanced-usage/geolocation-drivers) for the other available drivers.

## Pruning old login attempts

Login attempts pile up. Schedule a daily callback in your application's schedule:

```go
s.Call("prune-login-attempts", func(ctx context.Context) error {
    _, err := suspiciouslogin.From(ctx).Prune(ctx)
    return err
}).Daily()
```

`s` is Laravel's `*schedule.Schedule`. Configure the host scheduler as usual. You can change how long attempts are kept with `PruneAfterDays`. Keep in mind that the checks compare a login with earlier ones, so pruning very aggressively makes every device look new again.
