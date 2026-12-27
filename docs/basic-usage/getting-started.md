---
title: Getting started
weight: 0
---

After [installing the package](/docs/laravel-suspicious-login-go/v1/installation-setup), this example adds suspicious-login detection to a Laravel Go application with session authentication. We'll notify users when they log in from a new country, and block the login when the device is new too.

## Create a preset

A preset chooses the checks to run, their scores, and the actions for medium and high risk:

```go
func loginPreset() suspiciouslogin.Preset {
    p := suspiciouslogin.DefaultPreset()
    p.Checks = []suspiciouslogin.Check{
        suspiciouslogin.NewDeviceCheck{Score: 30},
        suspiciouslogin.NewCountryCheck{Score: 40},
    }
    p.OnHigh = []suspiciouslogin.Action{
        suspiciouslogin.NotifyUserAction{},
        suspiciouslogin.BlockLoginAction{},
    }
    return p
}
```

Each check adds its score when it flags the login. The thresholds default to 40 for medium risk and 70 for high risk. `NotifyUserAction` queues email, and `BlockLoginAction` persists the block, logs the user out and returns a validation error. Put blocking last because it ends the request. High risk runs only `OnHigh`, not the medium-risk actions as well.

Select the preset in your registration callback, alongside the `Email` resolver from installation:

```go
cfg.Preset = loginPreset()
```

## Wire the login handler

Laravel Go's authentication events do not record this package's login history automatically. Call `Authenticator.Attempt` instead of `auth.Attempt` in your existing handler after validating the input. `models.User` must implement `auth.Authenticatable` as described in [installation](/docs/laravel-suspicious-login-go/v1/installation-setup):

```go
import (
    "github.com/spatie/laravel-suspicious-login-go"
    "go.laravel.com/auth"
    "go.laravel.com/web"

    "app/models"
)

func authenticate(r *web.Request, email, password string, remember bool) *web.Response {
    login := suspiciouslogin.Authenticator[models.User]{
        Users: auth.ModelUsers[models.User]{},
        Guard: "web",
    }
    if err := login.Attempt(r, email, password, remember); err != nil {
        return web.Fail(err)
    }
    return auth.RedirectIntended("/dashboard")
}
```

Use the same user provider in `Users` as the host's auth configuration. The helper derives identity from the model's primary key and `model.MorphName`, not its route key. Set `Identify` only for a custom non-model provider or to preserve an existing identity mapping. For an already validated user, call `login.Login(r, user, remember)`. The guard string is stored as metadata, not used to select another Go guard. Set `ErrorKey` when invalid credentials should attach to a field other than `email`. Keep normal input validation in your application. `Authenticator.Attempt` inherits Laravel's five-attempts-per-minute limit for each login and client network, so remove duplicate application throttles. Throttled JSON requests receive HTTP 429 and are not recorded or risk-scored.

## What happens at login

Suppose Anna has already logged in successfully from her usual browser in Belgium. With this preset:

| Login | Score | Risk | Result |
| --- | --- | --- | --- |
| Known device, known country | 0 | low | Record the attempt, no action |
| New device, known country | 30 | low | Record the attempt, no action |
| Known device, new country | 40 | medium | Record the attempt and notify Anna |
| New device, new country | 70 | high | Record, notify Anna and block the login |

The first login has no history to compare against, so these two checks don't flag it. Failed logins are recorded but aren't scored, and failed or blocked attempts don't make a device or country familiar. VPNs and legitimate travel can trigger country checks. Choose scores and actions that suit your application.

## Customize further

- [Inspect login attempts](/docs/laravel-suspicious-login-go/v1/basic-usage/working-with-login-attempts) to see scores, reasons and blocks.
- [Choose a preset per login](/docs/laravel-suspicious-login-go/v1/basic-usage/choosing-a-preset) to apply stricter checks to admins or skip assessment.
- [Add custom properties](/docs/laravel-suspicious-login-go/v1/basic-usage/adding-custom-properties) to store application context.
- [Record logins manually](/docs/laravel-suspicious-login-go/v1/basic-usage/recording-logins-manually) for token flows. Don't combine manual recording with the helper for the same login.
- [Write your own checks](/docs/laravel-suspicious-login-go/v1/advanced-usage/creating-custom-checks), [actions](/docs/laravel-suspicious-login-go/v1/responding-to-suspicious-logins/writing-your-own-actions) or [event listeners](/docs/laravel-suspicious-login-go/v1/responding-to-suspicious-logins/using-events).
