---
title: Introduction
weight: 1
---

Imagine someone logs in to your account from the other side of the world. If you're travelling, that might be perfectly normal. But if you're sitting at home in Antwerp, it's suspicious. Someone might have gotten hold of your credentials.

We've built this package to notify users about suspicious logins and let you decide what happens next. It checks the device, IP address, location and login history.

Each suspicious signal adds points to a successful login's risk score. Your preset decides which checks run and whether to notify the user, block the login or run your own actions.

For example, Anna usually logs in from Antwerp on her MacBook. Someone signs in to her account from a new device in New York. With `DefaultPreset` and its ipinfo location lookup:

```text
Login from a new device                  +25
Login from a new IP address (5.6.7.8)    +10
Login from a new country (US)            +30
                                         ----
Risk score                                65 → medium risk
```

A medium risk login emails Anna with those reasons when you configure the email resolver. `DefaultPreset` never blocks logins. You can [choose a built-in preset](/docs/laravel-suspicious-login-go/v1/basic-usage/choosing-a-preset) or [write your own](/docs/laravel-suspicious-login-go/v1/basic-usage/customizing-presets) to block high risk logins or run other actions.

Here's what a custom preset looks like:

```go
preset := suspiciouslogin.DefaultPreset()
preset.Checks = []suspiciouslogin.Check{
    suspiciouslogin.NewDeviceCheck{Score: 30},
    suspiciouslogin.ImpossibleTravelCheck{Score: 60, MaxSpeedKMH: 1000, MinimumDistanceKM: 300},
    suspiciouslogin.CountryCheck{Score: 60, Allowed: []string{"BE", "NL", "FR"}},
}
preset.OnHigh = []suspiciouslogin.Action{
    suspiciouslogin.NotifyUserAction{},
    suspiciouslogin.BlockLoginAction{},
}
```

The thresholds default to 40 for medium risk and 70 for high risk. Only the actions for the resulting risk level run. Put `BlockLoginAction` last because its error ends the login request.

Unlike the PHP package, Laravel Go v0.1.0 has no authentication events to listen for. Wire the package's `Authenticator` into your session login handler, or record attempts explicitly in a custom flow. Checks, actions and drivers are replaceable, and [events](/docs/laravel-suspicious-login-go/v1/responding-to-suspicious-logins/using-events) let you react to attempts yourself.

Follow [installation and setup](/docs/laravel-suspicious-login-go/v1/installation-setup), then [getting started](/docs/laravel-suspicious-login-go/v1/basic-usage/getting-started) for a complete preset and login flow. Examples use the import name `suspiciouslogin` for `github.com/spatie/laravel-suspicious-login-go`.
