---
title: Adding custom properties
weight: 5
---

Your app probably knows things about a login that the package doesn't, such as which tenant the user logged in to or which version of your mobile app they used. Store those with every login attempt as custom properties.

Register a callback in your package configuration:

```go
cfg.Properties = func(r *web.Request, user suspiciouslogin.User) (map[string]any, error) {
    return map[string]any{
        "app_version": r.Header.Get("X-App-Version"),
        "device": map[string]any{"model": r.Header.Get("X-Device-Model")},
    }, nil
}
```

It runs for successful and failed logins. An unknown failed account has an empty `User` reference. Properties are stored as JSON. Read them with `Property`, which understands dot-separated nested maps:

```go
attempt.Property("device.model", nil)
attempt.Property("missing", "default")
```

`Properties` is nil when there are none, otherwise `Properties.V` contains the map. Do not treat client-supplied headers as trusted authorization data.

## Using properties in a check

The callback runs while the attempt is being built, before preset selection and checks. A [custom check](/docs/laravel-suspicious-login-go/v1/advanced-usage/creating-custom-checks) can use properties to detect an unfamiliar tenant or app version. Use server-side account data when checking membership.

## Passing properties when recording manually

```go
attempt, err := suspiciouslogin.RecordSuccessfulLogin(r, user, suspiciouslogin.LoginOptions{
    Guard: "api",
    Properties: map[string]any{"token_name": "mobile"},
})
if err != nil {
    return web.Fail(err)
}
return web.JSON(map[string]any{"requires_verification": attempt.IsSuspicious()})
```

Explicit properties merge with the callback's properties. When both set the same key, the explicit value wins.

## Keep personal data out

Properties stay in your database for as long as you keep attempts. Only store what you need to detect suspicious logins or investigate one later. Never store passwords, tokens or other secrets.
