---
title: Working with login attempts
weight: 4
---

Every login and failed login is stored as a `LoginAttempt`. Use these records to show recent activity, build an admin overview, or see how your preset scores real logins.

## What is stored

| Attribute | Contains |
| --- | --- |
| `UserType`, `UserID` | Stable account reference, empty for an unknown failed identifier |
| `Guard` | Login flow name, recorded as metadata |
| `Identifier` | Failed email address or username, never a password |
| `Successful` | Whether credentials succeeded, even if later blocked |
| `Blocked` | Whether a blocking action rejected the login |
| `IPAddress`, `UserAgent` | Taken from the request |
| `DeviceFingerprint` | Hash identifying the browser or device |
| `CountryCode`, `City`, `Latitude`, `Longitude` | Location, if available |
| `RiskScore`, `RiskLevel` | Nullable pointers, set only after assessment |
| `Reasons` | Nullable `*db.JSON[[]Reason]`, each with check, score and explanation |
| `Properties` | Nullable `*db.JSON[map[string]any]` with custom properties |
| `CreatedAt` | Attempt timestamp |

`attempt.User()` returns the stable `User` reference, not a lazy-loaded account. Resolve your own model when needed. JSON column wrappers serialize directly as their contained values.

## Inspecting scores and reasons

For the default model, query with Laravel's native model API:

```go
attempts, err := model.Query[suspiciouslogin.LoginAttempt]().
    WhereEq("user_type", "users").WhereEq("user_id", userID).
    Latest("created_at").OrderByDesc("id").Limit(10).Get(ctx)
```

Check `err` before displaying results. `IsSuspicious()` is true for medium and high risk. `Reasons` is nil for failed and unassessed logins, otherwise read `Reasons.V`. `Blocked` distinguishes a rejected login from an authenticated one.

## Showing users their recent logins

Add `WhereEq("successful", true)` to the query above. Add `WhereEq("blocked", false)` when you only want trusted logins. Always scope both user type and ID before displaying history to a user.

## Useful methods and queries

```go
attempt.IsSuspicious()
attempt.Trusted()
attempt.Location()
attempt.Property("tenant_id", nil)

history, err := suspiciouslogin.From(ctx).Store.History(ctx, &attempt)
```

History contains the other attempts of the same user up to this timestamp, newest first. It includes failures and blocks, so custom checks must filter with `Trusted()` when learning familiar behavior. History is scoped to the user, not the guard.

Use `WhereEq("successful", false)` for failures and `WhereGe("created_at", cutoff)` for a time window. With a [replacement store](/docs/laravel-suspicious-login-go/v1/advanced-usage/using-your-own-model), query your own model instead of the package table.
