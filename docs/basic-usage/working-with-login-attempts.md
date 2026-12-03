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

`attempt.UserReference()` returns the stored type and ID for low-level adapters. `attempt.User` is a native `morph_to` relationship, loaded explicitly with `model.Load`. JSON column wrappers serialize directly as their contained values.

## Declare relationships on your user model

Add a plain relationship field to your application model:

```go
type User struct {
    ID            int64                         `json:"id"`
    Email         string                        `json:"email"`
    Password      string                        `json:"-"`
    RememberToken *string                       `json:"-"`
    LoginAttempts []suspiciouslogin.LoginAttempt `json:"login_attempts,omitzero" model:"morph_many,name=user"`
}
```

Register the user model for inverse loading in `bootstrap/app.go`:

```go
Morphs: []any{models.User{}},
```

Load history or the account through the native model API:

```go
if err := model.Load(ctx, &user, "login_attempts"); err != nil {
    return err
}
if err := model.Load(ctx, &attempt, "user"); err != nil {
    return err
}
account, ok := attempt.User.(*models.User)
```

The inverse field accepts any model registered in `Morphs`, because applications own their user types. Check its concrete type before using it. Never serialize password or remember-token fields. For attempts without an account, such as unknown failed identifiers, use `UserReference` instead of loading the inverse relationship.

## Upgrading from v0.1.0

Replace `attempt.User()` calls with `attempt.UserReference()`. The name `User` now belongs to the relationship field. `Authenticator.Identify` is optional, and new model-first recording functions accept saved models. Native morph names use the model type, not its table name. Preserve any previously stored discriminator with `MorphName()`, for example `func (User) MorphName() string { return "users" }`. No database schema change is needed.

## Inspecting scores and reasons

For the default model, query with Laravel's native model API:

```go
attempts, err := model.Related[suspiciouslogin.LoginAttempt](&user, "login_attempts").
    Latest("created_at").OrderByDesc("id").Limit(10).Get(ctx)
```

Check `err` before displaying results. `IsSuspicious()` is true for medium and high risk. `Reasons` is nil for failed and unassessed logins, otherwise read `Reasons.V`. `Blocked` distinguishes a rejected login from an authenticated one.

## Showing users their recent logins

Add `WhereEq("successful", true)` to the query above. Add `WhereEq("blocked", false)` when you only want trusted logins. The relationship scopes both user type and ID. Authorize access to the user model before displaying its history.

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
