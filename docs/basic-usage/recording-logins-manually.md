---
title: Recording logins manually
weight: 6
---

For session logins, use `Authenticator.Attempt` or `.Login`. For a flow that issues API tokens, record the login yourself after credential validation and before issuing the token:

```go
attempt, err := suspiciouslogin.RecordSuccessfulLogin(r, user, suspiciouslogin.LoginOptions{Guard: "api"})
if err != nil {
    return web.Fail(err)
}
if attempt.IsSuspicious() {
    // Your application can require extra verification here.
}
```

`user` is a pointer to your saved user model. On credential failure, call `suspiciouslogin.RecordFailedLogin(r, user, identifier, suspiciouslogin.LoginOptions{Guard: "api"})`. For an unknown account, pass a typed nil pointer, such as `(*models.User)(nil)`. Never pass the password. Propagate recording errors and return your application's authentication failure response.

Both functions take the request explicitly and accept `LoginOptions.Properties`. They derive the user's morph name and primary key using native model metadata and reject unsaved models. Successful recording chooses the preset, locates, assesses, persists, dispatches events and runs actions. `NonePreset` records without lookups or assessment. Low-level service methods accepting `Login` remain available for custom non-model providers.

For token authentication, use actions that support your flow and reject issuance on any returned error. `Guard` only records a name. The default `BlockLoginAction` logs out a session and does not revoke API tokens. Supply its `Logout` callback or write a custom action to clean up stateless credentials. Do not combine manual recording and the session helper for the same login.

Both methods work even when `Enabled` is false. That setting only disables recording by `Authenticator`.

## Scoring without saving

Create an unsaved attempt and pass it to `Assess`:

```go
a := suspiciouslogin.LoginAttempt{
    UserType: "users", UserID: userID, Successful: true,
    IPAddress: r.IP(), UserAgent: r.UserAgent(),
    DeviceFingerprint: fingerprint,
    CountryCode: "BE",
    CreatedAt: date.Now(r),
}
if err := suspiciouslogin.From(r).Assess(r, &a); err != nil {
    return web.Fail(err)
}
```

`Assess` fills the score, level and reasons, but doesn't save, dispatch events, geolocate or run actions. It only looks at supplied attributes and history, so fill in the fingerprint and location yourself. Use `s.Config.Fingerprinter.Fingerprint(r)` and `s.Locate(r, r.IP())` when needed, checking both errors. Import `go.laravel.com/date` for framework-controlled time.

Preset selection uses the same callback as recording. `NonePreset` clears score, level and reasons. Pass a preset as an optional third argument to bypass selection, for example `s.Assess(r, &a, suspiciouslogin.MonitorOnlyPreset())`.
