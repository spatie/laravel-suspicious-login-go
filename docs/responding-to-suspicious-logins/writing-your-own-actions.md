---
title: Writing your own actions
weight: 3
---

An action is anything that should happen when a login is suspicious. Notifying and blocking are built in. Write your own to alert a security team, require a second factor or end other sessions.

Implement `Execute(context.Context, *Service, *LoginAttempt) error`, or use `ActionFunc`:

```go
audit := suspiciouslogin.ActionFunc(func(ctx context.Context, s *suspiciouslogin.Service, a *suspiciouslogin.LoginAttempt) error {
    slog.WarnContext(ctx, "Suspicious login", "attempt_id", a.ID, "user_id", a.UserID, "risk_score", *a.RiskScore)
    return nil
})
p.OnHigh = []suspiciouslogin.Action{suspiciouslogin.NotifyUserAction{}, audit}
```

Import `log/slog` for the example. Configure logging in your application. Inject dependencies through fields or closures. Errors stop later actions and return to the login handler. Persist changes using `s.Store.Save(ctx, a)`.

## Sending a webhook

Queue an application-owned job so a slow endpoint doesn't hold up login. A job should contain only serializable fields, such as attempt ID, score, level and reasons. Capture the assessment before dispatch, rather than a live request or a closure. Register the actual job type with `Options.Jobs` and dispatch using Laravel's queue API.

In `Handle(ctx)`, read endpoint credentials from your application's configuration and use the native HTTP client with a timeout. Check unsuccessful responses so the worker can retry. Use an asynchronous connection and run a worker. With `sync`, delivery still runs during login. Let the receiver deduplicate by attempt ID.

This payload describes assessment before subsequent actions. It doesn't confirm whether the attempt was later blocked. Only send data the receiving service needs. Custom reasons can contain personal data.

## Asking for a second factor

Actions run during login, after native session authentication. A custom action can set a session marker that your own authorization middleware requires before allowing access. Alternatively, block and start a separate verification flow. Never treat a marker alone as enforcement. The middleware, page and challenge delivery belong to your app.

## Actions or events?

Actions belong to a preset and depend on risk, so use them for the response to a suspicious login. To react to every login regardless of preset, [listen for an event](/docs/laravel-suspicious-login-go/v1/responding-to-suspicious-logins/using-events).
