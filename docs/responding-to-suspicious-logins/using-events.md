---
title: Using events
weight: 4
---

The package dispatches native events at key moments. Listen to build a dashboard, forward logins to security tools, or alert an admin without changing the preset. Every event has an `Attempt suspiciouslogin.LoginAttempt` field.

## Recorded

`Recorded` fires after every persisted successful or failed login. Assessed successes have score, level and reasons filled in, but actions have not run. Failures and `NonePreset` have nil assessment fields. Use it with `MonitorOnlyPreset` or `NonePreset` to include low-risk and unassessed attempts.

## Detected

`Detected` fires for medium and high risk successful logins before actions, including with `MonitorOnlyPreset`. It doesn't fire for `NonePreset`.

## Blocked

`Blocked` fires after `BlockLoginAction` saves the block and before logout. A listener must not assume the session is already logged out.

## Notifying admins of blocked logins

Register listeners explicitly with your Laravel application:

```go
Listeners: []laravel.Listener{
    laravel.Listen(func(ctx context.Context, e suspiciouslogin.Blocked) error {
        slog.WarnContext(ctx, "Blocked login", "attempt_id", e.Attempt.ID)
        return nil
    }),
},
```

Import `context`, `log/slog`, the package and `laravel "go.laravel.com"`. For Slack or email, dispatch your own registered queue job instead of doing network I/O in the listener. Configure its channel and worker in the host application.

## Listeners run during the login

These security events implement native `AtDispatch` timing, so they run immediately in the caller's context and transaction. A slow listener makes login slow. Use Laravel's queue and after-commit support for external delivery when working inside a transaction.

Returning an error stops the remaining login work. The session `Authenticator` logs out on recording errors, but manual recording does not do that extra cleanup. An event listener alone doesn't mark a block. Use `BlockLoginAction` or an appropriate custom action to reject authentication and persist its blocked state.
