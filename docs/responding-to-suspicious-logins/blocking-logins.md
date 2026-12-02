---
title: Blocking logins
weight: 2
---

Sometimes telling the user afterwards isn't enough. `BlockLoginAction` logs the user back out during the request and rejects the login with a validation error. Built-in presets never block. Add it to your own preset:

```go
p.OnMedium = []suspiciouslogin.Action{suspiciouslogin.NotifyUserAction{}}
p.OnHigh = []suspiciouslogin.Action{
    suspiciouslogin.NotifyUserAction{},
    suspiciouslogin.BlockLoginAction{},
}
```

When it runs, the action:

1. Marks the attempt blocked and saves it using the configured store.
2. Dispatches `Blocked`.
3. Logs out the current native session, or invokes your `Logout` callback.
4. Returns a validation error or the error from your custom response callback.

Propagate the error through your handler with `web.Fail`. JSON requests get 422 by default. Always put blocking last, because errors stop subsequent actions.

The default requires a session. It does not revoke API tokens or existing sessions. For token flows, record before issuing credentials and use a `Logout func(context.Context) error` callback or a custom action. The user has already been authenticated in a session flow when the action runs. Blocking does not undo earlier side effects.

## Customizing the error

```go
suspiciouslogin.BlockLoginAction{
    ErrorKey: "username",
    Message: "We blocked this login because it looked suspicious. Check your email.",
}
```

The default field is `email`. Messages and reasons are English strings. Unlike PHP, Go does not call Laravel's PHP translation helper. Supply translated strings or custom actions and mailables in your application.

## Customizing the response

```go
suspiciouslogin.BlockLoginAction{
    Respond: func(a *suspiciouslogin.LoginAttempt) error {
        return web.Errorf(403, "Login %d requires verification.", a.ID)
    },
}
```

The attempt is already blocked, its event has fired, and the user is logged out when `Respond` runs. Return a non-nil error for the handler to render. The default field and message options only affect the default validation response. Any verification flow belongs to your app.

## Letting a user in again

A blocked login doesn't make its device, IP or country known, so the next attempt may be blocked again. After confirming it was the real user, unblock the stored attempt:

```go
a.Blocked = false
err := suspiciouslogin.From(ctx).Store.Save(ctx, &a)
```

Check `err`. From then on, a successful attempt counts as trusted history.
