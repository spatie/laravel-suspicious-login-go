---
title: Notifying users
weight: 1
---

`NotifyUserAction` emails the user about a suspicious login. `DefaultPreset` notifies at medium and high risk. To notify at both levels in your own preset:

```go
p.OnMedium = []suspiciouslogin.Action{suspiciouslogin.NotifyUserAction{}}
p.OnHigh = []suspiciouslogin.Action{suspiciouslogin.NotifyUserAction{}}
```

The email lists the time, IP, location and device, together with reasons. Set `Config.Email` to resolve the current account email from its `User` reference. Return empty for deleted users and missing addresses, as shown in installation. Nil `Email` skips delivery entirely.

Warning mail uses Laravel's native queue. Configure mail, an asynchronous queue connection and a worker. With `sync`, delivery happens immediately. The default `log` mailer does not send to a recipient. Actions still run in order, and sending mail does not mean the login was blocked.

## Customizing the email view

The Go default is plain text, not a published Blade view. Replace `Config.Mailable` with a native mailable factory to use an application-owned HTML or text view. The factory receives the whole attempt.

## Customizing the subject

Keep the default body while changing its subject:

```go
type LoginAlert struct{ Attempt suspiciouslogin.LoginAttempt }

func (m LoginAlert) Build(ctx context.Context) mail.Message {
    message := (suspiciouslogin.SuspiciousLoginMail{Attempt: m.Attempt, AppName: "My app"}).Build(ctx)
    message.Subject = "Was this you?"
    return message
}
```

Register it:

```go
cfg.Mailable = func(ctx context.Context, a suspiciouslogin.LoginAttempt) mail.Mailable {
    return LoginAlert{Attempt: a}
}
```

## Using your own mailable

Implement `Build(ctx context.Context) mail.Message` and return your own subject and `Text`, `HTML` or `View` with `Data`. Import `"context"` and `"go.laravel.com/mail"`. Pass `ctx` when calling the default mailable's `Build` method. Let the view escape user agents and custom reasons. The default uses plain text to avoid HTML injection.

Set `Mailer`, `QueueConnection` and `Queue` in package config to choose delivery destinations. Laravel serializes the built email for its worker, so there is no package-specific job class to override or register. The factory need not be serialized. To send synchronously instead, replace this action with an `ActionFunc` that calls native `mail.To(...).Send`.

## Using Laravel notifications instead

Write a custom action that resolves your user and dispatches the application's notification. Choose channels, routing and queue behavior there. `Config.Mailable` only affects `NotifyUserAction`, not your own notification action.
