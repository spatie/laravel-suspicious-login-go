---
title: Creating custom checks
weight: 1
---

Write a custom check when you want a signal the built-in checks don't cover, such as an admin account or an account inactive for months.

A check implements `Evaluate(context.Context, *Service, *LoginAttempt) (*Reason, error)`. Return nil to pass, a reason to flag, or an error to stop assessment. `CheckFunc` adapts a function:

```go
check := suspiciouslogin.CheckFunc(func(ctx context.Context, s *suspiciouslogin.Service, a *suspiciouslogin.LoginAttempt) (*suspiciouslogin.Reason, error) {
    if a.Property("is_admin", false) != true {
        return nil, nil
    }
    return &suspiciouslogin.Reason{
        Check: "AdminLoginCheck", Score: 30, Reason: "Login to an admin account",
    }, nil
})
cfg.Preset.Checks = append(cfg.Preset.Checks, check)
```

Read trusted account attributes from your database or a server-controlled properties callback, not from unvalidated input. Reasons are stored and included in warning mail, so write them for a person and avoid secrets.

## Looking at earlier logins

`s.Store.History(ctx, a)` returns other attempts of this user up to this timestamp, newest first. Filter with `Trusted()` when learning normal behavior:

```go
type DormantAccountCheck struct {
    Days, Score int
}

func (c DormantAccountCheck) Evaluate(ctx context.Context, s *suspiciouslogin.Service, a *suspiciouslogin.LoginAttempt) (*suspiciouslogin.Reason, error) {
    history, err := s.Store.History(ctx, a)
    if err != nil {
        return nil, err
    }
    for _, previous := range history {
        if !previous.Trusted() {
            continue
        }
        if previous.CreatedAt.AddDate(0, 0, c.Days).After(a.CreatedAt) {
            return nil, nil
        }
        return &suspiciouslogin.Reason{
            Check: "DormantAccountCheck", Score: c.Score,
            Reason: "First login after a long period of inactivity",
        }, nil
    }
    return nil, nil
}
```

Construct it with `DormantAccountCheck{Days: 180, Score: 25}`. `Store` is the configured model replacement, so do not query the default table inside custom checks unless that is deliberately your application's storage.

## Injecting dependencies

Give your check ordinary struct fields or capture dependencies in `CheckFunc`. Go does not resolve constructors from a PHP-style container. Checks run during login. Give external calls short timeouts, propagate cancellation and cache results where appropriate.
