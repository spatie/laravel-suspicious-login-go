---
title: Failed attempts
weight: 7
---

`FailedAttemptsCheck` flags a successful login when the same account had many failed logins shortly before it. That's what a successful password guessing attack looks like.

Only failed attempts on this user's account count. Attempts with an unknown email address don't count here, but they do count for [credential stuffing](credential-stuffing).

## Usage

```go
suspiciouslogin.FailedAttemptsCheck{Score: 30, Threshold: 5, Minutes: 15}
```

These are the values used by `DefaultPreset`.

### Customizing the threshold

The example flags a login after 5 or more failed attempts in the last 15 minutes. Set `Threshold: 10, Minutes: 60` to flag ten or more failures in the last hour.
