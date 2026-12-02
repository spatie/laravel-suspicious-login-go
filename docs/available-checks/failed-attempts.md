---
title: Failed attempts
weight: 7
---

`FailedAttemptsCheck` flags a successful login when the same account had many failed logins shortly before it. That's what a successful password guessing attack looks like.

Only failures with this user's type and ID count. `Authenticator` resolves known users through the supplied provider. Unknown identifiers don't count here, but do count for [credential stuffing](credential-stuffing).

## Usage

```go
suspiciouslogin.FailedAttemptsCheck{Score: 30, Threshold: 5, Minutes: 15}
```

These are the values used by `DefaultPreset`.

### Customizing the threshold

Set `Threshold: 10, Minutes: 60` to flag ten or more failures in the last hour. The time window includes its lower boundary and excludes future attempts. History is account-scoped, not IP- or guard-scoped.
