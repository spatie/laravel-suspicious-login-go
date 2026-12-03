---
title: Credential stuffing
weight: 8
---

In a credential stuffing attack, someone takes a list of email addresses and passwords leaked by another site, and tries them one after another on yours. Most of them fail. The few that work belong to people who reused their password.

`CredentialStuffingCheck` recognizes that pattern. It flags a successful login from an IP address that recently failed to log in to many different accounts. Failed attempts on email addresses that don't exist count too.

## Usage

```go
suspiciouslogin.CredentialStuffingCheck{Score: 40, Threshold: 5, Minutes: 60}
```

These are the values used by `DefaultPreset`.

### Customizing the threshold

The example flags a login when the IP address failed on 5 or more different accounts in the last 60 minutes. Many failures on the same account don't count, that's what the [failed attempts check](failed-attempts) is for. Set `Threshold: 10, Minutes: 30` for ten or more accounts in half an hour.

If many of your users share one IP address, for example because they all work in the same office, raise the threshold.
