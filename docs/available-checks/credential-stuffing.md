---
title: Credential stuffing
weight: 8
---

In a credential stuffing attack, someone takes email addresses and passwords leaked by another site, and tries them on yours. Most fail. The few that work belong to people who reused their password.

`CredentialStuffingCheck` flags a successful login from an IP address that recently failed on many distinct identifiers. Unknown email addresses count too.

## Usage

```go
suspiciouslogin.CredentialStuffingCheck{Score: 40, Threshold: 5, Minutes: 60}
```

These are the values used by `DefaultPreset`.

### Customizing the threshold

Set `Threshold: 10, Minutes: 30` for ten or more identifiers in half an hour. Repeated failures on one identifier count once. The window includes its lower boundary and ends at the current login's timestamp.

If many users share an IP, such as an office network, raise the threshold. The IP must be present. Manual failures need an identifier to contribute meaningfully.
