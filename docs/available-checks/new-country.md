---
title: New country
weight: 4
---

`NewCountryCheck` flags a login from a country the user has never logged in from before.

This check needs a [geolocation driver](/docs/laravel-suspicious-login-go/v1/advanced-usage/geolocation-drivers). When the location of a login is unknown, the check passes. Earlier logins without a known country are ignored, so turning on geolocation in an existing app doesn't flag everybody's next login.

Only earlier successful, unblocked logins establish familiarity.

## Usage

```go
suspiciouslogin.NewCountryCheck{Score: 30}
```

`DefaultPreset` uses 30 points.
