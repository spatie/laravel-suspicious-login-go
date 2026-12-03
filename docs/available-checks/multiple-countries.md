---
title: Multiple countries
weight: 12
---

`MultipleCountriesCheck` flags a login when the same user also logged in from another country within the last hour. Both countries can be familiar. Unlike [new country](new-country), this check detects a change of country over a short period, not a country the user has never visited.

This check needs a [geolocation driver](/docs/laravel-suspicious-login-go/v1/advanced-usage/geolocation-drivers) that returns country codes, not coordinates. When the country is unknown, the check passes. Only earlier successful, unblocked logins with a known country count.

## Usage

```go
suspiciouslogin.MultipleCountriesCheck{Score: 40, Minutes: 60}
```

Set `Minutes: 30, Score: 50` for a shorter window and a stronger signal.

The built-in presets do not enable this check. It can flag legitimate travel across nearby borders or VPN changes. Consider its weight alongside impossible travel and new country, since one login can trigger all three.
