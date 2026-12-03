---
title: Allowed and blocked countries
weight: 6
---

`CountryCheck` flags logins from countries you block, or from countries that aren't on your allow list. Unlike the other checks, it doesn't look at the user's history.

None of the shipped presets use this check, because which countries make sense depends on your app. Add it to [your own preset](/docs/laravel-suspicious-login-go/v1/basic-usage/customizing-presets).

This check needs a [geolocation driver](/docs/laravel-suspicious-login-go/v1/advanced-usage/geolocation-drivers). When the country of a login is unknown, the check passes.

## Usage

```go
suspiciouslogin.CountryCheck{Score: 60, Allowed: []string{"BE", "NL", "LU"}}
```

To flag specific countries:

```go
suspiciouslogin.CountryCheck{Score: 100, Blocked: []string{"KP"}}
```

Countries are ISO 3166-1 alpha-2 codes, in any case. When you use both lists, blocked countries are checked first. Set `Score` explicitly to choose how many points the check adds.

This check only adds points. To enforce a policy, give it at least the high-risk threshold and configure `BlockLoginAction` in `OnHigh`. Unknown location still passes, so this is not a substitute for network access controls.
