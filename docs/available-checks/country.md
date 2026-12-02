---
title: Allowed and blocked countries
weight: 6
---

`CountryCheck` flags countries you block, or countries outside your allow list. Unlike familiarity checks, it doesn't look at history.

No shipped preset enables it, because which countries make sense depends on your app. It needs a geolocation driver, and passes when the country is unknown.

## Usage

```go
suspiciouslogin.CountryCheck{Score: 60, Allowed: []string{"BE", "NL", "LU"}}
```

To flag specific countries:

```go
suspiciouslogin.CountryCheck{Score: 100, Blocked: []string{"KP"}}
```

Countries are ISO 3166-1 alpha-2 codes, in any case. Blocked countries are checked first when both lists are set. PHP's default score is 50, which you can set explicitly.

This check only adds points. To enforce a policy, give it at least the high-risk threshold and configure `BlockLoginAction` in `OnHigh`. Unknown location still passes, so this is not a substitute for network access controls.
