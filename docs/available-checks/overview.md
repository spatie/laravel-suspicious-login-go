---
title: Overview
weight: 1
---

A check looks at one aspect of a successful login and decides whether it is suspicious. When it is, the check adds points and stores a reason. The default warning email includes those reasons.

Checks don't notify or block users themselves. Your [preset](/docs/laravel-suspicious-login-go/v1/basic-usage/customizing-presets) chooses checks and actions. See [getting started](/docs/laravel-suspicious-login-go/v1/basic-usage/getting-started) for a complete example.

| Check | Flags a login when | Suggested score |
| --- | --- | --- |
| [New device](new-device) | The device was never used in a trusted login | 25 |
| [New IP](new-ip) | The IP address was never used in a trusted login | 10 |
| [New country](new-country) | The country was never used in a trusted login | 30 |
| [Multiple countries](multiple-countries) | Another country was used within an hour | 40 |
| [Impossible travel](impossible-travel) | Travel since the previous login is too fast | 60 |
| [Allowed and blocked countries](country) | The country is blocked or isn't allowed | 50 |
| [Failed attempts](failed-attempts) | This account had many recent failures | 30 |
| [Credential stuffing](credential-stuffing) | This IP recently failed on many identifiers | 40 |
| [Unusual time](unusual-time) | The user never logs in around this hour | 15 |
| [Suspicious user agent](suspicious-user-agent) | No agent, or a script or headless browser | 20 |
| [IP reputation](ip-reputation) | Tor exit node or reported for abuse | 50 |

These match the PHP checks' default scores. In Go, set fields explicitly when constructing checks. `DefaultPreset()` already supplies scores and options for its seven checks. Country policy, multiple countries, unusual time and IP reputation are opt-in.

```go
p.Checks = append(p.Checks, suspiciouslogin.NewDeviceCheck{Score: 40})
```

Usually replace an existing check rather than appending the same signal twice. Each check's page lists all options needed to reproduce PHP defaults. For application-specific signals, [create your own check](/docs/laravel-suspicious-login-go/v1/advanced-usage/creating-custom-checks).
