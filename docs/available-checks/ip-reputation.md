---
title: IP reputation
weight: 11
---

`IPReputationCheck` flags logins from IP addresses with a bad reputation. These include Tor exit nodes and addresses that other sites reported for abuse.

This check needs an [IP reputation driver](/docs/laravel-suspicious-login-go/v1/advanced-usage/ip-reputation-drivers). With the default `NullReputation` driver, it never flags anything. Add the check to your preset as well as selecting a driver.

## Usage

```go
suspiciouslogin.IPReputationCheck{Score: 50, MinimumAbuseScore: 50}
```

Set `Score` to choose how many points the check adds.

### Customizing the check

Set `MinimumAbuseScore: 75` to flag reported abuse scores of 75 or more. Some people use Tor to protect privacy. Set `AllowTor: true` to stop flagging Tor alone. An abuse score can still trigger the check.
