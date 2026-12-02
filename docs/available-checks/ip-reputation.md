---
title: IP reputation
weight: 11
---

`IPReputationCheck` flags Tor exit nodes and IPs reported for abuse. It needs an [IP reputation driver](/docs/laravel-suspicious-login-go/v1/advanced-usage/ip-reputation-drivers). With the default null driver it never flags anything. No built-in preset enables it.

## Usage

```go
suspiciouslogin.IPReputationCheck{Score: 50, MinimumAbuseScore: 50}
```

These values reproduce PHP defaults. Selecting a driver doesn't add this check for you.

### Customizing the check

Set `MinimumAbuseScore: 75` to flag reported abuse scores of 75 or more. Some people use Tor to protect privacy. Set `AllowTor: true` to stop flagging Tor alone. An abuse score can still trigger the check.
