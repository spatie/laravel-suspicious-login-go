---
title: Multiple countries
weight: 12
---

`MultipleCountriesCheck` flags a login when the same user logged in from another country recently. Both countries can be familiar. Unlike [new country](new-country), this detects a change over a short period, not a country never visited.

The check needs country codes, not coordinates. It passes if the current country is unknown. Earlier failures, blocks, unknown countries and other accounts don't count. The window includes its lower boundary and ends at the current attempt's timestamp.

## Usage

```go
suspiciouslogin.MultipleCountriesCheck{Score: 40, Minutes: 60}
```

Set `Minutes: 30, Score: 50` for a shorter window and a stronger signal.

The built-in presets do not enable this check. It can flag legitimate travel across nearby borders or VPN changes. Consider its weight alongside impossible travel and new country, since one login can trigger all three.
