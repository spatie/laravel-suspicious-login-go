---
title: IP reputation drivers
weight: 3
---

The IP reputation check asks a driver whether an IP is a Tor exit node and how likely it is to be abusive. Only that check uses these drivers, and no built-in preset enables it.

To enable Tor detection:

```go
cfg.Reputation = suspiciouslogin.TorDriver{}
cfg.Preset.Checks = append(cfg.Preset.Checks,
    suspiciouslogin.IPReputationCheck{Score: 50, MinimumAbuseScore: 50},
)
```

| Driver | Tor | Abuse score | Needs |
| --- | --- | --- | --- |
| `NullReputation` | no | no | Nothing, the default |
| `TorDriver` | yes | no | Nothing |
| `AbuseIPDBDriver` | yes | yes | API key |

Selecting a driver doesn't add a check. The check adds points, not an automatic block. This example keeps the preset's existing notification actions.

Results are cached per IP for a day. Set `ReputationTTL` to a different `time.Duration`, or zero to bypass this cache. Private and reserved IPs are never looked up. Entries are shared between drivers. Refresh an address with `cache.Forget(ctx, "suspicious-login:ip-reputation:8.8.8.8")`, checking the returned error.

## Tor

`TorDriver` downloads [the Tor Project's exit node list](https://check.torproject.org/torbulkexitlist) and caches the list for one hour independently of the per-IP cache. It costs nothing and needs no account. Supply `ExitNodeListURL` for a different feed. Requests time out after five seconds.

## AbuseIPDB

```go
cfg.Reputation = suspiciouslogin.AbuseIPDBDriver{Key: key}
```

Read `key` from your application's environment or secret configuration. A missing key returns an error. The API returns a Tor flag and an abuse confidence score from 0 to 100 based on reports in the last 90 days. Requests time out after two seconds.

Network errors, invalid responses and unsuccessful HTTP statuses yield no reputation signal, so other checks can still flag the login. Cancellation propagates as an error rather than quietly allowing the request.

## Creating your own driver

Implement `ReputationDriver.Check(context.Context, string) (Reputation, error)` or use `ReputationFunc`:

```go
cfg.Reputation = suspiciouslogin.ReputationFunc(func(ctx context.Context, ip string) (suspiciouslogin.Reputation, error) {
    score := 75
    return suspiciouslogin.Reputation{AbuseScore: &score}, nil
})
```

Replace the example result with your service. A nil `AbuseScore` means unknown. Its results use the same cache as the built-in drivers. Add `IPReputationCheck` to the preset as shown above.
