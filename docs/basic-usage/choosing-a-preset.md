---
title: Determine the preset
weight: 2
---

A preset decides which checks run, how much each one weighs, where risk levels start, and what happens at each level. The package ships with three:

| Preset | Use it when |
| --- | --- |
| `DefaultPreset()` | Notify medium and high risk logins without blocking |
| `MonitorOnlyPreset()` | Try the same checks and store results without actions |
| `NonePreset()` | Only record, without location lookups, checks or actions |

Set it in the callback passed to `New`:

```go
cfg.Preset = suspiciouslogin.MonitorOnlyPreset()
```

## Choosing a preset per login

`DeterminePreset` receives the attempt after properties are added. It can query your user model or inspect the guard and properties:

```go
cfg.DeterminePreset = func(ctx context.Context, a *suspiciouslogin.LoginAttempt) (suspiciouslogin.Preset, error) {
    if a.Property("skip_login_checks", false) == true {
        return suspiciouslogin.NonePreset(), nil
    }
    p := suspiciouslogin.DefaultPreset()
    if a.Guard == "admin" {
        p.MediumThreshold, p.HighThreshold = 20, 50
        p.OnHigh = []suspiciouslogin.Action{suspiciouslogin.BlockLoginAction{}}
    }
    return p, nil
}
```

The callback also applies to manual successful recording and `Assess`, but not failed logins. Return errors rather than silently selecting a weaker policy when a lookup fails. The selected value is retained through scoring and actions.

## Checks in DefaultPreset

`DefaultPreset` and `MonitorOnlyPreset` run the same checks:

| Check | Score when flagged |
| --- | --- |
| `NewDeviceCheck` | 25 |
| `NewIPCheck` | 10 |
| `NewCountryCheck` | 30 |
| `ImpossibleTravelCheck` | 60, above 900 km/h and at least 300 km |
| `FailedAttemptsCheck` | 30, from 5 failures in 15 minutes |
| `CredentialStuffingCheck` | 40, from 5 identifiers in 60 minutes |
| `SuspiciousUserAgentCheck` | 20 |

Both functions return thresholds of 40 and 70. Registration applies the threshold environment settings to the initial default preset. If you assign a replacement preset in a callback, set its thresholds explicitly when you want different values.
