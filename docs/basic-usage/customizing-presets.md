---
title: Customizing presets
weight: 3
---

A preset is a Go value. To change how the package behaves, modify a shipped preset or construct your own and assign it to `Config.Preset`.

## Configuring risk thresholds

```go
cfg.Preset.MediumThreshold = 30
cfg.Preset.HighThreshold = 60
```

Thresholds must satisfy `0 <= medium < high <= 100`. Callbacks run after environment defaults. A custom `Classify` function can replace threshold mapping entirely.

## Tweaking a shipped preset

Let's say you like `DefaultPreset`, but you want to block logins from one country and consider a new IP meaningless because your users mostly use mobile networks:

```go
p := suspiciouslogin.DefaultPreset()
var checks []suspiciouslogin.Check
for _, check := range p.Checks {
    if _, isNewIP := check.(suspiciouslogin.NewIPCheck); !isNewIP {
        checks = append(checks, check)
    }
}
p.Checks = append(checks, suspiciouslogin.CountryCheck{Score: 100, Blocked: []string{"KP"}})
p.HighThreshold = 60
p.OnHigh = []suspiciouslogin.Action{
    suspiciouslogin.NotifyUserAction{},
    suspiciouslogin.BlockLoginAction{},
}
cfg.Preset = p
```

## Writing your own preset

Construct `Preset` with checks and thresholds. `OnMedium` and `OnHigh` are optional action slices. Nil or empty means no action at that level:

```go
cfg.Preset = suspiciouslogin.Preset{
    MediumThreshold: 20,
    HighThreshold: 50,
    Checks: []suspiciouslogin.Check{
        suspiciouslogin.NewDeviceCheck{Score: 30},
        suspiciouslogin.ImpossibleTravelCheck{Score: 60, MaxSpeedKMH: 900, MinimumDistanceKM: 300},
        suspiciouslogin.FailedAttemptsCheck{Score: 30, Threshold: 3, Minutes: 30},
    },
    OnMedium: []suspiciouslogin.Action{suspiciouslogin.NotifyUserAction{}},
    OnHigh: []suspiciouslogin.Action{
        suspiciouslogin.NotifyUserAction{},
        suspiciouslogin.BlockLoginAction{Message: "This login was blocked. Please contact support if this was you."},
    },
}
```

Only the matching level's actions run. High risk does not also run medium actions. When modifying a shipped preset, leaving an action slice untouched keeps its existing behavior.

## Choosing scores and thresholds

Scores are points, not percentages. Give a strong signal, such as a blocked country, a score at or above your high risk threshold if it should block on its own. Give weak signals, such as a new IP, a low score so they matter only when they add up. Scores above 100 still produce a total of 100, and negative scores return an error.

Go check structs use explicit fields, not PHP fluent defaults. Set the score and every option you need, following each check's documented example. `DefaultPreset` already configures its checks.

For a completely different score mapping, set `p.Classify = func(score int) suspiciouslogin.RiskLevel { ... }`. It must return `Low`, `Medium` or `High`.
