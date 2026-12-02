---
title: How a login is scored
weight: 1
---

Every time someone tries to log in through `Authenticator`, the package stores a `LoginAttempt`. Failed attempts are only recorded, because there is nothing to protect yet. Successful logins go through a few more steps:

1. The package builds the attempt, adds properties, chooses a preset once, then looks up the IP address using your geolocation driver. `NonePreset` skips lookup and assessment.
2. It runs every check of the preset. Each check compares the login with earlier logins, recent activity on the same IP, or a configured signal.
3. Flagged checks add points. The total is capped at 100.
4. The preset turns the score into a risk level.
5. The attempt is saved with its score, level and reasons, then `Recorded` is dispatched.
6. Medium and high risk dispatch `Detected`, then run the actions for that level in order.

All of this happens during the login request, right after native authentication. That's why an action can still block the login. Propagate errors from the helper. On recording, assessment or action errors the session helper also logs out, rather than leaving an unassessed session signed in. Manual recording does not perform that extra session cleanup.

## Risk levels

With `DefaultPreset` and default thresholds:

| Score | Risk level |
| --- | --- |
| 0 to 39 | `suspiciouslogin.Low` |
| 40 to 69 | `suspiciouslogin.Medium` |
| 70 to 100 | `suspiciouslogin.High` |

A low risk login is recorded and nothing else happens. Medium and high risk logins are considered suspicious. Threshold comparisons are inclusive. See [customizing presets](/docs/laravel-suspicious-login-go/v1/basic-usage/customizing-presets).

## An example

Anna has been logging in every morning from Antwerp on her MacBook. Tonight, someone logs in from New York using Firefox on Windows. `DefaultPreset` sees a new device (+25), a new IP (+10), and a new country (+30). Antwerp to New York in ten hours is possible by plane, so impossible travel passes. Assuming the other checks pass, the score is 65, which is medium risk.

```go
*attempt.RiskScore      // 65
*attempt.RiskLevel      // suspiciouslogin.Medium
attempt.IsSuspicious() // true
attempt.Reasons.V      // []suspiciouslogin.Reason with check, score and explanation
```

## What counts as known

Familiarity checks only compare with earlier logins that were successful and not blocked. Failed attempts and blocked logins never make a device, IP address or country known. Otherwise an attacker could shape the user's history before logging in.

The first login is never flagged for a new device, IP or country. Earlier logins without a country do not establish country history.

## Logins that aren't recorded

Restoring a remember-me session doesn't call the helper and isn't recorded. Native `auth.Attempt` or `auth.Login` also won't record anything unless you replace them with the helper.

Set `Enabled` to false to disable helper recording. Explicit `RecordSuccessfulLogin`, `RecordFailedLogin` and `Assess` calls still work. Failed logins and `NonePreset` leave `RiskScore`, `RiskLevel` and `Reasons` nil.
