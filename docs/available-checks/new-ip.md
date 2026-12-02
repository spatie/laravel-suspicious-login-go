---
title: New IP address
weight: 3
---

`NewIPCheck` flags a login from an IP address the user has never logged in from before.

On its own, a new IP address means little. Mobile networks, coffee shop wifi and home routers hand out new addresses all the time. That's why its score is low. It matters when it adds up with other signals, such as a new device.

Only earlier successful, unblocked logins count. The first login is never flagged.

## Usage

```go
suspiciouslogin.NewIPCheck{Score: 10}
```

`DefaultPreset` uses 10 points.
