---
title: Using your own model
weight: 5
---

Go models are structs, not PHP subclasses. Replace `Config.Store` to use your own model, table or persistence layer. This is the equivalent of configuring PHP's login-attempt model.

```go
cfg.Store = MyLoginAttemptStore{}
```

The storage contract covers every path:

```go
type Store interface {
    Save(context.Context, *LoginAttempt) error
    Find(context.Context, int64) (LoginAttempt, error)
    History(context.Context, *LoginAttempt) ([]LoginAttempt, error)
    Failures(context.Context, *LoginAttempt, time.Duration) ([]LoginAttempt, error)
    Prune(context.Context, time.Time) (int64, error)
}
```

`LoginAttempt` here is `suspiciouslogin.LoginAttempt`. Map your model to this shared assessment value. Checks, actions and events use this value rather than an arbitrary concrete subclass. Put additional per-login data in `Properties` or load your custom model through the configured store. Your application can add its own methods, relations and queries to its model.

## Implementing the contract

- `Save` inserts when the ID is zero, updates otherwise, and writes the generated ID back to the pointer. Blocking saves the same attempt a second time.
- `Find` retrieves by ID. Preserve all assessment fields and properties across round-trips. Return your normal not-found error.
- `History` scopes both user type and ID, excludes this attempt and future timestamps, and returns newest first with a deterministic tie-breaker. It includes successes, failures and blocks so checks can filter appropriately. Do not scope it by guard.
- `Failures` returns failed attempts from the same IP, including unknown users, between `CreatedAt - window` and `CreatedAt`, both inclusive. Exclude the current attempt.
- `Prune` deletes at or before the supplied cutoff and returns the affected count.

Honor context cancellation and transactions, and make implementations safe for concurrent requests. The default `ModelStore` uses Laravel's native `model` API. Do not implement the other methods by delegating back to `ModelStore` if you changed tables, because that would split persistence and scoring history across models.

The [replacement-model integration test](https://github.com/spatie/laravel-suspicious-login-go/blob/main/service_test.go) contains a complete adapter that stores the attempt as JSON in a different native Laravel model. It exercises recording, history-based checks, failure lookup, block updates, queued custom mail and pruning, while leaving `login_attempts` empty.

## Migrations and pruning

Register your own migration instead of `CreateTable`. Schedule `suspiciouslogin.From(ctx).Prune(ctx)` as usual, which calls your configured store. Query your custom model for admin screens instead of importing the default model. Existing data migration is your application's responsibility.
