---
title: Testing
weight: 90
---

Run `go test -race ./...` to execute the tests and examples. Run `go vet ./...` for static checks and `go mod tidy -diff` to check dependency metadata. Format code with `gofmt -w .`.

Integration tests run an isolated Laravel Go host with real SQLite, native auth and cookie middleware. HTTP, events and mail use framework fakes. No API credentials or external calls are required.

The suite covers default and custom policies, inclusive thresholds, score caps, trusted history, distinct failed identifiers, time windows, impossible travel, circular hours, cancellation, driver outages, request-scoped Cloudflare trust, remembered sessions, blocked-session cleanup, encryption, replacement storage and a custom mailable. The alternate storage test uses a different native model and table for inserts, reads, history, block updates and pruning.

The port follows the [PHP package at 83441fc](https://github.com/spatie/laravel-suspicious-login/commit/83441fcc4972596dcae5c4c59ff8cce51171c604) and uses the [Rust port at 43a2880](https://github.com/spatie/laravel-suspicious-login-rust/commit/43a2880ef2b22a0c7a41e360353f324a68fc9f0d) as a reference. PHP defines behavior and extension points. The Go implementation uses native Laravel registration, storage, events, queues and authentication APIs rather than reproducing PHP container discovery.
