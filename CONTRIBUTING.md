# Contributing

Needs Go 1.27, golangci-lint v2 and, for the demo, Docker with Compose.

```bash
docker run -d -p 6379:6379 redis:8.12-alpine
export REDIS_ADDR=localhost:6379   # without it the Redis tests are skipped
make race lint                     # what CI runs first
make fuzz FUZZTIME=10s
make demo-up demo-smoke demo-ratelimit demo-chaos demo-down
```

- Branch from `main` and open a pull request. CI must be green: lint, tests with the race
  detector, at least 85% coverage, fuzzing, vulnerability scans, the compose demo and a
  deployment to kind.
- A bug fix comes with a test that fails without it.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org): `fix(breaker): ...`.
- A new config key needs validation, a line in [docs/configuration.md](docs/configuration.md)
  and an entry in [CHANGELOG.md](CHANGELOG.md).
- A decision with real alternatives gets a short record in [docs/adr](docs/adr).
- Merging to `main` deploys the public demo.
