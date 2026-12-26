# Releasing

`@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/tx`, and `@pgcanon/verify` always release together with the same version (ADR-007). Everything else in the workspace stays private, and `scripts/release.mjs` refuses to run otherwise.

## Choosing the version

Before `1.0.0`, npm's `^0.x.y` range accepts only later patches of the same `0.x`:

- **`0.x+1.0`** for anything a caller has to react to: a removed or renamed export, a new failure where a call used to succeed, or a different reported outcome.
- **`0.x.y+1`** for fixes and additions. These must also keep every `@pgcanon/core/internal` export, because a sibling package from an earlier patch may load the newer core.

## Steps

1. Start the container engine. The release gate tests PostgreSQL 15, 16, 17, and 19 in containers and 18 locally.
2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [<version>] - <YYYY-MM-DD>` and commit.
3. Run the extended connection-fault sweep. `pnpm test` runs only a part of it, without connection resets and with black holes only around `COMMIT`:

   ```bash
   PGCANON_WIRE_SWEEP=full pnpm exec vitest run packages/kernel/test/wire-faults
   ```

4. Set the versions, run the whole gate, commit, and tag. This never publishes, and it restores the manifests if a check fails:

   ```bash
   node scripts/release.mjs <version> --commit --tag
   ```

5. Check that you are signed in to npm (`npm whoami`), then publish:

   ```bash
   pnpm -r --filter @pgcanon/core --filter @pgcanon/pgtest --filter @pgcanon/tx --filter @pgcanon/verify publish
   ```

6. Push the release commit and its tag:

   ```bash
   git push origin main --follow-tags
   ```

7. In an empty project, install the published packages and run a pgtest quickstart and `pgcanon --version`.

`pnpm release:check` runs the same gate at the current version without changing anything.

## Not planned for a release yet

- **Tenant, user, and actor IDs other than `uuid`** (`bigint`, `text`) — design spike proposed in [ADR-008](ADR-008-NON-UUID-SCOPE-IDS.md); `0.3.0` adds the pure `@pgcanon/core` `ScopeId` spec/canonicalizer spike without changing defaults, with full runtime/SQL rollout targeted for `0.4.0`.
- **An optional `libpg_query` adapter** behind `PgQueryParserPort` (ADR-001).
