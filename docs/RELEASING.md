# Releasing

`@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/tx`, and `@pgcanon/verify` always release together with the same version (ADR-007). Everything else in the workspace stays private, and `scripts/release.mjs` refuses to run otherwise.

## Choosing the version

Before `1.0.0`, npm's `^0.x.y` range accepts only later patches of the same `0.x`:

- **`0.x+1.0`** for anything a caller has to react to: a removed or renamed export, a new failure where a call used to succeed, or a different reported outcome.
- **`0.x.y+1`** for fixes and additions. These must also keep every `@pgcanon/core/internal` export, because a sibling package from an earlier patch may load the newer core.

## Steps

1. Start the container engine. The release gate tests PostgreSQL 15, 16, 17, and 19 in containers and 18 locally.
2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [<version>] - <YYYY-MM-DD>` and commit.
3. Set the versions, run the whole gate, commit, and tag. This never publishes, and it restores the manifests if a check fails:

   ```bash
   node scripts/release.mjs <version> --commit --tag
   ```

4. Check that you are signed in to npm (`npm whoami`), then publish:

   ```bash
   pnpm -r --filter @pgcanon/core --filter @pgcanon/pgtest --filter @pgcanon/tx --filter @pgcanon/verify publish
   ```

5. Push the release commit and its tag:

   ```bash
   git push origin main --follow-tags
   ```

6. In an empty project, install the published packages and run a pgtest quickstart and `pgcanon --version`.

`pnpm release:check` runs the same gate at the current version without changing anything.

## Not planned for a release yet

- **Tenant, user, and actor IDs other than `uuid`** (`bigint`, `text`).
- **An optional `libpg_query` adapter** behind `PgQueryParserPort` (ADR-001).
