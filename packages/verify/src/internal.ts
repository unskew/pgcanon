/**
 * `@pgcanon/verify/internal` — Unstable low-level catalog introspection and
 * SQL-parsing primitives shared with `@pgcanon/kernel`. Not covered by semver.
 */

export { sqlIdent } from "./bootstrap-sql.js";
export { parsePgQualifiedIdent } from "./catalog-diff-helpers.js";
export type { WithCatalogSessionOptions } from "./catalog-introspect-raw.js";
export {
  FALLBACK_RUNTIME_ROLES,
  FALLBACK_TRACKED_ROLES,
  runIntrospectionOnConn,
  withCatalogSession,
} from "./catalog-introspect-raw.js";
export { userSchemaPredicate } from "./catalog-queries-objects.js";
export {
  assertVerifyMode,
  displayText,
  isSecurityInvokerView,
  isUnconditionalBeforeTrigger,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
  quoteTypeNames,
} from "./catalog-types.js";
export {
  extractAllFlagValues,
  loadOverlayFromModule,
  redactDatabaseUrls,
} from "./cli-helpers.js";
