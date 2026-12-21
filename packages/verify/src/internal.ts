/**
 * `@pgcanon/verify/internal` — Unstable low-level catalog introspection and
 * SQL-parsing primitives shared with `@pgcanon/kernel`. Not covered by semver.
 */

export {
  assertPg18Connection,
  CATALOG_SESSION_PIN_SQL,
  FALLBACK_RUNTIME_ROLES,
  FALLBACK_TRACKED_ROLES,
  parseRoleSettings,
  runIntrospectionOnConn,
  withCatalogSession,
} from "./catalog-introspect-raw.js";
export type { CatalogObjectsPart } from "./catalog-queries-objects.js";
export { introspectSchemaObjects, userSchemaPredicate } from "./catalog-queries-objects.js";
export {
  assertVerifyMode,
  decodeTriggerType,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
  sortVerifyDiagnostics,
} from "./catalog-types.js";
export {
  extractAllFlagValues,
  loadOverlayFromModule,
  redactDatabaseUrls,
} from "./cli-helpers.js";
