/**
 * Core invariant: Plain readonly value, metric, and runtime-context types with
 * zero runtime dependencies shared across the composable toolkit.
 */

/** Canonical UTC microsecond timestamp formatted as `YYYY-MM-DDTHH:MM:SS.ffffffZ`. */
export type PgInstant = string;

export interface RoundTripMetrics {
  readonly envelopeRoundTrips: number;
  readonly bodyRoundTrips: number;
}

export interface ScopeRuntimeContext {
  readonly tenantId?: string | undefined;
  readonly userId?: string | undefined;
  readonly shareResourceId?: string | undefined;
  readonly inviteId?: string | undefined;
  readonly actor?: string | undefined;
}
