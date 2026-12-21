/**
 * Core invariant: Plain readonly discriminated-union outcome and metric types
 * with zero runtime dependencies, shared identically across kernel and ports.
 */

/** Canonical UTC microsecond timestamp formatted as `YYYY-MM-DDTHH:MM:SS.ffffffZ`. */
export type PgInstant = string;

export interface ValidationIssue {
  readonly path: readonly (string | number)[];
  readonly message: string;
}

export type TransitionFailure<TGuard extends string, TConstraint extends string = never> =
  | { readonly kind: "InvalidInput"; readonly issues: readonly ValidationIssue[] }
  | { readonly kind: "NotFound" }
  | { readonly kind: "Forbidden"; readonly policy?: string }
  | { readonly kind: "StaleVersion"; readonly expected: number; readonly current: number }
  | { readonly kind: "GuardFailed"; readonly guard: TGuard; readonly detail?: string }
  | {
      readonly kind: "ConstraintViolation";
      readonly code: TConstraint;
      readonly constraint: string;
    }
  | { readonly kind: "IdempotencyConflict"; readonly key: string }
  | { readonly kind: "Contended"; readonly code: "40001" | "40P01" | "55P03" }
  | { readonly kind: "TimedOut"; readonly code: "57014" | "25P03" | "25P04" }
  /** The connection dropped BEFORE `COMMIT` was sent on every attempt: definitely not committed. */
  | { readonly kind: "ConnectionLost" }
  /** The connection dropped AFTER `COMMIT` was sent: outcome unknown. */
  | { readonly kind: "CommitUnknown"; readonly cause?: unknown };

export type TransitionResult<TValue, TGuard extends string, TConstraint extends string = never> =
  | {
      readonly status: "applied";
      readonly value: TValue;
      readonly receiptId?: string;
      readonly commitLsn?: string;
    }
  | {
      readonly status: "replayed";
      readonly value: TValue;
      readonly receiptId: string;
    }
  | {
      readonly status: "rejected";
      readonly reason: TransitionFailure<TGuard, TConstraint>;
    };

export type PreviewResult<TValue, TGuard extends string, TConstraint extends string = never> =
  | {
      readonly status: "previewed";
      readonly value: TValue;
    }
  | {
      readonly status: "replayed";
      readonly value: TValue;
      readonly receiptId: string;
    }
  | {
      readonly status: "rejected";
      readonly reason: TransitionFailure<TGuard, TConstraint>;
    };

export type ReadFailure =
  | { readonly kind: "InvalidInput"; readonly issues: readonly ValidationIssue[] }
  | { readonly kind: "NotFound" }
  | { readonly kind: "Forbidden"; readonly policy?: string }
  | { readonly kind: "Contended"; readonly code: "40001" | "40P01" | "55P03" }
  | { readonly kind: "TimedOut"; readonly code: "57014" | "25P03" | "25P04" }
  | {
      readonly kind: "ReplicaLag";
      readonly requiredLsn: string;
      readonly replayedLsn: string | null;
    };

export type ReadResult<TValue> =
  | { readonly status: "ok"; readonly value: TValue }
  | { readonly status: "failed"; readonly reason: ReadFailure };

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
