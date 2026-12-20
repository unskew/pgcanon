/**
 * `@pgcanon/kernel/tx` — Re-exports standalone `@pgcanon/tx` plus full-kernel
 * `Transition`, `atomic`, and write-compiler exports. Zero runtime imports of
 * `Projection` / `expr` AST.
 */

export * from "@pgcanon/tx";
export type {
  CompileCteOptions,
  DeletableTableName,
  DeleteEffectOptions,
  EffectBuilders,
  InsertableTableName,
  ReconcileChildrenEffectOptions,
  UpdatableTableName,
  UpdateEffectOptions,
} from "./compile-write.js";
export {
  compileCteStatement,
  compileEffect,
  compileLockStatement,
  createEffectBuilders,
  deriveLockStrength,
  planLockOrder,
  planLockOrderWithIndices,
} from "./compile-write.js";
export type { AtomicStep } from "./exec-transition.js";
export { apply, atomic, can, canApply, preview, unsafeSql } from "./exec-transition.js";
export { definerTransition, lockedTransition, sqlTransition } from "./transition.js";
export type {
  TransitionBuilder,
  TransitionDefinerTerminalSpec,
  TransitionLockedTerminalSpec,
  TransitionSqlTerminalSpec,
} from "./transition-builder.js";
export { transition } from "./transition-builder.js";
export type {
  AdvisoryLockSpec,
  AnyTransition,
  BaseTransitionSpec,
  CanEvaluationResult,
  CanReadExecutor,
  CteStageSpec,
  DecideOutcome,
  DefinerTransitionSpec,
  DeleteEffectNode,
  DerivedCanAnchorSpec,
  EffectNode,
  InsertEffectNode,
  InsertManyEffectNode,
  LockedTransitionSpec,
  LockPeersSpec,
  LockSpec,
  PreviewRunResult,
  ReconcileChildRow,
  ReconcileChildrenEffectNode,
  ScopeLockSpec,
  SqlTraceEvent,
  SqlTransitionSpec,
  Transition,
  TransitionContext,
  TransitionRunOptions,
  TransitionRunResult,
  TransitionTestHookContext,
  TransitionTestHooks,
  UpdateEffectNode,
} from "./types/transition-types.js";
