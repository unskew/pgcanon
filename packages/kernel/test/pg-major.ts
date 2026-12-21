/**
 * Core invariant: Skips a live test on servers older than the features its
 * fixtures plant, so one suite runs on every supported PostgreSQL major.
 */

import { inject, it } from "vitest";

/** `it`, but only on PostgreSQL `minMajor`+ (name the feature the fixture needs). */
export function itOnPg(minMajor: number, _feature: string): typeof it {
  const major = Math.floor(inject("pgTestConfig").serverVersionNum / 10_000);
  return major >= minMajor ? it : (it.skip as typeof it);
}
