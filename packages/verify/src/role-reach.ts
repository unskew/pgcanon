/**
 * Core invariant: Pure role-membership reachability over a `CatalogSnapshot`'s
 * memberships: which roles a role can act as, directly or through others, and the
 * exact `REVOKE` that removes a membership. Zero I/O or `pg` imports.
 */

import { type CatalogRoleMembershipInfo, quoteIdent } from "./catalog-types.js";

/**
 * Memberships that let the member use the granted role: through INHERIT, through SET, or
 * through ADMIN alone, because its holder can grant itself the rest. On PG 16+ a CREATEROLE
 * role gets ADMIN on every role it creates, which is how it administers them, so ADMIN alone
 * does not count for those (`administrators`). An option the snapshot does not record counts.
 */
export function usableMemberships(
  memberships: readonly CatalogRoleMembershipInfo[],
  administrators: ReadonlySet<string>,
): readonly CatalogRoleMembershipInfo[] {
  return memberships.filter(
    (m) =>
      m.inheritOption !== false ||
      m.setOption !== false ||
      (m.adminOption === true && !administrators.has(m.member)),
  );
}

/** The `starts` and every role reachable from them through `memberships`. */
export function rolesReachableFrom(
  starts: Iterable<string>,
  memberships: readonly CatalogRoleMembershipInfo[],
): ReadonlySet<string> {
  const grantedTo = new Map<string, string[]>();
  for (const m of memberships) {
    const granted = grantedTo.get(m.member);
    if (granted === undefined) grantedTo.set(m.member, [m.granted]);
    else granted.push(m.granted);
  }
  const reached = new Set<string>(starts);
  for (const role of reached) {
    for (const granted of grantedTo.get(role) ?? []) reached.add(granted);
  }
  return reached;
}

/**
 * The application's roles with every role they can act as. An administrator can reach every
 * role it created, by design, so what it reaches says nothing about the application.
 */
export function expandRuntimeRoles(
  runtimeRoles: readonly string[],
  memberships: readonly CatalogRoleMembershipInfo[],
  administrators: ReadonlySet<string>,
): readonly string[] {
  const starts = runtimeRoles.filter((role) => !administrators.has(role));
  return [...new Set([...runtimeRoles, ...rolesReachableFrom(starts, memberships)])].sort();
}

/** `REVOKE` statements for one membership; PG 16+ removes only the grant of the grantor it names. */
export function revokeMembershipSql(m: CatalogRoleMembershipInfo): string {
  const revoke = `REVOKE ${quoteIdent(m.granted)} FROM ${quoteIdent(m.member)}`;
  if (m.grantors === undefined || m.grantors.length === 0) return `${revoke};`;
  return m.grantors.map((grantor) => `${revoke} GRANTED BY ${quoteIdent(grantor)};`).join(" ");
}
