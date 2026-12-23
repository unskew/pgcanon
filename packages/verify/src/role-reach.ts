/**
 * Core invariant: Pure role-membership reachability over a `CatalogSnapshot`'s
 * memberships: which roles a role can be, whose privileges it can use, and the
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

/** Memberships that give the member the granted role's privileges without `SET ROLE`. */
export function inheritedMemberships(
  memberships: readonly CatalogRoleMembershipInfo[],
): readonly CatalogRoleMembershipInfo[] {
  return memberships.filter((m) => m.inheritOption !== false);
}

export interface RoleReach {
  /** The roles it can be: itself, those it can `SET ROLE` to, and those it can grant itself. */
  readonly becomes: ReadonlySet<string>;
  /** The roles whose privileges it can use: those it can be, and what each of them inherits. */
  readonly uses: ReadonlySet<string>;
}

/**
 * What the `starts` can do through usable `memberships`. As in PostgreSQL, a chain of SET
 * options is what `SET ROLE` needs, a chain of INHERIT options is what passes privileges on,
 * and ADMIN on a role, inherited or not, is enough to grant oneself that role.
 */
export function roleReach(
  starts: Iterable<string>,
  memberships: readonly CatalogRoleMembershipInfo[],
  administrators: ReadonlySet<string>,
): RoleReach {
  const inherited = inheritedMemberships(memberships);
  const becomes = new Set<string>(starts);
  const uses = new Set<string>();
  for (const role of becomes) {
    const privileges = rolesReachableFrom([role], inherited);
    for (const held of privileges) uses.add(held);
    for (const m of memberships) {
      const maySet = m.member === role && m.setOption !== false;
      const mayGrant =
        m.adminOption === true && privileges.has(m.member) && !administrators.has(m.member);
      if (maySet || mayGrant) becomes.add(m.granted);
    }
  }
  return { becomes, uses };
}

/**
 * The application's roles with every role whose privileges they can use. An administrator can
 * reach every role it created, by design, so what it reaches says nothing about the application.
 */
export function expandRuntimeRoles(
  runtimeRoles: readonly string[],
  memberships: readonly CatalogRoleMembershipInfo[],
  administrators: ReadonlySet<string>,
): readonly string[] {
  const starts = runtimeRoles.filter((role) => !administrators.has(role));
  const { uses } = roleReach(starts, memberships, administrators);
  return [...new Set([...runtimeRoles, ...uses])].sort();
}

/**
 * `REVOKE` statements for one membership. PG 16+ removes only the grant of the grantor it
 * names, and refuses that while the member's own grants of the role depend on it.
 */
export function revokeMembershipSql(m: CatalogRoleMembershipInfo): string {
  const revoke = `REVOKE ${quoteIdent(m.granted)} FROM ${quoteIdent(m.member)}`;
  const cascade = m.passedOn === true ? " CASCADE" : "";
  if (m.grantors === undefined || m.grantors.length === 0) return `${revoke}${cascade};`;
  return m.grantors
    .map((grantor) => `${revoke} GRANTED BY ${quoteIdent(grantor)}${cascade};`)
    .join(" ");
}
