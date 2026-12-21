/**
 * Core invariant: Pure, zero-I/O O(V + E) BFS relation descendant closure
 * shared by `diffCatalogSnapshots` and `verifyAgainstReference` so nested
 * partitions and PostgreSQL `INHERITS` children can never escape protection
 * or incur quadratic fixpoint loops (Astra C3).
 */

import type { CatalogPartitionInfo } from "./catalog-types.js";

/**
 * Computes the transitive closure of `roots` across `partitions` (and optional
 * extra parent->child edges) in O(V + E) time using a single BFS queue.
 */
export function collectDescendantRelations(
  roots: Iterable<string>,
  partitions: readonly CatalogPartitionInfo[],
  options?: {
    readonly keyOf?: (schema: string, name: string) => string;
    readonly extraEdges?: readonly (readonly [parentKey: string, childKey: string])[];
  },
): Set<string> {
  const keyOf = options?.keyOf ?? ((schema: string, name: string) => `${schema}.${name}`);
  const childrenByParent = new Map<string, string[]>();
  const addEdge = (parentKey: string, childKey: string): void => {
    let list = childrenByParent.get(parentKey);
    if (list === undefined) {
      list = [];
      childrenByParent.set(parentKey, list);
    }
    list.push(childKey);
  };

  for (const p of partitions) {
    addEdge(keyOf(p.parentSchema, p.parentName), keyOf(p.schema, p.name));
  }
  if (options?.extraEdges !== undefined) {
    for (const [parentKey, childKey] of options.extraEdges) {
      addEdge(parentKey, childKey);
    }
  }

  const visited = new Set<string>(roots);
  const queue = [...visited];
  for (let head = 0; head < queue.length; head += 1) {
    const current = queue[head];
    if (current === undefined) continue;
    const children = childrenByParent.get(current);
    if (children === undefined) continue;
    for (const child of children) {
      if (!visited.has(child)) {
        visited.add(child);
        queue.push(child);
      }
    }
  }
  return visited;
}
