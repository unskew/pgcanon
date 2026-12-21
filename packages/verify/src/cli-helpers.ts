/**
 * Core invariant: Internal CLI utility helpers shared by `packages/verify/src/cli.ts`
 * and private `packages/kernel/src/cli.ts` (via workspace-only `@pgcanon/verify/internal`),
 * keeping the published `@pgcanon/verify/cli` surface strictly focused on `runCli` and `CliIo`.
 */

import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { defineOverlay, type SemanticOverlay } from "@pgcanon/core";

const URL_USERINFO_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s/?#]+@/gi;
const URL_QUERY_PASSWORD_RE = /([?&]password=)[^&#\s]*/gi;
const LIBPQ_PASSWORD_RE = /(\bpassword\s*=\s*)('(?:\\'|''|[^'])*'|\S+)/gi;

const SENSITIVE_FLAG_NAMES = new Set(["url", "ref-url", "admin-url"]);

function redactInlineCredentials(text: string): string {
  return text
    .replace(URL_USERINFO_RE, "$1***@")
    .replace(URL_QUERY_PASSWORD_RE, "$1***")
    .replace(LIBPQ_PASSWORD_RE, "$1***");
}

function unquoteLibpqValue(raw: string): string {
  if (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) {
    return raw.slice(1, -1).replaceAll("\\'", "'").replaceAll("''", "'");
  }
  return raw;
}

/** Redacts userinfo (`://user:pass@`), `?password=`, libpq `password=`, and raw passwords. */
export function redactDatabaseUrls(text: string, rawUrl?: string): string {
  let out = text;
  if (rawUrl !== undefined && rawUrl.length > 0) {
    const redactedUrl = redactInlineCredentials(rawUrl);
    if (redactedUrl !== rawUrl) {
      out = out.replaceAll(rawUrl, redactedUrl);
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.password.length >= 4) {
        out = out.replaceAll(parsed.password, "***");
      }
      if (parsed.password.length > 0) {
        const decoded = decodeURIComponent(parsed.password);
        if (decoded.length >= 4) {
          out = out.replaceAll(decoded, "***");
        }
      }
      for (const paramPw of parsed.searchParams.getAll("password")) {
        if (paramPw.length >= 4) {
          out = out.replaceAll(paramPw, "***");
          out = out.replaceAll(encodeURIComponent(paramPw), "***");
        }
      }
    } catch {
      // Keyword-value or unparseable connection string; extract password=... values below.
    }
    for (const match of rawUrl.matchAll(LIBPQ_PASSWORD_RE)) {
      const rawPw = match[2];
      if (rawPw !== undefined) {
        const unquoted = unquoteLibpqValue(rawPw);
        if (rawPw.length >= 4) out = out.replaceAll(rawPw, "***");
        if (unquoted.length >= 4) out = out.replaceAll(unquoted, "***");
      }
    }
  }
  return redactInlineCredentials(out);
}

function isOverlayObject(value: unknown): value is SemanticOverlay {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  const spec = v["spec"];
  if (typeof spec !== "object" || spec === null || Array.isArray(spec)) return false;
  const s = spec as Record<string, unknown>;
  const tables = v["tables"] as { readonly get?: unknown; readonly entries?: unknown } | null;
  const ignoreTables = v["ignoreTables"] as { readonly has?: unknown } | null;
  return (
    typeof tables === "object" &&
    tables !== null &&
    typeof tables.get === "function" &&
    typeof tables.entries === "function" &&
    typeof ignoreTables === "object" &&
    ignoreTables !== null &&
    typeof ignoreTables.has === "function" &&
    typeof s["tables"] === "object" &&
    s["tables"] !== null &&
    !Array.isArray(s["tables"])
  );
}

/** Dynamically imports and re-validates a `SemanticOverlay` export from a JS/TS module. */
export async function loadOverlayFromModule(
  cwd: string,
  overlayPath: string,
  exportName: string | undefined,
): Promise<SemanticOverlay> {
  const absPath = resolve(cwd, overlayPath);
  let mod: Record<string, unknown>;
  try {
    mod = (await import(pathToFileURL(absPath).href)) as Record<string, unknown>;
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { readonly code?: unknown }).code
        : undefined;
    if (code === "ERR_UNKNOWN_FILE_EXTENSION" && /\.(?:m|c)?ts$/i.test(overlayPath)) {
      throw new Error(
        `Cannot load TypeScript overlay "${overlayPath}" on ${process.version}: native TypeScript type-stripping is enabled by default on Node >=22.18.0. On Node 22.12–22.17, run with NODE_OPTIONS=--experimental-strip-types or pass a compiled .js/.mjs overlay module.`,
        { cause: err },
      );
    }
    throw err;
  }

  let candidate: unknown;
  if (exportName !== undefined) {
    if (!Object.hasOwn(mod, exportName)) {
      const available = Object.keys(mod).sort().join(", ");
      throw new Error(
        `Export "${exportName}" not found in ${overlayPath}. Available exports: [${available}].`,
      );
    }
    candidate = mod[exportName];
    if (!isOverlayObject(candidate)) {
      throw new Error(
        `Export "${exportName}" in ${overlayPath} is not a pgcanon SemanticOverlay object.`,
      );
    }
  } else {
    const byIdentity = new Map<object, string[]>();
    for (const [key, value] of Object.entries(mod)) {
      if (!isOverlayObject(value)) continue;
      const names = byIdentity.get(value) ?? [];
      names.push(key);
      byIdentity.set(value, names);
    }
    if (byIdentity.size === 0) {
      throw new Error(
        `No exported SemanticOverlay found in ${overlayPath}. Export a defineOverlay(...) value or pass --overlay-export <name>.`,
      );
    }
    if (byIdentity.size > 1) {
      const names = [...byIdentity.values()].flat().sort().join(", ");
      throw new Error(
        `Multiple SemanticOverlay exports found in ${overlayPath}: [${names}]. Pass --overlay-export <name> to select one.`,
      );
    }
    candidate = byIdentity.keys().next().value;
  }

  const overlay = candidate as SemanticOverlay;
  return defineOverlay(overlay.spec);
}

/** Extracts every value supplied for `flag` (both `--flag val` and `--flag=val`). */
export function extractAllFlagValues(args: readonly string[], flag: string): string[] {
  const prefix = `${flag}=`;
  const values: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === flag) {
      const next = args[i + 1];
      if (next !== undefined) values.push(next);
      i += 1;
    } else if (arg?.startsWith(prefix)) {
      values.push(arg.slice(prefix.length));
    }
  }
  return values;
}

/**
 * Rejects repeated conflicting CLI option occurrences (e.g. `--system-tables --no-system-tables`
 * or `--runtime-contract always --runtime-contract never`) before `parseArgs` silently collapses
 * them to the last occurrence.
 */
export function assertNoContradictoryRepeatedFlags(
  tokens: readonly {
    readonly kind: string;
    readonly name?: string;
    readonly rawName?: string;
    readonly value?: string | undefined;
  }[],
): void {
  const seen = new Map<string, { readonly rawName: string; readonly value: string | undefined }>();
  for (const tok of tokens) {
    if (tok.kind !== "option" || tok.name === undefined || tok.rawName === undefined) continue;
    const prev = seen.get(tok.name);
    if (prev !== undefined) {
      if (prev.rawName !== tok.rawName || prev.value !== tok.value) {
        if (SENSITIVE_FLAG_NAMES.has(tok.name)) {
          throw new Error(
            `Contradictory repeated flag "${tok.rawName}"; pass each flag once with a single unambiguous value.`,
          );
        }
        const prevDesc = prev.value !== undefined ? `${prev.rawName} ${prev.value}` : prev.rawName;
        const curDesc = tok.value !== undefined ? `${tok.rawName} ${tok.value}` : tok.rawName;
        throw new Error(
          `Contradictory repeated flag "${prevDesc}" and "${curDesc}"; pass each flag once with a single unambiguous value.`,
        );
      }
    } else {
      seen.set(tok.name, { rawName: tok.rawName, value: tok.value });
    }
  }
}
