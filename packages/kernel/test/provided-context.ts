/**
 * Core invariant: The type of what the global setup provides to every kernel test
 * (`inject("pgTestConfig")`). All test files compile as one program, so this one
 * declaration covers them all.
 */

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

export {};
