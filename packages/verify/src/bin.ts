#!/usr/bin/env node
/**
 * Executable entrypoint for the `@pgcanon/verify` `pgcanon` CLI.
 */
import { runCli } from "./cli.js";

process.exitCode = await runCli(process.argv.slice(2));
