#!/usr/bin/env node
/**
 * pteri-mcp: Pteri MCP server over stdio.
 * Never write to stdout here: it is reserved for the protocol.
 */
import { configFromEnv, PteriMcpServer, runStdio } from './server.js';

try {
  const config = configFromEnv(process.env);
  const server = await PteriMcpServer.create(config);
  if (config.allowSigning && config.mnemonic && !server.hasPolicy) {
    process.stderr.write(
      'pteri-mcp: WARNING signing is enabled with no PTERI_MCP_ALLOWED_PATTERNS policy; any text can be signed.\n',
    );
  }
  process.stderr.write(`pteri-mcp ready. Tools: ${server.toolNames.join(', ')}\n`);
  runStdio(server);
} catch (e) {
  process.stderr.write(`pteri-mcp: ${(e as Error).message}\n`);
  process.exit(1);
}
