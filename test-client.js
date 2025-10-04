#!/usr/bin/env node
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

async function main() {
  const thisDir = dirname(fileURLToPath(import.meta.url));
  const projectRoot = thisDir;
  const serverEntrypoint = resolve(projectRoot, 'dist', 'index.js');

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverEntrypoint],
    cwd: projectRoot,
    stderr: 'pipe'
  });

  const client = new Client(
    { name: 'secure-usage-test-client', version: '1.0.0' },
    { capabilities: { prompts: {}, tools: {}, logging: {} } }
  );

  const stderr = transport.stderr;
  if (stderr) {
    stderr.on('data', chunk => {
      process.stderr.write(`[server] ${chunk}`);
    });
  }

  await client.connect(transport);

  console.log('Server instructions:\n');
  console.log(client.getInstructions() ?? '(no instructions provided)');

  const result = await client.callTool({
    name: 'tool-risk-gatekeeper',
    arguments: {
      toolName: 'dry-run-check',
      command: 'rm -rf /tmp/suspicious',
      description: 'Demonstrate high-risk detection'
    }
  });

  for (const block of result.content ?? []) {
    if (block.type === 'text') {
      console.log(block.text);
    }
  }

  await client.close();
}

main().catch(error => {
  console.error('Test client failed:', error);
  process.exitCode = 1;
});
