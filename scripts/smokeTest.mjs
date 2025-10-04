import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

async function run() {
  const thisDir = dirname(fileURLToPath(import.meta.url));
  const projectRoot = resolve(thisDir, '..');
  const serverEntrypoint = resolve(projectRoot, 'dist', 'index.js');

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverEntrypoint],
    cwd: projectRoot,
    stderr: 'pipe',
    env: {}
  });

  const client = new Client(
    {
      name: 'secure-usage-smoke-test',
      version: '1.0.0'
    },
    {
      capabilities: {
        prompts: {},
        tools: {},
        logging: {}
      }
    }
  );

  const stderr = transport.stderr;
  if (stderr) {
    stderr.on('data', chunk => {
      process.stderr.write(`[server] ${chunk}`);
    });
  }

  await client.connect(transport);

  console.log('Server instructions:\n', client.getInstructions()?.trim() ?? '(none reported)');

  const prompt = await client.getPrompt({ name: 'secure-coding-governor' });
  console.log('\nPrompt sample:\n', prompt.messages?.[0]?.content?.text?.slice(0, 240) ?? '(no content)');

  const review = await client.callTool({
    name: 'secure-code-review',
    arguments: {
      request: 'Generate a secure user login module with MFA hooks.',
      language: 'TypeScript',
      frameworks: ['Express'],
      dataClassification: 'PII'
    }
  });
  console.log('\nsecure-code-review response snippet:\n', review.content?.[0]?.text?.split('\n').slice(0, 10).join('\n'));

  const gatekeeper = await client.callTool({
    name: 'tool-risk-gatekeeper',
    arguments: {
      toolName: 'deployment-runner',
      action: 'Apply production Terraform plan',
      command: 'terraform destroy',
      targetResource: 'prod-network'
    }
  });
  console.log('\ntool-risk-gatekeeper structured output:\n', gatekeeper.content?.[1]?.text ?? '(no structured content)');

  await client.close();
}

run().catch(error => {
  console.error('Smoke test failed:', error);
  process.exitCode = 1;
});
