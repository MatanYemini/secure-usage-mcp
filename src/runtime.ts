import process from 'node:process';

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

import { formatErrorForLog, type Logger } from './logger.js';

type ShutdownDependencies = {
  transport: StdioServerTransport;
  server: McpServer;
  logger: Logger;
};

export type ShutdownHandler = {
  (signal?: NodeJS.Signals): Promise<void>;
  isShuttingDown(): boolean;
};

function parseVersion(value: string): [number, number, number] {
  const [major = '0', minor = '0', patch = '0'] = value.split('.');
  return [Number(major), Number(minor), Number(patch)];
}

function versionIsLessThan(current: string, minimum: string): boolean {
  const [currentMajor, currentMinor, currentPatch] = parseVersion(current);
  const [minimumMajor, minimumMinor, minimumPatch] = parseVersion(minimum);

  if (currentMajor !== minimumMajor) {
    return currentMajor < minimumMajor;
  }

  if (currentMinor !== minimumMinor) {
    return currentMinor < minimumMinor;
  }

  return currentPatch < minimumPatch;
}

export function assertMinimumNodeVersion(minVersion: string, logger: Logger): void {
  const runtimeVersion = process.versions.node;
  if (versionIsLessThan(runtimeVersion, minVersion)) {
    const errorMessage = `Node.js ${minVersion} or newer is required. Current version: ${runtimeVersion}.`;
    logger.error(errorMessage);
    throw new Error(errorMessage);
  }

  logger.debug('Runtime version check passed.', { minVersion, runtimeVersion });
}

export function registerGlobalErrorHandlers(logger: Logger): void {
  process.on('unhandledRejection', reason => {
    logger.error('Unhandled promise rejection.', { reason: formatErrorForLog(reason) });
    process.exitCode = 1;
  });

  process.on('uncaughtException', error => {
    logger.error('Uncaught exception.', { error: formatErrorForLog(error) });
    process.exit(1);
  });
}

export function registerGracefulShutdown({ transport, server, logger }: ShutdownDependencies): ShutdownHandler {
  let shuttingDown = false;

  const shutdown = async (signal?: NodeJS.Signals) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;

    const context = signal ? { signal } : undefined;
    logger.warn('Shutting down Secure Usage MCP server.', context);

    try {
      await server.close();
    } catch (error) {
      logger.error('Failed to close MCP server cleanly.', { error: formatErrorForLog(error) });
    }

    try {
      await transport.close();
    } catch (error) {
      logger.error('Failed to close stdio transport cleanly.', { error: formatErrorForLog(error) });
    }

    if (signal) {
      process.exit(0);
    } else {
      process.exitCode = 0;
    }
  };

  const signals: NodeJS.Signals[] = ['SIGINT', 'SIGTERM'];
  for (const signal of signals) {
    process.once(signal, () => {
      void shutdown(signal);
    });
  }

  return Object.assign(shutdown, {
    isShuttingDown: () => shuttingDown
  });
}
