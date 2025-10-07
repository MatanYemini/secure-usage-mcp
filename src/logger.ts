import process from 'node:process';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LOG_LEVEL_RANK: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40
};

function normalizeLogLevel(value?: string): LogLevel {
  switch (value?.toLowerCase()) {
    case 'debug':
      return 'debug';
    case 'warn':
      return 'warn';
    case 'error':
      return 'error';
    case 'info':
    default:
      return 'info';
  }
}

function normalizeContextValue(value: unknown): unknown {
  if (value instanceof Error) {
    return {
      name: value.name,
      message: value.message,
      stack: value.stack
    };
  }

  if (typeof value === 'bigint') {
    return value.toString();
  }

  if (value instanceof Date) {
    return value.toISOString();
  }

  return value;
}

function serializeContext(context?: Record<string, unknown>): string {
  if (!context || Object.keys(context).length === 0) {
    return '';
  }

  try {
    return ` ${JSON.stringify(context, (_key, value) => normalizeContextValue(value))}`;
  } catch (error) {
    return ` {"contextSerializationError": ${JSON.stringify(normalizeContextValue(error))}}`;
  }
}

export interface Logger {
  readonly level: LogLevel;
  debug(message: string, context?: Record<string, unknown>): void;
  info(message: string, context?: Record<string, unknown>): void;
  warn(message: string, context?: Record<string, unknown>): void;
  error(message: string, context?: Record<string, unknown>): void;
}

function emit(level: LogLevel, message: string, context?: Record<string, unknown>) {
  const timestamp = new Date().toISOString();
  const serializedContext = serializeContext(context);
  process.stderr.write(`[${timestamp}] [${level.toUpperCase()}] ${message}${serializedContext}\n`);
}

export function createLogger(levelInput?: string): Logger {
  const level = normalizeLogLevel(levelInput);
  const threshold = LOG_LEVEL_RANK[level];

  const log = (logLevel: LogLevel, message: string, context?: Record<string, unknown>) => {
    if (LOG_LEVEL_RANK[logLevel] < threshold) {
      return;
    }

    emit(logLevel, message, context);
  };

  return {
    level,
    debug: (message, context) => log('debug', message, context),
    info: (message, context) => log('info', message, context),
    warn: (message, context) => log('warn', message, context),
    error: (message, context) => log('error', message, context)
  } satisfies Logger;
}

export function formatErrorForLog(error: unknown): Record<string, unknown> {
  if (error instanceof Error) {
    return {
      name: error.name,
      message: error.message,
      stack: error.stack
    };
  }

  return { value: normalizeContextValue(error) };
}

export const LOG_LEVEL_ENV_VARIABLE = 'SECURE_USAGE_LOG_LEVEL';
