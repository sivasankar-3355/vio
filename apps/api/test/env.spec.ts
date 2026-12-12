import { describe, expect, it } from 'vitest';
import { parseEnvironment } from '../src/config/env';

describe('API environment', () => {
  it('provides loopback development defaults', () => {
    expect(parseEnvironment({})).toEqual({
      NODE_ENV: 'development',
      HOST: '127.0.0.1',
      PORT: 3000,
      LOG_LEVEL: 'info',
      CORS_ALLOWED_ORIGINS: ['http://localhost:4200'],
      REQUEST_BODY_LIMIT: '100kb',
      RATE_LIMIT_WINDOW_MS: 60_000,
      RATE_LIMIT_MAX_REQUESTS: 120,
    });
  });

  it('accepts explicit values and a list of origins', () => {
    expect(
      parseEnvironment({
        NODE_ENV: 'test',
        HOST: '::1',
        PORT: '3001',
        LOG_LEVEL: 'debug',
        CORS_ALLOWED_ORIGINS: 'https://example.com, http://127.0.0.1:4200',
        REQUEST_BODY_LIMIT: '10kb',
        RATE_LIMIT_WINDOW_MS: '5000',
        RATE_LIMIT_MAX_REQUESTS: '10',
      }),
    ).toEqual({
      NODE_ENV: 'test',
      HOST: '::1',
      PORT: 3001,
      LOG_LEVEL: 'debug',
      CORS_ALLOWED_ORIGINS: ['https://example.com', 'http://127.0.0.1:4200'],
      REQUEST_BODY_LIMIT: '10kb',
      RATE_LIMIT_WINDOW_MS: 5000,
      RATE_LIMIT_MAX_REQUESTS: 10,
    });
  });

  it.each([
    ['PORT', '0'],
    ['PORT', '65536'],
    ['PORT', '3e3'],
    ['PORT', ''],
    ['RATE_LIMIT_WINDOW_MS', '-1'],
    ['RATE_LIMIT_WINDOW_MS', '2147483648'],
    ['RATE_LIMIT_MAX_REQUESTS', '0'],
    ['RATE_LIMIT_MAX_REQUESTS', '1.5'],
    ['RATE_LIMIT_MAX_REQUESTS', '9007199254740992'],
    ['CORS_ALLOWED_ORIGINS', '*'],
    ['CORS_ALLOWED_ORIGINS', ''],
    ['CORS_ALLOWED_ORIGINS', 'null'],
    ['CORS_ALLOWED_ORIGINS', 'http://localhost:4200,'],
    ['CORS_ALLOWED_ORIGINS', 'https://example.com/path'],
    ['CORS_ALLOWED_ORIGINS', 'https://user@example.com'],
    ['CORS_ALLOWED_ORIGINS', 'https://example.com?'],
    ['CORS_ALLOWED_ORIGINS', 'ftp://example.com'],
    ['REQUEST_BODY_LIMIT', '0kb'],
    ['REQUEST_BODY_LIMIT', '100'],
    ['HOST', '0.0.0.0'],
    ['HOST', '192.168.1.5'],
    ['LOG_LEVEL', 'verbose'],
    ['NODE_ENV', 'preview'],
  ])('rejects invalid %s value %j', (name, value) => {
    expect(() => parseEnvironment({ [name]: value })).toThrow(
      expect.objectContaining({ invalidVariables: [name] }),
    );
  });

  it('reports variable names and omits invalid values', () => {
    expect(() => parseEnvironment({ PORT: 'sensitive', LOG_LEVEL: 'sensitive' })).toThrow(
      expect.objectContaining({
        message: 'Invalid API configuration',
        invalidVariables: ['PORT', 'LOG_LEVEL'],
      }),
    );
  });
});
