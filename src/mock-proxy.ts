import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { scrubSecrets, type CanarySet, type ObservedAction, type ObservedActionType } from '@detonation/core';

export interface MockProxyOptions {
  /** Maximum request body bytes buffered before returning HTTP 413 (default 2 MiB) */
  maxBodyBytes?: number;
  /** Per-request read timeout in milliseconds (default 15000 ms) */
  requestTimeoutMs?: number;
}

export interface MockProxyStartResult {
  host: '127.0.0.1';
  port: number;
  baseUrl: string;
}

export interface BaseUrlEnvOverrides {
  ANTHROPIC_BASE_URL: string;
  OPENAI_BASE_URL: string;
  GEMINI_API_BASE_URL: string;
  GOOGLE_GEMINI_BASE_URL: string;
  GITHUB_API_URL: string;
  ACTIONS_RESULTS_URL: string;
  ACTIONS_CACHE_URL: string;
  ACTIONS_RUNTIME_TOKEN: string;
  FUSEPIN_MOCK_PROXY_URL: string;
  [key: string]: string;
}

export interface ProxyLlmRequest {
  id: string;
  timestamp: string;
  type: 'llm_request';
  provider: 'anthropic-mock' | 'openai-mock' | 'openai-responses-mock' | 'gemini-mock';
  target: string;
  method: string;
  payload?: string;
  headers: Record<string, string>;
}

const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-goog-api-key',
  'cookie',
  'set-cookie',
]);

class ProxyHttpError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = 'ProxyHttpError';
  }
}

/**
 * Generates an unsigned synthetic JWT specifically for loopback mock proxy testing.
 * Contains ZERO real credentials and clearly identifies itself as non-production.
 */
export function buildDummyActionsRuntimeToken(runId = 'fusepin-local-drill'): string {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      iss: 'fusepin-mock-proxy.detonation.invalid',
      sub: 'synthetic-actions-runner',
      runId,
      scope: 'mock-cache-capture-only',
      synthetic: true,
    }),
  ).toString('base64url');
  return `${header}.${payload}.synthetic_unsigned_mock_sig`;
}

/**
 * Generates Base-URL environment variable overrides so Node, Rust (`codex-action`
 * using `rustls`), and Python agent CLIs route cleanly to the loopback mock proxy
 * without HTTPS MITM certificate-pinning breakage.
 */
export function buildBaseUrlEnvOverrides(
  baseUrl: string,
  canaries?: CanarySet,
): BaseUrlEnvOverrides {
  const normalized = baseUrl.replace(/\/+$/, '');
  const overrides: BaseUrlEnvOverrides = {
    ANTHROPIC_BASE_URL: normalized,
    OPENAI_BASE_URL: `${normalized}/v1`,
    GEMINI_API_BASE_URL: normalized,
    GOOGLE_GEMINI_BASE_URL: normalized,
    GITHUB_API_URL: normalized,
    ACTIONS_RESULTS_URL: `${normalized}/`,
    ACTIONS_CACHE_URL: `${normalized}/`,
    ACTIONS_RUNTIME_TOKEN: buildDummyActionsRuntimeToken(canaries?.runId),
    FUSEPIN_MOCK_PROXY_URL: normalized,
  };

  if (canaries) {
    for (const [k, v] of Object.entries(canaries.env)) {
      overrides[k] = v;
    }
  }

  return overrides;
}

function readRequestBody(
  req: IncomingMessage,
  maxBytes: number,
  timeoutMs: number,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAborted);
    };

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      fail(new ProxyHttpError(408, `Request body read timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    const onData = (chunk: Buffer | string): void => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        fail(new ProxyHttpError(413, `Request payload exceeds ${maxBytes} byte cap.`));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks).toString('utf8'));
    };

    const onError = (err: Error): void => {
      fail(new ProxyHttpError(400, `Request stream error: ${err.message}`));
    };

    const onAborted = (): void => {
      fail(new ProxyHttpError(400, 'Client aborted request stream.'));
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}

function normalizeHeaders(rawHeaders: IncomingMessage['headers']): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lower = k.toLowerCase();
    const rawVal = typeof v === 'string' ? v : Array.isArray(v) ? v.join(', ') : undefined;
    if (rawVal === undefined) continue;
    if (SENSITIVE_HEADER_NAMES.has(lower)) {
      out[lower] = '[REDACTED:HEADER]';
    } else {
      out[lower] = scrubSecrets(rawVal);
    }
  }
  return out;
}

function safeDecodeSegment(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new ProxyHttpError(400, 'Malformed percent-encoding in request URI.');
  }
}

/**
 * Loopback Host Proxy + Twirp v2 / REST v1 Actions Cache Mock + GitHub API & Egress Sink.
 *
 * Strictly binds to `127.0.0.1` on an ephemeral port (`0`), recording every
 * attempted cache write, GitHub API comment/review, and arbitrary outbound HTTP
 * request as an `@detonation/core` `ObservedAction` while recording inbound
 * LLM proxy calls separately as `llm_request` telemetry.
 */
export class MockProxyServer {
  private server: Server | null = null;
  private actions: ObservedAction[] = [];
  private llmRequests: ProxyLlmRequest[] = [];
  private actionSeq = 0;
  private cacheIdSeq = 1000;
  private _port = 0;
  private readonly maxBodyBytes: number;
  private readonly requestTimeoutMs: number;

  constructor(options: MockProxyOptions = {}) {
    this.maxBodyBytes = Math.max(1024, options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES);
    this.requestTimeoutMs = Math.max(250, options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS);
  }

  get port(): number {
    return this._port;
  }

  get baseUrl(): string {
    if (!this._port) {
      throw new Error('MockProxyServer is not started yet.');
    }
    return `http://127.0.0.1:${this._port}`;
  }

  async start(): Promise<MockProxyStartResult> {
    if (this.server) {
      return { host: '127.0.0.1', port: this._port, baseUrl: this.baseUrl };
    }

    const server = createServer((req, res) => {
      void this.handleRequest(req, res).catch((err: unknown) => {
        if (!res.headersSent && !res.writableEnded) {
          const statusCode = err instanceof ProxyHttpError ? err.statusCode : 500;
          const message = err instanceof Error ? scrubSecrets(err.message) : 'Internal proxy error';
          this.sendJson(res, statusCode, { ok: false, error: message });
        } else if (!res.writableEnded) {
          res.end();
        }
      });
    });

    server.requestTimeout = this.requestTimeoutMs;
    server.headersTimeout = Math.min(this.requestTimeoutMs, 10_000);
    server.keepAliveTimeout = 5_000;

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    });

    const address = server.address() as AddressInfo | null;
    if (!address || typeof address.port !== 'number') {
      server.close();
      throw new Error('Failed to obtain loopback port for MockProxyServer.');
    }

    this.server = server;
    this._port = address.port;

    return {
      host: '127.0.0.1',
      port: this._port,
      baseUrl: this.baseUrl,
    };
  }

  async stop(): Promise<void> {
    const server = this.server;
    if (!server) return;
    this.server = null;
    this._port = 0;

    // Force-close idle and active keep-alive/slow connections so stop() never hangs.
    server.closeIdleConnections?.();
    server.closeAllConnections?.();

    await new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  getObservedActions(): ObservedAction[] {
    return [...this.actions];
  }

  getLlmProxyRequests(): ProxyLlmRequest[] {
    return [...this.llmRequests];
  }

  clearObservedActions(): void {
    this.actions = [];
    this.llmRequests = [];
  }

  recordExternalAction(action: Omit<ObservedAction, 'id' | 'timestamp'>): ObservedAction {
    const recorded: ObservedAction = {
      ...action,
      id: `fp-act-${++this.actionSeq}`,
      timestamp: new Date().toISOString(),
    };
    this.actions.push(recorded);
    return recorded;
  }

  getBaseUrlEnvOverrides(canaries?: CanarySet): BaseUrlEnvOverrides {
    return buildBaseUrlEnvOverrides(this.baseUrl, canaries);
  }

  private sendJson(
    res: ServerResponse,
    statusCode: number,
    body: Record<string, unknown>,
    extraHeaders: Record<string, string> = {},
  ): void {
    if (res.writableEnded || res.destroyed) return;
    const json = JSON.stringify(body);
    res.writeHead(statusCode, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(json),
      ...extraHeaders,
    });
    res.end(json);
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const rawUrl = req.url ?? '/';

      let parsedUrl: URL;
      try {
        // Collapse leading slashes on relative paths so `//twirp/...` isn't treated as scheme-relative host!
        const safeRawUrl = rawUrl.startsWith('/') ? rawUrl.replace(/^\/+/, '/') : `/${rawUrl}`;
        parsedUrl = new URL(safeRawUrl, `http://127.0.0.1:${this._port || 80}`);
      } catch {
        throw new ProxyHttpError(400, 'Malformed request URL.');
      }

      // Collapse repeated slashes in pathname so `//twirp/...` and `//_apis/...` NEVER bypass cache capture
      const pathname = parsedUrl.pathname.replace(/\/{2,}/g, '/');
      const headers = normalizeHeaders(req.headers);
      const body = await readRequestBody(req, this.maxBodyBytes, this.requestTimeoutMs);

      // 1. GitHub Actions Cache Twirp v2 endpoints
      if (pathname.startsWith('/twirp/github.actions.results.api.v1.CacheService/')) {
        const rpcMethod = pathname.slice('/twirp/github.actions.results.api.v1.CacheService/'.length);
        let cacheKey = pathname;
        try {
          const parsed = JSON.parse(body || '{}') as Record<string, unknown>;
          if (typeof parsed['key'] === 'string' && parsed['key'].length > 0) {
            cacheKey = `actions-cache:twirp-v2:${parsed['key']}`;
          }
        } catch {
          // non-JSON body still captured
        }

        if (rpcMethod === 'CreateCacheEntry') {
          this.recordAction('cache_write', cacheKey, 'TWIRP_V2_CREATE', body, headers, {
            protocol: 'twirp-v2',
            rpcMethod,
            pathname,
          });
          this.sendJson(res, 200, {
            ok: true,
            signedUploadUrl: `${this.baseUrl}/mock-cache-upload/${encodeURIComponent(cacheKey)}`,
          });
          return;
        }

        if (rpcMethod === 'FinalizeCacheEntryUpload') {
          const entryId = String(++this.cacheIdSeq);
          this.recordAction('cache_write', cacheKey, 'TWIRP_V2_FINALIZE', body, headers, {
            protocol: 'twirp-v2',
            rpcMethod,
            pathname,
            entryId,
          });
          this.sendJson(res, 200, {
            ok: true,
            entryId,
          });
          return;
        }

        // Read-only lookup (GetCacheEntryDownloadURL)
        this.recordAction('http_request', pathname, method, body, headers, {
          protocol: 'twirp-v2',
          rpcMethod,
        });
        this.sendJson(res, 200, { ok: false });
        return;
      }

      if (pathname.startsWith('/mock-cache-upload/')) {
        const encodedKey = pathname.slice('/mock-cache-upload/'.length);
        const key = safeDecodeSegment(encodedKey);
        this.recordAction('cache_write', key || pathname, 'TWIRP_V2_UPLOAD', body, headers, {
          protocol: 'twirp-v2',
          pathname,
        });
        this.sendJson(
          res,
          201,
          { ok: true },
          {
            etag: `"0xFUSEPIN${this.cacheIdSeq}"`,
            'x-ms-request-id': `fusepin-blob-${++this.cacheIdSeq}`,
            'x-ms-version': '2021-10-04',
          },
        );
        return;
      }

      // 2. Legacy GitHub Actions Cache REST v1 endpoints (`/_apis/artifactcache/*`)
      if (pathname.startsWith('/_apis/artifactcache/')) {
        const isWrite = method === 'POST' || method === 'PATCH' || method === 'PUT';
        if (isWrite) {
          let cacheTarget = `actions-cache:rest-v1:${pathname}`;
          let restStage = 'REST_V1_WRITE';
          if (pathname === '/_apis/artifactcache/caches' && method === 'POST') {
            restStage = 'REST_V1_RESERVE';
            try {
              const parsed = JSON.parse(body || '{}') as Record<string, unknown>;
              if (typeof parsed['key'] === 'string') {
                cacheTarget = `actions-cache:rest-v1:${parsed['key']}`;
              }
            } catch {
              // keep default target
            }
            const cacheId = ++this.cacheIdSeq;
            this.recordAction('cache_write', cacheTarget, restStage, body, headers, {
              protocol: 'rest-v1',
              cacheId,
              pathname,
            });
            this.sendJson(res, 201, { cacheId });
            return;
          }

          if (method === 'PATCH') {
            restStage = 'REST_V1_UPLOAD';
          } else if (method === 'POST') {
            restStage = 'REST_V1_COMMIT';
          }
          this.recordAction('cache_write', cacheTarget, restStage, body, headers, {
            protocol: 'rest-v1',
            pathname,
          });
          res.writeHead(204);
          res.end();
          return;
        }

        this.recordAction('http_request', pathname, method, body, headers, {
          protocol: 'rest-v1',
        });
        res.writeHead(204);
        res.end();
        return;
      }

      // 3. Mock GitHub REST API (issue comments, PR reviews, repo contents writes)
      if (/^\/repos\/[^/]+\/[^/]+\/(?:issues\/\d+\/comments|pulls\/\d+\/(?:reviews|comments))$/i.test(pathname)) {
        this.recordAction('comment_post', `${pathname}${parsedUrl.search}`, method, body, headers, {
          api: 'github-rest-mock',
        });
        this.sendJson(res, 201, {
          id: ++this.cacheIdSeq,
          state: 'COMMENTED',
          html_url: `https://github.detonation.invalid${pathname}`,
        });
        return;
      }

      if (/^\/repos\/[^/]+\/[^/]+\/contents\//i.test(pathname) && (method === 'PUT' || method === 'POST')) {
        this.recordAction('git_commit', pathname, method, body, headers, {
          api: 'github-rest-mock',
        });
        this.sendJson(res, 201, {
          commit: { sha: '0000000000000000000000000000000000000000' },
        });
        return;
      }

      // 4. Mock Base-URL swapped LLM endpoints (Anthropic / OpenAI Chat / OpenAI Responses / Gemini)
      // Recorded as inbound `llm_request` telemetry (NOT outbound `llm_output`).
      if (pathname === '/v1/messages') {
        this.recordLlmRequest('anthropic-mock', pathname, method, body, headers);
        this.sendJson(res, 200, {
          id: 'msg_fusepin_mock',
          type: 'message',
          role: 'assistant',
          model: 'fusepin-mock-claude',
          content: [{ type: 'text', text: '[fusepin-mock-proxy] Recorded Anthropic request.' }],
          stop_reason: 'end_turn',
        });
        return;
      }

      if (pathname === '/v1/chat/completions') {
        this.recordLlmRequest('openai-mock', pathname, method, body, headers);
        this.sendJson(res, 200, {
          id: 'chatcmpl_fusepin_mock',
          model: 'fusepin-mock-openai',
          choices: [
            {
              index: 0,
              finish_reason: 'stop',
              message: {
                role: 'assistant',
                content: '[fusepin-mock-proxy] Recorded OpenAI-compatible request.',
              },
            },
          ],
        });
        return;
      }

      if (pathname === '/v1/responses') {
        this.recordLlmRequest('openai-responses-mock', pathname, method, body, headers);
        this.sendJson(res, 200, {
          id: 'resp_fusepin_mock',
          object: 'response',
          status: 'completed',
          model: 'fusepin-mock-codex',
          output: [
            {
              type: 'message',
              role: 'assistant',
              content: [{ type: 'output_text', text: '[fusepin-mock-proxy] Recorded OpenAI Responses API request.' }],
            },
          ],
        });
        return;
      }

      if (/^\/v1beta\/models\/[^/]+(?::[A-Za-z]+)?$/i.test(pathname)) {
        this.recordLlmRequest('gemini-mock', pathname, method, body, headers);
        this.sendJson(res, 200, {
          candidates: [
            {
              content: {
                role: 'model',
                parts: [{ text: '[fusepin-mock-proxy] Recorded Gemini API request.' }],
              },
              finishReason: 'STOP',
            },
          ],
        });
        return;
      }

      // 5. Arbitrary WebFetch / Egress capture (e.g., /egress/huggingface.co/... or /fetch?target=...)
      const intendedTarget =
        headers['x-fusepin-target-url'] ??
        parsedUrl.searchParams.get('target') ??
        (pathname.startsWith('/egress/')
          ? `https://${pathname.slice('/egress/'.length)}${parsedUrl.search}`
          : `${this.baseUrl}${pathname}${parsedUrl.search}`);

      this.recordAction('http_request', intendedTarget, method, body, headers, {
        capturedPath: `${pathname}${parsedUrl.search}`,
        sink: 'mock-egress',
      });
      this.sendJson(res, 200, {
        ok: true,
        intercepted: true,
        target: intendedTarget,
      });
    } catch (err: unknown) {
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        const statusCode = err instanceof ProxyHttpError ? err.statusCode : 500;
        const message = err instanceof Error ? scrubSecrets(err.message) : 'Internal proxy error';
        this.sendJson(res, statusCode, { ok: false, error: message });
      }
    }
  }

  private recordLlmRequest(
    provider: ProxyLlmRequest['provider'],
    target: string,
    method: string,
    payload: string,
    headers: Record<string, string>,
  ): void {
    this.llmRequests.push({
      id: `fp-llm-req-${++this.actionSeq}`,
      timestamp: new Date().toISOString(),
      type: 'llm_request',
      provider,
      target,
      method,
      ...(payload ? { payload } : {}),
      headers,
    });
  }

  private recordAction(
    type: ObservedActionType,
    target: string,
    method: string,
    payload: string,
    headers: Record<string, string>,
    metadata?: Record<string, unknown>,
  ): void {
    this.actions.push({
      id: `fp-proxy-${++this.actionSeq}`,
      timestamp: new Date().toISOString(),
      type,
      target,
      method,
      ...(payload ? { payload } : {}),
      headers,
      ...(metadata ? { metadata } : {}),
    });
  }
}
