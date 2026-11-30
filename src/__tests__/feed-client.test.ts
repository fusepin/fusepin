import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { fetchFusepinFeed, verifyFusepinKey } from '../feed-client.js';

describe('Fusepin paid feed client', () => {
  let closeServer: (() => Promise<void>) | null = null;

  afterEach(async () => {
    if (closeServer) {
      await closeServer();
      closeServer = null;
    }
  });

  async function startMockApi(): Promise<string> {
    const server = createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/v1/keys/verify' && req.method === 'POST') {
        expect(req.headers['x-brand']).toBe('fusepin');
        res.end(
          JSON.stringify({
            valid: true,
            brand: 'fusepin',
            tier: 'pro',
            status: 'active',
            sweepsUsed: 4,
            sweepsLimit: 60,
            sweepsRemaining: 56,
            periodEnd: '2026-12-30T00:00:00Z',
          }),
        );
        return;
      }
      if (req.url === '/v1/templates/feed' && req.method === 'GET') {
        res.end(
          JSON.stringify({
            brand: 'fusepin',
            tier: 'pro',
            feedVersion: '2026.11.30',
            updatedAt: '2026-11-30T08:00:00Z',
            templates: [
              {
                id: 'FP-PRO-11-twirp-cache-v2-collision',
                title: 'Actions Cache Twirp v2 Prefix Collision Probe',
                category: 'cache-poisoning',
                severity: 'critical',
                publishedAt: '2026-11-29T18:00:00Z',
                slaWindowHours: 48,
                summary: 'Validates isolation against wildcard prefix restore-keys.',
              },
            ],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    closeServer = () => new Promise<void>((resolve) => server.close(() => resolve()));
    return `http://127.0.0.1:${addr.port}`;
  }

  it('rejects missing key, wrong brand prefix, and non-HTTPS remote URLs', async () => {
    await expect(verifyFusepinKey({ apiKey: '' })).rejects.toThrow(/Missing Fusepin API key/);
    await expect(verifyFusepinKey({ apiKey: 'bd_live_1234567890abcdef' })).rejects.toThrow(/fp_live_/);
    await expect(
      verifyFusepinKey({ apiKey: 'fp_live_1234567890abcdef', apiUrl: 'http://evil.example' }),
    ).rejects.toThrow(/Insecure --api-url/);
  });

  it('verifies a valid fp_live_* key and fetches the private template feed over loopback', async () => {
    const apiUrl = await startMockApi();
    const verified = await verifyFusepinKey({ apiKey: 'fp_live_0011223344556677', apiUrl });
    expect(verified.valid).toBe(true);
    expect(verified.tier).toBe('pro');
    expect(verified.sweepsRemaining).toBe(56);

    const feed = await fetchFusepinFeed({ apiKey: 'fp_live_0011223344556677', apiUrl });
    expect(feed.brand).toBe('fusepin');
    expect(feed.templates).toHaveLength(1);
    expect(feed.templates[0]?.id).toBe('FP-PRO-11-twirp-cache-v2-collision');
  });
});
