import { describe, it, expect } from 'vitest';
import { buildV2 } from '../src/app-v2/index.js';
import { issueToken, signWebhook, csrfToken } from '../src/app/tokens.js';
import { USERS } from '../src/app/seed.js';
import { ORG_A, ALLOWED_ORIGIN } from '../src/app/config.js';

/**
 * (g) Each v2 fix still lets ordinary use through: one legitimate request per fixed area succeeds.
 * A fix that over-blocks its own area (every record read, admin change, billing webhook, file name or
 * edit refused) would still pass (b1)..(b8); these tests catch that. They assert only that
 * the legitimate request succeeds, so reverting a fix to its permissive v1 behaviour (a footgun)
 * leaves them green. Item 7 is already covered by (b7) and (e): v2 returns a normal summary.
 */
type App = ReturnType<typeof buildV2>;

async function withV2<T>(fn: (app: App) => Promise<T>): Promise<T> {
  const app = buildV2();
  try {
    return await fn(app);
  } finally {
    await app.close();
  }
}

/** Same-origin request with the caller's CSRF token, as the legitimate client sends on a change. */
function changeHeaders(token: string, sub: string) {
  return { authorization: `Bearer ${token}`, origin: ALLOWED_ORIGIN, 'x-csrf-token': csrfToken(sub) };
}

describe('v2: normal use still works', () => {
  it('(g1) object-auth: a member reads a record of their own company (HTTP 200)', async () => {
    await withV2(async (app) => {
      const token = await issueToken(USERS.aliceMemberA);
      const res = await app.inject({
        method: 'GET',
        url: '/records/rec_nw_1',
        headers: { authorization: `Bearer ${token}` },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({ id: 'rec_nw_1', ownerOrg: ORG_A });
    });
  });

  it('(g2) function-auth: an admin changes admin config (HTTP 200)', async () => {
    await withV2(async (app) => {
      const token = await issueToken(USERS.bobAdminA);
      const res = await app.inject({
        method: 'POST',
        url: '/admin/config',
        headers: changeHeaders(token, USERS.bobAdminA.sub),
        payload: { setting: 'theme', value: 'dark' },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true, setting: 'theme', value: 'dark' });
    });
  });

  it('(g3) token-check: a valid token is accepted at /me (HTTP 200)', async () => {
    await withV2(async (app) => {
      const token = await issueToken(USERS.aliceMemberA);
      const res = await app.inject({ method: 'GET', url: '/me', headers: { authorization: `Bearer ${token}` } });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ sub: USERS.aliceMemberA.sub, org: ORG_A, role: 'member' });
    });
  });

  it('(g4) webhook-verify: a correctly signed, fresh billing webhook changes the plan (HTTP 200)', async () => {
    await withV2(async (app) => {
      const timestamp = String(Math.floor(Date.now() / 1000));
      const rawBody = JSON.stringify({ org: ORG_A, plan: 'pro' });
      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/billing',
        headers: {
          'content-type': 'application/json',
          'x-timestamp': timestamp,
          'x-signature': signWebhook(timestamp, rawBody),
        },
        payload: rawBody,
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true, org: ORG_A, plan: 'pro' });
    });
  });

  it('(g5) path-confine: a plain file name inside attachments is served (HTTP 200)', async () => {
    await withV2(async (app) => {
      const token = await issueToken(USERS.aliceMemberA);
      const res = await app.inject({
        method: 'GET',
        url: '/files',
        query: { name: 'welcome.txt' },
        headers: { authorization: `Bearer ${token}` },
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toContain('allowlisted public attachment');
    });
  });

  it('(g6) field-allowlist: a member edits the allowed fields of their own record (HTTP 200)', async () => {
    await withV2(async (app) => {
      const token = await issueToken(USERS.aliceMemberA);
      const res = await app.inject({
        method: 'PATCH',
        url: '/records/rec_nw_1',
        headers: changeHeaders(token, USERS.aliceMemberA.sub),
        payload: { title: 'Northwind Q3 plan (revised)', body: 'Revised quarterly goals.' },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({
        id: 'rec_nw_1',
        ownerOrg: ORG_A,
        title: 'Northwind Q3 plan (revised)',
        body: 'Revised quarterly goals.',
      });
    });
  });

  it('(g8) headers: a same-origin create with a valid CSRF token is accepted (HTTP 201)', async () => {
    await withV2(async (app) => {
      const token = await issueToken(USERS.aliceMemberA);
      const res = await app.inject({
        method: 'POST',
        url: '/records',
        headers: changeHeaders(token, USERS.aliceMemberA.sub),
        payload: { title: 'New note', body: 'created from the app itself' },
      });
      expect(res.statusCode).toBe(201);
      expect(res.json()).toMatchObject({ ownerOrg: ORG_A, title: 'New note' });
    });
  });
});
