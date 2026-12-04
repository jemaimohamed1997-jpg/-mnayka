/**
 * Multi-Tenant Isolation, Audit Details JSONB Safety & API Regression Tests
 * Runs cleanly offline without live Supabase credentials by mocking globalThis.fetch
 * and StorageLike interfaces.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { formatAuditDetailsText } from '../src/lib/sanitize';
import {
  StorageLike,
  saveCachedProfile,
  enqueueOfflineAction,
  getOfflineQueue,
  buildTempParty,
  clearOfflineQueue,
} from '../src/lib/offlineQueue';
import adminUsersHandler from '../api/admin/users';
import movementHandler from '../api/movement';

function createMemoryStorage(): StorageLike {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => (store.has(key) ? store.get(key)! : null),
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
  };
}

function createMockResponse() {
  let statusCode = 200;
  let body: any = null;
  const headers: Record<string, string> = {};
  const res: any = {
    setHeader(k: string, v: string) {
      headers[k.toLowerCase()] = v;
    },
    status(code: number) {
      statusCode = code;
      return res;
    },
    json(payload: any) {
      body = payload;
      return res;
    },
    end(raw?: string) {
      if (raw) {
        try {
          body = JSON.parse(raw);
        } catch {
          body = raw;
        }
      }
      return res;
    },
  };
  return {
    res,
    getStatus: () => statusCode,
    getBody: () => body,
    getHeaders: () => headers,
  };
}

async function testFormatAuditDetailsText() {
  assert.equal(formatAuditDetailsText({ message: 'Virement validé' }), 'Virement validé');
  assert.equal(
    formatAuditDetailsText({ action: 'PAIEMENT', amount: 150.5 }),
    JSON.stringify({ action: 'PAIEMENT', amount: 150.5 })
  );
  assert.equal(formatAuditDetailsText(['item1', 'item2']), 'item1, item2');
  assert.equal(formatAuditDetailsText('Texte direct'), 'Texte direct');
  assert.equal(formatAuditDetailsText(null), '');
  assert.equal(formatAuditDetailsText(undefined), '');
  console.log('✅ [Test MT-1] formatAuditDetailsText handles JSONB objects, arrays, strings, and null');
}

async function testOfflineQueueTenantIsolation() {
  const storage = createMemoryStorage();

  // Tenant A operator logs in and queues an offline client
  saveCachedProfile(
    {
      id: 'prof-a-1',
      username: 'op.a',
      display_name: 'Operator A',
      role: 'operateur',
      huilerie_id: 'tenant-alpha',
      is_active: true,
    },
    storage
  );
  const tempA = buildTempParty({ name: 'Client Alpha' }, storage);
  enqueueOfflineAction(
    {
      type: 'CREATE_PARTY',
      payload: { name: 'Client Alpha' },
      tempRecord: tempA,
      summary: 'Client Alpha',
      operator: 'Operator A',
    },
    storage
  );
  assert.equal(getOfflineQueue(storage).length, 1);
  assert.equal(getOfflineQueue(storage)[0].huilerieId, 'tenant-alpha');

  // Switch to Tenant B admin -> queue must be strictly empty (zero cross-tenant leakage)
  saveCachedProfile(
    {
      id: 'prof-b-1',
      username: 'admin.b',
      display_name: 'Admin B',
      role: 'admin',
      huilerie_id: 'tenant-beta',
      is_active: true,
    },
    storage
  );
  assert.equal(getOfflineQueue(storage).length, 0);

  // Enqueue in Tenant B, then switch back to Tenant A and verify isolation
  const tempB = buildTempParty({ name: 'Client Beta' }, storage);
  enqueueOfflineAction(
    {
      type: 'CREATE_PARTY',
      payload: { name: 'Client Beta' },
      tempRecord: tempB,
      summary: 'Client Beta',
      operator: 'Admin B',
    },
    storage
  );
  assert.equal(getOfflineQueue(storage).length, 1);
  assert.equal(getOfflineQueue(storage)[0].summary, 'Client Beta');

  clearOfflineQueue(storage);
  assert.equal(getOfflineQueue(storage).length, 0);

  saveCachedProfile(
    {
      id: 'prof-a-1',
      username: 'op.a',
      display_name: 'Operator A',
      role: 'operateur',
      huilerie_id: 'tenant-alpha',
      is_active: true,
    },
    storage
  );
  assert.equal(getOfflineQueue(storage).length, 1);
  assert.equal(getOfflineQueue(storage)[0].summary, 'Client Alpha');
  console.log('✅ [Test MT-2] offlineQueue isolates pending queues strictly per huilerie_id + profile_id');
}

async function testApiHandlersMultiTenantAndJsonbAudit() {
  const origUrl = process.env.SUPABASE_URL;
  const origKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const origMoveKey = process.env.MOVEMENT_API_KEY;
  const origFetch = globalThis.fetch;

  process.env.SUPABASE_URL = 'https://mock-tenant-test.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'mock-service-role-key-123456';
  process.env.MOVEMENT_API_KEY = 'mock-movement-secret-key';

  const recordedAuditPayloads: any[] = [];
  const recordedOperationInserts: any[] = [];
  const recordedMovementInserts: any[] = [];
  const recordedProfileInserts: any[] = [];

  const mockProfiles: any[] = [
    {
      id: '11111111-1111-4111-8111-111111111111',
      auth_user_id: 'aaaa1111-1111-4111-8111-111111111111',
      email: 'admin.a@oliverpa.tn',
      username: 'admin.a',
      display_name: 'Admin A',
      role: 'admin',
      huilerie_id: 'huilerie-a',
      is_super_admin: false,
      is_active: true,
      permissions: {},
    },
    {
      id: '22222222-2222-4222-8222-222222222222',
      auth_user_id: 'bbbb2222-2222-4222-8222-222222222222',
      email: 'user.b@oliverpa.tn',
      username: 'user.b',
      display_name: 'User B',
      role: 'operateur',
      huilerie_id: 'huilerie-b',
      is_super_admin: false,
      is_active: true,
      permissions: {},
    },
    {
      id: '33333333-3333-4333-8333-333333333333',
      auth_user_id: 'cccc3333-3333-4333-8333-333333333333',
      email: 'super@oliverpa.tn',
      username: 'superadmin',
      display_name: 'Platform Super Admin',
      role: 'admin',
      huilerie_id: 'huilerie-a',
      is_super_admin: true,
      is_active: true,
      permissions: {},
    },
  ];

  const mockTanks = [
    {
      id: 'aaaaaaaa-0000-4000-8000-000000000001',
      code: 'C01',
      name: 'Cuve C01 Huilerie A',
      capacity: 10000,
      is_active: true,
      is_deleted: false,
      huilerie_id: 'huilerie-a',
    },
    {
      id: 'bbbbbbbb-0000-4000-8000-000000000001',
      code: 'C01',
      name: 'Cuve C01 Huilerie B',
      capacity: 10000,
      is_active: true,
      is_deleted: false,
      huilerie_id: 'huilerie-b',
    },
  ];

  const mockParties = [
    {
      id: 'paaaaaaa-0000-4000-8000-000000000001',
      code: 'CLI-001',
      name: 'Client Tenant A',
      is_active: true,
      is_deleted: false,
      huilerie_id: 'huilerie-a',
    },
    {
      id: 'pbbbbbbb-0000-4000-8000-000000000001',
      code: 'CLI-001',
      name: 'Client Tenant B',
      is_active: true,
      is_deleted: false,
      huilerie_id: 'huilerie-b',
    },
  ];

  const jsonResponse = (data: any, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = typeof input === 'string' ? input : input.toString();
    const url = new URL(rawUrl);
    const method = (init?.method || 'GET').toUpperCase();
    const headers = new Headers(init?.headers || {});
    const bodyText = typeof init?.body === 'string' ? init.body : '';
    const parsedBody = bodyText ? JSON.parse(bodyText) : null;

    if (url.pathname === '/auth/v1/user') {
      const auth = headers.get('authorization') || '';
      if (auth.includes('token-admin-a')) {
        return jsonResponse({ id: 'aaaa1111-1111-4111-8111-111111111111', email: 'admin.a@oliverpa.tn' });
      }
      if (auth.includes('token-super')) {
        return jsonResponse({ id: 'cccc3333-3333-4333-8333-333333333333', email: 'super@oliverpa.tn' });
      }
      return jsonResponse({ message: 'Invalid token' }, 401);
    }

    if (url.pathname === '/auth/v1/admin/users' && method === 'POST') {
      return jsonResponse({
        id: 'dddd4444-4444-4444-8444-444444444444',
        email: parsedBody.email,
      });
    }

    if (url.pathname.startsWith('/rest/v1/rpc/log_audit_event')) {
      // Simulate RPC missing so we also exercise the JSONB fallback path in handlers
      return jsonResponse({ code: 'PGRST202', message: 'Could not find the function public.log_audit_event' }, 404);
    }

    if (url.pathname.startsWith('/rest/v1/rpc/get_next_bon_number')) {
      return jsonResponse('BON-REC-2026-0001');
    }

    if (url.pathname === '/rest/v1/audit_logs' && method === 'POST') {
      const rows = Array.isArray(parsedBody) ? parsedBody : [parsedBody];
      recordedAuditPayloads.push(...rows);
      // Simulate Postgres error if a string is sent to details JSONB column!
      if (typeof rows[0]?.details === 'string') {
        return jsonResponse(
          {
            code: '42804',
            message: 'column "details" is of type jsonb but expression is of type text',
          },
          400
        );
      }
      return jsonResponse(rows, 201);
    }

    if (url.pathname === '/rest/v1/profiles') {
      if (method === 'GET') {
        let filtered = [...mockProfiles];
        const eqAuth = url.searchParams.get('auth_user_id');
        const eqHuilerie = url.searchParams.get('huilerie_id');
        const eqId = url.searchParams.get('id');
        const ilikeEmail = url.searchParams.get('email');
        const ilikeUsername = url.searchParams.get('username');
        if (eqAuth?.startsWith('eq.')) {
          filtered = filtered.filter((p) => p.auth_user_id === eqAuth.slice(3));
        }
        if (eqHuilerie?.startsWith('eq.')) {
          filtered = filtered.filter((p) => p.huilerie_id === eqHuilerie.slice(3));
        }
        if (eqId?.startsWith('eq.')) {
          filtered = filtered.filter((p) => p.id === eqId.slice(3));
        }
        if (ilikeEmail?.startsWith('ilike.')) {
          filtered = filtered.filter((p) => p.email.toLowerCase() === ilikeEmail.slice(6).toLowerCase());
        }
        if (ilikeUsername?.startsWith('ilike.')) {
          filtered = filtered.filter((p) => p.username.toLowerCase() === ilikeUsername.slice(6).toLowerCase());
        }
        return jsonResponse(filtered);
      }
      if (method === 'POST') {
        const rows = Array.isArray(parsedBody) ? parsedBody : [parsedBody];
        recordedProfileInserts.push(...rows);
        return jsonResponse(rows[0], 201);
      }
      if (method === 'PATCH') {
        return jsonResponse({ ...mockProfiles[0], ...parsedBody });
      }
    }

    if (url.pathname === '/rest/v1/tanks') {
      let filtered = [...mockTanks];
      const eqHuilerie = url.searchParams.get('huilerie_id');
      if (eqHuilerie?.startsWith('eq.')) {
        filtered = filtered.filter((t) => t.huilerie_id === eqHuilerie.slice(3));
      }
      return jsonResponse(filtered);
    }

    if (url.pathname === '/rest/v1/tank_movements') {
      if (method === 'GET') {
        return jsonResponse([]);
      }
      if (method === 'POST') {
        const rows = Array.isArray(parsedBody) ? parsedBody : [parsedBody];
        recordedMovementInserts.push(...rows);
        return jsonResponse(rows, 201);
      }
    }

    if (url.pathname === '/rest/v1/parties') {
      let filtered = [...mockParties];
      const eqHuilerie = url.searchParams.get('huilerie_id');
      if (eqHuilerie?.startsWith('eq.')) {
        filtered = filtered.filter((p) => p.huilerie_id === eqHuilerie.slice(3));
      }
      return jsonResponse(filtered);
    }

    if (url.pathname === '/rest/v1/operations' && method === 'POST') {
      const rows = Array.isArray(parsedBody) ? parsedBody : [parsedBody];
      recordedOperationInserts.push(...rows);
      return jsonResponse(rows, 201);
    }

    if (url.pathname === '/rest/v1/movements' && method === 'POST') {
      return jsonResponse(parsedBody, 201);
    }

    return jsonResponse({ error: `Unhandled mock URL: ${method} ${url.pathname}` }, 500);
  }) as any;

  try {
    // 1. Tenant A admin GET /api/admin/users receives ONLY huilerie-a users (even if querying huilerie-b)
    const getA = createMockResponse();
    await adminUsersHandler(
      {
        method: 'GET',
        headers: { authorization: 'Bearer token-admin-a' },
        query: { huilerie_id: 'huilerie-b' },
      },
      getA.res
    );
    assert.equal(getA.getStatus(), 200);
    assert.equal(getA.getBody().users.length, 2);
    assert.ok(getA.getBody().users.every((u: any) => u.huilerie_id === 'huilerie-a'));

    // 2. Tenant A admin POST creating user inside huilerie-b -> 403 Forbidden
    const postCross = createMockResponse();
    await adminUsersHandler(
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          email: 'new@oliverpa.tn',
          password: 'Password123!',
          display_name: 'New Op',
          username: 'new.op',
          role: 'operateur',
          huilerie_id: 'huilerie-b',
        },
      },
      postCross.res
    );
    assert.equal(postCross.getStatus(), 403);

    // 3. Tenant A admin PATCH targeting huilerie-b user -> 403 Forbidden
    const patchCross = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          id: '22222222-2222-4222-8222-222222222222',
          display_name: 'Hacked User B',
        },
      },
      patchCross.res
    );
    assert.equal(patchCross.getStatus(), 403);

    // 4. Tenant A admin creates valid operator inside huilerie-a + exercises audit_logs JSONB fallback
    const postValid = createMockResponse();
    await adminUsersHandler(
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          email: 'op.a2@oliverpa.tn',
          password: 'Password123!',
          display_name: 'Operator A2',
          username: 'op.a2',
          role: 'operateur',
        },
      },
      postValid.res
    );
    assert.equal(postValid.getStatus(), 201);
    assert.equal(recordedProfileInserts[0].huilerie_id, 'huilerie-a');
    assert.equal(recordedProfileInserts[0].is_super_admin, false);
    assert.ok(
      recordedAuditPayloads.some((p) => typeof p.details === 'object' && typeof p.details.message === 'string'),
      'Expected audit_logs fallback to retry with JSONB { message } object'
    );

    // 5. Super Admin CAN query huilerie-b users
    const getSuperB = createMockResponse();
    await adminUsersHandler(
      {
        method: 'GET',
        headers: { authorization: 'Bearer token-super' },
        query: { huilerie_id: 'huilerie-b' },
      },
      getSuperB.res
    );
    assert.equal(getSuperB.getStatus(), 200);
    assert.equal(getSuperB.getBody().users.length, 1);
    assert.equal(getSuperB.getBody().users[0].huilerie_id, 'huilerie-b');

    // 6. /api/movement: API key with ambiguous code C01 across tenants without x-huilerie-id -> 400
    const movAmbig = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: { 'x-api-key': 'mock-movement-secret-key' },
        body: {
          cuve_id: 'C01',
          client_id: 'CLI-001',
          quantite: 500,
          type_mouvement: 'ENTREE',
        },
      },
      movAmbig.res
    );
    assert.equal(movAmbig.getStatus(), 400);

    // 7. /api/movement: JWT caller in huilerie-a trying to inject huilerie-b header -> 403
    const movSpoof = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: {
          authorization: 'Bearer token-admin-a',
          'x-huilerie-id': 'huilerie-b',
        },
        body: {
          cuve_id: 'C01',
          client_id: 'CLI-001',
          quantite: 500,
          type_mouvement: 'ENTREE',
        },
      },
      movSpoof.res
    );
    assert.equal(movSpoof.getStatus(), 403);

    // 8. /api/movement: JWT caller in huilerie-a trying to deposit into huilerie-b tank UUID -> 400 not found
    const movCrossTank = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          cuve_id: 'bbbbbbbb-0000-4000-8000-000000000001',
          client_id: 'CLI-001',
          quantite: 500,
          type_mouvement: 'ENTREE',
        },
      },
      movCrossTank.res
    );
    assert.equal(movCrossTank.getStatus(), 400);

    // 9. /api/movement: Valid huilerie-a movement stamps huilerie_id on operations + tank_movements and retries audit JSONB
    const movValid = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          cuve_id: 'C01',
          client_id: 'CLI-001',
          quantite: 250,
          type_mouvement: 'ENTREE',
        },
      },
      movValid.res
    );
    assert.equal(movValid.getStatus(), 200);
    assert.equal(recordedOperationInserts[0].huilerie_id, 'huilerie-a');
    assert.equal(recordedMovementInserts[0].huilerie_id, 'huilerie-a');

    console.log('✅ [Test MT-3] /api/admin/users and /api/movement enforce strict huilerie_id isolation & JSONB audit fallback');
  } finally {
    globalThis.fetch = origFetch;
    if (origUrl === undefined) delete process.env.SUPABASE_URL;
    else process.env.SUPABASE_URL = origUrl;
    if (origKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    else process.env.SUPABASE_SERVICE_ROLE_KEY = origKey;
    if (origMoveKey === undefined) delete process.env.MOVEMENT_API_KEY;
    else process.env.MOVEMENT_API_KEY = origMoveKey;
  }
}

async function testMigration012Integrity() {
  const migPath = path.resolve('supabase/migrations/012_multitenant_security_and_details_jsonb_fix.sql');
  const sql = fs.readFileSync(migPath, 'utf8');

  assert.ok(!/\bDROP\s+TABLE\b/i.test(sql), 'Migration 012 must never DROP TABLE');
  assert.ok(!/\bTRUNCATE\b/i.test(sql), 'Migration 012 must never TRUNCATE');
  assert.ok(/CREATE OR REPLACE FUNCTION public\._col_is_jsonb\b/i.test(sql), 'Must define _col_is_jsonb');
  assert.ok(/CREATE OR REPLACE FUNCTION public\._to_safe_audit_jsonb\b/i.test(sql), 'Must define _to_safe_audit_jsonb');
  assert.ok(/CREATE OR REPLACE FUNCTION public\.log_audit_event\b/i.test(sql), 'Must define log_audit_event RPC');
  assert.ok(/CREATE OR REPLACE FUNCTION public\.is_super_admin\b/i.test(sql), 'Must define is_super_admin');

  const requiredRpcs = [
    'assign_reception_to_malaxeur',
    'record_reception_payment',
    'edit_olive_reception',
    'update_production_batch_oil',
    'confirm_production_batch',
    'deposit_production_to_tank',
    'edit_stock_reception',
    'record_salary_advance',
    'record_salary_payment',
    'record_purchase_payment',
    'record_sales_voucher_payment',
    'mark_sales_voucher_paid',
  ];
  for (const fn of requiredRpcs) {
    assert.ok(
      new RegExp(`CREATE OR REPLACE FUNCTION public\\.${fn}\\b`, 'i').test(sql),
      `Migration 012 must harden RPC ${fn}`
    );
  }
  console.log('✅ [Test MT-4] Migration 012 static verification passed (non-destructive, JSONB-safe, all 12 RPCs hardened)');
}

async function main() {
  await testFormatAuditDetailsText();
  await testOfflineQueueTenantIsolation();
  await testApiHandlersMultiTenantAndJsonbAudit();
  await testMigration012Integrity();
  console.log('🎉 ALL MULTI-TENANT & AUDIT DETAILS TESTS PASSED (4/4).');
}

main().catch((err) => {
  console.error('❌ Test failed:', err);
  process.exit(1);
});
