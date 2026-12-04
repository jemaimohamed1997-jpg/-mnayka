/**
 * Security Hardening Verification Suite (Zero Regression)
 * Runs cleanly offline without live Supabase credentials by mocking globalThis.fetch
 * and localStorage-compatible StorageLike interfaces.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import adminUsersHandler from '../api/admin/users';
import movementHandler from '../api/movement';
import {
  clearSensitiveLocalCaches,
  getTenantScopedFallbackKey,
} from '../src/lib/supabase';
import {
  StorageLike,
  saveCachedProfile,
  clearCachedProfile,
  enqueueOfflineAction,
  getOfflineQueue,
  buildTempParty,
} from '../src/lib/offlineQueue';

interface FullMockStorage extends StorageLike {
  readonly length: number;
  key(index: number): string | null;
  dump(): Record<string, string>;
}

function createFullMemoryStorage(): FullMockStorage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
    removeItem(key: string) {
      store.delete(key);
    },
    dump() {
      return Object.fromEntries(store.entries());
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

async function testMigration013StaticInvariants() {
  const migPath = path.resolve(
    'supabase/migrations/013_security_hardening_zero_regression.sql'
  );
  const sql = fs.readFileSync(migPath, 'utf8');

  // Strictly non-destructive
  assert.ok(!/\bDROP\s+TABLE\b/i.test(sql), 'Migration 013 must never DROP TABLE');
  assert.ok(!/\bTRUNCATE\b/i.test(sql), 'Migration 013 must never TRUNCATE');

  // 1. Profile update & delete guards
  assert.ok(
    /CREATE OR REPLACE FUNCTION public\.trg_profiles_guard\(\)/i.test(sql),
    'Migration 013 must harden trg_profiles_guard()'
  );
  assert.ok(
    /OLD\.is_super_admin,\s*FALSE\)\s*=\s*TRUE\s+AND\s+NOT\s+v_caller_is_super/i.test(sql),
    'trg_profiles_guard must block modifying Super Admin accounts by non-super-admins'
  );
  assert.ok(
    /OLD\.id::TEXT\s*=\s*v_prof\.id::TEXT[\s\S]*?NEW\.is_active[\s\S]*?NEW\.role/i.test(sql),
    'trg_profiles_guard must block admin self-demotion and self-deactivation'
  );
  assert.ok(
    /CREATE OR REPLACE FUNCTION public\.trg_profiles_delete_guard\(\)/i.test(sql),
    'Migration 013 must define trg_profiles_delete_guard()'
  );
  assert.ok(
    /CREATE TRIGGER trg_profiles_guard_delete\s+BEFORE DELETE ON public\.profiles/i.test(sql),
    'Migration 013 must attach trg_profiles_guard_delete BEFORE DELETE ON public.profiles'
  );

  // 2. Payment guard triggers verify parent huilerie_id & scope SUM by huilerie_id
  const paymentGuards = [
    'fn_guard_reception_payment_integrity',
    'fn_guard_purchase_payment_integrity',
    'fn_guard_sales_voucher_payment_integrity',
  ];
  for (const fn of paymentGuards) {
    const fnMatch = sql.match(
      new RegExp(`CREATE OR REPLACE FUNCTION public\\.${fn}\\(\\)([\\s\\S]*?)\\$\\$;`, 'i')
    );
    assert.ok(fnMatch, `Missing ${fn} definition in migration 013`);
    const fnBody = fnMatch[1];
    assert.ok(
      /SECURITY DEFINER/i.test(fnBody) && /SET search_path = public, pg_temp/i.test(fnBody),
      `${fn} must use SECURITY DEFINER and pinned search_path`
    );
    assert.ok(
      /v_pay_tenant\s*<>\s*v_\w+_tenant/i.test(fnBody),
      `${fn} must verify payment huilerie_id matches parent record huilerie_id`
    );
    assert.ok(
      /SUM\(amount_tnd\)[\s\S]*?AND\s+huilerie_id\s*=/i.test(fnBody),
      `${fn} must scope SUM(amount_tnd) query by huilerie_id`
    );
  }

  // 3. Cross-tenant FK guard attached to all 7 child tables
  assert.ok(
    /CREATE OR REPLACE FUNCTION public\.fn_guard_cross_tenant_fk_integrity\(\)/i.test(sql),
    'Missing fn_guard_cross_tenant_fk_integrity()'
  );
  assert.ok(
    /CREATE TRIGGER trg_f_cross_tenant_fk_guard BEFORE INSERT OR UPDATE ON public\.%I/i.test(sql),
    'Missing trg_f_cross_tenant_fk_guard trigger attachment loop'
  );
  const childTables = [
    'operations',
    'tank_movements',
    'olive_receptions',
    'production_batches',
    'malaxeur_assignments',
    'salary_advances',
    'salary_payments',
  ];
  for (const tbl of childTables) {
    assert.ok(
      sql.includes(`'${tbl}'`),
      `Child table '${tbl}' must be included in cross-tenant FK guard`
    );
  }

  // 4. Append-only immutability on audit_logs & receipt_modification_history
  assert.ok(
    /CREATE OR REPLACE FUNCTION public\.fn_guard_append_only_table\(\)/i.test(sql),
    'Missing fn_guard_append_only_table()'
  );
  assert.ok(
    /CREATE TRIGGER trg_append_only_guard BEFORE UPDATE OR DELETE ON public\.%I/i.test(sql),
    'Missing trg_append_only_guard trigger attachment'
  );
  assert.ok(
    sql.includes("'audit_logs'") && sql.includes("'receipt_modification_history'"),
    'Both audit_logs and receipt_modification_history must be protected as append-only'
  );

  // 5. REVOKE/GRANT execute privileges
  const privilegedFns = [
    'current_user_profile()',
    'is_admin()',
    'has_action_permission(TEXT, TEXT)',
    'trg_profiles_guard()',
    'trg_profiles_delete_guard()',
    'fn_guard_reception_payment_integrity()',
    'fn_guard_purchase_payment_integrity()',
    'fn_guard_sales_voucher_payment_integrity()',
    'fn_guard_cross_tenant_fk_integrity()',
    'fn_guard_append_only_table()',
  ];
  for (const sig of privilegedFns) {
    assert.ok(
      sql.includes(`REVOKE ALL ON FUNCTION public.${sig} FROM PUBLIC, anon;`),
      `Missing REVOKE FROM PUBLIC, anon on ${sig}`
    );
    assert.ok(
      sql.includes(`GRANT EXECUTE ON FUNCTION public.${sig} TO authenticated;`),
      `Missing GRANT EXECUTE TO authenticated on ${sig}`
    );
  }

  console.log('✅ [Test SEC-1] Migration 013 static security invariants verified (non-destructive, zero regression)');
}

async function testApiSecurityHardening() {
  const origUrl = process.env.SUPABASE_URL;
  const origKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const origMoveKey = process.env.MOVEMENT_API_KEY;
  const origFetch = globalThis.fetch;

  process.env.SUPABASE_URL = 'https://mock-security-test.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'mock-service-role-key-sec';
  process.env.MOVEMENT_API_KEY = 'mock-movement-secret-sec';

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
      email: 'op.a@oliverpa.tn',
      username: 'op.a',
      display_name: 'Operateur A',
      role: 'operateur',
      huilerie_id: 'huilerie-a',
      is_super_admin: false,
      is_active: true,
      permissions: { CUVES: { view: true, create: false } },
    },
    {
      id: '33333333-3333-4333-8333-333333333333',
      auth_user_id: 'cccc3333-3333-4333-8333-333333333333',
      email: 'super.a@oliverpa.tn',
      username: 'super.a',
      display_name: 'Super Admin A',
      role: 'admin',
      huilerie_id: 'huilerie-a',
      is_super_admin: true,
      is_active: true,
      permissions: {},
    },
    {
      id: '44444444-4444-4444-8444-444444444444',
      auth_user_id: 'dddd4444-4444-4444-8444-444444444444',
      email: 'op.b@oliverpa.tn',
      username: 'op.b',
      display_name: 'Operateur B',
      role: 'operateur',
      huilerie_id: 'huilerie-b',
      is_super_admin: false,
      is_active: true,
      permissions: {},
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
    const headers = new Headers(init?.headers || {});
    const auth = headers.get('authorization') || '';

    if (url.pathname === '/auth/v1/user') {
      if (auth.includes('token-admin-a')) {
        return jsonResponse({ id: 'aaaa1111-1111-4111-8111-111111111111' });
      }
      if (auth.includes('token-op-a')) {
        return jsonResponse({ id: 'bbbb2222-2222-4222-8222-222222222222' });
      }
      if (auth.includes('token-super')) {
        return jsonResponse({ id: 'cccc3333-3333-4333-8333-333333333333' });
      }
      return jsonResponse({ message: 'Invalid token' }, 401);
    }

    if (url.pathname === '/rest/v1/profiles') {
      let filtered = [...mockProfiles];
      const eqAuth = url.searchParams.get('auth_user_id');
      const eqId = url.searchParams.get('id');
      const eqHuilerie = url.searchParams.get('huilerie_id');
      if (eqAuth?.startsWith('eq.')) {
        filtered = filtered.filter((p) => p.auth_user_id === eqAuth.slice(3));
      }
      if (eqId?.startsWith('eq.')) {
        filtered = filtered.filter((p) => p.id === eqId.slice(3));
      }
      if (eqHuilerie?.startsWith('eq.')) {
        filtered = filtered.filter((p) => p.huilerie_id === eqHuilerie.slice(3));
      }
      return jsonResponse(filtered);
    }

    return jsonResponse({ error: `Unexpected mock call: ${url.pathname}` }, 500);
  }) as any;

  try {
    // --- /api/admin/users ---
    // 1. Unauthenticated -> 401
    const unauthAdmin = createMockResponse();
    await adminUsersHandler({ method: 'GET', headers: {} }, unauthAdmin.res);
    assert.equal(unauthAdmin.getStatus(), 401);

    // 2. Non-admin operateur -> 403
    const opAdmin = createMockResponse();
    await adminUsersHandler(
      { method: 'GET', headers: { authorization: 'Bearer token-op-a' } },
      opAdmin.res
    );
    assert.equal(opAdmin.getStatus(), 403);

    // 3. Super Admin malformed ?huilerie_id=../bad -> 400
    const superBadTenant = createMockResponse();
    await adminUsersHandler(
      {
        method: 'GET',
        headers: { authorization: 'Bearer token-super' },
        query: { huilerie_id: '../bad' },
      },
      superBadTenant.res
    );
    assert.equal(superBadTenant.getStatus(), 400);

    // 4. Super Admin valid cross-tenant GET -> 200 (zero regression)
    const superValidGet = createMockResponse();
    await adminUsersHandler(
      {
        method: 'GET',
        headers: { authorization: 'Bearer token-super' },
        query: { huilerie_id: 'huilerie-b' },
      },
      superValidGet.res
    );
    assert.equal(superValidGet.getStatus(), 200);
    assert.equal(superValidGet.getBody().users.length, 1);
    assert.equal(superValidGet.getBody().users[0].huilerie_id, 'huilerie-b');

    // 5. Array JSON body [] on POST and PATCH -> 400
    const postArray = createMockResponse();
    await adminUsersHandler(
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-admin-a' },
        body: [],
      },
      postArray.res
    );
    assert.equal(postArray.getStatus(), 400);

    const patchArray = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: [],
      },
      patchArray.res
    );
    assert.equal(patchArray.getStatus(), 400);

    // 6. Company Admin modifying same-tenant Super Admin -> 403
    const modSuper = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          id: '33333333-3333-4333-8333-333333333333',
          is_active: false,
        },
      },
      modSuper.res
    );
    assert.equal(modSuper.getStatus(), 403);

    // 7. Company Admin self-demotion & self-deactivation -> 400
    const selfDemote = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          id: '11111111-1111-4111-8111-111111111111',
          role: 'operateur',
        },
      },
      selfDemote.res
    );
    assert.equal(selfDemote.getStatus(), 400);

    const selfDeactivate = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: {
          id: '11111111-1111-4111-8111-111111111111',
          is_active: false,
        },
      },
      selfDeactivate.res
    );
    assert.equal(selfDeactivate.getStatus(), 400);

    // 8. Invalid PATCH id (length > 64 or control character) -> 400
    const badIdLen = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: { id: 'a'.repeat(65) },
      },
      badIdLen.res
    );
    assert.equal(badIdLen.getStatus(), 400);

    const badIdCtrl = createMockResponse();
    await adminUsersHandler(
      {
        method: 'PATCH',
        headers: { authorization: 'Bearer token-admin-a' },
        body: { id: 'bad\nid' },
      },
      badIdCtrl.res
    );
    assert.equal(badIdCtrl.getStatus(), 400);

    // --- /api/movement ---
    // 9. Unauthorized caller -> 401
    const unauthMov = createMockResponse();
    await movementHandler({ method: 'POST', headers: {}, body: {} }, unauthMov.res);
    assert.equal(unauthMov.getStatus(), 401);

    // 10. Invalid x-huilerie-id -> 400
    const badTenantMov = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: {
          'x-api-key': 'mock-movement-secret-sec',
          'x-huilerie-id': '../bad tenant!',
        },
        body: {
          cuve_id: 'C01',
          client_id: 'CLI-001',
          quantite: 100,
        },
      },
      badTenantMov.res
    );
    assert.equal(badTenantMov.getStatus(), 400);

    // 11. Array JSON body [] -> 400
    const arrayMov = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: { 'x-api-key': 'mock-movement-secret-sec' },
        body: [],
      },
      arrayMov.res
    );
    assert.equal(arrayMov.getStatus(), 400);

    // 12. Control character in cuve_id or client_id -> 400
    const ctrlLotMov = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: { 'x-api-key': 'mock-movement-secret-sec' },
        body: {
          cuve_id: 'C01\x00bad',
          client_id: 'CLI-001',
          quantite: 100,
        },
      },
      ctrlLotMov.res
    );
    assert.equal(ctrlLotMov.getStatus(), 400);

    const ctrlClientMov = createMockResponse();
    await movementHandler(
      {
        method: 'POST',
        headers: { 'x-api-key': 'mock-movement-secret-sec' },
        body: {
          cuve_id: 'C01',
          client_id: 'CLI\n001',
          quantite: 100,
        },
      },
      ctrlClientMov.res
    );
    assert.equal(ctrlClientMov.getStatus(), 400);

    console.log('✅ [Test SEC-2] /api/admin/users and /api/movement reject privilege escalation, malformed tenants, and bad payloads');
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

async function testClientFallbackIsolationAndLogoutInvariant() {
  const storage = createFullMemoryStorage();

  // Tenant A vs Tenant B scoped fallback keys
  const keyA = getTenantScopedFallbackKey('huilerie_erp_purchase_payments_fallback_v1', 'tenant-a');
  const keyB = getTenantScopedFallbackKey('huilerie_erp_purchase_payments_fallback_v1', 'tenant-b');
  assert.notEqual(keyA, keyB, 'Fallback storage keys must be isolated per tenant');

  saveCachedProfile(
    {
      id: 'prof-sec-a',
      username: 'sec.a',
      display_name: 'Sec A',
      role: 'operateur',
      huilerie_id: 'tenant-a',
      is_active: true,
    },
    storage
  );
  const inferredKeyA = getTenantScopedFallbackKey(
    'huilerie_erp_sales_vouchers_fallback_v1',
    undefined,
    storage
  );
  assert.equal(inferredKeyA, 'huilerie_erp_sales_vouchers_fallback_v1_tenant-a');

  // Seed legacy & scoped sensitive fallback caches + an unrelated key
  storage.setItem('huilerie_erp_purchase_payments_fallback_v1', '[{"id":"legacy"}]');
  storage.setItem(keyA, '[{"id":"a"}]');
  storage.setItem(keyB, '[{"id":"b"}]');
  storage.setItem('huilerie_erp_sales_voucher_payments_fallback_v1_tenant-a', '[{"id":"svp"}]');
  storage.setItem('unrelated_setting', 'keep-me');

  // Queue an offline item for tenant-a / prof-sec-a
  const tempParty = buildTempParty({ name: 'Client Offline Sec' }, storage);
  enqueueOfflineAction(
    {
      type: 'CREATE_PARTY',
      payload: { name: 'Client Offline Sec' },
      tempRecord: tempParty,
      summary: 'Client Offline Sec',
      operator: 'Sec A',
      huilerieId: 'tenant-a',
      profileId: 'prof-sec-a',
    },
    storage
  );

  // Logout ordering invariant: clearCachedProfile() clears active profile first,
  // yet explicit queueScope ('tenant-a_prof-sec-a') STILL sees the pending offline queue!
  const explicitScope = 'tenant-a_prof-sec-a';
  clearCachedProfile(storage);
  assert.equal(
    getOfflineQueue(storage).length,
    0,
    'Unscoped getOfflineQueue after clearCachedProfile returns empty'
  );
  assert.equal(
    getOfflineQueue(storage, explicitScope).length,
    1,
    'Explicit tenant_profile scope preserves pending offline detection across clearCachedProfile'
  );

  // Sign-out cache cleanup wipes both legacy and tenant-scoped fallback keys
  clearSensitiveLocalCaches(storage);
  assert.equal(storage.getItem('huilerie_erp_purchase_payments_fallback_v1'), null);
  assert.equal(storage.getItem(keyA), null);
  assert.equal(storage.getItem(keyB), null);
  assert.equal(
    storage.getItem('huilerie_erp_sales_voucher_payments_fallback_v1_tenant-a'),
    null
  );
  assert.equal(storage.getItem('unrelated_setting'), 'keep-me');
  assert.equal(
    getOfflineQueue(storage, explicitScope).length,
    1,
    'Offline queue must survive clearSensitiveLocalCaches when pending sync exists'
  );

  console.log('✅ [Test SEC-3] Client fallback key tenant isolation, logout cache cleanup, and offline queue preservation verified');
}

async function testAppAndServerSourceSecurityInvariants() {
  const appSrc = fs.readFileSync(path.resolve('src/App.tsx'), 'utf8');
  const svcSrc = fs.readFileSync(path.resolve('src/services/supabase.ts'), 'utf8');
  const serverSrc = fs.readFileSync(path.resolve('server.ts'), 'utf8');

  // Pre-auth fetchLiveAppSettings() outside authenticated `if (profile)` block was removed
  const initAuthSection = appSrc.slice(
    appSrc.indexOf('const initAuth = async'),
    appSrc.indexOf('initAuth();')
  );
  const firstProfileCheck = initAuthSection.indexOf('if (profile)');
  const fetchSettingsIdx = initAuthSection.indexOf('fetchLiveAppSettings(');
  assert.ok(
    firstProfileCheck > 0 && fetchSettingsIdx > firstProfileCheck,
    'fetchLiveAppSettings must only run after profile authentication succeeds'
  );

  // handleLogout must evaluate hasPendingOffline using queueScope BEFORE clearCachedProfile()
  const logoutSection = appSrc.slice(
    appSrc.indexOf('const handleLogout = async'),
    appSrc.indexOf('// Stock Calculations')
  );
  const hasPendingIdx = logoutSection.indexOf('const hasPendingOffline');
  const clearProfIdx = logoutSection.indexOf('clearCachedProfile()');
  assert.ok(
    hasPendingIdx > 0 && clearProfIdx > hasPendingIdx && logoutSection.includes('queueScope'),
    'handleLogout must evaluate pending offline items with queueScope before clearCachedProfile()'
  );

  // fetchAllSupabaseData requires active session and scopes app_settings by huilerie_id
  assert.ok(
    svcSrc.includes('auth.getSession()') && svcSrc.includes("'Authentification requise'"),
    'fetchAllSupabaseData must require an authenticated session'
  );
  assert.ok(
    svcSrc.includes(".from('app_settings').select('*').eq('huilerie_id', resolvedTenant)"),
    'fetchAllSupabaseData must scope app_settings by resolvedTenant'
  );

  // server.ts /api/supabase/status must not query Supabase with service role key
  const statusRoute = serverSrc.slice(
    serverSrc.indexOf("app.get('/api/supabase/status'"),
    serverSrc.indexOf("app.all('/api/admin/users'")
  );
  assert.ok(
    !statusRoute.includes('serviceKey') &&
      statusRoute.includes('cfg.anonKey') &&
      statusRoute.includes('Authorization: `Bearer ${bearerToken}`'),
    '/api/supabase/status must probe using anon key + caller Bearer token under RLS, never service role key'
  );

  console.log('✅ [Test SEC-4] App.tsx, src/services/supabase.ts, and server.ts security invariants verified');
}

async function main() {
  await testMigration013StaticInvariants();
  await testApiSecurityHardening();
  await testClientFallbackIsolationAndLogoutInvariant();
  await testAppAndServerSourceSecurityInvariants();
  console.log('🎉 ALL SECURITY HARDENING TESTS PASSED (4/4).');
}

main().catch((err) => {
  console.error('❌ Security hardening test failed:', err);
  process.exit(1);
});
