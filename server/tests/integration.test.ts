import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import { createApiRouter } from '../apiRouter.ts';
import { resetDbForTests } from '../db.ts';
import { calculateRiskScore, classifyRiskTier } from '../riskEngine.ts';
import { validateScanTarget } from '../scanner.ts';

let server: http.Server;
let baseUrl = '';

async function reqJson(path: string, options: RequestInit = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'VulnTrackSPA',
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text);
  } catch {
    // non-json
  }
  return { status: res.status, headers: res.headers, json, text };
}

describe('VulnTrack SaaS Full Integration Suite', () => {
  before(async () => {
    process.env.NODE_ENV = 'test';
    resetDbForTests();
    const app = express();
    app.use(express.json());
    app.use('/api/v1', createApiRouter());
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address() as { port: number };
        baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
        resolve();
      });
    });
  });

  after(async () => {
    resetDbForTests();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('Risk Engine calculates multi-factor scores and tiers accurately', () => {
    const crit = calculateRiskScore({
      severity: 'critical',
      cvssScore: 9.8,
      exploitabilityScore: 9.2,
      assetCriticality: 'critical',
      exposureLevel: 'internet_facing',
    });
    assert.ok(crit.riskScore >= 90);
    assert.equal(crit.riskTier, 'Critical');
    assert.ok(crit.reason.includes('CVSS 9.8'));

    const low = calculateRiskScore({
      severity: 'low',
      cvssScore: 2.0,
      exploitabilityScore: 1.5,
      assetCriticality: 'low',
      exposureLevel: 'isolated',
    });
    assert.ok(low.riskScore < 35);
    assert.equal(low.riskTier, 'Low');

    assert.equal(classifyRiskTier(80), 'Critical');
    assert.equal(classifyRiskTier(60), 'High');
    assert.equal(classifyRiskTier(35), 'Medium');
    assert.equal(classifyRiskTier(34.9), 'Low');
  });

  it('Target Validator blocks command injection and metadata/private IPs', () => {
    assert.equal(validateScanTarget('example.com'), 'example.com');
    assert.throws(() => validateScanTarget('example.com; whoami'));
    assert.throws(() => validateScanTarget('169.254.169.254'));
    assert.throws(() => validateScanTarget('127.0.0.1'));
    assert.throws(() => validateScanTarget('10.0.0.1'));
  });

  it('Enforces Authentication, RBAC, Multi-Tenant Isolation, Scanning, Dashboard, and PDF/CSV Reports', async () => {
    // 1. Register Org A Admin (with org_setup flow)
    const regA = await reqJson('/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        full_name: 'Alice Admin',
        email: 'alice@tenant-a.io',
        password: 'StrongPassword123!',
      }),
    });
    assert.equal(regA.status, 201);
    const preSetupToken = regA.json.access_token as string;

    // Cannot access tenant assets before org setup
    const noOrgRes = await reqJson('/assets', {
      headers: { Authorization: `Bearer ${preSetupToken}` },
    });
    assert.equal(noOrgRes.status, 403);

    const setupA = await reqJson('/organizations/setup', {
      method: 'POST',
      headers: { Authorization: `Bearer ${preSetupToken}` },
      body: JSON.stringify({
        name: 'Tenant Alpha Corp',
        domain: 'tenant-a.io',
        industry: 'Cloud Security',
      }),
    });
    assert.equal(setupA.status, 201);
    const tokenA = setupA.json.access_token as string;

    // 2. Register Org B Admin directly with organization_name
    const regB = await reqJson('/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        full_name: 'Bob Admin',
        email: 'bob@tenant-b.io',
        password: 'StrongPassword123!',
        organization_name: 'Tenant Beta Corp',
      }),
    });
    assert.equal(regB.status, 201);
    const tokenB = regB.json.access_token as string;

    // 3. Asset CRUD in Org A
    const createAsset = await reqJson('/assets', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        name: 'Alpha Edge Host',
        target: 'example.com',
        asset_type: 'domain',
        criticality: 'critical',
        exposure_level: 'internet_facing',
        owner_name: 'Alice Admin',
        environment: 'production',
        is_authorized: true,
      }),
    });
    assert.equal(createAsset.status, 201);
    const assetA = createAsset.json.asset as { id: string };

    // Cross-tenant isolation check: Org B sees 0 assets and cannot fetch Org A's asset
    const listB = await reqJson('/assets', { headers: { Authorization: `Bearer ${tokenB}` } });
    assert.equal((listB.json.assets as unknown[]).length, 0);

    const crossGet = await reqJson(`/assets/${assetA.id}`, {
      headers: { Authorization: `Bearer ${tokenB}` },
    });
    assert.equal(crossGet.status, 404);

    // 4. Unauthorized scan check (must confirm authorization)
    const unconfirmedScan = await reqJson('/scans/initiate', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        asset_id: assetA.id,
        scan_profile: 'tls_audit',
        authorization_confirmed: false,
      }),
    });
    assert.equal(unconfirmedScan.status, 400);

    // 5. Execute authorized scan against example.com
    const scanRes = await reqJson('/scans/initiate', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        asset_id: assetA.id,
        scan_profile: 'tls_audit',
        authorization_confirmed: true,
      }),
    });
    assert.equal(scanRes.status, 201);
    const scan = scanRes.json.scan as { id: string; status: string; findings_count: number };
    assert.equal(scan.status, 'completed');
    assert.ok(scan.findings_count >= 1);

    // 6. Verify Dashboard reflects database records
    const dash = await reqJson('/dashboard/summary', {
      headers: { Authorization: `Bearer ${tokenA}` },
    });
    assert.equal(dash.status, 200);
    const metrics = dash.json.metrics as Record<string, number>;
    assert.equal(metrics.total_assets, 1);
    assert.equal(metrics.total_scans, 1);
    assert.ok(metrics.total_vulnerabilities >= 1);

    // 7. Vulnerability status update & audit trail
    const vulnsRes = await reqJson('/vulnerabilities', {
      headers: { Authorization: `Bearer ${tokenA}` },
    });
    const vulns = vulnsRes.json.vulnerabilities as Array<{ id: string }>;
    assert.ok(vulns.length >= 1);
    const patchVuln = await reqJson(`/vulnerabilities/${vulns[0].id}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({ status: 'in_progress', note: 'Assigned to SecOps sprint' }),
    });
    assert.equal(patchVuln.status, 200);

    // 8. Generate & download PDF + CSV reports
    const repCsv = await reqJson('/reports/generate', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        title: 'Alpha CSV Export',
        report_type: 'risk_prioritized',
        format: 'csv',
      }),
    });
    assert.equal(repCsv.status, 201);
    const csvId = (repCsv.json.report as { id: string }).id;
    const csvDl = await fetch(`${baseUrl}/reports/${csvId}/download`, {
      headers: { Authorization: `Bearer ${tokenA}` },
    });
    assert.equal(csvDl.status, 200);
    const csvText = await csvDl.text();
    assert.ok(csvText.includes('Risk Score,Risk Tier'));

    const repPdf = await reqJson('/reports/generate', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        title: 'Alpha PDF Export',
        report_type: 'risk_prioritized',
        format: 'pdf',
      }),
    });
    assert.equal(repPdf.status, 201);
    const pdfId = (repPdf.json.report as { id: string }).id;
    const pdfDl = await fetch(`${baseUrl}/reports/${pdfId}/download`, {
      headers: { Authorization: `Bearer ${tokenA}` },
    });
    assert.equal(pdfDl.status, 200);
    const pdfBuf = Buffer.from(await pdfDl.arrayBuffer());
    assert.equal(pdfBuf.subarray(0, 4).toString('utf-8'), '%PDF');
  });
});
