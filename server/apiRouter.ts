import crypto from 'crypto';
import express, { type Response } from 'express';
import {
  loadDb,
  saveDb,
  type AssetDoc,
  type OrganizationDoc,
  type ReportDoc,
  type ScanDoc,
  type UserDoc,
  type VulnerabilityDoc,
} from './db.ts';
import { calculateRiskScore } from './riskEngine.ts';
import { generateCsvReport, generatePdfReport } from './reportGenerator.ts';
import { executeAuthorizedScan, mapPortsToFindings, validateScanTarget } from './scanner.ts';
import {
  clearSessionCookie,
  createAccessToken,
  hashPassword,
  requireAuth,
  requireOrgUser,
  requireRoles,
  sanitizeUser,
  setSessionCookie,
  verifyPassword,
  type AuthenticatedRequest,
} from './security.ts';

function uid(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function slugify(name: string): string {
  const s = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return s || uid('org');
}

function isNonEmptyString(val: unknown, minLen = 1): val is string {
  return typeof val === 'string' && val.trim().length >= minLen;
}

export function createApiRouter() {
  const router = express.Router();

  // ---------------- AUTHENTICATION ----------------
  router.post('/auth/register', (req, res: Response) => {
    const { full_name, email, password, job_title, organization_name } = req.body || {};
    if (!isNonEmptyString(full_name, 2) || !isNonEmptyString(email, 5) || !isNonEmptyString(password, 8)) {
      res.status(400).json({ detail: 'Valid full name, email, and password (min 8 chars) are required.' });
      return;
    }

    const db = loadDb();
    const cleanEmail = email.trim().toLowerCase();
    if (db.users.some((u) => u.email === cleanEmail)) {
      res.status(409).json({ detail: 'An account with this email already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const userId = uid('usr');
    let organization: OrganizationDoc | null = null;
    let orgId: string | null = null;

    if (isNonEmptyString(organization_name, 2)) {
      orgId = uid('org');
      let slug = slugify(organization_name);
      if (db.organizations.some((o) => o.slug === slug)) {
        slug = `${slug}-${crypto.randomBytes(2).toString('hex')}`;
      }
      organization = {
        id: orgId,
        name: organization_name.trim(),
        slug,
        domain: cleanEmail.split('@')[1] || 'organization.local',
        industry: 'Cybersecurity & Cloud',
        plan: 'enterprise_trial',
        created_by: userId,
        created_at: now,
      };
      db.organizations.push(organization);
    }

    const user: UserDoc = {
      id: userId,
      email: cleanEmail,
      full_name: full_name.trim(),
      password_hash: hashPassword(password),
      role: 'org_admin',
      organization_id: orgId,
      job_title: isNonEmptyString(job_title) ? job_title.trim() : 'Security Administrator',
      is_active: true,
      created_at: now,
    };
    db.users.push(user);
    saveDb(db);

    const token = createAccessToken({ sub: user.id, org_id: orgId, role: user.role });
    setSessionCookie(res, req, token);
    res.status(201).json({
      access_token: token,
      token_type: 'bearer',
      user: sanitizeUser(user),
      organization,
    });
  });

  router.post('/auth/login', (req, res: Response) => {
    const { email, password } = req.body || {};
    if (!isNonEmptyString(email) || !isNonEmptyString(password)) {
      res.status(400).json({ detail: 'Email and password are required.' });
      return;
    }

    const db = loadDb();
    const cleanEmail = email.trim().toLowerCase();
    const user = db.users.find((u) => u.email === cleanEmail);
    if (!user || !verifyPassword(password, user.password_hash)) {
      res.status(401).json({ detail: 'Invalid email or password.' });
      return;
    }
    if (!user.is_active) {
      res.status(403).json({ detail: 'Account is disabled.' });
      return;
    }

    const token = createAccessToken({
      sub: user.id,
      org_id: user.organization_id,
      role: user.role,
    });
    setSessionCookie(res, req, token);

    const organization = user.organization_id
      ? db.organizations.find((o) => o.id === user.organization_id) ?? null
      : null;

    res.json({
      access_token: token,
      token_type: 'bearer',
      user: sanitizeUser(user),
      organization,
    });
  });

  router.post('/auth/logout', (req, res: Response) => {
    clearSessionCookie(res, req);
    res.json({ message: 'Logged out successfully.' });
  });

  router.get('/auth/session', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const authUser = req.authUser!;
    const organization = authUser.organization_id
      ? db.organizations.find((o) => o.id === authUser.organization_id) ?? null
      : null;
    const token = createAccessToken({
      sub: authUser.id,
      org_id: authUser.organization_id,
      role: authUser.role,
    });
    res.json({
      access_token: token,
      token_type: 'bearer',
      user: authUser,
      organization,
    });
  });

  router.get('/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const authUser = req.authUser!;
    const organization = authUser.organization_id
      ? db.organizations.find((o) => o.id === authUser.organization_id) ?? null
      : null;
    res.json({ user: authUser, organization });
  });

  router.patch('/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const { full_name, job_title } = req.body || {};
    const db = loadDb();
    const user = db.users.find((u) => u.id === req.authUser!.id);
    if (!user) {
      res.status(404).json({ detail: 'User not found.' });
      return;
    }
    if (isNonEmptyString(full_name, 2)) user.full_name = full_name.trim();
    if (isNonEmptyString(job_title, 1)) user.job_title = job_title.trim();
    saveDb(db);
    res.json({ user: sanitizeUser(user) });
  });

  router.post('/auth/change-password', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const { current_password, new_password } = req.body || {};
    if (!isNonEmptyString(current_password) || !isNonEmptyString(new_password, 8)) {
      res.status(400).json({ detail: 'Current password and new password (min 8 chars) are required.' });
      return;
    }
    const db = loadDb();
    const user = db.users.find((u) => u.id === req.authUser!.id);
    if (!user || !verifyPassword(current_password, user.password_hash)) {
      res.status(400).json({ detail: 'Current password is incorrect.' });
      return;
    }
    user.password_hash = hashPassword(new_password);
    saveDb(db);
    res.json({ message: 'Password updated successfully.' });
  });

  // ---------------- ORGANIZATIONS & RBAC ----------------
  router.post('/organizations/setup', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const authUser = req.authUser!;
    if (authUser.organization_id) {
      res.status(409).json({ detail: 'User already belongs to an organization.' });
      return;
    }

    const { name, domain, industry } = req.body || {};
    if (!isNonEmptyString(name, 2) || !isNonEmptyString(domain, 3)) {
      res.status(400).json({ detail: 'Organization name and primary domain are required.' });
      return;
    }

    const db = loadDb();
    const now = new Date().toISOString();
    const orgId = uid('org');
    let slug = slugify(name);
    if (db.organizations.some((o) => o.slug === slug)) {
      slug = `${slug}-${crypto.randomBytes(2).toString('hex')}`;
    }

    const organization: OrganizationDoc = {
      id: orgId,
      name: name.trim(),
      slug,
      domain: domain.trim().toLowerCase(),
      industry: isNonEmptyString(industry) ? industry.trim() : 'Technology & SaaS',
      plan: 'enterprise_trial',
      created_by: authUser.id,
      created_at: now,
    };
    db.organizations.push(organization);

    const user = db.users.find((u) => u.id === authUser.id);
    if (user) {
      user.organization_id = orgId;
      user.role = 'org_admin';
    }
    saveDb(db);

    const token = createAccessToken({ sub: authUser.id, org_id: orgId, role: 'org_admin' });
    setSessionCookie(res, req, token);
    res.status(201).json({
      access_token: token,
      organization,
      user: user ? sanitizeUser(user) : authUser,
    });
  });

  router.get('/organizations/current', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const org = db.organizations.find((o) => o.id === req.authUser!.organization_id);
    if (!org) {
      res.status(404).json({ detail: 'Organization not found.' });
      return;
    }
    res.json({ organization: org });
  });

  router.get('/organizations/members', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const members = db.users
      .filter((u) => u.organization_id === req.authUser!.organization_id)
      .map(sanitizeUser);
    res.json({ members });
  });

  router.post('/organizations/members', requireRoles(['org_admin']), (req: AuthenticatedRequest, res: Response) => {
    const { full_name, email, password, role, job_title } = req.body || {};
    if (!isNonEmptyString(full_name, 2) || !isNonEmptyString(email, 5) || !isNonEmptyString(password, 8)) {
      res.status(400).json({ detail: 'Valid full name, email, and password (min 8 chars) are required.' });
      return;
    }
    const validRole = role === 'org_admin' || role === 'analyst' || role === 'viewer' ? role : 'analyst';

    const db = loadDb();
    const cleanEmail = email.trim().toLowerCase();
    if (db.users.some((u) => u.email === cleanEmail)) {
      res.status(409).json({ detail: 'A user with this email already exists.' });
      return;
    }

    const member: UserDoc = {
      id: uid('usr'),
      email: cleanEmail,
      full_name: full_name.trim(),
      password_hash: hashPassword(password),
      role: validRole,
      organization_id: req.authUser!.organization_id,
      job_title: isNonEmptyString(job_title) ? job_title.trim() : 'Security Engineer',
      is_active: true,
      created_at: new Date().toISOString(),
    };
    db.users.push(member);
    saveDb(db);
    res.status(201).json({ member: sanitizeUser(member) });
  });

  router.patch('/organizations/members/:memberId/role', requireRoles(['org_admin']), (req: AuthenticatedRequest, res: Response) => {
    const { memberId } = req.params;
    const { role } = req.body || {};
    if (role !== 'org_admin' && role !== 'analyst' && role !== 'viewer') {
      res.status(400).json({ detail: 'Invalid role specified.' });
      return;
    }
    if (memberId === req.authUser!.id && role !== 'org_admin') {
      res.status(400).json({ detail: 'Cannot demote your own admin role.' });
      return;
    }

    const db = loadDb();
    const member = db.users.find(
      (u) => u.id === memberId && u.organization_id === req.authUser!.organization_id
    );
    if (!member) {
      res.status(404).json({ detail: 'Organization member not found.' });
      return;
    }
    member.role = role;
    saveDb(db);
    res.json({ member: sanitizeUser(member) });
  });

  // Optional user-triggered lab environment seeder (populates realistic authorized evaluation targets into DB)
  router.post('/organizations/seed-lab', requireRoles(['org_admin', 'analyst']), (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const existingAssets = db.assets.filter((a) => a.organization_id === orgId);
    if (existingAssets.length > 0) {
      res.status(409).json({ detail: 'Organization already contains registered assets.' });
      return;
    }

    const now = new Date();
    const ts = (daysAgo: number) => new Date(now.getTime() - daysAgo * 86400000).toISOString();

    const labAssets: AssetDoc[] = [
      {
        id: uid('ast'),
        organization_id: orgId,
        name: 'Nmap Authorized Test Target',
        target: 'scanme.nmap.org',
        asset_type: 'domain',
        criticality: 'critical',
        exposure_level: 'internet_facing',
        owner_name: req.authUser!.full_name,
        environment: 'production',
        is_authorized: true,
        authorization_note: 'Public authorized Nmap security verification host',
        tags: ['perimeter', 'web', 'ssh'],
        last_scanned_at: ts(0),
        created_by: req.authUser!.id,
        created_at: ts(5),
        updated_at: ts(0),
      },
      {
        id: uid('ast'),
        organization_id: orgId,
        name: 'Edge Web Portal',
        target: 'example.com',
        asset_type: 'domain',
        criticality: 'high',
        exposure_level: 'internet_facing',
        owner_name: 'Platform Engineering',
        environment: 'production',
        is_authorized: true,
        authorization_note: 'Authorized RFC-2606 demonstration domain',
        tags: ['https', 'cdn'],
        last_scanned_at: ts(1),
        created_by: req.authUser!.id,
        created_at: ts(4),
        updated_at: ts(1),
      },
      {
        id: uid('ast'),
        organization_id: orgId,
        name: 'Staging Registry Node',
        target: 'example.org',
        asset_type: 'hostname',
        criticality: 'medium',
        exposure_level: 'dmz',
        owner_name: 'DevSecOps Team',
        environment: 'staging',
        is_authorized: true,
        authorization_note: 'Authorized staging baseline check',
        tags: ['staging', 'dmz'],
        last_scanned_at: ts(2),
        created_by: req.authUser!.id,
        created_at: ts(3),
        updated_at: ts(2),
      },
    ];

    db.assets.push(...labAssets);

    const seedScans: Array<{ asset: AssetDoc; daysAgo: number; ports: Array<{ port: number; service: string; version: string }> }> = [
      {
        asset: labAssets[0],
        daysAgo: 0,
        ports: [
          { port: 22, service: 'ssh', version: 'OpenSSH 6.6.1p1' },
          { port: 80, service: 'http', version: 'Apache httpd 2.4.7' },
          { port: 443, service: 'https', version: 'TLS 1.2' },
        ],
      },
      {
        asset: labAssets[1],
        daysAgo: 1,
        ports: [
          { port: 80, service: 'http', version: 'Edge HTTP' },
          { port: 443, service: 'https', version: 'TLS 1.3' },
        ],
      },
      {
        asset: labAssets[2],
        daysAgo: 2,
        ports: [
          { port: 443, service: 'https', version: 'nginx 1.22' },
          { port: 8080, service: 'http-proxy', version: 'Jetty 10' },
        ],
      },
    ];

    for (const item of seedScans) {
      const scanId = uid('scn');
      const openPorts = item.ports.map((p) => ({
        port: p.port,
        protocol: 'tcp',
        state: 'open',
        service: p.service,
        version: p.version,
      }));
      const rawFindings = mapPortsToFindings(openPorts);
      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      const scanTs = ts(item.daysAgo);

      for (const f of rawFindings) {
        const calc = calculateRiskScore({
          severity: f.severity,
          cvssScore: f.cvss_score,
          exploitabilityScore: f.exploitability_score,
          assetCriticality: item.asset.criticality,
          exposureLevel: item.asset.exposure_level,
        });
        const tierKey = calc.riskTier.toLowerCase() as keyof typeof counts;
        counts[tierKey] += 1;

        db.vulnerabilities.push({
          id: uid('vln'),
          organization_id: orgId,
          asset_id: item.asset.id,
          asset_name: item.asset.name,
          asset_target: item.asset.target,
          scan_id: scanId,
          cve_id: f.cve_id,
          title: f.title,
          description: f.description,
          port: f.port,
          protocol: f.protocol,
          service_name: f.service_name,
          detected_version: f.detected_version,
          severity: f.severity,
          cvss_score: calc.breakdown.effective_cvss,
          exploitability_score: calc.breakdown.effective_exploitability,
          asset_criticality: item.asset.criticality,
          exposure_level: item.asset.exposure_level,
          risk_score: calc.riskScore,
          risk_tier: calc.riskTier,
          prioritization_reason: calc.reason,
          score_breakdown: calc.breakdown,
          remediation: f.remediation,
          status: 'open',
          history: [
            {
              timestamp: scanTs,
              actor: req.authUser!.full_name,
              action: 'discovered',
              note: 'Baseline assessment finding stored in database.',
            },
          ],
          first_seen_at: scanTs,
          last_seen_at: scanTs,
          updated_at: scanTs,
        });
      }

      db.scans.push({
        id: scanId,
        organization_id: orgId,
        asset_id: item.asset.id,
        asset_name: item.asset.name,
        target: item.asset.target,
        scan_profile: 'service_version',
        status: 'completed',
        scanner_engine: 'tcp_inspector',
        initiated_by: req.authUser!.id,
        initiated_by_name: req.authUser!.full_name,
        started_at: scanTs,
        completed_at: scanTs,
        duration_ms: 840,
        open_ports: openPorts,
        findings_count: rawFindings.length,
        critical_count: counts.critical,
        high_count: counts.high,
        medium_count: counts.medium,
        low_count: counts.low,
        error_message: null,
        raw_summary: `Baseline assessment completed across ${openPorts.length} discovered open ports.`,
      });
    }

    saveDb(db);
    res.status(201).json({ message: 'Authorized lab assets and baseline scans populated.', assets_created: labAssets.length });
  });

  // ---------------- ASSETS CRUD ----------------
  router.get('/assets', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const search = String(req.query.search || '').trim().toLowerCase();
    const criticality = String(req.query.criticality || 'all').toLowerCase();
    const assetType = String(req.query.asset_type || 'all').toLowerCase();

    let assets = db.assets.filter((a) => a.organization_id === orgId);
    if (criticality !== 'all') assets = assets.filter((a) => a.criticality === criticality);
    if (assetType !== 'all') assets = assets.filter((a) => a.asset_type === assetType);
    if (search) {
      assets = assets.filter(
        (a) =>
          a.name.toLowerCase().includes(search) ||
          a.target.toLowerCase().includes(search) ||
          a.owner_name.toLowerCase().includes(search)
      );
    }

    const enriched = assets
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .map((asset) => {
        const openVulns = db.vulnerabilities.filter(
          (v) =>
            v.organization_id === orgId &&
            v.asset_id === asset.id &&
            (v.status === 'open' || v.status === 'in_progress')
        );
        const maxRisk = openVulns.reduce((max, v) => Math.max(max, v.risk_score), 0);
        return {
          ...asset,
          open_vulnerabilities: openVulns.length,
          highest_risk_score: Math.round(maxRisk * 10) / 10,
        };
      });

    res.json({ assets: enriched });
  });

  router.post('/assets', requireRoles(['org_admin', 'analyst']), (req: AuthenticatedRequest, res: Response) => {
    const {
      name,
      target,
      asset_type,
      criticality,
      exposure_level,
      owner_name,
      environment,
      is_authorized,
      authorization_note,
      tags,
    } = req.body || {};

    if (!isNonEmptyString(name, 2) || !isNonEmptyString(target, 2) || !isNonEmptyString(owner_name, 2)) {
      res.status(400).json({ detail: 'Asset name, target, and owner name are required.' });
      return;
    }

    let validatedTarget: string;
    try {
      validatedTarget = validateScanTarget(target);
    } catch (err) {
      res.status(400).json({ detail: (err as Error).message });
      return;
    }

    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    if (db.assets.some((a) => a.organization_id === orgId && a.target === validatedTarget)) {
      res.status(409).json({ detail: 'This target is already registered in your organization.' });
      return;
    }

    const now = new Date().toISOString();
    const asset: AssetDoc = {
      id: uid('ast'),
      organization_id: orgId,
      name: name.trim(),
      target: validatedTarget,
      asset_type: ['ip', 'domain', 'hostname'].includes(asset_type) ? asset_type : 'domain',
      criticality: ['critical', 'high', 'medium', 'low'].includes(criticality) ? criticality : 'medium',
      exposure_level: ['internet_facing', 'dmz', 'internal', 'isolated'].includes(exposure_level)
        ? exposure_level
        : 'internal',
      owner_name: owner_name.trim(),
      environment: ['production', 'staging', 'development'].includes(environment) ? environment : 'production',
      is_authorized: Boolean(is_authorized ?? true),
      authorization_note: isNonEmptyString(authorization_note)
        ? authorization_note.trim()
        : 'Authorized by organization security lead',
      tags: Array.isArray(tags) ? tags.map((t) => String(t).trim()).filter(Boolean).slice(0, 10) : [],
      last_scanned_at: null,
      created_by: req.authUser!.id,
      created_at: now,
      updated_at: now,
    };

    db.assets.push(asset);
    saveDb(db);
    res.status(201).json({ asset: { ...asset, open_vulnerabilities: 0, highest_risk_score: 0 } });
  });

  router.get('/assets/:assetId', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const asset = db.assets.find(
      (a) => a.id === req.params.assetId && a.organization_id === req.authUser!.organization_id
    );
    if (!asset) {
      res.status(404).json({ detail: 'Asset not found.' });
      return;
    }
    res.json({ asset });
  });

  router.patch('/assets/:assetId', requireRoles(['org_admin', 'analyst']), (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const asset = db.assets.find((a) => a.id === req.params.assetId && a.organization_id === orgId);
    if (!asset) {
      res.status(404).json({ detail: 'Asset not found.' });
      return;
    }

    const body = req.body || {};
    if (isNonEmptyString(body.target, 2)) {
      try {
        asset.target = validateScanTarget(body.target);
      } catch (err) {
        res.status(400).json({ detail: (err as Error).message });
        return;
      }
    }
    if (isNonEmptyString(body.name, 2)) asset.name = body.name.trim();
    if (['ip', 'domain', 'hostname'].includes(body.asset_type)) asset.asset_type = body.asset_type;
    if (['critical', 'high', 'medium', 'low'].includes(body.criticality)) asset.criticality = body.criticality;
    if (['internet_facing', 'dmz', 'internal', 'isolated'].includes(body.exposure_level)) {
      asset.exposure_level = body.exposure_level;
    }
    if (isNonEmptyString(body.owner_name, 2)) asset.owner_name = body.owner_name.trim();
    if (['production', 'staging', 'development'].includes(body.environment)) asset.environment = body.environment;
    if (typeof body.is_authorized === 'boolean') asset.is_authorized = body.is_authorized;
    if (typeof body.authorization_note === 'string') asset.authorization_note = body.authorization_note.trim();
    if (Array.isArray(body.tags)) asset.tags = body.tags.map((t: unknown) => String(t).trim()).filter(Boolean);

    asset.updated_at = new Date().toISOString();
    saveDb(db);
    res.json({ asset });
  });

  router.delete('/assets/:assetId', requireRoles(['org_admin', 'analyst']), (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const idx = db.assets.findIndex((a) => a.id === req.params.assetId && a.organization_id === orgId);
    if (idx === -1) {
      res.status(404).json({ detail: 'Asset not found.' });
      return;
    }
    const [deleted] = db.assets.splice(idx, 1);
    db.vulnerabilities = db.vulnerabilities.filter(
      (v) => !(v.asset_id === deleted.id && v.organization_id === orgId)
    );
    db.scans = db.scans.filter((s) => !(s.asset_id === deleted.id && s.organization_id === orgId));
    saveDb(db);
    res.json({ message: 'Asset and associated scan/vulnerability records deleted.' });
  });

  // ---------------- SCANNING ----------------
  router.get('/scans', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const scans = db.scans
      .filter((s) => s.organization_id === req.authUser!.organization_id)
      .sort((a, b) => b.started_at.localeCompare(a.started_at));
    res.json({ scans });
  });

  router.get('/scans/:scanId', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const scan = db.scans.find((s) => s.id === req.params.scanId && s.organization_id === orgId);
    if (!scan) {
      res.status(404).json({ detail: 'Scan record not found.' });
      return;
    }
    const findings = db.vulnerabilities
      .filter((v) => v.scan_id === scan.id && v.organization_id === orgId)
      .sort((a, b) => b.risk_score - a.risk_score);
    res.json({ scan, findings });
  });

  router.post('/scans/initiate', requireRoles(['org_admin', 'analyst']), async (req: AuthenticatedRequest, res: Response) => {
    const { asset_id, scan_profile, authorization_confirmed } = req.body || {};
    if (!authorization_confirmed) {
      res.status(400).json({ detail: 'Explicit authorization confirmation is required before initiating a scan.' });
      return;
    }

    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const asset = db.assets.find((a) => a.id === asset_id && a.organization_id === orgId);
    if (!asset) {
      res.status(404).json({ detail: 'Target asset not found in your organization.' });
      return;
    }
    if (!asset.is_authorized) {
      res.status(403).json({ detail: 'Scanning blocked: Asset is not marked as authorized for security testing.' });
      return;
    }

    const validProfile = ['quick_ports', 'service_version', 'tls_audit', 'full_authorized'].includes(scan_profile)
      ? (scan_profile as ScanDoc['scan_profile'])
      : 'service_version';

    const scanId = uid('scn');
    const startedAt = new Date().toISOString();
    const scanDoc: ScanDoc = {
      id: scanId,
      organization_id: orgId,
      asset_id: asset.id,
      asset_name: asset.name,
      target: asset.target,
      scan_profile: validProfile,
      status: 'running',
      scanner_engine: 'pending',
      initiated_by: req.authUser!.id,
      initiated_by_name: req.authUser!.full_name,
      started_at: startedAt,
      completed_at: null,
      duration_ms: 0,
      open_ports: [],
      findings_count: 0,
      critical_count: 0,
      high_count: 0,
      medium_count: 0,
      low_count: 0,
      error_message: null,
      raw_summary: 'Scan initiated.',
    };

    db.scans.push(scanDoc);
    saveDb(db);

    try {
      const result = await executeAuthorizedScan(asset.target, validProfile);
      const rawFindings = mapPortsToFindings(result.open_ports);
      const nowTs = new Date().toISOString();
      const counts = { critical: 0, high: 0, medium: 0, low: 0 };

      for (const item of rawFindings) {
        const calc = calculateRiskScore({
          severity: item.severity,
          cvssScore: item.cvss_score,
          exploitabilityScore: item.exploitability_score,
          assetCriticality: asset.criticality,
          exposureLevel: asset.exposure_level,
        });
        const key = calc.riskTier.toLowerCase() as keyof typeof counts;
        counts[key] += 1;

        const vulnDoc: VulnerabilityDoc = {
          id: uid('vln'),
          organization_id: orgId,
          asset_id: asset.id,
          asset_name: asset.name,
          asset_target: asset.target,
          scan_id: scanId,
          cve_id: item.cve_id,
          title: item.title,
          description: item.description,
          port: item.port,
          protocol: item.protocol,
          service_name: item.service_name,
          detected_version: item.detected_version,
          severity: item.severity,
          cvss_score: calc.breakdown.effective_cvss,
          exploitability_score: calc.breakdown.effective_exploitability,
          asset_criticality: asset.criticality,
          exposure_level: asset.exposure_level,
          risk_score: calc.riskScore,
          risk_tier: calc.riskTier,
          prioritization_reason: calc.reason,
          score_breakdown: calc.breakdown,
          remediation: item.remediation,
          status: 'open',
          history: [
            {
              timestamp: nowTs,
              actor: req.authUser!.full_name,
              action: 'discovered',
              note: `Discovered during ${validProfile} scan (${result.scanner_engine}).`,
            },
          ],
          first_seen_at: nowTs,
          last_seen_at: nowTs,
          updated_at: nowTs,
        };
        db.vulnerabilities.push(vulnDoc);
      }

      scanDoc.status = 'completed';
      scanDoc.scanner_engine = result.scanner_engine;
      scanDoc.completed_at = nowTs;
      scanDoc.duration_ms = result.duration_ms;
      scanDoc.open_ports = result.open_ports;
      scanDoc.findings_count = rawFindings.length;
      scanDoc.critical_count = counts.critical;
      scanDoc.high_count = counts.high;
      scanDoc.medium_count = counts.medium;
      scanDoc.low_count = counts.low;
      scanDoc.raw_summary = result.raw_summary;
      asset.last_scanned_at = nowTs;
      asset.updated_at = nowTs;
    } catch (err) {
      const msg = (err as Error).message || 'Scan execution failed.';
      scanDoc.status = msg.toLowerCase().includes('timeout') ? 'timeout' : 'failed';
      scanDoc.completed_at = new Date().toISOString();
      scanDoc.error_message = msg;
      scanDoc.raw_summary = `Scan error: ${msg}`;
    }

    saveDb(db);
    res.status(201).json({ scan: scanDoc });
  });

  // ---------------- VULNERABILITIES & RISK PRIORITIZATION ----------------
  router.get('/vulnerabilities', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const search = String(req.query.search || '').trim().toLowerCase();
    const riskTier = String(req.query.risk_tier || 'all');
    const severity = String(req.query.severity || 'all').toLowerCase();
    const statusFilter = String(req.query.status || 'all');
    const assetId = String(req.query.asset_id || 'all');
    const sortBy = String(req.query.sort_by || 'risk_score');

    let vulns = db.vulnerabilities.filter((v) => v.organization_id === orgId);
    if (riskTier !== 'all') vulns = vulns.filter((v) => v.risk_tier === riskTier);
    if (severity !== 'all') vulns = vulns.filter((v) => v.severity === severity);
    if (statusFilter !== 'all') vulns = vulns.filter((v) => v.status === statusFilter);
    if (assetId !== 'all') vulns = vulns.filter((v) => v.asset_id === assetId);
    if (search) {
      vulns = vulns.filter(
        (v) =>
          v.title.toLowerCase().includes(search) ||
          v.cve_id.toLowerCase().includes(search) ||
          v.asset_name.toLowerCase().includes(search) ||
          v.asset_target.toLowerCase().includes(search) ||
          v.service_name.toLowerCase().includes(search)
      );
    }

    vulns.sort((a, b) => {
      if (sortBy === 'cvss_score') return b.cvss_score - a.cvss_score;
      if (sortBy === 'first_seen_at') return b.first_seen_at.localeCompare(a.first_seen_at);
      return b.risk_score - a.risk_score;
    });

    res.json({ vulnerabilities: vulns });
  });

  router.get('/vulnerabilities/:vulnId', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const vuln = db.vulnerabilities.find(
      (v) => v.id === req.params.vulnId && v.organization_id === req.authUser!.organization_id
    );
    if (!vuln) {
      res.status(404).json({ detail: 'Vulnerability not found.' });
      return;
    }
    res.json({ vulnerability: vuln });
  });

  router.patch(
    '/vulnerabilities/:vulnId/status',
    requireRoles(['org_admin', 'analyst']),
    (req: AuthenticatedRequest, res: Response) => {
      const { status, note } = req.body || {};
      if (!['open', 'in_progress', 'resolved', 'accepted_risk'].includes(status)) {
        res.status(400).json({ detail: 'Invalid vulnerability status.' });
        return;
      }

      const db = loadDb();
      const vuln = db.vulnerabilities.find(
        (v) => v.id === req.params.vulnId && v.organization_id === req.authUser!.organization_id
      );
      if (!vuln) {
        res.status(404).json({ detail: 'Vulnerability not found.' });
        return;
      }

      const now = new Date().toISOString();
      const prevStatus = vuln.status;
      vuln.status = status;
      vuln.updated_at = now;
      vuln.history.push({
        timestamp: now,
        actor: req.authUser!.full_name,
        action: `status -> ${status}`,
        note: isNonEmptyString(note) ? note.trim() : `Status changed from ${prevStatus} to ${status}.`,
      });
      saveDb(db);
      res.json({ vulnerability: vuln });
    }
  );

  // ---------------- DASHBOARD ----------------
  router.get('/dashboard/summary', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;

    const orgAssets = db.assets.filter((a) => a.organization_id === orgId);
    const orgScans = db.scans
      .filter((s) => s.organization_id === orgId)
      .sort((a, b) => b.started_at.localeCompare(a.started_at));
    const orgVulns = db.vulnerabilities.filter((v) => v.organization_id === orgId);

    const activeVulns = orgVulns.filter((v) => v.status === 'open' || v.status === 'in_progress');
    const tierCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    const statusCounts = { open: 0, in_progress: 0, resolved: 0, accepted_risk: 0 };
    const trendMap: Record<string, { critical: number; high: number; medium: number; low: number }> = {};
    const assetRiskMap: Record<
      string,
      {
        asset_id: string;
        asset_name: string;
        asset_target: string;
        max_risk_score: number;
        avg_risk_score: number;
        open_findings: number;
        critical_findings: number;
        _sum: number;
      }
    > = {};

    for (const v of orgVulns) {
      if (v.status in statusCounts) {
        statusCounts[v.status] += 1;
      }
      if ((v.status === 'open' || v.status === 'in_progress') && v.risk_tier in tierCounts) {
        tierCounts[v.risk_tier] += 1;
      }

      const day = v.first_seen_at.slice(0, 10);
      if (day) {
        if (!trendMap[day]) trendMap[day] = { critical: 0, high: 0, medium: 0, low: 0 };
        const tKey = v.risk_tier.toLowerCase() as 'critical' | 'high' | 'medium' | 'low';
        trendMap[day][tKey] += 1;
      }

      if (v.status === 'open' || v.status === 'in_progress') {
        if (!assetRiskMap[v.asset_id]) {
          assetRiskMap[v.asset_id] = {
            asset_id: v.asset_id,
            asset_name: v.asset_name,
            asset_target: v.asset_target,
            max_risk_score: 0,
            avg_risk_score: 0,
            open_findings: 0,
            critical_findings: 0,
            _sum: 0,
          };
        }
        const entry = assetRiskMap[v.asset_id];
        entry.max_risk_score = Math.max(entry.max_risk_score, v.risk_score);
        entry._sum += v.risk_score;
        entry.open_findings += 1;
        if (v.risk_tier === 'Critical') entry.critical_findings += 1;
      }
    }

    const highestRiskAssets = Object.values(assetRiskMap)
      .map(({ _sum, ...rest }) => ({
        ...rest,
        avg_risk_score: Math.round((_sum / Math.max(1, rest.open_findings)) * 10) / 10,
      }))
      .sort((a, b) => b.max_risk_score - a.max_risk_score || b.open_findings - a.open_findings)
      .slice(0, 5);

    const trends = Object.entries(trendMap)
      .sort(([d1], [d2]) => d1.localeCompare(d2))
      .slice(-10)
      .map(([date, counts]) => ({ date, ...counts }));

    res.json({
      metrics: {
        total_assets: orgAssets.length,
        total_scans: orgScans.length,
        total_vulnerabilities: activeVulns.length,
        all_time_vulnerabilities: orgVulns.length,
        critical_vulnerabilities: tierCounts.Critical,
        high_vulnerabilities: tierCounts.High,
        medium_vulnerabilities: tierCounts.Medium,
        low_vulnerabilities: tierCounts.Low,
      },
      risk_distribution: tierCounts,
      status_breakdown: statusCounts,
      highest_risk_assets: highestRiskAssets,
      recent_scans: orgScans.slice(0, 6),
      vulnerability_trends: trends,
    });
  });

  // ---------------- REPORTS ----------------
  function queryReportRows(
    orgId: string,
    reportType: ReportDoc['report_type'],
    severityFilter: string[],
    assetId: string | null
  ) {
    const db = loadDb();
    if (reportType === 'scan_history') {
      let scans = db.scans.filter((s) => s.organization_id === orgId);
      if (assetId) scans = scans.filter((s) => s.asset_id === assetId);
      return scans.sort((a, b) => b.started_at.localeCompare(a.started_at));
    }
    let vulns = db.vulnerabilities.filter((v) => v.organization_id === orgId);
    if (severityFilter.length > 0) {
      const allowed = new Set(severityFilter.map((s) => s.toLowerCase()));
      vulns = vulns.filter((v) => allowed.has(v.severity));
    }
    if (assetId) vulns = vulns.filter((v) => v.asset_id === assetId);
    if (reportType === 'asset_wise') {
      return vulns.sort((a, b) => a.asset_name.localeCompare(b.asset_name) || b.risk_score - a.risk_score);
    }
    return vulns.sort((a, b) => b.risk_score - a.risk_score);
  }

  router.get('/reports', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const reports = db.reports
      .filter((r) => r.organization_id === req.authUser!.organization_id)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
    res.json({ reports });
  });

  router.post('/reports/generate', requireOrgUser, (req: AuthenticatedRequest, res: Response) => {
    const { title, report_type, format, severity_filter, asset_id } = req.body || {};
    if (!isNonEmptyString(title, 3)) {
      res.status(400).json({ detail: 'Report title (min 3 chars) is required.' });
      return;
    }

    const validType: ReportDoc['report_type'] = [
      'vulnerability_summary',
      'asset_wise',
      'risk_prioritized',
      'scan_history',
    ].includes(report_type)
      ? report_type
      : 'risk_prioritized';
    const validFormat: ReportDoc['format'] = format === 'csv' ? 'csv' : 'pdf';
    const sevFilter = Array.isArray(severity_filter) ? severity_filter.map(String) : [];
    const targetAssetId = isNonEmptyString(asset_id) ? asset_id : null;

    const orgId = req.authUser!.organization_id!;
    const rows = queryReportRows(orgId, validType, sevFilter, targetAssetId);

    const report: ReportDoc = {
      id: uid('rep'),
      organization_id: orgId,
      title: title.trim(),
      report_type: validType,
      format: validFormat,
      generated_by: req.authUser!.id,
      generated_by_name: req.authUser!.full_name,
      filters_applied: {
        severity_filter: sevFilter,
        asset_id: targetAssetId,
      },
      summary_metrics: {
        record_count: rows.length,
      },
      created_at: new Date().toISOString(),
    };

    const db = loadDb();
    db.reports.push(report);
    saveDb(db);
    res.status(201).json({ report });
  });

  router.get('/reports/:reportId/download', requireOrgUser, async (req: AuthenticatedRequest, res: Response) => {
    const db = loadDb();
    const orgId = req.authUser!.organization_id!;
    const report = db.reports.find((r) => r.id === req.params.reportId && r.organization_id === orgId);
    if (!report) {
      res.status(404).json({ detail: 'Report not found.' });
      return;
    }

    const org = db.organizations.find((o) => o.id === orgId);
    const orgName = org?.name || 'Organization';
    const rows = queryReportRows(
      orgId,
      report.report_type,
      report.filters_applied.severity_filter,
      report.filters_applied.asset_id
    );

    if (report.format === 'csv') {
      const csvBuf = generateCsvReport(report.report_type, rows);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${report.id}.csv"`);
      res.send(csvBuf);
      return;
    }

    const pdfBuf = await generatePdfReport(orgName, report, rows);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${report.id}.pdf"`);
    res.send(pdfBuf);
  });

  return router;
}
