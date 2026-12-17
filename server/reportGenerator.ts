import PDFDocument from 'pdfkit';
import type { ReportDoc, ScanDoc, VulnerabilityDoc } from './db.ts';

function csvEscape(value: unknown): string {
  const str = String(value ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function generateCsvReport(reportType: ReportDoc['report_type'], rows: Array<VulnerabilityDoc | ScanDoc>): Buffer {
  const lines: string[] = [];

  if (reportType === 'scan_history') {
    lines.push('Scan ID,Asset,Target,Profile,Engine,Status,Findings,Started At,Duration (ms)');
    for (const r of rows as ScanDoc[]) {
      lines.push(
        [
          r.id,
          r.asset_name,
          r.target,
          r.scan_profile,
          r.scanner_engine,
          r.status,
          r.findings_count,
          r.started_at,
          r.duration_ms,
        ]
          .map(csvEscape)
          .join(',')
      );
    }
  } else {
    lines.push('Risk Score,Risk Tier,Severity,CVE / ID,Title,Asset,Target,Port,CVSS,Status,Prioritization Reason');
    for (const r of rows as VulnerabilityDoc[]) {
      lines.push(
        [
          r.risk_score,
          r.risk_tier,
          r.severity,
          r.cve_id,
          r.title,
          r.asset_name,
          r.asset_target,
          r.port,
          r.cvss_score,
          r.status,
          r.prioritization_reason,
        ]
          .map(csvEscape)
          .join(',')
      );
    }
  }

  return Buffer.from(lines.join('\n'), 'utf-8');
}

export function generatePdfReport(
  orgName: string,
  report: ReportDoc,
  rows: Array<VulnerabilityDoc | ScanDoc>
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 42, size: 'LETTER' });
    const chunks: Buffer[] = [];

    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header
    doc.rect(0, 0, doc.page.width, 76).fill('#0F172A');
    doc.fillColor('#FFFFFF').fontSize(18).font('Helvetica-Bold').text('VulnTrack SaaS Security Report', 42, 22);
    doc
      .fillColor('#94A3B8')
      .fontSize(9.5)
      .font('Helvetica')
      .text(
        `Organization: ${orgName}  |  Type: ${report.report_type.replace(/_/g, ' ')}  |  Generated: ${new Date(report.created_at).toUTCString()}`,
        42,
        48
      );

    doc.moveDown(2.5);
    doc.fillColor('#0F172A').fontSize(14).font('Helvetica-Bold').text(report.title, 42, 96);
    doc
      .fillColor('#475569')
      .fontSize(10)
      .font('Helvetica')
      .text(`Total Records Included: ${rows.length}   |   Prepared by: ${report.generated_by_name}`, 42, 116);

    doc.moveTo(42, 136).lineTo(doc.page.width - 42, 136).strokeColor('#CBD5E1').stroke();

    let y = 150;
    if (report.report_type === 'scan_history') {
      const scans = rows as ScanDoc[];
      for (const s of scans.slice(0, 40)) {
        if (y > doc.page.height - 80) {
          doc.addPage();
          y = 48;
        }
        doc.fillColor('#0F172A').fontSize(10).font('Helvetica-Bold').text(`${s.asset_name} (${s.target})`, 42, y);
        doc
          .fillColor('#475569')
          .fontSize(9)
          .font('Helvetica')
          .text(
            `Status: ${s.status.toUpperCase()}  |  Profile: ${s.scan_profile}  |  Engine: ${s.scanner_engine}  |  Findings: ${s.findings_count}  |  Started: ${s.started_at.slice(0, 19)}`,
            42,
            y + 14
          );
        y += 38;
      }
    } else {
      const vulns = rows as VulnerabilityDoc[];
      for (const v of vulns.slice(0, 40)) {
        if (y > doc.page.height - 100) {
          doc.addPage();
          y = 48;
        }
        doc
          .fillColor('#0F172A')
          .fontSize(10)
          .font('Helvetica-Bold')
          .text(`[${v.risk_tier} ${v.risk_score}/100] ${v.cve_id} — ${v.title}`, 42, y, { width: 525 });
        doc
          .fillColor('#334155')
          .fontSize(8.5)
          .font('Helvetica')
          .text(
            `Asset: ${v.asset_name} (${v.asset_target}:${v.port})  |  CVSS: ${v.cvss_score}  |  Status: ${v.status}`,
            42,
            y + 15
          );
        doc.fillColor('#475569').fontSize(8.5).text(v.prioritization_reason, 42, y + 28, { width: 525 });
        y += 54;
      }
    }

    doc.end();
  });
}
