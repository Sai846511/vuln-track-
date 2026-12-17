const CRITICALITY_WEIGHTS: Record<string, number> = {
  critical: 18.0,
  high: 13.0,
  medium: 8.0,
  low: 3.0,
};

const EXPOSURE_WEIGHTS: Record<string, number> = {
  internet_facing: 12.0,
  dmz: 9.0,
  internal: 5.0,
  isolated: 1.0,
};

const SEVERITY_DEFAULT_CVSS: Record<string, number> = {
  critical: 9.4,
  high: 7.8,
  medium: 5.3,
  low: 2.6,
};

export function classifyRiskTier(score: number): 'Critical' | 'High' | 'Medium' | 'Low' {
  if (score >= 80) return 'Critical';
  if (score >= 60) return 'High';
  if (score >= 35) return 'Medium';
  return 'Low';
}

export function calculateRiskScore(params: {
  severity: string;
  cvssScore?: number | null;
  exploitabilityScore?: number | null;
  assetCriticality: string;
  exposureLevel: string;
}) {
  const sev = (params.severity || 'medium').toLowerCase();
  const rawCvss =
    params.cvssScore !== undefined && params.cvssScore !== null
      ? Number(params.cvssScore)
      : SEVERITY_DEFAULT_CVSS[sev] ?? 5.0;
  const effectiveCvss = Math.max(0, Math.min(10, rawCvss));

  const rawExploit =
    params.exploitabilityScore !== undefined && params.exploitabilityScore !== null
      ? Number(params.exploitabilityScore)
      : effectiveCvss * 0.85;
  const effectiveExploit = Math.max(0, Math.min(10, rawExploit));

  const cvssPoints = Math.round(((effectiveCvss / 10) * 45) * 100) / 100;
  const exploitPoints = Math.round(((effectiveExploit / 10) * 25) * 100) / 100;
  const criticalityPoints = CRITICALITY_WEIGHTS[(params.assetCriticality || 'medium').toLowerCase()] ?? 8.0;
  const exposurePoints = EXPOSURE_WEIGHTS[(params.exposureLevel || 'internal').toLowerCase()] ?? 5.0;

  const totalScore = Math.round(Math.min(100, cvssPoints + exploitPoints + criticalityPoints + exposurePoints) * 10) / 10;
  const riskTier = classifyRiskTier(totalScore);

  const critLabel = (params.assetCriticality || 'medium').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  const expLabel = (params.exposureLevel || 'internal').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

  const reason = `Score ${totalScore}/100 (${riskTier}): CVSS ${effectiveCvss.toFixed(1)} contributes ${cvssPoints.toFixed(1)} pts, exploitability (${effectiveExploit.toFixed(1)}/10) adds ${exploitPoints.toFixed(1)} pts, ${critLabel} asset criticality adds ${criticalityPoints.toFixed(1)} pts, and ${expLabel} exposure adds ${exposurePoints.toFixed(1)} pts.`;

  return {
    riskScore: totalScore,
    riskTier,
    reason,
    breakdown: {
      cvss_points: cvssPoints,
      exploitability_points: exploitPoints,
      criticality_points: criticalityPoints,
      exposure_points: exposurePoints,
      effective_cvss: Math.round(effectiveCvss * 10) / 10,
      effective_exploitability: Math.round(effectiveExploit * 10) / 10,
    },
  };
}
