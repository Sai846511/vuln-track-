import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

export function SeverityIndicator({ level }: { level: string }) {
  const normalized = (level || 'medium').toLowerCase();
  const styles: Record<string, { box: string; icon: typeof ShieldAlert; label: string }> = {
    critical: {
      box: 'text-red-700 bg-red-50 border-red-200',
      icon: ShieldAlert,
      label: 'Critical',
    },
    high: {
      box: 'text-orange-700 bg-orange-50 border-orange-200',
      icon: AlertTriangle,
      label: 'High',
    },
    medium: {
      box: 'text-amber-700 bg-amber-50 border-amber-200',
      icon: Info,
      label: 'Medium',
    },
    low: {
      box: 'text-cyan-700 bg-cyan-50 border-cyan-200',
      icon: CheckCircle2,
      label: 'Low',
    },
  };
  const cfg = styles[normalized] || styles.medium;
  const Icon = cfg.icon;

  return (
    <span className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${cfg.box}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{cfg.label}</span>
    </span>
  );
}

export function StatusLabel({ status }: { status: string }) {
  const map: Record<string, { cls: string; text: string }> = {
    open: { cls: 'text-red-700 bg-red-50 border-red-200', text: 'Open' },
    in_progress: { cls: 'text-purple-700 bg-purple-50 border-purple-200', text: 'In Progress' },
    resolved: { cls: 'text-emerald-700 bg-emerald-50 border-emerald-200', text: 'Resolved' },
    accepted_risk: { cls: 'text-slate-700 bg-slate-100 border-slate-200', text: 'Accepted Risk' },
    completed: { cls: 'text-emerald-700 bg-emerald-50 border-emerald-200', text: 'Completed' },
    running: { cls: 'text-cyan-700 bg-cyan-50 border-cyan-200', text: 'Running' },
    queued: { cls: 'text-slate-700 bg-slate-100 border-slate-200', text: 'Queued' },
    failed: { cls: 'text-red-700 bg-red-50 border-red-200', text: 'Failed' },
    timeout: { cls: 'text-amber-700 bg-amber-50 border-amber-200', text: 'Timed Out' },
  };
  const cfg = map[status] || { cls: 'text-slate-700 bg-slate-100 border-slate-200', text: status };
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${cfg.cls}`}>
      {cfg.text}
    </span>
  );
}
