import { useState } from 'react';
import { Link } from 'react-router';
import { formatDuration, percent, StatusChip, usePolling } from '../components/status';
import { Notice, ProblemNotice, useSubmit, Field } from '../components/ui';
import { api, ApiError, Monitor, Slo, SloInput } from '../lib/api';
import { useOrg } from './shell';

/* ---------------- SLOs & reliability ---------------- */

const SLO_STATUS: Record<Slo['status'], { label: string; tone: string }> = {
  healthy: { label: 'Healthy', tone: 'good' },
  'at-risk': { label: 'At risk', tone: 'warn' },
  exhausted: { label: 'Budget used up', tone: 'critical' },
  'no-data': { label: 'No data yet', tone: 'unknown' },
};

const duration = (s: number | null) => (s === null ? '—' : formatDuration(s));

export function SlosPage() {
  const { org, canManage } = useOrg();
  const [days, setDays] = useState(30);
  const slos = usePolling(() => api.slos(org.id), [org.id], 60_000);
  const metrics = usePolling(() => api.reliability(org.id, days), [org.id, days], 120_000);
  const monitors = usePolling(() => api.monitors(org.id), [org.id], 120_000);
  const [editing, setEditing] = useState<Slo | 'new' | undefined>();
  const [actionError, setActionError] = useState<ApiError | undefined>();
  const m = metrics.data;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>SLOs &amp; Reliability</h1>
          <p>Availability targets with error budgets, and how quickly your team detects, acknowledges and resolves incidents.</p>
        </div>
      </div>

      <section className="panel section">
        <div className="section-head">
          <h2>Incident response</h2>
          <div className="field field--inline">
            <label htmlFor="rel-days">Period</label>
            <select id="rel-days" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
            </select>
          </div>
        </div>
        {metrics.error && <ProblemNotice error={metrics.error} />}
        {m && (
          <>
            <div className="kpis" role="list">
              <div className="kpi" role="listitem"><small>Incidents</small><strong className="tnum">{m.incidents}</strong></div>
              <div className="kpi" role="listitem"><small>Mean time to detect</small><strong className="tnum">{duration(m.mttdSeconds)}</strong></div>
              <div className="kpi" role="listitem"><small>Mean time to acknowledge</small><strong className="tnum">{duration(m.mttaSeconds)}</strong></div>
              <div className="kpi" role="listitem"><small>Mean time to resolve</small><strong className="tnum">{duration(m.mttrSeconds)}</strong></div>
            </div>
            <p className="muted small">
              By severity: SEV1 {m.bySeverity.sev1} · SEV2 {m.bySeverity.sev2} · SEV3 {m.bySeverity.sev3} · SEV4 {m.bySeverity.sev4}.
              {m.open > 0 && <> {m.open} still open.</>}
              {m.acknowledgedShare !== null && <> {percent(m.acknowledgedShare)} were acknowledged before resolving.</>}
            </p>
            {m.incidents > 0 && (
              <div className="table-wrap">
                <table className="table">
                  <caption className="sr-only">Incidents per week</caption>
                  <thead><tr><th>Week starting</th><th className="num">Incidents</th><th className="num">Mean time to resolve</th></tr></thead>
                  <tbody>
                    {m.weeks.map((w) => (
                      <tr key={w.start}>
                        <td data-label="Week starting">{new Date(w.start).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</td>
                        <td data-label="Incidents" className="num tnum">{w.incidents}</td>
                        <td data-label="Mean time to resolve" className="num tnum">{duration(w.mttrSeconds)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="muted small">{m.method}</p>
          </>
        )}
      </section>

      {editing && monitors.data ? (
        <SloForm
          monitors={monitors.data.items}
          initial={editing === 'new' ? undefined : editing}
          onDone={() => { setEditing(undefined); void slos.reload(); }}
          onCancel={() => setEditing(undefined)}
        />
      ) : (
        <section className="panel section">
          <div className="section-head">
            <h2>Service level objectives</h2>
            {canManage && <button className="button button--primary" onClick={() => setEditing('new')} disabled={!monitors.data?.items.length}>New SLO</button>}
          </div>
          {slos.error && <ProblemNotice error={slos.error} />}
          {actionError && <ProblemNotice error={actionError} />}
          {slos.data && slos.data.items.length === 0 && (
            <p className="muted">
              No SLOs yet. {monitors.data?.items.length === 0 ? <>Add a <Link to={`/o/${org.id}/services/new`}>service</Link> first.</> : 'An SLO sets an availability target for a service, such as 99.9% over 30 days.'}
            </p>
          )}
          {slos.data && slos.data.items.length > 0 && (
            <ul className="slo-list">
              {slos.data.items.map((s) => {
                const left = Math.max(0, Math.min(1, s.errorBudgetRemaining));
                const st = SLO_STATUS[s.status];
                return (
                  <li key={s.id} className="slo">
                    <div className="section-head">
                      <div>
                        <strong>{s.name}</strong> <span className={`chip chip--${st.tone}`}>{st.label}</span>
                        <div className="muted small">{s.monitorName} · target {s.target}% over {s.windowDays} days</div>
                      </div>
                      {canManage && (
                        <span className="actions">
                          <button className="button button--secondary button--small" onClick={() => setEditing(s)}>Edit</button>
                          <button className="button button--danger button--small" onClick={async () => {
                            if (!window.confirm(`Delete the SLO "${s.name}"?`)) return;
                            setActionError(undefined);
                            try { await api.deleteSlo(org.id, s.id); await slos.reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
                          }}>Delete</button>
                        </span>
                      )}
                    </div>
                    <div className="meter">
                      <div className="meter__head small">
                        <span>Error budget left</span>
                        <span className="tnum">
                          {s.errorBudgetRemaining <= 0 ? `Over by ${formatDuration(-s.errorBudgetRemainingSeconds)}` : `${(left * 100).toFixed(0)}% · ${formatDuration(s.errorBudgetRemainingSeconds)} of ${formatDuration(s.errorBudgetSeconds)}`}
                        </span>
                      </div>
                      <div className="meter__bar" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(left * 100)} aria-label={`${s.name}: error budget left`}>
                        <span className={s.status === 'exhausted' ? 'is-critical' : s.status === 'at-risk' ? 'is-high' : ''} style={{ width: `${left * 100}%` }} />
                      </div>
                    </div>
                    <dl className="facts-list slo__facts">
                      <div><dt>Availability</dt><dd className="tnum">{s.availability === null ? '—' : `${(s.availability * 100).toFixed(3)}%`}</dd></div>
                      <div><dt>Downtime in window</dt><dd className="tnum">{formatDuration(s.downtimeSeconds)}</dd></div>
                      <div><dt>Burn rate, last hour</dt><dd className="tnum">{s.burnRate1h}×</dd></div>
                      <div><dt>Burn rate, last 6 hours</dt><dd className="tnum">{s.burnRate6h}×</dd></div>
                    </dl>
                  </li>
                );
              })}
            </ul>
          )}
          {slos.data && slos.data.items.length > 0 && <p className="muted small">{slos.data.method} WatchersNex checks every SLO each minute and alerts once when one starts burning fast or runs out of budget: choose "SLO alerts" on an alert rule (email) or an alert channel to receive them.</p>}
        </section>
      )}
    </>
  );
}

function SloForm({ monitors, initial, onDone, onCancel }: { monitors: Monitor[]; initial?: Slo; onDone: () => void; onCancel: () => void }) {
  const { org } = useOrg();
  const [monitorId, setMonitorId] = useState(initial?.monitorId ?? monitors[0]?.id ?? '');
  const [name, setName] = useState(initial?.name ?? '');
  const [target, setTarget] = useState(String(initial?.target ?? '99.9'));
  const [windowDays, setWindowDays] = useState<SloInput['windowDays']>(initial?.windowDays ?? 30);
  const { submit, pending, error } = useSubmit(() => {
    const input: SloInput = { monitorId, name: name.trim() || `${monitors.find((m) => m.id === monitorId)?.name ?? 'Service'} availability`, target: Number(target), windowDays };
    return initial ? api.updateSlo(org.id, initial.id, input) : api.createSlo(org.id, input);
  }, onDone);
  const allowed = Number(target) < 100 && Number(target) >= 90 ? formatDuration(((100 - Number(target)) / 100) * windowDays * 86_400) : undefined;

  return (
    <form className="panel form form--wide" onSubmit={submit} noValidate>
      <h2>{initial ? `Edit "${initial.name}"` : 'New SLO'}</h2>
      {error && error.code !== 'validation' && <ProblemNotice error={error} />}
      <div className="field">
        <label htmlFor="slo-service">Service</label>
        <select id="slo-service" value={monitorId} onChange={(e) => setMonitorId(e.target.value)}>
          {monitors.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
        </select>
        {error?.fieldError('monitorId') && <span className="error">{error.fieldError('monitorId')}</span>}
      </div>
      <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Checkout availability" error={error?.fieldError('name')} />
      <div className="two-col">
        <Field label="Target (%)" type="number" inputMode="decimal" min={90} max={99.999} step={0.001} value={target} onChange={(e) => setTarget(e.target.value)} error={error?.fieldError('target')} />
        <div className="field">
          <label htmlFor="slo-window">Rolling window</label>
          <select id="slo-window" value={windowDays} onChange={(e) => setWindowDays(Number(e.target.value) as SloInput['windowDays'])}>
            <option value={7}>7 days</option>
            <option value={28}>28 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
          </select>
        </div>
      </div>
      {allowed && <p className="muted small">This target allows {allowed} of downtime every {windowDays} days.</p>}
      <div className="actions">
        <button className="button button--primary" disabled={pending || !monitorId}>{pending ? 'Saving…' : 'Save SLO'}</button>
        <button type="button" className="button button--secondary" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/* ---------------- Dependencies ---------------- */

export function DependenciesPage() {
  const { org, canManage } = useOrg();
  const graph = usePolling(() => api.dependencies(org.id), [org.id], 30_000);
  const [service, setService] = useState('');
  const [dependsOn, setDependsOn] = useState('');
  const [actionError, setActionError] = useState<ApiError | undefined>();
  const add = useSubmit(() => api.addDependency(org.id, service, dependsOn), () => { setDependsOn(''); void graph.reload(); });
  const nodes = graph.data?.nodes ?? [];
  const name = (id: string) => nodes.find((n) => n.id === id)?.name ?? 'Unknown service';
  const failing = nodes.filter((n) => n.affects.length > 0);

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Dependencies</h1>
          <p>Record which services rely on which, so a failure shows everything it is likely to affect.</p>
        </div>
      </div>

      {graph.error && <ProblemNotice error={graph.error} />}
      {failing.map((n) => (
        <Notice key={n.id} kind="error" title={`${n.name} is down`}>
          Services that depend on it, directly or indirectly, may be affected: {n.affects.map(name).join(', ')}.
        </Notice>
      ))}

      {canManage && nodes.length >= 2 && (
        <section className="panel section">
          <h2>Add a dependency</h2>
          {add.error && add.error.code !== 'validation' && add.error.code !== 'dependency-cycle' && <ProblemNotice error={add.error} />}
          <form className="form dep-form" onSubmit={add.submit} noValidate>
            <div className="field">
              <label htmlFor="dep-service">Service</label>
              <select id="dep-service" value={service} onChange={(e) => setService(e.target.value)}>
                <option value="">Choose…</option>
                {nodes.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
              </select>
            </div>
            <span className="dep-form__word">depends on</span>
            <div className="field">
              <label htmlFor="dep-on">Dependency</label>
              <select id="dep-on" value={dependsOn} onChange={(e) => setDependsOn(e.target.value)}>
                <option value="">Choose…</option>
                {nodes.filter((n) => n.id !== service).map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
              </select>
            </div>
            <button className="button button--primary" disabled={add.pending || !service || !dependsOn}>{add.pending ? 'Adding…' : 'Add'}</button>
          </form>
          {(add.error?.fieldError('dependsOnId') || add.error?.fieldError('monitorId')) && (
            <span className="error">{add.error.code === 'dependency-cycle' ? add.error.message : add.error.fieldError('dependsOnId') ?? add.error.fieldError('monitorId')}</span>
          )}
          <p className="muted small">Third-party providers (payments, email, cloud APIs) can be added as services too, for example by monitoring their status endpoint.</p>
        </section>
      )}

      {actionError && <ProblemNotice error={actionError} />}
      {graph.data && (
        <section className="panel section">
          <h2>Services</h2>
          {nodes.length === 0 ? (
            <p className="muted">No services yet. <Link to={`/o/${org.id}/services/new`}>Add a service</Link> to start mapping dependencies.</p>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Service</th><th>Status</th><th>Depends on</th><th>Affected by</th></tr></thead>
                <tbody>
                  {nodes.map((n) => (
                    <tr key={n.id}>
                      <td data-label="Service"><Link to={`/o/${org.id}/services/${n.id}`}>{n.name}</Link></td>
                      <td data-label="Status"><StatusChip status={n.status} /></td>
                      <td data-label="Depends on">
                        {n.dependsOn.length === 0 ? <span className="muted">Nothing recorded</span> : (
                          <span className="tags">
                            {n.dependsOn.map((d) => (
                              <span key={d} className="tag">
                                {name(d)}
                                {canManage && (
                                  <button type="button" className="tag__remove" aria-label={`Remove: ${n.name} depends on ${name(d)}`} onClick={async () => {
                                    setActionError(undefined);
                                    try { await api.removeDependency(org.id, n.id, d); await graph.reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
                                  }}>×</button>
                                )}
                              </span>
                            ))}
                          </span>
                        )}
                      </td>
                      <td data-label="Affected by">
                        {n.impactedBy.length === 0 ? <span className="muted">—</span> : <span className="chip chip--critical">{n.impactedBy.map(name).join(', ')} down</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </>
  );
}
