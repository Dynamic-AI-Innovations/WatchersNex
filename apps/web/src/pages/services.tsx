import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { formatDateTime, LatencyChart, MaintenanceChip, percent, SeverityBadge, StatusChip, timeAgo, usePolling } from '../components/status';
import { Field, Notice, ProblemNotice, useSubmit } from '../components/ui';
import { api, ApiError, Monitor, MonitorType } from '../lib/api';
import { useOrg } from './shell';

const TYPE_LABEL: Record<MonitorType, string> = { http: 'Website', api: 'API endpoint', ssl: 'SSL certificate', dns: 'DNS record', heartbeat: 'Heartbeat (scheduled job)' };

/* Heartbeats: the customer's job pings us; period and grace are in seconds. */
const PERIODS = [60, 300, 900, 1800, 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400];
const GRACES = [0, 60, 300, 900, 1800, 3600, 6 * 3600];
export function describeSeconds(seconds: number): string {
  if (seconds === 0) return 'none';
  if (seconds % 604800 === 0) return seconds === 604800 ? '1 week' : `${seconds / 604800} weeks`;
  if (seconds % 86400 === 0) return seconds === 86400 ? '1 day' : `${seconds / 86400} days`;
  if (seconds % 3600 === 0) return seconds === 3600 ? '1 hour' : `${seconds / 3600} hours`;
  if (seconds % 60 === 0) return seconds === 60 ? '1 minute' : `${seconds / 60} minutes`;
  return `${seconds} seconds`;
}
function heartbeatSummary(m: Pick<Monitor, 'config'>): string {
  const c = m.config as { periodSeconds?: number; graceSeconds?: number };
  return `expects a ping every ${describeSeconds(Number(c.periodSeconds ?? 3600))}, ${describeSeconds(Number(c.graceSeconds ?? 300))} grace`;
}
function SecondsSelect({ id, label, value, options, onChange, error, hint }: { id: string; label: string; value: number; options: number[]; onChange: (v: number) => void; error?: string; hint?: string }) {
  const all = options.includes(value) ? options : [...options, value].sort((a, b) => a - b);
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {all.map((v) => <option key={v} value={v}>{v === 0 ? 'No grace' : describeSeconds(v)}</option>)}
      </select>
      {hint && <span className="hint">{hint}</span>}
      {error && <span className="error">{error}</span>}
    </div>
  );
}
const INTERVALS = [
  { value: 60, label: 'Every minute' },
  { value: 300, label: 'Every 5 minutes' },
  { value: 600, label: 'Every 10 minutes' },
];

export function ServicesPage() {
  const { org, canManage } = useOrg();
  const { data, error } = usePolling(() => api.monitors(org.id), [org.id], 30_000);

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Services</h1>
          <p>Websites, APIs, certificates, DNS records and scheduled jobs monitored for {org.name}.</p>
        </div>
        {canManage && <Link className="button button--primary" to={`/o/${org.id}/services/new`}>Add service</Link>}
      </div>
      {error && <ProblemNotice error={error} />}
      {!data && !error && <p aria-live="polite">Loading…</p>}
      {data && data.items.length === 0 && (
        <section className="panel empty">
          <h2>No services yet</h2>
          <p>Add a website or API and WatchersNex starts checking it within a minute.</p>
          {canManage && <Link className="button button--primary" to={`/o/${org.id}/services/new`}>Add service</Link>}
        </section>
      )}
      {data && data.items.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Service</th>
                <th scope="col">Status</th>
                <th scope="col">Last check</th>
                <th scope="col" className="num">Response</th>
                <th scope="col" className="num">Checks passed (24 h)</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((m) => (
                <tr key={m.id}>
                  <td data-label="Service">
                    <Link to={`/o/${org.id}/services/${m.id}`}>{m.name}</Link>
                    <div className="muted small">{TYPE_LABEL[m.type]} · {m.type === 'heartbeat' ? heartbeatSummary(m) : m.target}</div>
                  </td>
                  <td data-label="Status"><StatusChip status={m.status} />{m.inMaintenance && <> <MaintenanceChip /></>}</td>
                  <td data-label="Last check">{timeAgo(m.lastCheckedAt)}</td>
                  <td data-label="Response" className="num tnum">{m.type !== 'heartbeat' && m.lastLatencyMs !== null && m.lastOutcome === 'up' ? `${m.lastLatencyMs} ms` : '—'}</td>
                  <td data-label="Checks passed (24 h)" className="num tnum">{percent(m.checksPassed24h)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export function NewServicePage() {
  const { org, canManage } = useOrg();
  const navigate = useNavigate();
  const [type, setType] = useState<MonitorType>('http');
  const [name, setName] = useState('');
  const [target, setTarget] = useState('');
  const [intervalSeconds, setIntervalSeconds] = useState(300);
  const [criticality, setCriticality] = useState<'critical' | 'standard' | 'low'>('standard');
  const [keyword, setKeyword] = useState('');
  const [attested, setAttested] = useState(false);
  const [request, setRequest] = useState<ApiRequestState>(apiStateFrom(undefined));
  const [secrets, setSecrets] = useState<HeaderRow[]>([]);
  const [periodSeconds, setPeriodSeconds] = useState(3600);
  const [graceSeconds, setGraceSeconds] = useState(300);

  const urlTarget = type === 'http' || type === 'api';
  const heartbeat = type === 'heartbeat';
  const { submit, pending, error } = useSubmit(
    () =>
      heartbeat
        ? api.createMonitor(org.id, { type, name, criticality, config: { periodSeconds, graceSeconds } })
        : api.createMonitor(org.id, {
        type,
        name,
        target,
        intervalSeconds,
        criticality,
        authorisationAttested: attested,
        config: type === 'api'
          ? { ...apiConfigFrom(request, false), ...(keyword ? { keyword } : {}) }
          : urlTarget && keyword ? { keyword } : undefined,
        ...(type === 'api' ? { secretHeaders: secrets.filter((s) => s.name.trim()).map((s) => ({ name: s.name.trim(), value: s.value })) } : {}),
        }),
    (monitor) => navigate(`/o/${org.id}/services/${monitor.id}`),
  );

  if (!canManage) return <Notice kind="info" title="Not available">Only owners and admins can add services.</Notice>;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Add a service</h1>
          <p>Checks start within a minute of saving.</p>
        </div>
      </div>
      <form className="panel form form--wide" onSubmit={submit} noValidate>
        {error && error.code !== 'validation' && error.code !== 'target-rejected' && error.code !== 'domain-not-verified' && <ProblemNotice error={error} />}
        <fieldset className="choice">
          <legend>What do you want to monitor?</legend>
          {(Object.keys(TYPE_LABEL) as MonitorType[]).map((t) => (
            <label key={t} className={`choice__item ${type === t ? 'is-selected' : ''}`}>
              <input type="radio" name="type" value={t} checked={type === t} onChange={() => setType(t)} />
              {TYPE_LABEL[t]}
            </label>
          ))}
        </fieldset>
        <Field label="Name" required value={name} onChange={(e) => setName(e.target.value)} placeholder={heartbeat ? 'e.g. Nightly backup' : 'e.g. Customer website'} error={error?.fieldError('name')} />
        {heartbeat && (
          <>
            <p className="hint">
              Your job calls a private URL each time it runs. If a call doesn’t arrive on time, or the job reports a failure, WatchersNex opens an incident.
              You get the URL after saving.
            </p>
            <SecondsSelect id="period" label="How often the job runs" value={periodSeconds} options={PERIODS} onChange={setPeriodSeconds} error={error?.fieldError('config.periodSeconds')} />
            <SecondsSelect id="grace" label="Grace period" value={graceSeconds} options={GRACES} onChange={setGraceSeconds}
              hint="Extra time allowed before a late run counts as missed, e.g. for a job whose run time varies." error={error?.fieldError('config.graceSeconds')} />
          </>
        )}
        {!heartbeat && <Field
          label={urlTarget ? 'URL' : 'Host name'}
          required
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder={urlTarget ? 'https://www.example.com' : 'www.example.com'}
          hint={urlTarget ? 'Public addresses only. We check the status code and response time.' : 'No https://, just the host name.'}
          error={error?.fieldError('target')}
        />}
        {urlTarget && (
          <Field label="Text the page must contain (optional)" value={keyword} onChange={(e) => setKeyword(e.target.value)} hint="Catches pages that return 200 but show an error." error={error?.fieldError('config.keyword')} />
        )}
        {type === 'api' && (
          <>
            <ApiRequestFields state={request} onChange={setRequest} error={error} />
            <HeaderRows legend="Secret headers" rows={secrets} onChange={setSecrets} secret error={firstError(error, 'secretHeaders')}
              hint="For API keys and tokens. Stored encrypted, never shown again, and never written to logs or the audit trail." />
          </>
        )}
        {!heartbeat && (
          <div className="field">
            <label htmlFor="interval">Check frequency</label>
            <select id="interval" value={intervalSeconds} onChange={(e) => setIntervalSeconds(Number(e.target.value))}>
              {INTERVALS.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}
            </select>
            {error?.fieldError('intervalSeconds') && <span className="error">{error.fieldError('intervalSeconds')}</span>}
          </div>
        )}
        <div className="field">
          <label htmlFor="criticality">Importance</label>
          <select id="criticality" value={criticality} onChange={(e) => setCriticality(e.target.value as typeof criticality)}>
            <option value="critical">Critical (incidents start as SEV1)</option>
            <option value="standard">Standard (SEV2)</option>
            <option value="low">Low (SEV3)</option>
          </select>
        </div>
        {!heartbeat && (
          <>
            <label className="check">
              <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} />
              <span>I am authorised to monitor this address on behalf of {org.name}.</span>
            </label>
            {error?.fieldError('authorisationAttested') && <span className="error">{error.fieldError('authorisationAttested')}</span>}
          </>
        )}
        <div className="actions">
          <button className="button button--primary" disabled={pending}>{pending ? 'Saving…' : 'Start monitoring'}</button>
          <Link className="button button--secondary" to={`/o/${org.id}/services`}>Cancel</Link>
        </div>
      </form>
    </>
  );
}

export function ServiceDetailPage() {
  const { org, canManage } = useOrg();
  const { monitorId = '' } = useParams();
  const navigate = useNavigate();
  const { data, error, reload } = usePolling(() => api.monitor(org.id, monitorId), [org.id, monitorId], 30_000);
  const [actionError, setActionError] = useState<ApiError | undefined>();
  const [busy, setBusy] = useState(false);

  const act = async (fn: () => Promise<unknown>, after?: () => void) => {
    setBusy(true);
    setActionError(undefined);
    try {
      await fn();
      after ? after() : await reload();
    } catch (e) {
      setActionError(e instanceof ApiError ? e : undefined);
    } finally {
      setBusy(false);
    }
  };

  if (error) return <ProblemNotice error={error} />;
  if (!data) return <p aria-live="polite">Loading…</p>;
  const s = data.stats24h;

  return (
    <>
      <p className="crumb"><Link to={`/o/${org.id}/services`}>Services</Link> /</p>
      <div className="page-header">
        <div>
          <h1>{data.name}</h1>
          <p>{TYPE_LABEL[data.type]} · {data.type === 'heartbeat' ? heartbeatSummary(data) : <>{data.target} · {INTERVALS.find((i) => i.value === data.intervalSeconds)?.label.toLowerCase()}</>}</p>
        </div>
        {canManage && (
          <div className="actions">
            <Link className="button button--secondary" to={`/o/${org.id}/services/${data.id}/edit`}>Edit</Link>
            {data.enabled ? (
              <button className="button button--secondary" disabled={busy} onClick={() => act(() => api.pauseMonitor(org.id, data.id))}>Pause</button>
            ) : (
              <button className="button button--secondary" disabled={busy} onClick={() => act(() => api.resumeMonitor(org.id, data.id))}>Resume</button>
            )}
            <button
              className="button button--danger"
              disabled={busy}
              onClick={() => {
                if (window.confirm(`Delete "${data.name}"? Checks stop immediately. Past incidents stay in your reports.`)) {
                  void act(() => api.deleteMonitor(org.id, data.id), () => navigate(`/o/${org.id}/services`));
                }
              }}
            >
              Delete
            </button>
          </div>
        )}
      </div>
      {actionError && <ProblemNotice error={actionError} />}

      <section className="panel status-panel">
        <StatusChip status={data.status} />
        <div>
          {data.inMaintenance && <p className="small"><MaintenanceChip /> A maintenance window is active: checks still run, but failures don't open incidents or send alerts.</p>}
          <strong>{data.lastMessage ?? 'Waiting for the first check to run.'}</strong>
          <div className="muted small">Last checked {timeAgo(data.lastCheckedAt)}{data.openIncidentId && <> · <Link to={`/o/${org.id}/incidents/${data.openIncidentId}`}>View open incident</Link></>}</div>
        </div>
      </section>

      {data.type === 'heartbeat' ? (
        <>
          <div className="kpis">
            <div className="kpi"><small>Last ping</small><strong className="tnum">{data.heartbeat?.lastPingAt ? timeAgo(data.heartbeat.lastPingAt) : 'None yet'}</strong></div>
            <div className="kpi"><small>Last reported failure</small><strong className="tnum">{data.heartbeat?.lastFailAt ? timeAgo(data.heartbeat.lastFailAt) : 'None'}</strong></div>
            <div className="kpi"><small>Pings received</small><strong className="tnum">{data.heartbeat?.pingCount ?? 0}</strong></div>
            <div className="kpi"><small>Checks passed (24 h)</small><strong className="tnum">{percent(s.checksPassed)}</strong></div>
          </div>
          {canManage && <PingUrlPanel monitorId={data.id} onRotated={reload} />}
        </>
      ) : (
        <>
          <div className="kpis">
            <div className="kpi"><small>Checks passed (24 h)</small><strong className="tnum">{percent(s.checksPassed)}</strong></div>
            <div className="kpi"><small>Median response</small><strong className="tnum">{s.latencyP50Ms !== null ? `${s.latencyP50Ms} ms` : '—'}</strong></div>
            <div className="kpi"><small>95th percentile</small><strong className="tnum">{s.latencyP95Ms !== null ? `${s.latencyP95Ms} ms` : '—'}</strong></div>
            <div className="kpi"><small>Checks run (24 h)</small><strong className="tnum">{s.checks}</strong></div>
          </div>

          <section className="panel section">
            <h2>Response time, last 24 hours</h2>
            <LatencyChart series={data.series} />
            <p className="muted small">Line: response time of successful checks. Red marks: failed checks.</p>
          </section>
        </>
      )}

      <section className="panel section">
        <h2>Recent checks</h2>
        {data.recentChecks.length === 0 ? (
          <p className="muted">No checks yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th scope="col">Time</th><th scope="col">Result</th><th scope="col" className="num">Response</th><th scope="col">Detail</th></tr></thead>
              <tbody>
                {data.recentChecks.slice(0, 20).map((c) => (
                  <tr key={c.checked_at}>
                    <td data-label="Time">{formatDateTime(c.checked_at)}</td>
                    <td data-label="Result"><StatusChip status={c.outcome === 'up' ? 'up' : 'down'} /></td>
                    <td data-label="Response" className="num tnum">{data.type !== 'heartbeat' && c.latency_ms !== null ? `${c.latency_ms} ms` : '—'}</td>
                    <td data-label="Detail" className="small">{c.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel section">
        <h2>Incidents</h2>
        {data.incidents.length === 0 ? (
          <p className="muted">No incidents for this service.</p>
        ) : (
          <ul className="list">
            {data.incidents.map((i) => (
              <li key={i.id}>
                <Link to={`/o/${org.id}/incidents/${i.id}`}>INC-{i.number}: {i.title}</Link>
                <span className="list__meta"><SeverityBadge severity={i.severity} /> {i.status} · {formatDateTime(i.started_at)}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

/** Admins only: the ping URL is a credential (anyone holding it can report the job's health). */
function PingUrlPanel({ monitorId, onRotated }: { monitorId: string; onRotated: () => Promise<void> | void }) {
  const { org } = useOrg();
  const { data, error, reload } = usePolling(() => api.heartbeat(org.id, monitorId), [org.id, monitorId], 600_000);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [rotateError, setRotateError] = useState<ApiError | undefined>();
  if (error) return <ProblemNotice error={error} />;
  if (!data) return null;
  const url = `${window.location.origin}/api${data.pingPath}`;
  return (
    <section className="panel section">
      <h2>Ping URL</h2>
      <p className="small">Call this at the end of each successful run. Add <code>/fail</code> to report a failed run straight away. GET and POST both work. Keep it private: anyone with it can report on this job.</p>
      <div className="copy">
        <code className="copy__text">{url}</code>
        <button type="button" className="button button--secondary button--small" onClick={async () => {
          try { await navigator.clipboard.writeText(url); setCopied(true); } catch { /* clipboard blocked: text is selectable */ }
        }}>{copied ? 'Copied' : 'Copy'}</button>
      </div>
      <p className="small muted">Examples</p>
      <pre className="code-block">{`# cron (Linux)\n0 2 * * * /usr/local/bin/backup.sh && curl -fsS -m 10 --retry 3 -o /dev/null ${url} || curl -fsS -m 10 --retry 3 -o /dev/null ${url}/fail\n\n# PowerShell\nInvoke-RestMethod -Method Post -Uri "${url}"`}</pre>
      {rotateError && <ProblemNotice error={rotateError} />}
      <button type="button" className="button button--secondary button--small" disabled={busy} onClick={async () => {
        if (!window.confirm('Create a new ping URL? The current one stops working immediately, so update your job too.')) return;
        setBusy(true);
        setRotateError(undefined);
        try { await api.rotateHeartbeat(org.id, monitorId); setCopied(false); await reload(); await onRotated(); } catch (e) { setRotateError(e instanceof ApiError ? e : undefined); } finally { setBusy(false); }
      }}>Replace ping URL</button>
    </section>
  );
}

export function EditServicePage() {
  const { org, canManage } = useOrg();
  const { monitorId = '' } = useParams();
  const navigate = useNavigate();
  const { data, error } = usePolling(() => api.monitor(org.id, monitorId), [org.id, monitorId], 600_000);
  if (error) return <ProblemNotice error={error} />;
  if (!data) return <p aria-live="polite">Loading…</p>;
  if (!canManage) return <Notice kind="info" title="Not available">Only owners and admins can edit services.</Notice>;
  return <EditServiceForm key={data.id} monitor={data} onDone={() => navigate(`/o/${org.id}/services/${data.id}`)} />;
}

function EditServiceForm({ monitor, onDone }: { monitor: Awaited<ReturnType<typeof api.monitor>>; onDone: () => void }) {
  const { org } = useOrg();
  const config = monitor.config as Record<string, unknown>;
  const urlTarget = monitor.type === 'http' || monitor.type === 'api';
  const [name, setName] = useState(monitor.name);
  const [intervalSeconds, setIntervalSeconds] = useState(monitor.intervalSeconds);
  const [criticality, setCriticality] = useState(monitor.criticality);
  const [keyword, setKeyword] = useState(typeof config.keyword === 'string' ? config.keyword : '');
  const [timeoutSeconds, setTimeoutSeconds] = useState(String(Number(config.timeoutMs ?? 10000) / 1000));
  const [warnDays, setWarnDays] = useState(String(config.warnDays ?? 14));
  const [expectedValue, setExpectedValue] = useState(typeof config.expectedValue === 'string' ? config.expectedValue : '');
  const [request, setRequest] = useState<ApiRequestState>(apiStateFrom(config));
  const [secretMode, setSecretMode] = useState<'keep' | 'replace'>('keep');
  const [secrets, setSecrets] = useState<HeaderRow[]>([]);
  const [periodSeconds, setPeriodSeconds] = useState(Number(config.periodSeconds ?? 3600));
  const [graceSeconds, setGraceSeconds] = useState(Number(config.graceSeconds ?? 300));
  const heartbeat = monitor.type === 'heartbeat';

  const nextConfig = (): Record<string, unknown> => {
    if (heartbeat) return { periodSeconds, graceSeconds };
    if (urlTarget) {
      const base = { keyword: keyword.trim() ? keyword.trim() : null, timeoutMs: Math.round(Number(timeoutSeconds) * 1000) };
      return monitor.type === 'api' ? { ...base, ...apiConfigFrom(request, true) } : base;
    }
    if (monitor.type === 'ssl') return { warnDays: Number(warnDays) };
    return { expectedValue: expectedValue.trim() ? expectedValue.trim() : null };
  };
  const { submit, pending, error } = useSubmit(
    () => api.updateMonitor(org.id, monitor.id, {
      name, criticality, config: nextConfig(), ...(heartbeat ? {} : { intervalSeconds }),
      ...(monitor.type === 'api' && secretMode === 'replace'
        ? { secretHeaders: secrets.filter((s) => s.name.trim()).map((s) => ({ name: s.name.trim(), value: s.value })) }
        : {}),
    }),
    onDone,
  );

  return (
    <>
      <p className="crumb"><Link to={`/o/${org.id}/services`}>Services</Link> / <Link to={`/o/${org.id}/services/${monitor.id}`}>{monitor.name}</Link> /</p>
      <div className="page-header">
        <div>
          <h1>Edit service</h1>
          <p>{TYPE_LABEL[monitor.type]} · {heartbeat ? heartbeatSummary(monitor) : monitor.target}</p>
        </div>
      </div>
      <form className="panel form form--wide" onSubmit={submit} noValidate>
        {error && error.code !== 'validation' && error.code !== 'domain-not-verified' && <ProblemNotice error={error} />}
        <Notice kind="info">{heartbeat
          ? "The check type can't change: that would make it a different service and mix its history. The ping URL stays the same when you save."
          : "The address and check type can't change: that would make it a different service and mix its history. Add a new service instead."}</Notice>
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} error={error?.fieldError('name')} />
        {urlTarget && (
          <>
            <Field label="Text the page must contain (optional)" value={keyword} onChange={(e) => setKeyword(e.target.value)} error={error?.fieldError('config.keyword')} />
            <Field label="Timeout (seconds)" type="number" min={1} max={30} value={timeoutSeconds} onChange={(e) => setTimeoutSeconds(e.target.value)} hint="Between 1 and 30 seconds." error={error?.fieldError('config.timeoutMs')} />
          </>
        )}
        {monitor.type === 'api' && (
          <>
            <ApiRequestFields state={request} onChange={setRequest} error={error} />
            <fieldset className="header-rows">
              <legend>Secret headers</legend>
              {secretMode === 'keep' ? (
                <>
                  <p className="hint">
                    {monitor.secretHeaderNames.length
                      ? <>Stored encrypted: {monitor.secretHeaderNames.map((n, i) => <span key={n}>{i > 0 && ', '}<code>{n}</code></span>)}. Values are never shown.</>
                      : 'None set.'}
                  </p>
                  <div className="actions">
                    <button type="button" className="button button--secondary button--small" onClick={() => { setSecretMode('replace'); setSecrets(monitor.secretHeaderNames.map((name) => ({ name, value: '' }))); }}>
                      {monitor.secretHeaderNames.length ? 'Replace secret headers' : 'Add secret headers'}
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <HeaderRows legend="New secret headers" rows={secrets} onChange={setSecrets} secret error={firstError(error, 'secretHeaders')}
                    hint="Saving replaces every stored secret header with this list. Re-enter each value; leave the list empty to remove them all." />
                  <button type="button" className="button button--secondary button--small" onClick={() => { setSecretMode('keep'); setSecrets([]); }}>Keep the current secret headers</button>
                </>
              )}
            </fieldset>
          </>
        )}
        {monitor.type === 'ssl' && (
          <Field label="Warn this many days before expiry" type="number" min={1} max={90} value={warnDays} onChange={(e) => setWarnDays(e.target.value)} error={error?.fieldError('config.warnDays')} />
        )}
        {monitor.type === 'dns' && (
          <Field label="Expected value (optional)" value={expectedValue} onChange={(e) => setExpectedValue(e.target.value)} hint="e.g. the IP address the record must resolve to." error={error?.fieldError('config.expectedValue')} />
        )}
        {heartbeat ? (
          <>
            <SecondsSelect id="edit-period" label="How often the job runs" value={periodSeconds} options={PERIODS} onChange={setPeriodSeconds} error={error?.fieldError('config.periodSeconds')} />
            <SecondsSelect id="edit-grace" label="Grace period" value={graceSeconds} options={GRACES} onChange={setGraceSeconds} error={error?.fieldError('config.graceSeconds')} />
          </>
        ) : (
          <div className="field">
            <label htmlFor="edit-interval">Check frequency</label>
            <select id="edit-interval" value={intervalSeconds} onChange={(e) => setIntervalSeconds(Number(e.target.value))}>
              {INTERVALS.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}
            </select>
          </div>
        )}
        <div className="field">
          <label htmlFor="edit-criticality">Importance</label>
          <select id="edit-criticality" value={criticality} onChange={(e) => setCriticality(e.target.value as typeof criticality)}>
            <option value="critical">Critical (incidents start as SEV1)</option>
            <option value="standard">Standard (SEV2)</option>
            <option value="low">Low (SEV3)</option>
          </select>
        </div>
        <div className="actions">
          <button className="button button--primary" disabled={pending}>{pending ? 'Saving…' : 'Save changes'}</button>
          <Link className="button button--secondary" to={`/o/${org.id}/services/${monitor.id}`}>Cancel</Link>
        </div>
      </form>
    </>
  );
}

/* ---- API request settings (method, headers, body, secret headers) ---- */

type HeaderRow = { name: string; value: string };
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

export interface ApiRequestState {
  method: string;
  headers: HeaderRow[];
  body: string;
  bodyContentType: string;
}

export function apiStateFrom(config: Record<string, unknown> | undefined): ApiRequestState {
  const headers = (config?.headers ?? {}) as Record<string, string>;
  return {
    method: typeof config?.method === 'string' ? config.method : 'GET',
    headers: Object.entries(headers).map(([name, value]) => ({ name, value })),
    body: typeof config?.body === 'string' ? config.body : '',
    bodyContentType: typeof config?.bodyContentType === 'string' ? config.bodyContentType : 'application/json',
  };
}

/** Config keys for an API monitor; `forUpdate` sends null to clear a removed body. */
export function apiConfigFrom(s: ApiRequestState, forUpdate: boolean): Record<string, unknown> {
  const headers = Object.fromEntries(s.headers.filter((h) => h.name.trim()).map((h) => [h.name.trim(), h.value]));
  const hasBody = BODY_METHODS.has(s.method) && s.body.length > 0;
  return {
    method: s.method,
    headers,
    ...(hasBody ? { body: s.body, bodyContentType: s.bodyContentType.trim() || 'application/json' } : forUpdate ? { body: null } : {}),
  };
}

function HeaderRows({ legend, rows, onChange, secret, error, hint }: { legend: string; rows: HeaderRow[]; onChange: (rows: HeaderRow[]) => void; secret?: boolean; error?: string; hint?: string }) {
  const max = secret ? 10 : 20;
  return (
    <fieldset className="header-rows">
      <legend>{legend}</legend>
      {hint && <p className="hint">{hint}</p>}
      {rows.map((row, i) => (
        <div className="header-rows__row" key={i}>
          <input aria-label={`${legend} ${i + 1} name`} placeholder="Header name" value={row.name} autoComplete="off" spellCheck={false}
            onChange={(e) => onChange(rows.map((r, j) => (j === i ? { ...r, name: e.target.value } : r)))} />
          <input aria-label={`${legend} ${i + 1} value`} placeholder={secret ? 'Secret value' : 'Value'} value={row.value} autoComplete="off" spellCheck={false}
            type={secret ? 'password' : 'text'}
            onChange={(e) => onChange(rows.map((r, j) => (j === i ? { ...r, value: e.target.value } : r)))} />
          <button type="button" className="button button--secondary button--small" aria-label={`Remove ${legend.toLowerCase()} ${i + 1}`} onClick={() => onChange(rows.filter((_, j) => j !== i))}>Remove</button>
        </div>
      ))}
      {rows.length < max && (
        <button type="button" className="button button--secondary button--small" onClick={() => onChange([...rows, { name: '', value: '' }])}>
          {secret ? 'Add secret header' : 'Add header'}
        </button>
      )}
      {error && <span className="error">{error}</span>}
    </fieldset>
  );
}

function firstError(error: ApiError | undefined, prefix: string): string | undefined {
  return error?.fieldErrors.find((f) => f.field === prefix || f.field.startsWith(`${prefix}.`))?.message;
}

export function ApiRequestFields({ state, onChange, error }: { state: ApiRequestState; onChange: (s: ApiRequestState) => void; error?: ApiError }) {
  const set = (patch: Partial<ApiRequestState>) => onChange({ ...state, ...patch });
  return (
    <>
      <div className="field">
        <label htmlFor="api-method">Request method</label>
        <select id="api-method" value={state.method} onChange={(e) => set({ method: e.target.value })}>
          {METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
        </select>
        <span className="hint">
          {BODY_METHODS.has(state.method) || state.method === 'DELETE'
            ? `${state.method} changes data, so it can only be sent to a domain verified under Settings → Domains. Redirects are not followed.`
            : 'Read-only methods work with any public address.'}
        </span>
        {(error?.fieldError('config.method') || (error?.code === 'domain-not-verified' ? error.detail : undefined)) && (
          <span className="error">{error?.code === 'domain-not-verified' ? error.detail : error?.fieldError('config.method')}</span>
        )}
      </div>
      <HeaderRows legend="Headers" rows={state.headers} onChange={(headers) => set({ headers })} error={firstError(error, 'config.headers')}
        hint="Sent as plain text and visible to everyone in your organisation. Put tokens and keys under secret headers." />
      {BODY_METHODS.has(state.method) && (
        <>
          <div className="field">
            <label htmlFor="api-body">Request body (optional)</label>
            <textarea id="api-body" rows={5} value={state.body} spellCheck={false} className="mono" onChange={(e) => set({ body: e.target.value })} />
            <span className="hint">Up to 16 KB. Sent exactly as written.</span>
            {error?.fieldError('config.body') && <span className="error">{error.fieldError('config.body')}</span>}
          </div>
          <Field label="Body content type" value={state.bodyContentType} onChange={(e) => set({ bodyContentType: e.target.value })} error={error?.fieldError('config.bodyContentType')} />
        </>
      )}
    </>
  );
}

export { HeaderRows };
