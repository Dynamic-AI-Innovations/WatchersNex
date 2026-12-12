import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { formatDateTime, formatDuration, timeAgo, usePolling } from '../components/status';
import { Field, Notice, ProblemNotice, useSubmit } from '../components/ui';
import { api, ApiError, Domain, MaintenanceWindow, Monitor, PublicStatus, PublicStatusView, StatusPage, StatusPageInput } from '../lib/api';
import { useSession } from '../lib/session';
import { useOrg } from './shell';

/* ---------------- Domains ---------------- */

export function DomainsSettings() {
  const { org, canManage } = useOrg();
  const { data, error, reload } = usePolling(() => api.domains(org.id), [org.id], 60_000);
  const [domain, setDomain] = useState('');
  const [results, setResults] = useState<Record<string, { ok: boolean; message: string }>>({});
  const [actionError, setActionError] = useState<ApiError | undefined>();
  const add = useSubmit(() => api.addDomain(org.id, domain), () => { setDomain(''); void reload(); });

  const verify = async (d: Domain) => {
    setResults((r) => ({ ...r, [d.id]: { ok: true, message: 'Checking DNS…' } }));
    try {
      await api.verifyDomain(org.id, d.id);
      setResults((r) => ({ ...r, [d.id]: { ok: true, message: 'Verified.' } }));
    } catch (e) {
      setResults((r) => ({ ...r, [d.id]: { ok: false, message: e instanceof ApiError ? e.message : 'Verification failed.' } }));
    }
    await reload();
  };

  return (
    <>
      <section className="panel form form--wide">
        <h2>Verified domains</h2>
        <p className="muted">
          Proving you control a domain lets API checks send <strong>POST, PUT, PATCH and DELETE</strong> requests to it and its subdomains.
          Read-only checks (GET and HEAD) never need this.
        </p>
        {canManage && (
          <>
            {add.error && add.error.code !== 'validation' && <ProblemNotice error={add.error} />}
            <form className="form add-row" onSubmit={add.submit} noValidate>
              <Field label="Domain" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" autoComplete="off" spellCheck={false} error={add.error?.fieldError('domain')} />
              <button className="button button--primary" disabled={add.pending || !domain.trim()}>{add.pending ? 'Adding…' : 'Add domain'}</button>
            </form>
          </>
        )}
      </section>

      {error && <ProblemNotice error={error} />}
      {actionError && <ProblemNotice error={actionError} />}
      {data && data.items.length === 0 && <section className="panel section"><p className="muted">No domains yet.</p></section>}
      {data && data.items.map((d) => (
        <section key={d.id} className="panel section">
          <div className="section-head">
            <h2 className="mono">{d.domain}</h2>
            {d.verified
              ? <span className="chip chip--good">Verified</span>
              : <span className="chip chip--warn">Awaiting DNS record</span>}
          </div>
          {d.verified ? (
            <p className="muted small">Verified {d.verifiedAt ? formatDateTime(d.verifiedAt) : ''}. You can remove the TXT record now, or keep it as a record of ownership.</p>
          ) : (
            <>
              <p className="small">Add this TXT record at your DNS provider, then press <strong>Check now</strong>.</p>
              <dl className="facts-list dns-record">
                <div><dt>Type</dt><dd className="mono">{d.record.type}</dd></div>
                <div><dt>Name / host</dt><dd><CopyText text={d.record.name} /></dd></div>
                <div><dt>Value</dt><dd><CopyText text={d.record.value} /></dd></div>
              </dl>
              <p className="muted small">Some providers add your domain to the name automatically; if so, enter just <code>{d.record.name.slice(0, -(d.domain.length + 1))}</code>. Last checked: {timeAgo(d.lastCheckedAt)}.</p>
            </>
          )}
          {results[d.id] && <Notice kind={results[d.id]!.ok ? 'success' : 'error'}>{results[d.id]!.message}</Notice>}
          {canManage && (
            <div className="actions">
              {!d.verified && <button className="button button--primary button--small" onClick={() => void verify(d)}>Check now</button>}
              <button className="button button--danger button--small" onClick={async () => {
                if (!window.confirm(`Remove ${d.domain}? Checks that send POST, PUT, PATCH or DELETE to it will be refused when they are next saved.`)) return;
                setActionError(undefined);
                try { await api.removeDomain(org.id, d.id); await reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
              }}>Remove</button>
            </div>
          )}
        </section>
      ))}
    </>
  );
}

function CopyText({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="copy">
      <code className="copy__text">{text}</code>
      <button type="button" className="button button--secondary button--small" onClick={async () => {
        try { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 2000); } catch { /* clipboard blocked: text is selectable */ }
      }}>{copied ? 'Copied' : 'Copy'}</button>
    </span>
  );
}

/* ---------------- Maintenance windows ---------------- */

const STATE_CHIP: Record<MaintenanceWindow['state'], { label: string; tone: string }> = {
  active: { label: 'In progress', tone: 'info' },
  upcoming: { label: 'Scheduled', tone: 'unknown' },
  ended: { label: 'Ended', tone: 'good' },
  cancelled: { label: 'Cancelled', tone: 'unknown' },
};

/** A value for <input type="datetime-local"> in the browser's time zone. */
function localInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function ServicePicker({ monitors, selected, onChange, allLabel }: { monitors: Monitor[]; selected: string[]; onChange: (ids: string[]) => void; allLabel?: string }) {
  const toggle = (id: string) => onChange(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  if (monitors.length === 0) return <p className="muted small">No services yet.</p>;
  return (
    <fieldset className="choice choice--list">
      <legend>Services</legend>
      {allLabel && (
        <label className={`choice__item ${selected.length === 0 ? 'is-selected' : ''}`}>
          <input type="checkbox" checked={selected.length === 0} onChange={() => onChange([])} />
          {allLabel}
        </label>
      )}
      {monitors.map((m) => (
        <label key={m.id} className={`choice__item ${selected.includes(m.id) ? 'is-selected' : ''}`}>
          <input type="checkbox" checked={selected.includes(m.id)} onChange={() => toggle(m.id)} />
          <span>{m.name} <span className="muted small">{m.target}</span></span>
        </label>
      ))}
    </fieldset>
  );
}

export function MaintenanceSettings() {
  const { org, canManage } = useOrg();
  const windows = usePolling(() => api.maintenanceWindows(org.id), [org.id], 30_000);
  const monitors = usePolling(() => api.monitors(org.id), [org.id], 120_000);
  const [creating, setCreating] = useState(false);
  const [actionError, setActionError] = useState<ApiError | undefined>();
  const name = (id: string) => monitors.data?.items.find((m) => m.id === id)?.name ?? 'Deleted service';

  return (
    <>
      {creating && monitors.data ? (
        <MaintenanceForm monitors={monitors.data.items} onDone={() => { setCreating(false); void windows.reload(); }} onCancel={() => setCreating(false)} />
      ) : (
        <section className="panel section">
          <div className="section-head">
            <h2>Maintenance windows</h2>
            {canManage && <button className="button button--primary" onClick={() => setCreating(true)}>Schedule maintenance</button>}
          </div>
          <p className="muted small">During a window, checks keep running and are recorded, but failures don't open incidents or send alerts, and the time doesn't count as downtime in reports.</p>
        </section>
      )}
      {windows.error && <ProblemNotice error={windows.error} />}
      {actionError && <ProblemNotice error={actionError} />}
      {windows.data && (
        <section className="panel section">
          {windows.data.items.length === 0 ? <p className="muted">No maintenance in the last 30 days or scheduled.</p> : (
            <ul className="list">
              {windows.data.items.map((w) => (
                <li key={w.id}>
                  <div>
                    <strong>{w.name}</strong> <span className={`chip chip--${STATE_CHIP[w.state].tone}`}>{STATE_CHIP[w.state].label}</span>
                    <div className="muted small">
                      {formatDateTime(w.startsAt)} to {formatDateTime(w.endsAt)} · {w.allServices ? 'All services' : w.monitorIds.map(name).join(', ')}
                    </div>
                  </div>
                  {canManage && (w.state === 'upcoming' || w.state === 'active') && (
                    <button className="button button--secondary button--small" onClick={async () => {
                      const q = w.state === 'active' ? `End "${w.name}" now? Failures will open incidents again straight away.` : `Cancel "${w.name}"?`;
                      if (!window.confirm(q)) return;
                      setActionError(undefined);
                      try { await api.cancelMaintenance(org.id, w.id); await windows.reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
                    }}>{w.state === 'active' ? 'End now' : 'Cancel'}</button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </>
  );
}

function MaintenanceForm({ monitors, onDone, onCancel }: { monitors: Monitor[]; onDone: () => void; onCancel: () => void }) {
  const { org } = useOrg();
  const start = new Date(Date.now() + 10 * 60_000);
  start.setSeconds(0, 0);
  const [name, setName] = useState('');
  const [startsAt, setStartsAt] = useState(localInput(start));
  const [endsAt, setEndsAt] = useState(localInput(new Date(start.getTime() + 60 * 60_000)));
  const [monitorIds, setMonitorIds] = useState<string[]>([]);
  const toIso = (v: string) => (v ? new Date(v).toISOString() : '');
  const { submit, pending, error } = useSubmit(() => api.createMaintenance(org.id, { name, startsAt: toIso(startsAt), endsAt: toIso(endsAt), monitorIds }), onDone);
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;

  return (
    <form className="panel form form--wide" onSubmit={submit} noValidate>
      <h2>Schedule maintenance</h2>
      {error && error.code !== 'validation' && <ProblemNotice error={error} />}
      <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Database upgrade" hint="Shown on public status pages that list an affected service." error={error?.fieldError('name')} />
      <div className="two-col">
        <Field label="Starts" type="datetime-local" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} error={error?.fieldError('startsAt')} />
        <Field label="Ends" type="datetime-local" value={endsAt} onChange={(e) => setEndsAt(e.target.value)} error={error?.fieldError('endsAt')} />
      </div>
      <p className="muted small">Times are in your browser's time zone ({zone}). A window can last up to 7 days and be scheduled up to 90 days ahead.</p>
      <ServicePicker monitors={monitors} selected={monitorIds} onChange={setMonitorIds} allLabel="All services" />
      {error?.fieldError('monitorIds') && <span className="error">{error.fieldError('monitorIds')}</span>}
      <div className="actions">
        <button className="button button--primary" disabled={pending}>{pending ? 'Saving…' : 'Schedule'}</button>
        <button type="button" className="button button--secondary" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/* ---------------- Status pages (admin) ---------------- */

function publicUrl(slug: string): string {
  return `${window.location.origin}/status/${slug}`;
}

export function StatusPagesSettings() {
  const { org, canManage } = useOrg();
  const pages = usePolling(() => api.statusPages(org.id), [org.id], 60_000);
  const monitors = usePolling(() => api.monitors(org.id), [org.id], 120_000);
  const [editing, setEditing] = useState<StatusPage | 'new' | undefined>();
  const [actionError, setActionError] = useState<ApiError | undefined>();

  const save = async (input: StatusPageInput) => {
    if (editing === 'new') await api.createStatusPage(org.id, input);
    else if (editing) await api.updateStatusPage(org.id, editing.id, input);
    setEditing(undefined);
    await pages.reload();
  };

  if (editing && monitors.data) {
    return <StatusPageForm monitors={monitors.data.items} initial={editing === 'new' ? undefined : editing} onSave={save} onCancel={() => setEditing(undefined)} />;
  }

  return (
    <section className="panel section">
      <div className="section-head">
        <h2>Public status pages</h2>
        {canManage && <button className="button button--primary" onClick={() => setEditing('new')}>New status page</button>}
      </div>
      <p className="muted small">A page your customers can open without signing in. It shows each chosen service's current status and 30-day history, never addresses, error messages or internal notes.</p>
      {pages.error && <ProblemNotice error={pages.error} />}
      {actionError && <ProblemNotice error={actionError} />}
      {pages.data && pages.data.items.length === 0 && <p className="muted section">No status pages yet.</p>}
      {pages.data && pages.data.items.length > 0 && (
        <ul className="list section">
          {pages.data.items.map((p) => (
            <li key={p.id}>
              <div>
                <strong>{p.title}</strong> {p.published ? <span className="chip chip--good">Published</span> : <span className="chip chip--unknown">Draft</span>}
                <div className="muted small">
                  {p.published ? <a href={publicUrl(p.slug)} target="_blank" rel="noreferrer">{publicUrl(p.slug)}</a> : `/status/${p.slug} (not public yet)`} · {p.monitorIds.length} service{p.monitorIds.length === 1 ? '' : 's'}
                </div>
              </div>
              {canManage && (
                <span className="actions">
                  <button className="button button--secondary button--small" onClick={() => setEditing(p)}>Edit</button>
                  <button className="button button--danger button--small" onClick={async () => {
                    if (!window.confirm(`Delete the status page "${p.title}"? Its address stops working immediately.`)) return;
                    setActionError(undefined);
                    try { await api.deleteStatusPage(org.id, p.id); await pages.reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
                  }}>Delete</button>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function StatusPageForm({ monitors, initial, onSave, onCancel }: { monitors: Monitor[]; initial?: StatusPage; onSave: (input: StatusPageInput) => Promise<unknown>; onCancel: () => void }) {
  const { org } = useOrg();
  const [title, setTitle] = useState(initial?.title ?? `${org.name} status`);
  const [slug, setSlug] = useState(initial?.slug ?? org.slug);
  const [description, setDescription] = useState(initial?.description ?? '');
  const [monitorIds, setMonitorIds] = useState<string[]>(initial?.monitorIds ?? []);
  const [published, setPublished] = useState(initial?.published ?? false);
  const { submit, pending, error } = useSubmit(() => onSave({ title, slug, description, monitorIds, published }));

  return (
    <form className="panel form form--wide" onSubmit={submit} noValidate>
      <h2>{initial ? `Edit "${initial.title}"` : 'New status page'}</h2>
      {error && error.code !== 'validation' && error.code !== 'slug-taken' && <ProblemNotice error={error} />}
      <Field label="Title" value={title} onChange={(e) => setTitle(e.target.value)} error={error?.fieldError('title')} />
      <Field label="Address" value={slug} onChange={(e) => setSlug(e.target.value.toLowerCase())} spellCheck={false} autoComplete="off"
        hint={`${window.location.origin}/status/${slug || '…'}`} error={error?.fieldError('slug')} />
      <div className="field">
        <label htmlFor="sp-desc">Description (optional)</label>
        <textarea id="sp-desc" rows={2} maxLength={500} value={description ?? ''} onChange={(e) => setDescription(e.target.value)} />
      </div>
      <ServicePicker monitors={monitors} selected={monitorIds} onChange={setMonitorIds} />
      {error?.fieldError('monitorIds') && <span className="error">{error.fieldError('monitorIds')}</span>}
      <p className="muted small">Service names are shown publicly, so rename anything internal first.</p>
      <label className="check"><input type="checkbox" checked={published} onChange={(e) => setPublished(e.target.checked)} /><span>Published (anyone with the address can view it)</span></label>
      <div className="actions">
        <button className="button button--primary" disabled={pending}>{pending ? 'Saving…' : 'Save status page'}</button>
        <button type="button" className="button button--secondary" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/* ---------------- Delete organisation ---------------- */

export function DeleteOrganisation() {
  const { org } = useOrg();
  const { refresh } = useSession();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [confirmName, setConfirmName] = useState('');
  const { submit, pending, error } = useSubmit(() => api.deleteOrg(org.id, confirmName), async () => {
    await refresh();
    navigate('/', { replace: true });
  });
  if (org.role !== 'owner') return null;

  return (
    <section className="panel form form--wide danger-zone section">
      <h2>Delete organisation</h2>
      <p className="small">
        Stops every check, resolves open incidents, unpublishes status pages and removes everyone's access to {org.name}. This can't be undone from the app.
      </p>
      {!open ? (
        <div className="actions"><button className="button button--danger" onClick={() => setOpen(true)}>Delete organisation…</button></div>
      ) : (
        <form className="form" onSubmit={submit} noValidate>
          {error && error.code !== 'validation' && <ProblemNotice error={error} />}
          <Field label={`Type "${org.name}" to confirm`} value={confirmName} onChange={(e) => setConfirmName(e.target.value)} autoComplete="off" error={error?.fieldError('confirmName')} />
          <div className="actions">
            <button className="button button--danger" disabled={pending || confirmName !== org.name}>{pending ? 'Deleting…' : 'Delete permanently'}</button>
            <button type="button" className="button button--secondary" onClick={() => { setOpen(false); setConfirmName(''); }}>Cancel</button>
          </div>
        </form>
      )}
    </section>
  );
}

/* ---------------- Public status page ---------------- */

const PUBLIC_LABEL: Record<PublicStatus, { label: string; tone: string; headline: string }> = {
  operational: { label: 'Operational', tone: 'good', headline: 'All systems operational' },
  degraded: { label: 'Degraded', tone: 'warn', headline: 'Some systems are degraded' },
  outage: { label: 'Outage', tone: 'critical', headline: 'Some systems are down' },
  maintenance: { label: 'Maintenance', tone: 'info', headline: 'Planned maintenance in progress' },
  unknown: { label: 'No data', tone: 'unknown', headline: 'Status not available yet' },
};

function dayTone(a: number | null): string {
  if (a === null) return 'unknown';
  if (a >= 0.999) return 'good';
  if (a >= 0.95) return 'warn';
  return 'critical';
}

export function PublicStatusPage() {
  const { slug = '' } = useParams();
  const [view, setView] = useState<PublicStatusView | undefined>();
  const [error, setError] = useState<ApiError | undefined>();

  useEffect(() => {
    let alive = true;
    const load = () => api.publicStatus(slug).then(
      (v) => { if (alive) { setView(v); setError(undefined); } },
      (e) => { if (alive) setError(e instanceof ApiError ? e : undefined); },
    );
    void load();
    const timer = setInterval(load, 60_000);
    return () => { alive = false; clearInterval(timer); };
  }, [slug]);

  useEffect(() => { if (view) document.title = view.title; }, [view]);

  if (error && !view) {
    return (
      <main className="public-status">
        <section className="panel empty">
          <h1>{error.status === 404 ? 'Status page not found' : 'Status unavailable'}</h1>
          <p className="muted">{error.status === 404 ? 'Check the address, or the page may have been unpublished.' : error.message}</p>
        </section>
      </main>
    );
  }
  if (!view) return <main className="public-status"><p aria-live="polite">Loading…</p></main>;
  const overall = PUBLIC_LABEL[view.overall];

  return (
    <main className="public-status">
      <header className="public-status__head">
        <h1>{view.title}</h1>
        {view.description && <p className="muted">{view.description}</p>}
      </header>
      <section className={`panel public-status__banner tone--${overall.tone}`} aria-live="polite">
        <strong>{overall.headline}</strong>
        <span className="muted small">Updated {timeAgo(view.generatedAt)}</span>
      </section>

      {view.activeIncidents.length > 0 && (
        <section className="panel section">
          <h2>Current issues</h2>
          <ul className="list">
            {view.activeIncidents.map((i, n) => (
              <li key={n}>
                <span><strong>{i.service}</strong> is experiencing problems</span>
                <span className="muted small">Since {formatDateTime(i.startedAt)} · {i.acknowledged ? 'Our team is investigating' : 'Detected'}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {view.maintenance.length > 0 && (
        <section className="panel section">
          <h2>Maintenance</h2>
          <ul className="list">
            {view.maintenance.map((m, n) => (
              <li key={n}>
                <span>
                  <strong>{m.name}</strong>
                  {m.inProgress && <> <span className="chip chip--info">In progress</span></>}
                </span>
                <span className="muted small">
                  {m.inProgress ? `Until ${formatDateTime(m.endsAt)}` : `${formatDateTime(m.startsAt)} – ${formatDateTime(m.endsAt)}`}
                  {' · '}
                  {m.services ? `Affects ${m.services.join(', ')}` : 'Affects all services'}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="panel section">
        <h2>Services</h2>
        {view.services.length === 0 && <p className="muted">No services listed yet.</p>}
        <ul className="public-services">
          {view.services.map((s) => {
            const st = PUBLIC_LABEL[s.status];
            const known = s.days.filter((d) => d.availability !== null);
            const avg = known.length ? known.reduce((a, d) => a + d.availability!, 0) / known.length : null;
            return (
              <li key={s.name}>
                <div className="public-services__head">
                  <strong>{s.name}</strong>
                  <span className={`chip chip--${st.tone}`}>{st.label}</span>
                </div>
                <div className="uptime-bars" role="img" aria-label={`${s.name}: last 30 days${avg !== null ? `, ${(avg * 100).toFixed(2)}% average availability` : ''}`}>
                  {s.days.map((d) => (
                    <span key={d.date} className={`uptime-bars__day tone--${dayTone(d.availability)}`}
                      title={`${d.date}: ${d.availability === null ? 'no data' : `${(d.availability * 100).toFixed(2)}% available`}`} />
                  ))}
                </div>
                <div className="uptime-bars__legend muted small">
                  <span>30 days ago</span>
                  <span>{avg !== null ? `${(avg * 100).toFixed(2)}% available` : 'No data yet'}</span>
                  <span>Today</span>
                </div>
              </li>
            );
          })}
        </ul>
      </section>

      <section className="panel section">
        <h2>Past incidents</h2>
        {view.history.length === 0 ? (
          <p className="muted">No incidents in the last 14 days.</p>
        ) : (
          <ul className="list">
            {view.history.map((h, n) => (
              <li key={n}>
                <span><strong>{h.service}</strong> had a problem, now resolved</span>
                <span className="muted small">{formatDateTime(h.startedAt)} · lasted {formatDuration(h.durationSeconds)}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
      <footer className="public-status__foot muted small">
        Monitored by <Link to="/">WatchersNex</Link>. Availability is measured from one probe region; days are in UTC.
      </footer>
    </main>
  );
}
