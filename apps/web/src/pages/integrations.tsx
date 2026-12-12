import { useState } from 'react';
import { formatDateTime, timeAgo, usePolling } from '../components/status';
import { Field, Notice, ProblemNotice, useSubmit } from '../components/ui';
import { api, ApiError, ApiKey, Channel, ChannelInput, ChannelType, Severity } from '../lib/api';
import { SEVERITY_OPTIONS } from './settings';
import { useOrg } from './shell';

const TYPE_LABEL: Record<ChannelType, string> = { slack: 'Slack', teams: 'Microsoft Teams', webhook: 'Webhook' };
const URL_HINT: Record<ChannelType, string> = {
  slack: 'In Slack: Apps → Incoming Webhooks → Add to a channel. The address starts with https://hooks.slack.com/services/.',
  teams: 'In Teams: the channel’s ⋯ menu → Workflows → “Post to a channel when a webhook request is received”. Paste the URL it gives you.',
  webhook: 'Any public https:// address. Each request is signed so you can check it came from WatchersNex.',
};

export function IntegrationsPage() {
  const { canManage } = useOrg();
  return (
    <>
      <div className="page-header">
        <div>
          <h1>Integrations</h1>
          <p>Send incident alerts to Slack, Microsoft Teams or your own systems, and let your tools use the WatchersNex API.</p>
        </div>
      </div>
      {canManage ? (
        <>
          <ChannelsSection />
          <ApiKeysSection />
        </>
      ) : (
        <section className="panel section">
          <p className="muted">Only owners and admins can manage integrations, because channels and API keys hold credentials.</p>
        </section>
      )}
      <section className="panel section">
        <h2>Coming later</h2>
        <p className="muted small">SMS and WhatsApp alerts need a messaging provider account, and Jira tickets need a Jira app. Neither is connected yet. Nothing here is simulated.</p>
      </section>
    </>
  );
}

/** A secret shown exactly once, with copy support. */
function RevealOnce({ label, value, onDismiss }: { label: string; value: string; onDismiss: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="reveal" role="status">
      <strong>{label}</strong>
      <p className="small">Copy it now. WatchersNex doesn’t store it in a form it can show again.</p>
      <div className="copy">
        <code className="copy__text">{value}</code>
        <button type="button" className="button button--secondary button--small" onClick={async () => {
          try { await navigator.clipboard.writeText(value); setCopied(true); } catch { /* clipboard blocked: text is selectable */ }
        }}>{copied ? 'Copied' : 'Copy'}</button>
      </div>
      <button type="button" className="button button--primary button--small" onClick={onDismiss}>I’ve saved it</button>
    </div>
  );
}

/* ---------------- Alert channels ---------------- */

function ChannelsSection() {
  const { org } = useOrg();
  const channels = usePolling(() => api.channels(org.id), [org.id], 60_000);
  const [editing, setEditing] = useState<Channel | 'new' | undefined>();
  const [secret, setSecret] = useState<string | undefined>();
  const [results, setResults] = useState<Record<string, { ok: boolean; message: string }>>({});
  const [actionError, setActionError] = useState<ApiError | undefined>();

  const act = async (work: () => Promise<unknown>) => {
    setActionError(undefined);
    try { await work(); await channels.reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
  };
  const test = async (c: Channel) => {
    setResults((r) => ({ ...r, [c.id]: { ok: true, message: 'Sending a test message…' } }));
    try {
      const res = await api.testChannel(org.id, c.id);
      setResults((r) => ({ ...r, [c.id]: { ok: res.ok, message: res.ok ? `Test message delivered. ${res.detail}` : `Not delivered: ${res.detail}` } }));
    } catch (e) {
      setResults((r) => ({ ...r, [c.id]: { ok: false, message: e instanceof ApiError ? e.message : 'The test could not be sent.' } }));
    }
    await channels.reload();
  };

  if (editing) {
    return (
      <ChannelForm
        initial={editing === 'new' ? undefined : editing}
        onCancel={() => setEditing(undefined)}
        onSaved={(s) => { setEditing(undefined); setSecret(s); void channels.reload(); }}
      />
    );
  }

  return (
    <section className="panel section">
      <div className="section-head">
        <h2>Alert channels</h2>
        <button className="button button--primary" onClick={() => setEditing('new')}>Add channel</button>
      </div>
      <p className="muted small">Channels get incident opened and resolved messages, in addition to the emails your alert rules send. Addresses are stored encrypted; only a short hint is shown.</p>
      {secret && <RevealOnce label="Webhook signing secret" value={secret} onDismiss={() => setSecret(undefined)} />}
      {channels.error && <ProblemNotice error={channels.error} />}
      {actionError && <ProblemNotice error={actionError} />}
      {channels.data && channels.data.items.length === 0 && <p className="muted section">No channels yet.</p>}
      {channels.data && channels.data.items.length > 0 && (
        <ul className="list section">
          {channels.data.items.map((c) => (
            <li key={c.id}>
              <div>
                <strong>{c.name}</strong> <span className="chip chip--unknown">{TYPE_LABEL[c.type]}</span>{' '}
                {!c.enabled && <span className="chip chip--unknown">Off</span>}
                {c.lastDelivery && (c.lastDelivery.ok ? <span className="chip chip--good">Last delivery OK</span> : <span className="chip chip--critical">Last delivery failed</span>)}
                <div className="muted small">
                  <span className="mono">{c.urlHint}</span> · {SEVERITY_OPTIONS.find((o) => o.value === c.minSeverity)?.label} · {c.notifyOn.map((e) => CHANNEL_EVENTS.find((x) => x.value === e)?.label.toLowerCase() ?? e).join(', ')}
                  {c.lastDelivery && <> · last sent {timeAgo(c.lastDelivery.at)}{!c.lastDelivery.ok && c.lastDelivery.detail ? `: ${c.lastDelivery.detail}` : ''}</>}
                </div>
                {results[c.id] && <Notice kind={results[c.id]!.ok ? 'success' : 'error'}>{results[c.id]!.message}</Notice>}
              </div>
              <span className="actions">
                <button className="button button--secondary button--small" onClick={() => void test(c)}>Send test</button>
                <button className="button button--secondary button--small" onClick={() => setEditing(c)}>Edit</button>
                {c.signed && (
                  <button className="button button--secondary button--small" onClick={() => {
                    if (!window.confirm(`Replace the signing secret for "${c.name}"? Your receiver must switch to the new secret, or it will reject deliveries.`)) return;
                    void act(async () => setSecret((await api.rotateChannelSecret(org.id, c.id)).signingSecret));
                  }}>New secret</button>
                )}
                <button className="button button--danger button--small" onClick={() => {
                  if (window.confirm(`Delete the channel "${c.name}"? It stops receiving alerts immediately.`)) void act(() => api.deleteChannel(org.id, c.id));
                }}>Delete</button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export const CHANNEL_EVENTS: Array<{ value: ChannelInput['notifyOn'][number]; label: string; hint: string }> = [
  { value: 'opened', label: 'Incident opened', hint: 'A service is confirmed down.' },
  { value: 'resolved', label: 'Incident resolved', hint: 'Recovered on its own, or resolved by someone.' },
  { value: 'updated', label: 'Acknowledged or severity changed', hint: 'Who picked it up, and severity changes.' },
  { value: 'slo', label: 'SLO alerts', hint: 'Error budget burning fast, or used up.' },
];

function ChannelForm({ initial, onSaved, onCancel }: { initial?: Channel; onSaved: (signingSecret?: string) => void; onCancel: () => void }) {
  const { org } = useOrg();
  const [type, setType] = useState<ChannelType>(initial?.type ?? 'slack');
  const [name, setName] = useState(initial?.name ?? '');
  const [url, setUrl] = useState('');
  const [minSeverity, setMinSeverity] = useState<Severity>(initial?.minSeverity ?? 'sev4');
  const [notifyOn, setNotifyOn] = useState<ChannelInput['notifyOn']>(initial?.notifyOn ?? ['opened', 'resolved']);
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const { submit, pending, error } = useSubmit(
    async () => {
      const base = { name, minSeverity, notifyOn, enabled };
      if (initial) {
        await api.updateChannel(org.id, initial.id, url.trim() ? { ...base, url } : base);
        return undefined;
      }
      return (await api.createChannel(org.id, { ...base, type, url })).signingSecret;
    },
    onSaved,
  );
  const toggle = (ev: ChannelInput['notifyOn'][number]) => setNotifyOn(notifyOn.includes(ev) ? notifyOn.filter((x) => x !== ev) : [...notifyOn, ev]);

  return (
    <form className="panel form form--wide" onSubmit={submit} noValidate>
      <h2>{initial ? `Edit "${initial.name}"` : 'Add an alert channel'}</h2>
      {error && error.code !== 'validation' && <ProblemNotice error={error} />}
      {!initial && (
        <fieldset className="choice">
          <legend>Where to send alerts</legend>
          {(['slack', 'teams', 'webhook'] as const).map((t) => (
            <label key={t} className={`choice__item ${type === t ? 'is-selected' : ''}`}>
              <input type="radio" name="channel-type" checked={type === t} onChange={() => setType(t)} />
              {TYPE_LABEL[t]}
            </label>
          ))}
        </fieldset>
      )}
      <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} placeholder={type === 'slack' ? 'e.g. #ops-alerts' : 'e.g. On-call'} error={error?.fieldError('name')} />
      <Field
        label={initial ? 'New address (leave empty to keep the current one)' : 'Webhook address'}
        value={url}
        onChange={(e) => setUrl(e.target.value)}
        placeholder={initial ? initial.urlHint : 'https://'}
        autoComplete="off"
        spellCheck={false}
        hint={URL_HINT[initial?.type ?? type]}
        error={error?.fieldError('url')}
      />
      <div className="field">
        <label htmlFor="ch-sev">Which incidents</label>
        <select id="ch-sev" value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as Severity)}>
          {SEVERITY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      </div>
      <fieldset className="choice choice--list">
        <legend>What to send</legend>
        {CHANNEL_EVENTS.map((ev) => (
          <label key={ev.value} className={`choice__item ${notifyOn.includes(ev.value) ? 'is-selected' : ''}`}>
            <input type="checkbox" checked={notifyOn.includes(ev.value)} onChange={() => toggle(ev.value)} />
            <span>{ev.label} <span className="muted small">{ev.hint}</span></span>
          </label>
        ))}
      </fieldset>
      {error?.fieldError('notifyOn') && <span className="error">{error.fieldError('notifyOn')}</span>}
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /><span>Channel is on</span>
      </label>
      <div className="actions">
        <button className="button button--primary" disabled={pending || !name.trim() || (!initial && !url.trim()) || notifyOn.length === 0}>{pending ? 'Saving…' : 'Save channel'}</button>
        <button type="button" className="button button--secondary" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/* ---------------- API keys ---------------- */

const KEY_STATUS: Record<ApiKey['status'], { label: string; tone: string }> = {
  active: { label: 'Active', tone: 'good' },
  expired: { label: 'Expired', tone: 'unknown' },
  revoked: { label: 'Revoked', tone: 'unknown' },
};

function ApiKeysSection() {
  const { org } = useOrg();
  const keys = usePolling(() => api.apiKeys(org.id), [org.id], 60_000);
  const [name, setName] = useState('');
  const [role, setRole] = useState<ApiKey['role']>('viewer');
  const [expires, setExpires] = useState('90');
  const [created, setCreated] = useState<string | undefined>();
  const [actionError, setActionError] = useState<ApiError | undefined>();
  const create = useSubmit(
    () => api.createApiKey(org.id, { name, role, expiresInDays: expires === 'never' ? null : Number(expires) }),
    (k) => { setCreated(k.key); setName(''); void keys.reload(); },
  );
  const roleOptions: ApiKey['role'][] = org.role === 'owner' || org.role === 'admin' ? ['viewer', 'operator', 'admin'] : ['viewer'];

  return (
    <section className="panel section">
      <h2>API keys</h2>
      <p className="muted small">
        For scripts and tools, for example opening a maintenance window from a deploy pipeline. Send the key as <code>Authorization: Bearer wnx_…</code>.
        A key works only in {org.name}, never has more access than its role or than the person who created it, and can’t manage members, keys or channels.
      </p>
      {created && <RevealOnce label="Your new API key" value={created} onDismiss={() => setCreated(undefined)} />}
      {create.error && create.error.code !== 'validation' && <ProblemNotice error={create.error} />}
      <form className="form key-form" onSubmit={create.submit} noValidate>
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Deploy pipeline" error={create.error?.fieldError('name')} />
        <div className="field">
          <label htmlFor="key-role">Access</label>
          <select id="key-role" value={role} onChange={(e) => setRole(e.target.value as ApiKey['role'])}>
            {roleOptions.map((r) => <option key={r} value={r}>{r === 'viewer' ? 'Viewer (read only)' : r === 'operator' ? 'Operator (respond to incidents)' : 'Admin (manage services and maintenance)'}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="key-exp">Expires</label>
          <select id="key-exp" value={expires} onChange={(e) => setExpires(e.target.value)}>
            <option value="30">In 30 days</option>
            <option value="90">In 90 days</option>
            <option value="365">In 1 year</option>
            <option value="never">Never (not recommended)</option>
          </select>
        </div>
        <button className="button button--primary" disabled={create.pending || !name.trim()}>{create.pending ? 'Creating…' : 'Create key'}</button>
      </form>
      {keys.error && <ProblemNotice error={keys.error} />}
      {actionError && <ProblemNotice error={actionError} />}
      {keys.data && keys.data.items.length === 0 && <p className="muted section">No API keys yet.</p>}
      {keys.data && keys.data.items.length > 0 && (
        <div className="table-wrap section">
          <table className="table">
            <thead><tr><th>Name</th><th>Key</th><th>Access</th><th>Status</th><th>Last used</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {keys.data.items.map((k) => (
                <tr key={k.id}>
                  <td data-label="Name">{k.name}<div className="muted small">{k.createdByName ? `by ${k.createdByName}, ` : ''}{formatDateTime(k.createdAt)}</div></td>
                  <td data-label="Key" className="mono">{k.prefix}…</td>
                  <td data-label="Access"><span className="role">{k.role}</span></td>
                  <td data-label="Status"><span className={`chip chip--${KEY_STATUS[k.status].tone}`}>{KEY_STATUS[k.status].label}</span></td>
                  <td data-label="Last used">{k.lastUsedAt ? timeAgo(k.lastUsedAt) : 'Never'}</td>
                  <td data-label="Expires">{k.expiresAt ? formatDateTime(k.expiresAt) : 'Never'}</td>
                  <td>
                    {k.status === 'active' && (
                      <button className="button button--danger button--small" onClick={async () => {
                        if (!window.confirm(`Revoke "${k.name}"? Anything using it stops working immediately.`)) return;
                        setActionError(undefined);
                        try { await api.revokeApiKey(org.id, k.id); await keys.reload(); } catch (e) { setActionError(e instanceof ApiError ? e : undefined); }
                      }}>Revoke</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
