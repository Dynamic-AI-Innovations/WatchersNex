import QRCode from 'qrcode';
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import { Field, Notice, ProblemNotice, useSubmit } from '../components/ui';
import { usePolling } from '../components/status';
import { api, ApiError } from '../lib/api';
import { useSession } from '../lib/session';

export function AccountPage() {
  const { user, refresh } = useSession();
  const [name, setName] = useState(user?.name ?? '');
  const [profileSaved, setProfileSaved] = useState(false);
  const profile = useSubmit(() => api.updateProfile(name), async () => { setProfileSaved(true); await refresh(); });

  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [passwordSaved, setPasswordSaved] = useState(false);
  const password = useSubmit(() => api.changePassword(current, next), () => { setPasswordSaved(true); setCurrent(''); setNext(''); });

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Your account</h1>
          <p>Signed in as {user?.email}.</p>
        </div>
      </div>

      <section className="panel form form--wide">
        <h2>Profile</h2>
        {profileSaved && <Notice kind="success">Name updated.</Notice>}
        {profile.error && profile.error.code !== 'validation' && <ProblemNotice error={profile.error} />}
        <form className="form" onSubmit={profile.submit} noValidate>
          <Field label="Full name" autoComplete="name" value={name} onChange={(e) => { setName(e.target.value); setProfileSaved(false); }} error={profile.error?.fieldError('name')} />
          <Field label="Email address" value={user?.email ?? ''} disabled hint="Email changes aren't available yet." />
          <div className="actions"><button className="button button--primary" disabled={profile.pending}>{profile.pending ? 'Saving…' : 'Save name'}</button></div>
        </form>
      </section>

      <section className="panel form form--wide section">
        <h2>Password</h2>
        {passwordSaved && <Notice kind="success">Password changed. You've been signed out on every other device.</Notice>}
        {password.error && password.error.code !== 'validation' && <ProblemNotice error={password.error} />}
        <form className="form" onSubmit={password.submit} noValidate>
          <Field label="Current password" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} error={password.error?.fieldError('currentPassword')} />
          <Field label="New password" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} hint="At least 10 characters." error={password.error?.fieldError('newPassword')} />
          <div className="actions"><button className="button button--primary" disabled={password.pending || !current || !next}>{password.pending ? 'Changing…' : 'Change password'}</button></div>
        </form>
      </section>

      <TwoFactorSettings />
      <DeleteAccount />
    </>
  );
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const text = `WatchersNex recovery codes (each works once)\n\n${codes.join('\n')}\n`;
  return (
    <div className="form">
      <Notice kind="info" title="Save these recovery codes now">
        If you lose your phone, each code signs you in once. They won't be shown again.
      </Notice>
      <ol className="codes">{codes.map((c) => <li key={c} className="mono">{c}</li>)}</ol>
      <div className="actions">
        <button type="button" className="button button--secondary" onClick={() => void navigator.clipboard?.writeText(text)}>Copy</button>
        <a className="button button--secondary" href={`data:text/plain;charset=utf-8,${encodeURIComponent(text)}`} download="watchersnex-recovery-codes.txt">Download</a>
        <button type="button" className="button button--primary" onClick={onDone}>I've saved them</button>
      </div>
    </div>
  );
}

function TwoFactorSettings() {
  const status = usePolling(() => api.mfaStatus(), [], 600_000);
  const [setup, setSetup] = useState<{ secret: string; otpauthUri: string } | undefined>();
  const [qr, setQr] = useState<string>('');
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [codes, setCodes] = useState<string[] | undefined>();
  const [error, setError] = useState<ApiError | undefined>();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (setup) void QRCode.toDataURL(setup.otpauthUri, { margin: 1, width: 192 }).then(setQr);
  }, [setup]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(undefined);
    try { await fn(); } catch (e) { setError(e instanceof ApiError ? e : undefined); } finally { setBusy(false); }
  };
  const enabled = status.data?.enabled;

  return (
    <section className="panel form form--wide section">
      <h2>Two-factor sign-in</h2>
      {error && !error.fieldErrors.length && <ProblemNotice error={error} />}
      {codes ? (
        <RecoveryCodes codes={codes} onDone={() => { setCodes(undefined); setSetup(undefined); setPassword(''); void status.reload(); }} />
      ) : !status.data ? (
        <p aria-live="polite">Loading…</p>
      ) : enabled ? (
        <>
          <p><span className="chip chip--good">On</span> A code from your authenticator app is needed at every sign-in. {status.data.recoveryCodesRemaining} recovery codes left.</p>
          <Field label="Your password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} hint="Needed to change two-factor settings." error={error?.fieldError('password')} />
          <div className="actions">
            <button className="button button--secondary" disabled={busy || !password} onClick={() => run(async () => { setCodes((await api.mfaRegenerate(password)).recoveryCodes); })}>New recovery codes</button>
            <button className="button button--danger" disabled={busy || !password} onClick={() => run(async () => {
              if (!window.confirm('Turn off two-factor sign-in? Your account will be protected by your password alone.')) return;
              await api.mfaDisable(password);
              setPassword('');
              await status.reload();
            })}>Turn off</button>
          </div>
        </>
      ) : setup ? (
        <>
          <ol className="steps">
            <li>Open an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy…) and scan this code.</li>
            <li>Then enter the 6-digit code it shows.</li>
          </ol>
          {qr && <img className="qr" src={qr} alt="QR code to add WatchersNex to your authenticator app" width={192} height={192} />}
          <p className="muted small">Can't scan? Enter this key: <span className="mono">{setup.secret.replace(/(.{4})/g, '$1 ').trim()}</span></p>
          <form className="form" onSubmit={(e) => { e.preventDefault(); void run(async () => { setCodes((await api.mfaConfirm(code)).recoveryCodes); setCode(''); }); }}>
            <Field label="6-digit code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} error={error?.fieldError('code')} />
            <div className="actions">
              <button className="button button--primary" disabled={busy || !code.trim()}>Turn on</button>
              <button type="button" className="button button--secondary" onClick={() => setSetup(undefined)}>Cancel</button>
            </div>
          </form>
        </>
      ) : (
        <>
          <p className="muted">Protect your account with a code from your phone as well as your password. Turning it on signs you out on other devices.</p>
          <div className="actions"><button className="button button--primary" disabled={busy} onClick={() => run(async () => setSetup(await api.mfaSetup()))}>Set up two-factor sign-in</button></div>
        </>
      )}
    </section>
  );
}

/** Erases the account. The API refuses (409) while the user is an organisation's only owner. */
function DeleteAccount() {
  const { refresh } = useSession();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const { submit, pending, error } = useSubmit(() => api.deleteAccount(password), async () => {
    await refresh();
    navigate('/sign-in', { replace: true });
  });

  return (
    <section className="panel form form--wide danger-zone section">
      <h2>Delete account</h2>
      <p className="small">
        Removes your name, email address, password and two-factor settings, signs you out everywhere, revokes API keys you created and
        removes you from every organisation. Past actions stay in each organisation's history as "Deleted user". This can't be undone.
        If you are the only owner of an organisation, delete it or make someone else an owner first.
      </p>
      {!open ? (
        <div className="actions"><button className="button button--danger" onClick={() => setOpen(true)}>Delete account…</button></div>
      ) : (
        <form className="form" onSubmit={submit} noValidate>
          {error && error.code !== 'validation' && <ProblemNotice error={error} />}
          <Field label="Your password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} error={error?.fieldError('password')} />
          <div className="actions">
            <button className="button button--danger" disabled={pending || !password}>{pending ? 'Deleting…' : 'Delete my account'}</button>
            <button type="button" className="button button--secondary" onClick={() => { setOpen(false); setPassword(''); }}>Cancel</button>
          </div>
        </form>
      )}
    </section>
  );
}
