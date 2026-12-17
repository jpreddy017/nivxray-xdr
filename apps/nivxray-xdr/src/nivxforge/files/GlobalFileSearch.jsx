import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import api from '@/lib/api';
import { activeTenant, TENANT_BOUND_EVENT } from '@/lib/tenant';
import SandboxPivot from '../components/SandboxPivot';
import FileEvidence from './FileEvidence';
import './file-evidence.css';

export function fileSearchError(error) {
  const detail = error?.response?.data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map(item => typeof item?.msg === 'string' ? item.msg : '').filter(Boolean).join('; ') || 'Invalid search request. Check the search fields.';
  if (typeof detail?.message === 'string') return detail.message;
  if (typeof detail?.detail === 'string') return detail.detail;
  return 'File search could not complete. Check your customer selection and retry; this is not a no-match result.';
}

const day = 86400000;
const dateInput = ms => new Date(ms).toISOString().slice(0, 16);
const format = ms => new Date(ms).toISOString();
const kinds = ['auto', 'name', 'path', 'sha256', 'sha1', 'md5'];
function savedSearch(params) {
  const a = Number(params.get('t0')), b = Number(params.get('t1'));
  const key = params.get('file_key')?.trim(), kind = params.get('file_key_type') || 'auto';
  return key && a > 0 && b > a && b - a <= 31 * day && kinds.includes(kind)
    ? {key, key_type: kind, time_start: a, time_end: b, limit: 50} : null;
}
export default function GlobalFileSearch() {
  const [params, setParams] = useSearchParams();
  const saved = useRef(savedSearch(params));
  const savedDevice = useRef(params.get('device'));
  const [tenant, setTenant] = useState(activeTenant);
  // A digest link pre-fills the form. Only an explicit search reads endpoint records.
  const digest = !params.has('file_key') && /^[a-fA-F0-9]{64}$/.test(params.get('sha256') || '')
    ? params.get('sha256').toLowerCase() : '';
  const [key, setKey] = useState(params.get('file_key') || digest);
  const [kind, setKind] = useState(saved.current?.key_type || (digest ? 'sha256' : 'auto'));
  const [start, setStart] = useState(dateInput(saved.current?.time_start || Date.now() - 30 * day));
  const [end, setEnd] = useState(dateInput(saved.current?.time_end || Date.now()));
  const [devices, setDevices] = useState([]), [data, setData] = useState(null);
  const [query, setQuery] = useState(null), [request, setRequest] = useState(null);
  const [selection, setSelection] = useState(null);
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const generation = useRef(0);
  const currentTenant = useRef(tenant);
  const awaitingInitialTenant = useRef(!tenant);
  useEffect(() => {
    if (saved.current && activeTenant()) { setQuery(saved.current); setRequest(saved.current); }
  }, []);
  useEffect(() => {
    const clear = event => {
      const nextTenant = activeTenant();
      const changedSession = event?.type === 'storage' &&
        (!event.key || event.key === 'nvx_token' || event.key === 'nvx_email');
      if (currentTenant.current === nextTenant && !changedSession) return;
      currentTenant.current = nextTenant;
      if (awaitingInitialTenant.current && nextTenant && event?.type !== 'storage') {
        awaitingInitialTenant.current = false;
        setTenant(nextTenant);
        if (saved.current) { setQuery(saved.current); setRequest(saved.current); }
        return;
      }
      generation.current++;
      awaitingInitialTenant.current = false;
      savedDevice.current = null;
      saved.current = null;
      setTenant(nextTenant);
      setKey(''); setKind('auto'); setDevices([]); setData(null); setQuery(null);
      setRequest(null); setSelection(null); setBusy(false); setError('');
      const next = new URLSearchParams(params);
      for (const param of ['device','sha256','file_key','file_key_type','t0','t1','tenant']) next.delete(param);
      setParams(next, {replace:true});
    };
    window.addEventListener(TENANT_BOUND_EVENT, clear);
    window.addEventListener('storage', clear);
    clear();
    return () => {
      window.removeEventListener(TENANT_BOUND_EVENT, clear);
      window.removeEventListener('storage', clear);
    };
  }, [params, setParams]);
  useEffect(() => {
    if (!request || !tenant || tenant !== activeTenant()) return undefined;
    const ac = new AbortController(), ticket = generation.current;
    setBusy(true); setError('');
    api.get('/edr/files/search', {params: request, headers: {'X-Tenant-Id':tenant}, signal: ac.signal}).then(({data: d}) => {
      if (ac.signal.aborted || ticket !== generation.current || tenant !== activeTenant()) return;
      setData(d); setDevices(old => request.cursor ? [...old, ...d.devices] : d.devices);
      if (savedDevice.current) {
        const device = d.devices.find(item => item.endpoint_id === savedDevice.current);
        if (device) { setSelection({device, query: {...request, endpoint_id: device.endpoint_id}}); savedDevice.current = null; }
      }
    }).catch(e => {
      if (!ac.signal.aborted && ticket === generation.current) setError(fileSearchError(e));
    }).finally(() => { if (!ac.signal.aborted && ticket === generation.current) setBusy(false); });
    return () => ac.abort();
  }, [request, tenant]);
  function submit(e) {
    e.preventDefault();
    if (!activeTenant()) { setError('Select a customer before searching its devices.'); return; }
    const a = Date.parse(start + ':00Z'), b = Date.parse(end + ':00Z');
    if (!key.trim() || !Number.isFinite(a) || !Number.isFinite(b) || b <= a || b - a > 31 * day) { setError('Enter a search value and an increasing UTC range of at most 31 days.'); return; }
    const q = {key: key.trim(), key_type: kind, time_start: a, time_end: b, limit: 50};
    savedDevice.current = null; generation.current++; setDevices([]); setData(null); setSelection(null); setQuery(q); setRequest(q);
    const next = new URLSearchParams(params); next.delete('device'); next.delete('sha256'); next.set('file_key', q.key); next.set('file_key_type', q.key_type); next.set('t0', String(a)); next.set('t1', String(b)); setParams(next, {replace: true});
  }
  return <>
    <section className="ft-workspace global-files" aria-label="Global file search">
      <h2>Search files across devices</h2>
      <p>Search all authorized devices in this customer. No computer selection required.</p>
      {!tenant && <p role="status">Select a customer using the customer control above to search its authorized devices.</p>}
      <form className="ft-query" onSubmit={submit}>
        <label className="ft-key">Filename, path or hash<input required value={key} maxLength={4096} placeholder="wevtutil.exe, full path, SHA-256, SHA-1 or MD5" onChange={e => setKey(e.target.value)} /></label>
        <label>Match by<select value={kind} onChange={e => setKind(e.target.value)}>{[['auto','Auto detect'],['name','Exact filename'],['path','Exact path'],['sha256','SHA-256'],['sha1','SHA-1'],['md5','MD5']].map(([v,l]) => <option key={v} value={v}>{l}</option>)}</select></label>
        <label>Start (UTC)<input required type="datetime-local" value={start} onChange={e => setStart(e.target.value)} /></label>
        <label>End (UTC, exclusive)<input required type="datetime-local" value={end} onChange={e => setEnd(e.target.value)} /></label>
        <button className="btn" disabled={busy || !tenant}>Search all devices</button>
      </form>
      <SandboxPivot digest={['sha256', 'auto'].includes(kind) ? key.trim() : ''} />
      {error && <p role="alert" className="ft-error">{String(error)}</p>}
      {busy && <p role="status">Searching indexed evidence…</p>}
      {data && <>
        <p role="status">{devices.length} matching devices loaded{data.next_cursor ? ' · more devices available' : ''}. Counts represent recorded observations, not unique executions.</p>
        <details className="ft-coverage"><summary>Search coverage and freshness</summary><p>Index status: {data.coverage?.status || 'unknown'}. Last successful check: {data.coverage?.checked_at || 'Unavailable'}. {data.coverage?.caught_up_at_check ? 'Caught up at that check' : 'Backfill incomplete'} · unresolved source records: {data.coverage?.unresolved ?? 'unknown'}. Newer or unindexed evidence may not appear yet.</p></details>
        <div className="ft-table-wrap"><table><thead><tr><th>Device</th><th>Observations</th><th>First seen (UTC)</th><th>Last seen (UTC)</th><th>Investigation</th></tr></thead><tbody>
          {devices.map(d => <tr key={d.endpoint_id}><td>{d.hostname}<small className="global-endpoint">{d.endpoint_id}</small></td><td>{d.matching_events}</td><td>{format(d.first_seen)}</td><td>{format(d.last_seen)}</td><td><button className="btn" onClick={() => { setSelection({device: d, query: {...query, endpoint_id: d.endpoint_id}}); const next = new URLSearchParams(params); next.set('device', d.endpoint_id); setParams(next, {replace: true}); }}>Investigate file activity</button></td></tr>)}
        </tbody></table></div>
        {!devices.length && <p>No matches in indexed evidence for this time range. This does not establish that the file is absent.</p>}
        {data.next_cursor && <button className="btn" disabled={busy} onClick={() => setRequest({...query, cursor: data.next_cursor})}>Load more devices</button>}
      </>}
    </section>
    {selection && <section aria-label="Matching device investigation"><h2>{selection.device.hostname} — matching file evidence</h2><button className="btn" onClick={() => { setSelection(null); savedDevice.current = null; const next = new URLSearchParams(params); next.delete('device'); setParams(next, {replace: true}); }}>Close device investigation</button><FileEvidence key={`${selection.device.endpoint_id}:${JSON.stringify(selection.query)}`} endpointId={selection.device.endpoint_id} computers={[selection.device]} indexSearch={selection.query} /></section>}
  </>;
}
