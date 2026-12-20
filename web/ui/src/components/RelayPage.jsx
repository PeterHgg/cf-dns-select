import { useEffect, useRef, useState } from 'react';
import { api } from '../api';
import { toast } from '../Toast';

function probeSettings({ port, domain, probe_mode, probe_path, probe_host }) {
  return {
    port: Number(port), domain,
    probe_mode: probe_mode || '',
    probe_path: probe_mode ? probe_path || '' : '',
    probe_host: probe_mode ? probe_host || '' : '',
  };
}

function RouteResult({ route, state }) {
  const settings = probeSettings(route);
  const matches = saved => Object.entries(probeSettings(saved)).every(([key, value]) => settings[key] === value);
  if (!state.routes.some(matches)) return <p className="hint">规则尚未保存</p>;
  const selection = state.selections?.find(({ route: tested }) => matches(tested));
  const candidates = selection ? selection.candidates : state.candidates;
  const primary = candidates?.[0];
  if (!selection) {
    return <p className="hint">{settings.probe_mode ? '未有握手结果 · 暂用通用优选：' : '通用优选：'}{primary || '暂无可用 IP，请运行测速'}</p>;
  }
  const passed = selection.results.some(r => r.success === r.attempts);
  return (
    <div className="hint">
      <p>规则首选 IP：{primary || '暂无可用 IP'}{candidates?.length > 1 ? ` · ${candidates.length - 1} 个连接备选` : ''}</p>
      <p>最近握手测速：{new Date(selection.tested_at).toLocaleString()}{!passed ? ' · 无候选全部通过，未切换线路' : ''}</p>
      {!!selection.results.length && <ul>
        {selection.results.map(r => <li key={r.ip}>{r.ip}：{r.success}/{r.attempts} 次成功{r.success ? `，成功样本中位耗时 ${r.median_ms} ms` : ''}</li>)}
      </ul>}
    </div>
  );
}

export default function RelayPage() {
  const [state, setState] = useState(null);
  const [routes, setRoutes] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [checks, setChecks] = useState({});
  const [checking, setChecking] = useState(false);
  const nextId = useRef(0);
  const withIds = items => items.map(route => ({ ...route, id: nextId.current++ }));

  const load = async () => {
    setBusy(true);
    setError('');
    try {
      const data = await api('/api/relay');
      if (data.error) throw new Error(data.error);
      setState(data);
      setRoutes(withIds(data.routes));
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  useEffect(() => { load(); }, []);

  const checkDomain = async route => {
    setChecking(true); setError('');
    try { const result = await api('/api/domain-check', { method: 'POST', body: JSON.stringify({ domain: route.domain }) }); setChecks(c => ({ ...c, [route.id]: result })); if (!result.is_cloudflare) setError(result.error || '目标域名未通过 Cloudflare 检测'); }
    catch (e) { setError(e.message); } finally { setChecking(false); }
  };

  const save = async e => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const payload = routes.map(probeSettings);
      const data = await api('/api/relay', { method: 'PUT', body: JSON.stringify({ routes: payload }) });
      if (data.error) throw new Error(data.error);
      setState(data);
      setRoutes(withIds(data.routes));
      toast('透传规则已生效');
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  const update = (id, change) => setRoutes(routes.map(route => route.id === id ? { ...route, ...change } : route));
  return (
    <div className="card">
      <h2>TCP 透传</h2>
      <div className="card-sub">手动填写入口端口和目标域名。同一个端口可以添加多条规则，按 TLS SNI 匹配域名，再转往 VPS 测出的 Cloudflare IP:443。</div>
      <p className="hint">先检测目标域名确实由 Cloudflare CDN 提供，再选择 HTTPS 或 WebSocket 握手并保存。每条规则单独比较真实握手。</p>
      {error && <p role="alert" className="badge err">{error}</p>}
      {!state ? <button className="btn-ghost" disabled={busy} onClick={load}>{busy ? '加载中…' : '重新加载'}</button> : (
        <form onSubmit={save}>
          <fieldset disabled={busy} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
            {routes.map(route => (
              <div key={route.id} style={{ marginBottom: 16 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                  <label>入口端口 <input required type="number" min="1" max="65535" step="1" placeholder="13570" value={route.port} onChange={e => update(route.id, { port: e.target.value })} /></label>
                  <input required aria-label="目标域名" type="text" placeholder="cdn.example.com" value={route.domain} onChange={e => { update(route.id, { domain: e.target.value }); setChecks(c => ({ ...c, [route.id]: undefined })); }} />
                  <button type="button" className="btn-ghost" disabled={checking || !route.domain} onClick={() => checkDomain(route)}>{checking ? '检测中…' : '检测 Cloudflare'}</button>
                  {checks[route.id]?.is_cloudflare && <span className="badge ok">Cloudflare CDN</span>}
                  <label>优选方式 <select value={route.probe_mode || ''} onChange={e => update(route.id, { probe_mode: e.target.value })}>
                    <option value="">请选择握手方式</option>
                    <option value="https">HTTPS 握手</option>
                    <option value="websocket">WebSocket 握手</option>
                  </select></label>
                  {route.probe_mode && <>
                    <label>请求路径 <input required={route.probe_mode === 'websocket'} placeholder={route.probe_mode === 'websocket' ? '/ws' : '/'} value={route.probe_path || ''} onChange={e => update(route.id, { probe_path: e.target.value })} /></label>
                    <label>HTTP Host <input placeholder="默认使用目标域名" value={route.probe_host || ''} onChange={e => update(route.id, { probe_host: e.target.value })} /></label>
                  </>}
                  <button type="button" className="btn-ghost" onClick={() => setRoutes(routes.filter(item => item.id !== route.id))}>移除</button>
                </div>
                <RouteResult route={route} state={state} />
              </div>
            ))}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="btn-ghost" onClick={() => setRoutes([...routes, ...withIds([{ port: '', domain: '' }])])}>添加规则</button>
              <button type="submit" className="btn-primary">保存并应用</button>
            </div>
          </fieldset>
        </form>
      )}
      <p className="hint">新增公网端口时，需在 VPS 防火墙和云安全组放行对应的 TCP 端口。建议沿用 13570 等非标准端口，不使用 80 或 443。</p>
      <p className="hint">Clash：server 填 VPS 地址，port 填入口端口；servername（Trojan 用 sni）和 WS Host 填目标域名。凭据、TLS 和 WebSocket 路径保持原样。</p>
    </div>
  );
}
