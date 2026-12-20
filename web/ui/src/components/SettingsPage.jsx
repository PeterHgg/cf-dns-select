import { useEffect, useState } from 'react';
import { api } from '../api';
import { toast } from '../Toast';

export default function SettingsPage() {
  const [cfg, setCfg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [tls, setTls] = useState({ enabled: false, listen: '0.0.0.0:18443', cert: '', key: '', status: '未配置', source: '未配置', days_left: 0 });
  const [acme, setAcme] = useState({ domain: '', email: '', apiBase: 'https://auth.acme-dns.io', cname: '', configured: false });
  useEffect(() => { api('/api/config').then(setCfg).catch(e => setError(e.message)); api('/api/tls').then(r => setTls(t => ({ ...t, ...r, enabled: !!r.enabled, listen: r.listen || t.listen }))).catch(() => {}); api('/api/acme').then(setAcme).catch(() => {}); }, []);
  const update = (key, value) => setCfg(c => ({ ...c, [key]: value }));
  const save = async () => {
    setBusy(true); setError('');
    try { await api('/api/config', { method: 'POST', body: JSON.stringify({ interval_minutes: Number(cfg.interval_minutes), run_on_start: !!cfg.run_on_start, test_count: Number(cfg.test_count), ping_times: Number(cfg.ping_times), routines: Number(cfg.routines), disable_download: !!cfg.disable_download, test_ipv6: !!cfg.test_ipv6 }) }); toast('测速设置已保存'); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const saveTLS = async () => { setBusy(true); setError(''); try { const r = await api('/api/tls', { method: 'POST', body: JSON.stringify({ enabled: true, listen: tls.listen, cert_pem: tls.cert, key_pem: tls.key }) }); setTls(t => ({ ...t, enabled: true })); toast('HTTPS 已保存；重启程序后生效'); } catch (e) { setError(e.message); } finally { setBusy(false); } };
  const disableTLS = async () => { try { await api('/api/tls', { method: 'POST', body: JSON.stringify({ enabled: false }) }); setTls(t => ({ ...t, enabled: false })); toast('HTTPS 已关闭'); } catch (e) { setError(e.message); } };
  if (!cfg) return <div className="card">{error || '加载中…'}</div>;
  return <div className="card">
    <h2>测速与守护设置</h2>
    <p className="card-sub">定时任务只负责为透传规则重新扫描 Cloudflare 候选并进行真实握手选线。</p>
    <div className="form-grid">
      <label>自动测速间隔（分钟）<input type="number" min="0" value={cfg.interval_minutes ?? 60} onChange={e => update('interval_minutes', e.target.value)} /></label>
      <label>每个候选延迟次数<input type="number" min="1" value={cfg.ping_times ?? 4} onChange={e => update('ping_times', e.target.value)} /></label>
      <label>测速并发数<input type="number" min="1" value={cfg.routines ?? 200} onChange={e => update('routines', e.target.value)} /></label>
      <label>下载测速数量<input type="number" min="1" value={cfg.test_count ?? 10} onChange={e => update('test_count', e.target.value)} /></label>
      <label className="check-row"><input type="checkbox" checked={!!cfg.run_on_start} onChange={e => update('run_on_start', e.target.checked)} />启动时自动测速</label>
      <label className="check-row"><input type="checkbox" checked={!!cfg.disable_download} onChange={e => update('disable_download', e.target.checked)} />禁用下载测速（只看延迟/丢包）</label>
      <label className="check-row"><input type="checkbox" checked={!!cfg.test_ipv6} onChange={e => update('test_ipv6', e.target.checked)} />同时扫描 IPv6 候选</label>
    </div>
    <p className="hint">填 0 可关闭定时测速；手动测速仍可在状态页执行。保存后只影响新连接，不会强制中断已有连接。</p>
    <div className="actions"><button className="btn-primary" disabled={busy} onClick={save}>{busy ? '保存中…' : '保存设置'}</button>{error && <span className="badge err">{error}</span>}</div>
    <hr />
    <h2>面板 HTTPS</h2>
    <div className={'tls-summary ' + (tls.status === 'active' ? 'active' : 'warning')}>
      <div className="tls-summary-head"><span className="tls-dot" /> <strong>{tls.status === 'active' ? 'HTTPS 已启用' : tls.status === 'error' ? '证书异常' : 'HTTPS 未配置'}</strong><span className="badge">{tls.source}</span></div>
      {tls.status === 'active' ? <div className="tls-grid"><div><small>证书域名</small><b>{tls.domain || '—'}</b></div><div><small>签发机构</small><b>{tls.issuer || '—'}</b></div><div><small>申请/生效时间</small><b>{tls.not_before ? new Date(tls.not_before).toLocaleString('zh-CN', { hour12: false }) : '—'}</b></div><div><small>到期时间</small><b>{tls.not_after ? new Date(tls.not_after).toLocaleString('zh-CN', { hour12: false }) : '—'}</b></div><div><small>剩余有效期</small><b className={tls.days_left < 30 ? 'danger-text' : 'ok-text'}>{tls.days_left} 天</b></div><div><small>监听地址</small><b className="mono">{tls.listen}</b></div></div> : <p className="card-sub">尚未检测到有效证书。导入证书或使用下方 acme-dns 自动申请。</p>}
    </div>
    <p className="card-sub">导入 PEM 格式证书和私钥。面板会校验证书有效期与私钥匹配，并在程序重启后监听 HTTPS 地址。</p>
    <div className="form-grid">
      <label>HTTPS 监听地址<input value={tls.listen} onChange={e => setTls(t => ({ ...t, listen: e.target.value }))} placeholder="0.0.0.0:18443" /></label>
      <label>证书 PEM<textarea rows="6" value={tls.cert} onChange={e => setTls(t => ({ ...t, cert: e.target.value }))} placeholder="-----BEGIN CERTIFICATE-----" /></label>
      <label>私钥 PEM<textarea rows="6" value={tls.key} onChange={e => setTls(t => ({ ...t, key: e.target.value }))} placeholder="-----BEGIN PRIVATE KEY-----" /></label>
    </div>
    <div className="actions"><button className="btn-primary" disabled={busy || !tls.cert || !tls.key} onClick={saveTLS}>导入并启用 HTTPS</button>{tls.enabled && <button className="btn-ghost" onClick={disableTLS}>关闭 HTTPS</button>}</div>
    <hr />
    <h2>Let's Encrypt / acme-dns</h2>
    <p className="card-sub">首次注册会生成一个专用验证域名。请先在域名 DNS 中创建显示的 CNAME，再申请证书。面板不会保存或显示 acme-dns 密码。</p>
    <div className="form-grid"><label>证书域名<input value={acme.domain} onChange={e => setAcme(a => ({ ...a, domain: e.target.value }))} placeholder="vip.example.com" /></label><label>联系邮箱<input value={acme.email} onChange={e => setAcme(a => ({ ...a, email: e.target.value }))} placeholder="用于 ACME 账户" /></label><label>acme-dns 地址<input value={acme.apiBase} onChange={e => setAcme(a => ({ ...a, apiBase: e.target.value }))} /></label></div>
    <div className="actions"><button className="btn-ghost" disabled={busy || !acme.domain} onClick={async () => { setBusy(true); try { const r = await api('/api/acme', { method: 'POST', body: JSON.stringify({ action: 'register', domain: acme.domain, email: acme.email, api_base: acme.apiBase }) }); setAcme(a => ({ ...a, ...r, configured: true })); toast('已注册，请先创建 CNAME'); } catch(e) { setError(e.message); } finally { setBusy(false); } }}>注册 acme-dns</button><button className="btn-primary" disabled={busy || !acme.configured} onClick={async () => { setBusy(true); try { await api('/api/acme', { method: 'POST', body: JSON.stringify({ action: 'issue' }) }); toast('证书申请成功'); } catch(e) { setError(e.message); } finally { setBusy(false); } }}>申请证书</button></div>
    {acme.cname && <p className="hint">请创建：<code>_acme-challenge.{acme.domain}</code> CNAME <code>{acme.cname}</code></p>}
  </div>;
}
