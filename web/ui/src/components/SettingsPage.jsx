import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { toast } from '../Toast';

function StatusPill({ tone = 'muted', children }) {
  return <span className={`settings-pill ${tone}`}><i aria-hidden="true" />{children}</span>;
}

function Metric({ label, value, mono = false, tone = '' }) {
  return <div className="cert-metric">
    <span>{label}</span>
    <strong className={`${mono ? 'mono ' : ''}${tone}`}>{value || '—'}</strong>
  </div>;
}

function SectionHeading({ eyebrow, title, description, action }) {
  return <div className="settings-section-head">
    <div>
      {eyebrow && <div className="settings-eyebrow">{eyebrow}</div>}
      <h2>{title}</h2>
      {description && <p>{description}</p>}
    </div>
    {action}
  </div>;
}

function SettingsPage() {
  const [cfg, setCfg] = useState(null);
  const [tls, setTls] = useState({ enabled: false, listen: '0.0.0.0:18443', status: '未配置', source: '未配置', days_left: 0 });
  const [acme, setAcme] = useState({ domain: '', email: '', apiBase: 'https://auth.acme-dns.io', cname: '', configured: false });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [showImport, setShowImport] = useState(false);
  const [cert, setCert] = useState('');
  const [key, setKey] = useState('');

  const refresh = async () => {
    const [config, tlsInfo, acmeInfo] = await Promise.all([
      api('/api/config'),
      api('/api/tls'),
      api('/api/acme'),
    ]);
    setCfg(config);
    setTls(t => ({ ...t, ...tlsInfo, enabled: !!tlsInfo.enabled, listen: tlsInfo.listen || t.listen }));
    setAcme(a => ({ ...a, ...acmeInfo }));
  };

  useEffect(() => {
    refresh().catch(e => setError(e.message));
  }, []);

  const update = (keyName, value) => setCfg(c => ({ ...c, [keyName]: value }));
  const saveScanner = async () => {
    setBusy(true); setError('');
    try {
      await api('/api/config', { method: 'POST', body: JSON.stringify({
        interval_minutes: Number(cfg.interval_minutes),
        run_on_start: !!cfg.run_on_start,
        test_count: Number(cfg.test_count),
        ping_times: Number(cfg.ping_times),
        routines: Number(cfg.routines),
        disable_download: !!cfg.disable_download,
        test_ipv6: !!cfg.test_ipv6,
      }) });
      toast('测速策略已保存');
      await refresh();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const saveTLS = async () => {
    setBusy(true); setError('');
    try {
      await api('/api/tls', { method: 'POST', body: JSON.stringify({ enabled: true, listen: tls.listen, cert_pem: cert, key_pem: key }) });
      toast('证书已导入，重启后启用 HTTPS');
      setShowImport(false); setCert(''); setKey(''); await refresh();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const disableTLS = async () => {
    setBusy(true); setError('');
    try { await api('/api/tls', { method: 'POST', body: JSON.stringify({ enabled: false }) }); toast('面板 HTTPS 已关闭'); await refresh(); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const registerAcme = async () => {
    setBusy(true); setError('');
    try {
      const result = await api('/api/acme', { method: 'POST', body: JSON.stringify({ action: 'register', domain: acme.domain, email: acme.email, api_base: acme.apiBase }) });
      setAcme(a => ({ ...a, ...result, configured: true }));
      toast('acme-dns 已注册，请创建验证 CNAME');
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const issueAcme = async () => {
    setBusy(true); setError('');
    try { await api('/api/acme', { method: 'POST', body: JSON.stringify({ action: 'issue' }) }); toast('证书申请成功'); await refresh(); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const certStatus = tls.status === 'active' ? 'active' : tls.status === 'error' ? 'error' : 'idle';
  const certStatusText = certStatus === 'active' ? '证书正常' : certStatus === 'error' ? '证书异常' : '尚未配置';
  const expiryText = tls.not_after ? new Date(tls.not_after).toLocaleDateString('zh-CN') : '—';
  const sourceText = tls.source === '手动导入' ? '手动导入' : tls.source || '未配置';
  const renewalText = tls.auto_renew ? '自动续期已开启' : '未启用自动续期';
  const hasAcmeCname = !!acme.cname;
  const scannerSummary = useMemo(() => {
    if (!cfg) return '';
    return `${cfg.interval_minutes || 0} 分钟 · ${cfg.disable_download ? '延迟模式' : '延迟 + 下载'}`;
  }, [cfg]);

  if (!cfg) return <div className="page active settings-page"><div className="settings-loading">{error || '正在加载设置…'}</div></div>;

  return <div className="page active settings-page">
    <header className="page-header settings-page-header">
      <div><div className="settings-eyebrow">CONTROL CENTER</div><h1>设置</h1><p>集中管理测速策略、面板证书和自动续期。</p></div>
      {error && <span className="badge err" role="alert">{error}</span>}
    </header>

    <section className={`certificate-hero ${certStatus}`} aria-label="证书概览">
      <div className="certificate-hero-top">
        <div className="certificate-title-wrap">
          <div className={`certificate-icon ${certStatus}`} aria-hidden="true">TLS</div>
          <div><div className="settings-eyebrow">PANEL HTTPS</div><h2>{tls.domain || '面板证书'}</h2><StatusPill tone={certStatus}>{certStatusText}</StatusPill></div>
        </div>
        <div className="certificate-actions">
          <button className="btn-ghost" onClick={() => refresh().catch(e => setError(e.message))}>刷新状态</button>
          {tls.enabled && <button className="btn-danger" onClick={disableTLS} disabled={busy}>关闭 HTTPS</button>}
        </div>
      </div>
      <div className="certificate-metrics">
        <Metric label="证书来源" value={sourceText} />
        <Metric label="签发机构" value={tls.issuer} />
        <Metric label="到期时间" value={expiryText} />
        <Metric label="剩余有效期" value={tls.days_left != null ? `${tls.days_left} 天` : '—'} tone={tls.days_left < 30 ? 'danger-text' : 'ok-text'} />
        <Metric label="监听地址" value={tls.listen} mono />
        <Metric label="续期状态" value={renewalText} tone={tls.auto_renew ? 'ok-text' : ''} />
      </div>
      <div className="certificate-hero-foot">{tls.auto_renew ? '面板会定期检查证书，并在到期前通过 acme-dns 自动续期。' : '可以导入现有 PEM 证书，或在下方配置 acme-dns 自动申请。'}</div>
    </section>

    <div className="settings-grid">
      <section className="settings-card">
        <SectionHeading eyebrow="SCANNER" title="测速策略" description="控制 Cloudflare 候选扫描和透传规则重选线。" action={<span className="settings-summary">{scannerSummary}</span>} />
        <div className="settings-form-grid">
          <label>自动测速间隔（分钟）<input type="number" min="0" value={cfg.interval_minutes ?? 60} onChange={e => update('interval_minutes', e.target.value)} /></label>
          <label>延迟测试次数<input type="number" min="1" value={cfg.ping_times ?? 4} onChange={e => update('ping_times', e.target.value)} /></label>
          <label>测速并发数<input type="number" min="1" value={cfg.routines ?? 200} onChange={e => update('routines', e.target.value)} /></label>
          <label>下载测速数量<input type="number" min="1" value={cfg.test_count ?? 10} onChange={e => update('test_count', e.target.value)} /></label>
        </div>
        <div className="settings-options">
          <label className="settings-check"><input type="checkbox" checked={!!cfg.run_on_start} onChange={e => update('run_on_start', e.target.checked)} /><span><b>启动时测速</b><small>程序启动后自动扫描候选</small></span></label>
          <label className="settings-check"><input type="checkbox" checked={!!cfg.disable_download} onChange={e => update('disable_download', e.target.checked)} /><span><b>仅延迟模式</b><small>关闭下载测速，减少探测流量</small></span></label>
          <label className="settings-check"><input type="checkbox" checked={!!cfg.test_ipv6} onChange={e => update('test_ipv6', e.target.checked)} /><span><b>扫描 IPv6</b><small>将 IPv6 候选加入选线</small></span></label>
        </div>
        <div className="settings-card-foot"><span className="settings-help">填 0 可关闭自动测速；手动测速仍可在状态页执行。</span><button className="btn-primary" disabled={busy} onClick={saveScanner}>{busy ? '保存中…' : '保存策略'}</button></div>
      </section>

      <section className="settings-card">
        <SectionHeading eyebrow="CERTIFICATE" title="导入证书" description="替换面板当前使用的 PEM 证书。" action={<StatusPill tone={certStatus}>{certStatusText}</StatusPill>} />
        <div className="settings-form-grid single">
          <label>HTTPS 监听地址<input value={tls.listen} onChange={e => setTls(t => ({ ...t, listen: e.target.value }))} placeholder="0.0.0.0:18443" /></label>
        </div>
        <details className="advanced-panel" open={showImport} onToggle={e => setShowImport(e.currentTarget.open)}>
          <summary>展开 PEM 证书和私钥导入</summary>
          <div className="advanced-content">
            <label>证书 PEM<textarea rows="6" value={cert} onChange={e => setCert(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" /></label>
            <label>私钥 PEM<textarea rows="6" value={key} onChange={e => setKey(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" /></label>
            <div className="settings-card-foot"><span className="settings-help">证书会先校验格式、有效期和私钥匹配关系。</span><button className="btn-primary" disabled={busy || !cert || !key} onClick={saveTLS}>导入并启用</button></div>
          </div>
        </details>
      </section>

      <section className="settings-card acme-card">
        <SectionHeading eyebrow="AUTOMATION" title="ACME 自动续期" description="使用 acme-dns 的 DNS-01 验证申请 Let's Encrypt 证书。" action={acme.configured ? <StatusPill tone="active">已配置</StatusPill> : <StatusPill>未配置</StatusPill>} />
        <div className="settings-form-grid">
          <label>证书域名<input value={acme.domain} onChange={e => setAcme(a => ({ ...a, domain: e.target.value }))} placeholder="vip.example.com" /></label>
          <label>联系邮箱<input value={acme.email} onChange={e => setAcme(a => ({ ...a, email: e.target.value }))} placeholder="用于 ACME 账户" /></label>
        </div>
        <label className="settings-field-wide">acme-dns 地址<input value={acme.apiBase} onChange={e => setAcme(a => ({ ...a, apiBase: e.target.value }))} /></label>
        {hasAcmeCname && <div className="dns-instruction"><div className="dns-instruction-title">需要创建一次 DNS 委托</div><div className="dns-row"><span>记录名</span><code>_acme-challenge.{acme.domain}</code></div><div className="dns-row"><span>类型</span><b>CNAME</b></div><div className="dns-row"><span>目标</span><code>{acme.cname}</code></div></div>}
        <div className="settings-card-foot"><span className="settings-help">{hasAcmeCname ? '创建 CNAME 并等待 DNS 生效后，再申请证书。' : '注册后会生成一次性的 CNAME 目标。'}</span><div className="button-group"><button className="btn-ghost" disabled={busy || !acme.domain} onClick={registerAcme}>注册 acme-dns</button><button className="btn-primary" disabled={busy || !acme.configured} onClick={issueAcme}>申请 / 续期证书</button></div></div>
      </section>
    </div>
  </div>;
}

export default SettingsPage;
