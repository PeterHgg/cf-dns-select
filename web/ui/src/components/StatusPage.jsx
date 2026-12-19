import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { toast } from '../Toast';

export default function StatusPage() {
  const [snapshot, setSnapshot] = useState(null);
  const [error, setError] = useState('');
  const [domains, setDomains] = useState([]);
  const status = snapshot?.status || {};
  const running = !!status.running;

  const load = useCallback(async signal => {
    try {
      const r = await api('/api/status', { signal, cache: 'no-store' });
      if (!r.status) throw new Error(r.error || '状态数据不可用');
      if (!signal?.aborted) { setSnapshot(r); setError(''); }
    } catch (e) {
      if (!signal?.aborted) setError(e.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  // 闲时也刷新，以便看到定时任务或其他页面变更后的首选。
  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function refresh() {
      await load(controller.signal);
      if (!controller.signal.aborted) timer = setTimeout(refresh, running ? 1500 : 5000);
    }
    timer = setTimeout(refresh, running ? 1500 : 5000);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [running, load]);

  useEffect(() => {
    api('/api/domains/list').then(r => setDomains(r.domains || [])).catch(() => {});
  }, []);

  const runNow = async () => {
    try {
      const r = await api('/api/run', { method: 'POST' });
      toast(r.message || '已开始');
      setTimeout(load, 600);
    } catch (e) { toast(e.message, true); }
  };

  const results = status.results || [];
  const top3 = results.slice(0, 3);
  const primaries = snapshot?.relay_primaries || [];
  const savedIP = snapshot?.saved_best_ip;
  const savedTime = snapshot?.saved_result_time;
  const p = status.progress;

  // 状态页域名 chips（通配域名用绿色外框标识）
  const domainList = domains || [];

  return (
    <div className="page active" id="page-status">
      <div className="page-header">
        <h1>状态</h1>
      </div>

      {error && <p className="card-sub" role="alert">状态刷新失败：{error}{snapshot && '；暂显示上次读取的数据。'}</p>}
      {primaries.length > 0 && <section className="card">
        <h2>当前透传首选 IP</h2>
        <p className="card-sub">新连接优先尝试这些 IP。显示的是当前选路，不是实时测速。</p>
        <div className="stat-row">
          {primaries.map(r => <div className="stat" key={`${r.port}:${r.domain}`}>
            <div className="label">{r.port} · {r.domain}</div>
            <div className={'value mono' + (r.ip ? ' ok' : '')}>{r.ip || '无可用首选'}</div>
            <div className="label">
              {r.shared ? '沿用通用优选' : '按规则独立优选'}
              {r.probe && ` · ${r.probe.success}/${r.probe.attempts} 握手成功${r.probe.success > 0 ? ` · 中位 ${r.probe.median_ms} ms` : ''}`}
            </div>
            {r.tested_at && <div className="label">上次握手测速：{new Date(r.tested_at).toLocaleString('zh-CN', { hour12: false })}</div>}
          </div>)}
        </div>
      </section>}

      <div className="card">
        <h2>通用测速</h2>
        <div className="card-sub">{status.last_run_time ? '最近一轮测速：' + status.last_run_time : savedTime ? '上次保存：' + savedTime : snapshot ? '暂无测速结果' : '正在读取状态…'}</div>
        <div className="stat-row">
          {top3.length ? top3.map((r, i) => (
            <div className="stat" key={i}>
              <div className="label">#{i + 1} {i === 0 ? '最快 IP' : '候选'}</div>
              <div className={'value mono' + (i === 0 ? ' ok' : '')}>{r.ip}</div>
              <div className="label" style={{ marginTop: 4 }}>
                {r.delay_ms.toFixed(1)} ms · {r.speed_mbps.toFixed(2)} MB/s{r.colo ? ' · ' + r.colo : ''}
              </div>
            </div>
          )) : (
            <div className="stat">
              <div className="label">上次保存的通用最快 IP</div>
              <div className="value mono">{savedIP || '—'}</div>
              {savedIP && status.last_run_time && savedTime && <div className="label">结果保存于 {savedTime}</div>}
            </div>
          )}
        </div>
        <div className="actions">
          <button className="btn-primary" disabled={running} onClick={runNow}>
            {running ? '正在测速' : '立即测速'}
          </button>
          <span style={{ color: 'var(--err)', fontSize: 12.5 }}>{status.last_error || ''}</span>
        </div>
        <div className={'progress-wrap' + (running ? ' show' : '')}>
          <div className="progress-track">
            <div
              className={'progress-fill' + (p && p.total > 0 ? '' : ' indeterminate')}
              style={p && p.total > 0 ? { width: Math.round(p.current / p.total * 100) + '%' } : undefined}
            />
          </div>
          <div className="progress-text">
            <span>{p ? (p.phase_label || p.phase) : '—'}</span>
            <span>
              {p && p.total > 0
                ? p.current + ' / ' + p.total + '（' + Math.round(p.current / p.total * 100) + '%）'
                : p && p.current > 0 ? p.current + ' 已完成' : '—'}
            </span>
          </div>
          <div className="progress-detail">{p && p.detail ? '正在测试：' + p.detail : ''}</div>
        </div>
      </div>

      <div className="card">
        <h2>已配置域名</h2>
        <div className="card-sub">以下域名由 Cloudflare 边缘节点提供服务，配置的 DNS 服务实例将为用户解析最快响应的 IP</div>
        {domainList.length ? (
          <div className="domains-wrap">
            {domainList.map(d => (
              <span
                key={d.domain}
                className={'domain-chip' + (d.wildcard ? ' wildcard' : '')}
              >
                {d.domain}
              </span>
            ))}
          </div>
        ) : (
          <span className="hint">尚未配置任何域名</span>
        )}
      </div>
    </div>
  );
}
