import { useEffect, useRef, useState } from 'react';
import { api } from '../api';
import './TrafficPage.css';

const speed = v => v == null ? '—' : v.toLocaleString('zh-CN', { maximumFractionDigits: 2 });
const labels = ['下载', '上传'];
function formatBytes(bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (bytes >= 1000 && i < units.length - 1) { bytes /= 1000; i++; }
  return [speed(bytes), units[i]];
}
const clock = t => new Date(t).toLocaleTimeString('zh-CN', { hour12: false });
const windowOptions = [5, 15, 60];

function Trend({ points, labels, minutes, interval }) {
  const [cursor, setCursor] = useState(null);
  const svg = useRef(null);
  const [width, setWidth] = useState(680);
  const samples = points.filter(p => p.rate);
  const hasSamples = samples.length > 0;
  useEffect(() => {
    if (!hasSamples) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(235, entry.contentRect.width)));
    observer.observe(svg.current);
    return () => observer.disconnect();
  }, [hasSamples]);
  if (!hasSamples) return <p className="traffic-empty">暂无速率样本，等待下一次采样。</p>;
  const w = width, h = 215, left = 44, right = 52, top = 22, bottom = 29;
  const end = points.at(-1).time, start = end - minutes * 60_000;
  const ceiling = Math.max(1, ...samples.flatMap(p => p.rate));
  const power = 10 ** Math.floor(Math.log10(ceiling));
  const scale = Math.ceil(ceiling / power * 2) / 2 * power;
  const x = t => left + (w - left - right) * (t - start) / (end - start);
  const y = v => h - bottom - (h - bottom - top) * v / scale;
  const segments = [0, 1].map(i => {
    let last;
    return points.map(p => {
      if (!p.rate) { last = undefined; return ''; }
      const gap = last === undefined || p.time - last > 2 * interval * 1000;
      last = p.time;
      return `${gap ? 'M' : 'L'}${x(p.time)} ${y(p.rate[i])}`;
    }).join(' ');
  });
  const i = cursor == null ? null : Math.min(cursor, samples.length - 1);
  const active = i == null ? null : samples[i];
  const tail = samples.at(-1);
  const labelY = tail.rate.map(y);
  if (Math.abs(labelY[0] - labelY[1]) < 16) {
    const lower = labelY[0] > labelY[1] ? 0 : 1;
    labelY[1 - lower] = Math.max(top - 8, labelY[lower] - 16);
    labelY[lower] = Math.max(labelY[lower], labelY[1 - lower] + 16);
  }
  return <>
    <div className="traffic-legend">{labels.map((label, j) => <span key={label}><i className={`traffic-key trace-${j}`} />{label}</span>)}</div>
    <svg ref={svg} className="traffic-svg" viewBox={`0 0 ${w} ${h}`} role="group" aria-label="速率趋势，左右方向键查看样本" tabIndex={0}
      onPointerMove={e => {
        const pos = new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.current.getScreenCTM().inverse());
        let best = 0;
        for (let j = 1; j < samples.length; j++) if (Math.abs(x(samples[j].time) - pos.x) < Math.abs(x(samples[best].time) - pos.x)) best = j;
        setCursor(best);
      }} onPointerLeave={() => setCursor(null)} onFocus={() => setCursor(samples.length - 1)} onBlur={() => setCursor(null)}
      onKeyDown={e => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
        e.preventDefault();
        setCursor(e.key === 'Home' ? 0 : e.key === 'End' ? samples.length - 1 : Math.max(0, Math.min(samples.length - 1, (i ?? samples.length - 1) + (e.key === 'ArrowLeft' ? -1 : 1))));
      }}>
      <text x={left} y={12}>Mbps</text>
      {[0, .25, .5, .75, 1].map(f => <g key={f}>
        <line className="traffic-grid" x1={left} x2={w - right} y1={y(scale * f)} y2={y(scale * f)} />
        <text x={left - 7} y={y(scale * f) + 4} textAnchor="end">{speed(scale * f)}</text>
      </g>)}
      {[start, (start + end) / 2, end].map(t => <text key={t} x={x(t)} y={h - 7} textAnchor="middle">{clock(t)}</text>)}
      {segments.map((d, j) => <g key={j} className={`trace-${j}`}>
        <path className="traffic-line" d={d} />
        <circle className="traffic-dot" cx={x(tail.time)} cy={y(tail.rate[j])} r={j === 0 ? 6 : 3.5} />
        <text x={w - right + 7} y={labelY[j] + 4}>{labels[j].slice(-2)}</text>
      </g>)}
      {active && <g aria-hidden="true">
        <line className="traffic-crosshair" x1={x(active.time)} x2={x(active.time)} y1={top} y2={h - bottom} />
        {active.rate.map((v, j) => <circle key={j} className={`traffic-dot trace-${j}`} cx={x(active.time)} cy={y(v)} r={j === 0 ? 6 : 3.5} />)}
      </g>}
    </svg>
    <div className="traffic-readout" role="status">{active ? <><time>{clock(active.time)}</time>{active.rate.map((v, j) => <span key={j}>{labels[j]} <strong>{speed(v)}</strong> Mbps</span>)}</> : '移动指针或用方向键查看每个样本'}</div>
  </>;
}

export default function TrafficPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [sourceID, setSourceID] = useState('all');
  const [minutes, setMinutes] = useState(15);
  const [table, setTable] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function refresh() {
      try {
        const d = await api(`/api/traffic?source=${encodeURIComponent(sourceID)}`, { signal: controller.signal, cache: 'no-store' });
        if (d.error) throw new Error(d.error);
        if (!controller.signal.aborted) {
          setData(d);
          setError('');
          if (d.source !== sourceID) setSourceID(d.source);
        }
      } catch (e) {
        if (!controller.signal.aborted) setError(e.message);
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(refresh, 5000);
      }
    }
    refresh();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [sourceID]);

  const sources = data?.sources || [];
  const source = sources.find(s => s.id === sourceID && s.id === data?.source);
  const [transfer, unit] = formatBytes(source?.transfer_bytes);
  const end = data?.points?.at(-1)?.time ?? 0;
  const points = (data?.points || []).filter(p => p.time >= end - minutes * 60_000);
  const latest = points.at(-1)?.rate;
  const valid = points.filter(p => p.rate);
  const peak = labels.map((_, j) => valid.length ? Math.max(...valid.map(p => p.rate[j])) : null);

  return <div className="page active traffic-page">
    <header className="page-header"><h1>流量监控</h1><p>只统计客户端经这台 VPS 透传到 Cloudflare / xcdn 的业务流量，不包含其他服务，也不主动测速。</p></header>
    <div className="traffic-filters">
      <label>时间范围 <select value={minutes} onChange={e => setMinutes(Number(e.target.value))}>{windowOptions.map(m => <option key={m} value={m}>近 {m} 分钟</option>)}</select></label>
      <label>统计对象 <select aria-label="统计对象" value={sourceID} disabled={!sources.length} onChange={e => setSourceID(e.target.value)}>
        {!sources.length && <option value="all">透传服务合计</option>}
        {sources.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
      </select></label>
      <button type="button" aria-pressed={table} onClick={() => setTable(v => !v)}>{table ? '查看趋势' : '查看数据表'}</button>
    </div>
    {error && <p className="traffic-status" role="alert">刷新失败：{error}{data && '；暂显示上次样本。'}</p>}
    {!source && !error && <p className="traffic-status">正在读取监控数据…</p>}
    {source && sources.length === 1 && <p className="traffic-status">当前没有配置透传规则。</p>}
    {source && <>
      <section className="card" aria-label="速率摘要">
        <div className="stat-row">
          {labels.map((label, j) => <div className="stat" key={label}><div className="label">当前{label}</div><div className="value">{speed(latest?.[j])} <small>Mbps</small></div><div className="label">区间峰值：{speed(peak[j])} Mbps</div></div>)}
          <div className="stat"><div className="label">累计透传流量</div><div className="value">{transfer} <small>{unit}</small></div><div className="label">{source.id === 'all' ? '自服务启动' : '自本次启动或添加规则'} · 下载 + 上传</div></div>
          <div className="stat"><div className="label">当前转发连接</div><div className="value">{source.connections}</div><div className="label">TCP 连接数，不是人数</div></div>
        </div>
      </section>
      <section className="card" aria-label="速率明细">
        <h2>带宽趋势</h2>
        <p className="card-sub">{source.name} · 每 {data.interval_seconds} 秒平均 · {end ? `最后样本 ${clock(end)}` : '等待采样'}</p>
        {table ? <div className="traffic-table" tabIndex={0} aria-label="带宽数据表"><table>
          <thead><tr><th scope="col">采样时间</th>{labels.map(label => <th scope="col" key={label}>{label} (Mbps)</th>)}</tr></thead>
          <tbody>{points.slice().reverse().map(p => <tr key={p.time}><td>{clock(p.time)}</td><td>{speed(p.rate?.[0])}</td><td>{speed(p.rate?.[1])}</td></tr>)}</tbody>
        </table></div> : <Trend key={`${source.id}-${minutes}`} points={points} labels={labels} minutes={minutes} interval={data.interval_seconds} />}
      </section>
      <p className="traffic-note">下载：Cloudflare → VPS → 客户端；上传：客户端 → VPS → Cloudflare。只统计已转发的 TLS 字节，含协议开销及经过透传规则的测试流量。</p>
      <p className="traffic-note">区间峰值是所选时段内最高的采样均速，不是线路带宽上限。最多保留最近 1 小时的趋势；服务重启清空趋势和累计流量。</p>
    </>}
  </div>;
}
