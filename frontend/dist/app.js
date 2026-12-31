/* NetProbe 前端逻辑（原生 JS，无构建依赖） */
(() => {
  'use strict';

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&#34;', "'": '&#39;' }[c]));
  const App = () => window.go.main.App;
  const rt = window.runtime;
  const newId = (p) => p + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 7);
  const toNum = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : d; };

  if (!window.go || !window.go.main || !window.go.main.App) {
    document.body.innerHTML = '<div style="padding:40px;font-family:Microsoft YaHei">请通过 <b>NetProbe.exe</b> 启动本工具（当前页面不在桌面应用运行时中）。</div>';
    return;
  }

  const state = {
    version: '1.0.0',
    sysinfo: null,
    ping: { taskId: null, running: false, samples: [], summary: null, startedAt: 0, target: '', mode: 'icmp', port: 80 },
    sweep: { taskId: null, running: false, hosts: [], summary: null, subnet: '', startedAt: 0, results: {}, done: 0, online: 0, planTotal: 0, ipEls: null, selectedIp: '', groups: [], groupBySubnet: {}, ipGroup: {} },
    port: { taskId: null, running: false, results: [], summary: null, startedAt: 0, hosts: [], ports: [] },
    trace: { taskId: null, running: false, hops: [], summary: null, target: '', startedAt: 0 },
    loop: { taskId: null, running: false, summary: null, startedAt: 0, req: null, latest: {}, acc: {}, samples: 0, total: 0, sampleLog: [] },
    discover: { taskId: null, running: false, devices: {}, summary: null, startedAt: 0, dur: 8 },
    mtu: { taskId: null, running: false, steps: [], summary: null, target: '' },
    subnet: { res: null, inited: false },
    dns: { resp: null },
    http: { result: null },
    speed: { taskId: null, running: false, points: [], result: null, url: '', direction: 'down', startedAt: 0 },
    checkup: { result: null, running: false },
    localPorts: [],
    history: [],
    gwProbes: {},
    gwRunning: false,
    nicOpen: {},
    fingerprint: { taskId: null, running: false, results: [], summary: null, hosts: [], ports: [], startedAt: 0 },
    iperf: { taskId: null, running: false, ticks: [], summary: null, dir: 'bidi', host: '', port: 5201, srv: null, startedAt: 0 },
    patrol: { items: [], records: [], running: false, dataFile: '', loaded: false },
    nat: { running: false, result: null, stepStates: {} },
  };

  /* ============================ 通用 UI ============================ */
  let toastTimer = null;
  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
  }

  const PAGE_TITLES = {
    dashboard: '概览体检', ping: '连通测试', sweep: '网段扫描', discover: '设备发现', port: '端口测试', trace: '路由追踪', loop: '环路检测',
    mtu: 'MTU 探测', subnet: '子网计算器', dns: 'DNS 诊断', http: '网站 / TLS 检测', ports: '本机端口', speed: '宽带测速',
    fingerprint: '协议指纹探测', iperf: '内网吞吐（内嵌 iperf 引擎）', patrol: '关键设备定时巡检', nat: '公网出口与 NAT 检测',
    history: '测试记录', about: '关于',
  };
  let currentPage = 'dashboard';
  function showPage(name) {
    if (!PAGE_TITLES[name]) name = 'dashboard';
    currentPage = name;
    $$('.nav-item').forEach((n) => n.classList.toggle('active', n.dataset.page === name));
    $$('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + name));
    $('#pageTitle').textContent = PAGE_TITLES[name];
    if (name === 'dashboard' && state.sysinfo) nicRender();
    if (name === 'history') loadHistory();
    if (name === 'ports') loadPorts(false);
    if (name === 'sweep') {
      if (!$('#swSubnet').value && state.sysinfo && state.sysinfo.primaryCidr) $('#swSubnet').value = state.sysinfo.primaryCidr;
      swSyncLocalChips();
      swPreview();
    }
    if (name === 'ping') requestAnimationFrame(() => drawLineChart('ping'));
    if (name === 'speed') requestAnimationFrame(() => drawLineChart('sp'));
    if (name === 'loop') loopRenderAdapters();
    if (name === 'discover') dvRenderAdapters();
    if (name === 'subnet') snInit();
    if (name === 'fingerprint') fpOnShow();
    if (name === 'iperf') requestAnimationFrame(() => ipDrawChart());
    if (name === 'patrol') ptOnShow();
  }

  function lvlTag(l) { return ({ pass: 'ok', ok: 'ok', warn: 'warn', fail: 'bad', bad: 'bad', info: 'info' })[l] || 'muted'; }
  function lvlName(l) { return ({ pass: '通过', ok: '正常', warn: '告警', fail: '异常', bad: '异常', info: '信息' })[l] || '记录'; }
  function statusLabel(st) {
    return ({ ok: '成功', timeout: '超时', ttl_expired: 'TTL 过期', unreachable: '不可达', closed: '关闭/拒绝', refused: '拒绝', filtered: '超时/被过滤', open: '开放', error: '错误' })[st] || st || '—';
  }

  /* ============================ 折线图 ============================ */
  const charts = {
    ping: { canvas: null, points: [], color: '#2563eb', empty: '等待探测数据…', maxPoints: 360, axis: 'ms' },
    sp: { canvas: null, points: [], color: '#0ea5e9', empty: '等待测速数据…', maxPoints: 600, axis: 'Mbps' },
  };
  function niceMax(v) {
    if (!(v > 0)) return 10;
    const exp = Math.pow(10, Math.floor(Math.log10(v)));
    const f = v / exp;
    const nf = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
    return nf * exp;
  }
  function axisText(v) {
    if (v >= 100) return String(Math.round(v));
    if (v >= 10) return v.toFixed(0);
    return v.toFixed(1);
  }
  function drawLineChart(name) {
    const c = charts[name];
    if (!c || !c.canvas) return;
    const canvas = c.canvas;
    const cssH = parseInt(canvas.dataset.h || '210', 10);
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 600;
    const h = cssH;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.height = h + 'px';
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const pad = { l: 48, r: 16, t: 14, b: 24 };
    const iw = w - pad.l - pad.r;
    const ih = h - pad.t - pad.b;

    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(pad.l, pad.t, iw, ih);

    const all = c.points;
    const show = all.length > c.maxPoints ? all.slice(all.length - c.maxPoints) : all;
    let maxV = 0;
    for (const p of show) if (p.y != null && p.y > maxV) maxV = p.y;
    maxV = niceMax(maxV);

    // grid + y labels
    ctx.font = '11px Consolas, monospace';
    ctx.textBaseline = 'middle';
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ih * i) / 4;
      ctx.strokeStyle = i === 4 ? '#cbd5e1' : '#e2e8f0';
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(pad.l + iw, y);
      ctx.stroke();
      ctx.fillStyle = '#94a3b8';
      ctx.textAlign = 'right';
      ctx.fillText(axisText(maxV * (4 - i) / 4), pad.l - 6, y);
    }
    if (!show.length) {
      ctx.fillStyle = '#94a3b8';
      ctx.textAlign = 'center';
      ctx.font = '12.5px "Microsoft YaHei"';
      ctx.fillText(c.empty, pad.l + iw / 2, pad.t + ih / 2);
      return;
    }
    const n = show.length;
    const xOf = (i) => pad.l + (n === 1 ? iw / 2 : (iw * i) / (n - 1));
    const yOf = (v) => pad.t + ih - (Math.min(v, maxV) / maxV) * ih;

    // area fill
    let started = false;
    ctx.beginPath();
    for (let i = 0; i < n; i++) {
      const p = show[i];
      if (p.y == null) { started = false; continue; }
      const x = xOf(i), y = yOf(p.y);
      if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
    }
    const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ih);
    grad.addColorStop(0, c.color + '44');
    grad.addColorStop(1, c.color + '05');
    ctx.save();
    ctx.lineTo(xOf(n - 1), pad.t + ih);
    ctx.lineTo(xOf(0), pad.t + ih);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.restore();

    // line
    ctx.lineWidth = 2;
    ctx.strokeStyle = c.color;
    ctx.lineJoin = 'round';
    started = false;
    ctx.beginPath();
    for (let i = 0; i < n; i++) {
      const p = show[i];
      if (p.y == null) { started = false; continue; }
      const x = xOf(i), y = yOf(p.y);
      if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
    }
    ctx.stroke();

    // timeout markers
    ctx.fillStyle = '#ef4444';
    for (let i = 0; i < n; i++) {
      if (show[i].y == null) ctx.fillRect(xOf(i) - 1, pad.t + ih - 7, 2, 7);
    }
    // last point dot
    for (let i = n - 1; i >= 0; i--) {
      if (show[i].y != null) {
        ctx.fillStyle = c.color;
        ctx.beginPath();
        ctx.arc(xOf(i), yOf(show[i].y), 3.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = '#0f172a';
        ctx.font = '600 11.5px Consolas, monospace';
        ctx.textAlign = i > n - 8 ? 'right' : 'left';
        ctx.fillText(show[i].y.toFixed(1) + ' ' + c.axis, xOf(i) + (i > n - 8 ? -7 : 7), Math.max(pad.t + 10, yOf(show[i].y) - 10));
        break;
      }
    }
  }

  /* ============================ 环境 / 报告 / 历史 ============================ */
  function buildEnv() {
    const info = state.sysinfo || {};
    return {
      hostname: info.hostname || '', ip: info.primaryAddr || '', gateway: info.gateway || '',
      dns: (info.dns || []).join(', '), os: 'Windows x64', tool: 'NetProbe ' + state.version,
    };
  }
  async function exportReport(payload, format = 'html') {
    if (!payload) { toast('没有可导出的内容'); return; }
    try {
      payload.env = buildEnv();
      if (!payload.sections) payload.sections = [];
      const path = await App().ExportReport(payload, format);
      if (path) toast('报告已保存：' + path); else toast('已取消导出');
    } catch (e) { toast('导出失败：' + (e.message || e)); }
  }
  async function saveHistory(kind, title, target, summary, level, report) {
    try {
      await App().SaveHistory({ id: '', kind, title, target, time: '', summary, level: level || 'info', report: report || null });
    } catch (e) { console.warn('saveHistory failed', e); }
  }

  async function loadHistory() {
    try {
      state.history = (await App().ListHistory()) || [];
    } catch (e) { state.history = []; }
    renderHistory();
  }
  function renderHistory() {
    const box = $('#histList');
    const list = state.history || [];
    if (!list.length) { box.innerHTML = '<div class="empty muted" style="text-align:center;padding:30px 0">暂无测试记录。完成体检、探测或扫描后会自动记录在这里。</div>'; return; }
    box.innerHTML = list.map((e) => `
      <div class="history-item">
        <span class="tag ${lvlTag(e.level)}">${lvlName(e.level)}</span>
        <div class="hi-main">
          <div class="hi-title">${esc(e.kind)} · ${esc(e.title || '')}</div>
          <div class="hi-sub">${esc(e.summary || '')}</div>
        </div>
        <div class="hi-time">${esc(e.time || '')}</div>
        <button class="btn ghost sm" data-act="html" data-id="${esc(e.id)}" ${e.report ? '' : 'disabled'}>导出HTML</button>
        <button class="btn ghost sm" data-act="csv" data-id="${esc(e.id)}" ${e.report ? '' : 'disabled'}>导出CSV</button>
        <button class="btn danger sm" data-act="del" data-id="${esc(e.id)}">删除</button>
      </div>`).join('');
  }

  /* ============================ 概览 / 体检 ============================ */
  async function refreshSysInfo() {
    try {
      const info = await App().GetSysInfo();
      state.sysinfo = info;
      $('#dashHost').textContent = info.hostname || '—';
      $('#dashIface').textContent = info.primaryIface ? ('默认网卡：' + info.primaryIface) : '未检测到活动网卡';
      $('#dashIp').textContent = info.primaryAddr || '—';
      $('#dashCidr').textContent = info.primaryCidr ? ('网段 ' + info.primaryCidr + (info.primaryMac ? ' · ' + info.primaryMac : '')) : '—';
      $('#dashGw').textContent = info.gateway || '—';
      $('#dashGwSub').textContent = (info.gateways || []).length > 1 ? ('全部默认网关：' + info.gateways.join(' / ')) : (info.gateway ? '默认路由下一跳' : '无默认网关');
      $('#dashDns').textContent = (info.dns || []).length ? info.dns.join('  ') : '—';
      $('#dashDnsSub').textContent = (info.dns || []).length ? (info.dns.length + ' 个 DNS 服务器') : '未配置 DNS';

      const rows = (info.adapters || []).map((a) => {
        const v4 = a.ipv4 || [];
        const ip = v4.length ? v4.map((x) => x.ip).join(', ') : '—';
        const mask = v4.length ? v4.map((x) => x.mask).join(', ') : '—';
        const gw = (a.gateways || []).join(', ') || '—';
        const status = a.loopback ? '<span class="tag muted">回环</span>' : a.up ? '<span class="tag ok">已启用</span>' : '<span class="tag muted">未启用</span>';
        const mark = a.isDefault ? ' <span class="tag info">默认路由</span>' : '';
        const dnsHtml = (a.dns || []).length ? esc((a.dns || []).join(', ')) : '<span class="muted">—</span>';
        return `<tr><td>${esc(a.name)}${mark}</td><td>${status}</td><td>${esc(a.type || '—')}</td><td class="mono">${esc(nicSpeedText(a.linkMbps))}</td><td class="mono">${esc(ip)}</td><td class="mono">${esc(mask)}</td><td class="mono">${esc(gw)}</td><td class="mono">${dnsHtml}</td><td class="mono">${esc(a.mac || '—')}</td><td class="small muted" title="${esc(a.desc || '')}">${esc(a.desc || '—')}</td></tr>`;
      }).join('');
      $('#adapterTable tbody').innerHTML = rows || '<tr><td colspan="10" class="empty">未检测到任何网络适配器</td></tr>';
      swRenderLocalChips();
      loopRenderAdapters();
      dvRenderAdapters();
      if (!$('#swSubnet').value && info.primaryCidr) $('#swSubnet').value = info.primaryCidr;
      nicRender();
    } catch (e) { toast('读取本机网络信息失败：' + (e.message || e)); }
  }

  /* ============================ 多网卡 / 多网段总览（v1.5） ============================ */
  function nicSpeedText(mbps) {
    const n = Number(mbps);
    if (!Number.isFinite(n) || n <= 0) return '未知';
    if (n >= 1000) return (Math.round(n / 100) / 10) + ' Gbps';
    return Math.round(n) + ' Mbps';
  }
  function nicSubnetOf(x) {
    if (!x || !x.ip) return '';
    const prefix = Number(x.prefix) || maskToPrefix(x.mask);
    const ipv = ipToU32(x.ip);
    if (!prefix || !Number.isFinite(ipv)) return '';
    const size = Math.pow(2, 32 - prefix);
    return u32ToIp(Math.floor(ipv / size) * size) + '/' + prefix;
  }
  function nicActiveAdapters() {
    const info = state.sysinfo || {};
    return (info.adapters || []).filter((a) => a && a.up && !a.loopback && (a.ipv4 || []).length > 0);
  }
  function nicLocalCidrs() {
    const set = {};
    nicActiveAdapters().forEach((a) => (a.ipv4 || []).forEach((x) => { const c = nicSubnetOf(x); if (c) set[c] = true; }));
    return set;
  }
  // 某网段最近一次扫描的结果摘要（进行中取分组的实时统计与已出现在线主机；完成后取 summary）
  function nicJobInfo(cidr) {
    const S = state.sweep || {};
    const info = { scanned: false, running: false, state: '未扫描', total: 0, done: 0, online: 0, conflicts: 0, hosts: [] };
    const hasSweep = !!(S.taskId || S.summary || (S.planTotal && S.planTotal > 0));
    if (!hasSweep) return info;
    const g = S.groupBySubnet ? S.groupBySubnet[cidr] : null;
    if (S.running) {
      info.running = true;
      info.state = (g && g.stateText) || '扫描中…';
      info.total = g ? (g.total || 0) : 0;
      info.done = g ? (g.done || 0) : 0;
      info.online = g ? (g.online || 0) : 0;
      info.hosts = (S.hosts || []).filter((h) => h.subnet === cidr);
      return info;
    }
    const sum = S.summary;
    if (sum) {
      const sg = (sum.groups || []).find((x) => x.subnet === cidr);
      if (!sg) return info;
      info.scanned = true;
      info.total = sg.total || 0;
      info.online = sg.online || 0;
      info.done = sum.stopped ? (g ? (g.done || 0) : (sg.total || 0)) : (sg.total || 0);
      info.state = sum.stopped ? '已停止' : '完成';
      const cfSet = {};
      (sum.conflicts || []).forEach((c) => { cfSet[c.ip] = c; });
      info.hosts = (sum.hosts || []).filter((h) => h.online !== false && h.subnet === cidr);
      info.conflicts = info.hosts.filter((h) => cfSet[h.ip] || h.conflict).length;
      return info;
    }
    if (g && !g.invalid && g.total > 0 && S.planTotal > 0) { info.state = '就绪'; info.total = g.total; }
    return info;
  }
  function nicStateTag(info) {
    if (info.running) return '<span class="tag info">扫描中</span>';
    if (info.state === '完成') return info.conflicts > 0 ? '<span class="tag warn">完成 · 有冲突</span>' : '<span class="tag ok">完成</span>';
    if (info.state === '已停止') return '<span class="tag warn">已停止</span>';
    if (info.state === '就绪') return '<span class="tag muted">就绪 · 待扫描</span>';
    return '<span class="tag muted">未扫描</span>';
  }
  function nicHostsTable(hosts) {
    if (!hosts || !hosts.length) return '<div class="nic-empty">该网段暂无在线主机记录</div>';
    const rows = hosts.map((h) => `<tr><td class="mono"><b>${esc(h.ip)}</b></td><td class="mono">${h.icmp ? h.rttMs + ' ms' : '—'}</td><td class="mono">${esc(h.mac || '—')}</td><td>${esc(h.vendor || '—')}</td><td>${esc(h.hostname || '—')}</td><td class="small">${h.conflict ? `<span class="tag bad">冲突</span> ${esc(h.conflict)}` : '<span class="muted">—</span>'}</td></tr>`).join('');
    return `<table><thead><tr><th>IP 地址</th><th>延迟</th><th>MAC</th><th>厂商</th><th>主机名</th><th>备注</th></tr></thead><tbody>${rows}</tbody></table>`;
  }
  function nicGwHtml(a) {
    const gw = (a.gateways || [])[0] || '';
    if (!gw) return '<span class="muted">未配置默认网关</span>';
    const p = state.gwProbes ? state.gwProbes[a.index] : null;
    let tail = '';
    if (p) {
      if (p.ok) tail = ` <span class="tag ok">网关可达 · ${p.rttMs > 0 ? p.rttMs + ' ms' : '<1 ms'}</span>`;
      else tail = ' <span class="tag bad">网关无应答</span>';
    }
    return `<span class="mono">${esc(gw)}</span>${tail}`;
  }
  // 渲染“多网卡 / 多网段总览”：每张已启用网卡一张卡片 + 其他扫描网段
  function nicRender() {
    const box = $('#nicCards');
    if (!box) return;
    const list = nicActiveAdapters();
    const S = state.sweep || {};
    const btn = $('#nicGwBtn');
    if (btn) { btn.disabled = !!state.gwRunning; btn.textContent = state.gwRunning ? '检测网关中…' : '逐网卡检测网关'; }
    const other = $('#nicOther');
    if (!list.length) {
      box.innerHTML = '<div class="nic-empty">未检测到已启用的 IPv4 网卡（请检查网线 / Wi-Fi 连接）</div>';
      if (other) other.innerHTML = '';
      return;
    }
    box.innerHTML = list.map((a) => {
      const v4 = a.ipv4 || [];
      const subnets = [];
      const seenSub = {};
      v4.forEach((x) => { const c = nicSubnetOf(x); if (c && !seenSub[c]) { seenSub[c] = true; subnets.push(c); } });
      const ipLine = v4.map((x) => `${esc(x.ip)}/${x.prefix || maskToPrefix(x.mask)}`).join('　');
      const dnsList = a.dns || [];
      const dnsHtml = dnsList.length ? esc(dnsList.join(', ')) : '<span class="muted">未单独配置</span>';
      const mac = [a.mac, a.mtu ? 'MTU ' + a.mtu : ''].filter(Boolean).join(' · ');
      const tags = [];
      if (a.isDefault) tags.push('<span class="tag info">★ 默认网关网卡</span>');
      tags.push(`<span class="tag muted">${esc(a.type || '网卡')}</span>`);
      tags.push(`<span class="tag muted">${esc(nicSpeedText(a.linkMbps))}</span>`);
      const subHtml = subnets.map((cidr) => {
        const ji = nicJobInfo(cidr);
        const open = !!(state.nicOpen && state.nicOpen[cidr]);
        let stats = '';
        if (ji.running || ji.scanned) {
          stats = `在线 <b class="c-ok">${ji.online}</b> / 已扫 <b>${ji.done}</b> / 总计 <b>${ji.total}</b>` + (ji.conflicts ? ` · 冲突 <b style="color:#b91c1c">${ji.conflicts}</b>` : '');
        } else {
          const pv = parseSweepSubnet(cidr);
          const pt = (pv && pv.total) || ji.total || 0;
          stats = pt ? `共 <b>${pt}</b> 个地址 · 尚未扫描` : '尚未扫描';
        }
        return `<div class="nic-sub" data-cidr="${esc(cidr)}">
          <div class="nic-sub-head">
            <span class="nic-sub-cidr mono">${esc(cidr)}</span>${nicStateTag(ji)}
            <span class="nic-sub-stats">${stats}</span>
            <button class="btn primary sm" data-act="scan" data-cidr="${esc(cidr)}" ${S.running ? 'disabled' : ''}>扫描此网段</button>
            <button class="btn ghost sm" data-act="toggle" data-cidr="${esc(cidr)}">${open ? '收起主机' : '在线主机'}</button>
          </div>
          <div class="nic-hosts${open ? '' : ' hidden'}" data-hosts="${esc(cidr)}">${open ? nicHostsTable(ji.hosts) : ''}</div>
        </div>`;
      }).join('');
      return `<div class="nic-card${a.isDefault ? ' def' : ''}" data-if="${a.index}">
        <div class="nic-head">
          <div class="nic-name">${esc(a.name)} ${tags.join(' ')}</div>
          <button class="btn ghost sm" data-act="gw" data-if="${a.index}">检测网关</button>
        </div>
        <div class="nic-desc" title="${esc(a.desc || '')}">${esc(a.desc || '—')}</div>
        <div class="nic-rows">
          <div class="nic-kv"><span class="k">IPv4 / 掩码</span><span class="v mono">${ipLine || '—'}</span></div>
          <div class="nic-kv"><span class="k">网关</span><span class="v">${nicGwHtml(a)}</span></div>
          <div class="nic-kv"><span class="k">本卡 DNS</span><span class="v mono">${dnsHtml}</span></div>
          <div class="nic-kv"><span class="k">MAC / MTU</span><span class="v mono">${esc(mac || '—')}</span></div>
        </div>
        <div class="nic-subnets">${subHtml || '<div class="nic-empty">该网卡没有 IPv4 网段</div>'}</div>
      </div>`;
    }).join('');
    // 其他扫描网段：最近一次扫描中不属于本机任何已启用网卡的网段
    if (other) {
      const local = nicLocalCidrs();
      const groups = (S.summary && S.summary.groups) ? S.summary.groups : [];
      const extras = groups.filter((g) => !local[g.subnet]);
      if (!extras.length) { other.innerHTML = ''; }
      else {
        other.innerHTML = '<div class="nic-other"><div class="nic-other-title">其他扫描网段（不属于本机任何已启用网卡的网段，来自最近一次网段扫描）</div>'
          + extras.map((g) => `<span class="nic-other-item"><span class="mono">${esc(g.subnet)}</span><span class="muted">在线 <b class="c-ok">${g.online}</b> / ${g.total}</span><button class="btn ghost sm" data-act="scan" data-cidr="${esc(g.subnet)}" ${S.running ? 'disabled' : ''}>扫描此网段</button></span>`).join('')
          + '</div>';
      }
    }
  }
  // 逐网卡检测网关（onlyIf 为空=全部有网关的网卡；否则只提示该网卡结果）
  async function nicCheckGateways(onlyIf) {
    if (state.gwRunning) return;
    state.gwRunning = true; nicRender();
    try {
      const res = (await App().CheckAdapterGateways()) || [];
      const m = {}; res.forEach((p) => { m[p.ifIndex] = p; });
      state.gwProbes = m;
      if (onlyIf != null) {
        const p = m[onlyIf];
        if (p) toast(p.ok ? `${p.name} 网关 ${p.gateway} 可达（${p.rttMs > 0 ? p.rttMs + ' ms' : '<1 ms'}）` : `${p.name} 网关 ${p.gateway} 无应答`);
        else toast('该网卡没有可检测的默认网关');
      } else {
        const okN = res.filter((p) => p.ok).length;
        toast(res.length ? `逐网卡网关检测完成：${okN} 张可达 / ${res.length - okN} 张异常（共 ${res.length} 张有网关的网卡）` : '没有带默认网关的已启用网卡');
      }
    } catch (e) { toast('网关检测失败：' + (e.message || e)); }
    state.gwRunning = false; nicRender();
  }
  // 从网卡卡片一键扫描该网段：带入网段扫描页，已勾选授权确认时直接开扫
  function nicScanSubnet(cidr) {
    const S = state.sweep;
    if (S.running) { toast('已有网段扫描任务正在运行，请先等待或停止'); return; }
    $('#swSubnet').value = cidr;
    S.summary = null; S.results = {}; S.hosts = []; S.done = 0; S.online = 0; S.selectedIp = ''; S.conflictCount = 0;
    showPage('sweep');
    swSyncLocalChips();
    swPreview();
    if ($('#swConsent').checked) startSweep();
    else toast(`已填入网段 ${cidr}：请勾选“我确认仅扫描本人拥有或已获授权的网络”后点击“开始扫描”`);
  }

  const CK_ORDER = [
    { id: 'adapter', name: '网卡与地址' }, { id: 'gateway', name: '网关连通' }, { id: 'dns_config', name: 'DNS 配置' },
    { id: 'dns_resolve', name: '域名解析' }, { id: 'internet', name: '外网连通' }, { id: 'target', name: '目标端口' },
  ];
  function ckPending(hasTarget) {
    const steps = CK_ORDER.filter((s) => s.id !== 'target' || hasTarget);
    $('#ckSteps').innerHTML = steps.map((s) => `<div class="step pending" data-id="${s.id}"><div class="step-ico"></div><div class="step-name">${s.name}</div><div class="step-body"><div class="step-title">等待检测…</div><div class="step-detail"></div></div><div class="step-time"></div></div>`).join('');
    const box = $('#ckResult');
    box.className = 'conclusion hidden';
    box.innerHTML = '';
  }
  function ckFill(step) {
    let el = $(`#ckSteps .step[data-id="${step.id}"]`);
    if (!el) {
      el = document.createElement('div');
      el.dataset.id = step.id;
      $('#ckSteps').appendChild(el);
    }
    const ico = step.level === 'pass' ? '✓' : step.level === 'warn' ? '!' : '✕';
    el.className = 'step ' + step.level;
    el.innerHTML = `<div class="step-ico">${ico}</div><div class="step-name">${esc(step.name)}</div><div class="step-body"><div class="step-title">${esc(step.title)}</div><div class="step-detail">${esc(step.detail || '')}</div></div><div class="step-time">${step.elapsedMs != null ? Math.round(step.elapsedMs) + ' ms' : ''}</div>`;
  }
  function buildCheckupReport(res) {
    return {
      title: '网络一键体检报告', kind: '一键体检', target: res.target || '本机链路', startedAt: res.startedAt, durationMs: res.durationMs,
      conclusion: res.conclusion, overall: res.overall,
      summary: [
        { key: '主机名', value: res.sys.hostname || '' }, { key: '默认网卡', value: res.sys.iface || '' },
        { key: '本机地址', value: res.sys.ip || '' }, { key: '默认网关', value: res.sys.gateway || '' },
        { key: 'DNS', value: (res.sys.dns || []).join(', ') },
      ],
      suggestions: res.suggestions || [],
      sections: [{
        title: '检测环节明细', columns: ['环节', '结果', '状态', '详情', '耗时(ms)'],
        rows: (res.steps || []).map((s) => [s.name, s.title, ({ pass: '通过', warn: '告警', fail: '失败' }[s.level] || s.level), s.detail || '', String(Math.round(s.elapsedMs || 0))]),
      }],
    };
  }
  async function runCheckup() {
    if (state.checkup.running) return;
    const target = $('#ckTarget').value.trim();
    state.checkup.running = true;
    state.checkup.result = null;
    $('#ckRun').disabled = true;
    $('#ckRun').textContent = '检测中…';
    $('#ckExport').disabled = true;
    ckPending(!!target);
    try {
      const res = await App().RunCheckup(target);
      state.checkup.result = res;
      (res.steps || []).forEach(ckFill);
      const box = $('#ckResult');
      box.className = 'conclusion ' + res.overall;
      const lv = res.overall === 'pass' ? '检测通过' : res.overall === 'warn' ? '存在告警' : '发现异常';
      let html = `<div class="ct">${lv} · 耗时 ${(res.durationMs / 1000).toFixed(1)} 秒</div><div>${esc(res.conclusion || '')}</div>`;
      if (res.suggestions && res.suggestions.length) html += '<ul>' + res.suggestions.map((s) => `<li>${esc(s)}</li>`).join('') + '</ul>';
      box.innerHTML = html;
      $('#ckExport').disabled = false;
      const payload = buildCheckupReport(res);
      saveHistory('一键体检', '网络体检 · ' + (res.sys.hostname || '本机'), target || '本机链路', res.conclusion, res.overall, payload);
    } catch (e) {
      toast('体检失败：' + (e.message || e));
    }
    state.checkup.running = false;
    $('#ckRun').disabled = false;
    $('#ckRun').textContent = '开始体检';
  }

  /* ============================ 连通测试 ============================ */
  function pingRenderStats() {
    const P = state.ping;
    const ss = P.samples;
    const sent = ss.length;
    const rtts = ss.filter((x) => x.ok).map((x) => x.rttMs);
    const loss = sent ? ((sent - rtts.length) / sent) * 100 : 0;
    let min = 0, avg = 0, max = 0, jit = 0;
    if (rtts.length) {
      min = Math.min(...rtts);
      max = Math.max(...rtts);
      avg = rtts.reduce((a, b) => a + b, 0) / rtts.length;
      jit = rtts.reduce((a, b) => a + Math.abs(b - avg), 0) / rtts.length;
    }
    const lossCls = sent ? (loss >= 100 ? 'bad' : loss > 0 ? 'warn' : 'ok') : '';
    const items = [
      ['发送', sent, ''], ['接收', rtts.length, ''], ['丢包率', sent ? loss.toFixed(0) + '%' : '—', lossCls],
      ['最小 (ms)', rtts.length ? min.toFixed(1) : '—', ''], ['平均 (ms)', rtts.length ? avg.toFixed(1) : '—', ''],
      ['最大 (ms)', rtts.length ? max.toFixed(1) : '—', ''], ['抖动 (ms)', rtts.length ? jit.toFixed(1) : '—', ''],
    ];
    $('#pingStats').innerHTML = items.map(([k, v, c]) => `<div class="stat"><div class="k">${k}</div><div class="v ${c}">${v}</div></div>`).join('');
    $('#pingCountHint').textContent = sent ? `共 ${sent} 个探测` : '';
  }
  function pingResetTable() {
    $('#pingTable tbody').innerHTML = '<tr><td colspan="5" class="empty">探测中…</td></tr>';
  }
  function pingAppendRow(s) {
    const tb = $('#pingTable tbody');
    if (tb.querySelector('.empty')) tb.innerHTML = '';
    const tr = document.createElement('tr');
    const stCls = s.ok ? 'ok' : (s.status === 'timeout' ? 'warn' : 'bad');
    tr.innerHTML = `<td>${s.seq}</td><td class="mono">${esc(s.time || '')}</td><td class="mono">${esc(s.ip || '')}${s.ttl ? ` <span class="muted">TTL ${s.ttl}</span>` : ''}</td><td class="mono">${s.ok ? s.rttMs + ' ms' : '—'}</td><td><span class="tag ${stCls}">${esc(statusLabel(s.status))}</span>${s.message ? ` <span class="muted small">${esc(s.message)}</span>` : ''}</td>`;
    tb.insertBefore(tr, tb.firstChild);
    while (tb.children.length > 400) tb.removeChild(tb.lastChild);
  }
  function buildPingReport(P) {
    const s = P.summary || {};
    const modeName = s.mode === 'tcp' ? 'TCP Ping' : 'ICMP Ping';
    const total = s.sent || 0, recv = s.recv || 0;
    return {
      title: modeName + ' 测试报告', kind: '连通测试', target: s.target || P.target, startedAt: s.startedAt || '', durationMs: s.durationMs || 0,
      conclusion: s.error ? s.error : (recv ? `发送 ${total}，接收 ${recv}，丢包率 ${s.lossPct}%，平均延迟 ${s.avgMs} ms（最小 ${s.minMs} / 最大 ${s.maxMs} / 抖动 ${s.jitterMs} ms）` : `全部 ${total} 次探测均无响应（丢包 100%）`),
      overall: s.error ? 'fail' : (total && recv === 0 ? 'fail' : (s.lossPct > 0 ? 'warn' : 'pass')),
      summary: [
        { key: '目标', value: s.target || P.target }, { key: '解析地址', value: (s.allIps && s.allIps.length ? s.allIps.join(', ') : (s.resolvedIp || '—')) },
        { key: '模式', value: modeName + (s.mode === 'tcp' ? ' : ' + s.port : '') },
        { key: '发送 / 接收', value: `${total} / ${recv}` }, { key: '丢包率', value: (s.lossPct || 0) + '%' },
        { key: '最小延迟', value: (s.minMs || 0) + ' ms' }, { key: '平均延迟', value: (s.avgMs || 0) + ' ms' },
        { key: '最大延迟', value: (s.maxMs || 0) + ' ms' }, { key: '抖动', value: (s.jitterMs || 0) + ' ms' },
        { key: '持续时间', value: ((s.durationMs || 0) / 1000).toFixed(1) + ' 秒' },
      ],
      sections: [{
        title: '探测明细', columns: ['序号', '时间', '目标 IP', '延迟(ms)', 'TTL', '状态', '说明'],
        rows: P.samples.map((x) => [String(x.seq), x.time || '', x.ip || '', x.ok ? String(x.rttMs) : '—', x.ttl ? String(x.ttl) : '', statusLabel(x.status), x.message || '']),
      }],
    };
  }
  async function startPing() {
    const P = state.ping;
    if (P.running) return;
    const target = $('#pingTarget').value.trim();
    if (!target) { toast('请输入目标 IP 或域名'); return; }
    const continuous = $('#pingContinuous').checked;
    const req = {
      taskId: newId('ping'), target, mode: P.mode, port: toNum($('#pingPort').value, 80),
      count: continuous ? 0 : Math.max(1, toNum($('#pingCount').value, 10)),
      intervalMs: Math.max(100, toNum($('#pingInterval').value, 1000)), timeoutMs: Math.max(100, toNum($('#pingTimeout').value, 1000)),
      size: Math.max(1, toNum($('#pingSize').value, 32)), ttl: Math.max(0, toNum($('#pingTtl').value, 0)),
    };
    P.taskId = req.taskId; P.running = true; P.samples = []; P.summary = null; P.startedAt = Date.now(); P.target = target; P.mode = req.mode; P.port = req.port;
    charts.ping.points = [];
    charts.ping.empty = '等待探测数据…';
    $('#pingResolved').textContent = '';
    $('#pingExport').disabled = true;
    pingResetTable(); pingRenderStats(); drawLineChart('ping');
    $('#pingStart').disabled = true; $('#pingStop').disabled = false;
    try { await App().StartPing(req); } catch (e) { P.running = false; $('#pingStart').disabled = false; $('#pingStop').disabled = true; toast('启动失败：' + (e.message || e)); }
  }
  function stopPing() { if (state.ping.taskId) App().StopTask(state.ping.taskId); }

  /* ============================ 网段扫描 ============================ */
  const SWEEP_GRID_MAX = 8192;
  function ipToU32(ip) {
    const p = String(ip).trim().split('.');
    if (p.length !== 4) return NaN;
    let v = 0;
    for (const x of p) {
      if (!/^\d{1,3}$/.test(x)) return NaN;
      const n = +x;
      if (n > 255) return NaN;
      v = v * 256 + n;
    }
    return v;
  }
  function u32ToIp(v) {
    return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');
  }
  // 与后端 scan.EnumerateIPs 规则一致；仅在地址数 <= SWEEP_GRID_MAX 时生成完整列表用于网格渲染
  function parseSweepSubnet(raw) {
    const s = (raw || '').trim();
    if (!s) return null;
    let start = 0, end = 0;
    if (s.includes('/')) {
      const parts = s.split('/');
      if (parts.length !== 2) return null;
      const ip = ipToU32(parts[0]);
      if (!Number.isFinite(ip)) return null;
      const m = parts[1].trim();
      if (!/^\d{1,2}$/.test(m)) return null;
      const ones = +m;
      if (ones > 32) return null;
      const size = Math.pow(2, 32 - ones);
      const base = Math.floor(ip / size) * size;
      start = base; end = base + size - 1;
      if (ones < 31) { start++; end--; }
      if (end < start) return null;
    } else if (s.includes('-')) {
      const parts = s.split('-');
      if (parts.length !== 2) return null;
      const lip = ipToU32(parts[0]);
      if (!Number.isFinite(lip)) return null;
      const right = parts[1].trim();
      let rip;
      if (/^\d{1,3}$/.test(right)) {
        const v = +right;
        if (v > 255) return null;
        rip = lip - (lip % 256) + v;
      } else {
        rip = ipToU32(right);
        if (!Number.isFinite(rip)) return null;
      }
      start = lip; end = rip;
      if (end < start) return null;
    } else {
      return null;
    }
    const total = end - start + 1;
    if (total > 65536) return { total, grid: false, ips: null, title: '' };
    const grid = total <= SWEEP_GRID_MAX;
    const baseOctets = u32ToIp(start).split('.');
    const labelOf = (u32) => {
      const o = u32ToIp(u32).split('.');
      const samePrefix = o[0] === baseOctets[0] && o[1] === baseOctets[1] && o[2] === baseOctets[2];
      return samePrefix ? o[3] : o[2] + '.' + o[3];
    };
    const title = `(${labelOf(start)}-${labelOf(end)})`;
    if (!grid) return { total, grid: false, ips: null, title };
    const ips = [];
    const labels = [];
    for (let v = start; v <= end; v++) { ips.push(u32ToIp(v)); labels.push(labelOf(v)); }
    return { total, grid: true, ips, labels, title };
  }
  const SWEEP_MAX_TOTAL = 65536;
  // 把输入框文本拆成网段 token 列表（换行 / 逗号 / 分号 / 顿号 / 空白分隔）
  function splitSweepInput(raw) {
    return String(raw || '').split(/[,，;；、\s]+/).map((s) => s.trim()).filter(Boolean);
  }
  function maskToPrefix(mask) {
    const v = ipToU32(mask);
    if (!Number.isFinite(v)) return 0;
    let n = 0;
    for (let i = 31; i >= 0; i--) { if ((v >>> i) & 1) n++; else break; }
    return n;
  }
  // 本机所有“已启用、非回环、非 169.254”网卡的网段（规范化为网络地址 CIDR，默认路由网卡排最前）
  function swLocalSubnets() {
    const info = state.sysinfo || {};
    const out = [];
    const seen = {};
    const push = (cidr, name, ip, isDefault) => {
      if (!cidr || seen[cidr]) return;
      seen[cidr] = true;
      out.push({ cidr, name: name || '', ip: ip || '', isDefault: !!isDefault });
    };
    (info.adapters || []).forEach((a) => {
      if (a.loopback || !a.up) return;
      (a.ipv4 || []).forEach((x) => {
        if (!x || !x.ip || String(x.ip).startsWith('169.254.')) return;
        const prefix = maskToPrefix(x.mask);
        if (!prefix) return;
        const ipv = ipToU32(x.ip);
        if (!Number.isFinite(ipv)) return;
        const size = Math.pow(2, 32 - prefix);
        const base = Math.floor(ipv / size) * size;
        const cidr = u32ToIp(base) + '/' + prefix;
        push(cidr, a.name, x.ip, !!a.isDefault || cidr === info.primaryCidr);
      });
    });
    if (!out.length) {
      (info.localSubnets || []).forEach((s) => { const p = parseSweepSubnet(s); if (p) push(s, '', '', s === info.primaryCidr); });
    }
    out.sort((a, b) => (b.isDefault ? 1 : 0) - (a.isDefault ? 1 : 0));
    return out;
  }
  // 下拉多选：勾选状态与输入框内容双向同步（输入框里手写的网段不受影响）
  function swSyncLocalChips() {
    const ta = $('#swSubnet');
    if (!ta) return;
    const toks = splitSweepInput(ta.value);
    const items = $$('#swLocalList .sw-dd-item');
    let picked = 0, localTotal = 0;
    items.forEach((it) => {
      const on = toks.includes(it.dataset.cidr);
      const cb = it.querySelector('input[type=checkbox]');
      if (cb) cb.checked = on;
      it.classList.toggle('on', on);
      localTotal++;
      if (on) picked++;
    });
    const btn = $('#swLocalBtnText');
    if (btn) {
      if (!localTotal) btn.textContent = '选择本机网段（多选）';
      else if (picked === 0) btn.textContent = `选择本机网段（多选，共 ${localTotal} 个可选）`;
      else if (picked === localTotal) btn.textContent = `已选全部 ${picked} 个本机网段`;
      else btn.textContent = `已选 ${picked} / ${localTotal} 个本机网段`;
    }
    const b = $('#swLocalBtn');
    if (b) b.classList.toggle('has-sel', picked > 0);
  }
  function swOpenLocalDD(open) {
    const panel = $('#swLocalPanel');
    const btn = $('#swLocalBtn');
    if (!panel || !btn) return;
    const willOpen = open == null ? panel.classList.contains('hidden') : !!open;
    panel.classList.toggle('hidden', !willOpen);
    btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
  }
  function swRenderLocalChips() {
    const box = $('#swLocalList');
    if (!box) return;
    const list = swLocalSubnets();
    if (!list.length) { box.innerHTML = '<div class="sw-dd-empty">未检测到本机可用网段，请在上方输入框手动填写</div>'; swSyncLocalChips(); return; }
    box.innerHTML = list.map((s) => {
      const meta = [s.name || '网卡', s.ip ? '本机 IP ' + s.ip : ''].filter(Boolean).join(' · ');
      return `<label class="sw-dd-item" data-cidr="${esc(s.cidr)}" title="${esc((s.name || '网卡') + (s.ip ? ' · 本机 IP ' + s.ip : '') + (s.isDefault ? ' · 默认路由网卡' : ''))}">`
        + `<input type="checkbox" value="${esc(s.cidr)}"><span class="sw-dd-cidr">${s.isDefault ? '★ ' : ''}${esc(s.cidr)}</span>`
        + `<span class="sw-dd-meta">${esc(meta)}</span></label>`;
    }).join('');
    swSyncLocalChips();
  }
  // 多网段输入 -> 按网段分组的预览计划；跨网段重复 IP 归属首个网段（与后端去重规则一致）
  function buildSweepPlan(raw) {
    const tokens = splitSweepInput(raw);
    if (!tokens.length) return null;
    const groups = [];
    const seen = {};
    const seenTok = {};
    let total = 0, valid = 0;
    tokens.forEach((tok) => {
      if (seenTok[tok]) return;
      seenTok[tok] = true;
      const p = parseSweepSubnet(tok);
      if (!p) { groups.push({ subnet: tok, invalid: true, total: 0, grid: false, ips: [], labels: [], title: '' }); return; }
      valid++;
      if (!p.grid) {
        groups.push({ subnet: tok, total: p.total, rawTotal: p.total, grid: false, tooBig: true, ips: [], labels: [], title: p.title });
        total += p.total;
        return;
      }
      const ips = [], labels = [];
      for (let i = 0; i < p.ips.length; i++) {
        const ip = p.ips[i];
        if (seen[ip]) continue;
        seen[ip] = true; ips.push(ip); labels.push(p.labels[i]);
      }
      total += ips.length;
      groups.push({ subnet: tok, total: ips.length, rawTotal: p.total, grid: ips.length > 0, dupAll: ips.length === 0, ips, labels, title: p.title });
    });
    if (!valid) return { groups, total: 0, valid: 0, title: '', tooMany: false };
    const tooMany = total > SWEEP_MAX_TOTAL;
    const okGroups = groups.filter((g) => !g.invalid);
    const title = okGroups.length === 1 ? (okGroups[0].title || '') : `(${okGroups.length} 个网段 · 共 ${total} 个地址)`;
    return { groups, total, valid, title, tooMany };
  }
  function swSummaryChips(online, total, nSubnets, conflicts) {
    let h = '';
    if (nSubnets > 1) h += `<span class="chip">网段 <b>${nSubnets}</b></span>`;
    h += `<span class="chip">总地址 <b>${total || 0}</b></span><span class="chip">在线 <b>${online || 0}</b></span>`;
    if (conflicts > 0) h += `<span class="chip" style="color:#b91c1c">冲突/异常 <b>${conflicts}</b></span>`;
    $('#swSummary').innerHTML = h;
  }
  function swConflictKind(k) { return ({ mac_change: 'MAC 变化', arp_table_dup: 'ARP 表多条', arp_table_diff: 'ARP 表不一致' })[k] || k || '异常'; }
  function swRenderConflicts(list) {
    const box = $('#swConflicts');
    if (!box) return;
    if (!list || !list.length) { box.innerHTML = ''; return; }
    const rows = list.map((c) => `<tr><td class="mono"><b>${esc(c.ip)}</b></td><td><span class="tag warn">${esc(swConflictKind(c.kind))}</span></td><td class="mono">${esc((c.macs || []).join(', ') || '—')}</td><td class="small">${esc(c.detail || '')}</td></tr>`).join('');
    box.innerHTML = `<div class="alert warn mt12"><b>发现 ${list.length} 处疑似 IP 冲突 / ARP 异常</b>：同一 IP 出现多个 MAC 或前后 MAC 不一致，可能是 IP 地址冲突、ARP 欺骗或设备更换了网卡，请重点核对（ARP 表不一致也可能只是网关/本机缓存刷新延迟）。<div class="table-wrap mt8"><table class="tbl"><thead><tr><th>IP 地址</th><th>类型</th><th>涉及 MAC</th><th>说明</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
  }
  function swUpdateStatus(stateText) {
    const S = state.sweep;
    const total = S.planTotal || 0;
    const done = S.done || 0;
    const online = S.online || 0;
    const offline = Math.max(done - online, 0);
    const rate = done > 0 ? (online / done) * 100 : 0;
    if (stateText != null) $('#swStatState').textContent = stateText;
    $('#swStatTotal').textContent = total;
    $('#swStatDone').textContent = done;
    $('#swStatOnline').textContent = online;
    $('#swStatOffline').textContent = offline;
    $('#swStatRate').textContent = (Math.round(rate * 10) / 10) + '%';
    const cf = $('#swStatConflict');
    if (cf) cf.textContent = S.conflictCount || 0;
  }
  function swGroupHeadHtml(g) {
    return `<span class="g-name">${esc(g.subnet)}</span>${g.title ? `<span class="g-range">${esc(g.title)}</span>` : ''}`
      + `<span class="g-stats"><span class="g-state">就绪</span><span class="g-sep">|</span>总计: <b class="g-total">${g.total || 0}</b><span class="g-sep">|</span>已扫: <b class="g-done">0</b><span class="g-sep">|</span>在线: <b class="c-ok g-online">0</b><span class="g-sep">|</span>离线: <b class="c-bad g-offline">0</b><span class="g-sep">|</span>在线率: <b class="g-rate">0%</b></span>`;
  }
  function swUpdateGroup(g, stateText) {
    if (!g || !g.els) return;
    if (stateText != null) g.stateText = stateText;
    const total = g.total || 0, done = g.done || 0, online = g.online || 0;
    const offline = Math.max(done - online, 0);
    const rate = done > 0 ? (online / done) * 100 : 0;
    g.els.state.textContent = g.stateText || '就绪';
    g.els.total.textContent = total;
    g.els.done.textContent = done;
    g.els.online.textContent = online;
    g.els.offline.textContent = offline;
    g.els.rate.textContent = (Math.round(rate * 10) / 10) + '%';
  }
  // 渲染网段分组计划：每个网段一个 .ip-group（组头含本段状态/统计，组内为 IP 状态网格）
  function swRenderGrid(plan, noticeText) {
    const grid = $('#swGrid');
    const S = state.sweep;
    S.ipEls = null; S.groups = []; S.groupBySubnet = {}; S.ipGroup = {};
    if (!plan || !plan.groups || !plan.groups.length) {
      $('#swGridTitle').textContent = '';
      grid.innerHTML = `<div class="ip-grid-empty">${esc(noticeText || '输入网段（如 192.168.1.0/24 或 192.168.1.1-254），多个网段可分行或用逗号分隔；点击“开始扫描”后按网段分块、按地址网格实时显示每个 IP 的在线状态。')}</div>`;
      return;
    }
    const frag = document.createDocumentFragment();
    const els = {};
    const multi = plan.groups.length > 1;
    plan.groups.forEach((g) => {
      const gd = document.createElement('div');
      gd.className = 'ip-group';
      gd.dataset.subnet = g.subnet;
      const head = document.createElement('div');
      head.className = 'ip-group-head';
      head.innerHTML = swGroupHeadHtml(g);
      gd.appendChild(head);
      g.els = { state: head.querySelector('.g-state'), total: head.querySelector('.g-total'), done: head.querySelector('.g-done'), online: head.querySelector('.g-online'), offline: head.querySelector('.g-offline'), rate: head.querySelector('.g-rate') };
      g.done = 0; g.online = 0; g.stateText = '就绪';
      if (g.invalid) {
        const em = document.createElement('div');
        em.className = 'ip-grid-empty';
        em.textContent = `格式不正确：无法解析“${g.subnet}”（支持 CIDR 如 192.168.1.0/24，或范围如 192.168.1.1-254），该段不参与扫描。`;
        gd.appendChild(em);
        g.els.state.textContent = '格式错误';
        g.els.state.classList.add('g-bad');
      } else if (g.grid && g.ips.length) {
        const gridEl = document.createElement('div');
        gridEl.className = 'ip-grid';
        if (multi) gridEl.style.maxHeight = '320px';
        for (let i = 0; i < g.ips.length; i++) {
          const ip = g.ips[i];
          const d = document.createElement('div');
          d.className = 'ip-cell pending';
          d.dataset.ip = ip;
          d.textContent = g.labels[i];
          d.title = ip + ' · 待扫描';
          els[ip] = d;
          S.ipGroup[ip] = g.subnet;
          gridEl.appendChild(d);
        }
        gd.appendChild(gridEl);
      } else {
        const em = document.createElement('div');
        em.className = 'ip-grid-empty';
        if (g.dupAll) em.textContent = `该网段共 ${g.rawTotal} 个地址，均已包含在前序网段中，已自动合并去重（不重复扫描）。`;
        else if (g.tooBig) em.textContent = `该网段共 ${g.total} 个地址，超过 ${SWEEP_GRID_MAX} 个，网格视图已隐藏以保持流畅；扫描进度见上方进度条，在线主机见下方明细表。`;
        else em.textContent = '该网段没有可扫描的地址。';
        gd.appendChild(em);
      }
      frag.appendChild(gd);
      S.groups.push(g);
      S.groupBySubnet[g.subnet] = g;
    });
    grid.innerHTML = '';
    grid.appendChild(frag);
    S.ipEls = els;
    $('#swGridTitle').textContent = plan.title || '';
  }
  function swRenderDetail(ip) {
    const S = state.sweep;
    const box = $('#swDetail');
    const r = S.results ? S.results[ip] : null;
    const sub = (r && r.subnet) || (S.ipGroup && S.ipGroup[ip]) || '';
    const subKv = `<span class="d-kv"><span class="d-k">所属网段</span><span class="d-v mono">${esc(sub || '—')}</span></span>`;
    if (!r) {
      box.innerHTML = `<span class="d-sel">▸</span><span class="d-ip">${esc(ip)}</span>${subKv}<span class="d-kv"><span class="d-k">状态</span><span class="d-v muted">待扫描</span></span>`;
      return;
    }
    if (!r.online) {
      box.innerHTML = `<span class="d-sel">▸</span><span class="d-ip">${esc(ip)}</span><span class="tag bad">离线</span>${subKv}<span class="d-kv"><span class="d-k">探测结果</span><span class="d-v">ICMP 无应答，ARP 无应答（未发现在线迹象）</span></span>`;
      return;
    }
    box.innerHTML = `<span class="d-sel">▸</span><span class="d-ip">${esc(ip)}</span><span class="tag ok">在线</span>${subKv}`
      + `<span class="d-kv"><span class="d-k">延迟</span><span class="d-v mono">${r.icmp ? r.rttMs + ' ms' : '—（仅 ARP）'}</span></span>`
      + `<span class="d-kv"><span class="d-k">发现方式</span><span class="d-v">${esc(r.source || '—')}</span></span>`
      + `<span class="d-kv"><span class="d-k">MAC</span><span class="d-v mono">${esc(r.mac || '—')}</span></span>`
      + `<span class="d-kv"><span class="d-k">厂商</span><span class="d-v">${esc(r.vendor || '—')}</span></span>`
      + `<span class="d-kv"><span class="d-k">主机名</span><span class="d-v">${esc(r.hostname || '—')}</span></span>`
      + (r.conflict ? `<span class="d-kv"><span class="d-k">冲突/异常</span><span class="d-v"><span class="tag bad">IP 冲突</span> ${esc(r.conflict)}</span></span>` : '');
  }
  function swSelectIp(ip) {
    const S = state.sweep;
    S.selectedIp = ip;
    if (S.ipEls) {
      Object.keys(S.ipEls).forEach((k) => S.ipEls[k].classList.remove('selected'));
      if (S.ipEls[ip]) S.ipEls[ip].classList.add('selected');
    }
    swRenderDetail(ip);
  }
  // 扫描前预览网格：按当前输入的全部网段渲染分组待扫描格子与“就绪”统计
  function swPreview() {
    const S = state.sweep;
    if (S.running) return;
    if (S.summary || Object.keys(S.results || {}).length) return; // 保留上一次扫描结果视图
    const raw = $('#swSubnet').value || '';
    const plan = buildSweepPlan(raw);
    S.planTotal = plan ? plan.total : 0;
    S.subnetCount = plan ? plan.valid : 0;
    S.done = 0; S.online = 0; S.results = {}; S.selectedIp = ''; S.hosts = []; S.conflictCount = 0;
    if (!plan) swRenderGrid(null);
    else if (!plan.valid) swRenderGrid(plan, '网段格式不正确，请输入 CIDR（如 192.168.1.0/24）或范围（如 192.168.1.1-254）；多个网段可分行或用逗号、分号分隔。');
    else if (plan.tooMany) swRenderGrid(null, `多网段合计 ${plan.total} 个地址，超过单次上限 ${SWEEP_MAX_TOTAL}，请拆分为多批扫描。`);
    else swRenderGrid(plan);
    swRenderConflicts([]);
    swUpdateStatus('就绪');
    $('#swProgText').textContent = '就绪';
    $('#swBar').style.width = '0%';
    swSummaryChips(0, plan && !plan.tooMany ? plan.total : 0, plan ? plan.valid : 0);
    $('#swDetail').innerHTML = '点击网格中任意格子，可查看该 IP 的详细探测结果（所属网段、延迟、发现方式、MAC、厂商、主机名）。';
    $('#swTable tbody').innerHTML = '<tr><td colspan="8" class="empty">输入网段后开始扫描，将一次性并发探测网段内全部 IP（ICMP + ARP）</td></tr>';
    $('#swExport').disabled = true;
  }
  function swApplyIp(h) {
    const S = state.sweep;
    if (!S.results) S.results = {};
    if (S.results[h.ip]) return;
    S.results[h.ip] = h;
    S.done = (S.done || 0) + 1;
    if (h.online) S.online = (S.online || 0) + 1;
    const el = S.ipEls && S.ipEls[h.ip];
    if (el) {
      el.classList.remove('pending');
      el.classList.add(h.online ? 'online' : 'offline');
      if (h.online) {
        el.title = `${h.ip} · 在线 · ${h.icmp ? h.rttMs + ' ms · ' : ''}${h.source || ''}${h.mac ? ' · ' + h.mac : ''}${h.vendor ? ' · ' + h.vendor : ''}${h.hostname ? ' · ' + h.hostname : ''}`;
      } else {
        el.title = `${h.ip} · 离线`;
      }
    }
    // 所属网段分组统计（优先事件里的 subnet，回退到 IP→网段映射）
    const sub = h.subnet || (S.ipGroup && S.ipGroup[h.ip]);
    const g = sub && S.groupBySubnet ? S.groupBySubnet[sub] : null;
    if (g) {
      g.done = (g.done || 0) + 1;
      if (h.online) g.online = (g.online || 0) + 1;
      swUpdateGroup(g);
    }
    if (S.selectedIp === h.ip) swRenderDetail(h.ip);
  }
  function swAppendHost(h) {
    const tb = $('#swTable tbody');
    if (tb.querySelector('.empty')) tb.innerHTML = '';
    const tr = document.createElement('tr');
    let srcTag = '<span class="tag info">ICMP</span>';
    if (h.source === 'ICMP+ARP') srcTag = '<span class="tag ok">ICMP + ARP</span>';
    else if (h.source === 'ARP') srcTag = '<span class="tag warn">仅 ARP（禁 Ping）</span>';
    tr.innerHTML = `<td class="mono muted">${esc(h.subnet || (state.sweep.ipGroup && state.sweep.ipGroup[h.ip]) || '—')}</td><td class="mono"><b>${esc(h.ip)}</b></td><td class="mono">${h.icmp ? h.rttMs + ' ms' : '<span class="muted">—</span>'}</td><td class="mono">${esc(h.mac || '—')}</td><td>${esc(h.vendor || '—')}</td><td>${esc(h.hostname || '—')}</td><td>${srcTag}</td><td class="sw-note small">${h.conflict ? `<span class="tag bad">IP 冲突</span> ${esc(h.conflict)}` : '<span class="muted">—</span>'}</td>`;
    tr.dataset.ip = h.ip;
    tb.appendChild(tr);
  }
  async function startSweep() {
    const S = state.sweep;
    if (S.running) return;
    if (!$('#swConsent').checked) { toast('请先勾选授权确认'); return; }
    const raw = ($('#swSubnet').value || '').trim();
    const plan = buildSweepPlan(raw);
    if (!plan || !plan.groups || !plan.groups.length) { toast('请输入网段，如 192.168.1.0/24（多个网段可分行或用逗号分隔）'); return; }
    // 只把格式合法的网段送去扫描；格式错误的段落已在预览中标注“格式错误 / 不参与扫描”
    const segments = plan.groups.filter((g) => !g.invalid).map((g) => g.subnet);
    if (!segments.length) { toast('网段格式不正确：请输入 CIDR（如 192.168.1.0/24）或范围（如 192.168.1.1-254）'); return; }
    if (plan.tooMany) { toast(`多网段合计 ${plan.total} 个地址，超过单次上限 ${SWEEP_MAX_TOTAL}，请拆分后分批扫描`); return; }
    const req = {
      taskId: newId('sw'), subnet: segments.join('\n'), subnets: segments, concurrency: Math.min(512, Math.max(8, toNum($('#swConc').value, 128))), timeoutMs: Math.min(5000, Math.max(100, toNum($('#swTimeout').value, 600))),
      useArp: $('#swArp').checked, resolveHostname: $('#swHostname').checked, localSubnets: (state.sysinfo && state.sysinfo.localSubnets) || [],
    };
    S.taskId = req.taskId; S.running = true; S.hosts = []; S.summary = null; S.subnet = segments.join(', '); S.startedAt = Date.now(); S.total = 0;
    S.results = {}; S.online = 0; S.done = 0; S.selectedIp = ''; S.planTotal = 0; S.conflictCount = 0;
    S.planTotal = plan ? plan.total : 0;
    S.subnetCount = plan ? plan.valid : 0;
    if (plan && plan.valid && plan.groups.length) {
      swRenderGrid(plan);
      S.groups.forEach((g) => { if (!g.invalid) swUpdateGroup(g, '扫描中…'); });
    } else {
      swRenderGrid(null, '正在解析网段… 若格式不正确将无法扫描。');
    }
    swRenderConflicts([]);
    $('#swTable tbody').innerHTML = '<tr><td colspan="8" class="empty">正在扫描，在线主机将实时出现…</td></tr>';
    $('#swBar').style.width = '0%';
    $('#swProgText').textContent = '准备中…';
    $('#swSummary').innerHTML = '';
    $('#swDetail').className = 'ip-detail';
    $('#swDetail').innerHTML = '点击网格中任意格子，可查看该 IP 的详细探测结果（所属网段、延迟、发现方式、MAC、厂商、主机名）。';
    swUpdateStatus('扫描中…');
    $('#swExport').disabled = true; $('#swStart').disabled = true; $('#swStop').disabled = false;
    try { await App().StartSweep(req); } catch (e) { S.running = false; $('#swStart').disabled = !$('#swConsent').checked; $('#swStop').disabled = true; swUpdateStatus('启动失败'); toast('启动失败：' + (e.message || e)); }
  }
  function stopSweep() { if (state.sweep.taskId) App().StopTask(state.sweep.taskId); }
  function buildSweepReport(S) {
    const s = S.summary || {};
    const subnets = (s.subnets && s.subnets.length) ? s.subnets : splitSweepInput(s.subnet || S.subnet);
    const groups = s.groups || [];
    const nSub = groups.length || subnets.length;
    const segText = subnets.join('; ');
    const sections = [{
      title: '在线主机明细', columns: ['所属网段', 'IP 地址', '延迟(ms)', 'MAC 地址', '厂商', '主机名', '发现方式', '冲突 / 异常'],
      rows: (s.hosts || []).map((h) => [h.subnet || '', h.ip, h.icmp ? String(h.rttMs) : '—', h.mac || '', h.vendor || '', h.hostname || '', h.source || '', h.conflict || '']),
    }];
    if (groups.length) {
      sections.push({
        title: '各网段统计', columns: ['网段', '地址数', '在线', '离线', '在线率'],
        rows: groups.map((g) => [g.subnet, String(g.total), String(g.online), String(Math.max(g.total - g.online, 0)), g.total ? (Math.round((g.online / g.total) * 1000) / 10) + '%' : '0%']),
      });
    }
    const confl = s.conflicts || [];
    if (confl.length) {
      sections.push({
        title: 'IP 冲突 / ARP 异常', columns: ['IP 地址', '类型', '涉及 MAC', '说明'],
        rows: confl.map((c) => [c.ip, swConflictKind(c.kind), (c.macs || []).join(', '), c.detail || '']),
      });
    }
    const cfCount = s.conflictCount || confl.length || 0;
    return {
      title: '网段扫描报告', kind: '网段扫描', target: segText, startedAt: s.startedAt || '', durationMs: s.durationMs || 0,
      conclusion: s.error ? s.error : `共 ${nSub} 个网段、${s.total} 个地址，发现在线主机 ${s.online} 台，耗时 ${((s.durationMs || 0) / 1000).toFixed(1)} 秒${s.stopped ? '（手动停止）' : ''}` + (cfCount > 0 ? `；发现 ${cfCount} 处疑似 IP 冲突 / ARP 异常，请重点核对` : '；未发现 IP 冲突 / ARP 异常'),
      overall: s.error ? 'fail' : (cfCount > 0 ? 'warn' : (s.online > 0 ? 'pass' : 'warn')),
      summary: [{ key: '扫描网段', value: segText }, { key: '网段数', value: String(nSub) }, { key: '地址总数', value: String(s.total || 0) }, { key: '在线主机', value: String(s.online || 0) }, { key: '冲突/异常', value: String(cfCount) }, { key: '耗时', value: ((s.durationMs || 0) / 1000).toFixed(1) + ' 秒' }],
      sections,
    };
  }

  /* ============================ 端口测试 ============================ */
  function ptRenderSummary(S) {
    const rs = S.results;
    const cnt = { open: 0, closed: 0, filtered: 0, unreachable: 0, error: 0 };
    rs.forEach((r) => { if (cnt[r.status] != null) cnt[r.status]++; else cnt.error++; });
    const total = S.summary ? S.summary.total : rs.length;
    $('#ptSummary').innerHTML = [
      ['总计', total], ['开放', cnt.open], ['关闭/拒绝', cnt.closed], ['超时/被过滤', cnt.filtered], ['不可达', cnt.unreachable + cnt.error],
    ].map(([k, v]) => `<span class="chip">${k} <b>${v}</b></span>`).join('');
  }
  function ptAppendRow(r) {
    const tb = $('#ptTable tbody');
    if (tb.querySelector('.empty')) tb.innerHTML = '';
    if (tb.children.length >= 3000) return;
    const tr = document.createElement('tr');
    const stCls = ({ open: 'ok', closed: 'warn', filtered: 'bad', unreachable: 'bad', error: 'bad' })[r.status] || 'muted';
    tr.innerHTML = `<td class="mono">${esc(r.host)}</td><td class="mono">${esc(r.ip || '—')}</td><td class="mono"><b>${r.port}</b></td><td>${esc(r.service || '—')}</td><td><span class="tag ${stCls}">${esc(statusLabel(r.status))}</span>${r.message ? ` <span class="muted small">${esc(r.message)}</span>` : ''}</td><td class="mono">${r.rttMs ? r.rttMs.toFixed(1) + ' ms' : '—'}</td>`;
    tb.appendChild(tr);
  }
  async function startPortScan() {
    const S = state.port;
    if (S.running) return;
    const hosts = $('#ptHosts').value.split(/\n+/).map((s) => s.trim()).filter(Boolean);
    if (!hosts.length) { toast('请输入至少一个目标主机'); return; }
    let ports = [];
    try { ports = await App().ParsePorts($('#ptPorts').value); } catch (e) { ports = []; }
    if (!ports || !ports.length) { toast('请输入有效端口，如 80,443,8000-8010'); return; }
    const req = { taskId: newId('pt'), hosts, ports, concurrency: Math.min(512, Math.max(1, toNum($('#ptConc').value, 100))), timeoutMs: Math.min(10000, Math.max(100, toNum($('#ptTimeout').value, 1500))) };
    S.taskId = req.taskId; S.running = true; S.results = []; S.summary = null; S.startedAt = Date.now(); S.hosts = hosts; S.ports = ports; S.total = hosts.length * ports.length;
    $('#ptTable tbody').innerHTML = '<tr><td colspan="6" class="empty">正在探测…</td></tr>';
    $('#ptSummary').innerHTML = `<span class="chip">总计 <b>${S.total}</b></span>`;
    $('#ptExport').disabled = true; $('#ptStart').disabled = true; $('#ptStop').disabled = false;
    try { await App().StartPortScan(req); } catch (e) { S.running = false; $('#ptStart').disabled = false; $('#ptStop').disabled = true; toast('启动失败：' + (e.message || e)); }
  }
  function stopPortScan() { if (state.port.taskId) App().StopTask(state.port.taskId); }
  function buildPortReport(S) {
    const s = S.summary || {};
    const open = S.results.filter((r) => r.status === 'open');
    return {
      title: '端口连通性测试报告', kind: '端口测试', target: (S.hosts || []).join(', ') + ' : ' + (S.ports || []).join(','), startedAt: '', durationMs: s.durationMs || 0,
      conclusion: `共探测 ${s.total || S.results.length} 个主机端口组合：开放 ${s.open || 0}，关闭/拒绝 ${s.closed || 0}，超时/被过滤 ${s.filtered || 0}，不可达/错误 ${(s.unreachable || 0) + (s.errors || 0)}。` + (open.length ? '开放端口：' + open.slice(0, 12).map((r) => `${r.ip}:${r.port}${r.service ? '(' + r.service + ')' : ''}`).join('、') : ''),
      overall: open.length ? 'pass' : 'warn',
      summary: [{ key: '主机', value: (S.hosts || []).join(', ') }, { key: '端口', value: (S.ports || []).join(', ') }, { key: '总数', value: String(s.total || 0) }, { key: '开放', value: String(s.open || 0) }, { key: '关闭/拒绝', value: String(s.closed || 0) }, { key: '超时/被过滤', value: String(s.filtered || 0) }, { key: '不可达/错误', value: String((s.unreachable || 0) + (s.errors || 0)) }],
      sections: [{ title: '端口探测明细', columns: ['主机', 'IP', '端口', '服务', '状态', '耗时(ms)', '说明'], rows: S.results.map((r) => [r.host, r.ip || '', String(r.port), r.service || '', statusLabel(r.status), r.rttMs ? r.rttMs.toFixed(1) : '', r.message || '']) }],
    };
  }

  /* ============================ 路由追踪 ============================ */
  function trAppendHop(h) {
    const tb = $('#trTable tbody');
    if (tb.querySelector('.empty')) tb.innerHTML = '';
    const tr = document.createElement('tr');
    const labels = h.labels || [];
    const cell = (i) => {
      const l = labels[i];
      if (l == null) return '<td class="mono muted">—</td>';
      if (l === '*') return '<td class="mono" style="color:#dc2626">*</td>';
      return `<td class="mono">${esc(l)} ms</td>`;
    };
    let remark = h.reached ? '<span class="tag ok">到达目标</span>' : (h.ip ? '' : '<span class="tag muted">无响应</span>');
    if (h.inLoop) remark = `<span class="tag bad">环路区间</span> ${remark}`;
    if (h.inLoop) tr.classList.add('row-loop');
    tr.innerHTML = `<td><b>${h.hop}</b></td><td class="mono">${esc(h.ip || '*')}</td>${cell(0)}${cell(1)}${cell(2)}<td class="mono">${h.avgMs >= 0 ? h.avgMs.toFixed(1) + ' ms' : '—'}</td><td class="mono">${h.lossPct}%</td><td>${remark}</td>`;
    tb.appendChild(tr);
  }
  function trRenderHops(hops) {
    const tb = $('#trTable tbody');
    tb.innerHTML = '';
    if (!hops || !hops.length) { tb.innerHTML = '<tr><td colspan="8" class="empty">没有跳信息</td></tr>'; return; }
    hops.forEach((h) => trAppendHop(h));
  }
  async function startTrace() {
    const T = state.trace;
    if (T.running) return;
    const target = $('#trTarget').value.trim();
    if (!target) { toast('请输入目标 IP 或域名'); return; }
    const req = { taskId: newId('tr'), target, maxHops: Math.min(64, Math.max(1, toNum($('#trHops').value, 30))), timeoutMs: Math.min(10000, Math.max(100, toNum($('#trTimeout').value, 1500))) };
    T.taskId = req.taskId; T.running = true; T.hops = []; T.summary = null; T.target = target; T.startedAt = Date.now();
    $('#trTable tbody').innerHTML = '<tr><td colspan="8" class="empty">追踪中，逐跳结果将实时显示…</td></tr>';
    $('#trSummary').innerHTML = '';
    $('#trLoopAlert').innerHTML = '';
    $('#trExport').disabled = true; $('#trStart').disabled = true; $('#trStop').disabled = false;
    try { await App().StartTrace(req); } catch (e) { T.running = false; $('#trStart').disabled = false; $('#trStop').disabled = true; toast('启动失败：' + (e.message || e)); }
  }
  function stopTrace() { if (state.trace.taskId) App().StopTask(state.trace.taskId); }
  function buildTraceReport(T) {
    const s = T.summary || {};
    const hops = s.hops || T.hops || [];
    const lastIp = hops.length ? (hops[hops.length - 1].ip || '无响应') : '—';
    let conclusion, overall;
    if (s.error) { conclusion = s.error; overall = 'fail'; }
    else if (s.loop) { conclusion = `检测到三层路由环路：${s.loopNote || ''}`; overall = 'fail'; }
    else if (s.reached) { conclusion = `已到达目标 ${s.resolvedIp || s.target}，共 ${hops.length} 跳，耗时 ${((s.durationMs || 0) / 1000).toFixed(1)} 秒`; overall = 'pass'; }
    else { conclusion = `追踪结束（共 ${hops.length} 跳），未确认到达目标，最后一跳：${lastIp}`; overall = 'warn'; }
    return {
      title: '路由追踪报告', kind: '路由追踪', target: s.target || T.target, startedAt: '', durationMs: s.durationMs || 0,
      conclusion,
      overall,
      summary: [{ key: '目标', value: s.target || T.target }, { key: '解析地址', value: s.resolvedIp || '—' }, { key: '跳数', value: String(hops.length) }, { key: '是否到达', value: s.reached ? '是' : '否' }, { key: '路由环路', value: s.loop ? `是（${(s.loopHops || []).join(' → ')} 跳同 IP ${(s.loopIps || []).join(', ')}）` : '否' }, { key: '耗时', value: ((s.durationMs || 0) / 1000).toFixed(1) + ' 秒' }],
      suggestions: s.loop ? ['路径中同一设备重复出现说明三层路由存在环路：检查沿途路由器/三层交换机的静态路由、OSPF/BGP 重分发与默认路由配置，消除互相指回的下一跳', '核对是否配置了指向本机网段的回程路由与策略路由（PBR），必要时在回环设备上查看路由表（display ip routing-table / show ip route）', '如果是二层环引发的广播风暴表现异常，可到「环路检测」页对本机网卡做广播/组播风暴监测'] : [],
      sections: [{
        title: '逐跳明细', columns: ['跃点', 'IP 地址', '探测 1', '探测 2', '探测 3', '平均延迟(ms)', '丢包率(%)', '备注'],
        rows: hops.map((h) => [String(h.hop), h.ip || '*', ...(h.labels || []).slice(0, 3).map((l) => (l === '*' ? '*' : l + ' ms')), h.avgMs >= 0 ? String(h.avgMs) : '', String(h.lossPct), h.reached ? '到达目标' : (h.inLoop ? '环路区间' : '')]),
      }],
    };
  }

  /* ============================ 环路检测 ============================ */
  function loopEligibleAdapters() {
    const ads = (state.sysinfo && state.sysinfo.adapters) || [];
    return ads.filter((a) => a.up && !a.loopback && (a.ipv4 || []).some((x) => x.ip && !/^169\.254\./.test(x.ip)));
  }
  function loopRenderAdapters() {
    const box = $('#loopAdapters');
    if (!box) return;
    const ads = loopEligibleAdapters();
    if (!ads.length) {
      box.innerHTML = '<div class="empty small">未检测到已启用且有 IPv4 地址的网卡（插好网线/连上 Wi-Fi 后点概览页“刷新本机信息”）</div>';
      return;
    }
    const prev = {};
    $$('#loopAdapters input[type=checkbox]').forEach((c) => { prev[c.dataset.name] = c.checked; });
    box.innerHTML = ads.map((a) => {
      const checked = prev[a.name] !== false ? 'checked' : '';
      const v4 = (a.ipv4 || []).filter((x) => x.ip && !/^169\.254\./.test(x.ip))[0] || {};
      return `<label class="loop-adapter"><input type="checkbox" class="chk" data-name="${esc(a.name)}" ${checked}><span class="la-name">${esc(a.name)}</span><span class="la-ip mono">${esc(v4.ip || '—')}${v4.prefix ? '/' + v4.prefix : ''}</span>${a.isDefault ? '<span class="tag info">默认路由</span>' : ''}</label>`;
    }).join('');
  }
  function loopSelectedAdapters() {
    return $$('#loopAdapters input[type=checkbox]:checked').map((c) => c.dataset.name);
  }
  function loopVerdictName(v) { return ({ ok: '正常', warn: '告警', bad: '严重' })[v] || '—'; }
  function loopVerdictTag(v) { return ({ ok: 'ok', warn: 'warn', bad: 'bad' })[v] || 'muted'; }
  function fmt1(v) { const n = Number(v); return Number.isFinite(n) ? (Math.abs(n) >= 100 ? n.toFixed(0) : n.toFixed(1)) : '—'; }
  function loopNeed() { const L = state.loop; return L.samples < 2 ? 1 : 2; }
  function loopAccRow(name) {
    const L = state.loop, a = L.acc[name] || (L.acc[name] = { n: 0, sumNon: 0, maxNon: 0, sumUni: 0, sumPct: 0, maxPct: 0, sumDisc: 0, sumErr: 0, high: 0, bad: 0 });
    return a;
  }
  function loopRowHtml(name, live, acc, verdict, note) {
    const a = acc || null;
    const cur = live ? `${fmt1(live.nonUniPps)}${live.verdict && live.verdict !== 'ok' ? ` <span class="tag ${loopVerdictTag(live.verdict)}">${loopVerdictName(live.verdict)}</span>` : ''}` : '—';
    return `<td><b>${esc(name)}</b></td><td class="mono">${cur}</td><td class="mono">${a ? fmt1(a.sumNon / a.n) : '—'}</td><td class="mono">${a ? fmt1(a.maxNon) : '—'}</td><td class="mono">${a ? fmt1(a.sumUni / a.n) : '—'}</td><td class="mono">${a ? (a.sumPct / a.n).toFixed(1) + '%' : '—'}</td><td class="mono">${a ? fmt1(a.sumDisc / a.n) + ' / ' + fmt1(a.sumErr / a.n) : '—'}</td><td><span class="tag ${loopVerdictTag(verdict)}">${loopVerdictName(verdict)}</span></td><td class="small">${esc(note || '')}</td>`;
  }
  function loopRenderLive() {
    const L = state.loop;
    const tb = $('#loopTable tbody');
    const names = Object.keys(L.acc);
    if (!names.length) { tb.innerHTML = '<tr><td colspan="9" class="empty">正在采样…</td></tr>'; return; }
    const need = loopNeed();
    tb.innerHTML = names.map((name) => {
      const a = L.acc[name];
      const v = a.bad >= need ? 'bad' : (a.high >= need ? 'warn' : 'ok');
      const note = L.running ? '采样中…' : '';
      const tr = document.createElement('tr');
      tr.innerHTML = loopRowHtml(name, L.latest[name], a, v, note);
      return tr.outerHTML;
    }).join('');
  }
  function loopApplySample(s, fromServer) {
    const L = state.loop;
    L.samples = s.index || L.samples + 1;
    if (s.total) L.total = s.total;
    (s.adapters || []).forEach((r) => {
      L.latest[r.name] = r;
      const a = loopAccRow(r.name);
      a.n++; a.sumNon += r.nonUniPps || 0; a.maxNon = Math.max(a.maxNon, r.nonUniPps || 0);
      a.sumUni += r.uniPps || 0; a.sumPct += r.nonUniPct || 0; a.maxPct = Math.max(a.maxPct, r.nonUniPct || 0);
      a.sumDisc += r.discardPps || 0; a.sumErr += r.errorPps || 0;
      if (r.verdict === 'bad') a.bad++; else if (r.verdict === 'warn') a.high++;
      L.sampleLog.push([String(s.index), new Date().toLocaleTimeString('zh-CN', { hour12: false }), r.name, fmt1(r.rxPps), fmt1(r.uniPps), fmt1(r.nonUniPps), (r.nonUniPct || 0).toFixed(1), (r.rxMbps || 0).toFixed(2), fmt1(r.discardPps), fmt1(r.errorPps), loopVerdictName(r.verdict)]);
      if (L.sampleLog.length > 4000) L.sampleLog.splice(0, L.sampleLog.length - 4000);
    });
    const pct = L.total ? Math.min(100, Math.round((L.samples / L.total) * 100)) : 0;
    $('#loopBar').style.width = pct + '%';
    $('#loopProgText').textContent = `${fromServer ? '采样中' : '已采样'} ${L.samples} / ${L.total} 点 · ${((L.req && L.req.intervalMs) || 1000) / 1000} 秒/点`;
    loopRenderLive();
  }
  async function startLoop() {
    const L = state.loop;
    if (L.running) return;
    const adapters = loopSelectedAdapters();
    const durationSec = Math.min(120, Math.max(5, toNum($('#loopDur').value, 15)));
    const intervalMs = Math.min(5000, Math.max(250, toNum($('#loopInt').value, 1000)));
    let warnPps = Math.max(10, toNum($('#loopWarn').value, 200));
    let badPps = Math.max(20, toNum($('#loopBad').value, 1000));
    if (badPps < warnPps) badPps = warnPps * 5;
    const pctWarn = Math.min(100, Math.max(1, toNum($('#loopPct').value, 30)));
    const req = { taskId: newId('lp'), adapters, durationSec, intervalMs, warnPps, badPps, pctWarn };
    L.taskId = req.taskId; L.running = true; L.summary = null; L.startedAt = Date.now(); L.req = req; L.latest = {}; L.acc = {}; L.samples = 0; L.sampleLog = [];
    L.total = Math.floor((durationSec * 1000) / intervalMs);
    $('#loopTable tbody').innerHTML = '<tr><td colspan="9" class="empty">正在采样…</td></tr>';
    $('#loopBar').style.width = '0%'; $('#loopProgText').textContent = `采样中 0 / ${L.total} 点`;
    $('#loopVerdict').innerHTML = ''; $('#loopConclusion').innerHTML = '';
    $('#loopExport').disabled = true; $('#loopStart').disabled = true; $('#loopStop').disabled = false;
    try { await App().StartLoopCheck(req); } catch (e) { L.running = false; $('#loopStart').disabled = false; $('#loopStop').disabled = true; toast('启动失败：' + (e.message || e)); }
  }
  function stopLoop() { if (state.loop.taskId) App().StopTask(state.loop.taskId); }
  function loopRenderSummary(S) {
    const L = state.loop;
    const ads = S.adapters || [];
    $('#loopBar').style.width = '100%';
    $('#loopProgText').textContent = `${S.stopped ? '已手动停止' : '监测完成'} · ${S.samples} 个采样点 · ${((S.durationMs || 0) / 1000).toFixed(1)} 秒`;
    const cls = S.verdict === 'ok' ? 'ok' : S.verdict === 'warn' ? 'warn' : 'bad';
    const tag = S.verdict === 'ok' ? 'pass' : (S.verdict === 'warn' ? 'warn' : 'fail');
    $('#loopVerdict').innerHTML = `<span class="tag ${cls}">综合判定：${loopVerdictName(S.verdict)}</span>` + `<span class="chip">网卡 <b>${ads.length}</b></span><span class="chip">告警阈值 <b>${S.warnPps} pps / ${S.pctWarn}%</b></span><span class="chip">严重阈值 <b>${S.badPps} pps</b></span>`;
    const tb = $('#loopTable tbody');
    if (!ads.length) {
      tb.innerHTML = `<tr><td colspan="9" class="empty">${esc(S.error || '没有可展示的网卡数据')}</td></tr>`;
    } else {
      tb.innerHTML = ads.map((a) => {
        const live = L.latest[a.name];
        const tr = document.createElement('tr');
        const n = a.samples || 1;
        tr.innerHTML = loopRowHtml(a.name, live, { n, sumNon: (a.avgNonUniPps || 0) * n, maxNon: a.maxNonUniPps || 0, sumUni: (a.avgUniPps || 0) * n, sumPct: (a.avgNonUniPct || 0) * n, sumDisc: (a.avgDiscardPps || 0) * n, sumErr: (a.avgErrorPps || 0) * n }, a.verdict, a.note || '');
        return tr.outerHTML;
      }).join('');
    }
    $('#loopConclusion').innerHTML = S.error
      ? `<div class="conclusion fail"><div class="ct">监测失败</div><div>${esc(S.error)}</div></div>`
      : `<div class="conclusion ${tag}"><div class="ct">${S.verdict === 'ok' ? '未发现环路风暴迹象' : (S.verdict === 'warn' ? '发现疑似广播/组播风暴迹象（告警）' : '发现明显广播/组播风暴迹象（严重）')}</div><div>${esc(S.conclusion || '')}</div>` + ((S.advice || []).length ? '<ul>' + S.advice.map((x) => `<li>${esc(x)}</li>`).join('') + '</ul>' : '') + '</div>';
  }
  function buildLoopReport(S) {
    const s = S || state.loop.summary || {};
    const ads = s.adapters || [];
    const lvl = s.verdict === 'ok' ? 'pass' : s.verdict === 'warn' ? 'warn' : 'fail';
    return {
      title: '环路 / 广播风暴监测报告', kind: '环路检测', target: ads.map((a) => a.name).join(', ') || '本机网卡',
      startedAt: s.startedAt || '', durationMs: s.durationMs || 0,
      conclusion: s.error ? s.error : (s.conclusion || ''),
      overall: s.error ? 'fail' : lvl,
      summary: [
        { key: '综合判定', value: loopVerdictName(s.verdict) }, { key: '监测网卡', value: ads.map((a) => a.name).join('、') || '—' },
        { key: '采样点', value: String(s.samples || 0) }, { key: '采样时长', value: (s.durationSec || 0) + ' 秒' }, { key: '采样间隔', value: (s.intervalMs || 0) + ' ms' },
        { key: '告警阈值', value: (s.warnPps || '') + ' 非单播 pps / 占比 ' + (s.pctWarn || '') + '%' }, { key: '严重阈值', value: (s.badPps || '') + ' 非单播 pps' }, { key: '是否手动停止', value: s.stopped ? '是' : '否' },
      ],
      suggestions: s.advice || [],
      sections: [
        { title: '各网卡统计', columns: ['网卡', '描述', '链路(Mbps)', '平均非单播 pps', '峰值非单播 pps', '平均单播 pps', '平均占比(%)', '最大占比(%)', '平均丢包 pps', '平均错包 pps', '告警采样', '严重采样', '判定', '说明'], rows: ads.map((a) => [a.name, a.description || '', String(a.linkMbps || 0), fmt1(a.avgNonUniPps), fmt1(a.maxNonUniPps), fmt1(a.avgUniPps), (a.avgNonUniPct || 0).toFixed(1), (a.maxNonUniPct || 0).toFixed(1), fmt1(a.avgDiscardPps), fmt1(a.avgErrorPps), String(a.highSamples || 0), String(a.badSamples || 0), loopVerdictName(a.verdict), a.note || '']) },
      ].concat((state.loop.sampleLog || []).length ? [{ title: '采样明细', columns: ['序号', '时间', '网卡', '接收 pps', '单播 pps', '非单播 pps', '非单播占比(%)', '接收 Mbps', '丢包 pps', '错包 pps', '判定'], rows: state.loop.sampleLog.slice(0, 2000) }] : []),
    };
  }

  /* ============================ 设备发现 ============================ */
  function dvEligibleAdapters() {
    const ads = (state.sysinfo && state.sysinfo.adapters) || [];
    return ads.filter((a) => a.up && !a.loopback && (a.ipv4 || []).some((x) => x.ip && !/^169\.254\./.test(x.ip)));
  }
  function dvRenderAdapters() {
    const box = $('#dvAdapters');
    if (!box) return;
    const ads = dvEligibleAdapters();
    if (!ads.length) {
      box.innerHTML = '<div class="empty small">未检测到已启用且有 IPv4 地址的网卡（插好网线/连上 Wi-Fi 后点概览页“刷新本机信息”）</div>';
      return;
    }
    const prev = {};
    $$('#dvAdapters input[type=checkbox]').forEach((c) => { prev[c.dataset.name] = c.checked; });
    box.innerHTML = ads.map((a) => {
      const checked = prev[a.name] !== false ? 'checked' : '';
      const v4 = (a.ipv4 || []).filter((x) => x.ip && !/^169\.254\./.test(x.ip))[0] || {};
      return `<label class="loop-adapter"><input type="checkbox" class="chk" data-name="${esc(a.name)}" ${checked}><span class="la-name">${esc(a.name)}</span><span class="la-ip mono">${esc(v4.ip || '—')}${v4.prefix ? '/' + v4.prefix : ''}</span>${a.isDefault ? '<span class="tag info">默认路由</span>' : ''}</label>`;
    }).join('');
  }
  function dvSelectedAdapters() {
    return $$('#dvAdapters input[type=checkbox]:checked').map((c) => c.dataset.name);
  }
  function dvSorted() {
    return Object.values(state.discover.devices || {}).sort((a, b) => {
      const x = ipToU32(a.ip), y = ipToU32(b.ip);
      if (Number.isFinite(x) && Number.isFinite(y)) return x - y;
      return String(a.ip).localeCompare(String(b.ip));
    });
  }
  function dvRenderTable(emptyText) {
    const list = dvSorted();
    const tb = $('#dvTable tbody');
    if (!list.length) {
      tb.innerHTML = `<tr><td colspan="7" class="empty">${esc(emptyText || '暂未发现设备')}</td></tr>`;
      return;
    }
    tb.innerHTML = list.map((d) => {
      const mac = d.mac ? `<span class="mono">${esc(d.mac)}</span>${d.vendor ? `<div class="small muted">${esc(d.vendor)}</div>` : ''}` : '<span class="muted">—</span>';
      const src = (d.sources || []).map((s) => `<span class="tag info">${esc(s)}</span>`).join(' ');
      const svc = (d.services || []).length ? d.services.map((s) => `<span class="tag ok">${esc(s)}</span>`).join(' ') : '<span class="muted">—</span>';
      return `<tr><td class="mono"><b>${esc(d.ip)}</b></td><td>${esc(d.name || '—')}</td><td>${esc(d.model || '—')}</td><td>${mac}</td><td>${src || '—'}</td><td>${svc}</td><td class="small">${esc(d.detail || '—')}</td></tr>`;
    }).join('');
  }
  async function startDiscover() {
    const D = state.discover;
    if (D.running) return;
    const adapters = dvSelectedAdapters();
    if (!adapters.length) { toast('请至少勾选一块监听网卡'); return; }
    const dur = Math.min(30, Math.max(3, toNum($('#dvDur').value, 8)));
    const req = { taskId: newId('dv'), durationSec: dur, adapters, active: $('#dvActive').checked };
    D.taskId = req.taskId; D.running = true; D.devices = {}; D.summary = null; D.startedAt = Date.now(); D.dur = dur;
    $('#dvTable tbody').innerHTML = '<tr><td colspan="7" class="empty">正在监听 mDNS / SSDP / WS-Discovery / LLMNR…</td></tr>';
    $('#dvSummary').innerHTML = ''; $('#dvNotes').innerHTML = '';
    $('#dvBar').style.width = '0%'; $('#dvProgText').textContent = `监听中 0 / ${dur} 秒`;
    $('#dvStart').disabled = true; $('#dvStop').disabled = false; $('#dvExport').disabled = true;
    try { await App().StartDiscover(req); } catch (e) {
      D.running = false; $('#dvStart').disabled = false; $('#dvStop').disabled = true; toast('启动失败：' + (e.message || e));
    }
  }
  function stopDiscover() { if (state.discover.taskId) App().StopTask(state.discover.taskId); }
  function buildDiscoverReport(S) {
    const s = S || state.discover.summary || {};
    const devs = s.devices || [];
    const counts = s.counts || {};
    const keys = Object.keys(counts);
    return {
      title: '局域网设备发现报告', kind: '设备发现', target: `本网段发现协议监听 ${s.durationSec || ''} 秒`,
      startedAt: s.startedAt || '', durationMs: s.durationMs || 0,
      conclusion: s.error ? s.error : `共发现 ${devs.length} 台设备（监听 ${s.durationSec || 0} 秒${s.stopped ? '，手动停止' : ''}）` + (keys.length ? `；来源统计：${keys.map((k) => k + ' ' + counts[k] + ' 台').join('、')}` : '；未收到任何发现协议报文'),
      overall: s.error ? 'fail' : (devs.length ? 'pass' : 'warn'),
      summary: [{ key: '发现设备', value: String(devs.length) }, { key: '监听时长', value: (s.durationSec || 0) + ' 秒' }, { key: '是否手动停止', value: s.stopped ? '是' : '否' }].concat(keys.map((k) => ({ key: k + ' 发现', value: String(counts[k]) + ' 台' }))),
      suggestions: s.notes || [],
      sections: [{
        title: '设备列表', columns: ['IP 地址', '名称', '型号 / 厂商', 'MAC 地址', '网卡厂商', '来源协议', '服务 / 设备类型', '详情'],
        rows: devs.map((d) => [d.ip, d.name || '', d.model || '', d.mac || '', d.vendor || '', (d.sources || []).join(' / '), (d.services || []).join(' / '), d.detail || '']),
      }],
    };
  }

  /* ============================ MTU 探测 ============================ */
  function mtuPhaseName(p) { return ({ target: '目标', gateway: '网关' })[p] || p || '—'; }
  function mtuVerdictName(v) { return ({ ok: '正常', warn: '偏小 / 需关注', bad: '异常' })[v] || '—'; }
  function mtuRttText(ok, rtt) { if (!ok) return '—'; const n = Number(rtt) || 0; return n > 0 ? fmt1(n) : '<1'; }
  function mtuAppendStep(st) {
    const tb = $('#mtuTable tbody');
    if (tb.querySelector('.empty')) tb.innerHTML = '';
    const tr = document.createElement('tr');
    tr.innerHTML = `<td><span class="tag ${st.phase === 'gateway' ? 'info' : 'muted'}">${esc(mtuPhaseName(st.phase))}</span></td><td class="mono">${st.seq}</td><td class="mono"><b>${st.mtu}</b></td><td class="mono">${st.payload}</td><td>${st.ok ? '<span class="tag ok">可通</span>' : '<span class="tag bad">不通过</span>'}</td><td class="mono">${mtuRttText(st.ok, st.rttMs)}</td><td class="small">${esc(st.note || (st.ok ? '收到回显应答' : ''))}</td>`;
    tb.appendChild(tr);
  }
  async function startMtu() {
    const M = state.mtu;
    if (M.running) return;
    const target = ($('#mtuTarget').value || '').trim();
    const maxMtu = Math.min(9000, Math.max(576, toNum($('#mtuMax').value, 1500)));
    const timeoutMs = Math.min(5000, Math.max(300, toNum($('#mtuTimeout').value, 1200)));
    const req = { taskId: newId('mtu'), target, maxMtu, timeoutMs, probeGateway: $('#mtuGw').checked };
    M.taskId = req.taskId; M.running = true; M.steps = []; M.summary = null; M.target = target;
    $('#mtuTable tbody').innerHTML = '<tr><td colspan="7" class="empty">正在探测…</td></tr>';
    $('#mtuSummary').innerHTML = ''; $('#mtuStats').innerHTML = ''; $('#mtuConclusion').innerHTML = ''; $('#mtuPhase').innerHTML = '';
    $('#mtuStart').disabled = true; $('#mtuStop').disabled = false; $('#mtuExport').disabled = true;
    try { await App().StartMtuProbe(req); } catch (e) {
      M.running = false; $('#mtuStart').disabled = false; $('#mtuStop').disabled = true; toast('启动失败：' + (e.message || e));
    }
  }
  function stopMtu() { if (state.mtu.taskId) App().StopTask(state.mtu.taskId); }
  function mtuRenderSummary(S) {
    const cls = S.verdict === 'ok' ? 'ok' : S.verdict === 'warn' ? 'warn' : 'bad';
    $('#mtuSummary').innerHTML = `<span class="tag ${cls}">综合判定：${mtuVerdictName(S.verdict)}</span>`
      + `<span class="chip">目标 <b>${esc(S.target || '—')}</b></span>` + (S.resolvedIp ? `<span class="chip">解析 <b class="mono">${esc(S.resolvedIp)}</b></span>` : '')
      + `<span class="chip">路径 MTU <b class="mono">${S.pathMtu || '—'}</b></span><span class="chip">探测次数 <b>${(S.steps || []).length}</b></span><span class="chip">耗时 <b>${((S.durationMs || 0) / 1000).toFixed(2)} s</b></span>`
      + (S.stopped ? '<span class="chip">已手动停止</span>' : '');
    const stat = (k, v, c) => `<div class="stat"><div class="k">${k}</div><div class="v ${c || ''}">${v}</div></div>`;
    const pm = S.pathMtu || 0, gm = S.gatewayMtu || 0;
    $('#mtuStats').innerHTML = stat('路径 MTU', pm ? String(pm) : '—', pm >= 1500 ? 'ok' : (pm >= 1280 ? 'warn' : 'bad'))
      + stat('最大 ICMP 负载', S.pathPayload ? String(S.pathPayload) : '—', S.pathPayload >= 1472 ? 'ok' : (S.pathPayload ? 'warn' : ''))
      + stat('本机网卡 MTU', S.localMtu ? String(S.localMtu) : '—', '')
      + stat('本机出口网卡', esc(S.ifaceName || '—'), '')
      + stat('默认网关', esc(S.gateway || '—'), '')
      + stat('网关侧 MTU', gm ? String(gm) : '—', gm >= 1500 ? 'ok' : (gm ? 'warn' : ''));
    $('#mtuConclusion').innerHTML = S.error
      ? `<div class="conclusion fail"><div class="ct">探测失败</div><div>${esc(S.error)}</div></div>`
      : `<div class="conclusion ${S.verdict === 'ok' ? 'pass' : (S.verdict === 'warn' ? 'warn' : 'fail')}"><div class="ct">${S.verdict === 'ok' ? '路径 MTU 正常（≥ 1500 字节）' : (S.verdict === 'warn' ? '路径 MTU 偏小 / 需关注' : '路径 MTU 异常或无法判定')}</div><div>${esc(S.conclusion || '')}</div>` + ((S.advice || []).length ? '<ul>' + S.advice.map((x) => `<li>${esc(x)}</li>`).join('') + '</ul>' : '') + '</div>';
  }
  function buildMtuReport(S) {
    const s = S || state.mtu.summary || {};
    const lvl = s.error ? 'fail' : (s.verdict === 'ok' ? 'pass' : (s.verdict === 'warn' ? 'warn' : 'fail'));
    return {
      title: '路径 MTU 探测报告', kind: 'MTU 探测', target: s.target || state.mtu.target || '默认网关',
      startedAt: s.startedAt || '', durationMs: s.durationMs || 0,
      conclusion: s.error ? s.error : (s.conclusion || ''), overall: lvl,
      summary: [
        { key: '目标', value: s.target || '默认网关' }, { key: '解析地址', value: s.resolvedIp || '—' },
        { key: '路径 MTU', value: s.pathMtu ? String(s.pathMtu) : '—' }, { key: '最大 ICMP 负载', value: s.pathPayload ? String(s.pathPayload) : '—' },
        { key: '本机网卡 MTU', value: (s.localMtu || '—') + (s.ifaceName ? `（${s.ifaceName}）` : '') },
        { key: '默认网关', value: s.gateway || '—' }, { key: '到网关 MTU', value: s.gatewayMtu ? String(s.gatewayMtu) : '—' },
        { key: '综合判定', value: mtuVerdictName(s.verdict) }, { key: '是否手动停止', value: s.stopped ? '是' : '否' },
      ],
      suggestions: s.advice || [],
      sections: [{
        title: '探测过程', columns: ['阶段', '序号', '测试 MTU', 'ICMP 负载(字节)', '结果', 'RTT(ms)', '说明'],
        rows: (s.steps || []).map((x) => [mtuPhaseName(x.phase), String(x.seq), String(x.mtu), String(x.payload), x.ok ? '可通' : '不通过', mtuRttText(x.ok, x.rttMs), x.note || '']),
      }],
    };
  }

  /* ============================ 子网计算器（纯前端） ============================ */
  function snParseIP(s) {
    const m = String(s || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    const p = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (p.some((x) => x > 255)) return null;
    return (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) >>> 0;
  }
  function snMaskOf(prefix) { return prefix <= 0 ? 0 : ((0xFFFFFFFF << (32 - prefix)) >>> 0); }
  function snValidMask(m) { m = m >>> 0; if (m === 0) return false; const inv = (~m) >>> 0; return (inv & (inv + 1)) === 0; }
  function snPrefixOfMask(m) { const inv = (~m) >>> 0; let hostBits = 0; while (hostBits < 32 && ((inv >>> hostBits) & 1)) hostBits++; return 32 - hostBits; }
  function snBin(v) { return (v >>> 0).toString(2).padStart(32, '0').replace(/(.{8})(?=.)/g, '$1.'); }
  function snClass(ip) {
    const a = (ip >>> 24) & 255;
    if (a < 128) return 'A 类（1.0.0.0 – 126.255.255.255，默认掩码 /8）';
    if (a < 192) return 'B 类（128.0.0.0 – 191.255.255.255，默认掩码 /16）';
    if (a < 224) return 'C 类（192.0.0.0 – 223.255.255.255，默认掩码 /24）';
    if (a < 240) return 'D 类（224.0.0.0 – 239.255.255.255，组播）';
    return 'E 类（240.0.0.0 – 255.255.255.255，保留）';
  }
  function snAddrKind(ip) {
    const a = (ip >>> 24) & 255, b = (ip >>> 16) & 255;
    const tags = [];
    if (ip === 0) tags.push('未指定地址 0.0.0.0');
    if (a === 10) tags.push('私有地址（RFC 1918：10.0.0.0/8）');
    if (a === 172 && b >= 16 && b <= 31) tags.push('私有地址（RFC 1918：172.16.0.0/12）');
    if (a === 192 && b === 168) tags.push('私有地址（RFC 1918：192.168.0.0/16）');
    if (a === 100 && b >= 64 && b <= 127) tags.push('运营商级 NAT（CGNAT 100.64.0.0/10）');
    if (a === 127) tags.push('回环地址（127.0.0.0/8）');
    if (a === 169 && b === 254) tags.push('链路本地地址（APIPA 169.254.0.0/16）');
    if (a >= 224 && a <= 239) tags.push('组播地址（224.0.0.0/4）');
    if (a >= 240) tags.push('保留地址（240.0.0.0/4）');
    if (ip === 0xFFFFFFFF) tags.push('受限广播地址 255.255.255.255');
    if (!tags.length) tags.push('公网可路由单播地址');
    return tags.join('；');
  }
  function snParseInput(raw) {
    const s = String(raw || '').trim();
    if (!s) return { error: '请输入要计算的 IP 网段，例如 192.168.1.35/23' };
    // 地址范围：10.0.0.1-254 或 10.0.0.1-10.0.0.200
    const rm = s.match(/^([0-9.]+)\s*-\s*([0-9.]+)$/);
    if (rm) {
      let a = snParseIP(rm[1]);
      if (a === null) return { error: '范围的起始地址不是合法 IPv4：' + rm[1] };
      let b;
      if (/^\d{1,3}$/.test(rm[2])) {
        const last = Number(rm[2]);
        if (last > 255) return { error: '范围的结束地址须在 0~255 之间：' + rm[2] };
        b = (((a & 0xFFFFFF00) >>> 0) + last) >>> 0;
      } else {
        b = snParseIP(rm[2]);
        if (b === null) return { error: '范围的结束地址不是合法 IPv4：' + rm[2] };
      }
      if (b < a) { const t = a; a = b; b = t; }
      const count = b - a + 1;
      const diff = (a ^ b) >>> 0;
      const hostBits = diff === 0 ? 0 : Math.floor(Math.log2(diff)) + 1;
      const prefix = 32 - hostBits;
      const mask = snMaskOf(prefix);
      const net = (a & mask) >>> 0;
      const bcast = (net | ((~mask) >>> 0)) >>> 0;
      let usable, first, last;
      if (prefix === 32) { usable = 1; first = u32ToIp(net); last = first; }
      else if (prefix === 31) { usable = 2; first = u32ToIp(net); last = u32ToIp(bcast); }
      else { usable = Math.pow(2, 32 - prefix) - 2; first = u32ToIp((net + 1) >>> 0); last = u32ToIp((bcast - 1) >>> 0); }
      return { mode: 'range', startIp: u32ToIp(a), endIp: u32ToIp(b), rangeCount: count, cidr: u32ToIp(net) + '/' + prefix, net: u32ToIp(net), bcast: u32ToIp(bcast), mask: u32ToIp(mask), first, last, usable, startA: a, startBin: snBin(a) };
    }
    // CIDR / IP 掩码：192.168.1.35/23、192.168.1.35/255.255.254.0、192.168.1.35 255.255.254.0、192.168.1.35 23
    let ipPart = s, maskPart = '';
    const m = s.match(/^([0-9.]+)\s*\/\s*([0-9.]+)$/) || s.match(/^([0-9.]+)\s+([0-9.]+)$/);
    let prefix = 32, note = '';
    if (m) {
      ipPart = m[1]; maskPart = m[2];
      if (/^\d{1,2}$/.test(maskPart)) {
        prefix = Number(maskPart);
        if (prefix > 32) return { error: '前缀长度必须在 0~32 之间：/' + maskPart };
      } else {
        const mv = snParseIP(maskPart);
        if (mv === null) return { error: '子网掩码格式不正确：' + maskPart };
        if (!snValidMask(mv)) return { error: '子网掩码不连续（必须是连续 1 后跟连续 0），例如 255.255.254.0：' + maskPart };
        prefix = snPrefixOfMask(mv);
      }
    } else if (!snParseIP(s)) {
      return { error: '无法识别输入：' + s + '（支持 192.168.1.35/23、192.168.1.35 255.255.254.0、10.0.0.1-254）' };
    } else {
      note = '未写掩码，按 /32 单地址计算';
    }
    const ip = snParseIP(ipPart);
    if (ip === null) return { error: '不是合法的 IPv4 地址：' + ipPart };
    if (!m && prefix === 32) note = '未写掩码，按 /32 单地址计算';
    if (prefix === 32) note = '单地址（/32 主机路由）';
    else if (prefix === 31) note = '点对点链路（/31，RFC 3021，两个地址都可用）';
    const mask = snMaskOf(prefix);
    const inv = (~mask) >>> 0;
    const net = (ip & mask) >>> 0;
    const bcast = (net | inv) >>> 0;
    const total = Math.pow(2, 32 - prefix);
    let usable, first, last;
    if (prefix === 32) { usable = 1; first = u32ToIp(net); last = first; }
    else if (prefix === 31) { usable = 2; first = u32ToIp(net); last = u32ToIp(bcast); }
    else { usable = total - 2; first = u32ToIp((net + 1) >>> 0); last = u32ToIp((bcast - 1) >>> 0); }
    return {
      mode: 'cidr', ip: u32ToIp(ip), prefix, mask: u32ToIp(mask), wildcard: u32ToIp(inv), net: u32ToIp(net), bcast: u32ToIp(bcast),
      first, last, total, usable, cls: snClass(ip), addrKind: snAddrKind(ip), bin: snBin(ip), maskBin: snBin(mask), netBin: snBin(net), hostBin: snBin(inv),
      hostIdx: (ip - net) >>> 0, note,
    };
  }
  function snRender(res) {
    const errBox = $('#snError'), box = $('#snResult'), chips = $('#snChips');
    if (res.error) {
      errBox.textContent = res.error; errBox.classList.remove('hidden');
      chips.innerHTML = ''; box.innerHTML = ''; state.subnet.res = null;
      $('#snToSweep').disabled = true; $('#snCheckResult').innerHTML = '';
      return;
    }
    errBox.classList.add('hidden');
    state.subnet.res = res;
    $('#snToSweep').disabled = false;
    const kv = (k, v, mono) => `<div class="kv"><div class="k">${k}</div><div class="v ${mono === false ? '' : 'mono'}">${v}</div></div>`;
    if (res.mode === 'range') {
      chips.innerHTML = `<span class="chip">输入类型 <b>地址范围</b></span><span class="chip">起始 <b class="mono">${res.startIp}</b></span><span class="chip">结束 <b class="mono">${res.endIp}</b></span><span class="chip">地址数 <b>${res.rangeCount}</b></span><span class="chip">最小覆盖网段 <b class="mono">${res.cidr}</b></span>`;
      box.innerHTML = [
        kv('起始地址', res.startIp), kv('结束地址', res.endIp), kv('地址总数', String(res.rangeCount)), kv('最小覆盖 CIDR', res.cidr),
        kv('覆盖网络地址', res.net), kv('覆盖广播地址', res.bcast), kv('子网掩码', res.mask), kv('反掩码（通配符）', u32ToIp((~snParseIP(res.mask)) >>> 0)),
        kv('覆盖范围可用主机', `${res.first} – ${res.last}（共 ${res.usable} 个）`), kv('起始地址属性', snAddrKind(res.startA), false), kv('起始地址二进制', `<span style="font-size:11px">${res.startBin}</span>`),
      ].join('');
      return;
    }
    chips.innerHTML = `<span class="chip">IP 类别 <b>${res.cls.split('（')[0]}</b></span><span class="chip">前缀 <b>/${res.prefix}</b></span><span class="chip">掩码 <b class="mono">${res.mask}</b></span>` + (res.note ? `<span class="chip">${esc(res.note)}</span>` : '');
    box.innerHTML = [
      kv('输入 IP', res.ip), kv('前缀长度', '/' + res.prefix + `（${res.prefix} 位网络位 / ${32 - res.prefix} 位主机位）`), kv('子网掩码', res.mask), kv('反掩码（通配符）', res.wildcard),
      kv('网络地址', res.net), kv('广播地址', res.bcast), kv('可用主机范围', res.first + ' – ' + res.last),
      kv('地址总数', String(res.total)), kv('可用主机数', String(res.usable)),
      kv('IP 类别', res.cls, false), kv('地址属性', res.addrKind, false),
      kv('IP 二进制', `<span style="font-size:11px">${res.bin}</span>`), kv('掩码二进制', `<span style="font-size:11px">${res.maskBin}</span>`),
      kv('网络位二进制', `<span style="font-size:11px">${res.netBin}</span>`), kv('主机位二进制', `<span style="font-size:11px">${res.hostBin}</span>`),
      kv('主机位序号', String(res.hostIdx)),
    ].join('');
  }
  function snRun() {
    snRender(snParseInput($('#snInput').value));
    if (($('#snCheckIp').value || '').trim()) snCheckIp();
  }
  function snCheckIp() {
    const res = state.subnet.res;
    const out = $('#snCheckResult');
    const raw = ($('#snCheckIp').value || '').trim();
    if (!raw) { out.textContent = '请输入要检查的 IP'; return; }
    const ip = snParseIP(raw);
    if (ip === null) { out.innerHTML = '<span class="tag bad">格式错误</span> 不是合法的 IPv4 地址'; return; }
    if (!res) { out.textContent = '请先在上方输入网段并点击“计算”'; return; }
    let msg = '';
    if (res.mode === 'range') {
      const a = snParseIP(res.startIp), b = snParseIP(res.endIp);
      msg = (ip >= a && ip <= b)
        ? `<span class="tag ok">属于</span> 该地址范围（第 <b>${ip - a + 1}</b> 个地址）`
        : `<span class="tag muted">不属于</span> 该地址范围（${res.startIp} – ${res.endIp}）`;
      out.innerHTML = msg;
      return;
    }
    const maskN = snParseIP(res.mask), netN = snParseIP(res.net), bcastN = snParseIP(res.bcast);
    if (((ip & maskN) >>> 0) !== netN) {
      msg = `<span class="tag muted">不属于</span> 网段 ${res.net}/${res.prefix}`;
    } else {
      const idx = (ip - netN) >>> 0;
      let role;
      if (res.prefix <= 30) {
        if (ip === netN) role = '（网络地址，不可分配给主机）';
        else if (ip === bcastN) role = '（广播地址）';
        else role = `（网段内第 ${idx} 个地址，第 ${idx} 个可用主机）`;
      } else role = `（网段内第 ${idx + 1} 个地址）`;
      msg = `<span class="tag ok">属于</span> 网段 ${res.net}/${res.prefix}${role}`;
    }
    const hit = [];
    ((state.sysinfo && state.sysinfo.adapters) || []).forEach((a) => {
      if (!a.up || a.loopback) return;
      (a.ipv4 || []).forEach((v) => {
        if (!v.cidr) return;
        const parts = String(v.cidr).split('/');
        const p = Number(parts[1]), n = snParseIP(parts[0]);
        if (n === null || !Number.isFinite(p) || p < 0 || p > 32) return;
        const mk = snMaskOf(p);
        if (((ip & mk) >>> 0) === ((n & mk) >>> 0)) hit.push(`${a.name} ${v.cidr}`);
      });
    });
    if (hit.length) msg += `；<span class="tag info">本机网卡</span> ${esc(hit.join('、'))}`;
    out.innerHTML = msg;
  }
  function snToSweep() {
    const res = state.subnet.res;
    if (!res) { toast('请先计算子网'); return; }
    const S = state.sweep;
    if (S.running) { toast('网段扫描进行中，请先停止或等待完成'); return; }
    let cidr;
    if (res.mode === 'range') {
      const s3 = res.startIp.slice(0, res.startIp.lastIndexOf('.'));
      const e3 = res.endIp.slice(0, res.endIp.lastIndexOf('.'));
      cidr = s3 === e3 ? `${res.startIp}-${res.endIp.slice(res.endIp.lastIndexOf('.') + 1)}` : res.cidr;
    } else if (res.prefix >= 31) cidr = `${res.ip}/${res.prefix}`;
    else cidr = `${res.net}/${res.prefix}`;
    const toks = splitSweepInput($('#swSubnet').value);
    if (!toks.includes(cidr)) toks.push(cidr);
    $('#swSubnet').value = toks.join('\n');
    S.summary = null; S.results = {}; S.hosts = []; S.done = 0; S.online = 0; S.selectedIp = ''; S.conflictCount = 0;
    showPage('sweep');
    swSyncLocalChips(); swPreview();
    toast('已把 ' + cidr + ' 写入网段扫描输入框');
  }
  function snInit() {
    const S = state.subnet;
    if (S.inited) return;
    S.inited = true;
    const tb = $('#snPrefixTable tbody');
    if (tb) {
      const prefixes = [8, 16, 20, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32];
      tb.innerHTML = prefixes.map((p) => {
        const mask = snMaskOf(p);
        const hosts = p === 32 ? 1 : (p === 31 ? 2 : Math.pow(2, 32 - p) - 2);
        const ex = snParseInput('10.10.10.1/' + p);
        const cidr = ex.error ? '' : (ex.net + '/' + p);
        return `<tr data-cidr="${cidr}" style="cursor:pointer"><td class="mono"><b>/${p}</b></td><td class="mono">${u32ToIp(mask)}</td><td class="mono">${u32ToIp((~mask) >>> 0)}</td><td class="mono">${hosts.toLocaleString('en-US')}</td><td class="mono">${cidr}</td></tr>`;
      }).join('');
    }
    snRun();
  }

  /* ============================ DNS ============================ */
  function renderDNS(resp) {
    const box = $('#dnsResults');
    if (resp.error) { box.innerHTML = `<div class="card"><div class="alert">${esc(resp.error)}</div></div>`; return; }
    if (!resp.results || !resp.results.length) { box.innerHTML = '<div class="card"><div class="alert info">请至少选择一个 DNS 服务器</div></div>'; return; }
    box.innerHTML = resp.results.map((r) => {
      const head = r.isSystem && (r.server === '系统默认') ? '系统 DNS' : esc(r.server);
      let body = '';
      if (!r.ok) body = `<div class="small" style="color:#b91c1c">${esc(r.error || '查询失败')}</div>`;
      else if (!r.records || !r.records.length) body = `<div class="muted small">无记录（RCODE：${esc(r.rcode)}）</div>`;
      else body = r.records.map((rec) => `<div class="rec"><span class="ty">${esc(rec.type)}</span><span class="val">${esc(rec.value)}</span><span class="ttl">TTL ${rec.ttl}</span></div>`).join('');
      return `<div class="dns-card">
        <div class="head"><span class="srv">${head}${r.isSystem ? ' <span class="tag info">系统</span>' : ''}</span>
        <span>${r.ok ? `<span class="mono small">${r.elapsedMs} ms</span> <span class="tag ${r.rcode === 'NOERROR' ? 'ok' : 'warn'}">${esc(r.rcode || '')}</span>` : '<span class="tag bad">失败</span>'}</span></div>
        ${body}
      </div>`;
    }).join('');
  }
  function buildDNSReport(resp) {
    const rows = [];
    (resp.results || []).forEach((r) => {
      if (!r.ok) { rows.push([r.server, r.isSystem ? '系统' : '', '失败', r.rcode || '', String(r.elapsedMs || 0), r.error || '']); return; }
      if (!r.records || !r.records.length) { rows.push([r.server, r.isSystem ? '系统' : '', '成功', r.rcode || '', String(r.elapsedMs || 0), '无记录']); return; }
      r.records.forEach((rec) => rows.push([r.server, r.isSystem ? '系统' : '', rec.type, r.rcode || '', String(r.elapsedMs || 0), `${rec.value}（TTL ${rec.ttl}）`]));
    });
    const okN = (resp.results || []).filter((r) => r.ok).length;
    return {
      title: `DNS 诊断报告（${resp.type}）`, kind: 'DNS 诊断', target: resp.name, startedAt: '', durationMs: 0,
      conclusion: `查询 ${resp.name}（${resp.type}）：共 ${resp.results.length} 个 DNS 服务器，${okN} 个响应正常` + ((resp.results || []).some((r) => r.ok && r.records && r.records.length) ? '，存在有效解析记录' : ''),
      overall: okN ? 'pass' : 'fail',
      summary: [{ key: '域名', value: resp.name }, { key: '记录类型', value: resp.type }, { key: '服务器数', value: String((resp.results || []).length) }],
      sections: [{ title: '各 DNS 服务器查询明细', columns: ['DNS 服务器', '来源', '类型/结果', 'RCODE', '耗时(ms)', '记录/说明'], rows }],
    };
  }
  async function runDNS() {
    const name = $('#dnsName').value.trim();
    if (!name) { toast('请输入域名或 IP'); return; }
    const servers = $$('.dns-srv:checked').map((i) => i.value);
    $('#dnsCustom').value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean).forEach((s) => servers.push(s));
    if (!servers.length) { toast('请至少选择一个 DNS 服务器'); return; }
    $('#dnsRun').disabled = true; $('#dnsRun').textContent = '查询中…';
    try {
      const resp = await App().RunDNS({ name, type: $('#dnsType').value, servers });
      state.dns.resp = resp;
      renderDNS(resp);
      $('#dnsExport').disabled = !!(resp.error);
      if (!resp.error) saveHistory('DNS 诊断', `${resp.name} (${resp.type})`, resp.name, `查询 ${resp.name} 的 ${resp.type} 记录，共 ${(resp.results || []).length} 个服务器`, 'info', buildDNSReport(resp));
    } catch (e) { toast('查询失败：' + (e.message || e)); }
    $('#dnsRun').disabled = false; $('#dnsRun').textContent = '查询';
  }

  /* ============================ HTTP / TLS ============================ */
  function renderHTTP(r) {
    const box = $('#httpResults');
    if (r.error) {
      box.innerHTML = `<div class="card"><div class="alert">${esc(r.error)}</div><div class="hint">请求：${esc(r.method || 'GET')} ${esc(r.url || '')} · ${esc(r.time || '')}</div></div>`;
      return;
    }
    const sc = r.statusCode;
    const cls = sc < 400 ? 'ok' : sc < 500 ? 'warn' : 'bad';
    const t = r.timings || {};
    const total = Math.max(t.totalMs || 0, 1);
    const dns = t.dnsMs || 0, conn = t.connectMs || 0, tlsMs = t.tlsMs || 0, ttfb = t.ttfbMs || 0;
    const wait = Math.max(ttfb - dns - conn - tlsMs, 0);
    const bar = (label, start, dur, color) => `<div class="wf-row"><div class="wf-label">${label}</div><div class="wf-track"><div class="wf-bar" style="left:${((start / total) * 100).toFixed(2)}%;width:${Math.max((dur / total) * 100, 0.8).toFixed(2)}%;background:${color}"></div></div><div class="wf-val">${dur.toFixed(1)} ms</div></div>`;
    const wf = '<div class="waterfall">' + bar('DNS 解析', 0, dns, '#2563eb') + bar('TCP 连接', dns, conn, '#0ea5e9') + bar('TLS 握手', dns + conn, tlsMs, '#8b5cf6') + bar('等待首字节', dns + conn + tlsMs, wait, '#f59e0b') + bar('总计', 0, total, '#64748b') + '</div>';

    let html = '';
    if (sc >= 400) html += `<div class="alert warn mb8">HTTP ${esc(r.status || sc)}：${sc >= 500 ? '服务端错误' : '客户端错误/未找到'}</div>`;
    html += `<div class="card">
      <div class="result-head">
        <div class="status-code ${cls}">${sc}</div>
        <div>
          <div style="font-weight:700">${esc(r.status || '')}</div>
          <div class="hint mono">${esc(r.method)} ${esc(r.finalUrl || r.url)}</div>
        </div>
        <div class="chips right">
          <span class="chip">总耗时 <b>${(t.totalMs || 0).toFixed(0)} ms</b></span>
          <span class="chip">首字节 <b>${(t.ttfbMs || 0).toFixed(0)} ms</b></span>
          <span class="chip">响应体 <b>${fmtBytes(r.bodyBytes || 0)}</b></span>
          <span class="chip">重定向 <b>${r.redirects || 0} 次</b></span>
          <span class="chip">${esc(r.proto || '')}</span>
        </div>
      </div>
      <h3 style="font-size:14px;margin:4px 0 6px">耗时分解</h3>
      ${wf}
    </div>`;

    const tls = r.tls || {};
    if (tls.enabled) {
      const badges = [];
      badges.push(`<span class="tag ${tls.trusted ? 'ok' : 'bad'}">${tls.trusted ? '证书链可信' : '证书不受信任'}</span>`);
      badges.push(`<span class="tag ${tls.hostnameMatch ? 'ok' : 'bad'}">${tls.hostnameMatch ? '域名匹配' : '域名不匹配'}</span>`);
      if (tls.expired) badges.push('<span class="tag bad">证书已过期</span>');
      else if (tls.daysLeft <= 30) badges.push(`<span class="tag warn">即将过期 · 剩余 ${tls.daysLeft} 天</span>`);
      else badges.push(`<span class="tag ok">有效 · 剩余 ${tls.daysLeft} 天</span>`);
      if (tls.selfSigned) badges.push('<span class="tag warn">自签名证书</span>');
      badges.push(`<span class="tag info">${esc(tls.version || '')}</span>`);
      html += `<div class="card">
        <div class="card-head"><h3>TLS 证书</h3><div class="chips">${badges.join('')}</div></div>
        <div class="kv-grid">
          <div class="kv"><div class="k">颁发给（Subject）</div><div class="v">${esc(tls.subject || '—')}</div></div>
          <div class="kv"><div class="k">颁发者（Issuer）</div><div class="v">${esc(tls.issuer || '—')}</div></div>
          <div class="kv"><div class="k">生效时间</div><div class="v">${esc(tls.notBefore || '—')}</div></div>
          <div class="kv"><div class="k">到期时间</div><div class="v">${esc(tls.notAfter || '—')}</div></div>
          <div class="kv"><div class="k">加密套件</div><div class="v mono">${esc(tls.cipher || '—')}</div></div>
          <div class="kv"><div class="k">证书链长度 / 序列号</div><div class="v mono">${tls.chainLen || 0} · ${esc(tls.serial || '—')}</div></div>
          <div class="kv" style="grid-column:1/-1"><div class="k">SAN（域名 / IP）</div><div class="v mono small">${esc((tls.sans || []).join(', ') || '—')}</div></div>
          ${tls.trustErr ? `<div class="kv" style="grid-column:1/-1"><div class="k">不受信任原因</div><div class="v" style="color:#b91c1c">${esc(tls.trustErr)}</div></div>` : ''}
          ${tls.hostnameErr ? `<div class="kv" style="grid-column:1/-1"><div class="k">域名不匹配原因</div><div class="v" style="color:#b91c1c">${esc(tls.hostnameErr)}</div></div>` : ''}
        </div>
      </div>`;
    } else {
      html += '<div class="card"><div class="alert info">该请求使用明文 HTTP，未启用 TLS 加密。</div></div>';
    }

    const hdrs = r.headers || [];
    html += `<div class="card"><div class="card-head"><h3>响应头</h3><span class="hint">${hdrs.length} 项</span></div>
      <div class="table-wrap" style="max-height:260px"><table class="tbl"><thead><tr><th style="width:220px">Header</th><th>Value</th></tr></thead>
      <tbody>${hdrs.map((h) => `<tr><td class="mono">${esc(h.key)}</td><td class="mono" style="white-space:normal;word-break:break-all">${esc(h.value)}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">无响应头</td></tr>'}</tbody></table></div></div>`;

    box.innerHTML = html;
  }
  function fmtBytes(n) {
    if (n > 1048576) return (n / 1048576).toFixed(2) + ' MB';
    if (n > 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }
  function buildHTTPReport(r) {
    const t = r.timings || {}, tls = r.tls || {};
    const rows = [];
    rows.push(['状态', r.ok ? `${r.statusCode} ${r.status}` : '失败', r.ok ? 'ok' : 'bad', r.ok ? '' : (r.error || '')]);
    rows.push(['DNS 解析', (t.dnsMs || 0).toFixed(1) + ' ms', '', '']);
    rows.push(['TCP 连接', (t.connectMs || 0).toFixed(1) + ' ms', '', '']);
    rows.push(['TLS 握手', (t.tlsMs || 0).toFixed(1) + ' ms', '', tls.enabled ? `${tls.version} / ${tls.cipher}` : '未使用 TLS']);
    rows.push(['首字节 TTFB', (t.ttfbMs || 0).toFixed(1) + ' ms', '', '']);
    rows.push(['总耗时', (t.totalMs || 0).toFixed(1) + ' ms', '', `响应体 ${fmtBytes(r.bodyBytes || 0)}，重定向 ${r.redirects || 0} 次`]);
    const sections = [{ title: '请求与耗时', columns: ['项目', '值', '状态', '说明'], rows }];
    if (tls.enabled) {
      sections.push({
        title: 'TLS 证书信息', columns: ['项目', '值'],
        rows: [
          ['证书链可信', tls.trusted ? '是' : '否' + (tls.trustErr ? '（' + tls.trustErr + '）' : '')],
          ['域名匹配', tls.hostnameMatch ? '是' : '否' + (tls.hostnameErr ? '（' + tls.hostnameErr + '）' : '')],
          ['是否过期', tls.expired ? '已过期' : '未过期，剩余 ' + tls.daysLeft + ' 天'],
          ['自签名', tls.selfSigned ? '是' : '否'],
          ['Subject', tls.subject || ''], ['Issuer', tls.issuer || ''],
          ['生效时间', tls.notBefore || ''], ['到期时间', tls.notAfter || ''],
          ['TLS 版本 / 套件', (tls.version || '') + ' / ' + (tls.cipher || '')],
          ['Serial', tls.serial || ''], ['SAN', (tls.sans || []).join(', ')],
        ],
      });
    }
    sections.push({ title: '响应头', columns: ['Header', 'Value'], rows: (r.headers || []).map((h) => [h.key, h.value]) });
    let overall = 'pass';
    if (!r.ok) overall = 'fail';
    else if (r.statusCode >= 500 || (tls.enabled && (tls.expired || !tls.hostnameMatch || !tls.trusted))) overall = 'warn';
    const conclusion = !r.ok ? ('请求失败：' + (r.error || '')) : `HTTP ${r.statusCode}，总耗时 ${(t.totalMs || 0).toFixed(0)} ms（DNS ${(t.dnsMs || 0).toFixed(0)} / 连接 ${(t.connectMs || 0).toFixed(0)} / TLS ${(t.tlsMs || 0).toFixed(0)} / 首字节 ${(t.ttfbMs || 0).toFixed(0)} ms）` + (tls.enabled ? `；证书${tls.trusted ? '可信' : '不受信任'}，${tls.expired ? '已过期' : '剩余 ' + tls.daysLeft + ' 天'}` : '；未启用 TLS');
    return { title: 'HTTP / HTTPS 检测报告', kind: '网站/TLS', target: r.url || '', startedAt: r.time || '', durationMs: t.totalMs || 0, conclusion, overall, summary: [{ key: 'URL', value: r.finalUrl || r.url || '' }, { key: '状态码', value: r.ok ? String(r.statusCode) : '失败' }, { key: '总耗时', value: (t.totalMs || 0).toFixed(1) + ' ms' }], sections };
  }
  async function runHTTP() {
    const url = $('#httpUrl').value.trim();
    if (!url) { toast('请输入 URL'); return; }
    const headers = {};
    ($('#httpHeaders').value || '').split(/\n|;/).forEach((line) => {
      const i = line.indexOf(':');
      if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    });
    $('#httpRun').disabled = true; $('#httpRun').textContent = '检测中…';
    try {
      const r = await App().CheckHTTP({ url, method: $('#httpMethod').value, timeoutMs: Math.min(60000, Math.max(500, toNum($('#httpTimeout').value, 10000))), followRedirect: $('#httpFollow').checked, headers });
      state.http.result = r;
      renderHTTP(r);
      $('#httpExport').disabled = false;
      const payload = buildHTTPReport(r);
      saveHistory('网站/TLS', r.url || url, r.url || url, r.ok ? `HTTP ${r.statusCode} · 总耗时 ${(r.timings.totalMs || 0).toFixed(0)} ms` : ('失败：' + (r.error || '')), payload.overall, payload);
    } catch (e) { toast('检测失败：' + (e.message || e)); }
    $('#httpRun').disabled = false; $('#httpRun').textContent = '开始检测';
  }

  /* ============================ 本机端口 ============================ */
  function portStateTag(st) {
    if (st === 'LISTEN') return '<span class="tag ok">LISTEN</span>';
    if (st === 'ESTABLISHED') return '<span class="tag info">ESTABLISHED</span>';
    return `<span class="tag muted">${esc(st || '—')}</span>`;
  }
  async function loadPorts(force) {
    if (state.localPorts.length && !force) { renderPorts(); return; }
    $('#portsTable tbody').innerHTML = '<tr><td colspan="6" class="empty">正在读取本机端口…</td></tr>';
    try {
      state.localPorts = (await App().GetLocalPorts()) || [];
      renderPorts();
    } catch (e) { toast('读取本机端口失败：' + (e.message || e)); }
  }
  function renderPorts() {
    const q = ($('#portsSearch').value || '').trim().toLowerCase();
    const listenOnly = $('#portsListenOnly').checked;
    const proto = $('#portsProto').value;
    let rows = state.localPorts || [];
    if (listenOnly) rows = rows.filter((p) => p.state === 'LISTEN');
    if (proto) rows = rows.filter((p) => p.proto === proto);
    if (q) rows = rows.filter((p) => String(p.localPort).includes(q) || String(p.process || '').toLowerCase().includes(q) || String(p.localIp || '').includes(q) || String(p.remoteIp || '').includes(q) || String(p.pid).includes(q));
    const shown = rows.slice(0, 800);
    $('#portsTable tbody').innerHTML = shown.map((p) => `<tr><td><span class="tag ${p.proto === 'TCP' ? 'info' : 'muted'}">${esc(p.proto)}</span></td><td class="mono">${esc(p.localIp)}:${p.localPort}</td><td>${portStateTag(p.state)}</td><td class="mono">${p.pid}</td><td>${esc(p.process || '—')}</td><td class="mono">${p.remoteIp ? esc(p.remoteIp + ':' + p.remotePort) : '—'}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">没有匹配的记录</td></tr>';
    const procs = new Set((state.localPorts || []).map((p) => p.pid));
    $('#portsSummary').innerHTML = `<span class="chip">总计 <b>${(state.localPorts || []).length}</b> 条</span><span class="chip">当前显示 <b>${rows.length}</b> 条</span><span class="chip">进程数 <b>${procs.size}</b></span>`;
  }

  /* ============================ 宽带测速 ============================ */
  function spRenderResult(r) {
    const items = [];
    if (r.error) {
      const el = $('#spError');
      el.className = 'alert mt12';
      el.textContent = r.error;
      el.classList.remove('hidden');
    } else { $('#spError').classList.add('hidden'); }
    items.push(['方向', r.direction === 'up' ? '上传' : '下载', '']);
    items.push(['平均速率', (r.avgMbps || 0).toFixed(1) + ' Mbps', 'ok']);
    items.push(['峰值速率', (r.peakMbps || 0).toFixed(1) + ' Mbps', '']);
    items.push(['传输数据量', fmtBytes(r.bytes || 0), '']);
    items.push(['持续时长', ((r.durationMs || 0) / 1000).toFixed(1) + ' 秒', '']);
    items.push(['空闲延迟', r.idleLatencyMs ? r.idleLatencyMs.toFixed(1) + ' ms' : '—', '']);
    items.push(['满载延迟', r.loadedLatencyMs ? r.loadedLatencyMs.toFixed(1) + ' ms' : '—', '']);
    items.push(['延迟增量', r.loadedLatencyMs ? (r.latencyIncreaseMs || 0).toFixed(1) + ' ms' : '—', '']);
    items.push(['缓冲膨胀评级', r.grade || '—', r.grade === 'A' || r.grade === 'B' ? 'ok' : (r.grade === 'C' ? 'warn' : (r.grade ? 'bad' : ''))]);
    $('#spStats').innerHTML = items.map(([k, v, c]) => `<div class="stat"><div class="k">${k}</div><div class="v ${c}">${v}</div></div>`).join('');
  }
  function buildSpeedReport(r) {
    const dirName = r.direction === 'up' ? '上传' : '下载';
    return {
      title: `宽带测速报告（${dirName}）`, kind: '宽带测速', target: r.url || '', startedAt: '', durationMs: r.durationMs || 0,
      conclusion: r.error ? ('测速失败：' + r.error) : `${dirName}平均速率 ${(r.avgMbps || 0).toFixed(1)} Mbps（峰值 ${(r.peakMbps || 0).toFixed(1)} Mbps），传输 ${fmtBytes(r.bytes || 0)}` + (r.loadedLatencyMs ? `；空闲延迟 ${r.idleLatencyMs.toFixed(1)} ms，满载延迟 ${r.loadedLatencyMs.toFixed(1)} ms，延迟增量 ${(r.latencyIncreaseMs || 0).toFixed(1)} ms，缓冲膨胀评级 ${r.grade || '—'}` : ''),
      overall: r.error ? 'fail' : 'pass',
      summary: [{ key: '测速地址', value: r.url || '' }, { key: '方向', value: dirName }, { key: '平均速率', value: (r.avgMbps || 0).toFixed(2) + ' Mbps' }, { key: '峰值速率', value: (r.peakMbps || 0).toFixed(2) + ' Mbps' }, { key: '传输量', value: fmtBytes(r.bytes || 0) }, { key: '并发流', value: String(r.streams || 0) }, { key: '空闲延迟', value: (r.idleLatencyMs || 0) + ' ms' }, { key: '满载延迟', value: (r.loadedLatencyMs || 0) + ' ms' }, { key: '延迟增量', value: (r.latencyIncreaseMs || 0) + ' ms' }, { key: '缓冲膨胀评级', value: r.grade || '—' }],
      sections: [],
    };
  }
  function spSetRunning(run) {
    state.speed.running = run;
    $('#spStart').disabled = run; $('#spStop').disabled = !run;
  }
  async function startSpeed() {
    const S = state.speed;
    if (S.running) return;
    const url = $('#spUrl').value.trim();
    if (!url) { toast('请输入测速地址'); return; }
    const direction = $('#spDir').value;
    const req = { taskId: newId('sp'), url, direction, streams: Math.min(16, Math.max(1, toNum($('#spStreams').value, 4))), durationSec: Math.min(120, Math.max(3, toNum($('#spDuration').value, 10))), pingTarget: '' };
    S.taskId = req.taskId; S.running = true; S.points = []; S.result = null; S.url = url; S.direction = direction; S.startedAt = Date.now();
    charts.sp.points = [];
    charts.sp.empty = '测速中…';
    $('#spNow').innerHTML = '0<small>Mbps</small>';
    $('#spAvgLabel').textContent = '平均 0 Mbps';
    $('#spPhase').textContent = (direction === 'up' ? '上传' : '下载') + '测速中…';
    $('#spStats').innerHTML = '';
    $('#spError').classList.add('hidden');
    $('#spExport').disabled = true;
    drawLineChart('sp');
    spSetRunning(true);
    try { await App().StartSpeedTest(req); } catch (e) { spSetRunning(false); toast('启动失败：' + (e.message || e)); }
  }
  function stopSpeed() { if (state.speed.taskId) App().StopTask(state.speed.taskId); }

  /* ============================ v1.6：协议指纹 / 内网吞吐 / 定时巡检 / 出口 NAT ============================ */

  /* ---------- 通用小工具 ---------- */
  function msText(v) { const n = Number(v) || 0; return n >= 100 ? n.toFixed(0) : n.toFixed(1); }

  /* ============================ 1. 协议指纹探测 ============================ */
  const FP_PORTS_DEFAULT = '80,443,554,502,1883,3389,22,8080,445,102,5060,44818,47808,9100,8000,8443,3306,5900,6379,8883,21,23,25';
  let fpRenderPending = false;

  function fpSetRunning(run) {
    state.fingerprint.running = run;
    $('#fpStart').disabled = run;
    $('#fpStop').disabled = !run;
  }
  function fpConfTag(c) {
    if (c === 'high') return '<span class="tag ok">高</span>';
    if (c === 'medium') return '<span class="tag info">中</span>';
    if (c === 'low') return '<span class="tag muted">低</span>';
    return '<span class="tag muted">—</span>';
  }
  function fpScheduleRender() {
    if (fpRenderPending) return;
    fpRenderPending = true;
    requestAnimationFrame(() => { fpRenderPending = false; fpRenderTable(); });
  }
  function fpFiltered() {
    const F = state.fingerprint;
    const q = ($('#fpSearch') ? $('#fpSearch').value : '').trim().toLowerCase();
    const mode = $('#fpFilter') ? $('#fpFilter').value : 'all';
    return (F.results || []).filter((r) => {
      if (mode === 'identified' && !(r.open && r.protocol && r.protocol !== '未知')) return false;
      if (mode === 'open' && !r.open) return false;
      if (mode === 'api' && !/http|onvif|rtsp|tls/i.test(r.protocol || '')) return false;
      if (q) {
        const hay = [r.host, r.ip, r.port, r.protocol, r.device, r.title, r.detail].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => (Number(!!b.open) - Number(!!a.open)) || (String(a.ip || a.host).localeCompare(String(b.ip || b.host))) || (a.port - b.port));
  }
  function fpRowHtml(r) {
    const stateTd = r.open ? '<span class="tag ok">开放</span>' : (r.error ? '<span class="tag bad">异常</span>' : '<span class="tag muted">关闭</span>');
    const protoTd = r.open ? `<span class="tag ${r.protocol && r.protocol !== '未知' ? 'info' : 'muted'}">${esc(r.protocol || '未知')}</span>` : '<span class="muted">—</span>';
    const detail = r.detail || r.error || '—';
    return `<tr>
      <td class="mono nowrap">${esc(r.host)}</td>
      <td class="mono nowrap">${esc(r.ip || '—')}</td>
      <td class="mono">${r.port}</td>
      <td>${stateTd}</td>
      <td>${protoTd}</td>
      <td class="wrap">${esc(r.device || '—')}</td>
      <td class="wrap">${esc(r.title || '—')}</td>
      <td class="wrap small muted" title="${esc(detail)}">${esc(detail)}</td>
      <td>${r.open ? fpConfTag(r.confidence) : ''}</td>
      <td class="mono small nowrap">${r.open ? Math.round(r.elapsedMs || 0) + ' ms' : ''}</td>
    </tr>`;
  }
  function fpRenderTable() {
    const tbody = $('#fpTable tbody');
    const F = state.fingerprint;
    const all = F.results || [];
    if (!all.length) {
      tbody.innerHTML = `<tr><td colspan="10" class="empty">${F.running ? '正在探测…' : '填写目标主机后点击“开始探测”'}</td></tr>`;
      return;
    }
    const rows = fpFiltered().slice(0, 1500);
    tbody.innerHTML = rows.map(fpRowHtml).join('') || '<tr><td colspan="10" class="empty">没有符合过滤条件的结果（只显示在线 / 应答主机与解析异常）</td></tr>';
  }
  function fpRenderSummary(sum) {
    $('#fpSummary').innerHTML = `<span class="chip">主机 <b>${sum.hosts || 0}</b></span><span class="chip">已探测 <b>${sum.probed || 0}</b> / ${sum.total || 0}</span><span class="chip">开放端口 <b>${sum.open || 0}</b></span><span class="chip">已识别设备 <b>${sum.identified || 0}</b></span>` + (sum.durationMs ? `<span class="chip">耗时 <b>${(sum.durationMs / 1000).toFixed(1)} s</b></span>` : '');
  }
  function fpOnShow() {
    if (!$('#fpPorts').value) $('#fpPorts').value = FP_PORTS_DEFAULT;
    fpRenderTable();
  }
  async function fpStart() {
    const F = state.fingerprint;
    if (F.running) return;
    const hosts = $('#fpHosts').value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!hosts.length) { toast('请输入至少一个目标主机（每行一个 IP 或域名）'); return; }
    let ports = [];
    try { ports = await App().ParsePorts($('#fpPorts').value.trim() || FP_PORTS_DEFAULT); } catch (e) { ports = []; }
    if (!ports || !ports.length) { toast('探测端口格式不正确，示例：80,443,554,8000-8010'); return; }
    const req = {
      taskId: newId('fp'), hosts, ports,
      timeoutMs: Math.max(200, toNum($('#fpTimeout').value, 1200)),
      concurrency: Math.min(128, Math.max(1, toNum($('#fpConc').value, 32))),
    };
    F.taskId = req.taskId; F.results = []; F.summary = null; F.hosts = hosts; F.ports = ports; F.startedAt = Date.now();
    $('#fpExport').disabled = true;
    $('#fpBar').style.width = '0%';
    $('#fpProg').textContent = `0 / ${hosts.length * ports.length}`;
    fpRenderSummary({ hosts: hosts.length, probed: 0, total: hosts.length * ports.length, open: 0, identified: 0 });
    fpRenderTable();
    fpSetRunning(true);
    try { await App().StartFingerprint(req); } catch (e) { fpSetRunning(false); toast('启动失败：' + (e.message || e)); }
  }
  function fpStop() { if (state.fingerprint.taskId) App().StopTask(state.fingerprint.taskId); }
  function buildFpReport(F) {
    const S = F.summary || {};
    const results = S.results || F.results || [];
    return {
      title: '协议指纹探测报告', kind: '协议指纹', target: (S.hosts || F.hosts || []).join(', '),
      startedAt: '', durationMs: S.durationMs || 0,
      conclusion: S.error ? ('探测失败：' + S.error) : `共探测 ${S.total || 0} 个 主机×端口 组合，开放 ${S.open || 0} 个，识别协议/设备 ${S.identified || 0} 个（耗时 ${((S.durationMs || 0) / 1000).toFixed(1)} 秒）${S.stopped ? '，已手动停止' : ''}`,
      overall: S.error ? 'fail' : ((S.open || 0) > 0 ? 'pass' : 'warn'),
      summary: [
        { key: '目标主机', value: (S.hosts || F.hosts || []).join(', ') },
        { key: '探测端口', value: (S.ports || F.ports || []).join(', ') },
        { key: '组合总数', value: String(S.total || 0) },
        { key: '已探测', value: String(S.probed || 0) },
        { key: '开放端口', value: String(S.open || 0) },
        { key: '已识别设备', value: String(S.identified || 0) },
        { key: '耗时', value: ((S.durationMs || 0) / 1000).toFixed(1) + ' 秒' },
      ],
      sections: [{
        title: '在线与异常主机明细',
        columns: ['主机', 'IP', '端口', '状态', '协议', '设备类型', '标题/版本', '详情', '置信度', '耗时(ms)'],
        rows: results.map((r) => [r.host, r.ip || '', String(r.port), r.open ? '开放' : (r.error ? '异常' : '关闭'), r.protocol || '', r.device || '', r.title || '', r.detail || r.error || '', r.confidence || '', r.open ? String(Math.round(r.elapsedMs || 0)) : '']),
      }],
    };
  }

  /* ============================ 2. 内网吞吐（内嵌吞吐引擎） ============================ */
  const IP_DIR_NAME = { up: '上传（客户端 → 服务端）', down: '下载（服务端 → 客户端）', bidi: '双向' };
  function ipCliSetRunning(run) {
    state.iperf.running = run;
    $('#ipStart').disabled = run;
    $('#ipStop').disabled = !run;
    if (run) { $('#ipCliTag').textContent = '测试中…'; $('#ipCliTag').className = 'tag info'; }
    else if (!$('#ipCliTag').classList.contains('bad')) { $('#ipCliTag').textContent = state.iperf.summary ? '已完成' : '空闲'; $('#ipCliTag').className = 'tag ' + (state.iperf.summary ? 'ok' : 'muted'); }
  }
  function ipSrvRender(snap) {
    state.iperf.srv = snap || null;
    const s = snap || {};
    const run = !!s.running;
    $('#ipSrvTag').textContent = run ? ('运行中 :' + s.port) : '未启动';
    $('#ipSrvTag').className = 'tag ' + (run ? 'ok' : 'muted');
    $('#ipSrvStart').disabled = run;
    $('#ipSrvStop').disabled = !run;
    $('#ipSrvPort').disabled = run;
    if (!run) { $('#ipSrvStats').innerHTML = '<span class="hint">服务端未启动</span>'; return; }
    const items = [
      ['监听端口', String(s.port), ''],
      ['活动连接', String(s.activeConns || 0), ''],
      ['客户端', s.activeClient || '—', ''],
      ['当前上行', (s.upMbps || 0).toFixed(1) + ' Mbps', (s.upMbps || 0) > 0 ? 'ok' : ''],
      ['当前下行', (s.downMbps || 0).toFixed(1) + ' Mbps', (s.downMbps || 0) > 0 ? 'ok' : ''],
      ['累计接收', fmtBytes(s.totalRx || 0), ''],
      ['累计发送', fmtBytes(s.totalTx || 0), ''],
      ['最近会话', s.lastSession || '—', ''],
      ['启动时间', s.since || '—', ''],
    ];
    $('#ipSrvStats').innerHTML = items.map(([k, v, c]) => `<div class="stat"><div class="k">${k}</div><div class="v ${c || ''}">${esc(v)}</div></div>`).join('') + (s.error ? `<div class="alert mt8" style="width:100%">${esc(s.error)}</div>` : '');
  }
  function ipDrawChart() {
    const canvas = $('#ipChart');
    if (!canvas) return;
    const cssH = parseInt(canvas.dataset.h || '210', 10);
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 600;
    const h = cssH;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.height = h + 'px';
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const pad = { l: 56, r: 16, t: 20, b: 24 };
    const iw = w - pad.l - pad.r;
    const ih = h - pad.t - pad.b;
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(pad.l, pad.t, iw, ih);
    const pts = state.iperf.ticks || [];
    let maxV = 0;
    pts.forEach((p) => { maxV = Math.max(maxV, p.up || 0, p.down || 0); });
    maxV = niceMax(maxV);
    ctx.font = '11px Consolas, monospace';
    ctx.textBaseline = 'middle';
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ih * i) / 4;
      ctx.strokeStyle = i === 4 ? '#cbd5e1' : '#e2e8f0';
      ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(pad.l + iw, y); ctx.stroke();
      ctx.fillStyle = '#94a3b8';
      ctx.textAlign = 'right';
      ctx.fillText(axisText(maxV * (4 - i) / 4), pad.l - 6, y);
    }
    if (!pts.length) {
      ctx.fillStyle = '#94a3b8';
      ctx.textAlign = 'center';
      ctx.font = '12.5px "Microsoft YaHei"';
      ctx.fillText(state.iperf.running ? '测速中，等待第 1 秒数据…' : '等待测试数据…', pad.l + iw / 2, pad.t + ih / 2);
      return;
    }
    const n = pts.length;
    const xOf = (i) => pad.l + (n === 1 ? iw / 2 : (iw * i) / (n - 1));
    const yOf = (v) => pad.t + ih - (Math.min(v || 0, maxV) / maxV) * ih;
    const series = [{ key: 'up', color: '#2563eb' }, { key: 'down', color: '#0ea5e9' }];
    for (const s of series) {
      ctx.beginPath();
      ctx.lineWidth = 2;
      ctx.strokeStyle = s.color;
      ctx.lineJoin = 'round';
      pts.forEach((p, i) => { const x = xOf(i), y = yOf(p[s.key] || 0); if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
      ctx.stroke();
      const last = pts[n - 1];
      ctx.fillStyle = s.color;
      ctx.beginPath(); ctx.arc(xOf(n - 1), yOf(last[s.key] || 0), 3.2, 0, Math.PI * 2); ctx.fill();
    }
    ctx.font = '11px Consolas, monospace';
    ctx.fillStyle = '#94a3b8';
    ctx.textAlign = 'left';
    ctx.fillText('1 s', pad.l, pad.t + ih + 12);
    ctx.textAlign = 'right';
    ctx.fillText(n + ' s', pad.l + iw, pad.t + ih + 12);
    const last = pts[n - 1];
    ctx.font = '600 11.5px Consolas, monospace';
    ctx.textAlign = 'left';
    ctx.fillStyle = '#0ea5e9';
    ctx.fillText('↓ 下行 ' + (last.down || 0).toFixed(1) + ' Mbps', pad.l + 6, 10);
    ctx.textAlign = 'right';
    ctx.fillStyle = '#2563eb';
    ctx.fillText('↑ 上行 ' + (last.up || 0).toFixed(1) + ' Mbps', pad.l + iw - 6, 10);
  }
  function ipRenderResult(r) {
    const el = $('#ipError');
    if (r.error) { el.className = 'alert mt12'; el.textContent = r.error; el.classList.remove('hidden'); }
    else el.classList.add('hidden');
    const items = [
      ['方向', IP_DIR_NAME[r.dir] || r.dir || '—', ''],
      ['服务器', `${r.host || ''}:${r.port || ''}`, ''],
      ['并发流', String(r.streams || 0) + ' 路', ''],
      ['持续时长', ((r.durationMs || 0) / 1000).toFixed(1) + ' 秒', ''],
      ['上行平均', (r.upMbps || 0).toFixed(1) + ' Mbps', (r.dir === 'up' || r.dir === 'bidi') ? 'ok' : ''],
      ['下行平均', (r.downMbps || 0).toFixed(1) + ' Mbps', (r.dir === 'down' || r.dir === 'bidi') ? 'ok' : ''],
      ['综合平均', (r.avgMbps || 0).toFixed(1) + ' Mbps', ''],
      ['客户端发送', fmtBytes(r.bytesUp || 0), ''],
      ['客户端接收', fmtBytes(r.bytesDown || 0), ''],
    ];
    if (r.serverRx) items.push(['服务端核对(收)', fmtBytes(r.serverRx), '']);
    if (r.serverTx) items.push(['服务端核对(发)', fmtBytes(r.serverTx), '']);
    if (r.stopped) items.push(['状态', '手动停止', 'warn']);
    $('#ipStats').innerHTML = items.map(([k, v, c]) => `<div class="stat"><div class="k">${k}</div><div class="v ${c || ''}">${esc(v)}</div></div>`).join('');
  }
  async function ipStart() {
    const I = state.iperf;
    if (I.running) return;
    const host = $('#ipHost').value.trim();
    if (!host) { toast('请输入服务器地址（已启动 NetProbe 服务端的电脑 IP）'); return; }
    const port = Math.min(65535, Math.max(1, toNum($('#ipPort').value, 5201)));
    const onBtn = $$('#ipDir button').find((b) => b.classList.contains('on'));
    const dir = onBtn ? onBtn.dataset.v : 'bidi';
    const req = {
      taskId: newId('ip'), host, port, dir,
      streams: Math.min(16, Math.max(1, toNum($('#ipStreams').value, 4))),
      durationSec: Math.min(120, Math.max(1, toNum($('#ipDuration').value, 10))),
      timeoutMs: 4000,
    };
    I.taskId = req.taskId; I.ticks = []; I.summary = null; I.dir = dir; I.host = host; I.port = port; I.startedAt = Date.now();
    $('#ipStats').innerHTML = '<span class="hint">测试中…</span>';
    $('#ipError').classList.add('hidden');
    $('#ipTable tbody').innerHTML = '<tr><td colspan="5" class="empty">测试中…</td></tr>';
    $('#ipExport').disabled = true;
    $('#ipCliTag').className = 'tag info';
    ipCliSetRunning(true);
    ipDrawChart();
    try { await App().StartIperfClient(req); } catch (e) { ipCliSetRunning(false); toast('启动失败：' + (e.message || e)); }
  }
  function ipStop() { if (state.iperf.taskId) App().StopTask(state.iperf.taskId); }
  function buildIperfReport(r, ticks) {
    return {
      title: '内网吞吐测试报告（NetProbe 内嵌吞吐引擎）', kind: '内网吞吐', target: `${r.host}:${r.port}`,
      startedAt: '', durationMs: r.durationMs || 0,
      conclusion: r.error ? ('测试失败：' + r.error) : `${IP_DIR_NAME[r.dir] || r.dir}：上行 ${(r.upMbps || 0).toFixed(1)} Mbps，下行 ${(r.downMbps || 0).toFixed(1)} Mbps，综合平均 ${(r.avgMbps || 0).toFixed(1)} Mbps（${r.streams} 路并发，${((r.durationMs || 0) / 1000).toFixed(1)} 秒）${r.stopped ? '，手动停止' : ''}`,
      overall: r.error ? 'fail' : 'pass',
      summary: [
        { key: '服务器', value: `${r.host}:${r.port}` }, { key: '方向', value: IP_DIR_NAME[r.dir] || r.dir || '' },
        { key: '并发流', value: String(r.streams || 0) }, { key: '持续时长', value: ((r.durationMs || 0) / 1000).toFixed(1) + ' 秒' },
        { key: '上行平均', value: (r.upMbps || 0).toFixed(2) + ' Mbps' }, { key: '下行平均', value: (r.downMbps || 0).toFixed(2) + ' Mbps' },
        { key: '综合平均', value: (r.avgMbps || 0).toFixed(2) + ' Mbps' }, { key: '客户端发送', value: fmtBytes(r.bytesUp || 0) },
        { key: '客户端接收', value: fmtBytes(r.bytesDown || 0) }, { key: '服务端核对(收)', value: fmtBytes(r.serverRx || 0) },
        { key: '服务端核对(发)', value: fmtBytes(r.serverTx || 0) }, { key: '协议', value: 'NetProbe 内嵌吞吐引擎（不与官方 iperf3 互通）' },
      ],
      sections: [{
        title: '逐秒速率明细', columns: ['秒', '上行(Mbps)', '下行(Mbps)', '累计上行', '累计下行'],
        rows: (ticks || []).map((t) => [String(t.second), (t.up || 0).toFixed(2), (t.down || 0).toFixed(2), fmtBytes(t.bytesUp || 0), fmtBytes(t.bytesDown || 0)]),
      }],
    };
  }

  /* ============================ 3. 关键设备定时巡检 ============================ */
  function ptIntervalText(m) {
    const map = { 1: '每 1 分钟', 5: '每 5 分钟', 15: '每 15 分钟', 30: '每 30 分钟', 60: '每小时', 360: '每 6 小时', 1440: '每天' };
    return map[m] || ('每 ' + m + ' 分钟');
  }
  function ptDueText(s) {
    if (!s) return '—';
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const ymd = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    return s.startsWith(ymd) ? ('今天 ' + s.slice(11)) : s;
  }
  function ptOkTag(ok) {
    if (ok === null || ok === undefined) return '<span class="tag muted">未巡检</span>';
    return ok ? '<span class="tag ok">正常</span>' : '<span class="tag bad">异常</span>';
  }
  function ptApplyState(st) {
    if (!st) return;
    const P = state.patrol;
    P.items = st.items || [];
    P.records = st.records || [];
    P.running = !!st.running;
    P.dataFile = st.dataFile || '';
    ptRender();
  }
  function ptRender() {
    const P = state.patrol;
    const items = P.items || [];
    const recs = P.records || [];
    const enabled = items.filter((x) => x.enabled).length;
    const failed = items.filter((x) => x.lastOk === false).length;
    const never = items.filter((x) => x.lastOk === null || x.lastOk === undefined).length;
    $('#plSummary').innerHTML = `<span class="chip">设备 <b>${items.length}</b></span><span class="chip">启用 <b>${enabled}</b></span><span class="chip">上次异常 <b style="color:${failed ? '#dc2626' : 'inherit'}">${failed}</b></span><span class="chip">未巡检 <b>${never}</b></span><span class="chip">记录 <b>${recs.length}</b> 条</span>`;
    $('#plRunTag').textContent = P.running ? '巡检中…' : '空闲';
    $('#plRunTag').className = 'tag ' + (P.running ? 'info' : 'muted');
    $('#plExport').disabled = !(items.length || recs.length);
    $('#plHint').textContent = P.dataFile ? ('数据文件：' + P.dataFile) : '';

    const tb = $('#plItems tbody');
    if (!items.length) {
      tb.innerHTML = '<tr><td colspan="10" class="empty">尚未添加设备：填写名称 / 主机（可选端口）后点击“添加设备”</td></tr>';
    } else {
      tb.innerHTML = items.map((it) => `<tr>
        <td>${esc(it.name || '—')}</td>
        <td class="mono">${esc(it.host || '')}</td>
        <td class="mono small">${(it.ports || []).length ? esc((it.ports || []).join(', ')) : '<span class="muted">仅 Ping</span>'}</td>
        <td class="nowrap">${esc(ptIntervalText(it.intervalMin))}</td>
        <td><label class="pt-switch"><input type="checkbox" data-act="toggle" data-id="${esc(it.id)}" ${it.enabled ? 'checked' : ''}><span></span></label></td>
        <td class="mono small nowrap">${esc(it.lastRun || '—')}</td>
        <td>${ptOkTag(it.lastOk)}</td>
        <td class="mono small nowrap">${it.lastRttMs ? it.lastRttMs.toFixed(1) + ' ms' : '—'}</td>
        <td class="small muted nowrap">${esc(ptDueText(it.nextDue))}</td>
        <td class="nowrap"><button class="btn ghost sm" data-act="run" data-id="${esc(it.id)}">巡检</button> <button class="btn danger sm" data-act="del" data-id="${esc(it.id)}">删除</button></td>
      </tr>`).join('');
    }

    const q = ($('#plSearch') ? $('#plSearch').value : '').trim().toLowerCase();
    const filter = $('#plFilter') ? $('#plFilter').value : 'all';
    const filtered = recs.slice().reverse().filter((r) => {
      if (filter === 'bad' && r.ok) return false;
      if (filter === 'ok' && !r.ok) return false;
      if (q) {
        const hay = [r.name, r.host, r.error, r.time].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const rb = $('#plRecords tbody');
    if (!filtered.length) {
      rb.innerHTML = `<tr><td colspan="8" class="empty">${recs.length ? '没有符合过滤条件的记录' : '暂无巡检记录：添加设备后将按周期自动巡检，也可点击“立即巡检全部”'}</td></tr>`;
    } else {
      rb.innerHTML = filtered.slice(0, 600).map((r) => {
        const ports = (r.ports || []).map((p) => `${p.port}:${p.open ? '开' : '关'}`).join(' ') || '—';
        return `<tr>
          <td class="mono nowrap small">${esc(r.time)}</td>
          <td>${esc(r.name)}</td>
          <td class="mono">${esc(r.host)}</td>
          <td>${r.ok ? '<span class="tag ok">正常</span>' : '<span class="tag bad">异常</span>'}</td>
          <td>${r.pingOk ? '<span class="tag ok">通</span>' : '<span class="tag muted">无应答</span>'}</td>
          <td class="mono small nowrap">${r.rttMs ? r.rttMs.toFixed(1) + ' ms' : '—'}</td>
          <td class="mono small">${esc(ports)}</td>
          <td class="wrap small">${esc(r.error || '—')}</td>
        </tr>`;
      }).join('');
    }
  }
  async function ptOnShow() {
    try { const st = await App().GetPatrolState(); ptApplyState(st); } catch (e) { console.warn('GetPatrolState failed', e); }
  }
  async function ptAdd() {
    const name = $('#plName').value.trim();
    const host = $('#plHost').value.trim();
    if (!host) { toast('请填写设备主机（IP 或域名）'); $('#plHost').focus(); return; }
    const spec = $('#plPorts').value.trim();
    let ports = [];
    if (spec) {
      try { ports = await App().ParsePorts(spec); } catch (e) { ports = []; }
      if (!ports || !ports.length) { toast('端口格式不正确，示例：554,8000 或 8000-8010'); return; }
    }
    const item = {
      id: '', name: name || host, host, ports,
      intervalMin: toNum($('#plInterval').value, 30), enabled: true, createdAt: '', lastRun: '', lastOk: null,
    };
    try {
      await App().AddPatrolItem(item);
      $('#plName').value = ''; $('#plHost').value = ''; $('#plPorts').value = '';
      toast(`已添加巡检设备：${item.name}（${ptIntervalText(item.intervalMin)}）`);
      ptOnShow();
    } catch (e) { toast('添加失败：' + (e.message || e)); }
  }
  function buildPatrolReport() {
    const P = state.patrol;
    const items = P.items || [], recs = P.records || [];
    const failed = items.filter((x) => x.lastOk === false).length;
    const never = items.filter((x) => x.lastOk === null || x.lastOk === undefined).length;
    return {
      title: '关键设备巡检报告（NetProbe 定时巡检）', kind: '定时巡检', target: `巡检设备 ${items.length} 台`,
      startedAt: '', durationMs: 0,
      conclusion: `共 ${items.length} 台设备（启用 ${items.filter((x) => x.enabled).length} 台），上次巡检异常 ${failed} 台，未巡检 ${never} 台，累计巡检记录 ${recs.length} 条`,
      overall: failed > 0 ? 'fail' : (items.length ? 'pass' : 'warn'),
      summary: [{ key: '设备总数', value: String(items.length) }, { key: '启用', value: String(items.filter((x) => x.enabled).length) }, { key: '上次异常', value: String(failed) }, { key: '未巡检', value: String(never) }, { key: '记录数', value: String(recs.length) }, { key: '说明', value: '巡检仅在 NetProbe 运行时执行，判定规则：填了端口则全部端口开放为正常，否则 Ping 通为正常' }],
      sections: [
        { title: '巡检设备清单', columns: ['名称', '主机', '端口', '周期', '启用', '最近巡检', '结果', '延迟(ms)', '说明'], rows: items.map((it) => [it.name, it.host, (it.ports || []).join(', ') || '（仅 Ping）', ptIntervalText(it.intervalMin), it.enabled ? '是' : '否', it.lastRun || '未巡检', it.lastOk === null || it.lastOk === undefined ? '未巡检' : (it.lastOk ? '正常' : '异常'), it.lastRttMs ? String(it.lastRttMs) : '', it.lastError || '']) },
        { title: '巡检记录（按时间先后）', columns: ['时间', '设备', '主机', '结果', 'Ping', '延迟(ms)', '端口', '说明'], rows: recs.map((r) => [r.time, r.name, r.host, r.ok ? '正常' : '异常', r.pingOk ? '通' : '无应答', r.rttMs ? String(r.rttMs) : '', (r.ports || []).map((p) => `${p.port}:${p.open ? '开放' : '关闭'}`).join(' ') || '', r.error || '']) },
      ],
    };
  }

  /* ============================ 4. 公网出口与 NAT 检测 ============================ */
  const NAT_STEPS = [
    { key: 'local', text: '读取本机出口网卡、网关与系统代理设置' },
    { key: 'public', text: '查询公网出口 IP（ipip.net → ip.sb → ipinfo.io → ipify → 3322，与 STUN / UPnP 并行）' },
    { key: 'stun', text: 'STUN 4 台服务器同时探测 NAT 类型（同一本地端口 + 地址切换测试）' },
    { key: 'upnp', text: 'SSDP / UPnP 读取网关 WAN 地址与端口映射' },
    { key: 'diag', text: '汇总诊断结论与排查建议' },
  ];
  function natRenderSteps(activeKey) {
    const ss = state.nat.stepStates || {};
    const allDone = activeKey === '__done__';
    $('#natSteps').innerHTML = NAT_STEPS.map((s, i) => {
      let cls = '';
      if (allDone) cls = 'done';
      else if (ss[s.key] === 'done') cls = 'done';
      else if (ss[s.key] === 'active') cls = 'active';
      const tag = cls === 'active' ? '<span class="tag info">进行中</span>' : (cls === 'done' ? '<span class="tag ok">完成</span>' : '');
      return `<div class="step ${cls}"><span class="dot"></span><span>${i + 1}. ${esc(s.text)}</span>${tag}</div>`;
    }).join('');
  }
  function natApplyProgress(p) {
    const ss = state.nat.stepStates || (state.nat.stepStates = {});
    if (!p || !p.stage) return;
    if (p.state === 'done') ss[p.stage] = 'done';
    else if (p.state === 'start') ss[p.stage] = 'active';
    natRenderSteps('');
  }
  async function natStart() {
    if (state.nat.running) return;
    state.nat.running = true;
    state.nat.stepStates = {};
    $('#natRun').disabled = true;
    $('#natExport').disabled = true;
    $('#natSummary').innerHTML = '';
    $('#natConclusion').className = 'alert info';
    $('#natConclusion').textContent = '检测中：公网 IP / STUN / UPnP 三路并行探测，通常 2~6 秒完成（受网络或超时影响最长约 10 秒）…';
    $('#natFindings').innerHTML = '';
    $('#natSugg').innerHTML = '<li class="muted">检测完成后给出建议。</li>';
    natRenderSteps('');
    try { await App().StartNatCheck(); } catch (e) { state.nat.running = false; $('#natRun').disabled = false; toast(e.message || String(e)); }
  }
  function natRender(res) {
    state.nat.result = res;
    const pub = res.public || {}, loc = res.local || {}, st = res.stun || {}, up = res.upnp || {};
    const lvlTagMap = { ok: 'ok', info: 'info', warn: 'warn', bad: 'bad', };
    const c = $('#natConclusion');
    c.className = ({ ok: 'alert ok', info: 'alert info', warn: 'alert warn', bad: 'alert' })[res.level] || 'alert info';
    c.textContent = res.conclusion || '检测完成';

    $('#natSummary').innerHTML = `<span class="chip">公网 IP <b class="mono">${esc(pub.ip || '未获取')}</b></span><span class="chip">NAT <b>${esc(st.natLabel || '未知')}</b></span>` + ((loc.tunDetected || loc.proxyEnabled || loc.envProxy || loc.autoConfigUrl) ? '<span class="chip">代理 / TUN <b style="color:#d97706">已接管</b></span>' : '<span class="chip">代理 / TUN <b>未发现</b></span>') + `<span class="chip">UPnP <b>${up.found ? (up.mappingCount || 0) + ' 条映射' : '未发现'}</b></span><span class="chip">耗时 <b>${((res.elapsedMs || 0) / 1000).toFixed(1)} s</b></span>`;

    const kv = [
      ['公网出口 IP', (pub.ip || '未获取') + (pub.source ? '（来源 ' + pub.source + '）' : '')],
      ['归属地 / 运营商', [pub.location, pub.isp].filter(Boolean).join(' · ') || '—'],
      ['NAT 类型', st.natLabel || '未知'],
      ['STUN 映射地址', st.mappedIp ? `${st.mappedIp}:${st.mappedPort}` : '—'],
      ['本机出口（到 STUN）', st.localIp ? `${st.localIp}:${st.localPort}` : '—'],
      ['本机默认网卡', (loc.primaryIface || '—') + (loc.primaryDesc ? ' · ' + loc.primaryDesc : '') + (loc.primaryType ? '（' + loc.primaryType + '）' : '')],
      ['本机路由网关', (loc.gateways || []).join('、') || '—'],
      ['系统代理', loc.proxyEnabled ? ('已开启 ' + (loc.proxyServer || '')) : (loc.autoConfigUrl ? ('PAC：' + loc.autoConfigUrl) : '未开启')],
      ['环境变量代理', loc.envProxy || '—'],
      ['TUN / VPN 虚拟网卡', loc.tunDetected ? (loc.tunNames || []).join('、') : '未发现'],
      ['UPnP 网关', up.found ? ((up.igd || 'IGD') + (up.model ? ' · ' + up.model : '')) : '未发现'],
      ['路由器 WAN 地址', up.wanIp || '—'],
      ['UPnP 端口映射', up.found ? String(up.mappingCount || 0) + ' 条' : '—'],
      ['检测时间', (res.time || '') + ' · 耗时 ' + ((res.elapsedMs || 0) / 1000).toFixed(1) + ' 秒'],
    ];
    $('#natKV').innerHTML = kv.map(([k, v]) => `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');

    $('#natFindings').innerHTML = (res.findings || []).map((f) => `<div class="finding ${esc(f.level)}"><span class="tag ${lvlTagMap[f.level] || 'muted'}">${esc(lvlName(f.level))}</span><div class="body"><div class="ft">${esc(f.title)}</div><div class="fd">${esc(f.detail)}</div></div></div>`).join('');

    const sg = res.suggestions || [];
    $('#natSugg').innerHTML = sg.length ? sg.map((s) => `<li>${esc(s)}</li>`).join('') : '<li class="muted">未发现需要特别处理的问题。</li>';

    const atts = pub.attempts || [];
    $('#natSources tbody').innerHTML = atts.length ? atts.map((a) => `<tr><td>${esc(a.name)}</td><td>${a.ok ? '<span class="tag ok">成功</span>' : '<span class="tag bad">失败</span>'}</td><td class="mono">${esc(a.ip || '—')}</td><td class="mono small">${a.ms || 0} ms</td><td class="wrap small">${esc(a.ok ? ([a.location, a.isp].filter(Boolean).join(' · ') || '—') : (a.error || ''))}</td></tr>`).join('') : '<tr><td colspan="5" class="empty">无查询记录</td></tr>';

    const srvs = st.servers || [];
    $('#natStunTable tbody').innerHTML = srvs.length ? srvs.map((s) => `<tr><td class="mono small">${esc(s.server)}</td><td>${s.ok ? '<span class="tag ok">成功</span>' : '<span class="tag muted">无响应</span>'}</td><td class="mono">${s.ok ? esc(s.mappedIp + ':' + s.mappedPort) : '—'}</td><td class="mono small">${s.ok ? Number(s.rttMs || 0).toFixed(0) + ' ms' : '—'}</td><td class="wrap small">${esc(s.ok ? ('应答来自 ' + (s.respFrom || '')) : (s.error || ''))}</td></tr>`).join('') : '<tr><td colspan="5" class="empty">无 STUN 探测记录</td></tr>';

    $('#natUpnpInfo').textContent = up.found ? `UPnP 网关：${up.igd || 'IGD'}${up.manufacturer ? '（' + up.manufacturer + ' ' + (up.model || '') + '）' : ''}，WAN 地址 ${up.wanIp || '未知'}，服务 ${up.serviceType || '—'}。UPnP 列表只包含通过 UPnP 建立的映射，手工添加的端口转发不会出现在这里。` : ('UPnP：' + (up.error || '未发现 UPnP 网关'));

    const maps = up.mappings || [];
    $('#natMapTable tbody').innerHTML = maps.length ? maps.map((m) => `<tr><td>${esc(m.protocol || '—')}</td><td class="mono">${m.externalPort}</td><td class="mono">${esc(m.internalClient || '')}:${m.internalPort}</td><td class="wrap small">${esc(m.description || '—')}</td><td>${m.enabled ? '<span class="tag ok">启用</span>' : '<span class="tag muted">停用</span>'}</td><td class="mono small">${m.leaseDuration || 0}</td></tr>`).join('') : `<tr><td colspan="6" class="empty">${up.found ? ((up.mappingCount || 0) === 0 ? '当前没有任何 UPnP 端口映射（手工端口转发不会显示在这里）' : '未能读取映射明细') : '未发现 UPnP 网关或未开启 UPnP'}</td></tr>`;
  }
  function buildNatReport(res) {
    const pub = res.public || {}, loc = res.local || {}, st = res.stun || {}, up = res.upnp || {};
    return {
      title: '公网出口与 NAT 检测报告', kind: '出口NAT', target: pub.ip || '公网出口',
      startedAt: '', durationMs: res.elapsedMs || 0,
      conclusion: res.conclusion || '',
      overall: ({ ok: 'pass', info: 'pass', warn: 'warn', bad: 'fail' })[res.level] || 'info',
      summary: [
        { key: '公网出口 IP', value: (pub.ip || '未获取') + (pub.source ? '（' + pub.source + '）' : '') },
        { key: '归属地', value: pub.location || '—' }, { key: '运营商', value: pub.isp || '—' },
        { key: 'NAT 类型', value: st.natLabel || '未知' },
        { key: 'STUN 映射', value: st.mappedIp ? `${st.mappedIp}:${st.mappedPort}` : '—' },
        { key: '本机出口', value: st.localIp ? `${st.localIp}:${st.localPort}` : '—' },
        { key: 'UPnP 网关', value: up.found ? (up.igd || 'IGD') + (up.model ? ' · ' + up.model : '') : '未发现' },
        { key: '路由器 WAN 地址', value: up.wanIp || '—' },
        { key: 'UPnP 端口映射', value: up.found ? String(up.mappingCount || 0) + ' 条' : '—' },
        { key: '系统代理 / 环境代理', value: (loc.proxyEnabled ? ('系统代理开启 ' + (loc.proxyServer || '')) : '系统代理未开启') + (loc.envProxy ? '；环境变量 ' + loc.envProxy : '') },
        { key: 'TUN / VPN 虚拟网卡', value: loc.tunDetected ? (loc.tunNames || []).join('、') : '未发现' },
        { key: '检测耗时', value: ((res.elapsedMs || 0) / 1000).toFixed(1) + ' 秒' },
      ],
      sections: [
        { title: '诊断发现', columns: ['级别', '项目', '说明'], rows: (res.findings || []).map((f) => [lvlName(f.level), f.title, f.detail]) },
        { title: '排查建议', columns: ['序号', '建议'], rows: (res.suggestions || []).map((s, i) => [String(i + 1), s]) },
        { title: 'STUN 服务器明细', columns: ['服务器', '结果', '映射地址', '本地地址', 'RTT(ms)', '备注'], rows: (st.servers || []).map((s) => [s.server, s.ok ? '成功' : '无响应', s.ok ? `${s.mappedIp}:${s.mappedPort}` : '', s.localIp ? `${s.localIp}:${s.localPort}` : '', s.ok ? Number(s.rttMs || 0).toFixed(0) : '', s.ok ? ('应答来自 ' + (s.respFrom || '')) : (s.error || '')]) },
        { title: '公网 IP 查询来源', columns: ['来源', 'URL', '结果', 'IP', '归属地 / ISP', '耗时(ms)', '错误'], rows: (pub.attempts || []).map((a) => [a.name, a.url, a.ok ? '成功' : '失败', a.ip || '', [a.location, a.isp].filter(Boolean).join(' · '), String(a.ms || 0), a.error || '']) },
        { title: 'UPnP 端口映射', columns: ['协议', '外部端口', '内部目标', '说明', '状态', '租期(s)'], rows: (up.mappings || []).map((m) => [m.protocol || '', String(m.externalPort), `${m.internalClient || ''}:${m.internalPort}`, m.description || '', m.enabled ? '启用' : '停用', String(m.leaseDuration || 0)]) },
      ],
    };
  }

  /* ---------- v1.6 事件订阅 ---------- */
  function registerEventsV16() {
    rt.EventsOn('fp:result', (r) => {
      const F = state.fingerprint;
      if (!F.taskId || r.taskId !== F.taskId) return;
      F.results.push(r);
      fpScheduleRender();
    });
    rt.EventsOn('fp:progress', (p) => {
      const F = state.fingerprint;
      if (!F.taskId || p.taskId !== F.taskId || !F.running) return;
      const pct = p.total ? Math.min(100, (p.done / p.total) * 100) : 0;
      $('#fpBar').style.width = pct.toFixed(1) + '%';
      $('#fpProg').textContent = `${p.done} / ${p.total} · 开放 ${p.open}`;
      $('#fpSummary').innerHTML = `<span class="chip">主机 <b>${(F.hosts || []).length}</b></span><span class="chip">已探测 <b>${p.done}</b> / ${p.total}</span><span class="chip">开放端口 <b>${p.open}</b></span>`;
    });
    rt.EventsOn('fp:done', (S) => {
      const F = state.fingerprint;
      if (!F.taskId || S.taskId !== F.taskId) return;
      F.summary = S;
      F.results = S.results || [];
      fpSetRunning(false);
      $('#fpBar').style.width = '100%';
      fpRenderSummary(S);
      fpRenderTable();
      $('#fpProg').textContent = S.error ? ('失败：' + S.error) : (S.stopped ? '已手动停止' : '探测完成');
      if (S.error) { toast('协议指纹探测失败：' + S.error); return; }
      $('#fpExport').disabled = false;
      const lvl = (S.open || 0) > 0 ? 'pass' : 'warn';
      saveHistory('协议指纹', `协议指纹探测 · ${S.hostCount || (F.hosts || []).length} 台主机`, (S.hosts || F.hosts || []).slice(0, 6).join(', '), `探测 ${S.total || 0} 个组合，开放端口 ${S.open || 0} 个，识别设备 ${S.identified || 0} 个`, lvl, buildFpReport(F));
      toast(`探测完成：开放端口 ${S.open || 0} 个，识别设备 ${S.identified || 0} 个`);
    });

    rt.EventsOn('iperf:srv', (snap) => { ipSrvRender(snap); });
    rt.EventsOn('iperf:tick', (t) => {
      const I = state.iperf;
      if (!I.taskId || t.taskId !== I.taskId || !I.running) return;
      I.ticks.push({ second: t.second, up: t.tickUpMbps || 0, down: t.tickDownMbps || 0, bytesUp: t.bytesUp || 0, bytesDown: t.bytesDown || 0 });
      ipDrawChart();
      const tbody = $('#ipTable tbody');
      if (tbody.querySelector('.empty')) tbody.innerHTML = '';
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="mono">${t.second}</td><td class="mono">${(t.tickUpMbps || 0).toFixed(1)}</td><td class="mono">${(t.tickDownMbps || 0).toFixed(1)}</td><td class="mono muted">${fmtBytes(t.bytesUp || 0)}</td><td class="mono muted">${fmtBytes(t.bytesDown || 0)}</td>`;
      tbody.appendChild(tr);
      const wrap = tbody.closest('.table-wrap');
      if (wrap) wrap.scrollTop = wrap.scrollHeight;
      $('#ipCliTag').textContent = `测试中 ${t.second} s · 上行 ${(t.tickUpMbps || 0).toFixed(1)} · 下行 ${(t.tickDownMbps || 0).toFixed(1)} Mbps`;
    });
    rt.EventsOn('iperf:done', (r) => {
      const I = state.iperf;
      if (!I.taskId || r.taskId !== I.taskId) return;
      I.summary = r;
      I.running = false;
      $('#ipStop').disabled = true;
      $('#ipStart').disabled = false;
      ipRenderResult(r);
      $('#ipCliTag').className = 'tag ' + (r.error ? 'bad' : 'ok');
      $('#ipCliTag').textContent = r.error ? '失败' : (r.stopped ? '已停止' : '完成');
      if (!r.error) {
        $('#ipExport').disabled = false;
        const dirName = (IP_DIR_NAME[r.dir] || r.dir || '').split('（')[0];
        saveHistory('内网吞吐', `内网吞吐测试 · ${r.host}:${r.port}`, `${r.host}:${r.port}`, `${dirName} · 上行 ${(r.upMbps || 0).toFixed(1)} Mbps / 下行 ${(r.downMbps || 0).toFixed(1)} Mbps · ${r.streams} 路并发 · ${((r.durationMs || 0) / 1000).toFixed(1)} 秒`, 'pass', buildIperfReport(r, I.ticks));
        toast(`测试完成：上行 ${(r.upMbps || 0).toFixed(1)} Mbps，下行 ${(r.downMbps || 0).toFixed(1)} Mbps`);
      } else {
        toast('吞吐测试失败：' + r.error);
      }
    });

    rt.EventsOn('patrol:update', (st) => { ptApplyState(st); });

    rt.EventsOn('nat:progress', (p) => {
      if (!state.nat.running) return;
      natApplyProgress(p);
    });
    rt.EventsOn('nat:done', (res) => {
      state.nat.running = false;
      $('#natRun').disabled = false;
      $('#natRun').textContent = '重新检测';
      natRenderSteps('__done__');
      natRender(res);
      $('#natExport').disabled = false;
      const lvlMap = { ok: 'pass', info: 'pass', warn: 'warn', bad: 'fail' };
      saveHistory('出口NAT', `公网出口与 NAT 检测 · ${(res.public && res.public.ip) || '未获取公网 IP'}`, (res.public && res.public.ip) || '公网出口', `${(res.stun && res.stun.natLabel) || 'NAT 未知'}；${res.conclusion || ''}`, lvlMap[res.level] || 'info', buildNatReport(res));
      toast('检测完成：' + ((res.stun && res.stun.natLabel) || ''));
    });
  }

  /* ---------- v1.6 事件绑定 ---------- */
  function bindAllV16() {
    // fingerprint
    $$('.fp-preset').forEach((b) => b.addEventListener('click', () => { $('#fpPorts').value = b.dataset.ports; }));
    $('#fpStart').addEventListener('click', fpStart);
    $('#fpStop').addEventListener('click', fpStop);
    $('#fpSearch').addEventListener('input', fpRenderTable);
    $('#fpFilter').addEventListener('change', fpRenderTable);
    $('#fpExport').addEventListener('click', () => { if (state.fingerprint.summary) exportReport(buildFpReport(state.fingerprint), 'html'); });

    // iperf
    $$('#ipDir button').forEach((b) => b.addEventListener('click', () => { $$('#ipDir button').forEach((x) => x.classList.toggle('on', x === b)); }));
    $('#ipSrvStart').addEventListener('click', async () => {
      const port = Math.min(65535, Math.max(1, toNum($('#ipSrvPort').value, 5201)));
      $('#ipSrvStart').disabled = true;
      try { await App().StartIperfServer(port); }
      catch (e) { $('#ipSrvStart').disabled = false; toast('启动服务端失败：' + (e.message || e)); }
    });
    $('#ipSrvStop').addEventListener('click', async () => {
      try { await App().StopIperfServer(); } catch (e) { toast('停止失败：' + (e.message || e)); }
    });
    $('#ipStart').addEventListener('click', ipStart);
    $('#ipStop').addEventListener('click', ipStop);
    $('#ipExport').addEventListener('click', () => { if (state.iperf.summary) exportReport(buildIperfReport(state.iperf.summary, state.iperf.ticks), 'html'); });

    // patrol
    $('#plAdd').addEventListener('click', ptAdd);
    $('#plHost').addEventListener('keydown', (e) => { if (e.key === 'Enter') ptAdd(); });
    $('#plName').addEventListener('keydown', (e) => { if (e.key === 'Enter') ptAdd(); });
    $('#plRunAll').addEventListener('click', () => {
      if (!(state.patrol.items || []).length) { toast('请先添加巡检设备'); return; }
      App().RunPatrolNow();
      toast('已触发全部启用设备的即时巡检');
    });
    $('#plClear').addEventListener('click', async () => {
      if (!(state.patrol.records || []).length) { toast('暂无巡检记录'); return; }
      if (!window.confirm('确定清空全部巡检记录吗？（巡检设备清单保留）')) return;
      try { await App().ClearPatrolRecords(); } catch (e) { toast('清空失败：' + (e.message || e)); }
    });
    $('#plExport').addEventListener('click', () => { exportReport(buildPatrolReport(), 'html'); });
    $('#plSearch').addEventListener('input', ptRender);
    $('#plFilter').addEventListener('change', ptRender);
    $('#plItems').addEventListener('change', async (e) => {
      const cb = e.target.closest('input[data-act="toggle"]');
      if (!cb) return;
      try { await App().TogglePatrolItem(cb.dataset.id); } catch (err) { toast('切换失败：' + (err.message || err)); ptOnShow(); }
    });
    $('#plItems').addEventListener('click', async (e) => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const id = b.dataset.id;
      const act = b.dataset.act;
      if (act === 'run') { App().RunPatrolItem(id); toast('已触发单设备巡检'); }
      else if (act === 'del') {
        const it = (state.patrol.items || []).find((x) => x.id === id);
        if (!window.confirm(`确定删除巡检设备“${it ? it.name : id}”吗？（历史巡检记录会保留）`)) return;
        try { await App().DeletePatrolItem(id); ptOnShow(); } catch (err) { toast('删除失败：' + (err.message || err)); }
      }
    });

    // nat
    $('#natRun').addEventListener('click', natStart);
    $('#natExport').addEventListener('click', () => { if (state.nat.result) exportReport(buildNatReport(state.nat.result), 'html'); });

    window.addEventListener('resize', () => { ipDrawChart(); });
  }

  /* ---------- v1.6 初始化 ---------- */
  async function initV16() {
    if (!$('#fpPorts').value) $('#fpPorts').value = FP_PORTS_DEFAULT;
    fpOnShow();
    natRenderSteps('');
    ipDrawChart();
    try { const snap = await App().GetIperfServer(); ipSrvRender(snap); } catch (e) { console.warn('GetIperfServer failed', e); }
    ptOnShow();
  }

  /* ============================ 事件订阅 ============================ */
  function registerEvents() {
    rt.EventsOn('checkup:step', (step) => { if (state.checkup.running) ckFill(step); });

    rt.EventsOn('ping:sample', (s) => {
      const P = state.ping;
      if (!P.taskId || s.taskId !== P.taskId) return;
      P.samples.push(s);
      charts.ping.points.push({ y: s.ok ? s.rttMs : null });
      if (charts.ping.points.length > 4000) charts.ping.points.splice(0, charts.ping.points.length - 4000);
      pingRenderStats(); drawLineChart('ping'); pingAppendRow(s);
    });
    rt.EventsOn('ping:done', (sum) => {
      const P = state.ping;
      if (!P.taskId || sum.taskId !== P.taskId) return;
      P.summary = sum; P.running = false;
      $('#pingStart').disabled = false; $('#pingStop').disabled = true;
      if (sum.error) toast('探测失败：' + sum.error);
      if (sum.resolvedIp) $('#pingResolved').textContent = `解析到 ${sum.resolvedIp}` + (sum.allIps && sum.allIps.length > 1 ? `（共 ${sum.allIps.length} 个地址）` : '');
      pingRenderStats();
      if (!sum.error && sum.sent > 0) {
        $('#pingExport').disabled = false;
        const payload = buildPingReport(P);
        saveHistory('连通测试', `${sum.mode === 'tcp' ? 'TCP Ping' : 'Ping'} · ${sum.target}`, sum.resolvedIp || sum.target, `发送 ${sum.sent} / 接收 ${sum.recv} / 丢包 ${sum.lossPct}% / 平均 ${sum.avgMs} ms`, sum.recv === 0 ? 'fail' : (sum.lossPct > 0 ? 'warn' : 'pass'), payload);
      }
    });

    rt.EventsOn('sweep:ip', (h) => {
      const S = state.sweep;
      if (!S.taskId || h.taskId !== S.taskId) return;
      swApplyIp(h);
      swUpdateStatus(null);
    });
    rt.EventsOn('sweep:host', (h) => {
      const S = state.sweep;
      if (!S.taskId || h.taskId !== S.taskId) return;
      S.hosts.push(h); swAppendHost(h);
      swSummaryChips(S.hosts.length, S.planTotal || S.total, S.subnetCount);
    });
    rt.EventsOn('sweep:progress', (p) => {
      const S = state.sweep;
      if (!S.taskId || p.taskId !== S.taskId) return;
      S.total = p.total;
      $('#swBar').style.width = (p.total ? (p.done / p.total) * 100 : 0) + '%';
      $('#swProgText').textContent = `进度 ${p.done}/${p.total} · 发现在线 ${p.online} 台`;
      if (currentPage === 'dashboard') nicRender();
    });
    rt.EventsOn('sweep:done', (sum) => {
      const S = state.sweep;
      if (!S.taskId || sum.taskId !== S.taskId) return;
      S.summary = sum; S.running = false;
      $('#swStart').disabled = !$('#swConsent').checked; $('#swStop').disabled = true;
      if (sum.error) {
        toast('扫描失败：' + sum.error);
        $('#swProgText').textContent = '失败：' + sum.error;
        if (!S.ipEls || !Object.keys(S.ipEls).length) $('#swGrid').innerHTML = `<div class="ip-grid-empty">${esc(sum.error)}</div>`;
        S.groups.forEach((g) => { if (!g.invalid) { g.stateText = '失败'; swUpdateGroup(g); } });
        $('#swSummary').innerHTML = '';
        swUpdateStatus('失败');
        nicRender();
        return;
      }
      S.planTotal = sum.total;
      S.online = sum.online;
      S.done = sum.stopped ? Math.min(S.done || 0, sum.total) : sum.total;
      const subnets = (sum.subnets && sum.subnets.length) ? sum.subnets : splitSweepInput(sum.subnet || S.subnet);
      const nSub = (sum.groups && sum.groups.length) || subnets.length || S.groups.filter((g) => !g.invalid).length || 1;
      S.subnetCount = nSub;
      // 用后端的分组统计校准每个网段组头（网段名与后端 token 完全一致；去重后的 total 以服务端为准）
      if (sum.groups && sum.groups.length) {
        sum.groups.forEach((sg) => {
          const g = S.groupBySubnet[sg.subnet];
          if (!g) return;
          g.total = sg.total;
          g.online = sg.online;
          g.done = sum.stopped ? Math.min(g.done || 0, sg.total) : sg.total;
          g.stateText = sum.stopped ? '已停止' : '完成';
          swUpdateGroup(g);
        });
      } else {
        S.groups.forEach((g) => { if (!g.invalid) { g.total = sum.total; g.online = sum.online; g.done = S.done; g.stateText = sum.stopped ? '已停止' : '完成'; swUpdateGroup(g); } });
      }
      if (sum.stopped) {
        $('#swProgText').textContent = `已停止：已扫 ${S.done}/${sum.total} 个地址，在线 ${sum.online} 台`;
      } else {
        $('#swBar').style.width = '100%';
        $('#swProgText').textContent = `完成：共 ${nSub} 个网段 / ${sum.total} 个地址，在线 ${sum.online} 台，耗时 ${(sum.durationMs / 1000).toFixed(1)} 秒`;
      }
      // IP 冲突 / ARP 异常：标注网格、在线明细备注列、详情与汇总
      const conflicts = sum.conflicts || [];
      S.conflictCount = sum.conflictCount || conflicts.length || 0;
      if (conflicts.length) {
        conflicts.forEach((c) => {
          const el = S.ipEls && S.ipEls[c.ip];
          if (el) {
            el.classList.add('conflict');
            el.title = `${c.ip} · 疑似 IP 冲突/异常（${swConflictKind(c.kind)}）：${c.detail || ''}` + (el.title ? ' · ' + el.title : '');
          }
          if (S.results[c.ip]) S.results[c.ip].conflict = `${swConflictKind(c.kind)}：${c.detail || ''}`;
          const tr = Array.from(document.querySelectorAll('#swTable tbody tr')).find((x) => x.dataset.ip === c.ip);
          if (tr) {
            const td = tr.querySelector('td.sw-note');
            if (td) td.innerHTML = `<span class="tag bad">IP 冲突</span> <span class="small">${esc(c.detail || '')}</span>`;
          }
        });
        if (S.selectedIp) swRenderDetail(S.selectedIp);
        swRenderConflicts(conflicts);
        toast(`扫描完成：发现 ${conflicts.length} 处疑似 IP 冲突 / ARP 异常，请查看网格橙色标记与明细`);
      } else {
        swRenderConflicts([]);
      }
      swSummaryChips(sum.online, sum.total, nSub, S.conflictCount);
      swUpdateStatus(sum.total > 0 ? (sum.stopped ? '已停止' : '完成') : '就绪');
      // 完整扫描结束时补齐未着色格子为离线；手动停止时保留未完成的灰色状态
      if (S.ipEls && !sum.stopped) {
        Object.keys(S.ipEls).forEach((ip) => {
          const el = S.ipEls[ip];
          if (el.classList.contains('pending') && !S.results[ip]) {
            el.classList.add('offline');
            el.classList.remove('pending');
            el.title = ip + ' · 离线';
          }
        });
      }
      $('#swExport').disabled = false;
      const payload = buildSweepReport(S);
      const titleText = subnets.length > 3 ? `${subnets.slice(0, 3).join(', ')} 等 ${subnets.length} 个网段` : subnets.join(', ');
      const confTxt = S.conflictCount > 0 ? `，发现 ${S.conflictCount} 处疑似 IP 冲突/ARP 异常` : '，未发现 IP 冲突';
      saveHistory('网段扫描', `网段 ${titleText}`, subnets.join('; '), `共 ${nSub} 个网段、${sum.total} 个地址，在线 ${sum.online} 台${confTxt}，耗时 ${(sum.durationMs / 1000).toFixed(1)} 秒`, sum.online > 0 ? (S.conflictCount > 0 ? 'warn' : 'pass') : 'warn', payload);
      nicRender();
    });

    rt.EventsOn('port:result', (r) => {
      const S = state.port;
      if (!S.taskId || r.taskId !== S.taskId) return;
      S.results.push(r); ptAppendRow(r); ptRenderSummary(S);
    });
    rt.EventsOn('port:done', (sum) => {
      const S = state.port;
      if (!S.taskId || sum.taskId !== S.taskId) return;
      S.summary = sum; S.running = false;
      $('#ptStart').disabled = false; $('#ptStop').disabled = true;
      ptRenderSummary(S);
      if (!S.results.length) $('#ptTable tbody').innerHTML = '<tr><td colspan="6" class="empty">没有结果</td></tr>';
      if (sum.total > 0) {
        $('#ptExport').disabled = false;
        saveHistory('端口测试', `${(S.hosts[0] || '')}${S.hosts.length > 1 ? ' 等 ' + S.hosts.length + ' 台主机' : ''} · ${S.ports.length} 个端口`, (S.hosts || []).join(', '), `共 ${sum.total} 项：开放 ${sum.open} / 关闭 ${sum.closed} / 超时 ${sum.filtered} / 不可达 ${sum.unreachable + sum.errors}`, sum.open > 0 ? 'pass' : 'warn', buildPortReport(S));
      }
    });

    rt.EventsOn('trace:hop', (h) => {
      const T = state.trace;
      if (!T.taskId || h.taskId !== T.taskId) return;
      T.hops.push(h); trAppendHop(h);
    });
    rt.EventsOn('trace:done', (sum) => {
      const T = state.trace;
      if (!T.taskId || sum.taskId !== T.taskId) return;
      T.summary = sum; T.running = false;
      $('#trStart').disabled = false; $('#trStop').disabled = true;
      const hops = sum.hops || T.hops || [];
      if (sum.error) toast('追踪结束：' + sum.error);
      // 用最终跳列表重绘（带环路区间高亮）
      if (hops.length) trRenderHops(hops);
      if (sum.loop) {
        const path = (sum.loopPath || []).join(' → ');
        $('#trLoopAlert').innerHTML = `<div class="alert loop-alert"><b>检测到三层路由环路</b>：${esc(sum.loopNote || '')}${path ? `<div class="mono small" style="margin-top:4px">环路路径：${esc(path)}</div>` : ''}<div class="small" style="margin-top:4px">已提前终止追踪（无需跑满最大跳数）。请检查沿途路由器的静态路由 / OSPF·BGP 重分发 / 默认路由是否互相指回下一跳。</div></div>`;
        toast('检测到路由环路：' + (sum.loopPath || []).join(' → '));
      } else if ((sum.loopPath || []).length) {
        $('#trLoopAlert').innerHTML = `<div class="alert warn">追踪在中途经过 ${sum.loopPath.length} 跳后返回同一设备，但路径已到达目标；如目标不可达请留意该重复设备。</div>`;
      } else {
        $('#trLoopAlert').innerHTML = '';
      }
      $('#trSummary').innerHTML = `<span class="chip">目标 <b>${esc(sum.target || T.target)}</b></span>` + (sum.resolvedIp ? `<span class="chip">解析 <b class="mono">${esc(sum.resolvedIp)}</b></span>` : '') + `<span class="chip">跳数 <b>${hops.length}</b>${sum.truncated ? '（提前终止）' : ''}</span><span class="chip">到达 <b>${sum.reached ? '是' : '否'}</b></span>` + (sum.loop ? `<span class="chip">路由环路 <b class="mono" style="color:#b91c1c">${esc((sum.loopIps || []).join(', ')) || '是'}</b></span>` : '') + `<span class="chip">耗时 <b>${((sum.durationMs || 0) / 1000).toFixed(1)} s</b></span>`;
      if (hops.length) {
        $('#trExport').disabled = false;
        const extra = sum.loop ? ' · 检测到路由环路（第 ' + (sum.loopHops || []).join(' 与 ') + ' 跳同 IP ' + (sum.loopIps || []).join(', ') + '）' : '';
        saveHistory('路由追踪', `Traceroute · ${sum.target || T.target}`, sum.resolvedIp || sum.target || T.target, `${sum.loop ? '检测到路由环路' : (sum.reached ? '到达目标' : '未到达')} · 共 ${hops.length} 跳 · 耗时 ${((sum.durationMs || 0) / 1000).toFixed(1)} 秒${extra}`, sum.loop ? 'fail' : (sum.reached ? 'pass' : 'warn'), buildTraceReport(T));
      }
    });

    rt.EventsOn('loop:sample', (s) => {
      const L = state.loop;
      if (!L.taskId || s.taskId !== L.taskId || !L.running) return;
      loopApplySample(s, true);
    });
    rt.EventsOn('loop:done', (S) => {
      const L = state.loop;
      if (!L.taskId || S.taskId !== L.taskId) return;
      L.summary = S; L.running = false;
      $('#loopStart').disabled = false; $('#loopStop').disabled = true;
      loopRenderSummary(S);
      if (S.error) { toast('环路监测失败：' + S.error); return; }
      const ads = S.adapters || [];
      if (ads.length) {
        $('#loopExport').disabled = false;
        const names = ads.map((a) => a.name).join('、');
        const level = S.verdict === 'ok' ? 'pass' : (S.verdict === 'warn' ? 'warn' : 'fail');
        const title = `环路风暴监测 · ${names.length > 40 ? ads.length + ' 块网卡' : names}`;
        saveHistory('环路检测', title, names, `判定：${loopVerdictName(S.verdict)} · ${S.samples} 个采样点 · ${((S.durationMs || 0) / 1000).toFixed(1)} 秒 · ${S.conclusion || ''}`, level, buildLoopReport(S));
        if (S.verdict !== 'ok') toast(S.verdict === 'bad' ? '发现明显广播/组播风暴迹象，请查看结论与建议' : '发现疑似广播/组播风暴迹象，请查看结论与建议');
        else toast('监测完成：未发现环路风暴迹象');
      }
    });

    rt.EventsOn('discover:device', (d) => {
      const D = state.discover;
      if (!D.taskId || !D.running || !d || !d.ip) return;
      D.devices[d.ip] = d;
      dvRenderTable('正在监听…暂未发现设备');
    });
    rt.EventsOn('discover:progress', (p) => {
      const D = state.discover;
      if (!D.taskId || p.taskId !== D.taskId || !D.running) return;
      const pct = p.durationMs ? Math.min(100, (p.elapsedMs / p.durationMs) * 100) : 0;
      $('#dvBar').style.width = pct + '%';
      $('#dvProgText').textContent = `监听中 ${(p.elapsedMs / 1000).toFixed(1)} / ${(p.durationMs / 1000).toFixed(0)} 秒 · 已发现 ${p.devices} 台`;
      dvRenderTable('正在监听…暂未发现设备');
    });
    rt.EventsOn('discover:done', (S) => {
      const D = state.discover;
      if (!D.taskId || S.taskId !== D.taskId) return;
      D.running = false; D.summary = S;
      $('#dvStart').disabled = false; $('#dvStop').disabled = true;
      D.devices = {};
      (S.devices || []).forEach((d) => { D.devices[d.ip] = d; });
      $('#dvBar').style.width = '100%';
      if (S.error) $('#dvProgText').textContent = '失败：' + S.error;
      else if (S.stopped) $('#dvProgText').textContent = `已手动停止 · 发现 ${(S.devices || []).length} 台设备 · 耗时 ${((S.durationMs || 0) / 1000).toFixed(1)} 秒`;
      else $('#dvProgText').textContent = `完成：发现 ${(S.devices || []).length} 台设备 · 监听 ${S.durationSec} 秒`;
      dvRenderTable('未发现任何设备：请确认目标设备开启了 mDNS / UPnP / ONVIF / LLMNR 协议，或加长监听时长、勾选“主动询问”后重试');
      const counts = S.counts || {};
      let h = `<span class="chip">设备 <b>${(S.devices || []).length}</b></span>`;
      Object.keys(counts).forEach((k) => { h += `<span class="chip">${esc(k)} <b>${counts[k]}</b></span>`; });
      $('#dvSummary').innerHTML = h;
      const notes = S.notes || [];
      $('#dvNotes').innerHTML = notes.length ? `<div class="alert info mt8"><b>提示</b>：<ul style="margin:4px 0 0 18px;padding:0">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul></div>` : '';
      if (S.error) { toast('设备发现失败：' + S.error); return; }
      $('#dvExport').disabled = false;
      const names = Object.keys(counts).map((k) => `${k} ${counts[k]}`).join('、');
      saveHistory('设备发现', `设备发现 · ${(S.devices || []).length} 台设备`, '局域网发现协议监听', `${S.stopped ? '手动停止' : `监听 ${S.durationSec} 秒`}，发现 ${(S.devices || []).length} 台设备` + (names ? `（${names}）` : ''), (S.devices || []).length ? 'pass' : 'warn', buildDiscoverReport(S));
    });

    rt.EventsOn('mtu:step', (st) => {
      const M = state.mtu;
      if (!M.taskId || st.taskId !== M.taskId || !M.running) return;
      M.steps.push(st); mtuAppendStep(st);
      const ph = M.steps.filter((x) => x.phase === st.phase);
      const okN = ph.filter((x) => x.ok).length;
      $('#mtuPhase').innerHTML = `<span class="chip">${esc(mtuPhaseName(st.phase))}阶段 <b>${ph.length}</b> 次</span><span class="chip">可通 <b>${okN}</b></span><span class="chip">不通过 <b>${ph.length - okN}</b></span>`;
    });
    rt.EventsOn('mtu:done', (S) => {
      const M = state.mtu;
      if (!M.taskId || S.taskId !== M.taskId) return;
      M.running = false; M.summary = S;
      $('#mtuStart').disabled = false; $('#mtuStop').disabled = true;
      mtuRenderSummary(S);
      if (S.error) { toast('MTU 探测失败：' + S.error); return; }
      $('#mtuExport').disabled = false;
      const lvl = S.verdict === 'ok' ? 'pass' : (S.verdict === 'warn' ? 'warn' : 'fail');
      saveHistory('MTU 探测', `路径 MTU 探测 · ${S.target || '默认网关'}`, S.resolvedIp || S.target || '默认网关', `路径 MTU ${S.pathMtu || '—'} 字节（最大 ICMP 负载 ${S.pathPayload || '—'}），网关侧 MTU ${S.gatewayMtu || '—'}，判定：${mtuVerdictName(S.verdict)}`, lvl, buildMtuReport(S));
      toast(S.verdict === 'ok' ? '探测完成：路径 MTU 正常' : `探测完成：${mtuVerdictName(S.verdict)}，路径 MTU ${S.pathMtu || '无法判定'}`);
    });

    rt.EventsOn('speed:tick', (t) => {
      const S = state.speed;
      if (!S.taskId || t.taskId !== S.taskId) return;
      charts.sp.points.push({ y: t.mbps });
      if (charts.sp.points.length > 3000) charts.sp.points.splice(0, charts.sp.points.length - 3000);
      $('#spNow').innerHTML = `${t.mbps.toFixed(1)}<small>Mbps</small>`;
      $('#spAvgLabel').textContent = `平均 ${t.avgMbps.toFixed(1)} Mbps · 已传输 ${fmtBytes(t.bytes)}`;
      drawLineChart('sp');
    });
    rt.EventsOn('speed:done', (r) => {
      const S = state.speed;
      if (!S.taskId || r.taskId !== S.taskId) return;
      S.result = r; spSetRunning(false);
      $('#spPhase').textContent = '测速完成' + (r.error ? '（失败）' : '');
      if (r.error) toast('测速失败：' + r.error);
      spRenderResult(r);
      if (!r.error && r.bytes > 0) {
        $('#spExport').disabled = false;
        saveHistory('宽带测速', `${r.direction === 'up' ? '上传' : '下载'}测速 · ${r.url}`, r.url, `${r.direction === 'up' ? '上传' : '下载'}平均 ${(r.avgMbps || 0).toFixed(1)} Mbps，峰值 ${(r.peakMbps || 0).toFixed(1)} Mbps` + (r.grade ? `，缓冲膨胀 ${r.grade}` : ''), 'pass', buildSpeedReport(r));
      }
    });

    registerEventsV16();
  }

  /* ============================ 事件绑定 ============================ */
  function bindAll() {
    $$('.nav-item').forEach((n) => n.addEventListener('click', () => showPage(n.dataset.page)));

    $('#globalGo').addEventListener('click', () => {
      const v = $('#globalTarget').value.trim();
      if (!v) return;
      if (/^https?:\/\//i.test(v)) { showPage('http'); $('#httpUrl').value = v; return; }
      const m = v.match(/^([^\s:]+):(\d{1,5})$/);
      if (m) { showPage('port'); $('#ptHosts').value = m[1]; $('#ptPorts').value = m[2]; return; }
      showPage('ping'); $('#pingTarget').value = v;
    });
    $('#globalTarget').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#globalGo').click(); });

    // dashboard
    $('#ckRun').addEventListener('click', runCheckup);
    $('#ckTarget').addEventListener('keydown', (e) => { if (e.key === 'Enter') runCheckup(); });
    $('#ckExport').addEventListener('click', () => { if (state.checkup.result) exportReport(buildCheckupReport(state.checkup.result), 'html'); });
    $('#sysRefresh').addEventListener('click', async () => { await refreshSysInfo(); toast('已刷新本机网络信息'); });

    // ping
    $$('#pingMode button').forEach((b) => b.addEventListener('click', () => {
      $$('#pingMode button').forEach((x) => x.classList.toggle('on', x === b));
      state.ping.mode = b.dataset.v;
      $('#pingPortWrap').classList.toggle('hidden', state.ping.mode !== 'tcp');
    }));
    $('#pingStart').addEventListener('click', startPing);
    $('#pingStop').addEventListener('click', stopPing);
    $('#pingTarget').addEventListener('keydown', (e) => { if (e.key === 'Enter') startPing(); });
    $('#pingExport').addEventListener('click', () => { if (state.ping.summary) exportReport(buildPingReport(state.ping), 'html'); });

    // sweep
    $('#swAuto').addEventListener('click', () => {
      const list = swLocalSubnets();
      if (!list.length) { toast('未获取到本机网段'); return; }
      const S = state.sweep;
      if (S.running) { toast('扫描进行中，暂不能修改网段'); return; }
      // 追加方式：保留输入框里已有的手写网段，只补齐尚未加入的本机网段
      const toks = splitSweepInput($('#swSubnet').value);
      let added = 0;
      list.forEach((s) => { if (!toks.includes(s.cidr)) { toks.push(s.cidr); added++; } });
      $('#swSubnet').value = toks.join('\n');
      S.summary = null; S.results = {}; S.hosts = []; S.done = 0; S.online = 0; S.selectedIp = '';
      swPreview(); swSyncLocalChips();
      toast(added ? `已填入本机全部 ${list.length} 个网段` : '本机网段已全部在输入框中');
    });
    // 本机网段下拉多选：勾选 → 写入输入框；取消 → 从输入框移除（保留手写内容）
    const swApplyToken = (cidr, add) => {
      const S = state.sweep;
      if (S.running) { toast('扫描进行中，暂不能修改网段'); swSyncLocalChips(); return; }
      const toks = splitSweepInput($('#swSubnet').value);
      if (add) { if (!toks.includes(cidr)) toks.push(cidr); }
      else { for (let i = toks.length - 1; i >= 0; i--) { if (toks[i] === cidr) toks.splice(i, 1); } }
      $('#swSubnet').value = toks.join('\n');
      S.summary = null; S.results = {}; S.hosts = []; S.done = 0; S.online = 0; S.selectedIp = '';
      swPreview(); swSyncLocalChips();
    };
    const swBulkLocal = (addAll) => {
      const S = state.sweep;
      if (S.running) { toast('扫描进行中，暂不能修改网段'); return; }
      const cidrs = $$('#swLocalList .sw-dd-item').map((it) => it.dataset.cidr);
      if (!cidrs.length) return;
      let toks = splitSweepInput($('#swSubnet').value);
      if (addAll) { cidrs.forEach((c) => { if (!toks.includes(c)) toks.push(c); }); }
      else { toks = toks.filter((t) => !cidrs.includes(t)); }
      $('#swSubnet').value = toks.join('\n');
      S.summary = null; S.results = {}; S.hosts = []; S.done = 0; S.online = 0; S.selectedIp = '';
      swPreview(); swSyncLocalChips();
      toast(addAll ? `已加入全部 ${cidrs.length} 个本机网段` : '已清空本机网段（手填网段保留）');
    };
    $('#swLocalBtn').addEventListener('click', (e) => { e.stopPropagation(); swOpenLocalDD(); });
    $('#swLocalList').addEventListener('change', (e) => {
      const cb = e.target.closest('input[type=checkbox]');
      if (!cb) return;
      const item = cb.closest('.sw-dd-item');
      if (item) swApplyToken(item.dataset.cidr, cb.checked);
    });
    $('#swLocalAll').addEventListener('click', (e) => { e.stopPropagation(); swBulkLocal(true); });
    $('#swLocalClear').addEventListener('click', (e) => { e.stopPropagation(); swBulkLocal(false); });
    // 点击下拉面板以外区域或按 Esc 关闭面板
    document.addEventListener('click', (e) => { const dd = $('#swLocalDD'); if (dd && !dd.contains(e.target)) swOpenLocalDD(false); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') swOpenLocalDD(false); });
    $('#swConsent').addEventListener('change', () => { $('#swStart').disabled = !$('#swConsent').checked || state.sweep.running; });
    $('#swStart').addEventListener('click', startSweep);
    $('#swStop').addEventListener('click', stopSweep);
    $('#swSubnet').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !$('#swStart').disabled) { e.preventDefault(); startSweep(); } });
    $('#swSubnet').addEventListener('input', () => {
      const S = state.sweep;
      if (S.running) return;
      // 网段被修改：清掉上一次的结果视图，按新网段重新预览待扫描网格
      S.summary = null; S.results = {}; S.hosts = []; S.done = 0; S.online = 0; S.selectedIp = '';
      swPreview(); swSyncLocalChips();
    });
    $('#swGrid').addEventListener('click', (e) => {
      const cell = e.target.closest('.ip-cell');
      if (cell && cell.dataset.ip) swSelectIp(cell.dataset.ip);
    });
    $('#swExport').addEventListener('click', () => { if (state.sweep.summary) exportReport(buildSweepReport(state.sweep), 'html'); });

    // 多网卡 / 多网段总览（v1.5）
    $('#nicGwBtn').addEventListener('click', () => nicCheckGateways(null));
    $('#nicRefresh').addEventListener('click', async () => { await refreshSysInfo(); toast('已刷新多网卡 / 多网段总览'); });
    const nicClick = (e) => {
      const b = e.target.closest('button[data-act]');
      if (!b || b.disabled) return;
      const act = b.dataset.act;
      if (act === 'scan') nicScanSubnet(b.dataset.cidr);
      else if (act === 'gw') nicCheckGateways(toNum(b.dataset.if, null));
      else if (act === 'toggle') { const c = b.dataset.cidr; state.nicOpen[c] = !state.nicOpen[c]; nicRender(); }
    };
    $('#nicCards').addEventListener('click', nicClick);
    $('#nicOther').addEventListener('click', nicClick);

    // port
    $$('.pt-preset').forEach((b) => b.addEventListener('click', () => { $('#ptPorts').value = b.dataset.ports; }));
    $('#ptStart').addEventListener('click', startPortScan);
    $('#ptStop').addEventListener('click', stopPortScan);
    $('#ptExport').addEventListener('click', () => { if (state.port.results.length) exportReport(buildPortReport(state.port), 'html'); });

    // trace
    $('#trStart').addEventListener('click', startTrace);
    $('#trStop').addEventListener('click', stopTrace);
    $('#trTarget').addEventListener('keydown', (e) => { if (e.key === 'Enter') startTrace(); });
    $('#trExport').addEventListener('click', () => { if (state.trace.summary) exportReport(buildTraceReport(state.trace), 'html'); });

    // loop
    $('#loopStart').addEventListener('click', startLoop);
    $('#loopStop').addEventListener('click', stopLoop);
    $('#loopExport').addEventListener('click', () => { if (state.loop.summary) exportReport(buildLoopReport(state.loop.summary), 'html'); });

    // discover
    $('#dvStart').addEventListener('click', startDiscover);
    $('#dvStop').addEventListener('click', stopDiscover);
    $('#dvExport').addEventListener('click', () => { if (state.discover.summary) exportReport(buildDiscoverReport(state.discover.summary), 'html'); });

    // mtu
    $('#mtuStart').addEventListener('click', startMtu);
    $('#mtuStop').addEventListener('click', stopMtu);
    $('#mtuTarget').addEventListener('keydown', (e) => { if (e.key === 'Enter') startMtu(); });
    $('#mtuExport').addEventListener('click', () => { if (state.mtu.summary) exportReport(buildMtuReport(state.mtu.summary), 'html'); });

    // subnet
    $('#snCalc').addEventListener('click', snRun);
    $('#snInput').addEventListener('input', snRun);
    $('#snInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') snRun(); });
    $('#snCheckBtn').addEventListener('click', snCheckIp);
    $('#snCheckIp').addEventListener('keydown', (e) => { if (e.key === 'Enter') snCheckIp(); });
    $('#snToSweep').addEventListener('click', snToSweep);
    $('#snPrefixTable').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-cidr]');
      if (!tr || !tr.dataset.cidr) return;
      const p = tr.dataset.cidr.split('/')[1];
      $('#snInput').value = '10.10.10.1/' + p;
      snRun();
    });

    // dns
    $('#dnsRun').addEventListener('click', runDNS);
    $('#dnsExport').addEventListener('click', () => { if (state.dns.resp) exportReport(buildDNSReport(state.dns.resp), 'html'); });

    // http
    $('#httpRun').addEventListener('click', runHTTP);
    $('#httpExport').addEventListener('click', () => { if (state.http.result) exportReport(buildHTTPReport(state.http.result), 'html'); });

    // local ports
    $('#portsRefresh').addEventListener('click', () => loadPorts(true));
    ['#portsSearch', '#portsListenOnly', '#portsProto'].forEach((id) => $(id).addEventListener('input', renderPorts));
    $('#portsListenOnly').addEventListener('change', renderPorts);
    $('#portsProto').addEventListener('change', renderPorts);

    // speed
    $('#spPresetDown').addEventListener('click', () => { $('#spUrl').value = 'https://mirrors.aliyun.com/ubuntu/ls-lR.gz'; $('#spDir').value = 'down'; toast('已填入公网下载测速地址（阿里云镜像站，约 40MB）'); });
    $('#spPresetUp').addEventListener('click', () => { $('#spUrl').value = 'https://speed.cloudflare.com/__up'; $('#spDir').value = 'up'; toast('已填入公网上传测速地址（第三方节点，可能不可用，建议使用自建地址）'); });
    $('#spStart').addEventListener('click', startSpeed);
    $('#spStop').addEventListener('click', stopSpeed);
    $('#spExport').addEventListener('click', () => { if (state.speed.result) exportReport(buildSpeedReport(state.speed.result), 'html'); });

    // history
    $('#histList').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const id = btn.dataset.id;
      const entry = (state.history || []).find((x) => x.id === id);
      if (!entry) return;
      if (btn.dataset.act === 'del') {
        await App().DeleteHistory(id);
        loadHistory();
      } else if (btn.dataset.act === 'html' || btn.dataset.act === 'csv') {
        if (entry.report) exportReport(entry.report, btn.dataset.act === 'csv' ? 'csv' : 'html');
      }
    });
    $('#histClear').addEventListener('click', async () => {
      if (!state.history.length) { toast('暂无记录'); return; }
      if (!window.confirm('确定清空全部测试记录吗？此操作不可恢复。')) return;
      await App().ClearHistory();
      loadHistory();
    });

    window.addEventListener('resize', () => { drawLineChart('ping'); drawLineChart('sp'); });

    bindAllV16();
  }

  /* ============================ 初始化 ============================ */
  async function init() {
    charts.ping.canvas = $('#pingChart');
    charts.sp.canvas = $('#spChart');
    bindAll();
    registerEvents();
    try {
      const v = await App().GetVersion();
      state.version = v.version || '1.0.0';
      state.verInfo = v;
      $('#verText').textContent = 'v' + state.version;
      $('#aboutVer').textContent = state.version;
      $('#aboutDataDir').textContent = v.dataDir || '—';
      $('#aboutAdmin').textContent = v.isAdmin ? '管理员权限' : '普通权限（全部核心功能可用）';
      $('#aboutOS').textContent = v.os || '—';
      const ab = $('#adminBadge');
      ab.textContent = v.isAdmin ? '管理员权限' : '普通权限';
      if (v.isAdmin) ab.classList.add('admin');
    } catch (e) { console.error('GetVersion failed', e); }
    await refreshSysInfo();
    pingRenderStats();
    drawLineChart('ping');
    drawLineChart('sp');
    initV16();
    // 恢复授权勾选（同一会话内）
    try {
      if (sessionStorage.getItem('netprobe_consent') === '1') { $('#swConsent').checked = true; $('#swStart').disabled = false; }
      $('#swConsent').addEventListener('change', () => { if ($('#swConsent').checked) sessionStorage.setItem('netprobe_consent', '1'); else sessionStorage.removeItem('netprobe_consent'); });
    } catch (_) {}
  }

  if (document.readyState === 'loading') window.addEventListener('DOMContentLoaded', init);
  else init();
})();
