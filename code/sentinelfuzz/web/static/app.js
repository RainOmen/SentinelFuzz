// SentinelFuzz interface. Plain DOM APIs, no build step.
// Every piece of server or target data is inserted with textContent, never as HTML.

const LABELS = readJson('ui-labels');
const DONE = ['COMPLETED', 'STOPPED', 'FAILED'];
const TEACHING = ['exception_parser', 'recursion_demo', 'redos_demo', 'overflow_demo'];
const $ = (id) => document.getElementById(id);

function readJson(id) {
    const node = document.getElementById(id);
    return node ? JSON.parse(node.textContent) : null;
}

// el('p', {class: 'note'}, 'text', childNode)
function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
        if (v === true) node.setAttribute(k, '');
        else if (v !== false && v !== null && v !== undefined) node.setAttribute(k, v);
    }
    node.append(...children.filter((c) => c !== null && c !== undefined));
    return node;
}

function svg(tag, attrs, text) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    if (text !== undefined) node.textContent = text;
    return node;
}

const markerNo = (findingId) => (/F0*(\d+)$/.exec(findingId) || [, '?'])[1];
const kindText = (kind) => LABELS.kind[kind] || kind;
const seconds = (s) => (s < 100 ? s.toFixed(1) : Math.round(s)) + ' 秒';

function formatBytes(n) {
    if (n < 1024) return `${n} 字节`;
    return n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

function toast(title, detail) {
    const close = el('button', { type: 'button' }, '关闭');
    const node = el('div', { class: 'toast' }, el('strong', null, title), close, detail ? el('p', null, detail) : null);
    close.addEventListener('click', () => node.remove());
    $('toast-stack').append(node);
    setTimeout(() => node.remove(), 6000);
}

// Busy state for a control. Returns a restore function that can set a new label.
function busy(btn, label) {
    const before = btn.textContent;
    btn.disabled = true;
    btn.classList.add('is-busy');
    if (label) btn.textContent = label;
    return (next) => {
        btn.disabled = false;
        btn.classList.remove('is-busy');
        btn.textContent = next || before;
    };
}

async function request(url, options) {
    let resp;
    try {
        resp = await fetch(url, options);
    } catch (_) {
        throw new Error('连不上 SentinelFuzz 服务，请确认启动器窗口还开着。');
    }
    if (resp.ok) return resp;
    const body = await resp.json().catch(() => ({}));
    // FastAPI: a string for HTTPException, a list of {loc, msg} for validation errors.
    const detail = Array.isArray(body.detail)
        ? body.detail.map((d) => `${d.loc.slice(1).join('.')}: ${d.msg}`).join('；')
        : body.detail;
    throw new Error(detail || `请求失败（HTTP ${resp.status}）`);
}

const postJson = (url, body) => request(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
});

// ---------------------------------------------------------------- Shared behaviour

function initTheme() {
    const root = document.documentElement;
    const isDark = () => (root.dataset.theme
        ? root.dataset.theme === 'dark'
        : matchMedia('(prefers-color-scheme: dark)').matches);
    const label = () => { $('btn-theme').textContent = isDark() ? '切换到浅色' : '切换到深色'; };
    label();
    $('btn-theme').addEventListener('click', () => {
        root.dataset.theme = isDark() ? 'light' : 'dark';
        try { localStorage.setItem('sf-theme', root.dataset.theme); } catch (_) { /* not persisted */ }
        label();
    });
}

function initDownloads() {
    document.querySelectorAll('a[data-download]').forEach((link) => link.addEventListener('click', async (ev) => {
        if (ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
        ev.preventDefault();
        if (link.classList.contains('is-busy')) return;
        link.classList.add('is-busy');
        try {
            const resp = await request(link.href);
            const blob = await resp.blob();
            const name = /filename="([^"]+)"/.exec(resp.headers.get('content-disposition') || '');
            const url = URL.createObjectURL(blob);
            const a = el('a', { href: url, download: name ? name[1] : 'sentinelfuzz-export' });
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            toast('已下载', `${a.download}，${formatBytes(blob.size)}`);
        } catch (e) {
            toast('下载失败', e.message);
        } finally {
            link.classList.remove('is-busy');
        }
    }));
}

// ---------------------------------------------------------------- Dashboard

function initDashboard() {
    const path = $('scan-path');
    const launch = $('btn-launch');
    const boxes = () => Array.from(document.querySelectorAll('input[name="target"]:not(:disabled)'));
    let scannedPath = '';

    function refresh() {
        const n = boxes().filter((b) => b.checked).length;
        $('selected-count').textContent = boxes().length ? `已选 ${n} 个目标` : '';
        launch.disabled = n === 0;
    }

    function row(c) {
        const ready = c.status === 'FOUND';
        const spec = c.spec || {};
        const box = el('input', { type: 'checkbox', name: 'target', value: c.target_id, checked: ready, disabled: !ready });
        box.addEventListener('change', refresh);
        const state = ready ? ['ok', '可测试'] : (c.status === 'UNSUPPORTED' ? ['info', '当前系统不支持'] : ['warn', '需要配置']);
        return el('li', null, el('label', { class: ready ? null : 'off' },
            box,
            el('span', { class: 'name' }, c.target_id, el('small', null, LABELS.adapter[c.kind] || c.kind)),
            el('span', { class: 'desc' }, c.status === 'UNSUPPORTED' && spec.platforms ? `${spec.notes}。只能在 ${spec.platforms.map((p) => ({ linux: 'Linux', win32: 'Windows', windows: 'Windows', darwin: 'macOS' }[p] || p)).join('、')} 上运行` : (ready && spec.notes) || c.reason || ''),
            el('span', { class: `status tone-${state[0]}` }, state[1])));
    }

    async function scan() {
        if (!path.value.trim()) { path.focus(); return; }
        const restore = busy($('btn-scan'), '正在扫描');
        try {
            const found = await (await request(`/api/targets?path=${encodeURIComponent(path.value.trim())}`)).json();
            scannedPath = path.value.trim();
            $('candidates').replaceChildren(...(found.length
                ? found.map(row)
                : [el('li', { class: 'empty' }, '这个目录里没有识别到可测试的目标。')]));
            $('scan-results').hidden = false;
        } catch (e) {
            toast('扫描失败', e.message);
        } finally {
            restore();
            refresh();
        }
    }

    const presets = { todo: (id) => id === 'todo_api', teaching: (id) => TEACHING.includes(id), all: () => true, none: () => false };
    document.querySelectorAll('[data-preset]').forEach((btn) => btn.addEventListener('click', () => {
        boxes().forEach((b) => { b.checked = presets[btn.dataset.preset](b.value); });
        refresh();
    }));

    $('scan-form').addEventListener('submit', (ev) => { ev.preventDefault(); scan(); });
    $('launch-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const restore = busy(launch, '正在启动');
        try {
            const resp = await postJson('/api/campaigns', {
                target_path: scannedPath,
                target_ids: boxes().filter((b) => b.checked).map((b) => b.value),
                budget_sec: Number($('budget-sec').value),
                max_cases: Number($('max-cases').value),
                seed: Number($('seed-val').value),
            });
            location.href = `/campaigns/${encodeURIComponent((await resp.json()).campaign_id)}`;
        } catch (e) {
            toast('没有启动成功', e.message);
            restore();
        }
    });
    scan();
}

// ---------------------------------------------------------------- Timeline chart

// Cumulative cases over time, with one numbered evidence marker per finding. Time runs
// along a black-and-white photographic scale; yellow spans are measured forensic phases.
class Timeline {
    constructor(host) {
        this.host = host;
        this.samples = [];
        this.spans = [];
        this.findings = [];
        this.meta = {};
        this.queued = false;
        this.tip = el('div', { class: 'tip', hidden: true });
        // Markers and the live head stay in the DOM between redraws, so clicks land and
        // animations run once. Only the base layer is rebuilt.
        this.root = svg('svg', { role: 'img' });
        this.base = svg('g');
        this.marks = svg('g');
        this.head = svg('g', { visibility: 'hidden' });
        this.head.append(svg('circle', { class: 'head-ring', r: 8 }), svg('circle', { class: 'head', r: 5 }));
        this.cross = svg('line', { class: 'cross', visibility: 'hidden' });
        this.root.append(this.base, this.cross, this.head, this.marks);
        host.replaceChildren(this.root, this.tip);
        new ResizeObserver(() => this.draw()).observe(host);
        host.addEventListener('pointermove', (ev) => this.hover(ev));
        host.addEventListener('pointerleave', () => this.unhover());
    }

    addFinding(f, live) {
        const a = svg('a', { href: `/findings/${encodeURIComponent(f.id)}`, 'aria-label': `证物 ${f.no}：${f.title}` });
        const g = svg('g', live ? { class: 'is-new' } : {});
        g.append(svg('path', { class: 'flag', d: 'M-10,-27h20l5,27h-30z' }), svg('text', { class: 'flag-no', x: 0, y: -7 }, f.no));
        f.stem = svg('line', { class: 'stem' });
        f.flag = svg('g');
        f.flag.append(g);
        a.append(f.stem, f.flag, svg('title', null, `${f.title}，第 ${f.t.toFixed(1)} 秒`));
        this.marks.append(a);
        this.findings.push(f);
    }

    update(meta) {
        Object.assign(this.meta, meta);
        if (this.queued) return;
        this.queued = true;
        requestAnimationFrame(() => { this.queued = false; this.draw(); });
    }

    casesAt(t) {
        let n = 0;
        for (const s of this.samples) { if (s[0] > t) break; n = s[1]; }
        return n;
    }

    draw() {
        const w = this.host.clientWidth;
        const h = this.host.clientHeight;
        if (!w) return;
        const { budget = 0, elapsed = 0, live } = this.meta;
        const pad = { l: 36, r: 12, t: 48, b: 42 };
        const xMax = Math.max(budget, elapsed, 1) * 1.02;
        const last = this.samples.length ? this.samples[this.samples.length - 1] : null;
        const top = Math.max(last ? last[1] : 0, 4);
        const step = niceStep(top / 4);
        const yMax = Math.ceil((top * 1.02) / step) * step;
        const floor = h - pad.b;
        const x = (t) => pad.l + (t / xMax) * (w - pad.l - pad.r);
        const y = (n) => floor - (n / yMax) * (floor - pad.t);
        this.scale = { x, xMax, pad, w, floor };
        this.root.setAttribute('aria-label', `累计用例 ${last ? last[1] : 0} 个，用时 ${elapsed.toFixed(0)} 秒，发现 ${this.findings.length} 个崩溃`);
        const out = [];
        const add = (tag, attrs, text) => out.push(svg(tag, attrs, text));

        for (const [from, to] of this.spans) {
            const width = Math.max(x(to) - x(from), 1);
            add('rect', { class: 'span', x: x(from), y: pad.t, width, height: floor - pad.t });
            add('rect', { class: 'span-bar', x: x(from), y: floor - 5, width, height: 5 });
        }
        for (let n = 0; n <= yMax; n += step) {
            if (n) add('line', { class: 'grid', x1: pad.l, x2: w - pad.r, y1: y(n), y2: y(n) });
            add('text', { x: pad.l - 10, y: y(n) + 4, 'text-anchor': 'end' }, n);
        }

        const tStep = niceStep(xMax / Math.max(3, Math.floor(w / 130)));
        const cell = tStep / 5;
        for (let i = 0; i * cell < xMax; i += 1) {
            const from = i * cell;
            const to = Math.min(from + cell, xMax);
            const cls = i % 2 ? 'seg-b' : 'seg-a';
            const seen = Math.min(Math.max(elapsed, from), to);
            if (seen > from) add('rect', { class: cls, x: x(from), y: floor, width: x(seen) - x(from), height: 12 });
            if (seen < to) add('rect', { class: `${cls} ahead`, x: x(seen), y: floor, width: x(to) - x(seen), height: 12 });
        }
        for (let t = 0; t <= xMax; t += tStep) {
            add('text', { x: x(t), y: floor + 32, 'text-anchor': t ? 'middle' : 'start' }, t ? `${+t.toFixed(1)}` : '0 秒');
        }
        if (budget) {
            add('line', { class: 'budget', x1: x(budget), x2: x(budget), y1: 2, y2: floor });
            add('text', { x: x(budget) - 8, y: 13, 'text-anchor': 'end' }, `预算 ${budget} 秒`);
        }

        if (last) {
            let d = `M${x(0)},${y(0)}`;
            let prev = 0;
            for (const [t, n] of this.samples) { d += `L${x(t)},${y(prev)}L${x(t)},${y(n)}`; prev = n; }
            const end = Math.max(elapsed, last[0]);
            d += `L${x(end)},${y(prev)}`;
            add('path', { class: 'area', d: `${d}L${x(end)},${floor}L${x(0)},${floor}Z` });
            add('path', { class: 'curve', d });
        }
        this.base.replaceChildren(...out);
        this.head.setAttribute('visibility', live && last ? 'visible' : 'hidden');
        if (last) this.head.setAttribute('transform', `translate(${x(Math.max(elapsed, last[0]))} ${y(last[1])})`);

        let lastX = -Infinity;
        let level = 0;
        for (const f of this.findings) {
            const fx = x(Math.min(Math.max(f.t, 0), xMax));
            level = fx - lastX < 32 ? level + 1 : 0;
            lastX = fx;
            // The crashing case starts as the previous one is counted; allow for rounding.
            const base = y(this.casesAt(f.t + 0.05));
            const fy = Math.max(base - 12 - level * 31, 46);
            for (const [k, v] of Object.entries({ x1: fx, x2: fx, y1: fy, y2: base })) f.stem.setAttribute(k, v);
            f.flag.setAttribute('transform', `translate(${fx} ${fy})`);
        }
        this.cross.setAttribute('y1', pad.t);
        this.cross.setAttribute('y2', floor);
    }

    hover(ev) {
        if (!this.scale || !this.samples.length) return;
        const { pad, w, xMax, x, floor } = this.scale;
        const px = ev.clientX - this.host.getBoundingClientRect().left;
        const t = ((px - pad.l) / (w - pad.l - pad.r)) * xMax;
        if (t < 0 || t > (this.meta.elapsed || 0)) { this.unhover(); return; }
        this.cross.setAttribute('x1', x(t));
        this.cross.setAttribute('x2', x(t));
        this.cross.setAttribute('visibility', 'visible');
        const busyNow = this.spans.some(([from, to]) => t >= from && t <= to);
        this.tip.textContent = `第 ${t.toFixed(1)} 秒，累计 ${this.casesAt(t)} 个用例${busyNow ? '，正在重放和缩减' : ''}`;
        this.tip.hidden = false;
        const left = px + 12 + this.tip.offsetWidth > w ? px - 12 - this.tip.offsetWidth : px + 12;
        this.tip.style.left = `${left}px`;
        this.tip.style.top = `${floor - 48}px`;
    }

    unhover() {
        this.tip.hidden = true;
        this.cross.setAttribute('visibility', 'hidden');
    }
}

function niceStep(raw) {
    if (raw <= 1) return 1;
    const pow = 10 ** Math.floor(Math.log10(raw));
    return [1, 2, 5, 10].find((m) => m * pow >= raw) * pow;
}

// ---------------------------------------------------------------- Log

// Lines are flushed once per frame and capped; scrolling up pauses following.
class LiveLog {
    constructor(box, latest) {
        this.box = box;
        this.latest = latest;
        this.pending = [];
        this.follow = true;
        box.addEventListener('scroll', () => {
            this.follow = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
            latest.hidden = this.follow;
        }, { passive: true });
        latest.addEventListener('click', () => { box.scrollTop = box.scrollHeight; });
    }

    // `at` is a Unix time for past events; live lines use the current time.
    push(text, cls, at) {
        const time = (at ? new Date(at * 1000) : new Date()).toLocaleTimeString('zh-CN', { hour12: false });
        this.pending.push(el('div', { class: cls }, el('time', null, time), el('span', null, text)));
        if (this.pending.length === 1) requestAnimationFrame(() => this.flush());
    }

    flush() {
        this.box.append(...this.pending.splice(0));
        while (this.box.children.length > 500) this.box.firstChild.remove();
        if (this.follow) this.box.scrollTop = this.box.scrollHeight;
    }
}

// ---------------------------------------------------------------- Campaign

function initCampaign() {
    const page = readJson('page-data');
    const id = page.campaign_id;
    const state = {};
    const seen = new Set();
    const chart = new Timeline($('timeline'));
    const log = new LiveLog($('log'), $('btn-latest'));
    const stop = $('btn-stop');
    let retry = 0;
    let lastLogged = 0;

    const isDone = () => DONE.includes(state.status);
    const elapsed = () => {
        if (!state.start_time) return 0;
        return Math.max(0, (state.end_time || Date.now() / 1000) - state.start_time);
    };

    function render() {
        $('stat-cases').textContent = state.total_cases || 0;
        $('stat-speed').textContent = (state.exec_per_sec || 0).toFixed(1);
        $('stat-timeouts').textContent = state.timeouts || 0;
        $('stat-findings').textContent = Math.max(state.unique_findings || 0, seen.size);
        const unit = () => el('small', null, '秒');
        const budget = state.budget_sec ? ` / ${state.budget_sec}` : '';
        if (state.start_time) $('stat-elapsed').replaceChildren(elapsed().toFixed(1) + budget, unit());
        const spent = chart.spans.reduce((sum, [from, to]) => sum + to - from, 0);
        if (spent) $('stat-forensics').replaceChildren(spent.toFixed(1), unit());
        chart.update({ budget: state.budget_sec, elapsed: elapsed(), live: !isDone() });
    }

    function applyStatus() {
        const s = LABELS.status[state.status] || { text: state.status, tone: 'info' };
        $('campaign-status').textContent = s.text;
        $('campaign-status').className = `status tone-${s.tone}`;
        stop.disabled = isDone() || state.status === 'STOPPING';
        $('no-findings').textContent = isDone() ? '这次测试没有发现崩溃。可以换一个随机种子，或增加时间预算。' : '还没有发现崩溃。';
    }

    function addFinding(f, live) {
        if (seen.has(f.finding_id)) return;
        seen.add(f.finding_id);
        $('no-findings').hidden = true;
        const title = f.subtype || kindText(f.kind);
        const sev = (f.severity_hint || 'medium').toLowerCase();
        const item = el('li', { class: live ? 'is-new' : null }, el('a', { href: `/findings/${encodeURIComponent(f.finding_id)}` },
            el('span', { class: 'tent' }, markerNo(f.finding_id)),
            el('span', null,
                el('strong', null, title),
                el('span', { class: 'meta' },
                    el('span', null, kindText(f.kind)),
                    el('code', null, f.target_id),
                    f.repro_attempts ? el('span', null, `重放 ${f.repro_success}/${f.repro_attempts}`) : null)),
            el('span', { class: `sev sev-${sev}` }, LABELS.severity[sev] || sev)));
        $('findings').prepend(item);
        chart.addFinding({ id: f.finding_id, no: markerNo(f.finding_id), title, t: f.first_seen - (state.start_time || f.first_seen) }, live);
    }

    function sync(d) {
        if (d.samples) chart.samples = d.samples;
        if (d.forensics) chart.spans = d.forensics;
        const { samples, forensics, ...rest } = d;
        Object.assign(state, rest);
    }

    function handle(msg) {
        const d = msg.data || {};
        if (msg.type === 'SNAPSHOT') {
            sync(d);
            applyStatus();
        } else if (msg.type === 'EXEC_TICK') {
            Object.assign(state, d);
            chart.samples.push([d.elapsed, d.total_cases]);
            if (state.status === 'PENDING') { state.status = 'RUNNING'; applyStatus(); }
            if (performance.now() - lastLogged > 1000) {
                lastLogged = performance.now();
                log.push(`已执行 ${d.total_cases} 个用例，当前目标 ${d.last_target_id}`);
            }
        } else if (msg.type === 'FINDING_DISCOVERED') {
            chart.spans.push(d.forensics);
            addFinding(d, true);
            log.push(`发现 ${markerNo(d.finding_id)}：${d.target_id} 触发 ${d.subtype || kindText(d.kind)}，重放 ${d.repro_success}/${d.repro_attempts}`, 'l-find');
        } else if (msg.type === 'CAMPAIGN_STATUS') {
            const was = state.status;
            sync(d);
            applyStatus();
            if (was !== state.status) {
                const text = LABELS.status[state.status]?.text || state.status;
                log.push(`任务${text}${d.error ? `：${d.error}` : ''}`, state.status === 'COMPLETED' ? 'l-ok' : 'l-warn');
                if (state.status === 'FAILED') toast('任务异常终止', d.error);
            }
        }
        render();
        if (isDone()) socket.close();
    }

    let socket;
    const link = (text, tone) => { $('ws-status').textContent = text; $('ws-status').className = `status tone-${tone}`; };
    function connect() {
        link(retry ? '正在重连' : '正在连接', 'live');
        socket = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/campaigns/${encodeURIComponent(id)}`);
        socket.onopen = () => {
            if (retry) log.push('实时连接已恢复', 'l-ok');
            retry = 0;
            link('实时', 'live');
        };
        socket.onmessage = (ev) => handle(JSON.parse(ev.data));
        socket.onclose = () => {
            if (isDone()) { link('已结束', 'info'); return; }
            const wait = Math.min(10000, 500 * 2 ** retry++);
            link('连接断开', 'warn');
            log.push(`实时连接断开，${wait / 1000} 秒后重试`, 'l-warn');
            setTimeout(connect, wait);
        };
    }

    // Name the marker being opened, so it can grow into the finding page's number.
    window.addEventListener('pageswap', (ev) => {
        const target = ev.activation?.entry?.url || '';
        const row = Array.from(document.querySelectorAll('.evidence a')).find((a) => a.href === target);
        if (row) row.querySelector('.tent').style.viewTransitionName = 'evidence';
    });

    stop.addEventListener('click', async () => {
        stop.disabled = true;
        try {
            await postJson(`/api/campaigns/${encodeURIComponent(id)}/stop`);
            log.push('已请求停止，当前用例执行完就结束', 'l-warn');
        } catch (e) {
            stop.disabled = false;
            toast('停止失败', e.message);
        }
    });

    sync(page.snapshot || {});
    page.findings.forEach((f) => addFinding(f, false));
    applyStatus();
    render();
    if (isDone()) {
        link('已结束', 'info');
        page.findings.forEach((f) => log.push(`发现 ${markerNo(f.finding_id)}：${f.target_id} 触发 ${f.subtype || kindText(f.kind)}`, 'l-find', f.first_seen));
        log.push(`任务${LABELS.status[state.status].text}，共执行 ${state.total_cases} 个用例`, state.status === 'COMPLETED' ? 'l-ok' : 'l-warn', state.end_time);
        if (!chart.samples.length) $('timeline-note').textContent = '这个任务没有保存执行曲线，只显示发现崩溃的时间。';
        return;
    }
    log.push(`任务已创建：预算 ${state.budget_sec} 秒，最多 ${state.max_cases} 个用例，种子 ${state.seed}`);
    connect();
    const timer = setInterval(() => { if (isDone()) clearInterval(timer); else render(); }, 250);
}

// ---------------------------------------------------------------- Finding

function initFinding() {
    const btn = $('btn-replay');
    const dots = $('replay-dots');
    const out = $('replay-result');
    btn.addEventListener('click', async () => {
        const restore = busy(btn, '正在重放');
        const started = performance.now();
        dots.className = 'dots running';
        dots.replaceChildren(el('i'), el('i'), el('i'));
        out.textContent = '正在重放，请稍等。';
        try {
            const r = await (await postJson(`/api/findings/${encodeURIComponent(btn.dataset.finding)}/replay`, { attempts: 3 })).json();
            const took = seconds((performance.now() - started) / 1000);
            dots.className = 'dots';
            dots.replaceChildren(...Array.from({ length: r.attempts }, (_, i) => el('i', { class: i < r.success ? 'ok' : 'miss' })));
            const verdict = r.is_stable ? '稳定复现' : (r.success ? '结果不稳定' : '这次没有复现');
            out.replaceChildren(
                el('strong', { class: r.is_stable ? 'good' : (r.success ? 'warn' : 'bad') }, `${verdict} ${r.success}/${r.attempts}`),
                `三次重放共用时 ${took}`);
        } catch (e) {
            dots.className = 'dots';
            out.textContent = `重放没有完成：${e.message}`;
        } finally {
            restore('再重放 3 次');
        }
    });

    const frames = $('btn-frames');
    if (frames) {
        frames.addEventListener('click', () => {
            const open = $('frames').classList.toggle('all');
            frames.setAttribute('aria-expanded', String(open));
            frames.textContent = `${open ? '隐藏' : '显示'} ${frames.dataset.count} 个框架帧`;
        });
    }

    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
    const select = (tab) => tabs.forEach((t) => {
        const on = t === tab;
        t.setAttribute('aria-selected', String(on));
        t.tabIndex = on ? 0 : -1;
        $(t.getAttribute('aria-controls')).hidden = !on;
    });
    tabs.forEach((tab, i) => {
        tab.addEventListener('click', () => select(tab));
        tab.addEventListener('keydown', (ev) => {
            if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
            const next = tabs[(i + 1) % tabs.length];
            select(next);
            next.focus();
        });
    });

    document.querySelectorAll('[data-copy]').forEach((b) => b.addEventListener('click', async () => {
        const label = b.textContent;
        try {
            const pre = b.closest('figure').querySelector('pre').cloneNode(true);
            pre.querySelectorAll('del').forEach((d) => d.remove());
            await navigator.clipboard.writeText(pre.textContent);
            b.textContent = '已复制';
        } catch (_) {
            b.textContent = '浏览器不允许复制';
        }
        setTimeout(() => { b.textContent = label; }, 1500);
    }));
}

initTheme();
initDownloads();
({ dashboard: initDashboard, campaign: initCampaign, finding: initFinding }[document.body.dataset.page] || (() => {}))();
