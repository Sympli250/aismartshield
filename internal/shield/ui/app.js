(() => {
  'use strict';

  // ---------- helpers ----------
  const SVG = 'http://www.w3.org/2000/svg';
  function build(ns, tag, attrs, kids) {
    const el = ns ? document.createElementNS(ns, tag) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k === 'vars') for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const h = (tag, attrs, ...kids) => build(null, tag, attrs, kids);
  const s = (tag, attrs, ...kids) => build(SVG, tag, attrs, kids);
  const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  const ICONS = {
    dash: 'M3 3h8v10H3zM13 3h8v6h-8zM13 11h8v10h-8zM3 15h8v6H3z',
    list: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
    policy: 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5zM9 12l2 2 4-4',
    test: 'M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3M7.5 15h9',
    sun: 'M12 4V2M12 22v-2M4 12H2M22 12h-2M5.6 5.6 4.2 4.2M19.8 19.8l-1.4-1.4M5.6 18.4l-1.4 1.4M19.8 4.2l-1.4 1.4M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z',
    moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
    info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01',
    ok: 'M22 11.1V12a10 10 0 1 1-5.9-9.1M22 4 12 14l-3-3',
    warn: 'M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01',
    stop: 'M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9zM15 9l-6 6M9 9l6 6',
    eye: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  };
  const icon = (name, attrs) => s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', ...attrs }, s('path', { d: ICONS[name] }));
  const shield = cls => s('svg', { viewBox: '0 0 32 32', class: cls, 'aria-hidden': 'true' },
    s('path', { d: 'M16 2 5 6.5V15c0 7 4.7 12.8 11 15 6.3-2.2 11-8 11-15V6.5z', fill: '#338ced' }),
    s('path', { d: 'M16 2v28c6.3-2.2 11-8 11-15V6.5z', fill: '#1b64be' }),
    s('path', { d: 'm11 16 3.5 3.5L21.5 12', fill: 'none', stroke: '#fff', 'stroke-width': 2.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));

  const nf = new Intl.NumberFormat('fr-FR');
  const nf1 = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 1 });
  const nf2 = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 2 });
  const int = v => nf.format(Math.round(v || 0));
  const dec = v => (v >= 100 ? nf.format(Math.round(v)) : v >= 10 ? nf1.format(v) : nf2.format(v || 0));
  const one = v => nf1.format(v || 0);
  const big = v => (v >= 1e6 ? nf1.format(v / 1e6) + ' M' : v >= 1e4 ? nf1.format(v / 1e3) + ' k' : int(v));
  const two = n => String(n).padStart(2, '0');
  const clock = (t, sec) => { const d = new Date(t); return two(d.getHours()) + ':' + two(d.getMinutes()) + (sec ? ':' + two(d.getSeconds()) : ''); };
  const since = secs => {
    const d = Math.floor(secs / 86400), hh = Math.floor(secs % 86400 / 3600), m = Math.floor(secs % 3600 / 60);
    return d ? `${d} j ${hh} h` : hh ? `${hh} h ${two(m)}` : m ? `${m} min` : `${Math.floor(secs)} s`;
  };
  const plural = (n, word) => `${int(n)} ${word}${n > 1 ? 's' : ''}`;

  const ACTIONS = {
    log: { label: 'Journaliser', c: '--s1' }, route: { label: 'Router', c: '--s2' },
    pseudonymize: { label: 'Pseudonymiser', c: '--s3' }, mask: { label: 'Masquer', c: '--s4' }, block: { label: 'Bloquer', c: '--s5' },
  };
  const TYPES = {
    NIR: 'Sécurité sociale', CARTE_BANCAIRE: 'Carte bancaire', IBAN: 'IBAN', SIREN: 'SIREN', SIRET: 'SIRET', TVA: 'TVA',
    EMAIL: 'E-mail', TELEPHONE: 'Téléphone', SECRET: 'Secret', DICTIONNAIRE: 'Terme protégé',
  };
  const KINDS = {
    request: { label: 'Appel', c: '--ink-3' }, detection: { label: 'Détection', c: '--accent' },
    unanalyzed: { label: 'Non analysé', c: '--warning', icon: 'warn' }, error: { label: 'Erreur', c: '--critical', icon: 'stop' },
    cancelled: { label: 'Annulé', c: '--ink-3' },
  };
  const typeName = t => TYPES[t] || t;
  const dot = c => h('i', { style: { background: `var(${c})` } });
  const actionChip = a => {
    const m = ACTIONS[a] || { label: a, c: '--ink-3' };
    return h('span', { class: 'chip' }, dot(m.c), m.label);
  };
  const kindChip = k => {
    const m = KINDS[k] || { label: k, c: '--ink-3' };
    return h('span', { class: 'chip' }, m.icon ? icon(m.icon, { style: `color:var(${m.c})` }) : dot(m.c), m.label);
  };
  const statusText = (good, text) => h('span', { style: { display: 'inline-flex', gap: '6px', alignItems: 'center' } },
    icon(good ? 'ok' : 'warn', { width: 14, height: 14, style: `color:var(${good ? '--good' : '--critical'})` }), text);

  // ---------- state & API ----------
  const root = document.getElementById('app');
  const state = { key: sessionStorage.getItem('aiss-key') || '', view: 'dash', range: '5m', data: null, policy: null,
    online: true, hovering: 0, stale: false, paused: false, filters: { event: '', type: '', action: '', q: '' } };
  let observers = [];

  async function api(path, body) {
    const res = await fetch(path, {
      method: body ? 'POST' : 'GET', cache: 'no-store',
      headers: { Authorization: 'Bearer ' + state.key, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) { logout(); throw new Error('clé refusée'); }
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'erreur ' + res.status);
    return res.json();
  }
  function logout() {
    sessionStorage.removeItem('aiss-key');
    state.key = ''; state.data = null; state.policy = null;
    document.querySelectorAll('.scrim, .drawer').forEach(e => e.remove());
    render();
  }
  function setTheme(t) {
    document.documentElement.dataset.theme = t;
    localStorage.setItem('aiss-theme', t);
  }
  setTheme(localStorage.getItem('aiss-theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));

  // ---------- charts ----------
  function niceMax(v) {
    if (!(v > 0)) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v))), n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 4 ? 4 : n <= 8 ? 8 : 10) * p;
  }
  function hoverable(el) {
    el.addEventListener('mouseenter', () => { state.hovering++; });
    el.addEventListener('mouseleave', () => {
      state.hovering = Math.max(0, state.hovering - 1);
      if (!state.hovering && state.stale) renderView();
    });
  }

  // lineChart draws one or more series that share one unit, on a single axis.
  function lineChart({ pts, series, fmt = dec, unit = '', height = 220, max, floor = 0 }) {
    const box = h('div', { class: 'chart', style: { height: height + 'px' } });
    hoverable(box);
    const draw = () => {
      const W = box.clientWidth;
      if (!W) return;
      box.replaceChildren();
      if (pts.length < 2) {
        box.append(h('div', { class: 'empty', style: { height: height + 'px' } }, 'Les premières mesures arrivent dans quelques secondes.'));
        return;
      }
      const m = { l: 44, r: 12, t: 10, b: 24 }, iw = W - m.l - m.r, ih = height - m.t - m.b;
      const vals = series.map(se => pts.map(p => Math.max(0, se.get(p) || 0)));
      const top = max || Math.max(floor, niceMax(Math.max(...vals.map(v => Math.max(...v)))));
      const x = i => m.l + iw * i / (pts.length - 1), y = v => m.t + ih * (1 - Math.min(v, top) / top);
      const svg = s('svg', { width: W, height, role: 'img', 'aria-label': series.map(se => se.name).join(', ') });
      for (let k = 0; k <= 4; k++) {
        const v = top * k / 4, yy = y(v);
        svg.append(s('line', { x1: m.l, x2: W - m.r, y1: yy, y2: yy, stroke: css(k ? '--grid' : '--axis'), 'stroke-width': 1 }),
          s('text', { x: m.l - 8, y: yy + 4, 'text-anchor': 'end' }, fmt(v)));
      }
      const secs = pts[pts.length - 1].t - pts[0].t <= 600;
      const nt = Math.max(2, Math.min(6, Math.floor(iw / 90)));
      for (let k = 0; k <= nt; k++) {
        const i = Math.round((pts.length - 1) * k / nt);
        svg.append(s('text', { x: x(i), y: height - 6, 'text-anchor': k === 0 ? 'start' : k === nt ? 'end' : 'middle' }, clock(pts[i].t * 1000, secs)));
      }
      series.forEach((se, si) => {
        const d = vals[si].map((v, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(v).toFixed(1)).join('');
        const color = css(se.color);
        if (si === 0) svg.append(s('path', { d: d + `L${x(pts.length - 1)} ${y(0)}L${x(0)} ${y(0)}Z`, fill: color, opacity: 0.1 }));
        svg.append(s('path', { d, fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
      });
      const cross = s('line', { y1: m.t, y2: m.t + ih, stroke: css('--axis'), 'stroke-width': 1, visibility: 'hidden' });
      const dots = series.map(se => s('circle', { r: 4.5, fill: css(se.color), stroke: css('--surface'), 'stroke-width': 2, visibility: 'hidden' }));
      const tip = h('div', { class: 'tip', style: { display: 'none' } });
      const hit = s('rect', { x: m.l, y: m.t, width: iw, height: ih, fill: 'transparent' });
      hit.addEventListener('mousemove', ev => {
        const r = svg.getBoundingClientRect();
        const i = Math.max(0, Math.min(pts.length - 1, Math.round((ev.clientX - r.left - m.l) / iw * (pts.length - 1))));
        cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i)); cross.setAttribute('visibility', 'visible');
        dots.forEach((d, si) => { d.setAttribute('cx', x(i)); d.setAttribute('cy', y(vals[si][i])); d.setAttribute('visibility', 'visible'); });
        tip.replaceChildren(h('div', { class: 't' }, clock(pts[i].t * 1000, true)),
          series.map((se, si) => h('div', { class: 'r' }, dot(se.color), se.name, h('b', {}, fmt(vals[si][i]) + unit))));
        tip.style.display = 'block';
        const tw = tip.offsetWidth, left = x(i) + 14 + tw > W ? x(i) - 14 - tw : x(i) + 14;
        tip.style.left = Math.max(0, left) + 'px'; tip.style.top = m.t + 'px';
      });
      hit.addEventListener('mouseleave', () => {
        cross.setAttribute('visibility', 'hidden'); dots.forEach(d => d.setAttribute('visibility', 'hidden')); tip.style.display = 'none';
      });
      svg.append(cross, ...dots, hit);
      box.append(svg, tip);
    };
    const ro = new ResizeObserver(draw);
    ro.observe(box); observers.push(ro);
    return box;
  }

  function spark(values, color = '--s1') {
    const svg = s('svg', { class: 'spark', viewBox: '0 0 100 34', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
    if (values.length < 2) return svg;
    const top = Math.max(...values, 1e-9);
    const d = values.map((v, i) => (i ? 'L' : 'M') + (100 * i / (values.length - 1)).toFixed(2) + ' ' + (31 - 28 * v / top).toFixed(2)).join('');
    svg.append(s('path', { d: d + 'L100 34L0 34Z', fill: `var(${color})`, opacity: 0.1 }),
      s('path', { d, fill: 'none', stroke: `var(${color})`, 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke', 'stroke-linejoin': 'round' }));
    return svg;
  }
  const legend = items => items.map(it => h('span', { class: 'legend' }, dot(it.color), it.name));
  const card = (title, hint, right, body, cls = '') => h('section', { class: 'card ' + cls },
    h('div', { class: 'card-h' }, h('h3', {}, title), hint && h('span', { class: 'hint' }, hint), right && h('div', { class: 'right' }, right)),
    h('div', { class: 'card-b' }, body));
  const meter = (pct, warn = 70, crit = 90) => h('div', { class: 'meter' + (pct >= crit ? ' crit' : pct >= warn ? ' warn' : ''), role: 'meter',
    'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(pct) }, h('i', { style: { width: Math.max(0, Math.min(100, pct)) + '%' } }));

  // ---------- dashboard ----------
  function dashboard() {
    const d = state.data;
    if (!d) return [h('div', { class: 'empty' }, 'Chargement…')];
    const pts = d.points, meta = d.meta, last = pts[pts.length - 1] || {};
    const sum = k => pts.reduce((a, p) => a + (p[k] || 0), 0);
    const req = sum('req'), flagged = sum('flagged'), det = sum('det'), err = sum('err'), unan = sum('unan'), timed = sum('timed');
    const addAvg = timed ? pts.reduce((a, p) => a + p.add_avg * p.timed, 0) / timed : 0;
    const p95 = Math.max(0, ...pts.map(p => p.add_p95)), addMax = Math.max(0, ...pts.map(p => p.add_max));
    const stepLabel = meta.step >= 60 ? 'par minute' : `par intervalle de ${meta.step} s`;
    const audit = meta.mode === 'audit';

    const kpi = (label, value, unit, note, values, cls = '') => h('section', { class: 'card kpi ' + cls },
      h('div', { class: 'label' }, label), h('div', { class: 'value' }, value, unit && h('small', {}, unit)),
      h('div', { class: 'note' }, note), spark(values));
    const kpis = h('div', { class: 'grid g-kpi' },
      kpi('Latence ajoutée par le proxy', timed ? dec(addAvg) : '—', timed ? 'ms en moyenne' : '',
        timed ? `95e centile jusqu'à ${dec(p95)} ms · maximum ${dec(addMax)} ms` : 'Aucun appel analysé sur la période', pts.map(p => p.add_avg), 'hero'),
      kpi('Appels', big(req), '', `${int(meta.active)} en cours`, pts.map(p => p.req)),
      kpi('Appels avec données sensibles', big(flagged), '', req ? `${one(100 * flagged / req)} % des appels` : ' ', pts.map(p => p.flagged)),
      kpi('Valeurs détectées', big(det), '', audit ? 'journalisées, non modifiées' : 'traitées selon la politique', pts.map(p => p.det)),
      kpi('Erreurs et non analysés', big(err + unan), '', `${plural(err, 'erreur')} · ${int(unan)} non analysé${unan > 1 ? 's' : ''}`, pts.map(p => p.err + p.unan)));

    const traffic = [{ name: 'Appels', color: '--s1', get: p => p.req }, { name: 'Avec données sensibles', color: '--s2', get: p => p.flagged }];
    const latency = [{ name: 'Moyenne', color: '--s1', get: p => p.add_avg }, { name: '95e centile', color: '--s2', get: p => p.add_p95 }];

    const byType = {}, byAction = {};
    for (const p of pts) for (const [k, n] of Object.entries(p.types || {})) {
      const [t, a] = k.split('/');
      byType[t] = (byType[t] || 0) + n; byAction[a] = (byAction[a] || 0) + n;
    }
    const typeRows = Object.entries(byType).sort((a, b) => b[1] - a[1]);
    const typeMax = Math.max(1, ...typeRows.map(r => r[1]));
    const bars = typeRows.length ? h('div', { class: 'bars' }, typeRows.map(([t, n]) => h('div', { class: 'bar-row', title: `${typeName(t)} : ${int(n)}` },
      h('div', { class: 'name' }, typeName(t)),
      h('div', { class: 'track' }, h('div', { class: 'fill', style: { width: `calc(${100 * n / typeMax}% - 64px)` } }), h('span', { class: 'v' }, int(n))))))
      : h('div', { class: 'empty' }, 'Aucune donnée sensible détectée sur la période.');
    const actTotal = Object.values(byAction).reduce((a, b) => a + b, 0);
    const actKeys = Object.keys(ACTIONS).filter(a => byAction[a]);
    const light = document.documentElement.dataset.theme === 'light';
    const actions = actTotal ? [
      h('div', { class: 'segbar', role: 'img', 'aria-label': actKeys.map(a => `${ACTIONS[a].label} ${byAction[a]}`).join(', ') },
        actKeys.map(a => {
          const share = byAction[a] / actTotal;
          return h('div', { class: a === 'mask' && light ? 'dark' : '', title: `${ACTIONS[a].label} : ${int(byAction[a])} (${one(100 * share)} %)`,
            style: { flex: `${byAction[a]} 1 0`, background: `var(${ACTIONS[a].c})` } }, share > 0.09 ? Math.round(100 * share) + ' %' : '');
        })),
      h('div', { class: 'legend-list' }, actKeys.map(a => h('span', {}, dot(ACTIONS[a].c), ACTIONS[a].label, h('b', {}, int(byAction[a]))))),
    ] : h('div', { class: 'empty' }, 'Rien à signaler sur la période.');

    const cpu = last.cpu || 0, hostKnown = last.host_cpu >= 0;
    const sys = (title, value, unit, note, pct, chart) => h('section', { class: 'card sys' },
      h('div', { class: 'card-h' }, h('h3', {}, title), note && h('span', { class: 'hint' }, note)),
      h('div', { class: 'card-b' }, h('div', { class: 'value' }, value, unit && h('small', {}, unit)), pct != null && meter(pct), chart));
    const mini = (series, unit, max, floor) => lineChart({ pts, series, fmt: dec, unit, height: 120, max, floor });
    const bufPct = meta.buffer_size ? 100 * meta.buffer_used / meta.buffer_size : 0;
    const system = h('div', { class: 'grid g-5' },
      sys('Processeur du proxy', one(cpu), '%', `sur ${meta.cores} cœur${meta.cores > 1 ? 's' : ''}`, cpu,
        mini([{ name: 'Processeur', color: '--s1', get: p => p.cpu }], ' %', 0, 1)),
      sys('Mémoire du proxy', one(last.mem), 'Mo', `dont ${one(last.heap)} Mo d'objets`, null,
        mini([{ name: 'En usage', color: '--s1', get: p => p.mem }, { name: 'Objets vivants', color: '--s2', get: p => p.heap }], ' Mo')),
      sys('Appels en cours', int(last.active), '', `${int(last.gor)} goroutines`, null,
        mini([{ name: 'Appels en cours', color: '--s1', get: p => p.active }], '', 0, 4)),
      hostKnown
        ? sys('Machine hôte', one(last.host_cpu), '% processeur', `mémoire ${one(last.host_mem)} % · charge ${nf2.format(last.host_load)}`, last.host_cpu,
          mini([{ name: 'Processeur', color: '--s1', get: p => p.host_cpu }, { name: 'Mémoire', color: '--s2', get: p => p.host_mem }], ' %', 100))
        : sys('Machine hôte', '—', '', '', null, h('div', { class: 'empty' }, 'Mesures de la machine disponibles sous Linux.')),
      h('section', { class: 'card sys' },
        h('div', { class: 'card-h' }, h('h3', {}, 'Journal'), h('span', { class: 'hint' }, (meta.stores || []).join(' + ') || 'aucun stockage')),
        h('div', { class: 'card-b' },
          h('div', { class: 'value' }, int(meta.buffer_used), h('small', {}, `/ ${big(meta.buffer_size)} en attente`)), meter(bufPct, 50, 85),
          h('dl', { class: 'kv', style: { marginTop: '14px', gridTemplateColumns: '1fr auto' } },
            h('dt', {}, 'Écriture'), h('dd', {}, `toutes les ${one(meta.flush_seconds)} s`),
            h('dt', {}, 'Événements perdus'), h('dd', {}, statusText(meta.dropped === 0, int(meta.dropped))),
            h('dt', {}, 'Écritures en échec'), h('dd', {}, statusText(meta.sink_errors === 0, int(meta.sink_errors)))))));

    const topTable = (rows, label) => rows.length ? h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, label), h('th', { class: 'r' }, 'Appels'), h('th', { class: 'r' }, 'Valeurs détectées'))),
      h('tbody', {}, rows.map(r => h('tr', {}, h('td', { title: r.name }, h('span', { class: 'minibar-box' }, h('span', { class: 'minibar', style: { width: Math.max(3, 70 * r.req / Math.max(1, rows[0].req)) + 'px' } })), r.name),
        h('td', { class: 'r' }, int(r.req)), h('td', { class: 'r' }, int(r.det))))))
      : h('div', { class: 'empty' }, 'Aucun appel pour le moment.');

    return [
      kpis,
      h('div', { class: 'grid g-2' },
        card('Trafic', 'appels ' + stepLabel, legend(traffic), lineChart({ pts, series: traffic, fmt: one, floor: 4 })),
        card('Latence ajoutée', 'millisecondes', legend(latency), lineChart({ pts, series: latency, unit: ' ms' }))),
      h('div', { class: 'grid g-2' },
        card('Détections par catégorie', 'valeurs sur la période', null, bars),
        card(audit ? 'Ce que la politique ferait' : 'Actions appliquées', 'valeurs par action', null, actions)),
      h('div', { class: 'section' }, 'Système'),
      system,
      h('div', { class: 'section' }, 'Depuis le démarrage'),
      h('div', { class: 'grid g-2' },
        card('Utilisateurs les plus actifs', null, null, topTable(d.users, 'Utilisateur')),
        card('Modèles les plus appelés', null, null, topTable(d.models, 'Modèle'))),
    ];
  }

  // ---------- journal ----------
  let journalBody = null, journalInfo = null, searchTimer = 0;
  function journal() {
    const f = state.filters;
    const select = (key, label, options) => h('select', { class: 'field', 'aria-label': label, onchange: e => { f[key] = e.target.value; loadEvents(); } },
      h('option', { value: '' }, label), options.map(([v, l]) => h('option', { value: v, selected: f[key] === v }, l)));
    journalBody = h('tbody', {});
    journalInfo = h('span', { class: 'muted', style: { fontSize: '12.5px' } });
    loadEvents();
    return [h('section', { class: 'card' },
      h('div', { class: 'filters' },
        select('event', 'Tous les événements', Object.entries(KINDS).map(([k, v]) => [k, v.label])),
        select('type', 'Toutes les catégories', Object.entries(TYPES)),
        select('action', 'Toutes les actions', Object.entries(ACTIONS).map(([k, v]) => [k, v.label])),
        h('input', { class: 'field grow', type: 'search', placeholder: 'Utilisateur, modèle, route, identifiant…', value: f.q, 'aria-label': 'Recherche',
          oninput: e => { f.q = e.target.value; clearTimeout(searchTimer); searchTimer = setTimeout(loadEvents, 250); } }),
        h('button', { class: 'btn', onclick: () => { state.paused = !state.paused; renderView(); } }, state.paused ? 'Reprendre' : 'Mettre en pause'),
        journalInfo),
      h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Heure', 'Événement', 'Utilisateur', 'Modèle', 'Détail', 'Action'].map(t => h('th', {}, t)),
          h('th', { class: 'r' }, 'Statut'), h('th', { class: 'r' }, 'Ajouté'), h('th', { class: 'r' }, 'Total'))),
        journalBody)))];
  }
  async function loadEvents() {
    const f = state.filters, q = new URLSearchParams();
    for (const k of ['event', 'type', 'action', 'q']) if (f[k]) q.set(k, f[k]);
    try {
      const r = await api('/api/events?' + q);
      if (state.view === 'journal' && journalBody) fillJournal(r);
    } catch (e) { /* the status dot shows a lost connection */ }
  }
  function fillJournal(r) {
    journalInfo.textContent = `${int(r.events.length)} affichés · ${int(r.kept)} en mémoire (${int(r.capacity)} au plus)`;
    if (!r.events.length) {
      journalBody.replaceChildren(h('tr', {}, h('td', { colspan: 9, style: { maxWidth: 'none' } }, h('div', { class: 'empty' }, 'Aucun événement ne correspond.'))));
      return;
    }
    const dash = () => h('span', { class: 'muted' }, '—');
    journalBody.replaceChildren(...r.events.map(e => h('tr', { class: e.req ? 'click' : '', tabindex: e.req ? 0 : null,
      onclick: () => e.req && openCall(e.req), onkeydown: ev => { if (ev.key === 'Enter' && e.req) openCall(e.req); } },
      h('td', { class: 'num', title: new Date(e.ts).toLocaleString('fr-FR') }, clock(e.ts, true)),
      h('td', {}, kindChip(e.event)),
      h('td', { title: e.user || '' }, e.user || dash()),
      h('td', { title: e.model || '' }, e.model || dash()),
      h('td', { title: e.route }, e.event === 'detection' ? `${typeName(e.type)} × ${e.count}`
        : e.event === 'request' ? (e.detections ? `${e.detections} valeur${e.detections > 1 ? 's' : ''} détectée${e.detections > 1 ? 's' : ''}` : h('span', { class: 'muted' }, e.route))
          : (e.detail || h('span', { class: 'muted' }, e.route))),
      h('td', {}, e.action ? [actionChip(e.action), e.enforced === false && h('span', { class: 'muted', style: { marginLeft: '8px', fontSize: '12px' } }, 'non appliquée')] : ''),
      h('td', { class: 'r' }, e.status || ''),
      h('td', { class: 'r' }, e.added_ms != null ? dec(e.added_ms) + ' ms' : ''),
      h('td', { class: 'r' }, e.total_ms != null ? dec(e.total_ms) + ' ms' : ''))));
  }

  async function openCall(req) {
    let r;
    try { r = await api('/api/events?limit=100&req=' + encodeURIComponent(req)); } catch (e) { return; }
    const call = r.events.find(e => e.event === 'request') || r.events[0];
    if (!call) return;
    const dets = r.events.filter(e => e.event === 'detection'), others = r.events.filter(e => e.event !== 'detection' && e.event !== 'request');
    const close = () => { scrim.remove(); drawer.remove(); document.removeEventListener('keydown', esc); };
    const esc = ev => { if (ev.key === 'Escape') close(); };
    const parts = call.total_ms != null ? [
      ['Analyse de la requête', call.analyze_ms || 0, '--s1'], ['Attente du service de modèles', call.upstream_ms || 0, '--s2'],
      ['Réponse et flux', Math.max(0, call.total_ms - (call.analyze_ms || 0) - (call.upstream_ms || 0) - (call.restore_ms || 0)), '--s3'],
      ['Restitution des valeurs', call.restore_ms || 0, '--s4'],
    ] : [];
    const scrim = h('div', { class: 'scrim', onclick: close });
    const drawer = h('aside', { class: 'drawer', role: 'dialog', 'aria-label': "Détail de l'appel" },
      h('div', { style: { display: 'flex', alignItems: 'center', gap: '10px' } }, h('h2', {}, "Détail de l'appel"),
        h('button', { class: 'btn', style: { marginLeft: 'auto' }, onclick: close }, 'Fermer')),
      h('dl', { class: 'kv' },
        h('dt', {}, 'Heure'), h('dd', {}, new Date(call.ts).toLocaleString('fr-FR')),
        h('dt', {}, 'Identifiant'), h('dd', { class: 'mono' }, req),
        h('dt', {}, 'Utilisateur'), h('dd', {}, call.user || '—'),
        h('dt', {}, 'Instance'), h('dd', {}, call.instance || '—'),
        h('dt', {}, 'Modèle'), h('dd', {}, call.model || '—'),
        h('dt', {}, 'Route'), h('dd', { class: 'mono' }, call.route || '—'),
        h('dt', {}, 'Mode'), h('dd', {}, call.mode === 'audit' ? 'Audit' : 'Application'),
        h('dt', {}, 'Statut'), h('dd', {}, call.status || '—', call.stream ? ' · flux' : ''),
        h('dt', {}, 'Taille reçue'), h('dd', {}, call.bytes_in != null ? int(call.bytes_in) + ' octets' : '—')),
      parts.length ? [
        h('h3', {}, 'Durées'),
        h('div', { class: 'water', role: 'img', 'aria-label': parts.map(p => `${p[0]} ${dec(p[1])} ms`).join(', ') },
          parts.filter(p => p[1] > 0).map(p => h('div', { title: `${p[0]} : ${dec(p[1])} ms`, style: { flex: `${p[1]} 1 0`, background: `var(${p[2]})` } }))),
        h('table', {}, h('tbody', {},
          parts.map(p => h('tr', {}, h('td', {}, h('span', { class: 'legend' }, h('i', { class: 'sq', style: { background: `var(${p[2]})` } }), p[0])), h('td', { class: 'r' }, dec(p[1]) + ' ms'))),
          h('tr', {}, h('td', {}, h('b', {}, 'Ajouté par le proxy')), h('td', { class: 'r' }, h('b', {}, dec(call.added_ms || 0) + ' ms'))),
          h('tr', {}, h('td', {}, h('b', {}, 'Appel entier')), h('td', { class: 'r' }, h('b', {}, dec(call.total_ms) + ' ms'))))),
      ] : null,
      h('h3', {}, 'Détections'),
      dets.length ? h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Catégorie'), h('th', { class: 'r' }, 'Nombre'), h('th', {}, 'Action'), h('th', {}, 'Empreintes'))),
        h('tbody', {}, dets.map(e => h('tr', {}, h('td', {}, typeName(e.type)), h('td', { class: 'r' }, e.count),
          h('td', {}, actionChip(e.action), e.enforced === false && h('div', { class: 'muted', style: { fontSize: '12px' } }, 'non appliquée')),
          h('td', { class: 'mono', title: (e.fingerprints || []).join(' ') }, (e.fingerprints || []).join(' '))))))
        : h('p', { class: 'muted' }, 'Aucune donnée sensible dans cet appel.'),
      others.length ? [h('h3', {}, 'Autres événements'), others.map(e => h('p', {}, kindChip(e.event), ' ', e.detail || ''))] : null,
      h('p', { class: 'muted', style: { fontSize: '12.5px' } }, 'Le journal ne contient jamais la valeur détectée ni le texte de la conversation : seulement des empreintes.'));
    document.body.append(scrim, drawer);
    document.addEventListener('keydown', esc);
    drawer.querySelector('button').focus();
  }

  // ---------- policy ----------
  function policyView() {
    const p = state.policy;
    if (!p) { loadPolicy(); return [h('div', { class: 'empty' }, 'Chargement…')]; }
    const fact = (k, v) => h('div', {}, h('span', {}, k), h('b', {}, v || '—'));
    const out = [
      h('div', { class: 'note-box' }, icon('info'), h('div', {}, p.mode === 'audit'
        ? "Mode audit : ces règles sont évaluées et journalisées, mais aucune requête n'est modifiée ni bloquée."
        : 'Mode application : ces règles sont appliquées à chaque requête.',
        ' La politique se modifie dans le fichier de configuration ; cette page est en lecture seule.')),
      h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Réglages')),
        h('div', { class: 'facts' },
          fact('Mode', p.mode === 'audit' ? 'Audit' : 'Application'), fact('Service de modèles', p.upstream),
          fact("Si l'analyse échoue", p.fail_mode === 'closed' ? 'Refuser la requête' : 'Transmettre la requête'),
          fact('Modèle souverain', p.sovereign_model), fact('Zone par défaut', p.default_zone),
          fact('Score minimal', String(p.min_score)), fact('Taille analysée au plus', p.max_body_mb + ' Mo'),
          fact("En-têtes d'utilisateur", (p.user_headers || []).join(', ')))),
      card("Zones d'hébergement", 'un modèle qui ne correspond à aucun motif va dans la zone par défaut', null,
        (p.zones || []).length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Zone'), h('th', {}, 'Motifs de modèles'))),
          h('tbody', {}, p.zones.map(z => h('tr', {}, h('td', {}, h('b', {}, z.Zone)), h('td', { class: 'mono', style: { whiteSpace: 'normal', maxWidth: 'none' } }, (z.Models || []).join('   '))))))
          : h('div', { class: 'empty' }, 'Aucune zone définie.')),
    ];
    for (const [name, pol] of Object.entries(p.policies).sort()) {
      out.push(h('section', { class: 'card' },
        h('div', { class: 'card-h' }, h('h3', {}, 'Politique « ' + name + ' »'),
          h('span', { class: 'hint' }, `${pol.terms} terme${pol.terms > 1 ? 's' : ''} protégé${pol.terms > 1 ? 's' : ''} au dictionnaire`)),
        h('div', { class: 'card-b', style: { overflowX: 'auto' } }, h('table', { class: 'matrix' },
          h('thead', {}, h('tr', {}, h('th', {}, 'Catégorie'), p.zone_names.map(z => h('th', {}, 'Zone ' + z)))),
          h('tbody', {}, p.types.map(t => h('tr', {}, h('td', {}, h('b', {}, typeName(t)), h('span', { class: 'mono' }, t)),
            p.zone_names.map(z => h('td', {}, actionChip(pol.matrix[t][z]))))))))));
    }
    const inst = Object.entries(p.instances || {}).sort();
    out.push(card('Instances', "choisies par l'en-tête " + ((p.instance_headers || [])[0] || ''), null, inst.length
      ? h('table', {}, h('thead', {}, h('tr', {}, ['Instance', 'Politique', 'Service de modèles', 'Clé exigée'].map(t => h('th', {}, t)))),
        h('tbody', {}, inst.map(([n, i]) => h('tr', {}, h('td', {}, h('b', {}, n)), h('td', {}, i.policy), h('td', {}, i.own_upstream ? 'Dédié' : 'Commun'),
          h('td', {}, statusText(i.key, i.key ? 'Oui' : 'Non'))))))
      : h('div', { class: 'empty' }, 'Aucune instance déclarée : tous les appelants suivent la politique « default ».')));
    return out;
  }
  async function loadPolicy() {
    try { state.policy = await api('/api/policy'); if (state.view === 'policy' || state.view === 'test') renderView(); } catch (e) { /* shown by the status dot */ }
  }

  // ---------- tester ----------
  const tester = { text: '', model: '', policy: 'default', result: null, busy: false, error: '' };
  function testerView() {
    if (!state.policy) loadPolicy();
    const names = state.policy ? Object.keys(state.policy.policies).sort() : ['default'];
    const run = async () => {
      tester.busy = true; tester.error = ''; renderView();
      try { tester.result = await api('/api/test', { text: tester.text, model: tester.model, policy: tester.policy }); }
      catch (e) { tester.error = e.message; tester.result = null; }
      tester.busy = false; renderView();
    };
    const form = h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Texte à analyser'),
      h('span', { class: 'hint' }, "Le texte n'est ni journalisé ni conservé.")),
      h('div', { class: 'card-b', style: { display: 'grid', gap: '12px' } },
        h('textarea', { class: 'field', spellcheck: 'false', 'aria-label': 'Texte à analyser',
          placeholder: 'Collez ici un texte : e-mail, IBAN, numéro de carte de test 4111 1111 1111 1111…',
          oninput: e => { tester.text = e.target.value; } }, tester.text),
        h('div', { style: { display: 'flex', gap: '12px', flexWrap: 'wrap', alignItems: 'end' } },
          h('label', { class: 'lab' }, 'Modèle visé', h('input', { class: 'field', placeholder: 'ex. gpt-4o', value: tester.model, oninput: e => { tester.model = e.target.value; } })),
          h('label', { class: 'lab' }, 'Politique', h('select', { class: 'field', onchange: e => { tester.policy = e.target.value; } },
            names.map(n => h('option', { value: n, selected: n === tester.policy }, n)))),
          h('button', { class: 'btn primary', disabled: tester.busy, onclick: run }, tester.busy ? 'Analyse…' : 'Analyser'),
          h('span', { class: 'err' }, tester.error))));
    const r = tester.result;
    if (!r) return [form];
    const V = {
      '': ['ok', '--good', 'Aucune donnée sensible détectée', 'La requête passerait sans événement de détection.'],
      log: ['ok', '--good', 'Journalisé seulement', 'La requête passerait ; les détections seraient notées au journal.'],
      route: ['warn', '--warning', 'Routage vers le modèle souverain', 'La requête partirait vers le modèle souverain.'],
      pseudonymize: ['warn', '--warning', 'Pseudonymisation', 'Les valeurs seraient remplacées par des jetons, puis remises dans la réponse.'],
      mask: ['warn', '--serious', 'Masquage', 'Les valeurs seraient remplacées pour de bon.'],
      block: ['stop', '--critical', 'Blocage', 'La requête serait refusée.'],
    }[r.strictest || ''];
    const found = r.segments.filter(x => x.type).length;
    return [form,
      h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h3', {}, 'Résultat'),
        h('span', { class: 'hint' }, `zone « ${r.zone || '—'} » · ${found} valeur${found > 1 ? 's' : ''} · analyse en ${dec(r.ms)} ms`)),
        h('div', { class: 'card-b', style: { display: 'grid', gap: '14px' } },
          h('div', { class: 'verdict' }, icon(V[0], { style: `color:var(${V[1]})` }), h('div', {}, h('b', {}, V[2]),
            h('span', { class: 'muted' }, V[3], r.mode === 'audit' && r.strictest && r.strictest !== 'log' ? " En mode audit, rien de cela n'est appliqué : la requête est relayée telle quelle." : ''))),
          h('div', { class: 'result' }, r.segments.map(x => x.type
            ? h('mark', { vars: { '--c': `var(${(ACTIONS[x.action] || {}).c || '--s1'})` },
              title: `${typeName(x.type)}${x.sub ? ' (' + x.sub + ')' : ''} · ${(ACTIONS[x.action] || {}).label || x.action} · score ${x.score}` },
              x.text, h('sup', {}, x.type))
            : x.text)),
          r.summary.length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Catégorie'), h('th', { class: 'r' }, 'Valeurs'), h('th', {}, 'Action de la politique'))),
            h('tbody', {}, r.summary.map(l => h('tr', {}, h('td', {}, typeName(l.type)), h('td', { class: 'r' }, l.count), h('td', {}, actionChip(l.action)))))) : null))];
  }

  // ---------- shell ----------
  const VIEWS = {
    dash: ['Tableau de bord', 'dash', dashboard], journal: ['Journal', 'list', journal],
    policy: ['Politique', 'policy', policyView], test: ['Testeur', 'test', testerView],
  };
  let contentEl = null, chromeEls = {};
  function renderView() {
    if (!contentEl) return;
    observers.forEach(o => o.disconnect()); observers = [];
    state.stale = false; state.hovering = 0;
    contentEl.replaceChildren(...VIEWS[state.view][2]().flat().filter(Boolean));
  }
  function renderChrome() {
    const m = (state.data || {}).meta;
    if (!chromeEls.live) return;
    chromeEls.live.className = 'live' + (state.online ? '' : ' off');
    chromeEls.live.lastChild.textContent = state.online ? 'En direct' : 'Connexion perdue';
    if (!m) return;
    chromeEls.mode.replaceChildren(icon(m.mode === 'audit' ? 'eye' : 'policy'), m.mode === 'audit' ? 'Mode audit' : 'Mode application');
    chromeEls.foot.replaceChildren(
      h('div', { class: 'row' }, 'Version', h('b', {}, m.version)), h('div', { class: 'row' }, 'En marche depuis', h('b', {}, since(m.now - m.started))),
      h('div', { class: 'row' }, 'Appels reçus', h('b', {}, big(m.requests))),
      h('button', { class: 'linkbtn', onclick: logout }, 'Se déconnecter'));
  }
  async function poll() {
    if (!state.key) return;
    try {
      state.data = await api('/api/overview?range=' + state.range);
      state.online = true;
    } catch (e) { state.online = false; }
    renderChrome();
    if (state.view === 'dash') { if (state.hovering) state.stale = true; else renderView(); }
  }

  function render() {
    observers.forEach(o => o.disconnect()); observers = []; contentEl = null; chromeEls = {};
    if (!state.key) return renderLogin();
    const go = v => { state.view = v; history.replaceState(null, '', '#' + v); render(); };
    const ranges = [['5m', '5 min'], ['1h', '1 h'], ['24h', '24 h']];
    contentEl = h('div', { class: 'content' });
    chromeEls.mode = h('span', { class: 'badge' });
    chromeEls.live = h('span', { class: 'live' }, h('i', {}), h('span', {}, 'En direct'));
    chromeEls.foot = h('div', { class: 'side-foot' });
    const dark = document.documentElement.dataset.theme === 'dark';
    root.replaceChildren(h('div', { class: 'shell' },
      h('nav', { class: 'side', 'aria-label': 'Navigation' },
        h('div', { class: 'brand' }, shield(), h('div', {}, h('b', {}, 'AI Smart Shield'), h('span', {}, "Console d'administration"))),
        Object.entries(VIEWS).map(([k, v]) => h('button', { class: 'nav', 'aria-current': state.view === k ? 'page' : null, onclick: () => go(k) }, icon(v[1]), h('span', {}, v[0]))),
        chromeEls.foot),
      h('div', { class: 'main' },
        h('header', { class: 'top' },
          h('div', {}, h('h1', {}, VIEWS[state.view][0])),
          chromeEls.mode, h('div', { class: 'spacer' }), chromeEls.live,
          state.view === 'dash' && h('div', { class: 'seg', role: 'group', 'aria-label': 'Période' },
            ranges.map(([k, l]) => h('button', { 'aria-pressed': String(state.range === k), onclick: () => { state.range = k; render(); poll(); } }, l))),
          h('button', { class: 'iconbtn', title: dark ? 'Thème clair' : 'Thème sombre', 'aria-label': dark ? 'Thème clair' : 'Thème sombre',
            onclick: () => { setTheme(dark ? 'light' : 'dark'); render(); } }, icon(dark ? 'sun' : 'moon'))),
        contentEl)));
    renderChrome();
    renderView();
  }

  function renderLogin() {
    const err = h('div', { class: 'err', role: 'alert' });
    const input = h('input', { class: 'field', type: 'password', autocomplete: 'current-password', placeholder: "Clé d'administration", 'aria-label': "Clé d'administration", required: true });
    const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Ouvrir la console');
    root.replaceChildren(h('main', { class: 'login' }, h('form', { class: 'card', onsubmit: async ev => {
      ev.preventDefault();
      btn.disabled = true; err.textContent = '';
      state.key = input.value.trim();
      try {
        const res = await fetch('/api/policy', { headers: { Authorization: 'Bearer ' + state.key }, cache: 'no-store' });
        if (!res.ok) throw new Error();
        state.policy = await res.json();
        sessionStorage.setItem('aiss-key', state.key);
        render(); poll();
      } catch (e) {
        state.key = ''; btn.disabled = false; err.textContent = 'Clé refusée ou console injoignable.'; input.select();
      }
    } },
      shield('brandmark'),
      h('div', {}, h('h1', {}, 'AI Smart Shield'), h('p', { class: 'muted' }, "Console d'administration du pare-feu de données.")),
      input, btn, err,
      h('p', { class: 'muted', style: { fontSize: '12.5px' } }, "La clé est celle de la variable AISS_ADMIN_KEY. Elle reste dans cet onglet et s'efface à sa fermeture."))));
    input.focus();
  }

  const fromHash = () => { const v = location.hash.slice(1); if (VIEWS[v] && v !== state.view) { state.view = v; render(); } };
  if (VIEWS[location.hash.slice(1)]) state.view = location.hash.slice(1);
  window.addEventListener('hashchange', fromHash);
  render();
  poll();
  setInterval(poll, 5000);
  setInterval(() => { if (state.key && state.view === 'journal' && !state.paused && !document.querySelector('.drawer')) loadEvents(); }, 2500);
})();
