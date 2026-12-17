/* メール認証かんたん設定 / Имэйл баталгаажуулалтын хялбар тохиргоо
   データ（文言・サービス一覧・解説）は data.json、DNS 取得は api/dns.php */
(() => {
'use strict';
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const KEY = 'mailauth.v2';
const ATTACKER_IP = '198.51.100.66';

let D = null;                     // data.json
const S = { lang: 'ja', tab: 'make', f: {}, zone: null };   // 保存する状態

/* ---------- i18n ---------- */
const CODE = new Set(['x','h','f','m','s','y']);
function t(k, p) {
  let s = (D && (D.ui[S.lang][k] ?? D.ui.ja[k])) ?? k;
  s = esc(s);
  if (p) s = s.replace(/\{(\w)\}/g, (_, n) => p[n] === undefined ? '' : CODE.has(n) ? `<code>${esc(p[n])}</code>` : esc(p[n]));
  return s;
}
const tp = k => (D && (D.ui[S.lang][k] ?? D.ui.ja[k])) ?? k;          // plain text
const L = v => v == null ? '' : typeof v === 'string' ? v : (v[S.lang] ?? v.ja);

function applyStatic() {
  document.documentElement.lang = S.lang;
  document.title = tp('title');
  for (const el of document.querySelectorAll('[data-i]')) el.textContent = tp(el.dataset.i);
  for (const b of document.querySelectorAll('.lang')) b.setAttribute('aria-pressed', b.dataset.lang === S.lang);
}

/* ---------- state ---------- */
function save() { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch (e) {} }
function load() {
  try { const s = JSON.parse(localStorage.getItem(KEY) || 'null'); if (s) Object.assign(S, s); } catch (e) {}
}
const val = id => { const e = $(id); return e ? (e.type === 'checkbox' ? e.checked : e.value) : S.f[id]; };
function restoreForm() {
  for (const [id, v] of Object.entries(S.f)) {
    const e = $(id); if (!e) continue;
    if (e.type === 'checkbox') e.checked = !!v; else e.value = v;
  }
}
const dom = () => (String(val('domain') || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[\/.]+$/, '')) || 'example.co.jp';

/* ---------- helpers ---------- */
const chunk = v => (v.match(/.{1,255}/g) || ['']).map(s => `"${s}"`).join(' ');
const li = n => n.length ? `<ul class="notes">${n.map(([l, h]) => `<li class="${l}">${h}</li>`).join('')}</ul>` : '';
const cpb = (txt, k = 'copy') => `<button class="cp" type="button" data-c="${esc(txt)}" data-k="${k}">${esc(tp(k))}</button>`;
const ip2n = ip => ip.split('.').reduce((a, b) => a * 256 + (+b), 0);
const isV4 = s => { const [ip, m] = s.split('/'); const p = ip.split('.'); return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && +x < 256) && (m === undefined || (/^\d+$/.test(m) && +m <= 32)); };
const isV6 = s => { const [ip, m] = s.split('/'); return /^[0-9a-f:.]+$/i.test(ip) && ip.includes(':') && (m === undefined || (/^\d+$/.test(m) && +m <= 128)); };
const inCidr = (ip, c) => { if (!isV4(ip) || !isV4(c)) return false; const [b, m = '32'] = c.split('/'); const bits = +m; if (!bits) return true; const mask = 2 ** 32 - 2 ** (32 - bits); return (ip2n(ip) & mask) >>> 0 === (ip2n(b) & mask) >>> 0; };
const isMail = s => /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/.test(s);
const B64 = /^[A-Za-z0-9+/]+=*$/;
const cmds = names => names.map(n => [`dig +short TXT ${n}`, `nslookup -type=TXT ${n}`].map(c => `<div class="cmd"><code>${esc(c)}</code>${cpb(c)}</div>`).join('')).join('');

/* ---------- ① 作成: providers ---------- */
function renderProviders() {
  const groups = Object.keys(D.groups);
  $('prov').innerHTML = groups.map(g => `<p class="grp">${esc(L(D.groups[g]))}</p><div class="pv">${
    D.providers.filter(p => p.group === g).map(p => {
      const on = S.f['pv-' + p.id];
      const host = p.host !== undefined
        ? `<div class="hostin" id="hw-${p.id}"${on ? '' : ' hidden'}><label class="f"><span>${esc(L(p.name))} — ${esc(tp('host_label'))}</span><input id="host-${p.id}" class="mono" spellcheck="false" placeholder="${esc(p.host || 'mail.example-host.jp')}" value="${esc(S.f['host-' + p.id] ?? p.host)}"></label><p class="hint">${esc(tp('host_hint'))}</p></div>` : '';
      return `<label><input type="checkbox" id="pv-${p.id}"${on ? ' checked' : ''}> ${esc(L(p.name))}</label>${host}`;
    }).join('')}</div>`).join('');
}

function genSPF() {
  const n = [], parts = ['v=spf1'], add = m => { if (!parts.includes(m)) parts.push(m); };
  for (const p of D.providers) {
    if (!val('pv-' + p.id)) continue;
    const h = String(val('host-' + p.id) || '').trim().toLowerCase();
    for (const m of p.spf) {
      if (m.includes('{host}')) { if (h) add(m.replace('{host}', h)); else n.push(['err', t('g_need_host', { x: L(p.name) })]); }
      else add(m);
    }
  }
  for (const l of String(val('ips') || '').split(/[\s,]+/).filter(Boolean)) {
    if (isV4(l)) add('ip4:' + l); else if (isV6(l)) add('ip6:' + l); else n.push(['err', t('g_bad_ip', { x: l })]);
  }
  for (let x of String(val('inc') || '').split(/[\s,]+/).filter(Boolean)) {
    x = x.replace(/^include:/i, '');
    if (/^[a-z0-9._-]+\.[a-z]{2,}$/i.test(x)) add('include:' + x); else n.push(['err', t('g_bad_inc', { x })]);
  }
  // a / mx を include より前に並べる（読みやすさ）
  const head = parts.slice(1).filter(m => /^(a|mx)(:|$)/.test(m)), rest = parts.slice(1).filter(m => !/^(a|mx)(:|$)/.test(m));
  const all = val('all') || '~all';
  const v = ['v=spf1', ...head, ...rest, all].join(' ');
  const look = [...head, ...rest].filter(m => /^(include:|a(:|$)|mx(:|$)|exists:|ptr)/.test(m)).length;
  if (head.length + rest.length === 0) n.push(['err', t('g_no_src')]);
  n.push([look > 10 ? 'err' : look > 7 ? 'warn' : 'ok', t('l_lookups', { n: look })]);
  if (v.length > 255) n.push(['info', t('g_long', { n: v.length })]);
  if (all === '?all') n.push(['warn', t('g_neutral')]);
  if (all === '-all') n.push(['info', t('g_hard')]);
  n.push(['info', t('g_one_spf')]);
  return { host: '@', value: v, notes: n };
}

function sampleKey() {
  const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let s = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA', x = 20261217;
  while (s.length < 386) { x = (x * 1103515245 + 12345) % 2147483648; s += a[x % 64]; }
  return s + 'IDAQAB';
}

function genDKIM() {
  const n = [], sel = String(val('sel') || '').trim() || 'default', k = val('kty') || 'rsa';
  let raw = String(val('pub') || '').trim();
  const m = raw.match(/(?:^|;)\s*p=([^;]*)/); if (m) raw = m[1];
  const key = raw.replace(/-----[A-Z ]+-----/g, '').replace(/["\s]/g, '');
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*$/i.test(sel)) n.push(['err', t('g_bad_sel')]);
  if (/PRIVATE/.test(String(val('pub')))) n.push(['err', t('g_private')]);
  else if (!key) n.push(['warn', t('g_nokey')]);
  else if (!B64.test(key)) n.push(['err', t('l_dkim_b64')]);
  else if (k === 'rsa') n.push(keyNote(key.length));
  if (key === sampleKey()) n.push(['info', t('sample_key_note')]);
  const v = `v=DKIM1; k=${k}; ${val('dkT') ? 't=y; ' : ''}p=${key}`;
  if (v.length > 255) n.push(['info', t('g_long', { n: v.length })]);
  if (val('dkT')) n.push(['info', t('g_test')]);
  n.push(['info', t('g_dkim_enable')]);
  return { host: `${sel}._domainkey`, value: v, notes: n };
}
const keyNote = len => len >= 380 ? ['ok', t('l_key2048')] : len >= 200 ? ['warn', t('l_key1024')] : ['err', t('l_keyshort')];

function genDMARC() {
  const n = [], d = dom(), p = val('dp') || 'none', parts = ['v=DMARC1', 'p=' + p];
  if (val('dsp')) parts.push('sp=' + val('dsp'));
  const pct = Math.max(0, Math.min(100, parseInt(val('pct'), 10))); if (!isNaN(pct) && pct !== 100) parts.push('pct=' + pct);
  const list = id => String(val(id) || '').split(/[,\s]+/).map(x => x.replace(/^mailto:/i, '')).filter(Boolean);
  const rua = list('rua'), ruf = list('ruf'), ext = new Set();
  for (const [arr, tag] of [[rua, 'rua'], [ruf, 'ruf']]) {
    const ok = arr.filter(isMail);
    arr.filter(x => !isMail(x)).forEach(x => n.push(['err', t('g_bad_mail', { x })]));
    if (ok.length) parts.push(tag + '=' + ok.map(x => 'mailto:' + x).join(','));
    ok.forEach(x => { const h = x.split('@')[1].toLowerCase(); if (h !== d && !h.endsWith('.' + d) && !d.endsWith('.' + h)) ext.add(h); });
  }
  if (val('adk') === 's') parts.push('adkim=s');
  if (val('asp') === 's') parts.push('aspf=s');
  if (val('fo') && ruf.length) parts.push('fo=' + val('fo'));
  if (!rua.length) n.push(['warn', t('g_no_rua')]);
  n.push(p === 'none' ? ['info', t('g_p_none')] : ['ok', t(p === 'quarantine' ? 'g_p_q' : 'g_p_r')]);
  for (const h of ext) n.push(['warn', t('g_ext_rua', { x: h, h: `${d}._report._dmarc` })]);
  return { host: '_dmarc', value: parts.join('; '), notes: n };
}

function recordCard(kind, r) {
  const d = dom(), fq = r.host === '@' ? d : `${r.host}.${d}`, bind = `${fq}. 3600 IN TXT ${chunk(r.value)}`;
  return `<p class="what"><span class="badge">${kind}</span><span>${esc(tp('what_' + kind.toLowerCase()))}</span></p>
  <dl class="kv">
    <dt>${esc(tp('col_host'))}</dt><dd><code>${esc(r.host)}</code></dd><dd class="c">${cpb(r.host)}</dd>
    <dt>${esc(tp('fqdn'))}</dt><dd><code>${esc(fq)}</code></dd><dd class="c">${cpb(fq)}</dd>
    <dt>${esc(tp('col_type'))}</dt><dd><code>TXT</code></dd><dd class="c"></dd>
    <dt>${esc(tp('col_ttl'))}</dt><dd><code>3600</code></dd><dd class="c"></dd>
    <dt>${esc(tp('col_value'))}</dt><dd style="grid-column:2/-1"><code class="val">${esc(r.value)}</code></dd>
  </dl>
  <p class="line" style="margin:12px 0 0">${cpb(r.value, 'copy_value')}</p>
  <p class="hint">${t('host_note', { h: r.host, f: fq })}</p>
  ${li(r.notes)}
  <details><summary>${esc(tp('bind'))}</summary><pre>${esc(bind)}</pre>${cpb(bind)}</details>
  <details><summary>${esc(tp('cmds'))}</summary>${cmds([fq])}</details>`;
}

function renderMake() {
  $('o-spf').innerHTML = recordCard('SPF', genSPF());
  $('o-dkim').innerHTML = recordCard('DKIM', genDKIM());
  $('o-dmarc').innerHTML = recordCard('DMARC', genDMARC());
}

/* ---------- lint (チェッカー・診断で共用) ---------- */
function unquote(raw) {
  let s = String(raw).trim(); const q = s.match(/"([^"]*)"/g);
  if (q) s = q.map(x => x.slice(1, -1)).join('');
  return s.replace(/\s+/g, ' ').trim();
}
const tagMap = s => s.split(';').map(x => x.trim()).filter(Boolean).map(x => { const i = x.indexOf('='); return i < 0 ? [x.toLowerCase(), ''] : [x.slice(0, i).trim().toLowerCase(), x.slice(i + 1).trim()]; });

function lint(raw) {
  const v = unquote(raw), n = [], rows = []; let kind = '';
  if (/^v=spf1(\s|$)/i.test(v)) {
    kind = 'SPF'; const terms = v.split(' ').slice(1); let look = 0, alls = 0;
    terms.forEach((x, i) => {
      const m = x.match(/^([+\-~?]?)(all|include:.+|a(?:[:/].*)?|mx(?:[:/].*)?|ptr(?::.+)?|ip4:.+|ip6:.+|exists:.+)$/i), mod = x.match(/^(redirect|exp)=(.+)$/i);
      if (m) {
        const mech = m[2].split(/[:/]/)[0].toLowerCase(); rows.push(x);
        if (/^(include|a|mx|ptr|exists)$/.test(mech)) look++;
        if (mech === 'ip4' && !isV4(m[2].slice(4))) n.push(['err', t('l_bad_ip4', { x })]);
        if (mech === 'all') { alls++; if (m[1] === '+' || m[1] === '') n.push(['err', t('l_plus_all', { x })]); if (i !== terms.length - 1) n.push(['warn', t('l_all_not_last')]); }
        if (mech === 'ptr') n.push(['warn', t('l_ptr')]);
      } else if (mod) { rows.push(x); if (/^redirect/i.test(x)) look++; }
      else n.push(['err', t('l_unknown', { x })]);
    });
    if (!alls && !/redirect=/i.test(v)) n.push(['warn', t('l_no_all')]);
    if (alls > 1) n.push(['err', t('l_multi_all')]);
    n.unshift([look > 10 ? 'err' : look > 7 ? 'warn' : 'ok', t('l_lookups', { n: look })]);
  } else if (/^(v=DKIM1\b|k=|p=)/i.test(v)) {
    kind = 'DKIM'; const tags = Object.fromEntries(tagMap(v));
    Object.entries(tags).forEach(([k, x]) => rows.push(`${k}=${x.length > 40 ? x.slice(0, 40) + '…' : x}`));
    if (tags.v && tags.v !== 'DKIM1') n.push(['err', t('l_dkim_v')]);
    if (!('p' in tags)) n.push(['err', t('l_dkim_nop')]);
    else if (tags.p === '') n.push(['warn', t('l_dkim_revoked')]);
    else if (!B64.test(tags.p)) n.push(['err', t('l_dkim_b64')]);
    else if ((tags.k || 'rsa') === 'rsa') n.push(keyNote(tags.p.length));
    if (tags.k && !/^(rsa|ed25519)$/.test(tags.k)) n.push(['err', t('l_dkim_k', { x: tags.k })]);
    if (/(^|:)y(:|$)/.test(tags.t || '')) n.push(['info', t('l_testmode')]);
  } else if (/^v=DMARC1/i.test(v)) {
    kind = 'DMARC'; const pairs = tagMap(v), tags = Object.fromEntries(pairs);
    pairs.forEach(([k, x]) => rows.push(`${k}=${x}`));
    if (pairs[0][1] !== 'DMARC1') n.push(['err', t('l_dmarc_v')]);
    if (!tags.p) n.push(['err', t('l_dmarc_nop')]); else if (pairs[1]?.[0] !== 'p') n.push(['warn', t('l_dmarc_porder')]);
    for (const k of ['p', 'sp', 'np']) if (tags[k] && !/^(none|quarantine|reject)$/.test(tags[k])) n.push(['err', t('l_dmarc_badp', { x: k + '=' + tags[k] })]);
    if (tags.pct && !(/^\d+$/.test(tags.pct) && +tags.pct <= 100)) n.push(['err', t('l_pct')]);
    for (const k of ['adkim', 'aspf']) if (tags[k] && !/^[rs]$/.test(tags[k])) n.push(['err', t('l_align', { x: k })]);
    for (const k of ['rua', 'ruf']) if (tags[k]) tags[k].split(',').forEach(u => { if (!/^mailto:[^@\s]+@[^@\s]+\.[^@\s!]+(![0-9]+[kmgt]?)?$/i.test(u.trim())) n.push(['err', t('l_uri', { x: u.trim() })]); });
    if (!tags.rua) n.push(['warn', t('l_norua')]);
    if (tags.p === 'none') n.push(['info', t('l_pnone')]);
  } else return { kind: '', n: [['err', t('l_unknown_type')]], rows, lv: 'err' };
  if (!n.some(x => x[0] === 'err' || x[0] === 'warn')) n.push(['ok', t('l_ok')]);
  const lv = n.some(x => x[0] === 'err') ? 'err' : n.some(x => x[0] === 'warn') ? 'warn' : 'ok';
  return { kind, n, rows, lv };
}
const verdict = lv => `<span class="verdict ${lv}">${esc(tp('verdict_' + lv))}</span>`;

/* ---------- ③ DNSで試す ---------- */
const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SPF'];
// 管理画面と同じく、ホスト名にはドメインが自動で付く。末尾ドット付きの FQDN だけは絶対名として扱う。
function effHost(h) {
  const d = dom(); h = String(h || '').trim().toLowerCase();
  if (h === '' || h === '@') return '@';
  if (h.endsWith('.')) { h = h.slice(0, -1); if (h === d) return '@'; if (h.endsWith('.' + d)) return h.slice(0, -d.length - 1); return h + '.(other)'; }
  return h;   // "_dmarc.example.co.jp" は "_dmarc.example.co.jp.example.co.jp" になる
}
const txt = (host) => S.zone.filter(r => r.type === 'TXT' && effHost(r.host) === host).map(r => unquote(r.value));

function renderZone() {
  $('simDom').textContent = dom();
  if (!S.zone.length) { $('zone').innerHTML = `<tbody><tr><td class="empty">${esc(tp('sim_empty'))}</td></tr></tbody>`; return; }
  const d = dom();
  $('zone').innerHTML = `<thead><tr><th class="h">${esc(tp('col_host'))}</th><th class="t">${esc(tp('col_type'))}</th><th>${esc(tp('col_value'))}</th><th class="l">${esc(tp('col_ttl'))}</th><th class="o">${esc(tp('col_ops'))}</th></tr></thead><tbody>${
    S.zone.map((r, i) => {
      const bad = !r.host.endsWith('.') && r.host.toLowerCase().endsWith(d) && r.host.toLowerCase() !== '@';
      return `<tr data-r="${i}"${bad || r.type === 'SPF' ? ' class="bad"' : ''}>
      <td class="h"><input data-k="host" value="${esc(r.host)}" spellcheck="false" aria-label="${esc(tp('col_host'))}" class="mono"></td>
      <td class="t"><select data-k="type" aria-label="${esc(tp('col_type'))}">${TYPES.map(x => `<option${x === r.type ? ' selected' : ''}>${x}</option>`).join('')}</select></td>
      <td class="v"><input data-k="value" value="${esc(r.value)}" spellcheck="false" aria-label="${esc(tp('col_value'))}"></td>
      <td class="l"><input data-k="ttl" type="number" min="60" value="${esc(r.ttl)}" aria-label="TTL"></td>
      <td class="o"><button class="btn ghost danger" type="button" data-del="${i}">${esc(tp('del'))}</button></td></tr>`;
    }).join('')}</tbody>`;
}

function renderDiag() {
  const d = dom(), n = [];
  const spf = txt('@').filter(v => /^v=spf1(\s|$)/i.test(v));
  const dk = S.zone.filter(r => r.type === 'TXT' && /\._domainkey$/.test(effHost(r.host)));
  const dm = txt('_dmarc').filter(v => /^v=DMARC1/i.test(v));
  for (const r of S.zone) {
    const h = r.host.trim().toLowerCase();
    if (!h.endsWith('.') && h !== d && h.endsWith('.' + d)) n.push(['err', t('diag_fqdn', { x: r.host, y: h.slice(0, -d.length - 1) })]);
    else if (h === d) n.push(['err', t('diag_fqdn', { x: r.host, y: '@' })]);
    if (r.type === 'SPF') n.push(['warn', t('diag_spf_type', { x: 'SPF' })]);
  }
  if (!spf.length) n.push(['err', t('diag_spf_none')]); else if (spf.length > 1) n.push(['err', t('diag_spf_multi', { n: spf.length })]);
  if (!dk.length) n.push(['warn', t('diag_dkim_none')]);
  if (!dm.length) n.push(['warn', t('diag_dmarc_none')]); else if (dm.length > 1) n.push(['err', t('diag_dmarc_multi')]);
  const st = [spf.length === 1 ? 'on' : spf.length ? 'bad' : '', dk.length ? 'on' : '', dm.length === 1 ? 'on' : dm.length ? 'bad' : ''];
  const recs = [...spf.map(v => ['@', v]), ...dk.map(r => [effHost(r.host), unquote(r.value)]), ...dm.map(v => ['_dmarc', v])];
  $('diag').innerHTML = `<p class="hint">${t('diag_score', { n: st.filter(x => x === 'on').length })}</p>
    <div class="score">${['SPF', 'DKIM', 'DMARC'].map((k, i) => `<span class="${st[i]}">${k}</span>`).join('')}</div>
    ${li(n)}
    ${recs.map(([h, v]) => { const r = lint(v); return `<div class="drec"><p class="line" style="margin:0 0 4px"><b>${esc(r.kind || 'TXT')}</b> <code>${esc(h)}</code> ${verdict(r.lv)}</p>${li(r.n.filter(x => x[0] !== 'ok' || r.lv === 'ok').slice(0, 4))}</div>`; }).join('')}`;
}

function senders() {
  const sel = String(val('sel') || '').trim() || 'default', list = [];
  for (const p of D.providers) {
    const h = String(val('host-' + p.id) || '').trim().toLowerCase();
    list.push({ id: p.id, label: (val('pv-' + p.id) ? '✓ ' : '') + L(p.name), via: p.spf.map(m => m.replace('{host}', h)).map(m => m.toLowerCase()), sel, on: !!val('pv-' + p.id) });
  }
  list.sort((a, b) => b.on - a.on);
  const ips = String(val('ips') || '').split(/[\s,]+/).filter(isV4).map(x => x.split('/')[0]);
  if (ips.length) list.unshift({ id: 'own', label: `✓ ${tp('own_server')} (${ips[0]})`, ip: ips[0], via: [], sel, on: true });
  list.push({ id: 'attacker', label: tp('attacker'), ip: ATTACKER_IP, via: [], attacker: true });
  return list;
}

function evalSPF(sd) {
  const recs = txt('@').filter(v => /^v=spf1(\s|$)/i.test(v));
  if (!recs.length) return { r: 'none', why: t('why_spf_none') };
  if (recs.length > 1) return { r: 'permerror', why: t('why_spf_multi', { n: recs.length }) };
  const aRecs = S.zone.filter(r => r.type === 'A' && effHost(r.host) === '@').map(r => r.value.trim());
  for (const term of recs[0].split(' ').slice(1)) {
    const m = term.match(/^([+\-~?]?)(.+)$/), q = m[1] || '+', body = m[2].toLowerCase();
    let hit = false;
    if (body === 'all') hit = true;
    else if (body.startsWith('include:') || /^a:/.test(body)) hit = sd.via.includes(body);
    else if (body === 'a') hit = sd.via.includes('a') || (sd.ip && aRecs.includes(sd.ip));
    else if (body === 'mx') hit = sd.via.includes('mx');
    else if (body.startsWith('ip4:')) hit = !!sd.ip && inCidr(sd.ip, body.slice(4));
    if (hit) {
      const r = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' }[q];
      return { r, why: body === 'all' ? t('why_spf_all', { m: term }) : t('why_spf_match', { m: term }) };
    }
  }
  return { r: 'neutral', why: t('why_spf_end') };
}
function evalDKIM(sd, signing) {
  if (sd.attacker) return { r: 'fail', why: t('why_dkim_forged') };
  if (!signing) return { r: 'none', why: t('why_dkim_off') };
  const rec = txt(`${sd.sel}._domainkey`).map(v => Object.fromEntries(tagMap(v))).find(x => x.p && B64.test(x.p));
  return rec ? { r: 'pass', why: t('why_dkim_ok', { s: sd.sel }) } : { r: 'fail', why: t('why_dkim_nokey', { s: sd.sel }) };
}

function renderTest() {
  const d = dom(), list = senders(), sel = $('tsender');
  const prev = S.f.tsender && list.some(x => x.id === S.f.tsender) ? S.f.tsender : list[0].id;
  sel.innerHTML = list.map(x => `<option value="${esc(x.id)}"${x.id === prev ? ' selected' : ''}>${esc(x.label)}</option>`).join('');
  const sd = list.find(x => x.id === prev);
  $('testLead').innerHTML = t('test_lead', { d });
  $('tdkim').disabled = !!sd.attacker;
  $('tdkimL').innerHTML = t('dkim_on', { s: sd.sel });
  const route = val('troute') || 'direct';
  let spf = evalSPF(sd), dkim = evalDKIM(sd, $('tdkim').checked), arc = null;
  if (route !== 'direct') {
    const orig = !sd.attacker && (spf.r === 'pass' || dkim.r === 'pass');
    const f = evalSPF({ via: [], ip: '192.0.2.25' });
    spf = (f.r === 'none' || f.r === 'permerror') ? f : { r: f.r, why: t('why_spf_fwd') + ' ' + f.why };
    if (route !== 'fwd' && dkim.r === 'pass') dkim = { r: 'fail', why: t('why_dkim_broken') };
    arc = route === 'arc' ? (orig ? { r: 'pass', why: t('why_arc_pass') } : { r: 'fail', why: t('why_arc_origfail') }) : { r: 'none', why: t('why_arc_na') };
  }
  const dm = txt('_dmarc').filter(v => /^v=DMARC1/i.test(v));
  let dres, final, tone;
  if (dm.length === 1) {
    const p = (Object.fromEntries(tagMap(dm[0])).p || 'none').toLowerCase();
    if (spf.r === 'pass' || dkim.r === 'pass') { dres = { r: 'pass', why: t('why_dmarc_pass') }; final = 'res_inbox'; }
    else { dres = { r: 'fail', why: t('why_dmarc_fail', { p }) }; final = p === 'reject' ? 'res_reject' : p === 'quarantine' ? 'res_spam' : sd.attacker ? 'res_risk' : 'res_maybe'; }
  } else {
    dres = { r: 'none', why: t('why_dmarc_none') };
    final = (spf.r === 'pass' || dkim.r === 'pass') ? 'res_inbox' : spf.r === 'fail' ? 'res_maybe' : sd.attacker ? 'res_risk' : 'res_maybe';
  }
  if (arc && arc.r === 'pass' && final !== 'res_inbox') { dres.why += ' ' + t('why_dmarc_arc'); final = 'res_inbox'; }
  if (sd.attacker) tone = final === 'res_reject' || final === 'res_spam' ? 'good' : final === 'res_maybe' ? 'warn' : 'bad';
  else tone = final === 'res_inbox' ? 'good' : final === 'res_maybe' ? 'warn' : 'bad';
  const gate = (k, g) => `<div class="gate"><b>${k}</b><span class="res ${g.r}">${esc(tp('r_' + g.r))}</span><span class="why">${g.why}</span></div>`;
  $('gates').innerHTML = `<div class="gates">${gate('SPF', spf)}${gate('DKIM', dkim)}${arc ? gate('ARC', arc) : ''}${gate('DMARC', dres)}</div>
    <div class="final ${tone}"><small>${esc(tp('gate_result'))}</small>${esc(tp(final))}</div>
    <p class="hint">${esc(tp('align_note'))}</p>${arc ? `<p class="hint">${esc(tp('arc_note'))}</p>` : ''}`;
}

function renderSim() {
  $('simMsg').textContent = S.msg ? (S.msg.replaced ? tp('sim_replaced') + ' ' : '') + tp('sim_added').replace('{n}', 3) : '';
  renderZone(); renderDiag(); renderTest();
}
function simRefresh() { renderDiag(); renderTest(); save(); }

function importGenerated() {
  const recs = [genSPF(), genDKIM(), genDMARC()];
  let msg = false;
  const spfIdx = S.zone.findIndex(r => r.type === 'TXT' && effHost(r.host) === '@' && /^v=spf1/i.test(unquote(r.value)));
  if (spfIdx >= 0) { S.zone[spfIdx].value = recs[0].value; msg = true; recs.shift(); }
  for (const r of recs) {
    const i = S.zone.findIndex(z => z.type === 'TXT' && effHost(z.host) === r.host);
    if (i >= 0) S.zone[i].value = r.value; else S.zone.push({ host: r.host, type: 'TXT', value: r.value, ttl: 3600 });
  }
  S.msg = { replaced: !!msg };
}


/* ---------- ② 鍵の生成（WebCrypto・秘密鍵は保存しない） ---------- */
let K = null;
const ym = () => { const n = new Date(); return `${n.getFullYear()}${String(n.getMonth() + 1).padStart(2, '0')}`; };
const defSel = () => (val('kpur') === 'arc' ? 'arc' : 's') + ym();
const b64 = buf => { let s = ''; for (const c of new Uint8Array(buf)) s += String.fromCharCode(c); return btoa(s); };
const pem = (b, label) => `-----BEGIN ${label}-----\n${b.match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
const algLabel = a => tp('kg_' + a);

function keyNotes() {
  const a = val('kalg') || 'rsa2048', n = [];
  if (a === 'rsa1024') n.push(['warn', t('kg_1024_note')]);
  if (a === 'rsa4096') n.push(['info', t('kg_4096_note')]);
  if (a === 'ed25519') n.push(['info', t('kg_ed_note')]);
  if (val('kpur') === 'arc') { n.push(['info', t('kg_arc_note')]); n.push(['warn', t('kg_arc_status')]); }
  $('kgNote').innerHTML = li(n);
  $('ksel').placeholder = defSel();
}
function sslCmd(a, sel) {
  return (a === 'ed25519'
    ? `openssl genpkey -algorithm ED25519 -out ${sel}.private\nopenssl pkey -in ${sel}.private -pubout -outform DER | tail -c 32 | openssl base64 -A`
    : `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:${a.slice(3)} -out ${sel}.private\nopenssl pkey -in ${sel}.private -pubout -outform DER | openssl base64 -A`) + `\nchmod 600 ${sel}.private`;
}
function serverConf(k) {
  const d = k.dom, s = k.sel;
  return k.pur === 'arc'
    ? `# OpenARC — /etc/openarc.conf\nDomain    ${d}\nSelector  ${s}\nKeyFile   /etc/openarc/keys/${s}.private\nMode      sv`
    : `# OpenDKIM — /etc/opendkim/KeyTable\n${s}._domainkey.${d} ${d}:${s}:/etc/opendkim/keys/${d}/${s}.private\n\n# /etc/opendkim/SigningTable\n*@${d} ${s}._domainkey.${d}`;
}
const block = (title, body) => `<div class="kblock"><h4>${esc(title)}</h4><pre class="keypre">${esc(body)}</pre>${cpb(body)}</div>`;

function renderKey() {
  keyNotes();
  const out = $('kOut'), a = val('kalg') || 'rsa2048', sel = String(val('ksel') || '').trim() || defSel();
  if (!K) { out.innerHTML = `<p class="hint">${esc(tp('kg_empty'))}</p>${block(tp('kg_openssl'), sslCmd(a, sel))}`; return; }
  if (K.err) { out.innerHTML = `${li([['err', t('kg_unsupported', { x: algLabel(K.err) })]])}${block(tp('kg_openssl'), sslCmd(K.err, sel))}`; return; }
  const value = `v=DKIM1; k=${K.k}; p=${K.p}`, notes = [];
  if (K.k === 'rsa') notes.push(keyNote(K.p.length));
  if (value.length > 255) notes.push(['info', t('g_long', { n: value.length })]);
  if (K.pur === 'arc') notes.push(['info', t('kg_arc_note')]);
  const top = (() => { try { return window.self === window.top; } catch (e) { return false; } })();
  out.innerHTML = recordCard(K.pur === 'arc' ? 'ARC' : 'DKIM', { host: `${K.sel}._domainkey`, value, notes })
    + (K.pur === 'dkim' ? `<p class="line" style="margin-top:14px"><button class="btn" type="button" id="kUse">${esc(tp('kg_use'))}</button></p>` : '')
    + `<div class="kblock"><h4>${esc(tp('kg_private'))}</h4><pre class="keypre">${esc(K.priv)}</pre><p class="line">${cpb(K.priv)}${top ? `<button class="btn ghost" type="button" id="kDl">${esc(tp('kg_dl'))}</button>` : ''}</p>${li([['warn', t('kg_warn')]])}</div>`
    + block(tp('kg_public'), K.pub)
    + block(tp('kg_conf'), serverConf(K))
    + block(tp('kg_openssl'), sslCmd(K.alg, K.sel));
}

async function generateKey() {
  const alg = val('kalg') || 'rsa2048', pur = val('kpur') || 'dkim', sel = String(val('ksel') || '').trim() || defSel(), btn = $('kgen');
  btn.disabled = true; btn.textContent = tp('kg_working');
  try {
    let kp, p, k;
    if (alg === 'ed25519') {
      kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      p = b64(await crypto.subtle.exportKey('raw', kp.publicKey)); k = 'ed25519';     // RFC 8463: 生の32バイト
    } else {
      kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: +alg.slice(3), publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
      p = b64(await crypto.subtle.exportKey('spki', kp.publicKey)); k = 'rsa';
    }
    K = { alg, pur, sel, dom: dom(), k, p,
      pub: pem(b64(await crypto.subtle.exportKey('spki', kp.publicKey)), 'PUBLIC KEY'),
      priv: pem(b64(await crypto.subtle.exportKey('pkcs8', kp.privateKey)), 'PRIVATE KEY') };
  } catch (e) { K = { err: alg }; }
  btn.disabled = false; btn.textContent = tp('kg_btn');
  renderKey();
}

/* ---------- ④ チェック ---------- */
function renderChk() {
  const r = lint($('raw').value), d = dom(), s = String(val('csel') || '').trim() || 'default';
  $('chkOut').innerHTML = `<h3>${esc(tp('chk_result'))}${r.kind ? ' — ' + r.kind : ''}</h3>${verdict(r.lv)}${li(r.n)}
    ${r.rows.length ? `<div class="scroll"><table class="ref"><thead><tr><th>${esc(tp('col_term'))}</th></tr></thead><tbody>${r.rows.map(x => `<tr><td class="k">${esc(x)}</td></tr>`).join('')}</tbody></table></div>` : ''}
    <details open><summary>${esc(tp('cmds'))}</summary>${cmds([d, `${s}._domainkey.${d}`, `_dmarc.${d}`])}</details>`;
}

async function fetchTXT(name) {
  try {
    const r = await fetch('api/dns.php?type=TXT&name=' + encodeURIComponent(name), { cache: 'no-store' });
    if (r.ok) { const j = await r.json(); if (j && j.ok) return { via: 'PHP (api/dns.php)', list: j.records }; }
  } catch (e) {}
  try {
    const r = await fetch('https://dns.google/resolve?type=TXT&name=' + encodeURIComponent(name));
    const j = await r.json();
    return { via: 'Google Public DNS', list: (j.Answer || []).filter(a => a.type === 16).map(a => unquote(a.data)) };
  } catch (e) {}
  return null;
}

async function liveLookup() {
  const d = dom(), s = String(val('csel') || '').trim() || 'default', out = $('liveOut');
  out.innerHTML = `<p class="hint">${esc(tp('chk_loading'))}</p>`;
  const names = [[d, /^v=spf1/i], [`${s}._domainkey.${d}`, /./], [`_dmarc.${d}`, /^v=DMARC1/i]];
  const res = [];
  for (const [n, re] of names) {
    const r = await fetchTXT(n);
    if (!r) { out.innerHTML = `<ul class="notes"><li class="warn">${esc(tp('chk_unavail'))}</li></ul>`; return; }
    res.push([n, r.via, r.list.filter(x => re.test(x))]);
  }
  out.innerHTML = `<p class="hint">${t('chk_via', { s: res[0][1] }).replace(/<\/?code>/g, '')}</p>` + res.map(([n, , l]) => `<div class="drec"><p style="margin:0"><code>${esc(n)}</code></p>${
    l.length ? l.map(v => { const r = lint(v); return `<p class="line" style="margin:6px 0">${verdict(r.lv)} <code>${esc(v.length > 90 ? v.slice(0, 90) + '…' : v)}</code></p>${li(r.n)}`; }).join('') : `<ul class="notes"><li class="err">${esc(tp('chk_notfound'))}</li></ul>`}</div>`).join('');
}

/* ---------- ⑤ 解説 ---------- */
function arcExample() {
  const d = dom(), s = 'arc' + ym();
  return `ARC-Seal: i=1; a=rsa-sha256; cv=none; d=lists.example.net; s=${s};
        t=1765929600; b=Kq3vT0…
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed;
        d=lists.example.net; s=${s}; h=from:to:subject:date;
        bh=47DEQpj8…; b=Hn5xQa…
ARC-Authentication-Results: i=1; lists.example.net;
        spf=pass smtp.mailfrom=${d};
        dkim=pass header.d=${d};
        dmarc=pass header.from=${d}`;
}
function renderHelp() {
  const R = D.ref, mk = { o: '〇', p: '△', x: '×' };
  const refTable = rows => `<div class="scroll"><table class="ref stack"><thead><tr><th>${esc(tp('col_term'))}</th><th>${esc(tp('col_mean'))}</th></tr></thead><tbody>${
    rows.map(r => `<tr><td class="k">${esc(L(r.k))}</td><td>${esc(L(r))}</td></tr>`).join('')}</tbody></table></div>`;
  $('v-help').innerHTML = `
  <nav class="jump scroll">${['flow', 'threat', 'spf', 'dkim', 'dmarc', 'arc', 'steps'].map(k => `<a href="#h-${k}">${esc(tp('h_' + k))}</a>`).join('')}</nav>
  <h2 id="h-flow">${esc(tp('h_flow'))}</h2>
  <div class="flow">${D.flow.map(f => `<div><b>${f.t}</b>${esc(L(f))}</div>`).join('')}</div>
  <h2 id="h-threat">${esc(tp('h_threat'))}</h2>
  <p class="legend">${['o', 'p', 'x'].map(k => `<span><b class="${k}">${mk[k]}</b> ${esc(tp('mk_' + k))}</span>`).join('')}</p>
  <div class="scroll"><table class="ref stack"><thead><tr><th>${esc(tp('col_threat'))}</th><th>${esc(tp('col_side'))}</th><th>${esc(tp('col_desc'))}</th><th class="mk">SPF</th><th class="mk">DKIM</th><th class="mk">DMARC</th><th class="mk">ARC</th></tr></thead><tbody>${
    D.threats.map(x => `<tr><td>${esc(L(x.name))}${x.name.en ? `<span class="en" lang="en">${esc(x.name.en)}</span>` : ''}</td><td>${esc(tp('side_' + x.side))}</td><td>${esc(L(x.desc))}</td>${x.m.map(k => `<td class="mk ${k}">${mk[k]}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
  <h2 id="h-spf">${esc(tp('h_spf'))}</h2>${refTable(R.spf)}
  <h3>${esc(tp('h_rules'))}</h3><ul class="steps">${R.spf_rules.map(r => `<li>${esc(L(r))}</li>`).join('')}</ul>
  <h2 id="h-dkim">${esc(tp('h_dkim'))}</h2>${refTable(R.dkim)}
  <h2 id="h-dmarc">${esc(tp('h_dmarc'))}</h2>${refTable(R.dmarc)}
  <h2 id="h-arc">${esc(tp('h_arc'))}</h2><p>${esc(L(D.arc.intro))}</p>
  <h3>${esc(tp('h_arc_role'))}</h3><ol class="steps">${D.arc.roles.map(r => `<li>${esc(L(r))}</li>`).join('')}</ol>
  <h3>${esc(tp('h_arc_hdr'))}</h3>${refTable(D.arc.headers)}
  <h3>${esc(tp('h_arc_ex'))}</h3><pre>${esc(arcExample())}</pre>
  <h3>${esc(tp('h_arc_who'))}</h3><ul class="steps">${D.arc.who.map(r => `<li>${esc(L(r))}</li>`).join('')}</ul>
  <h3>${esc(tp('h_arc_status'))}</h3>${li(D.arc.status.map((r, i, a) => [i === a.length - 1 ? 'warn' : 'info', esc(L(r))]))}
  <h2 id="h-steps">${esc(tp('h_steps'))}</h2><ol class="steps">${D.steps.map(s => `<li>${esc(L(s))}</li>`).join('')}</ol>`;
  for (const c of document.querySelectorAll('#v-help .stack td')) { let i = 0, p = c; while ((p = p.previousElementSibling)) i += p.colSpan; c.dataset.l = c.closest('table').rows[0].cells[i]?.textContent || ''; }
}

/* ---------- routing / events ---------- */
function show(tab) {
  S.tab = tab;
  for (const b of document.querySelectorAll('.tabs button')) b.setAttribute('aria-selected', b.dataset.t === tab);
  for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== 'v-' + tab;
  renderTab(); save();
}
function renderTab() {
  if (S.tab === 'make') renderMake();
  else if (S.tab === 'key') renderKey();
  else if (S.tab === 'sim') renderSim();
  else if (S.tab === 'chk') renderChk();
  else renderHelp();
}
function renderAll() { applyStatic(); renderProviders(); restoreForm(); renderTab(); }

function bind() {
  document.querySelector('.langs').addEventListener('click', e => {
    const b = e.target.closest('.lang'); if (!b) return;
    S.lang = b.dataset.lang; save(); renderAll();
  });
  document.querySelector('.tabs').addEventListener('click', e => { const b = e.target.closest('button'); if (b) show(b.dataset.t); });

  // 作成フォーム・ドメイン・チェック欄
  const onForm = e => {
    const el = e.target; if (!el.id || el.closest('#zone')) return;
    S.f[el.id] = el.type === 'checkbox' ? el.checked : el.value;
    if (el.id.startsWith('pv-')) { const w = $('hw-' + el.id.slice(3)); if (w) w.hidden = !el.checked; }
    if (el.id === 'tsender' || el.id === 'tdkim' || el.id === 'troute') { renderTest(); save(); return; }
    if (el.id === 'kpur' || el.id === 'kalg' || el.id === 'ksel') { save(); keyNotes(); if (!K) renderKey(); return; }
    save();
    if (el.id === 'domain') { renderTab(); return; }
    if (S.tab === 'make') renderMake(); else if (S.tab === 'chk') renderChk(); else if (S.tab === 'sim') simRefresh();
  };
  document.addEventListener('input', onForm);
  document.addEventListener('change', onForm);

  $('sampleKey').addEventListener('click', () => { $('pub').value = S.f.pub = sampleKey(); save(); renderMake(); });
  $('toSim').addEventListener('click', () => { importGenerated(); save(); show('sim'); window.scrollTo({ top: 0 }); });

  // DNS 画面
  $('zone').addEventListener('input', e => {
    const tr = e.target.closest('tr[data-r]'), k = e.target.dataset.k; if (!tr || !k) return;
    const r = S.zone[+tr.dataset.r]; r[k] = k === 'ttl' ? +e.target.value : e.target.value;
    if (k === 'type' || k === 'host') { const d = dom(), h = r.host.toLowerCase(); tr.className = (r.type === 'SPF' || (!h.endsWith('.') && (h === d || h.endsWith('.' + d)))) ? 'bad' : ''; }
    simRefresh();
  });
  $('zone').addEventListener('change', e => { if (e.target.dataset.k === 'type') { S.zone[+e.target.closest('tr').dataset.r].type = e.target.value; simRefresh(); } });
  $('zone').addEventListener('click', e => { const b = e.target.closest('[data-del]'); if (!b) return; S.zone.splice(+b.dataset.del, 1); renderSim(); save(); });
  $('simAdd').addEventListener('click', () => { S.zone.push({ host: '@', type: 'TXT', value: '', ttl: 3600 }); renderSim(); save(); const ins = $('zone').querySelectorAll('tr[data-r] input[data-k=value]'); ins[ins.length - 1]?.focus(); });
  $('simImport').addEventListener('click', () => { importGenerated(); renderSim(); save(); });
  $('simReset').addEventListener('click', () => { S.zone = structuredClone(D.sampleZone); S.msg = null; renderSim(); save(); });
  $('simClear').addEventListener('click', () => { S.zone = []; S.msg = null; renderSim(); save(); });

  $('live').addEventListener('click', liveLookup);

  // 鍵の生成
  $('toKey').addEventListener('click', () => { show('key'); window.scrollTo({ top: 0 }); });
  $('kgen').addEventListener('click', generateKey);
  $('kOut').addEventListener('click', e => {
    if (e.target.id === 'kUse' && K && !K.err) {
      Object.assign(S.f, { sel: K.sel, pub: K.p, kty: K.k }); restoreForm(); save(); show('make');
      $('o-dkim').scrollIntoView({ block: 'start' });
    }
    if (e.target.id === 'kDl' && K && !K.err) {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([K.priv], { type: 'application/x-pem-file' }));
      a.download = K.sel + '.private'; document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    }
  });

  // コピー
  document.addEventListener('click', async e => {
    const b = e.target.closest('.cp'); if (!b) return;
    try { await navigator.clipboard.writeText(b.dataset.c); b.textContent = tp('copied'); }
    catch (err) {
      const c = b.closest('dd,details,.cmd,p')?.querySelector('code,pre') || b.parentElement;
      const r = document.createRange(); r.selectNodeContents(c); const s = getSelection(); s.removeAllRanges(); s.addRange(r);
      b.textContent = tp('selected');
    }
    b.classList.add('ok'); setTimeout(() => { b.textContent = tp(b.dataset.k); b.classList.remove('ok'); }, 1400);
  });
}

/* ---------- start ---------- */
async function start() {
  load();
  try { const r = await fetch('data.json', { cache: 'no-cache' }); D = await r.json(); }
  catch (e) { $('loadErr').hidden = false; return; }
  if (!D.ui[S.lang]) S.lang = 'ja';
  if (!Array.isArray(S.zone)) S.zone = structuredClone(D.sampleZone);
  if (!Object.keys(S.f).length) S.f = { 'pv-xserver': true, 'host-xserver': 'sv1234.xserver.jp', 'pv-gws': true, sel: 'google', csel: 'google', pub: sampleKey() };
  bind(); renderAll(); show(S.tab || 'make');
}
start();
})();
