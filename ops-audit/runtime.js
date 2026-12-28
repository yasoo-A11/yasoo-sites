(() => {
  const calcs = {}, draws = [], ons = [], raw = window.DATA; delete window.DATA;
  let P = {day: '', q: '', show: ''}, cache = new Map();
  const val = (id) => { if (!calcs[id]) return raw[id] || []; if (!cache.has(id)) cache.set(id, calcs[id].fn(...calcs[id].inputs.map(val))); return cache.get(id); };
  const go = (n, f) => document.querySelectorAll('[data-draw="' + n + '"]').forEach((e) => { if (e.closest('[hidden]')) return; try { f(e); } catch (x) { console.error('draw ' + n, x); } });
  const run = () => { cache = new Map(); ons.forEach((f) => f()); draws.forEach(([n, f]) => go(n, f)); };
  window.dash = {
    data: (id) => { try { return {status: 'ok', data: val(id)}; } catch (e) { console.error('calc ' + id, e); return {status: 'error', data: null}; } },
    calc: (id, o) => { calcs[id] = o; }, params: () => ({...P}), setParams: (p) => { P = {...P, ...p}; run(); }, setLink: () => {}, colors: ['#2f8f7b'],
    draw: (n, f) => { if (!f) { const d = draws.find((x) => x[0] === n); if (d) go(n, d[1]); return; } draws.push([n, f]); go(n, f); },
    onData: (f) => { ons.push(f); f(); }
  };
  new MutationObserver((m) => { if (m.some((x) => x.target.matches('.page'))) draws.forEach(([n, f]) => go(n, f)); }).observe(document, {subtree: true, attributes: true, attributeFilter: ['hidden']});
  let w = innerWidth, t; addEventListener('resize', () => { if (innerWidth === w) return; w = innerWidth; clearTimeout(t); t = setTimeout(run, 150); });
})();
