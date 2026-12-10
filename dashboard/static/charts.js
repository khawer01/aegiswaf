/* Tiny dependency-free SVG chart library for AegisWAF */
const Charts = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const tip = () => document.getElementById("tip");
  function showTip(e, html) { const t = tip(); t.innerHTML = html; t.classList.remove("hidden"); t.style.left = (e.clientX + 14) + "px"; t.style.top = (e.clientY + 14) + "px"; }
  function hideTip() { tip().classList.add("hidden"); }
  const fmt = n => n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n);

  /* stacked area chart: series = [{key,color,label}] data=[{t, key:val}] */
  function area(el, data, series, opts = {}) {
    const W = el.clientWidth || 600, H = opts.height || 240, pad = { l: 38, r: 10, t: 10, b: 24 };
    const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    const totals = data.map(d => series.reduce((s, k) => s + (d[k.key] || 0), 0));
    const max = Math.max(4, ...totals) * 1.15;
    const x = i => pad.l + (data.length < 2 ? 0 : i * iw / (data.length - 1));
    const y = v => pad.t + ih - v / max * ih;
    let svg = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><defs>`;
    series.forEach(s => svg += `<linearGradient id="ga-${s.key}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${s.color}" stop-opacity=".55"/><stop offset="1" stop-color="${s.color}" stop-opacity=".03"/></linearGradient>`);
    svg += `</defs>`;
    for (let i = 0; i <= 4; i++) { const v = max * i / 4, yy = y(v); svg += `<line x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}" stroke="#18233b" stroke-dasharray="3 4"/><text x="${pad.l - 8}" y="${yy + 4}" fill="#5b6a82" font-size="10.5" text-anchor="end">${fmt(Math.round(v))}</text>`; }
    const base = data.map(() => 0);
    series.forEach(s => {
      const top = data.map((d, i) => base[i] + (d[s.key] || 0));
      let p = `M${x(0)},${y(top[0])}`;
      for (let i = 1; i < data.length; i++) { const cx = (x(i - 1) + x(i)) / 2; p += ` C${cx},${y(top[i - 1])} ${cx},${y(top[i])} ${x(i)},${y(top[i])}`; }
      let back = `L${x(data.length - 1)},${y(base[data.length - 1])}`;
      for (let i = data.length - 2; i >= 0; i--) { const cx = (x(i + 1) + x(i)) / 2; back += ` C${cx},${y(base[i + 1])} ${cx},${y(base[i])} ${x(i)},${y(base[i])}`; }
      svg += `<path d="${p} ${back} Z" fill="url(#ga-${s.key})"/><path d="${p}" fill="none" stroke="${s.color}" stroke-width="2"/>`;
      top.forEach((v, i) => base[i] = v);
    });
    const step = Math.max(1, Math.floor(data.length / 6));
    data.forEach((d, i) => { if (i % step === 0) { const dt = new Date(d.t * 1000); const lbl = opts.window > 86400 ? `${dt.getMonth() + 1}/${dt.getDate()}` : dt.toTimeString().slice(0, 5); svg += `<text x="${x(i)}" y="${H - 6}" fill="#5b6a82" font-size="10.5" text-anchor="middle">${lbl}</text>`; } });
    svg += `<rect class="hov" x="${pad.l}" y="${pad.t}" width="${iw}" height="${ih}" fill="transparent"/><line class="vl" x1="0" x2="0" y1="${pad.t}" y2="${pad.t + ih}" stroke="#36e2c4" stroke-opacity=".5" visibility="hidden"/></svg>`;
    el.innerHTML = svg;
    const r = el.querySelector(".hov"), vl = el.querySelector(".vl");
    r.addEventListener("mousemove", e => {
      const bb = el.querySelector("svg").getBoundingClientRect(); const i = Math.round((e.clientX - bb.left - pad.l) / iw * (data.length - 1));
      const d = data[Math.max(0, Math.min(data.length - 1, i))]; if (!d) return;
      vl.setAttribute("x1", x(i)); vl.setAttribute("x2", x(i)); vl.setAttribute("visibility", "visible");
      showTip(e, `<b>${new Date(d.t * 1000).toLocaleTimeString()}</b><br>` + series.map(s => `<span style="color:${s.color}">●</span> ${s.label}: ${d[s.key] || 0}`).join("<br>"));
    });
    r.addEventListener("mouseleave", () => { hideTip(); vl.setAttribute("visibility", "hidden"); });
  }

  /* donut: items=[{label,value,color}] */
  function donut(el, items, opts = {}) {
    const S = opts.size || 190, R = S / 2 - 8, r = R - (opts.thick || 22), cx = S / 2, cy = S / 2;
    const total = items.reduce((s, i) => s + i.value, 0);
    let svg = `<svg width="${S}" height="${S}" viewBox="0 0 ${S} ${S}">`;
    if (!total) { svg += `<circle cx="${cx}" cy="${cy}" r="${(R + r) / 2}" fill="none" stroke="#141e33" stroke-width="${R - r}"/>`; }
    let a0 = -Math.PI / 2;
    items.forEach((it, k) => {
      const a1 = a0 + it.value / total * Math.PI * 2 - (items.length > 1 ? 0.02 : 0);
      const large = a1 - a0 > Math.PI ? 1 : 0;
      const p = (rad, a) => `${cx + rad * Math.cos(a)},${cy + rad * Math.sin(a)}`;
      if (items.length === 1) svg += `<circle data-k="${k}" cx="${cx}" cy="${cy}" r="${(R + r) / 2}" fill="none" stroke="${it.color}" stroke-width="${R - r}"/>`;
      else svg += `<path data-k="${k}" d="M${p(R, a0)} A${R},${R} 0 ${large} 1 ${p(R, a1)} L${p(r, a1)} A${r},${r} 0 ${large} 0 ${p(r, a0)} Z" fill="${it.color}" style="transition:.2s;cursor:pointer"/>`;
      a0 = a1 + 0.02;
    });
    svg += `<text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="#e6edf7" font-size="26" font-weight="700">${fmt(total)}</text><text x="${cx}" y="${cy + 18}" text-anchor="middle" fill="#8a97ad" font-size="11">${opts.label || "total"}</text></svg>`;
    el.innerHTML = svg;
    el.querySelectorAll("[data-k]").forEach(n => {
      const it = items[+n.dataset.k];
      n.addEventListener("mousemove", e => { n.style.opacity = .8; showTip(e, `<span style="color:${it.color}">●</span> ${it.label}: <b>${it.value}</b> (${(it.value / total * 100).toFixed(1)}%)`); });
      n.addEventListener("mouseleave", () => { n.style.opacity = 1; hideTip(); });
    });
  }

  /* semi-circle gauge 0..100 */
  function gauge(el, value, opts = {}) {
    const W = opts.width || 220, H = W * 0.62, cx = W / 2, cy = W / 2 + 4, R = W / 2 - 14;
    const col = value >= 70 ? "#ff4d6d" : value >= 35 ? "#ffb547" : "#36e2c4";
    const a = Math.PI * (1 - Math.min(100, value) / 100);
    const end = `${cx + R * Math.cos(a)},${cy - R * Math.sin(a)}`;
    el.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">
      <defs><linearGradient id="gg" x1="0" x2="1"><stop offset="0" stop-color="#36e2c4"/><stop offset=".5" stop-color="#ffb547"/><stop offset="1" stop-color="#ff4d6d"/></linearGradient></defs>
      <path d="M${cx - R},${cy} A${R},${R} 0 0 1 ${cx + R},${cy}" fill="none" stroke="#141e33" stroke-width="14" stroke-linecap="round"/>
      ${value > 0 ? `<path d="M${cx - R},${cy} A${R},${R} 0 0 1 ${end}" fill="none" stroke="url(#gg)" stroke-width="14" stroke-linecap="round"/>` : ""}
      <circle cx="${cx + R * Math.cos(a)}" cy="${cy - R * Math.sin(a)}" r="7" fill="${col}" stroke="#060a13" stroke-width="3"/>
      <text x="${cx}" y="${cy - 16}" text-anchor="middle" fill="${col}" font-size="30" font-weight="800">${Math.round(value)}</text>
      <text x="${cx}" y="${cy + 2}" text-anchor="middle" fill="#8a97ad" font-size="11">${opts.label || ""}</text></svg>`;
  }

  /* ring percentage */
  function ring(el, pct, color, size = 120, label = "") {
    const r = size / 2 - 9, c = 2 * Math.PI * r;
    el.innerHTML = `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}"><circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="#141e33" stroke-width="10"/>
      <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${c * (1 - pct / 100)}" transform="rotate(-90 ${size / 2} ${size / 2})" style="transition:stroke-dashoffset 1s"/>
      <text x="${size / 2}" y="${size / 2 + 4}" text-anchor="middle" fill="#e6edf7" font-size="${size / 5}" font-weight="800">${pct}%</text>
      <text x="${size / 2}" y="${size / 2 + size / 6}" text-anchor="middle" fill="#8a97ad" font-size="10">${label}</text></svg>`;
  }

  /* horizontal grouped bars: rows=[{label, values:[{v,color,name}]}] max=100 */
  function hbars(el, rows, opts = {}) {
    const max = opts.max || Math.max(1, ...rows.flatMap(r => r.values.map(v => v.v)));
    el.innerHTML = rows.map(r => `<div style="display:grid;grid-template-columns:${opts.lw || 150}px 1fr;gap:12px;align-items:center;margin:9px 0">
      <div style="font-size:12.5px;color:#cfd8e6">${r.label}</div><div style="display:flex;flex-direction:column;gap:4px">
      ${r.values.map(v => `<div style="display:flex;align-items:center;gap:8px"><div class="pbar" style="flex:1"><i style="width:${v.v / max * 100}%;background:${v.color}"></i></div><span style="font-size:11.5px;color:#8a97ad;width:${opts.vw || 48}px;text-align:right">${opts.suffix ? v.v + opts.suffix : v.v}</span></div>`).join("")}
      </div></div>`).join("");
  }

  function spark(values, color, w = 110, h = 36) {
    const max = Math.max(1, ...values);
    const pts = values.map((v, i) => `${i * w / Math.max(1, values.length - 1)},${h - v / max * (h - 4) - 2}`).join(" ");
    return `<svg class="spark" width="${w}" height="${h}"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.6"/></svg>`;
  }

  return { area, donut, gauge, ring, hbars, spark, fmt };
})();
