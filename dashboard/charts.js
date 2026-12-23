(function () {
  'use strict';

  const nf = new Intl.NumberFormat('es-AR');
  const cf = new Intl.NumberFormat('es-AR', { notation: 'compact', maximumFractionDigits: 1 });

  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtNum(value) {
    return nf.format(Number(value) || 0);
  }

  function niceTickMax(max) {
    if (!Number.isFinite(max) || max <= 0) return 4;
    const raw = max / 4;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const norm = raw / mag;
    let step;
    if (norm <= 1) step = 1;
    else if (norm <= 2) step = 2;
    else if (norm <= 5) step = 5;
    else step = 10;
    step *= mag;
    return step * 4;
  }

  function renderBarList(container, items, opts) {
    if (!container) return;
    const options = opts || {};
    const list = (items || []).filter((it) => Number(it.value) > 0);
    if (!list.length) {
      container.innerHTML = '<div class="empty">Sin datos para mostrar</div>';
      return;
    }
    const max = Math.max(...list.map((it) => Number(it.value) || 0), 1);
    container.innerHTML = list
      .map((it) => {
        const value = Number(it.value) || 0;
        const pct = Math.max(2, (value / max) * 100);
        const tone = it.tone ? ` tone-${esc(it.tone)}` : '';
        const label = it.title || it.label;
        return `<div class="bar-row">
          <div class="bar-head">
            <span class="bar-label" title="${esc(label)}">${esc(it.label)}</span>
            <span class="bar-value">${esc(it.display ?? fmtNum(value))}</span>
          </div>
          <div class="bar-track"><div class="bar-fill${tone}" style="width:${pct.toFixed(2)}%"></div></div>
        </div>`;
      })
      .join('');
  }

  function renderTimeline(container, days, values, opts) {
    if (!container) return;
    const options = opts || {};
    const label = options.label || 'Eventos';
    const color = options.color || '#38bdf8';
    if (!days || !days.length || !values) {
      container.innerHTML = '<div class="empty">Sin datos en el rango seleccionado</div>';
      return;
    }
    const W = 760;
    const H = 260;
    const m = { top: 16, right: 14, bottom: 34, left: 56 };
    const plotW = W - m.left - m.right;
    const plotH = H - m.top - m.bottom;
    const maxVal = Math.max(...values.map((v) => Number(v) || 0), 0);
    const tickMax = niceTickMax(maxVal);
    const n = days.length;
    const slot = plotW / n;
    const barW = Math.max(1.5, Math.min(22, slot * 0.62));

    const parts = [];
    parts.push(`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}" preserveAspectRatio="xMidYMid meet">`);
    parts.push('<g class="chart-grid">');
    for (let t = 0; t <= 4; t++) {
      const y = m.top + (plotH * t) / 4;
      const val = tickMax * (1 - t / 4);
      parts.push(`<line x1="${m.left}" y1="${y.toFixed(1)}" x2="${W - m.right}" y2="${y.toFixed(1)}"></line>`);
      parts.push(`<text x="${m.left - 8}" y="${(y + 3).toFixed(1)}" text-anchor="end">${esc(cf.format(Math.round(val)))}</text>`);
    }
    parts.push('</g>');
    parts.push('<g class="chart-axis">');
    const step = Math.max(1, Math.ceil(n / 8));
    for (let i = 0; i < n; i++) {
      if (i % step !== 0 && i !== n - 1) continue;
      const day = String(days[i]);
      const pretty = day.length >= 10 ? `${day.slice(8, 10)}/${day.slice(5, 7)}` : day;
      const x = m.left + slot * i + slot / 2;
      parts.push(`<text x="${x.toFixed(1)}" y="${H - 12}" text-anchor="middle">${esc(pretty)}</text>`);
    }
    parts.push('</g>');
    parts.push('<g>');
    for (let i = 0; i < n; i++) {
      const v = Number(values[i]) || 0;
      if (v <= 0) continue;
      const h = Math.max(2, (v / tickMax) * plotH);
      const x = m.left + slot * i + (slot - barW) / 2;
      const y = m.top + plotH - h;
      parts.push(
        `<rect class="chart-bar" x="${x.toFixed(2)}" y="${y.toFixed(2)}" width="${barW.toFixed(2)}" height="${h.toFixed(2)}" rx="3" fill="${esc(color)}" fill-opacity="0.88"><title>${esc(days[i])} — ${esc(label)}: ${esc(fmtNum(v))}</title></rect>`
      );
    }
    parts.push('</g>');
    if (maxVal === 0) {
      parts.push(`<text x="${m.left + plotW / 2}" y="${m.top + plotH / 2}" text-anchor="middle" fill="#657792" font-size="13">Sin actividad en el rango</text>`);
    }
    parts.push('</svg>');
    container.innerHTML = parts.join('');
  }

  function renderHeatmap(container, days, matrix, opts) {
    if (!container) return;
    const options = opts || {};
    const rgb = options.rgb || '56,189,248';
    const label = options.label || 'eventos';
    if (!days || !days.length || !matrix || !matrix.length) {
      container.innerHTML = '<div class="empty">Sin datos para el mapa de calor</div>';
      return;
    }
    let max = 0;
    for (const row of matrix) {
      for (const v of row) {
        const n = Number(v) || 0;
        if (n > max) max = n;
      }
    }
    const cells = [];
    cells.push('<div class="heatmap-scroll"><div class="heatmap-grid" role="grid" aria-label="Mapa de calor por día y hora">');
    cells.push('<div></div>');
    for (let h = 0; h < 24; h++) {
      cells.push(`<div class="heatmap-hour">${h < 10 ? '0' + h : h}</div>`);
    }
    for (let d = 0; d < days.length; d++) {
      const day = String(days[d]);
      const pretty = day.length >= 10 ? `${day.slice(8, 10)}/${day.slice(5, 7)}` : day;
      cells.push(`<div class="heatmap-day" title="${esc(day)}">${esc(pretty)}</div>`);
      const row = matrix[d] || [];
      for (let h = 0; h < 24; h++) {
        const v = Number(row[h]) || 0;
        const alpha = v <= 0 ? 0.05 : 0.14 + 0.86 * Math.pow(v / Math.max(max, 1), 0.55);
        const bg = v <= 0 ? 'rgba(148,163,184,0.06)' : `rgba(${rgb},${alpha.toFixed(3)})`;
        const title = `${day} ${String(h).padStart(2, '0')}:00 — ${fmtNum(v)} ${label}`;
        cells.push(`<div class="heat-cell" style="background:${bg}" title="${esc(title)}"></div>`);
      }
    }
    cells.push('</div></div>');
    cells.push(`<div class="heatmap-legend"><span>Menos</span><span class="heatmap-gradient"></span><span>Más</span><strong>máx. ${esc(fmtNum(max))} ${esc(label)}/hora</strong></div>`);
    container.innerHTML = cells.join('');
  }

  function renderDonut(container, items, opts) {
    if (!container) return;
    const options = opts || {};
    const list = (items || []).filter((it) => Number(it.value) > 0);
    const total = list.reduce((sum, it) => sum + (Number(it.value) || 0), 0);
    if (!list.length || total <= 0) {
      container.innerHTML = '<div class="empty">Sin datos</div>';
      return;
    }
    const size = 150;
    const cx = 75;
    const cy = 75;
    const r = 52;
    const sw = 15;
    const circ = 2 * Math.PI * r;
    let offset = 0;
    const circles = [];
    circles.push(`<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(148,163,184,0.13)" stroke-width="${sw}"></circle>`);
    for (const it of list) {
      const value = Number(it.value) || 0;
      const len = (value / total) * circ;
      const color = it.color || '#38bdf8';
      circles.push(
        `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${esc(color)}" stroke-width="${sw}" stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})"><title>${esc(it.label)}: ${esc(fmtNum(value))}</title></circle>`
      );
      offset += len;
    }
    const center = cf.format(total);
    const legend = list
      .map((it) => {
        const value = Number(it.value) || 0;
        const pct = ((value / total) * 100).toFixed(1).replace('.', ',');
        return `<div class="donut-legend-item"><span class="donut-dot" style="background:${esc(it.color || '#38bdf8')}"></span><span>${esc(it.label)}</span><strong>${esc(fmtNum(value))} · ${pct}%</strong></div>`;
      })
      .join('');
    container.innerHTML = `<div class="donut-wrap">
      <svg class="donut-svg" viewBox="0 0 ${size} ${size}" role="img" aria-label="${esc(options.centerLabel || 'Distribución')}">
        ${circles.join('')}
        <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="#e8eef9" font-size="17" font-weight="700">${esc(center)}</text>
        <text x="${cx}" y="${cy + 15}" text-anchor="middle" fill="#93a7c4" font-size="9.5" text-transform="uppercase">${esc(options.centerLabel || 'total')}</text>
      </svg>
      <div class="donut-legend">${legend}</div>
    </div>`;
  }

  window.Charts = {
    renderBarList,
    renderTimeline,
    renderHeatmap,
    renderDonut,
    fmtNum,
    esc,
  };
})();
