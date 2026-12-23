(function () {
  'use strict';

  const { renderBarList, renderTimeline, renderHeatmap, renderDonut, fmtNum, esc } = window.Charts;
  const $ = (sel, root) => (root || document).querySelector(sel);
  const nf1 = new Intl.NumberFormat('es-AR', { maximumFractionDigits: 1 });

  // --- etiquetas de dominio ---
  const CATEGORY_META = {
    rce: { label: 'RCE / explotación', tone: 'red' },
    traversal: { label: 'Path traversal', tone: 'red' },
    dotfile: { label: 'Dotfiles / secretos', tone: 'amber' },
    sensitive: { label: 'Rutas sensibles', tone: 'amber' },
    'sensitive-file': { label: 'Archivos sensibles', tone: 'amber' },
    wordpress: { label: 'Sondeo WordPress', tone: 'purple' },
    'admin-scan': { label: 'Sondeo admin', tone: 'purple' },
    'scanner-ua': { label: 'User-agent scanner', tone: 'red' },
    'bad-request': { label: 'Request inválida', tone: 'gray' },
    bot: { label: 'Bot conocido', tone: 'blue' },
    'remote-access': { label: 'Acceso remoto', tone: 'red' },
    database: { label: 'Base de datos', tone: 'purple' },
    'file-sharing': { label: 'Archivos compartidos', tone: 'amber' },
    mail: { label: 'Correo', tone: 'blue' },
    web: { label: 'Web', tone: 'blue' },
    dns: { label: 'DNS', tone: 'green' },
    voip: { label: 'VoIP', tone: 'green' },
    iot: { label: 'IoT', tone: 'amber' },
    management: { label: 'Gestión', tone: 'purple' },
    other: { label: 'Otros', tone: 'gray' },
    'cloudflare-edge': { label: 'Cloudflare edge', tone: 'slate' },
  };

  const F2B_EVENT_META = {
    Ban: { label: 'Ban', tone: 'red' },
    Unban: { label: 'Unban', tone: 'green' },
    RestoreBan: { label: 'Restauración de ban', tone: 'amber' },
    Found: { label: 'Detección (Found)', tone: 'purple' },
    Ignore: { label: 'Ignorada (Ignore)', tone: 'gray' },
    AlreadyBanned: { label: 'Ya baneada', tone: 'amber' },
    Other: { label: 'Otros', tone: 'gray' },
  };

  const ERROR_TYPE_LABELS = {
    upstream_connect_failed: 'Upstream: conexión rechazada',
    upstream_error: 'Error de upstream',
    file_not_found: 'Archivo no encontrado',
    request_too_large: 'Request demasiado grande',
    rate_limit: 'Rate limit',
    forbidden: 'Acceso prohibido',
    tls_error: 'Error TLS',
    rewrite_loop: 'Loop de rewrite',
    user_error: 'Error de usuario',
    other: 'Otros',
  };

  function categoryMeta(tag) {
    if (tag.startsWith('jail:')) {
      const jail = tag.slice(5);
      const tone = jail.includes('rce') ? 'red' : jail.includes('exploit') ? 'amber' : jail === 'sshd' ? 'purple' : 'blue';
      return { label: `jail ${jail}`, tone };
    }
    return CATEGORY_META[tag] || { label: tag, tone: 'blue' };
  }

  function categoryLabel(tag) {
    return categoryMeta(tag).label;
  }

  function tagHtml(tag) {
    const m = categoryMeta(tag);
    return `<span class="tag tone-${esc(m.tone)}">${esc(m.label)}</span>`;
  }

  function tagsHtml(tags, max) {
    const list = tags || [];
    if (!list.length) return '<span class="muted">—</span>';
    const limit = max || list.length;
    const shown = list.slice(0, limit).map(tagHtml).join('');
    const rest = list.length > limit ? `<span class="tag tone-slate">+${list.length - limit}</span>` : '';
    return `<div class="tags">${shown}${rest}</div>`;
  }

  function ipButton(ip) {
    return `<button type="button" class="link-btn" data-ip="${esc(ip)}">${esc(ip)}</button>`;
  }

  function fmtTs(ts) {
    if (!ts) return '—';
    return String(ts).replace('T', ' ').replace(/\.\d+$/, '').slice(0, 19);
  }

  function fmtDateTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('es-AR', { dateStyle: 'short', timeStyle: 'short' });
  }

  function truncate(str, max) {
    const s = String(str ?? '');
    if (s.length <= max) return s;
    return s.slice(0, max - 1) + '…';
  }

  function statusPill(status) {
    const cls = status >= 500 ? '5xx' : status >= 400 ? '4xx' : status >= 300 ? '3xx' : '2xx';
    return `<span class="status-pill status-${cls}">${esc(status)}</span>`;
  }

  function renderTable(el, headers, rows) {
    if (!el) return;
    const head = `<thead><tr>${headers
      .map((h) => `<th class="${esc(h.cls || '')}">${esc(h.label)}</th>`)
      .join('')}</tr></thead>`;
    if (!rows.length) {
      el.innerHTML = `${head}<tbody><tr><td colspan="${headers.length}" class="empty">Sin datos para mostrar</td></tr></tbody>`;
      return;
    }
    const body = rows
      .map((cells) => {
        const tds = cells
          .map((cell) => {
            if (cell === null || cell === undefined) return '<td>—</td>';
            if (typeof cell === 'object' && ('html' in cell || 'cls' in cell)) {
              return `<td class="${esc(cell.cls || '')}">${cell.html ?? '—'}</td>`;
            }
            return `<td>${esc(cell)}</td>`;
          })
          .join('');
        return `<tr>${tds}</tr>`;
      })
      .join('');
    el.innerHTML = `${head}<tbody>${body}</tbody>`;
  }

  // --- metricas del timeline y heatmap ---
  const TIMELINE_METRICS = {
    nginxRequests: { label: 'Nginx: solicitudes', short: 'solicitudes', source: 'nginx', path: 'nginx.requests', color: '#38bdf8' },
    nginxAttacks: { label: 'Nginx: ataques', short: 'ataques', source: 'nginx', path: 'nginx.attacks', color: '#fb7185' },
    nginxErrors: { label: 'Nginx: errores', short: 'errores', source: 'nginx', path: 'nginx.errors', color: '#a78bfa' },
    ufwBlocks: { label: 'UFW: bloqueos', short: 'bloqueos', source: 'ufw', path: 'ufw.blocks', color: '#fbbf24' },
    f2bBans: { label: 'Fail2ban: bans', short: 'bans', source: 'fail2ban', path: 'fail2ban.bans', color: '#f43f5e' },
    f2bUnbans: { label: 'Fail2ban: unbans', short: 'unbans', source: 'fail2ban', path: 'fail2ban.unbans', color: '#34d399' },
  };

  const HEATMAP_METRICS = {
    nginxRequests: { label: 'Nginx: solicitudes', short: 'solicitudes', source: 'nginx', key: 'nginxRequests', rgb: '56,189,248' },
    ufwBlocks: { label: 'UFW: bloqueos', short: 'bloqueos', source: 'ufw', key: 'ufwBlocks', rgb: '251,191,36' },
    f2bBans: { label: 'Fail2ban: bans', short: 'bans', source: 'fail2ban', key: 'fail2banBans', rgb: '251,113,133' },
  };

  const state = {
    data: null,
    ipIndex: new Map(),
    from: null,
    to: null,
    source: 'all',
    timelineMetric: 'nginxRequests',
    heatmapMetric: 'nginxRequests',
    ipQuery: '',
    geoCities: [],
    map: null,
    mapLoadToken: 0,
    cityPopup: null,
  };

  function getDailySeries(path) {
    if (!state.data) return [];
    return path.split('.').reduce((obj, key) => (obj ? obj[key] : undefined), state.data.daily) || [];
  }

  function sumDaily(path) {
    return getDailySeries(path).reduce((sum, v) => sum + (Number(v) || 0), 0);
  }

  function getRange() {
    const days = state.data.daily.days || [];
    if (!days.length) return { start: 0, end: -1, days: [] };
    let start = 0;
    if (state.from) {
      const idx = days.findIndex((d) => d >= state.from);
      start = idx >= 0 ? idx : days.length - 1;
    }
    let end = days.length - 1;
    if (state.to) {
      for (let i = days.length - 1; i >= 0; i--) {
        if (days[i] <= state.to) {
          end = i;
          break;
        }
      }
    }
    if (start > end) {
      const tmp = start;
      start = end;
      end = tmp;
    }
    return { start, end, days: days.slice(start, end + 1) };
  }

  function sumRange(path, range) {
    return getDailySeries(path)
      .slice(range.start, range.end + 1)
      .reduce((sum, v) => sum + (Number(v) || 0), 0);
  }

  function kpiDefs() {
    return [
      {
        key: 'nginxRequests',
        source: 'nginx',
        tone: 'blue',
        label: 'Solicitudes nginx',
        value: (range) => sumRange('nginx.requests', range),
        sub: () => `${fmtNum(state.data.kpis.nginxUniqueIps)} IPs únicas (periodo)`,
      },
      {
        key: 'nginxAttacks',
        source: 'nginx',
        tone: 'red',
        label: 'Solicitudes de ataque',
        value: (range) => sumRange('nginx.attacks', range),
        sub: (range) => {
          const req = sumRange('nginx.requests', range);
          const atk = sumRange('nginx.attacks', range);
          const pct = req ? (atk / req) * 100 : 0;
          return `${nf1.format(pct)}% de requests filtradas`;
        },
      },
      {
        key: 'nginx444',
        source: 'nginx',
        tone: 'amber',
        label: 'Descartadas (444)',
        value: (range) => sumRange('nginx.status444', range),
        sub: () => `${fmtNum(state.data.kpis.nginx5xx)} errores 5xx (periodo)`,
      },
      {
        key: 'nginxErrors',
        source: 'nginx',
        tone: 'purple',
        label: 'Errores de nginx',
        value: (range) => sumRange('nginx.errors', range),
        sub: () => 'logs de error (upstream, probes)',
      },
      {
        key: 'ufwBlocks',
        source: 'ufw',
        tone: 'amber',
        label: 'Bloqueos UFW',
        value: (range) => sumRange('ufw.blocks', range),
        sub: () => `${fmtNum(state.data.kpis.ufwUniqueIps)} IPs origen (periodo)`,
      },
      {
        key: 'fail2banBans',
        source: 'fail2ban',
        tone: 'red',
        label: 'Bans fail2ban',
        value: (range) => sumRange('fail2ban.bans', range),
        sub: () => `${fmtNum(state.data.kpis.fail2banUnbans)} desbaneos (periodo)`,
      },
      {
        key: 'fail2banActiveBans',
        source: 'fail2ban',
        tone: 'green',
        label: 'Baneos activos',
        value: () => state.data.kpis.fail2banActiveBans,
        sub: () => `${state.data.kpis.fail2banJails} jails monitoreados`,
      },
    ];
  }

  function renderKpis(range) {
    const grid = $('#kpi-grid');
    const defs = kpiDefs();
    grid.innerHTML = defs
      .map((def) => {
        const val = def.value(range);
        const shown = val === null || val === undefined ? '—' : fmtNum(val);
        return `<article class="kpi-card tone-${def.tone}" data-source="${def.source}" data-kpi="${def.key}">
          <div class="kpi-label">${esc(def.label)}</div>
          <div class="kpi-value">${esc(shown)}</div>
          <div class="kpi-sub">${esc(def.sub(range))}</div>
        </article>`;
      })
      .join('');
  }

  function populateMetricSelects() {
    const source = state.source;
    const tl = $('#timeline-metric');
    const hm = $('#heatmap-metric');
    const tlEntries = Object.entries(TIMELINE_METRICS).filter(([, v]) => source === 'all' || v.source === source);
    const hmEntries = Object.entries(HEATMAP_METRICS).filter(([, v]) => source === 'all' || v.source === source);
    if (!tlEntries.some(([k]) => k === state.timelineMetric) && tlEntries.length) {
      state.timelineMetric = tlEntries[0][0];
    }
    if (!hmEntries.some(([k]) => k === state.heatmapMetric) && hmEntries.length) {
      state.heatmapMetric = hmEntries[0][0];
    }
    tl.innerHTML = tlEntries.map(([key, v]) => `<option value="${key}">${esc(v.label)}</option>`).join('');
    hm.innerHTML = hmEntries.map(([key, v]) => `<option value="${key}">${esc(v.label)}</option>`).join('');
    tl.value = state.timelineMetric;
    hm.value = state.heatmapMetric;
  }

  function applySourceVisibility() {
    const source = state.source;
    document.querySelectorAll('.section[data-group]').forEach((section) => {
      section.hidden = source !== 'all' && section.dataset.group !== source;
    });
    document.querySelectorAll('.kpi-card[data-source]').forEach((card) => {
      card.hidden = source !== 'all' && card.dataset.source !== source;
    });
  }

  function updateDynamic() {
    if (!state.data) return;
    const range = getRange();
    renderKpis(range);

    const tlMetric = TIMELINE_METRICS[state.timelineMetric];
    const tlValues = getDailySeries(tlMetric.path).slice(range.start, range.end + 1);
    renderTimeline($('#timeline-chart'), range.days, tlValues, {
      label: tlMetric.label,
      color: tlMetric.color,
    });

    const hmMetric = HEATMAP_METRICS[state.heatmapMetric];
    const hmMatrix = (state.data.heatmaps[hmMetric.key] || []).slice(range.start, range.end + 1);
    renderHeatmap($('#heatmap'), range.days, hmMatrix, {
      rgb: hmMetric.rgb,
      label: hmMetric.short,
    });

    const note = $('#filter-note');
    const sourceLabel = { all: 'todas las fuentes', nginx: 'nginx', ufw: 'UFW', fail2ban: 'fail2ban' }[state.source];
    if (range.days.length) {
      note.textContent = `Mostrando ${range.days.length} día(s): ${range.days[0]} → ${range.days[range.days.length - 1]} · ${sourceLabel}. Los rankings muestran el periodo completo del análisis.`;
    } else {
      note.textContent = 'Sin eventos en el rango seleccionado.';
    }
    applySourceVisibility();
    if (state.map && typeof state.map.resize === 'function' && source === 'all') {
      const resizeMap = () => state.map && state.map.resize();
      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(resizeMap);
      else setTimeout(resizeMap, 0);
    }
  }

  // --- render estatico ---
  function renderMeta(data) {
    const meta = data.meta;
    const range = meta.firstEvent
      ? `${fmtTs(meta.firstEvent)} → ${fmtTs(meta.lastEvent)} · ${meta.days} días`
      : 'Sin eventos';
    $('#meta-range').textContent = range;

    const sidebar = $('#sidebar-meta');
    const s = meta.sources;
    sidebar.innerHTML = `
      <div class="side-meta-row"><span>Nginx access</span><strong>${fmtNum(s.nginx.access)}</strong></div>
      <div class="side-meta-row"><span>Nginx errors</span><strong>${fmtNum(s.nginx.errors)}</strong></div>
      <div class="side-meta-row"><span>UFW bloqueos</span><strong>${fmtNum(s.ufw.events)}</strong></div>
      <div class="side-meta-row"><span>Fail2ban líneas</span><strong>${fmtNum(s.fail2ban.lines)}</strong></div>
      <div class="side-meta-row"><span>IPs indexadas</span><strong>${fmtNum(data.correlation.ipDirectory.length)}</strong></div>
    `;

    const footer = $('#footer-meta');
    footer.innerHTML = `
      <span>Generado: <code>${esc(fmtDateTime(meta.generatedAt))}</code> · Periodo analizado: <code>${esc(range)}</code></span>
      <span>Fuentes: nginx (${fmtNum(s.nginx.files)} archivos), ufw (${fmtNum(s.ufw.files)}), fail2ban (${fmtNum(s.fail2ban.files)})</span>
      <span>${esc(meta.note)}</span>
    `;
  }

  // --- mapa de ataques (MapLibre + GeoJSON local) ---
  const MAP_SOURCE = 'attack-cities';

  function geoPlace(g) {
    if (!g) return '';
    const city = g.city || '';
    const region = g.region || '';
    const country = g.country || g.countryName || '';
    const parts = [];
    if (city) parts.push(city);
    if (region && region !== city) parts.push(region);
    if (country && country !== city && country !== region) parts.push(country);
    return parts.join(', ');
  }

  function showMapOverlay(content, isHtml) {
    const el = $('#map-overlay');
    if (!el) return;
    if (content === null || content === undefined) {
      el.hidden = true;
      el.innerHTML = '';
      return;
    }
    el.innerHTML = isHtml ? content : esc(content);
    el.hidden = false;
  }

  function renderGeoCityList(cities, cov) {
    const el = $('#geo-city-list');
    if (!el) return;
    if (!cities.length) {
      el.innerHTML = `<div class="empty">Sin ciudades geolocalizadas todavía.<br>
        Ejecutá <code>npm run geo -- --limit 100</code> en el VPS y luego <code>npm run build</code>.</div>`;
      return;
    }
    el.innerHTML = cities
      .slice(0, 40)
      .map((c, i) => {
        const place = geoPlace(c);
        return `<button type="button" class="geo-city-btn" data-city-index="${i}" title="${esc(place)}">
          <span class="geo-city-rank">${i + 1}</span>
          <span class="geo-city-main">
            <strong>${esc(c.city || c.region || c.country || 'Ubicación desconocida')}</strong>
            <small>${esc([c.region, c.country].filter((v) => v && v !== c.city).join(', ') || '—')}</small>
            <span class="geo-city-stats">${fmtNum(c.ips)} IP(s) · ${fmtNum(c.nginxAttacks)} atk Nginx · ${fmtNum(c.fail2banBans)} bans</span>
          </span>
        </button>`;
      })
      .join('');
  }

  function renderGeo(data) {
    const geo = data.geo || {};
    const cov = geo.coverage || {};
    const cities = Array.isArray(geo.cities) ? geo.cities : [];
    state.geoCities = cities;

    const covEl = $('#geo-coverage');
    if (covEl) {
      const usage = geo.usage ? ` · API hoy: ${fmtNum(geo.usage.used)} crédito(s)` : '';
      covEl.innerHTML = `<strong>${fmtNum(cov.geolocated || 0)}</strong> de <strong>${fmtNum(cov.totalAttackers || 0)}</strong> orígenes geolocalizados · ${fmtNum(cov.pending || 0)} pendientes · ${fmtNum(cities.length)} ciudades${usage}`;
    }

    const sideNote = $('#geo-side-note');
    if (sideNote) {
      if (cities.length) {
        sideNote.textContent = `Top ciudades por actividad combinada de ataques Nginx y bans de fail2ban.${
          (cov.pending || 0) > 0 ? ' Cobertura parcial: ejecutá npm run geo para geolocalizar hasta 100 IPs nuevas.' : ''
        }`;
      } else {
        sideNote.textContent =
          (cov.totalAttackers || 0) > 0
            ? 'Hay orígenes de ataque pendientes de geolocalizar.'
            : 'No hay orígenes de ataque confirmados para geolocalizar.';
      }
    }

    renderGeoCityList(cities, cov);
    initAttackMap(cities, cov);
  }

  function setMapCities(map, cities) {
    const source = map.getSource(MAP_SOURCE);
    if (!source) return;
    const features = cities
      .map((c, i) => ({ c, i }))
      .filter(({ c }) => typeof c.latitude === 'number' && typeof c.longitude === 'number')
      .map(({ c, i }) => ({
        type: 'Feature',
        geometry: { type: 'Point', coordinates: [c.longitude, c.latitude] },
        properties: {
          cityIndex: i,
          ips: Number(c.ips) || 0,
          nginxAttacks: Number(c.nginxAttacks) || 0,
          fail2banBans: Number(c.fail2banBans) || 0,
          fail2banEvents: Number(c.fail2banEvents) || 0,
          sizeScore: Math.max(
            1,
            Math.sqrt(
              (Number(c.ips) || 0) * 2 +
                (Number(c.nginxAttacks) || 0) / 5 +
                (Number(c.fail2banBans) || 0) * 5 +
                (Number(c.fail2banEvents) || 0) / 20
            )
          ),
        },
      }));
    source.setData({ type: 'FeatureCollection', features });

    if (!features.length) {
      showMapOverlay(
        `Sin orígenes geolocalizados todavía.<br>Ejecutá <code>npm run geo -- --limit 100</code> en el VPS y luego <code>npm run build</code>.`,
        true
      );
      return;
    }
    showMapOverlay(null);

    const maplibre = window.maplibregl;
    const points = cities.filter((c) => typeof c.latitude === 'number' && typeof c.longitude === 'number');
    if (!points.length) return;
    if (points.length === 1) {
      map.setCenter([points[0].longitude, points[0].latitude]);
      map.setZoom(3.5);
      return;
    }
    const bounds = new maplibre.LngLatBounds();
    for (const p of points) bounds.extend([p.longitude, p.latitude]);
    map.fitBounds(bounds, { padding: 50, maxZoom: 4.2, duration: 0 });
  }

  function openCityPopup(map, city) {
    if (!city || typeof city.latitude !== 'number' || typeof city.longitude !== 'number') return;
    const maplibre = window.maplibregl;
    const topIps = (city.topIps || []).slice(0, 6);
    const place = geoPlace(city);
    const ipRows = topIps
      .map(
        (ip) => `<button type="button" class="map-popup-ip" data-ip="${esc(ip.ip)}">
          <span>${esc(ip.ip)}</span>
          <small>${fmtNum(ip.nginxAttacks)} atk · ${fmtNum(ip.fail2banBans)} bans</small>
        </button>`
      )
      .join('');
    const el = document.createElement('div');
    el.className = 'map-popup';
    el.innerHTML = `<div class="map-popup-head">
        <strong>${esc(city.city || city.region || city.country || 'Ubicación desconocida')}</strong>
        <span>${esc([city.region, city.country].filter((v) => v && v !== city.city).join(', ') || place)}</span>
      </div>
      <div class="map-popup-stats">
        <span class="map-popup-stat"><strong>${fmtNum(city.ips)}</strong> IP(s)</span>
        <span class="map-popup-stat"><strong>${fmtNum(city.nginxAttacks)}</strong> atk Nginx</span>
        <span class="map-popup-stat"><strong>${fmtNum(city.fail2banBans)}</strong> bans</span>
        <span class="map-popup-stat"><strong>${fmtNum(city.fail2banEvents)}</strong> eventos F2B</span>
      </div>
      <div class="map-popup-list">${ipRows || '<span class="muted">Sin IPs destacadas</span>'}</div>`;
    if (state.cityPopup) state.cityPopup.remove();
    state.cityPopup = new maplibre.Popup({ offset: 14, maxWidth: '330px' })
      .setLngLat([city.longitude, city.latitude])
      .setDOMContent(el)
      .addTo(map);
  }

  function initAttackMap(cities, cov) {
    const host = $('#attack-map');
    if (!host) return;
    const maplibre = window.maplibregl;
    if (!maplibre) {
      showMapOverlay(
        `No se pudo cargar MapLibre GL JS local.<br>Asegurate de servir <code>vendor/maplibre/maplibre-gl.js</code> con <code>node src/cli.ts serve</code>.`,
        true
      );
      return;
    }
    if (state.map) {
      setMapCities(state.map, cities);
      return;
    }

    const token = ++state.mapLoadToken;
    showMapOverlay('Cargando mapa base local…', false);
    fetch('vendor/geo/countries.geojson', { cache: 'no-store' })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((world) => {
        if (token !== state.mapLoadToken || !state.data) return;
        const style = {
          version: 8,
          sources: {
            countries: { type: 'geojson', data: world },
          },
          layers: [
            { id: 'background', type: 'background', paint: { 'background-color': '#08101f' } },
            {
              id: 'countries-fill',
              type: 'fill',
              source: 'countries',
              paint: { 'fill-color': '#13243d', 'fill-opacity': 0.95 },
            },
            {
              id: 'countries-line',
              type: 'line',
              source: 'countries',
              paint: { 'line-color': 'rgba(148,163,184,0.32)', 'line-width': 0.6 },
            },
          ],
        };
        const map = new maplibre.Map({
          container: host,
          style,
          center: [10, 25],
          zoom: 1.15,
          minZoom: 0.8,
          maxZoom: 8,
          attributionControl: false,
          dragRotate: false,
          pitchWithRotate: false,
        });
        state.map = map;
        map.addControl(new maplibre.NavigationControl({ showCompass: false }), 'top-right');

        map.on('load', () => {
          if (token !== state.mapLoadToken) return;
          map.addSource(MAP_SOURCE, { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
          map.addLayer({
            id: 'attack-cities-halo',
            type: 'circle',
            source: MAP_SOURCE,
            paint: {
              'circle-radius': ['interpolate', ['linear'], ['get', 'sizeScore'], 1, 9, 5, 15, 15, 24, 40, 36, 80, 48],
              'circle-color': '#fb7185',
              'circle-opacity': 0.16,
              'circle-blur': 0.5,
            },
          });
          map.addLayer({
            id: 'attack-cities',
            type: 'circle',
            source: MAP_SOURCE,
            paint: {
              'circle-radius': ['interpolate', ['linear'], ['get', 'sizeScore'], 1, 4.5, 5, 8, 15, 12, 40, 18, 80, 24],
              'circle-color': ['step', ['get', 'fail2banBans'], '#fbbf24', 1, '#fb7185', 5, '#e11d48'],
              'circle-opacity': 0.86,
              'circle-stroke-color': 'rgba(255,255,255,0.78)',
              'circle-stroke-width': 1,
            },
          });
          map.on('click', 'attack-cities', (e) => {
            const f = e.features && e.features[0];
            if (!f) return;
            const idx = Number(f.properties && f.properties.cityIndex);
            const city = state.geoCities[idx];
            if (city) openCityPopup(map, city);
          });
          map.on('mouseenter', 'attack-cities', () => {
            host.style.cursor = 'pointer';
          });
          map.on('mouseleave', 'attack-cities', () => {
            host.style.cursor = '';
          });
          setMapCities(map, state.geoCities);
        });
      })
      .catch((err) => {
        showMapOverlay(
          `No se pudo inicializar el mapa base local: ${esc(err && err.message ? err.message : 'error desconocido')}.`,
          true
        );
      });
  }

  function renderNginx(data) {
    const n = data.nginx;
    const classes = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, otros: 0 };
    for (const item of n.statuses) {
      const key = `${Math.floor(item.status / 100)}xx`;
      if (key in classes) classes[key] += item.count;
      else classes.otros += item.count;
    }
    renderDonut(
      $('#nginx-status-donut'),
      [
        { label: '2xx', value: classes['2xx'], color: '#34d399' },
        { label: '3xx', value: classes['3xx'], color: '#38bdf8' },
        { label: '4xx', value: classes['4xx'], color: '#fbbf24' },
        { label: '5xx', value: classes['5xx'], color: '#fb7185' },
        { label: 'otros', value: classes.otros, color: '#94a3b8' },
      ],
      { centerLabel: 'requests' }
    );
    renderBarList(
      $('#nginx-status-list'),
      n.statuses.map((s) => ({
        label: `HTTP ${s.status}`,
        value: s.count,
        tone: s.status >= 500 ? 'red' : s.status >= 400 ? 'amber' : s.status >= 300 ? 'blue' : 'green',
      }))
    );
    renderBarList(
      $('#nginx-categories'),
      n.categories.map((c) => {
        const meta = categoryMeta(c.category);
        return { label: meta.label, value: c.count, tone: meta.tone };
      })
    );
    renderBarList(
      $('#nginx-methods'),
      n.methods.map((m) => ({ label: m.method, value: m.count, tone: 'blue' }))
    );

    renderTable(
      $('#nginx-paths'),
      [{ label: 'Ruta' }, { label: 'Solicitudes', cls: 'num' }],
      n.topPaths.map((p) => [
        { html: `<span class="mono path-cell" title="${esc(p.path)}">${esc(p.path)}</span>` },
        { html: fmtNum(p.count), cls: 'num' },
      ])
    );
    renderTable(
      $('#nginx-attack-paths'),
      [{ label: 'Ruta' }, { label: 'Solicitudes', cls: 'num' }],
      n.attackPaths.map((p) => [
        { html: `<span class="mono path-cell" title="${esc(p.path)}">${esc(p.path)}</span>` },
        { html: fmtNum(p.count), cls: 'num' },
      ])
    );
    renderTable(
      $('#nginx-top-ips'),
      [{ label: 'IP' }, { label: 'Requests', cls: 'num' }, { label: 'Ataques', cls: 'num' }, { label: 'Categorías' }],
      n.topIps.map((ip) => {
        const tags = ip.categories.slice();
        if (ip.isCloudflareEdge && !tags.includes('cloudflare-edge')) tags.push('cloudflare-edge');
        return [
          { html: ipButton(ip.ip) },
          { html: fmtNum(ip.count), cls: 'num' },
          { html: fmtNum(ip.attacks), cls: 'num' },
          { html: tagsHtml(tags, 3) },
        ];
      })
    );
    renderTable(
      $('#nginx-agents'),
      [{ label: 'User-Agent' }, { label: 'Requests', cls: 'num' }],
      n.topAgents.map((a) => [
        { html: `<span title="${esc(a.userAgent)}">${esc(truncate(a.userAgent === '-' ? '(vacío)' : a.userAgent, 78))}</span>` },
        { html: fmtNum(a.count), cls: 'num' },
      ])
    );
    $('#nginx-cf-note').textContent = data.meta.note;
    renderTable(
      $('#nginx-attacks'),
      [
        { label: 'Fecha' },
        { label: 'IP' },
        { label: 'Método' },
        { label: 'Ruta' },
        { label: 'Estado', cls: 'num' },
        { label: 'Categorías' },
        { label: 'User-Agent' },
      ],
      n.recentAttacks.map((a) => [
        { html: `<span class="mono">${esc(fmtTs(a.ts))}</span>` },
        { html: ipButton(a.ip) },
        { html: esc(a.method) },
        { html: `<span class="mono path-cell" title="${esc(a.path)}">${esc(a.path)}</span>` },
        { html: statusPill(a.status), cls: 'num' },
        { html: tagsHtml(a.categories, 2) },
        { html: `<span title="${esc(a.userAgent)}">${esc(truncate(a.userAgent, 46))}</span>` },
      ])
    );

    $('#nginx-error-summary').textContent = `${fmtNum(n.errors.total)} líneas de error registradas en el periodo.`;
    renderBarList(
      $('#nginx-error-types'),
      n.errors.byType.map((e) => ({
        label: ERROR_TYPE_LABELS[e.type] || e.type,
        value: e.count,
        tone: e.type.startsWith('upstream') ? 'red' : e.type === 'forbidden' ? 'amber' : 'blue',
      }))
    );
    renderBarList(
      $('#nginx-error-servers'),
      n.errors.topServers.map((e) => ({ label: e.server, value: e.count, tone: 'purple' }))
    );
    renderTable(
      $('#nginx-errors'),
      [
        { label: 'Fecha' },
        { label: 'Tipo' },
        { label: 'Cliente' },
        { label: 'Servidor' },
        { label: 'Request' },
        { label: 'Mensaje' },
      ],
      n.errors.recent.map((e) => [
        { html: `<span class="mono">${esc(fmtTs(e.ts))}</span>` },
        { html: esc(ERROR_TYPE_LABELS[e.type] || e.type) },
        { html: e.clientIp ? ipButton(e.clientIp) : '—' },
        { html: esc(e.serverName || '—') },
        { html: `<span class="mono path-cell" title="${esc(e.request || '')}">${esc(e.request || '—')}</span>` },
        { html: `<span title="${esc(e.message)}">${esc(truncate(e.message, 90))}</span>` },
      ])
    );
  }

  function renderUfw(data) {
    const u = data.ufw;
    const actionLabels = { BLOCK: 'Bloqueo (BLOCK)', ALLOW: 'Permitido (ALLOW)', AUDIT: 'Auditoría (AUDIT)' };
    renderBarList(
      $('#ufw-actions'),
      u.actions.map((a) => ({ label: actionLabels[a.action] || a.action, value: a.count, tone: a.action === 'BLOCK' ? 'amber' : 'green' }))
    );
    renderBarList(
      $('#ufw-protocols'),
      u.protocols.map((p) => ({ label: p.proto, value: p.count, tone: p.proto === 'TCP' ? 'blue' : p.proto === 'UDP' ? 'purple' : 'gray' }))
    );
    renderBarList(
      $('#ufw-categories'),
      u.categories.map((c) => {
        const meta = categoryMeta(c.category);
        return { label: meta.label, value: c.count, tone: meta.tone };
      })
    );
    renderTable(
      $('#ufw-ports'),
      [{ label: 'Puerto', cls: 'num' }, { label: 'Servicio' }, { label: 'Categoría' }, { label: 'Bloqueos', cls: 'num' }],
      u.topPorts.map((p) => [
        { html: `<span class="mono">${esc(p.port)}</span>`, cls: 'num' },
        { html: esc(p.service) },
        { html: tagHtml(p.category) },
        { html: fmtNum(p.count), cls: 'num' },
      ])
    );
    renderTable(
      $('#ufw-top-ips'),
      [
        { label: 'IP' },
        { label: 'Bloqueos', cls: 'num' },
        { label: 'Puertos' },
        { label: 'Categorías' },
        { label: 'Primero' },
        { label: 'Último' },
      ],
      u.topIps.map((ip) => {
        const tags = ip.categories.slice();
        if (ip.isCloudflareEdge && !tags.includes('cloudflare-edge')) tags.push('cloudflare-edge');
        return [
          { html: ipButton(ip.ip) },
          { html: fmtNum(ip.count), cls: 'num' },
          { html: `<span class="mono">${esc(ip.ports.join(', ') || '—')}</span>` },
          { html: tagsHtml(tags, 2) },
          { html: `<span class="mono">${esc(fmtTs(ip.firstSeen))}</span>` },
          { html: `<span class="mono">${esc(fmtTs(ip.lastSeen))}</span>` },
        ];
      })
    );
    renderTable(
      $('#ufw-recent'),
      [
        { label: 'Fecha' },
        { label: 'Acción' },
        { label: 'Origen' },
        { label: 'Destino' },
        { label: 'Proto' },
        { label: 'SPT → DPT', cls: 'num' },
        { label: 'Servicio' },
        { label: 'Categoría' },
      ],
      u.recent.map((r) => [
        { html: `<span class="mono">${esc(fmtTs(r.ts))}</span>` },
        { html: esc(r.action) },
        { html: ipButton(r.src) },
        { html: `<span class="mono">${esc(r.dst)}</span>` },
        { html: esc(r.proto) },
        { html: `<span class="mono">${esc(r.spt ?? '—')} → ${esc(r.dpt ?? '—')}</span>`, cls: 'num' },
        { html: esc(r.service) },
        { html: tagHtml(r.category) },
      ])
    );
  }

  function renderFail2ban(data) {
    const f = data.fail2ban;
    const note = $('#f2b-status-note');
    if (f.statusAvailable) {
      note.textContent = `Estado en vivo capturado el ${fmtDateTime(f.statusCollectedAt)}. Los baneos activos reflejan el último snapshot de fail2ban-client.`;
    } else {
      note.textContent = 'No hay snapshot de estado en vivo: se muestra el historial de logs, pero los baneos activos no están disponibles. Ejecute tools/collect-status.sh con permisos.';
    }

    const jailsEl = $('#f2b-jails');
    if (!f.jails.length) {
      jailsEl.innerHTML = '<div class="card empty">Sin jails registrados</div>';
    } else {
      jailsEl.innerHTML = f.jails
        .map((j) => {
          const active = j.currentlyBanned;
          const activeText = active === null ? 'sin estado' : `${fmtNum(active)} activos`;
          const activeCls = active && active > 0 ? '' : ' zero';
          return `<div class="jail-card${active && active > 0 ? ' active' : ''}" title="Eventos=${j.events} · ignores=${j.ignores} · already banned=${j.alreadyBanned}">
            <div class="jail-head">
              <span class="jail-name">${esc(j.jail)}</span>
              <span class="jail-active${activeCls}">${esc(activeText)}</span>
            </div>
            <div class="jail-stats">
              <div class="jail-stat"><span>Bans</span><strong>${fmtNum(j.bans)}</strong></div>
              <div class="jail-stat"><span>Unbans</span><strong>${fmtNum(j.unbans)}</strong></div>
              <div class="jail-stat"><span>Restore</span><strong>${fmtNum(j.restoreBans)}</strong></div>
              <div class="jail-stat"><span>Found</span><strong>${fmtNum(j.found)}</strong></div>
            </div>
          </div>`;
        })
        .join('');
    }

    renderBarList(
      $('#f2b-events'),
      f.events.map((e) => {
        const meta = F2B_EVENT_META[e.event] || { label: e.event, tone: 'gray' };
        return { label: meta.label, value: e.count, tone: meta.tone };
      })
    );

    const listsEl = $('#f2b-banned-lists');
    const activeJails = f.jails.filter((j) => j.bannedIps && j.bannedIps.length > 0);
    if (!activeJails.length) {
      listsEl.innerHTML = `<div class="empty">${f.statusAvailable ? 'Sin IPs baneadas actualmente.' : 'Sin snapshot de estado en vivo.'}</div>`;
    } else {
      listsEl.innerHTML = activeJails
        .map(
          (j) => `<div class="banned-group">
            <h4>${esc(j.jail)} · ${fmtNum(j.bannedIps.length)} IPs</h4>
            <div class="tags">${j.bannedIps.map((ip) => `<button type="button" class="ip-chip" data-ip="${esc(ip)}">${esc(ip)}</button>`).join('')}</div>
          </div>`
        )
        .join('');
    }

    renderTable(
      $('#f2b-top-ips'),
      [
        { label: 'IP' },
        { label: 'Bans', cls: 'num' },
        { label: 'Unbans', cls: 'num' },
        { label: 'Restore', cls: 'num' },
        { label: 'Found', cls: 'num' },
        { label: 'Ignora', cls: 'num' },
        { label: 'Jails' },
        { label: 'Último' },
      ],
      f.topIps.map((ip) => [
        { html: ipButton(ip.ip) },
        { html: fmtNum(ip.bans), cls: 'num' },
        { html: fmtNum(ip.unbans), cls: 'num' },
        { html: fmtNum(ip.restoreBans), cls: 'num' },
        { html: fmtNum(ip.found), cls: 'num' },
        { html: fmtNum(ip.ignores), cls: 'num' },
        { html: tagsHtml(ip.jails.map((j) => `jail:${j}`), 2) },
        { html: `<span class="mono">${esc(fmtTs(ip.lastSeen))}</span>` },
      ])
    );
    renderTable(
      $('#f2b-recent'),
      [{ label: 'Fecha' }, { label: 'Jail' }, { label: 'Evento' }, { label: 'IP' }],
      f.recent.map((r) => {
        const meta = F2B_EVENT_META[r.event] || { label: r.event, tone: 'gray' };
        return [
          { html: `<span class="mono">${esc(fmtTs(r.ts))}</span>` },
          { html: `<span class="mono">${esc(r.jail)}</span>` },
          { html: `<span class="tag tone-${esc(meta.tone)}">${esc(meta.label)}</span>` },
          { html: r.ip ? ipButton(r.ip) : '—' },
        ];
      })
    );
  }

  function renderCorrelation(data) {
    const dir = data.correlation.ipDirectory;
    $('#ip-directory-note').textContent = `${fmtNum(dir.length)} IPs indexadas · ranking por riesgo/actividad combinada. Use el filtro para buscar en todo el directorio.`;
    renderIpTable();
  }

  function renderIpTable() {
    if (!state.data) return;
    const data = state.data;
    const q = state.ipQuery.trim().toLowerCase();
    let source = data.correlation.topIps;
    if (q) {
      source = data.correlation.ipDirectory.filter((ip) => {
        if (ip.ip.toLowerCase().includes(q)) return true;
        return ip.tags.some((t) => t.toLowerCase().includes(q) || categoryLabel(t).toLowerCase().includes(q));
      });
    }
    const rows = source.slice(0, 150);
    renderTable(
      $('#ip-table'),
      [
        { label: 'IP' },
        { label: 'Ubicación' },
        { label: 'Nginx', cls: 'num' },
        { label: 'Ataques', cls: 'num' },
        { label: 'UFW', cls: 'num' },
        { label: 'F2B bans', cls: 'num' },
        { label: 'F2B eventos', cls: 'num' },
        { label: 'Etiquetas' },
        { label: 'Último' },
      ],
      rows.map((ip) => [
        { html: ipButton(ip.ip) },
        {
          html: ip.geo
            ? `<span title="${esc([geoPlace(ip.geo), ip.geo.asnOrg].filter(Boolean).join(' · '))}">${esc(geoPlace(ip.geo) || '—')}</span>`
            : '<span class="muted">—</span>',
        },
        { html: fmtNum(ip.nginxRequests), cls: 'num' },
        { html: fmtNum(ip.nginxAttacks), cls: 'num' },
        { html: fmtNum(ip.ufwBlocks), cls: 'num' },
        { html: fmtNum(ip.fail2banBans), cls: 'num' },
        { html: fmtNum(ip.fail2banEvents), cls: 'num' },
        { html: tagsHtml(ip.tags, 4) },
        { html: `<span class="mono" title="Primera actividad: ${esc(ip.firstSeen)}">${esc(fmtTs(ip.lastSeen))}</span>` },
      ])
    );
  }

  function showIpProfile(ip) {
    const section = $('#ip-profile');
    const content = $('#ip-profile-content');
    const p = state.ipIndex.get(ip);
    if (!p) {
      content.innerHTML = `<div class="ip-profile-head">
        <div>
          <span class="eyebrow">Perfil de IP</span>
          <h2>${esc(ip)}</h2>
          <p>No se encontró esta IP en el periodo analizado.</p>
        </div>
        <button type="button" class="ip-profile-close" id="ip-profile-close">Cerrar</button>
      </div>`;
    } else {
      const tags = p.tags || [];
      const cf = p.isCloudflareEdge;
      const geoInfo = p.geo
        ? `<p class="ip-geo-line">${esc(geoPlace(p.geo) || 'Ubicación desconocida')}${
            p.geo.asnOrg || p.geo.asnNumber
              ? ` · ${esc([p.geo.asnOrg, p.geo.asnNumber ? `(${p.geo.asnNumber})` : ''].filter(Boolean).join(' '))}`
              : ''
          }</p>`
        : '';
      const stat = (label, value) => `<div class="ip-stat"><span>${esc(label)}</span><strong>${fmtNum(value)}</strong></div>`;
      content.innerHTML = `<div class="ip-profile-head">
        <div>
          <span class="eyebrow">Perfil de IP</span>
          <h2>${esc(p.ip)} ${cf ? tagHtml('cloudflare-edge') : ''}</h2>
          <p>Primera actividad: ${esc(fmtTs(p.firstSeen))} · Última actividad: ${esc(fmtTs(p.lastSeen))}</p>
          ${geoInfo}
        </div>
        <button type="button" class="ip-profile-close" id="ip-profile-close">Cerrar</button>
      </div>
      <div class="ip-stats-grid">
        ${stat('Nginx requests', p.nginxRequests)}
        ${stat('Nginx ataques', p.nginxAttacks)}
        ${stat('Nginx errores', p.nginxErrors)}
        ${stat('UFW bloqueos', p.ufwBlocks)}
        ${stat('Fail2ban eventos', p.fail2banEvents)}
        ${stat('Fail2ban bans', p.fail2banBans)}
        ${stat('Fail2ban unbans', p.fail2banUnbans)}
      </div>
      <div class="tags">${tags.length ? tags.map(tagHtml).join('') : '<span class="muted">Sin etiquetas</span>'}</div>
      ${cf ? '<p class="ip-profile-note">Esta IP pertenece a un rango de Cloudflare: puede tratarse de un nodo edge y no del cliente final, según el vhost y el uso de real-IP.</p>' : ''}
      <p class="ip-profile-note">Los datos provienen de los logs y snapshots del periodo analizado; el dashboard es de solo lectura.</p>`;
    }
    section.hidden = false;
    section.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderSuggestions() {
    const input = $('#ip-search');
    const box = $('#ip-suggestions');
    const q = input.value.trim().toLowerCase();
    if (!state.data || q.length < 2) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    const matches = state.data.correlation.ipDirectory
      .filter((p) => p.ip.toLowerCase().includes(q))
      .slice(0, 12);
    if (!matches.length) {
      box.innerHTML = '<div class="suggestion-empty">Sin coincidencias en el directorio</div>';
      box.hidden = false;
      return;
    }
    box.innerHTML = matches
      .map(
        (p) => `<button type="button" class="suggestion-btn" data-ip="${esc(p.ip)}">
          <span>${esc(p.ip)}</span>
          <small>${p.geo && (p.geo.city || p.geo.countryName)
            ? `${esc([p.geo.city, p.geo.countryName].filter(Boolean).join(', '))} · `
            : ''}nginx ${fmtNum(p.nginxRequests)} · atk ${fmtNum(p.nginxAttacks)} · ufw ${fmtNum(p.ufwBlocks)} · f2b ${fmtNum(p.fail2banBans)}</small>
        </button>`
      )
      .join('');
    box.hidden = false;
  }

  function handleSearchEnter() {
    const input = $('#ip-search');
    const q = input.value.trim();
    if (!q || !state.data) return;
    const exact = state.ipIndex.get(q);
    if (exact) {
      showIpProfile(exact.ip);
    } else {
      const match = state.data.correlation.ipDirectory.find((p) => p.ip.toLowerCase().includes(q.toLowerCase()));
      if (match) showIpProfile(match.ip);
      else showIpProfile(q);
    }
    $('#ip-suggestions').hidden = true;
  }

  function setSource(source) {
    if (!state.data) return;
    state.source = source;
    document.querySelectorAll('#source-filter button').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.source === source);
    });
    populateMetricSelects();
    updateDynamic();
  }

  function resetFilters() {
    if (!state.data) return;
    const days = state.data.daily.days || [];
    state.from = days[0] || null;
    state.to = days[days.length - 1] || null;
    state.source = 'all';
    state.timelineMetric = 'nginxRequests';
    state.heatmapMetric = 'nginxRequests';
    state.ipQuery = '';
    $('#date-from').value = state.from || '';
    $('#date-to').value = state.to || '';
    $('#ip-table-filter').value = '';
    document.querySelectorAll('#source-filter button').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.source === 'all');
    });
    populateMetricSelects();
    renderIpTable();
    updateDynamic();
  }

  function wireEvents() {
    $('#source-filter').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-source]');
      if (btn) setSource(btn.dataset.source);
    });
    $('#date-from').addEventListener('change', () => {
      state.from = $('#date-from').value || null;
      if (state.from && state.to && state.from > state.to) {
        state.to = state.from;
        $('#date-to').value = state.to;
      }
      updateDynamic();
    });
    $('#date-to').addEventListener('change', () => {
      state.to = $('#date-to').value || null;
      if (state.from && state.to && state.to < state.from) {
        state.from = state.to;
        $('#date-from').value = state.from;
      }
      updateDynamic();
    });
    $('#reset-filters').addEventListener('click', resetFilters);
    $('#timeline-metric').addEventListener('change', (e) => {
      state.timelineMetric = e.target.value;
      updateDynamic();
    });
    $('#heatmap-metric').addEventListener('change', (e) => {
      state.heatmapMetric = e.target.value;
      updateDynamic();
    });
    $('#ip-table-filter').addEventListener('input', (e) => {
      state.ipQuery = e.target.value || '';
      renderIpTable();
    });

    const search = $('#ip-search');
    search.removeAttribute('list');
    search.addEventListener('input', renderSuggestions);
    search.addEventListener('focus', renderSuggestions);
    search.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        handleSearchEnter();
      } else if (e.key === 'Escape') {
        $('#ip-suggestions').hidden = true;
      }
    });

    document.addEventListener('click', (e) => {
      const closeBtn = e.target.closest('#ip-profile-close');
      if (closeBtn) {
        $('#ip-profile').hidden = true;
        return;
      }
      const cityEl = e.target.closest('[data-city-index]');
      if (cityEl) {
        const idx = Number(cityEl.dataset.cityIndex);
        const city = state.geoCities[idx];
        if (city && state.map) {
          if (typeof city.latitude === 'number' && typeof city.longitude === 'number') {
            state.map.flyTo({
              center: [city.longitude, city.latitude],
              zoom: Math.max(state.map.getZoom ? state.map.getZoom() : 2, 4.2),
              essential: true,
            });
          }
          openCityPopup(state.map, city);
        }
        return;
      }
      const ipEl = e.target.closest('[data-ip]');
      if (ipEl) {
        const ip = ipEl.dataset.ip;
        if (ipEl.classList.contains('suggestion-btn')) {
          search.value = ip;
          $('#ip-suggestions').hidden = true;
        }
        showIpProfile(ip);
        return;
      }
      if (!e.target.closest('.search-wrap')) {
        $('#ip-suggestions').hidden = true;
      }
    });
  }

  function showError(err) {
    const banner = $('#error-banner');
    banner.hidden = false;
    banner.innerHTML = `No se pudo cargar <code>data.json</code> (${esc(err && err.message ? err.message : 'error desconocido')}).<br>
      Generá los datos con <code>sudo bash tools/refresh.sh</code> (o <code>bash tools/refresh.sh</code>) y serví el dashboard con <code>node src/cli.ts serve</code>. Abrir el HTML con <code>file://</code> puede bloquear la carga de datos.`;
    document.querySelectorAll('.filters, .section, .ip-profile').forEach((el) => {
      el.hidden = true;
    });
  }

  function setData(data) {
    state.data = data;
    state.ipIndex = new Map(data.correlation.ipDirectory.map((p) => [p.ip, p]));
    state.from = data.daily.days[0] || null;
    state.to = data.daily.days[data.daily.days.length - 1] || null;

    const fromEl = $('#date-from');
    const toEl = $('#date-to');
    if (state.from) {
      fromEl.min = state.from;
      fromEl.max = state.to;
      toEl.min = state.from;
      toEl.max = state.to;
      fromEl.value = state.from;
      toEl.value = state.to;
    } else {
      fromEl.disabled = true;
      toEl.disabled = true;
    }

    state.timelineMetric = 'nginxRequests';
    state.heatmapMetric = 'nginxRequests';
    populateMetricSelects();

    renderMeta(data);
    renderGeo(data);
    renderNginx(data);
    renderUfw(data);
    renderFail2ban(data);
    renderCorrelation(data);
    updateDynamic();
    applySourceVisibility();
  }

  async function init() {
    wireEvents();
    try {
      const res = await fetch('data.json', { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setData(data);
    } catch (err) {
      showError(err);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
