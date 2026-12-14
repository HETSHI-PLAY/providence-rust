/* Providence Frontend Controller — Wazuh Live Feed (1:1 Parity), AI Pre-Triage & Case Audit History */
'use strict';

(function () {
  const B = window.ProvidenceBridge || window.DipteraBridge;
  if (!B) return;

  const $ = (sel, root = document) => root.querySelector(sel);

  const VERDICT_META = {
    TRUE_POSITIVE: { label: 'True Positive', cls: 'verdict-tp' },
    NEEDS_REVIEW: { label: 'Perlu Ditinjau', cls: 'verdict-review' },
    FALSE_POSITIVE: { label: 'False Positive', cls: 'verdict-fp' },
  };

  const LIVE_AUTO_REFRESH_KEY = 'providence.liveAutoRefresh';
  const LIVE_FIELDS_KEY = 'providence.liveFields';
  const INSP_FIELDS_KEY = 'providence.inspectorFields';
  const DEFAULT_LIVE_FIELDS = ['rule_description', 'agent_name', 'tenant', 'status'];
  const DEFAULT_INSP_FIELDS = ['rule_description', 'agent_name', 'src_ip', 'path'];

  const WAZUH_FIELD_CATALOG = [
    { key: 'rule_description', label: 'rule.description', aliases: ['rule.description'] },
    { key: 'rule_id', label: 'rule.id', aliases: ['rule.id'], mono: true },
    { key: 'rule_level', label: 'rule.level', aliases: ['rule.level'] },
    { key: 'agent_name', label: 'agent.name', aliases: ['agent.name'] },
    { key: 'tenant', label: 'tenant', aliases: ['agent.labels.tenant'] },
    { key: 'src_ip', label: 'data.srcip', aliases: ['data.srcip', 'data.src_ip'], mono: true },
    { key: 'path', label: 'data.url / path', aliases: ['data.url', 'data.uri', 'data.http.url'], mono: true },
    { key: 'http_status', label: 'http.status', aliases: ['data.http_status', 'data.status', 'data.http.status_code'], mono: true },
    { key: 'full_log', label: 'full_log', aliases: ['full_log'], mono: true },
    { key: 'status', label: 'status', liveOnly: true },
  ];

  const isBlockedColumnKey = (k) => k === '_id' || k === 'alert_id';

  function loadStoredFields(storageKey, fallback) {
    try {
      const parsed = JSON.parse(localStorage.getItem(storageKey) || 'null');
      if (Array.isArray(parsed) && parsed.length) {
        const filtered = parsed.filter((k) => typeof k === 'string' && k.trim() && !isBlockedColumnKey(k.trim()));
        if (filtered.length) return filtered;
      }
    } catch {}
    return fallback.slice();
  }

  function saveStoredFields(storageKey, fields) {
    try { localStorage.setItem(storageKey, JSON.stringify(fields)); } catch {}
  }

  const storedLiveAuto = (() => {
    try { return localStorage.getItem(LIVE_AUTO_REFRESH_KEY) === '1'; } catch { return false; }
  })();

  let triageState = {
    config: null,
    configLoadSeq: 0,
    settingsDirty: false,
    pollSizeTouched: false,
    b24SizeTouched: false,
    snapshot: null,
    verdictFilter: 'TRUE_POSITIVE',
    tenantFilter: '',
    laneFilter: '',
    search: '',
    page: 1,
    overview: null,
    authInitialized: false,
    sseScope: null,
    groupAlertsCache: new Map(),
    selectedGroupIds: new Set(),
    expandedGroupIds: new Set(),
    selectedSubAlertsByGroup: new Map(),
    liveData: null,
    liveScope: 'watermark',
    liveAutoRefresh: storedLiveAuto,
    liveFetchSeq: 0,
    liveTimer: null,
    liveExpandedIds: new Set(),
    liveDocTabById: new Map(),
    liveFieldFilterById: new Map(),
    liveFields: loadStoredFields(LIVE_FIELDS_KEY, DEFAULT_LIVE_FIELDS),
    liveFieldsOpen: false,
    exclusions: [],
    exFilterMode: 'all',
    exFilterTenant: 'all',
    exSearch: '',
    exEditingId: null,
    excludePreviewCtx: null,
    inspector: {
      source: 'queue',
      returnView: 'triage',
      groupId: null,
      title: '',
      tenant: '',
      badges: [],
      ipIntel: [],
      alerts: [],
      search: '',
      selectedIds: new Set(),
      expandedIds: new Set(),
      docTabById: new Map(),
      fieldFilterById: new Map(),
      fields: loadStoredFields(INSP_FIELDS_KEY, DEFAULT_INSP_FIELDS),
      fieldsOpen: false,
    },
    batch24h: {
      snapshot: null,
      verdictFilter: 'TRUE_POSITIVE',
      tenantFilter: '',
      laneFilter: '',
      search: '',
      selectedGroupIds: new Set(),
      expandedGroupIds: new Set(),
      selectedSubAlertsByGroup: new Map(),
      page: 1,
      pollTimer: null,
    },
    historyData: null,
    statsData: null,
    evaluationsData: null,
    evalModalCtx: null,
    lastFocusEvalModal: null,
    settingsTab: 'wazuh',
    preScoreTab: 'dropped',
    preScoreSearch: '',
    exViewMode: 'canvas',
    exSelectedRuleId: null,
    drawerGroupId: null,
    drawerIsBatch24h: false,
    drawerAlertIdx: 0,
    sse: null,
    sseReconnectTimer: null,
    sseRetryMs: 2000,
  };

  const EXCLUSION_TARGET_OPTIONS = [
    { value: 'path', label: 'URL / Request Path' },
    { value: 'filename', label: 'Nama File' },
    { value: 'rule_description', label: 'Rule Description' },
    { value: 'rule_id', label: 'Rule ID' },
    { value: 'http_status', label: 'HTTP Status' },
    { value: 'src_ip', label: 'Source IP' },
    { value: 'agent_name', label: 'Agent Name' },
    { value: 'user_agent', label: 'User-Agent' },
    { value: 'referer', label: 'Referer' },
    { value: 'full_log', label: 'Full Log' },
  ];
  const EXCLUSION_MODE_OPTIONS = [
    { value: 'wildcard', label: 'Wildcard (*)' },
    { value: 'contains', label: 'Contains' },
    { value: 'starts_with', label: 'Starts With' },
    { value: 'regex', label: 'Regex' },
  ];
  const getTargetLabel = (val) => EXCLUSION_TARGET_OPTIONS.find((o) => o.value === val)?.label || val || 'path';
  const getModeLabel = (val) => EXCLUSION_MODE_OPTIONS.find((o) => o.value === val)?.label || val || 'contains';
  const buildSelectOptions = (list, selected) => list
    .map((o) => `<option value="${B.esc(o.value)}" ${selected === o.value ? 'selected' : ''}>${B.esc(o.label)}</option>`)
    .join('');

  const splitCsvInput = (str) => String(str || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const formatCsvValue = (arr) => (Array.isArray(arr) ? arr.filter(Boolean).join(', ') : '');

  function getKnownTenantOptions(extraRules = []) {
    const set = new Set();
    const configuredTenants = triageState.config?.knownTenants;
    if (Array.isArray(configuredTenants)) {
      for (const t of configuredTenants) {
        if (typeof t === 'string' && t.trim()) set.add(t.trim());
      }
    }
    const mappings = triageState.config?.wazuh?.tenantMapping;
    if (Array.isArray(mappings)) {
      for (const m of mappings) {
        if (m?.tenant) set.add(String(m.tenant).trim());
      }
    } else if (mappings && typeof mappings === 'object') {
      for (const tenantSlug of Object.values(mappings)) {
        if (typeof tenantSlug === 'string' && tenantSlug.trim()) set.add(tenantSlug.trim());
      }
    }
    for (const grp of [...(triageState.snapshot?.groups || []), ...(triageState.batch24h?.snapshot?.groups || [])]) {
      if (grp?.tenant_mapped) set.add(String(grp.tenant_mapped).trim());
    }
    for (const r of extraRules) {
      if (r?.tenant) set.add(String(r.tenant).trim());
    }
    return [...set].filter(Boolean).sort();
  }

  function buildLockChipsHtml(rule) {
    const chips = [];
    if (Array.isArray(rule.ruleIds) && rule.ruleIds.length) {
      chips.push(`<span class="chip">rule: ${B.esc(rule.ruleIds.join(','))}</span>`);
    }
    if (Array.isArray(rule.httpStatuses) && rule.httpStatuses.length) {
      chips.push(`<span class="chip">http: ${B.esc(rule.httpStatuses.join(','))}</span>`);
    }
    if (Array.isArray(rule.srcIps) && rule.srcIps.length) {
      chips.push(`<span class="chip">ip: ${B.esc(rule.srcIps.join(','))}</span>`);
    }
    if (rule.userAgent) {
      chips.push(`<span class="chip">ua: ${B.esc(rule.userAgent)}</span>`);
    }
    if (rule.referer) {
      chips.push(`<span class="chip">ref: ${B.esc(rule.referer)}</span>`);
    }
    return chips.length ? `<div class="wzh-ex-lock-chips">${chips.join('')}</div>` : '';
  }

  function wireDoubleConfirm(btnEl, confirmLabel, onConfirm) {
    if (!btnEl) return;
    const defaultLabel = btnEl.textContent;
    let timer = null;
    btnEl.addEventListener('click', async () => {
      if (btnEl.dataset.armed !== '1') {
        btnEl.dataset.armed = '1';
        btnEl.textContent = confirmLabel;
        clearTimeout(timer);
        timer = setTimeout(() => {
          btnEl.dataset.armed = '0';
          btnEl.textContent = defaultLabel;
        }, 5000);
        return;
      }
      clearTimeout(timer);
      btnEl.dataset.armed = '0';
      btnEl.textContent = defaultLabel;
      await onConfirm();
    });
  }

  function showInlineStatus(el, ok, text) {
    if (!el) return;
    if (!text) {
      el.hidden = true;
      el.textContent = '';
      el.className = 'um-msg';
      return;
    }
    el.hidden = false;
    el.textContent = text;
    el.className = 'um-msg ' + (ok ? 'ok' : 'err');
  }

  function openRawJsonModal(title, obj) {
    const modal = $('#raw-json-modal');
    const pre = $('#raw-json-pre');
    const titleEl = $('#raw-json-title');
    if (!modal || !pre) return;
    triageState.lastFocusRawModal = document.activeElement;
    if (titleEl) titleEl.textContent = title || 'Raw Wazuh Alert JSON';
    pre.textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
    modal.hidden = false;
    $('#btn-close-raw-json')?.focus();
  }

  function closeRawJsonModal() {
    const modal = $('#raw-json-modal');
    if (modal) modal.hidden = true;
    if (triageState.lastFocusRawModal && typeof triageState.lastFocusRawModal.focus === 'function') {
      try { triageState.lastFocusRawModal.focus(); } catch {}
    }
    triageState.lastFocusRawModal = null;
  }

  const WIB_OFFSET_MS = 7 * 60 * 60 * 1000;

  function getWibParts(d = new Date()) {
    const pad = (n) => String(n).padStart(2, '0');
    const shifted = new Date(d.getTime() + WIB_OFFSET_MS);
    return {
      date: `${shifted.getUTCFullYear()}-${pad(shifted.getUTCMonth() + 1)}-${pad(shifted.getUTCDate())}`,
      hour: pad(shifted.getUTCHours()),
      min: pad(shifted.getUTCMinutes()),
    };
  }

  function populateWibTimeSelects() {
    const pad = (n) => String(n).padStart(2, '0');
    const hourOpts = Array.from({ length: 24 }, (_, i) => {
      const v = pad(i);
      return `<option value="${v}">${v}</option>`;
    }).join('');
    const minOpts = Array.from({ length: 60 }, (_, i) => {
      const v = pad(i);
      return `<option value="${v}">${v}</option>`;
    }).join('');
    document.querySelectorAll('.wib-time-select[data-wib-kind="hour"]').forEach((el) => {
      if (!el.options.length) el.innerHTML = hourOpts;
    });
    document.querySelectorAll('.wib-time-select[data-wib-kind="min"]').forEach((el) => {
      if (!el.options.length) el.innerHTML = minOpts;
    });
  }

  function setWibPickerDate(targetPrefix, dateObj) {
    const parts = getWibParts(dateObj);
    const dEl = $(`#${targetPrefix}-date`);
    const hEl = $(`#${targetPrefix}-hour`);
    const mEl = $(`#${targetPrefix}-min`);
    if (dEl) dEl.value = parts.date;
    if (hEl) hEl.value = parts.hour;
    if (mEl) mEl.value = parts.min;
  }

  function hasWibPickerValue(targetPrefix) {
    return Boolean(String($(`#${targetPrefix}-date`)?.value || '').trim());
  }

  function isWibNowMode(targetPrefix) {
    return $(`#btn-${targetPrefix}-now`)?.getAttribute('aria-pressed') === 'true';
  }

  function setWibNowMode(targetPrefix, enabled) {
    const on = Boolean(enabled);
    const btn = $(`#btn-${targetPrefix}-now`);
    const wrap = $(`#${targetPrefix}-picker`);
    if (btn) {
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-pressed', String(on));
    }
    if (wrap) wrap.classList.toggle('is-now', on);
    if (on) setWibPickerDate(targetPrefix, new Date());
    for (const suffix of ['date', 'hour', 'min']) {
      const el = $(`#${targetPrefix}-${suffix}`);
      if (el) el.disabled = on;
    }
  }

  function readWibPickerIso(targetPrefix, endOfMinute = false) {
    if (isWibNowMode(targetPrefix)) {
      const now = new Date();
      setWibPickerDate(targetPrefix, now);
      return now.toISOString();
    }
    const dateVal = String($(`#${targetPrefix}-date`)?.value || '').trim();
    if (!dateVal) return '';
    const hourVal = String($(`#${targetPrefix}-hour`)?.value || '00').padStart(2, '0');
    const minVal = String($(`#${targetPrefix}-min`)?.value || '00').padStart(2, '0');
    const secVal = endOfMinute ? '59' : '00';
    const dt = new Date(`${dateVal}T${hourVal}:${minVal}:${secVal}+07:00`);
    return Number.isNaN(dt.getTime()) ? '' : dt.toISOString();
  }

  /* ---------------- Shared Wazuh Discover Flattener & Table ---------------- */

  function flattenWazuhDoc(raw, alertId) {
    const entries = [];
    if (alertId) entries.push({ key: '_id', value: String(alertId), typeGlyph: 't' });
    const src = raw && typeof raw === 'object' ? raw : {};

    function walk(obj, prefix, depth) {
      if (obj == null) return;
      if (Array.isArray(obj)) {
        const primitive = obj.every((v) => v == null || typeof v !== 'object');
        entries.push({
          key: prefix,
          value: primitive ? obj.join(', ') : JSON.stringify(obj),
          typeGlyph: 't',
        });
        return;
      }
      if (typeof obj !== 'object' || depth >= 5) {
        const t = typeof obj === 'number' ? '#' : typeof obj === 'boolean' ? 'b' : 't';
        entries.push({ key: prefix, value: typeof obj === 'object' ? JSON.stringify(obj) : String(obj), typeGlyph: t });
        return;
      }
      const keys = Object.keys(obj);
      for (const k of keys) {
        if (!prefix && (k === '_id')) continue;
        const nextKey = prefix ? `${prefix}.${k}` : k;
        const val = obj[k];
        if (val == null) continue;
        if (typeof val === 'object' && !Array.isArray(val)) {
          walk(val, nextKey, depth + 1);
        } else if (Array.isArray(val)) {
          walk(val, nextKey, depth + 1);
        } else {
          const glyph = typeof val === 'number' ? '#' : typeof val === 'boolean' ? 'b' : 't';
          entries.push({ key: nextKey, value: String(val), typeGlyph: glyph });
        }
      }
    }

    walk(src, '', 0);
    const idRows = entries.filter((e) => e.key === '_id' || e.key === '_index');
    const rest = entries.filter((e) => e.key !== '_id' && e.key !== '_index').sort((a, b) => a.key.localeCompare(b.key));
    return [...idRows, ...rest];
  }

  function getDotPathValue(obj, dotPath) {
    if (!obj || typeof obj !== 'object' || !dotPath) return '';
    const parts = String(dotPath).split('.');
    let cur = obj;
    for (const p of parts) {
      if (cur == null || typeof cur !== 'object') return '';
      cur = cur[p];
    }
    if (cur == null) return '';
    return typeof cur === 'object' ? JSON.stringify(cur) : String(cur);
  }

  function resolveFieldValue(row, key) {
    const raw = row.raw_wazuh_alert || {};
    if (key === 'rule_description' || key === 'rule.description') return row.rule_description || raw.rule?.description || '—';
    if (key === 'rule_id' || key === 'rule.id') return row.rule_id || raw.rule?.id || '—';
    if (key === 'rule_level' || key === 'rule.level') {
      const lv = row.rule_level ?? raw.rule?.level;
      return lv != null && lv !== '' ? `${row.severity_label || ''} (${lv})`.trim() : '—';
    }
    if (key === 'agent_name' || key === 'agent.name') return row.agent_name || raw.agent?.name || '—';
    if (key === 'tenant' || key === 'agent.labels.tenant') return row.tenant || raw.agent?.labels?.tenant || '—';
    if (key === 'src_ip' || key === 'data.srcip' || key === 'data.src_ip') {
      return (row.src_ip && row.src_ip !== '—' ? row.src_ip : '') || raw.data?.srcip || raw.data?.src_ip || '—';
    }
    if (key === 'path' || key === 'data.url') {
      return row.path || raw.data?.url || raw.data?.uri || raw.data?.http?.url || '—';
    }
    if (key === 'http_status' || key === 'data.http_status' || key === 'data.status') {
      return row.http_status || raw.data?.http_status || raw.data?.status || raw.data?.http?.status_code || '—';
    }
    if (key === 'full_log') return row.full_log || raw.full_log || '—';
    if (key === 'status') return row.status_label || '—';
    return getDotPathValue(raw, key) || '—';
  }

  function getFieldLabel(key) {
    const meta = WAZUH_FIELD_CATALOG.find((c) => c.key === key || (c.aliases || []).includes(key));
    return meta ? meta.label : key;
  }

  function isMonoField(key) {
    const meta = WAZUH_FIELD_CATALOG.find((c) => c.key === key || (c.aliases || []).includes(key));
    return Boolean(meta?.mono) || key.includes('ip') || key.includes('url') || key.includes('id') || key.includes('log');
  }

  function formatDiscoverTime(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts);
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'Mei', 'Jun', 'Jul', 'Agu', 'Sep', 'Okt', 'Nov', 'Des'];
    const pad2 = (n) => String(n).padStart(2, '0');
    return `${pad2(d.getDate())} ${months[d.getMonth()]} ${d.getFullYear()} @ ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function renderFieldPickerPanel(panelEl, selectedFields, defaults, { allowStatus = false, onChange, onClose }) {
    if (!panelEl) return;
    const baseKeys = WAZUH_FIELD_CATALOG.filter((f) => allowStatus || !f.liveOnly);
    const knownKeySet = new Set(baseKeys.map((f) => f.key));
    const extras = selectedFields
      .filter((k) => !knownKeySet.has(k) && !isBlockedColumnKey(k))
      .map((k) => ({ key: k, label: k }));
    const allOptions = [...baseKeys, ...extras];

    panelEl.innerHTML = `
      <div class="wzh-field-picker-head">
        <strong>Pilih Kolom Field (Wazuh ID tetap disembunyikan sampai baris dibuka)</strong>
        <div class="triage-sublist-actions">
          <button type="button" class="btn ghost btn-xs act-fp-reset">Reset Default</button>
          <button type="button" class="btn ghost btn-xs act-fp-close">Tutup</button>
        </div>
      </div>
      <div class="wzh-field-picker-grid">
        ${allOptions.map((opt) => {
          const checked = selectedFields.includes(opt.key);
          return `
            <label class="wzh-field-chip ${checked ? 'is-selected' : ''}">
              <input type="checkbox" value="${B.esc(opt.key)}" ${checked ? 'checked' : ''} />
              <span class="mono">${B.esc(opt.label)}</span>
            </label>
          `;
        }).join('')}
      </div>
    `;

    panelEl.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
      cb.addEventListener('change', () => {
        const key = cb.value;
        let next = selectedFields.slice();
        if (cb.checked) {
          if (!next.includes(key) && !isBlockedColumnKey(key)) next.push(key);
        } else {
          next = next.filter((k) => k !== key);
          if (!next.length) {
            cb.checked = true;
            B.toast({ type: 'info', title: 'Minimal 1 kolom harus aktif' });
            return;
          }
        }
        onChange(next);
      });
    });

    $('.act-fp-reset', panelEl)?.addEventListener('click', () => onChange(defaults.slice()));
    $('.act-fp-close', panelEl)?.addEventListener('click', () => onClose());
  }

  function renderDiscoverTable(opts) {
    const {
      tableEl,
      theadEl,
      tbodyEl,
      rows = [],
      columns = ['rule_description'],
      expandedIds,
      docTabById,
      fieldFilterById,
      showCheckbox = false,
      selectedIds,
      onToggleSelect,
      onToggleExpand,
      onToggleColumn,
      onRerender,
      renderRowActions,
      renderExpandedActions,
    } = opts;

    if (!tableEl || !theadEl || !tbodyEl) return;
    const activeCols = (columns || []).filter((k) => !isBlockedColumnKey(k));
    const safeCols = activeCols.length ? activeCols : ['rule_description'];
    const hasActionsCol = typeof renderRowActions === 'function';
    const totalCols = (showCheckbox ? 1 : 0) + 2 + safeCols.length + (hasActionsCol ? 1 : 0);

    // Sync colgroup so fixed table layout spans 100% with zero horizontal overflow
    let colgroup = tableEl.querySelector('colgroup');
    if (!colgroup) {
      colgroup = document.createElement('colgroup');
      tableEl.insertBefore(colgroup, theadEl);
    }
    const colHtml = [
      showCheckbox ? '<col style="width: 32px" />' : '',
      '<col style="width: 34px" />',
      '<col style="width: 152px" />',
      ...safeCols.map((k) => (k === 'rule_description' || k === 'full_log' ? '<col style="width: 32%" />' : '<col />')),
      hasActionsCol ? '<col style="width: 96px" />' : '',
    ].join('');
    colgroup.innerHTML = colHtml;

    theadEl.innerHTML = `
      <tr>
        ${showCheckbox ? '<th class="wzh-col-check" aria-label="Pilih"></th>' : ''}
        <th class="wzh-col-chevron" aria-label="Expand"></th>
        <th>Time</th>
        ${safeCols.map((k) => `<th><span class="mono">${B.esc(getFieldLabel(k))}</span></th>`).join('')}
        ${hasActionsCol ? '<th class="wzh-col-actions">Aksi</th>' : ''}
      </tr>
    `;

    tbodyEl.innerHTML = '';
    for (const row of rows) {
      const id = row.alert_id;
      const isExpanded = expandedIds.has(id);
      const tr = document.createElement('tr');
      tr.className = 'wzh-summary-row' + (isExpanded ? ' is-expanded' : '');

      const cellsHtml = [];
      if (showCheckbox) {
        const checked = selectedIds?.has(id);
        cellsHtml.push(`
          <td class="wzh-cell-check">
            <input type="checkbox" class="triage-subalert-check wzh-row-check" ${checked ? 'checked' : ''} aria-label="Pilih alert" />
          </td>
        `);
      }
      cellsHtml.push(`
        <td class="wzh-cell-chevron">
          <button type="button" class="wzh-chevron-btn ${isExpanded ? 'is-open' : ''}" aria-expanded="${isExpanded}" aria-label="${isExpanded ? 'Tutup dokumen' : 'Buka dokumen'}">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M6 3.5 10.5 8 6 12.5" />
            </svg>
          </button>
        </td>
      `);
      cellsHtml.push(`<td class="mono wzh-cell-time">${B.esc(formatDiscoverTime(row.timestamp))}</td>`);

      for (const colKey of safeCols) {
        const val = resolveFieldValue(row, colKey);
        if (colKey === 'tenant') {
          cellsHtml.push(`<td><span class="chip mode-reporting">${B.esc(val)}</span></td>`);
        } else if (colKey === 'status') {
          cellsHtml.push(`<td><span class="chip wzh-status-chip">${B.esc(val)}</span></td>`);
        } else if (colKey === 'rule_level') {
          const sevCls = 'sev-' + String(row.severity_label || 'Medium').toUpperCase();
          cellsHtml.push(`<td><span class="chip ${sevCls}">${B.esc(val)}</span></td>`);
        } else if (colKey === 'http_status' && val !== '—') {
          cellsHtml.push(`<td><span class="chip">${B.esc(val)}</span></td>`);
        } else {
          const cls = isMonoField(colKey) ? 'mono' : '';
          cellsHtml.push(`<td class="${cls}">${B.esc(val)}</td>`);
        }
      }

      if (hasActionsCol) {
        cellsHtml.push(`<td class="wzh-cell-actions">${renderRowActions(row)}</td>`);
      }
      tr.innerHTML = cellsHtml.join('');

      $('.wzh-row-check', tr)?.addEventListener('change', (e) => {
        e.stopPropagation();
        if (onToggleSelect) onToggleSelect(id, e.target.checked);
      });
      $('.wzh-chevron-btn', tr)?.addEventListener('click', (e) => {
        e.stopPropagation();
        onToggleExpand(id);
      });
      tr.addEventListener('click', (e) => {
        if (e.target.closest('button, input, a, select, label')) return;
        onToggleExpand(id);
      });

      tbodyEl.appendChild(tr);

      if (isExpanded) {
        const expTr = document.createElement('tr');
        expTr.className = 'wzh-expanded-row';
        const curTab = docTabById.get(id) === 'json' ? 'json' : 'table';
        const filterQ = String(fieldFilterById.get(id) || '').toLowerCase();
        const jsonDoc = { _id: id, ...(row.raw_wazuh_alert || {}) };
        const flatFields = flattenWazuhDoc(row.raw_wazuh_alert || {}, id).filter((f) => {
          if (!filterQ) return true;
          return f.key.toLowerCase().includes(filterQ) || f.value.toLowerCase().includes(filterQ);
        });

        expTr.innerHTML = `
          <td colspan="${totalCols}">
            <div class="wzh-expanded-box">
              <div class="wzh-expanded-head">
                <div class="wzh-expanded-title">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                    <path d="M14 2v6h6" />
                  </svg>
                  <strong>Expanded document</strong>
                </div>
                <div class="wzh-expanded-actions">
                  ${typeof renderExpandedActions === 'function' ? renderExpandedActions(row) : ''}
                  <button type="button" class="btn ghost btn-xs act-doc-copy-json">Salin JSON</button>
                </div>
              </div>

              <div class="wzh-doc-toolbar">
                <div class="wzh-expanded-tabs" role="tablist">
                  <button type="button" role="tab" class="wzh-tab-btn ${curTab === 'table' ? 'active' : ''}" data-doc-tab="table" aria-selected="${curTab === 'table'}">Table</button>
                  <button type="button" role="tab" class="wzh-tab-btn ${curTab === 'json' ? 'active' : ''}" data-doc-tab="json" aria-selected="${curTab === 'json'}">JSON</button>
                </div>
                ${curTab === 'table'
                  ? `<input type="search" class="wzh-doc-filter" value="${B.esc(fieldFilterById.get(id) || '')}" placeholder="Filter field" aria-label="Filter field dokumen" />`
                  : ''}
              </div>

              ${curTab === 'table' ? `
                <table class="wzh-doc-table">
                  <colgroup>
                    <col style="width: 30px" />
                    <col style="width: 240px" />
                    <col />
                    <col style="width: 140px" />
                  </colgroup>
                  <tbody>
                    ${flatFields.map((f) => {
                      const canToggle = !isBlockedColumnKey(f.key);
                      const isColActive = safeCols.includes(f.key) || safeCols.some((c) => {
                        const meta = WAZUH_FIELD_CATALOG.find((m) => m.key === c);
                        return meta?.aliases?.includes(f.key);
                      });
                      return `
                        <tr>
                          <td><span class="wzh-type-glyph">${B.esc(f.typeGlyph)}</span></td>
                          <td class="mono wzh-doc-key">${B.esc(f.key)}</td>
                          <td class="mono wzh-doc-val">${B.esc(f.value)}</td>
                          <td class="wzh-doc-acts">
                            <button type="button" class="btn ghost btn-xs act-doc-copy-val" data-copy="${B.esc(f.value)}">Copy</button>
                            ${canToggle && onToggleColumn
                              ? `<button type="button" class="btn ghost btn-xs act-doc-toggle-col" data-col-key="${B.esc(f.key)}">${isColActive ? 'Kolom aktif' : '+ Kolom'}</button>`
                              : ''}
                          </td>
                        </tr>
                      `;
                    }).join('')}
                  </tbody>
                </table>
              ` : `
                <pre class="wzh-json-pre">${B.esc(JSON.stringify(jsonDoc, null, 2))}</pre>
              `}
            </div>
          </td>
        `;

        expTr.querySelectorAll('.wzh-tab-btn').forEach((btn) => {
          btn.addEventListener('click', () => {
            docTabById.set(id, btn.dataset.docTab);
            onRerender();
          });
        });

        const filterInput = $('.wzh-doc-filter', expTr);
        if (filterInput) {
          filterInput.addEventListener('input', (e) => {
            const pos = e.target.selectionStart;
            fieldFilterById.set(id, e.target.value);
            onRerender();
            // Restore focus & caret to the re-rendered filter input for smooth typing
            requestAnimationFrame(() => {
              const allExpanded = tbodyEl.querySelectorAll('.wzh-expanded-row');
              for (const node of allExpanded) {
                const inp = $('.wzh-doc-filter', node);
                if (inp && inp.value === (fieldFilterById.get(id) || '')) {
                  inp.focus();
                  if (typeof pos === 'number') inp.setSelectionRange(pos, pos);
                  break;
                }
              }
            });
          });
        }

        $('.act-doc-copy-json', expTr)?.addEventListener('click', () => {
          B.copyText(JSON.stringify(jsonDoc, null, 2), 'Raw Wazuh JSON');
        });

        expTr.querySelectorAll('.act-doc-copy-val').forEach((btn) => {
          btn.addEventListener('click', () => B.copyText(btn.dataset.copy || '', 'Nilai Field'));
        });

        expTr.querySelectorAll('.act-doc-toggle-col').forEach((btn) => {
          btn.addEventListener('click', () => {
            if (onToggleColumn) onToggleColumn(btn.dataset.colKey);
          });
        });

        tbodyEl.appendChild(expTr);
      }
    }
  }

  /* ---------------- Settings Panel & Daftar Exclusion Rules ---------------- */

  function syncExclusionBadge(count) {
    const badge = $('#tab-triage-exclusions-count');
    if (badge && typeof count === 'number') badge.textContent = String(count);
  }

  function syncExclusionViewToggle() {
    const isCanvas = triageState.exViewMode !== 'table' && !triageState.exEditingId;
    const canvasBtn = $('#btn-ex-view-canvas');
    const tableBtn = $('#btn-ex-view-table');
    if (canvasBtn) {
      canvasBtn.classList.toggle('active', isCanvas);
      canvasBtn.setAttribute('aria-pressed', String(isCanvas));
    }
    if (tableBtn) {
      tableBtn.classList.toggle('active', !isCanvas);
      tableBtn.setAttribute('aria-pressed', String(!isCanvas));
    }
    const canvasWrap = $('#ex-node-canvas-wrap');
    const tableWrap = $('#ex-table-wrap');
    if (canvasWrap) canvasWrap.hidden = !isCanvas;
    if (tableWrap) tableWrap.hidden = isCanvas;
  }

  function findRuleHitCount(rule) {
    const top = triageState.statsData?.topExcludedRules;
    if (!Array.isArray(top) || !top.length) return null;
    const pat = String(rule?.pattern || '').toLowerCase();
    const hit = top.find((r) => {
      if (r.ruleId && rule.id && r.ruleId === rule.id) return true;
      const lbl = String(r.ruleLabel || '').toLowerCase();
      return pat && lbl.includes(pat);
    });
    return hit ? Number(hit.count || 0) : null;
  }

  function renderExclusionNodeCanvas(filtered) {
    const wrap = $('#ex-node-canvas-wrap');
    const rail = $('#ex-canvas-rail');
    const stage = $('#ex-canvas-stage');
    if (!wrap || !rail || !stage) return;

    const isCanvas = triageState.exViewMode !== 'table' && !triageState.exEditingId;
    if (!filtered.length) {
      wrap.hidden = true;
      rail.innerHTML = '';
      stage.innerHTML = '';
      return;
    }
    wrap.hidden = !isCanvas;

    if (!filtered.some((r) => r.id === triageState.exSelectedRuleId)) {
      triageState.exSelectedRuleId = filtered[0].id;
    }
    const activeRule = filtered.find((r) => r.id === triageState.exSelectedRuleId) || filtered[0];

    rail.innerHTML = '';
    for (const r of filtered) {
      const lockCount = (Array.isArray(r.ruleIds) && r.ruleIds.length ? 1 : 0)
        + (Array.isArray(r.httpStatuses) && r.httpStatuses.length ? 1 : 0)
        + (Array.isArray(r.srcIps) && r.srcIps.length ? 1 : 0)
        + (r.userAgent ? 1 : 0)
        + (r.referer ? 1 : 0);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ex-canvas-rule-btn' + (r.id === activeRule.id ? ' active' : '');
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(r.id === activeRule.id));
      btn.innerHTML = `
        <div class="ex-canvas-rule-top">
          <span class="tenant-nav-label">
            <span class="sse-dot ${r.enabled !== false ? 'is-live' : ''}"></span>
            <span>${B.esc(r.tenant || 'Global')}</span>
          </span>
          <span class="mono ex-canvas-rule-target">${B.esc(r.target || 'path')}${lockCount ? ` +${lockCount}` : ''}</span>
        </div>
        <div class="ex-canvas-rule-pattern">${B.esc(r.pattern || '—')}</div>
      `;
      btn.addEventListener('click', () => {
        triageState.exSelectedRuleId = r.id;
        renderExclusionNodeCanvas(filtered);
      });
      rail.appendChild(btn);
    }

    const condCards = [
      {
        attr: activeRule.target || 'path',
        op: activeRule.mode || 'wildcard',
        val: activeRule.pattern || '—',
        primary: true,
      },
    ];
    if (Array.isArray(activeRule.ruleIds) && activeRule.ruleIds.length) {
      condCards.push({ attr: 'rule_id', op: 'in', val: activeRule.ruleIds.join(', ') });
    }
    if (Array.isArray(activeRule.httpStatuses) && activeRule.httpStatuses.length) {
      condCards.push({ attr: 'http_status', op: 'in', val: activeRule.httpStatuses.join(', ') });
    }
    if (Array.isArray(activeRule.srcIps) && activeRule.srcIps.length) {
      condCards.push({ attr: 'src_ip', op: 'match', val: activeRule.srcIps.join(', ') });
    }
    if (activeRule.userAgent) {
      condCards.push({ attr: 'user_agent', op: 'contains', val: activeRule.userAgent });
    }
    if (activeRule.referer) {
      condCards.push({ attr: 'referer', op: 'contains', val: activeRule.referer });
    }

    const sourceBadge = activeRule.source === 'auto_ignore'
      ? '<span class="chip verdict-review">Auto-Exclude</span>'
      : activeRule.source === 'ai_suggest'
        ? '<span class="chip ai-indigo">AI Suggest</span>'
        : activeRule.source === 'default'
          ? '<span class="chip">Default</span>'
          : '<span class="chip mode-reporting">Manual</span>';
    const hitCount = findRuleHitCount(activeRule);

    stage.innerHTML = `
      <div class="ex-parent-node ${activeRule.enabled === false ? 'is-disabled' : ''}">
        <div class="ex-parent-head">
          <div class="triage-card-badges">
            <span class="chip mode-reporting">${B.esc(activeRule.tenant || 'Global')}</span>
            ${sourceBadge}
            ${hitCount !== null ? `<span class="chip">${hitCount} terblokir</span>` : ''}
          </div>
          <label class="check" title="Aktifkan atau nonaktifkan aturan ini">
            <input type="checkbox" class="act-canvas-toggle" ${activeRule.enabled !== false ? 'checked' : ''} />
            <span>${activeRule.enabled !== false ? 'Aktif' : 'Off'}</span>
          </label>
        </div>
        <div class="ex-cond-val">${B.esc(activeRule.pattern || '—')}</div>
        <div class="field-hint">${B.esc(activeRule.note || 'Tidak ada catatan analis untuk aturan ini.')}</div>
        <div class="triage-card-actions">
          <button type="button" class="btn ghost btn-xs act-canvas-edit">Edit Rule &amp; AND-Lock</button>
          <button type="button" class="btn danger btn-xs act-canvas-del">Hapus</button>
        </div>
      </div>

      <div class="ex-connector-wrap" aria-hidden="true">
        <svg class="ex-connector-svg" viewBox="0 0 400 54" preserveAspectRatio="none">
          <path class="ex-connector-path-main" d="M200,0 C200,24 200,24 200,27" />
          <path class="ex-connector-path-branch" d="M200,27 C200,40 70,32 70,54" />
          <path class="ex-connector-path-branch" d="M200,27 C200,40 200,40 200,54" />
          <path class="ex-connector-path-branch" d="M200,27 C200,40 330,32 330,54" />
        </svg>
        <span class="ex-and-pill">AND</span>
      </div>

      <div class="ex-conditions-grid">
        ${condCards.map((c) => `
          <div class="ex-cond-card ${c.primary ? 'is-primary' : ''}">
            <div class="ex-cond-head">
              <span class="ex-cond-attr">${B.esc(c.attr)}</span>
              <span class="ex-cond-op">${B.esc(c.op)}</span>
            </div>
            <div class="ex-cond-val">${B.esc(c.val)}</div>
          </div>
        `).join('')}
        <button type="button" class="ex-cond-card is-add act-canvas-add-lock">
          <span>+ Edit / Tambah Kondisi AND</span>
        </button>
      </div>
    `;

    $('.act-canvas-toggle', stage)?.addEventListener('change', async (e) => {
      try {
        const res = await B.apiFetch('/api/triage/exclusions/' + encodeURIComponent(activeRule.id), {
          method: 'PATCH',
          body: JSON.stringify({ enabled: Boolean(e.target.checked) }),
        });
        if (res.rules) {
          triageState.exclusions = res.rules;
          if (triageState.config) triageState.config.exclusionRules = res.rules;
        }
        renderExclusionsPage();
      } catch (err) {
        e.target.checked = !e.target.checked;
        B.toast({ type: 'error', title: 'Gagal mengubah status rule', body: err.message });
      }
    });

    const openEditInTable = () => {
      triageState.exEditingId = activeRule.id;
      triageState.exViewMode = 'table';
      renderExclusionsPage();
    };
    $('.act-canvas-edit', stage)?.addEventListener('click', openEditInTable);
    $('.act-canvas-add-lock', stage)?.addEventListener('click', openEditInTable);

    wireDoubleConfirm($('.act-canvas-del', stage), 'Konfirmasi Hapus', async () => {
      try {
        const res = await B.apiFetch('/api/triage/exclusions/' + encodeURIComponent(activeRule.id), { method: 'DELETE' });
        if (res.rules) {
          triageState.exclusions = res.rules;
          if (triageState.config) triageState.config.exclusionRules = res.rules;
        }
        triageState.exSelectedRuleId = null;
        renderExclusionsPage();
        B.toast({ type: 'info', title: 'Rule exclude dihapus' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menghapus rule', body: err.message });
      }
    });
  }

  function renderExclusionsPage() {
    const tbody = $('#exclusions-page-tbody');
    const emptyEl = $('#exclusions-page-empty');
    const pillEl = $('#ex-summary-pill');
    if (!tbody || !emptyEl) return;

    const allRules = triageState.exclusions || triageState.config?.exclusionRules || [];
    const enabledCount = allRules.filter((r) => r.enabled !== false).length;
    syncExclusionBadge(allRules.length);
    if (pillEl) pillEl.textContent = `${enabledCount} Aktif / ${allRules.length} Total Rule`;

    const knownTenants = getKnownTenantOptions(allRules);
    const dlEl = $('#ex-tenant-list');
    if (dlEl) {
      dlEl.innerHTML = knownTenants.map((t) => `<option value="${B.esc(t)}"></option>`).join('');
    }
    const tenantSel = $('#ex-filter-tenant');
    if (tenantSel) {
      const curTenant = triageState.exFilterTenant || tenantSel.value || 'all';
      tenantSel.innerHTML = '<option value="all">Semua Tenant</option><option value="__global__">Global (Semua Tenant)</option>'
        + knownTenants.map((t) => `<option value="${B.esc(t)}">${B.esc(t)}</option>`).join('');
      if (['all', '__global__', ...knownTenants].includes(curTenant)) {
        tenantSel.value = curTenant;
      } else {
        tenantSel.value = 'all';
        triageState.exFilterTenant = 'all';
      }
    }

    const modeFilter = $('#ex-filter-mode')?.value || triageState.exFilterMode || 'all';
    const tenantFilter = $('#ex-filter-tenant')?.value || triageState.exFilterTenant || 'all';
    const q = ($('#ex-search')?.value || triageState.exSearch || '').trim().toLowerCase();

    const filtered = allRules.filter((r) => {
      if (modeFilter === 'enabled' && r.enabled === false) return false;
      if (modeFilter === 'disabled' && r.enabled !== false) return false;
      if (modeFilter === 'auto_ignore' && r.source !== 'auto_ignore') return false;
      if (modeFilter === 'manual' && r.source === 'auto_ignore') return false;
      const ruleTenant = String(r.tenant || '').trim();
      if (tenantFilter === '__global__' && ruleTenant !== '') return false;
      if (tenantFilter !== 'all' && tenantFilter !== '__global__' && ruleTenant !== tenantFilter) return false;
      if (q) {
        const hay = `${ruleTenant || 'global'} ${r.target} ${r.mode} ${r.pattern} ${(r.ruleIds || []).join(' ')} ${(r.httpStatuses || []).join(' ')} ${(r.srcIps || []).join(' ')} ${r.userAgent || ''} ${r.referer || ''} ${r.note || ''} ${r.source || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    syncExclusionViewToggle();
    tbody.innerHTML = '';
    if (!filtered.length) {
      if ($('#ex-node-canvas-wrap')) $('#ex-node-canvas-wrap').hidden = true;
      if ($('#ex-table-wrap')) $('#ex-table-wrap').hidden = true;
      emptyEl.hidden = false;
      return;
    }
    emptyEl.hidden = true;
    renderExclusionNodeCanvas(filtered);

    for (const rule of filtered) {
      const tr = document.createElement('tr');
      const isEditing = triageState.exEditingId === rule.id;
      const sourceBadge = rule.source === 'auto_ignore'
        ? '<span class="chip verdict-review">Auto-Exclude</span>'
        : rule.source === 'ai_suggest'
          ? '<span class="chip mode-reporting">AI Analisis</span>'
          : rule.source === 'default'
            ? '<span class="chip">Default</span>'
            : '<span class="chip mode-reporting">Manual</span>';
      const tenantBadge = rule.tenant
        ? `<span class="chip mode-reporting">${B.esc(rule.tenant)}</span>`
        : '<span class="chip">Global</span>';

      if (isEditing) {
        tr.innerHTML = `
          <td><input type="checkbox" class="ex-edit-enabled" ${rule.enabled !== false ? 'checked' : ''} aria-label="Aktifkan aturan" /></td>
          <td><input type="text" class="ex-edit-tenant" list="ex-tenant-list" value="${B.esc(rule.tenant || '')}" placeholder="Global" aria-label="Tenant aturan exclude" spellcheck="false" /></td>
          <td><select class="ex-edit-target" aria-label="Target aturan exclude">${buildSelectOptions(EXCLUSION_TARGET_OPTIONS, rule.target)}</select></td>
          <td><select class="ex-edit-mode" aria-label="Mode pencocokan">${buildSelectOptions(EXCLUSION_MODE_OPTIONS, rule.mode)}</select></td>
          <td>
            <input type="text" class="ex-edit-pattern" value="${B.esc(rule.pattern || '')}" aria-label="Pola utama exclude" spellcheck="false" />
            <div class="wzh-ex-inline-edits">
              <input type="text" class="ex-edit-rule-ids mono" value="${B.esc(formatCsvValue(rule.ruleIds))}" placeholder="Rule IDs (AND)" aria-label="Kunci Rule ID" spellcheck="false" />
              <input type="text" class="ex-edit-statuses mono" value="${B.esc(formatCsvValue(rule.httpStatuses))}" placeholder="HTTP Status (AND)" aria-label="Kunci HTTP Status" spellcheck="false" />
              <input type="text" class="ex-edit-src-ips mono" value="${B.esc(formatCsvValue(rule.srcIps))}" placeholder="Source IP (AND)" aria-label="Kunci Source IP" spellcheck="false" />
              <input type="text" class="ex-edit-ua mono" value="${B.esc(rule.userAgent || '')}" placeholder="User-Agent (AND)" aria-label="Kunci User-Agent" spellcheck="false" />
              <input type="text" class="ex-edit-referer mono" value="${B.esc(rule.referer || '')}" placeholder="Referer (AND)" aria-label="Kunci Referer" spellcheck="false" />
            </div>
          </td>
          <td><input type="text" class="ex-edit-note" value="${B.esc(rule.note || '')}" placeholder="Keterangan" aria-label="Keterangan aturan" /></td>
          <td>
            <div class="wzh-row-btn-group">
              <button type="button" class="btn primary btn-xs act-ex-save-edit">Simpan</button>
              <button type="button" class="btn ghost btn-xs act-ex-cancel-edit">Batal</button>
            </div>
          </td>
        `;
        $('.act-ex-save-edit', tr)?.addEventListener('click', async () => {
          const pattern = ($('.ex-edit-pattern', tr)?.value || '').trim();
          if (!pattern) {
            B.toast({ type: 'error', title: 'Pola tidak boleh kosong' });
            return;
          }
          try {
            const res = await B.apiFetch('/api/triage/exclusions/' + encodeURIComponent(rule.id), {
              method: 'PATCH',
              body: JSON.stringify({
                enabled: Boolean($('.ex-edit-enabled', tr)?.checked),
                tenant: ($('.ex-edit-tenant', tr)?.value || '').trim(),
                target: $('.ex-edit-target', tr)?.value,
                mode: $('.ex-edit-mode', tr)?.value,
                pattern,
                ruleIds: splitCsvInput($('.ex-edit-rule-ids', tr)?.value),
                httpStatuses: splitCsvInput($('.ex-edit-statuses', tr)?.value),
                srcIps: splitCsvInput($('.ex-edit-src-ips', tr)?.value),
                userAgent: ($('.ex-edit-ua', tr)?.value || '').trim(),
                referer: ($('.ex-edit-referer', tr)?.value || '').trim(),
                note: ($('.ex-edit-note', tr)?.value || '').trim(),
              }),
            });
            triageState.exEditingId = null;
            if (res.rules) {
              triageState.exclusions = res.rules;
              if (triageState.config) triageState.config.exclusionRules = res.rules;
            }
            renderExclusionsPage();
            B.toast({ type: 'success', title: 'Rule exclude diperbarui' });
          } catch (err) {
            B.toast({ type: 'error', title: 'Gagal memperbarui rule', body: err.message });
          }
        });
        $('.act-ex-cancel-edit', tr)?.addEventListener('click', () => {
          triageState.exEditingId = null;
          renderExclusionsPage();
        });
      } else {
        tr.innerHTML = `
          <td><input type="checkbox" class="act-ex-toggle" ${rule.enabled !== false ? 'checked' : ''} aria-label="Toggle rule ${B.esc(rule.pattern)}" /></td>
          <td>${tenantBadge}</td>
          <td><span class="chip">${B.esc(getTargetLabel(rule.target))}</span></td>
          <td><span class="mono">${B.esc(getModeLabel(rule.mode))}</span></td>
          <td>
            <div class="mono">${B.esc(rule.pattern)}</div>
            ${buildLockChipsHtml(rule)}
          </td>
          <td>
            <div class="wzh-ex-note-cell">
              ${sourceBadge}
              <span>${B.esc(rule.note || '—')}</span>
            </div>
          </td>
          <td>
            <div class="wzh-row-btn-group">
              <button type="button" class="btn ghost btn-xs act-ex-edit">Edit</button>
              <button type="button" class="btn danger btn-xs act-ex-del">Hapus</button>
            </div>
          </td>
        `;
        $('.act-ex-toggle', tr)?.addEventListener('change', async (e) => {
          try {
            const res = await B.apiFetch('/api/triage/exclusions/' + encodeURIComponent(rule.id), {
              method: 'PATCH',
              body: JSON.stringify({ enabled: Boolean(e.target.checked) }),
            });
            if (res.rules) {
              triageState.exclusions = res.rules;
              if (triageState.config) triageState.config.exclusionRules = res.rules;
            }
            renderExclusionsPage();
          } catch (err) {
            e.target.checked = !e.target.checked;
            B.toast({ type: 'error', title: 'Gagal mengubah status rule', body: err.message });
          }
        });
        $('.act-ex-edit', tr)?.addEventListener('click', () => {
          triageState.exEditingId = rule.id;
          renderExclusionsPage();
        });
        wireDoubleConfirm($('.act-ex-del', tr), 'Konfirmasi Hapus', async () => {
          try {
            const res = await B.apiFetch('/api/triage/exclusions/' + encodeURIComponent(rule.id), { method: 'DELETE' });
            if (res.rules) {
              triageState.exclusions = res.rules;
              if (triageState.config) triageState.config.exclusionRules = res.rules;
            }
            renderExclusionsPage();
            B.toast({ type: 'info', title: 'Rule exclude dihapus' });
          } catch (err) {
            B.toast({ type: 'error', title: 'Gagal menghapus rule', body: err.message });
          }
        });
      }
      tbody.appendChild(tr);
    }
  }

  async function fetchExclusionRules(silent = false) {
    try {
      const res = await B.apiFetch('/api/triage/exclusions');
      if (Array.isArray(res?.rules)) {
        triageState.exclusions = res.rules;
        if (triageState.config) triageState.config.exclusionRules = res.rules;
        renderExclusionsPage();
      }
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat daftar exclude', body: err.message });
    }
  }

  function renderTriageStats(data) {
    if (!data || !data.summary) return;
    const s = data.summary || {};
    const v = data.verdicts || {};
    const ws = data.workerStatus || {};

    const pill = $('#stats-worker-pill');
    if (pill) {
      if (ws.running) {
        pill.textContent = ws.aiActive ? 'AI Menganalisis…' : 'Polling…';
        pill.className = ws.aiActive ? 'sync-pill ai-active' : 'sync-pill';
      } else if (ws.lastError) {
        pill.textContent = 'Worker Error';
        pill.className = 'sync-pill error';
      } else if (data.workerEnabled) {
        pill.textContent = 'Worker Aktif';
        pill.className = 'sync-pill';
      } else {
        pill.textContent = 'Worker Pause';
        pill.className = 'sync-pill idle';
      }
    }

    if ($('#stat-ai-triaged')) $('#stat-ai-triaged').textContent = String(s.aiTriagedAlerts || 0);
    if ($('#stat-total-handled')) {
      const preSkipPart = (s.preDroppedAlerts || 0) > 0 ? ` + ${s.preDroppedAlerts} Pre-Skip` : '';
      $('#stat-total-handled').textContent = `Total masuk: ${s.totalHandledAlerts || 0} alert (${s.aiTriagedAlerts || 0} AI + ${s.excludedAlerts || 0} Exclude${preSkipPart})`;
    }
    if ($('#stat-case-count')) $('#stat-case-count').textContent = String(s.casesCreated || 0);
    if ($('#stat-case-alerts')) $('#stat-case-alerts').textContent = `${s.caseAlerts || 0} alert tergabung dalam case`;
    if ($('#stat-excluded-alerts')) $('#stat-excluded-alerts').textContent = String(s.excludedAlerts || 0);
    if ($('#stat-ex-rules')) $('#stat-ex-rules').textContent = `${s.activeExclusionRules || 0} / ${s.totalExclusionRules || 0} aturan aktif di Daftar Exclude`;
    if ($('#stat-active-alerts')) $('#stat-active-alerts').textContent = String(s.activeQueueAlerts || 0);
    if ($('#stat-dismissed-alerts')) {
      $('#stat-dismissed-alerts').textContent = `${s.activeQueueGroups || 0} grup aktif · ${s.dismissedAlerts || 0} alert dihapus/diabaikan`;
    }

    if ($('#stat-v-tp')) {
      $('#stat-v-tp').textContent = `${v.TRUE_POSITIVE?.groups || 0} grup (${v.TRUE_POSITIVE?.alerts || 0} alert)`;
    }
    if ($('#stat-v-review')) {
      $('#stat-v-review').textContent = `${v.NEEDS_REVIEW?.groups || 0} grup (${v.NEEDS_REVIEW?.alerts || 0} alert)`;
    }
    if ($('#stat-v-fp')) {
      $('#stat-v-fp').textContent = `${v.FALSE_POSITIVE?.groups || 0} grup (${v.FALSE_POSITIVE?.alerts || 0} alert)`;
    }
    if ($('#stat-last-cycle')) {
      if (ws.lastSuccessAt) {
        const dur = ws.lastDurationMs > 0 ? ` · ${(ws.lastDurationMs / 1000).toFixed(1)}s` : '';
        $('#stat-last-cycle').textContent =
          `${B.fmtWib(ws.lastSuccessAt)} (${ws.lastBatchCount || 0} ditarik, ${ws.lastExcludedCount || 0} excluded, ${ws.lastAnalyzedCount || 0} AI${dur})`;
      } else {
        $('#stat-last-cycle').textContent = 'Belum ada siklus selesai';
      }
    }

    const tBody = $('#stats-tenant-tbody');
    const tEmpty = $('#stats-tenant-empty');
    if (tBody && tEmpty) {
      tBody.innerHTML = '';
      const rows = Array.isArray(data.perTenant) ? data.perTenant : [];
      if (!rows.length) {
        tEmpty.hidden = false;
      } else {
        tEmpty.hidden = true;
        for (const r of rows) {
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td><span class="chip mode-reporting">${B.esc(r.tenant)}</span></td>
            <td class="mono">${r.activeGroups} grup (${r.activeAlerts} alert)</td>
            <td class="mono">${r.casesCreated}</td>
            <td class="mono">${r.caseAlerts}</td>
            <td class="mono">${r.exclusionRules}</td>
          `;
          tBody.appendChild(tr);
        }
      }
    }

    const exBody = $('#stats-top-ex-tbody');
    const exEmpty = $('#stats-top-ex-empty');
    if (exBody && exEmpty) {
      exBody.innerHTML = '';
      const rows = Array.isArray(data.topExcludedRules) ? data.topExcludedRules : [];
      if (!rows.length) {
        exEmpty.hidden = false;
      } else {
        exEmpty.hidden = true;
        for (const r of rows) {
          const tr = document.createElement('tr');
          const tBadge = r.tenant
            ? `<span class="chip mode-reporting">${B.esc(r.tenant)}</span>`
            : '<span class="chip">Global</span>';
          tr.innerHTML = `
            <td class="mono">${B.esc(r.ruleLabel)}</td>
            <td>${tBadge}</td>
            <td class="mono">${r.count}</td>
            <td class="mono">${r.lastAt ? B.esc(B.fmtWib(r.lastAt)) : '—'}</td>
          `;
          exBody.appendChild(tr);
        }
      }
    }

    const pdPill = $('#stat-pre-dropped-pill');
    if (pdPill) {
      const totalPd = Number(s.preDroppedAlerts || 0);
      pdPill.textContent = `${totalPd} alert`;
      pdPill.className = totalPd > 0 ? 'sync-pill' : 'sync-pill idle';
    }
    const pdBody = $('#stats-predrop-tbody');
    const pdEmpty = $('#stats-predrop-empty');
    if (pdBody && pdEmpty) {
      pdBody.innerHTML = '';
      const rows = Array.isArray(data.preDroppedEntries) ? data.preDroppedEntries : [];
      if (!rows.length) {
        pdEmpty.hidden = false;
      } else {
        pdEmpty.hidden = true;
        for (const r of rows) {
          const tr = document.createElement('tr');
          const sigTxt = Array.isArray(r.signals) && r.signals.length
            ? r.signals.map((sig) => `${sig.label} (${sig.weight >= 0 ? '+' : ''}${sig.weight})`).join(', ')
            : 'Tidak ada sinyal pemicu';
          const sampleParts = [r.sampleAgent, r.sampleIp].filter(Boolean).join(' · ') || '—';
          const desc = r.ruleDescription ? ` · ${r.ruleDescription}` : '';
          tr.innerHTML = `
            <td><span class="chip mode-reporting">${B.esc(r.tenant || 'unknown')}</span></td>
            <td><span class="mono">${B.esc(r.ruleId || '—')}</span>${B.esc(desc)}</td>
            <td class="mono">Lv ${Number(r.maxRuleLevel || 0)}</td>
            <td><span class="chip" title="${B.esc(sigTxt)}">Skor ${Number(r.score || 0)}</span> <span class="field-hint">${B.esc(sigTxt)}</span></td>
            <td class="mono">${Number(r.count || 0)}</td>
            <td class="mono">${B.esc(sampleParts)}</td>
            <td class="mono">${r.lastSeen ? B.esc(B.fmtWib(r.lastSeen)) : '—'}</td>
            <td><button type="button" class="btn ghost btn-xs ps-act-drop-inspect">Lihat Alert</button></td>
          `;
          tr.querySelector('.ps-act-drop-inspect')?.addEventListener('click', (e) => {
            openPreDroppedInspector(r, 'triage-stats', e.currentTarget);
          });
          pdBody.appendChild(tr);
        }
      }
    }
  }

  async function fetchTriageStats(silent = false) {
    try {
      const res = await B.apiFetch('/api/triage/stats');
      if (res?.ok) {
        triageState.statsData = res;
        renderTriageStats(res);
        renderDashboardTelemetry();
        renderPreScoringResultsPage();
        if (!$('#view-triage-exclusions')?.hidden) renderExclusionsPage();
      }
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat statistik triage', body: err.message });
    }
  }

  async function openPreDroppedInspector(entry, returnView = 'triage-prescoring', triggerBtn = null) {
    if (!entry?.key) return;
    const prevText = triggerBtn?.textContent || 'Lihat Alert';
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = 'Memuat…';
    }
    try {
      const res = await B.apiFetch(`/api/triage/prescoring/dropped?key=${encodeURIComponent(entry.key)}`);
      const alerts = Array.isArray(res?.alerts) ? res.alerts : [];
      if (!alerts.length) {
        B.toast({
          type: 'info',
          title: 'Belum ada sampel log untuk rule ini',
          body: 'Tarik alert ulang atau periksa menu Live Wazuh untuk log mentahnya.',
        });
        return;
      }
      const desc = entry.ruleDescription || 'Skor di bawah Zona Abu-abu';
      openAlertInspector({
        source: 'history',
        returnView,
        title: `Pre-Skip: Rule ${entry.ruleId || '—'} — ${desc}`,
        tenant: entry.tenant || 'unknown',
        badges: [
          { text: `Pre-Skip (Skor ${Number(entry.score || 0)})`, cls: 'verdict-review' },
          { text: `Lv ${Number(entry.maxRuleLevel || 0)}`, cls: 'mode-reporting' },
          { text: `${alerts.length} dari ${Number(entry.count || alerts.length)} alert`, cls: 'mode-reporting' },
        ],
        alerts,
      });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal memuat alert Pre-Skip', body: err.message });
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = prevText;
      }
    }
  }

  async function openEmbeddingDedupInspector(entry, returnView = 'triage-prescoring', triggerBtn = null) {
    if (!entry || !entry.key) return;
    const prevText = triggerBtn ? triggerBtn.textContent : '';
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = 'Memuat…';
    }
    try {
      const res = await B.apiFetch(`/api/triage/prescoring/dedup?key=${encodeURIComponent(entry.key)}`);
      const alerts = Array.isArray(res?.alerts) ? res.alerts : [];
      if (!alerts.length) {
        B.toast({
          type: 'info',
          title: 'Belum ada sampel log untuk entri dedup ini',
          body: 'Tarik alert ulang saat fitur dedup bge-m3 aktif untuk menangkap sampel log.',
        });
        return;
      }
      const simPct = (Number(entry.similarity || 0) * 100).toFixed(1);
      const mergedLbl = entry.mergedDesc ? `${entry.mergedRuleId || '—'} (${entry.mergedDesc})` : (entry.mergedRuleId || '—');
      const repLbl = entry.representativeDesc ? `${entry.representativeRuleId || '—'} (${entry.representativeDesc})` : (entry.representativeRuleId || '—');
      openAlertInspector({
        source: 'history',
        returnView,
        title: `Dedup bge-m3: Rule ${mergedLbl} → ${repLbl}`,
        tenant: entry.tenant || 'unknown',
        badges: [
          { text: 'Dedup bge-m3', cls: 'mode-reporting' },
          { text: `Sim ${simPct}%`, cls: 'verdict-review' },
          { text: `${Number(entry.mergedCandidates || 0)} kandidat · ${Number(entry.mergedAlerts || 0)} alert digabung`, cls: 'mode-reporting' },
        ],
        alerts,
      });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal memuat alert Dedup', body: err.message });
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = prevText;
      }
    }
  }

  async function openDivertedGroupInspector(entry, returnView = 'triage-prescoring', triggerBtn = null) {
    if (!entry || !entry.key) return;
    const prevText = triggerBtn ? triggerBtn.textContent : '';
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = 'Memuat…';
    }
    try {
      const res = await B.apiFetch(
        `/api/triage/lanes/diverted?lane=${encodeURIComponent(entry.lane || '')}&key=${encodeURIComponent(entry.key)}`,
      );
      const alerts = Array.isArray(res?.alerts) ? res.alerts : [];
      if (!alerts.length) {
        B.toast({
          type: 'info',
          title: 'Belum ada sampel log untuk grup dialihkan ini',
        });
        return;
      }
      const laneName = entry.lane === 'diverted_a' ? 'Dialihkan A (Vulnerability)' : 'Dialihkan B (Kesehatan Agent)';
      openAlertInspector({
        source: 'history',
        returnView,
        title: `${laneName}: ${entry.agent || '—'} · ${entry.bucketLabel || '—'}`,
        tenant: entry.tenant || 'unknown',
        badges: [
          { text: laneName, cls: 'mode-reporting' },
          { text: `Lv ${Number(entry.maxRuleLevel || 0)}`, cls: 'mode-reporting' },
          { text: `${alerts.length} dari ${Number(entry.alertCount || alerts.length)} alert`, cls: 'mode-reporting' },
        ],
        alerts,
      });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal memuat detail jalur dialihkan', body: err.message });
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = prevText;
      }
    }
  }

  async function downloadDivertedExport(lane, filename) {
    try {
      const data = await B.apiFetch(`/api/triage/lanes/export?lane=${encodeURIComponent(lane)}`);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal mengunduh ekspor jalur', body: err.message });
    }
  }

  function renderPreScoringResultsPage() {
    const psCfg = triageState.config?.preScoring || {};
    const lrCfg = triageState.config?.laneRouting || {};
    const psEnabled = Boolean(psCfg.enabled);
    const lrEnabled = Boolean(lrCfg.enabled);
    const directThresh = Number(psCfg.directSelectThreshold ?? 5);
    const greyMin = Number(psCfg.greyZoneMin ?? 2);
    const ws = triageState.snapshot?.workerStatus || triageState.overview?.workerStatus || {};
    const allGroups = triageState.snapshot?.groups || [];
    const allDropped = triageState.statsData?.preDroppedEntries || [];
    const allDedup = triageState.statsData?.embeddingDedupEntries || [];
    const allDivA = triageState.statsData?.divertedVulnGroups || [];
    const allDivB = triageState.statsData?.divertedAgentHealthGroups || [];
    const allDaily = triageState.statsData?.laneDailyStats || [];

    const tf = String(triageState.tenantFilter || '').trim().toLowerCase();
    const q = String(triageState.preScoreSearch || '').trim().toLowerCase();

    const sigSummaryText = (signals) => (
      Array.isArray(signals) && signals.length
        ? signals.map((s) => `${s.label} (${s.weight >= 0 ? '+' : ''}${s.weight})`).join(', ')
        : 'Tidak ada sinyal pemicu'
    );

    const matchGroup = (g) => {
      if (tf && String(g.tenant_mapped || '').trim().toLowerCase() !== tf) return false;
      if (!q) return true;
      const hay = [
        g.tenant_mapped,
        g.incident_title,
        g.ai_reasoning,
        ...(g.rule_ids || []),
        ...(g.source_ips || []),
        ...(g.agents || []).map((a) => a.name),
        ...(g.score_signals || []).map((s) => `${s.label} ${s.detail}`),
      ].join(' ').toLowerCase();
      return hay.includes(q);
    };

    const matchDrop = (r) => {
      if (tf && String(r.tenant || '').trim().toLowerCase() !== tf) return false;
      if (!q) return true;
      const hay = [
        r.tenant,
        r.ruleId,
        r.ruleDescription,
        r.sampleAgent,
        r.sampleIp,
        ...(r.signals || []).map((s) => `${s.label} ${s.detail}`),
      ].join(' ').toLowerCase();
      return hay.includes(q);
    };

    const matchDedup = (r) => {
      if (tf && String(r.tenant || '').trim().toLowerCase() !== tf) return false;
      if (!q) return true;
      const hay = [
        r.tenant,
        r.representativeRuleId,
        r.representativeDesc,
        r.mergedRuleId,
        r.mergedDesc,
        r.sampleAgent,
        r.sampleIp,
      ].join(' ').toLowerCase();
      return hay.includes(q);
    };

    const matchDiverted = (r) => {
      if (tf && String(r.tenant || '').trim().toLowerCase() !== tf) return false;
      if (!q) return true;
      const hay = [
        r.tenant,
        r.agent,
        r.bucketLabel,
        ...Object.keys(r.ruleCounts || {}),
        ...(r.ruleDescriptions || []),
        ...(r.uniqueValues || []),
      ].join(' ').toLowerCase();
      return hay.includes(q);
    };

    const directGroups = allGroups.filter(
      (g) => (g.pre_score_route === 'direct_select' || g.pre_score_route === 'lane_auto_pass') && matchGroup(g),
    );
    const greyGroups = allGroups.filter((g) => g.pre_score_route === 'grey_zone' && matchGroup(g));
    const droppedRows = allDropped.filter(matchDrop);
    const dedupRows = allDedup.filter(matchDedup);
    const divARows = allDivA.filter(matchDiverted);
    const divBRows = allDivB.filter(matchDiverted);
    const dailyRows = allDaily.filter((d) => !q || String(d.date || '').toLowerCase().includes(q));

    const sumGroupAlerts = (list) => list.reduce((acc, g) => acc + Number(g.alert_count || g.alerts?.length || 0), 0);
    const directAlerts = sumGroupAlerts(directGroups);
    const greyAlerts = sumGroupAlerts(greyGroups);
    const droppedAlerts = droppedRows.reduce((acc, r) => acc + Number(r.count || 0), 0);
    const dedupSavedTotal = dedupRows.reduce((acc, r) => acc + Number(r.mergedCandidates || 0), 0);
    const dedupAlertsTotal = dedupRows.reduce((acc, r) => acc + Number(r.mergedAlerts || 0), 0);
    const divAAlerts = divARows.reduce((acc, r) => acc + Number(r.alertCount || 0), 0);
    const divBAlerts = divBRows.reduce((acc, r) => acc + Number(r.alertCount || 0), 0);
    const totalBadge = directGroups.length + droppedAlerts + dedupSavedTotal;

    const sideBadge = $('#tab-triage-prescoring-count');
    if (sideBadge) {
      sideBadge.textContent = String(totalBadge);
      sideBadge.classList.toggle('has-pending', totalBadge > 0);
    }

    const viewEl = $('#view-triage-prescoring');
    if (!viewEl) return;

    const statusPill = $('#ps-res-status-pill');
    if (statusPill) {
      if (lrEnabled) {
        statusPill.textContent = psEnabled ? 'Routing Jalur + Pre-Scoring Aktif' : 'Routing Jalur Aktif';
        statusPill.className = 'sync-pill';
      } else {
        statusPill.textContent = psEnabled ? 'Pre-Scoring Aktif' : 'Pre-Scoring Nonaktif';
        statusPill.className = psEnabled ? 'sync-pill' : 'sync-pill idle';
      }
    }
    if ($('#ps-res-thresholds')) {
      $('#ps-res-thresholds').textContent = lrEnabled
        ? '6 Jalur Tetap (Dialihkan A/B · Jalur 1–4)'
        : `Bypass >= ${directThresh} · Zona Abu-abu >= ${greyMin}`;
    }

    if ($('#ps-kpi-direct-val')) $('#ps-kpi-direct-val').textContent = String(directGroups.length);
    if ($('#ps-kpi-direct-sub')) $('#ps-kpi-direct-sub').textContent = `${directAlerts} alert langsung True Positive`;
    if ($('#ps-kpi-grey-val')) $('#ps-kpi-grey-val').textContent = String(greyGroups.length);
    if ($('#ps-kpi-grey-sub')) $('#ps-kpi-grey-sub').textContent = `${greyAlerts} alert diteruskan ke AI`;
    if ($('#ps-kpi-dropped-val')) $('#ps-kpi-dropped-val').textContent = String(droppedAlerts);
    if ($('#ps-kpi-dropped-sub')) $('#ps-kpi-dropped-sub').textContent = `${droppedRows.length} pola rule tercatat`;
    const dedupKpiVal = dedupSavedTotal || Number(ws.embeddingDedupSaved || 0);
    if ($('#ps-kpi-dedup-val')) $('#ps-kpi-dedup-val').textContent = String(dedupKpiVal);
    if ($('#ps-kpi-dedup-sub')) {
      $('#ps-kpi-dedup-sub').textContent = dedupRows.length > 0
        ? `${dedupRows.length} pasangan rule · ${dedupAlertsTotal} alert digabung`
        : 'Belum ada kandidat digabung';
    }

    if ($('#ps-tab-count-direct')) $('#ps-tab-count-direct').textContent = String(directGroups.length);
    if ($('#ps-tab-count-dropped')) $('#ps-tab-count-dropped').textContent = String(droppedAlerts);
    if ($('#ps-tab-count-grey')) $('#ps-tab-count-grey').textContent = String(greyGroups.length);
    if ($('#ps-tab-count-dedup')) $('#ps-tab-count-dedup').textContent = String(dedupSavedTotal);
    if ($('#ps-tab-count-diva')) $('#ps-tab-count-diva').textContent = String(divAAlerts);
    if ($('#ps-tab-count-divb')) $('#ps-tab-count-divb').textContent = String(divBAlerts);
    if ($('#ps-tab-count-daily')) $('#ps-tab-count-daily').textContent = String(dailyRows.length);

    const allowedTabs = ['direct', 'dropped', 'grey', 'dedup', 'diverted_a', 'diverted_b', 'lane_daily'];
    const activeTab = allowedTabs.includes(triageState.preScoreTab) ? triageState.preScoreTab : 'dropped';
    document.querySelectorAll('.ps-res-tab-btn[data-ps-tab]').forEach((btn) => {
      const on = btn.dataset.psTab === activeTab;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', String(on));
    });
    if ($('#ps-panel-direct')) $('#ps-panel-direct').hidden = activeTab !== 'direct';
    if ($('#ps-panel-dropped')) $('#ps-panel-dropped').hidden = activeTab !== 'dropped';
    if ($('#ps-panel-grey')) $('#ps-panel-grey').hidden = activeTab !== 'grey';
    if ($('#ps-panel-dedup')) $('#ps-panel-dedup').hidden = activeTab !== 'dedup';
    if ($('#ps-panel-diva')) $('#ps-panel-diva').hidden = activeTab !== 'diverted_a';
    if ($('#ps-panel-divb')) $('#ps-panel-divb').hidden = activeTab !== 'diverted_b';
    if ($('#ps-panel-daily')) $('#ps-panel-daily').hidden = activeTab !== 'lane_daily';

    if (viewEl.hidden) return;

    const dBody = $('#ps-direct-tbody');
    const dEmpty = $('#ps-direct-empty');
    if (dBody && dEmpty) {
      dBody.innerHTML = '';
      dEmpty.hidden = directGroups.length > 0;
      for (const g of directGroups) {
        const tr = document.createElement('tr');
        const sigTxt = sigSummaryText(g.score_signals);
        const rules = (g.rule_ids || []).join(', ') || '—';
        const sampleHost = (g.agents || [])[0]?.name || '—';
        const sampleIp = (g.source_ips || [])[0] || '';
        const hostIp = sampleIp ? `${sampleHost} · ${sampleIp}` : sampleHost;
        const cnt = Number(g.alert_count || g.alerts?.length || 0);
        tr.innerHTML = `
          <td><span class="chip mode-reporting">${B.esc(g.tenant_mapped || 'unknown')}</span></td>
          <td><strong>${B.esc(g.incident_title || 'True Positive (Pre-Scoring)')}</strong><div class="field-hint mono">Rule ${B.esc(rules)}</div></td>
          <td class="mono">Lv ${Number(g.max_rule_level || 0)}</td>
          <td><span class="chip verdict-tp" title="${B.esc(sigTxt)}">Skor ${Number(g.pre_score || 0) >= 0 ? `+${Number(g.pre_score || 0)}` : Number(g.pre_score || 0)}</span> <span class="field-hint">${B.esc(sigTxt)}</span></td>
          <td class="mono">${cnt}</td>
          <td class="mono">${B.esc(hostIp)}</td>
          <td>
            <div class="ps-res-actions">
              <button type="button" class="btn ghost btn-xs ps-act-inspect" data-gid="${B.esc(g.group_id)}">Lihat Alert</button>
              <button type="button" class="btn ghost btn-xs ps-act-log" data-gid="${B.esc(g.group_id)}">Quick Log</button>
              <button type="button" class="btn primary btn-xs ps-act-promote" data-gid="${B.esc(g.group_id)}">Buat Case</button>
            </div>
          </td>
        `;
        tr.querySelector('.ps-act-inspect')?.addEventListener('click', () => {
          openAlertInspector({ source: 'queue', returnView: 'triage-prescoring', groupId: g.group_id });
        });
        tr.querySelector('.ps-act-log')?.addEventListener('click', () => openTriageDrawer(g.group_id, false));
        tr.querySelector('.ps-act-promote')?.addEventListener('click', () => {
          promoteFromTriage({ groupId: g.group_id, workspace: B.getActiveWorkspace(), resetWatermark: false, isBatch24h: false });
        });
        dBody.appendChild(tr);
      }
    }

    const pBody = $('#ps-dropped-tbody');
    const pEmpty = $('#ps-dropped-empty');
    if (pBody && pEmpty) {
      pBody.innerHTML = '';
      pEmpty.hidden = droppedRows.length > 0;
      for (const r of droppedRows) {
        const tr = document.createElement('tr');
        const sigTxt = sigSummaryText(r.signals);
        const sampleParts = [r.sampleAgent, r.sampleIp].filter(Boolean).join(' · ') || '—';
        const desc = r.ruleDescription ? ` · ${r.ruleDescription}` : '';
        tr.innerHTML = `
          <td><span class="chip mode-reporting">${B.esc(r.tenant || 'unknown')}</span></td>
          <td><span class="mono">${B.esc(r.ruleId || '—')}</span>${B.esc(desc)}</td>
          <td class="mono">Lv ${Number(r.maxRuleLevel || 0)}</td>
          <td><span class="chip" title="${B.esc(sigTxt)}">Skor ${Number(r.score || 0)}</span> <span class="field-hint">${B.esc(sigTxt)}</span></td>
          <td class="mono">${Number(r.count || 0)}</td>
          <td class="mono">${B.esc(sampleParts)}</td>
          <td class="mono">${r.lastSeen ? B.esc(B.fmtWib(r.lastSeen)) : '—'}</td>
          <td><button type="button" class="btn ghost btn-xs ps-act-drop-inspect">Lihat Alert</button></td>
        `;
        tr.querySelector('.ps-act-drop-inspect')?.addEventListener('click', (e) => {
          openPreDroppedInspector(r, 'triage-prescoring', e.currentTarget);
        });
        pBody.appendChild(tr);
      }
    }

    const gBody = $('#ps-grey-tbody');
    const gEmpty = $('#ps-grey-empty');
    if (gBody && gEmpty) {
      gBody.innerHTML = '';
      gEmpty.hidden = greyGroups.length > 0;
      for (const g of greyGroups) {
        const tr = document.createElement('tr');
        const sigTxt = sigSummaryText(g.score_signals);
        const rules = (g.rule_ids || []).join(', ') || '—';
        const cnt = Number(g.alert_count || g.alerts?.length || 0);
        const vCls = g.verdict === 'TRUE_POSITIVE' ? 'verdict-tp' : (g.verdict === 'FALSE_POSITIVE' ? 'verdict-fp' : 'verdict-review');
        const vLbl = g.verdict === 'TRUE_POSITIVE' ? 'True Positive' : (g.verdict === 'FALSE_POSITIVE' ? 'False Positive' : 'Perlu Ditinjau');
        tr.innerHTML = `
          <td><span class="chip mode-reporting">${B.esc(g.tenant_mapped || 'unknown')}</span></td>
          <td><strong>${B.esc(g.incident_title || 'Security Incident')}</strong><div class="field-hint mono">Rule ${B.esc(rules)} · Lv ${Number(g.max_rule_level || 0)}</div></td>
          <td><span class="chip mode-reporting" title="${B.esc(sigTxt)}">Skor +${Number(g.pre_score || 0)}</span> <span class="field-hint">${B.esc(sigTxt)}</span></td>
          <td><span class="chip ${vCls}">${vLbl}</span></td>
          <td class="field-hint">${B.esc(g.ai_reasoning || '—')}</td>
          <td class="mono">${cnt}</td>
          <td>
            <div class="ps-res-actions">
              <button type="button" class="btn ghost btn-xs ps-act-inspect" data-gid="${B.esc(g.group_id)}">Lihat Alert</button>
              <button type="button" class="btn ghost btn-xs ps-act-log" data-gid="${B.esc(g.group_id)}">Quick Log</button>
              <button type="button" class="btn primary btn-xs ps-act-promote" data-gid="${B.esc(g.group_id)}">Buat Case</button>
            </div>
          </td>
        `;
        tr.querySelector('.ps-act-inspect')?.addEventListener('click', () => {
          openAlertInspector({ source: 'queue', returnView: 'triage-prescoring', groupId: g.group_id });
        });
        tr.querySelector('.ps-act-log')?.addEventListener('click', () => openTriageDrawer(g.group_id, false));
        tr.querySelector('.ps-act-promote')?.addEventListener('click', () => {
          promoteFromTriage({ groupId: g.group_id, workspace: B.getActiveWorkspace(), resetWatermark: false, isBatch24h: false });
        });
        gBody.appendChild(tr);
      }
    }

    const dedupBody = $('#ps-dedup-tbody');
    const dedupEmpty = $('#ps-dedup-empty');
    if (dedupBody && dedupEmpty) {
      dedupBody.innerHTML = '';
      dedupEmpty.hidden = dedupRows.length > 0;
      for (const r of dedupRows) {
        const tr = document.createElement('tr');
        const simPct = (Number(r.similarity || 0) * 100).toFixed(1);
        const mergedDesc = r.mergedDesc ? ` · ${r.mergedDesc}` : '';
        const repDesc = r.representativeDesc ? ` · ${r.representativeDesc}` : '';
        const sampleParts = [r.sampleAgent, r.sampleIp].filter(Boolean).join(' · ') || '—';
        tr.innerHTML = `
          <td><span class="chip mode-reporting">${B.esc(r.tenant || 'unknown')}</span></td>
          <td>
            <div><span class="mono">${B.esc(r.mergedRuleId || '—')}</span>${B.esc(mergedDesc)}</div>
            <div class="field-hint">→ Gabung ke Rule <span class="mono">${B.esc(r.representativeRuleId || '—')}</span>${B.esc(repDesc)}</div>
          </td>
          <td><span class="chip verdict-review">${B.esc(simPct)}%</span></td>
          <td class="mono">${Number(r.mergedCandidates || 0)}x · ${Number(r.mergedAlerts || 0)} alert</td>
          <td class="mono">${B.esc(sampleParts)}</td>
          <td class="mono">${r.lastSeen ? B.esc(B.fmtWib(r.lastSeen)) : '—'}</td>
          <td><button type="button" class="btn ghost btn-xs ps-act-dedup-inspect">Lihat Alert</button></td>
        `;
        tr.querySelector('.ps-act-dedup-inspect')?.addEventListener('click', (e) => {
          openEmbeddingDedupInspector(r, 'triage-prescoring', e.currentTarget);
        });
        dedupBody.appendChild(tr);
      }
    }

    const fmtRuleCounts = (rc) => Object.entries(rc || {}).map(([k, v]) => `${k} (${v}x)`).join(', ') || '—';

    const divABody = $('#ps-diva-tbody');
    const divAEmpty = $('#ps-diva-empty');
    if (divABody && divAEmpty) {
      divABody.innerHTML = '';
      divAEmpty.hidden = divARows.length > 0;
      for (const r of divARows) {
        const tr = document.createElement('tr');
        const cveTxt = (r.uniqueValues || []).join(', ') || '—';
        tr.innerHTML = `
          <td><span class="chip mode-reporting">${B.esc(r.tenant || 'unknown')}</span></td>
          <td class="mono">${B.esc(r.agent || '—')}</td>
          <td class="mono">${B.esc(r.bucketLabel || '—')}</td>
          <td><span class="mono">${B.esc(fmtRuleCounts(r.ruleCounts))}</span><div class="field-hint">${B.esc((r.ruleDescriptions || [])[0] || '')}</div></td>
          <td class="mono">${B.esc(cveTxt)}</td>
          <td class="mono">${Number(r.alertCount || 0)}</td>
          <td><button type="button" class="btn ghost btn-xs ps-act-diva-inspect">Lihat Alert</button></td>
        `;
        tr.querySelector('.ps-act-diva-inspect')?.addEventListener('click', (e) => {
          openDivertedGroupInspector(r, 'triage-prescoring', e.currentTarget);
        });
        divABody.appendChild(tr);
      }
    }

    const divBBody = $('#ps-divb-tbody');
    const divBEmpty = $('#ps-divb-empty');
    if (divBBody && divBEmpty) {
      divBBody.innerHTML = '';
      divBEmpty.hidden = divBRows.length > 0;
      for (const r of divBRows) {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><span class="chip mode-reporting">${B.esc(r.tenant || 'unknown')}</span></td>
          <td class="mono">${B.esc(r.agent || '—')}</td>
          <td class="mono">${B.esc(r.bucketLabel || '—')}</td>
          <td><span class="mono">${B.esc(fmtRuleCounts(r.ruleCounts))}</span><div class="field-hint">${B.esc((r.ruleDescriptions || [])[0] || '')}</div></td>
          <td class="mono">${Number(r.alertCount || 0)}</td>
          <td class="mono">${r.lastSeen ? B.esc(B.fmtWib(r.lastSeen)) : '—'}</td>
          <td><button type="button" class="btn ghost btn-xs ps-act-divb-inspect">Lihat Alert</button></td>
        `;
        tr.querySelector('.ps-act-divb-inspect')?.addEventListener('click', (e) => {
          openDivertedGroupInspector(r, 'triage-prescoring', e.currentTarget);
        });
        divBBody.appendChild(tr);
      }
    }

    const dailyBody = $('#ps-daily-tbody');
    const dailyEmpty = $('#ps-daily-empty');
    if (dailyBody && dailyEmpty) {
      dailyBody.innerHTML = '';
      dailyEmpty.hidden = dailyRows.length > 0;
      const cell = (row, laneKey) => {
        const g = Number(row.groupsByLane?.[laneKey] || 0);
        const a = Number(row.alertsByLane?.[laneKey] || 0);
        return `${g}g / ${a}a`;
      };
      for (const d of dailyRows) {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td class="mono"><strong>${B.esc(d.date || '—')}</strong></td>
          <td class="mono">${B.esc(cell(d, 'diverted_a'))}</td>
          <td class="mono">${B.esc(cell(d, 'diverted_b'))}</td>
          <td class="mono">${B.esc(cell(d, 'lane_1'))}</td>
          <td class="mono">${B.esc(cell(d, 'lane_2'))}</td>
          <td class="mono">${B.esc(cell(d, 'lane_3'))}</td>
          <td class="mono">${B.esc(cell(d, 'lane_4'))}</td>
          <td class="mono">${Number(d.noiseFilteredAlerts || 0)}</td>
          <td class="mono">${Number(d.autoPassedGroups || 0)} / ${Number(d.llmEvaluatedGroups || 0)}</td>
        `;
        dailyBody.appendChild(tr);
      }
    }
  }

  function renderEvaluationsView(data) {
    if (!data) return;
    const sum = data.summary || {};
    const total = Number(sum.totalEvaluated || 0);
    const correct = Number(sum.correctCount || 0);
    const incorrect = Number(sum.incorrectCount || 0);
    const acc = Number(sum.accuracyPct || 0);
    const avgScore = Number(sum.avgScore || 0);
    const tpPrec = Number(sum.tpPrecisionPct || 0);
    const tpRecall = Number(sum.tpRecallPct || 0);
    const escRecall = Number(sum.escalationRecallPct || 0);
    const fnCount = Number(sum.falseNegativeCount || 0);
    const fpOver = Number(sum.falsePositiveOvercallCount || 0);

    if ($('#tab-triage-evaluations-count')) {
      $('#tab-triage-evaluations-count').textContent = String(total);
    }
    if ($('#eval-summary-pill')) {
      $('#eval-summary-pill').textContent = `${total} Dinilai (${acc}%)`;
      $('#eval-summary-pill').className = total > 0 ? 'sync-pill' : 'sync-pill idle';
    }
    if ($('#eval-kpi-accuracy')) $('#eval-kpi-accuracy').textContent = `${acc}%`;
    if ($('#eval-kpi-correct-sub')) $('#eval-kpi-correct-sub').textContent = `${correct} tepat · ${incorrect} dikoreksi`;
    if ($('#eval-kpi-score')) $('#eval-kpi-score').textContent = `${avgScore.toFixed(2)} / 5`;
    if ($('#eval-kpi-score-sub')) $('#eval-kpi-score-sub').textContent = total > 0 ? `Dari ${total} evaluasi analis` : 'Skala kualitas 1–5 dari analis';
    if ($('#eval-kpi-tp-prec')) $('#eval-kpi-tp-prec').textContent = `${tpPrec}%`;
    if ($('#eval-kpi-fp-over-sub')) $('#eval-kpi-fp-over-sub').textContent = `${fpOver} overcall (TP salah)`;
    if ($('#eval-kpi-recall')) $('#eval-kpi-recall').textContent = `${escRecall}%`;
    if ($('#eval-kpi-recall-sub')) $('#eval-kpi-recall-sub').textContent = `Strict TP Recall: ${tpRecall}% · Target >= 95%`;
    if ($('#eval-kpi-fn')) $('#eval-kpi-fn').textContent = String(fnCount);
    if ($('#eval-kpi-fn-sub')) $('#eval-kpi-fn-sub').textContent = `${fnCount} dikoreksi jadi True Positive`;

    const modelSel = $('#eval-filter-model');
    if (modelSel) {
      const prevM = modelSel.value;
      const models = Array.isArray(data.models) ? data.models : [];
      modelSel.innerHTML = ['<option value="">Semua Model</option>', ...models.map((m) => `<option value="${B.esc(m)}">${B.esc(m)}</option>`)].join('');
      if (models.includes(prevM)) modelSel.value = prevM;
    }

    const tenantSel = $('#eval-filter-tenant');
    if (tenantSel) {
      const prevT = tenantSel.value;
      const tenants = Array.isArray(data.tenants) ? data.tenants : [];
      tenantSel.innerHTML = ['<option value="">Semua Tenant</option>', ...tenants.map((t) => `<option value="${B.esc(t)}">${B.esc(t)}</option>`)].join('');
      if (tenants.includes(prevT)) tenantSel.value = prevT;
    }

    const mBody = $('#eval-model-tbody');
    const mEmpty = $('#eval-model-empty');
    if (mBody && mEmpty) {
      mBody.innerHTML = '';
      const rows = Array.isArray(data.byModel) ? data.byModel : [];
      if (!rows.length) {
        mEmpty.hidden = false;
      } else {
        mEmpty.hidden = true;
        for (const r of rows) {
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td class="mono">${B.esc(r.model)}</td>
            <td class="mono">${r.total}</td>
            <td class="mono">${r.correct}</td>
            <td class="mono">${r.incorrect}</td>
            <td><span class="eval-status-badge ${r.accuracyPct >= 80 ? 'is-ok' : 'is-fix'}">${r.accuracyPct}%</span></td>
            <td><span class="eval-status-badge ${Number(r.escalationRecallPct || 0) >= 95 ? 'is-ok' : 'is-fix'}" title="Strict TP Recall: ${Number(r.tpRecallPct || 0)}%">${Number(r.escalationRecallPct || 0)}%</span></td>
            <td><span class="eval-score-badge">${Number(r.avgScore || 0).toFixed(2)}</span></td>
          `;
          mBody.appendChild(tr);
        }
      }
    }

    const cBody = $('#eval-confusion-tbody');
    if (cBody) {
      const cf = data.confusion || {};
      const matrixRows = [
        { label: 'AI: True Positive', c1: cf.tpAsTp || 0, c2: cf.tpAsReview || 0, c3: cf.tpAsFp || 0, matchCol: 1 },
        { label: 'AI: Perlu Ditinjau', c1: cf.reviewAsTp || 0, c2: cf.reviewAsReview || 0, c3: cf.reviewAsFp || 0, matchCol: 2 },
        { label: 'AI: False Positive', c1: cf.fpAsTp || 0, c2: cf.fpAsReview || 0, c3: cf.fpAsFp || 0, matchCol: 3 },
      ];
      cBody.innerHTML = matrixRows.map((row) => {
        const cls = (col, val) => (col === row.matchCol ? 'eval-cell-match' : val > 0 ? 'eval-cell-miss' : '');
        return `
          <tr>
            <td><strong>${row.label}</strong></td>
            <td class="mono ${cls(1, row.c1)}">${row.c1}</td>
            <td class="mono ${cls(2, row.c2)}">${row.c2}</td>
            <td class="mono ${cls(3, row.c3)}">${row.c3}</td>
          </tr>
        `;
      }).join('');
    }

    const pendingList = $('#eval-pending-list');
    const pendingEmpty = $('#eval-pending-empty');
    const pendingCount = $('#eval-pending-count');
    if (pendingList && pendingEmpty) {
      pendingList.innerHTML = '';
      const pending = Array.isArray(data.pendingGroups) ? data.pendingGroups : [];
      if (pendingCount) pendingCount.textContent = `${pending.length} grup`;
      if (!pending.length) {
        pendingEmpty.hidden = false;
      } else {
        pendingEmpty.hidden = true;
        for (const g of pending.slice(0, 30)) {
          const aiMeta = VERDICT_META[g.aiVerdict] || VERDICT_META.NEEDS_REVIEW;
          const row = document.createElement('div');
          row.className = 'eval-pending-row';
          const statusChip = g.evaluated
            ? `<span class="eval-status-badge is-ok">Dinilai · Skor ${g.existingScore || 5}/5</span>`
            : '<span class="chip">Belum Dinilai</span>';
          row.innerHTML = `
            <div class="eval-pending-main">
              <div class="triage-card-badges">
                <span class="chip ${aiMeta.cls}">AI: ${B.esc(aiMeta.label)}</span>
                <span class="chip mode-reporting">${B.esc(g.tenant || 'unassigned')}</span>
                <span class="chip ai-indigo mono">${B.esc(g.aiModel || '—')}</span>
                <span class="chip">${B.esc(g.alertCount || 0)} alert</span>
                ${statusChip}
              </div>
              <strong>${B.esc(g.incidentTitle || 'Security Incident')}</strong>
              <span class="field-hint">${B.esc(g.aiReasoning || '—')}</span>
            </div>
            <div class="eval-pending-actions">
              <button type="button" class="btn ghost btn-xs act-eval-agree">Sesuai ✓</button>
              <button type="button" class="btn ai btn-xs act-eval-open">${g.evaluated ? 'Edit Nilai' : 'Koreksi / Nilai'}</button>
            </div>
          `;
          $('.act-eval-agree', row)?.addEventListener('click', () => {
            submitEvaluation({
              groupId: g.groupId,
              source: g.source,
              analystVerdict: g.aiVerdict,
              score: 5,
              note: '',
              applyVerdict: false,
            });
          });
          $('.act-eval-open', row)?.addEventListener('click', () => {
            openEvalModal({
              groupId: g.groupId,
              source: g.source,
              tenant: g.tenant,
              incidentTitle: g.incidentTitle,
              aiVerdict: g.aiVerdict,
              aiModel: g.aiModel,
              aiReasoning: g.aiReasoning,
              existingVerdict: g.existingAnalystVerdict,
              existingScore: g.existingScore,
            });
          });
          pendingList.appendChild(row);
        }
      }
    }

    const hBody = $('#eval-history-tbody');
    const hEmpty = $('#eval-history-empty');
    if (hBody && hEmpty) {
      hBody.innerHTML = '';
      const entries = Array.isArray(data.items) ? data.items : [];
      if (!entries.length) {
        hEmpty.hidden = false;
      } else {
        hEmpty.hidden = true;
        for (const ev of entries) {
          const aiMeta = VERDICT_META[ev.aiVerdict] || VERDICT_META.NEEDS_REVIEW;
          const anMeta = VERDICT_META[ev.analystVerdict] || VERDICT_META.NEEDS_REVIEW;
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td class="mono">${B.esc(B.fmtWib(ev.updatedAt || ev.createdAt))}</td>
            <td>
              <div><span class="chip mode-reporting">${B.esc(ev.tenant || '—')}</span> <strong>${B.esc(ev.incidentTitle || '—')}</strong></div>
              <div class="field-hint mono">Rule: ${B.esc((ev.ruleIds || []).join(', ') || '—')} · ${ev.alertCount || 0} alert</div>
            </td>
            <td class="mono">${B.esc(ev.aiModel || '—')}</td>
            <td>
              <span class="chip ${aiMeta.cls}">${B.esc(aiMeta.label)}</span>
              <span> → </span>
              <span class="chip ${anMeta.cls}">${B.esc(anMeta.label)}</span>
            </td>
            <td>
              <span class="eval-score-badge">${ev.score}/5</span>
              <span class="eval-status-badge ${ev.isCorrect ? 'is-ok' : 'is-fix'}">${ev.isCorrect ? 'Tepat' : 'Dikoreksi'}</span>
            </td>
            <td>
              <div>${B.esc(ev.note || '—')}</div>
              <div class="field-hint">Oleh: ${B.esc(ev.evaluatedBy || 'analis')}</div>
            </td>
            <td>
              <button type="button" class="btn danger btn-xs act-eval-del">Hapus</button>
            </td>
          `;
          wireDoubleConfirm($('.act-eval-del', tr), 'Konfirmasi Hapus', async () => {
            try {
              const delRes = await B.apiFetch(`/api/triage/evaluations/${encodeURIComponent(ev.id)}`, { method: 'DELETE' });
              if (delRes?.evaluations) {
                triageState.evaluationsData = delRes.evaluations;
                renderEvaluationsView(delRes.evaluations);
              } else {
                fetchEvaluations(true);
              }
              B.toast({ type: 'info', title: 'Data penilaian dihapus' });
            } catch (err) {
              B.toast({ type: 'error', title: 'Gagal menghapus penilaian', body: err.message });
            }
          });
          hBody.appendChild(tr);
        }
      }
    }
  }

  async function fetchEvaluations(silent = false) {
    const params = new URLSearchParams();
    const model = ($('#eval-filter-model')?.value || '').trim();
    const tenant = ($('#eval-filter-tenant')?.value || '').trim();
    const status = ($('#eval-filter-status')?.value || '').trim();
    const q = ($('#eval-search')?.value || '').trim();
    if (model) params.set('model', model);
    if (tenant) params.set('tenant', tenant);
    if (status) params.set('status', status);
    if (q) params.set('q', q);
    const qs = params.toString();
    try {
      const res = await B.apiFetch('/api/triage/evaluations' + (qs ? `?${qs}` : ''));
      if (res?.ok) {
        triageState.evaluationsData = res;
        renderEvaluationsView(res);
      }
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat data penilaian AI', body: err.message });
    }
  }

  function closeEvalModal() {
    const modal = $('#eval-modal');
    if (modal) modal.hidden = true;
    triageState.evalModalCtx = null;
    if (triageState.lastFocusEvalModal && typeof triageState.lastFocusEvalModal.focus === 'function') {
      try { triageState.lastFocusEvalModal.focus(); } catch {}
    }
    triageState.lastFocusEvalModal = null;
  }

  function openEvalModal(ctx) {
    const modal = $('#eval-modal');
    if (!modal || !ctx) return;
    triageState.lastFocusEvalModal = document.activeElement;
    triageState.evalModalCtx = ctx;
    if ($('#eval-modal-title')) $('#eval-modal-title').textContent = `Nilai AI: ${ctx.incidentTitle || 'Security Incident'}`;
    if ($('#eval-modal-meta')) {
      const aiMeta = VERDICT_META[ctx.aiVerdict] || VERDICT_META.NEEDS_REVIEW;
      const modelTxt = ctx.aiModel ? ` · Model: ${ctx.aiModel}` : '';
      $('#eval-modal-meta').textContent = `Tenant: ${ctx.tenant || '—'} · Verdict AI: ${aiMeta.label}${modelTxt}`;
    }
    if ($('#eval-modal-reasoning')) $('#eval-modal-reasoning').textContent = ctx.aiReasoning || '—';
    const targetVerdict = ctx.existingVerdict || ctx.aiVerdict || 'NEEDS_REVIEW';
    if ($('#eval-modal-verdict')) $('#eval-modal-verdict').value = targetVerdict;
    const defaultScore = ctx.existingScore || (targetVerdict === ctx.aiVerdict ? 5 : 2);
    if ($('#eval-modal-score')) $('#eval-modal-score').value = String(defaultScore);
    if ($('#eval-modal-apply')) $('#eval-modal-apply').checked = true;
    if ($('#eval-modal-note')) $('#eval-modal-note').value = ctx.existingNote || '';
    modal.hidden = false;
    $('#eval-modal-verdict')?.focus();
  }

  async function submitEvaluation(payload) {
    const res = await B.apiFetch('/api/triage/evaluations', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res?.evaluations) {
      triageState.evaluationsData = res.evaluations;
      renderEvaluationsView(res.evaluations);
    }
    if (res?.snapshot) {
      if (res.source === 'batch24h') {
        setQueueSnapshot(res.snapshot, true);
        renderBatch24hView();
      } else {
        setQueueSnapshot(res.snapshot, false);
        renderTriageView();
      }
    }
    const ev = res?.evaluation;
    B.toast({
      type: ev?.isCorrect ? 'success' : 'info',
      title: ev?.isCorrect ? 'Verdict AI dinilai tepat' : 'Verdict AI dikoreksi & disimpan',
      body: ev ? `Skor ${ev.score}/5 · Model ${ev.aiModel || '—'}` : '',
    });
    return res;
  }

  const DEFAULT_OLLAMA_PARAMS = {
    temperature: 0.1,
    numCtx: 12288,
    numPredict: 4096,
    topP: 0.85,
    topK: 20,
    repeatPenalty: 1.05,
    microBatchSize: 8,
    timeoutSec: 120,
    keepAlive: '2m',
    think: false,
    useJsonSchema: true,
  };

  function parseNonNegInt(raw, fallback = 0) {
    const s = String(raw ?? '').trim();
    if (s === '') return fallback;
    const n = Number(s);
    if (!Number.isFinite(n) || n < 0) return fallback;
    return Math.floor(n);
  }

  function parseNumOr(raw, fallback) {
    const s = String(raw ?? '').trim();
    if (s === '') return fallback;
    const n = Number(s);
    return Number.isFinite(n) ? n : fallback;
  }

  function syncConfigToSnapshot(cfg) {
    if (!cfg || !triageState.snapshot) return;
    triageState.snapshot.workerEnabled = Boolean(cfg.workerEnabled);
    triageState.snapshot.aiEnabled = cfg.aiEnabled !== false;
    if (!triageState.snapshot.workerStatus) triageState.snapshot.workerStatus = {};
    const ws = triageState.snapshot.workerStatus;
    ws.aiModel = cfg.ollama?.model || '';
    ws.aiActive = cfg.aiEnabled !== false;
    ws.ollamaConfigured = Boolean(String(cfg.ollama?.baseUrl || '').trim() && String(cfg.ollama?.model || '').trim());
    ws.wazuhConfigured = Boolean(String(cfg.wazuh?.url || '').trim());
    updateWorkerButtonsUi();
  }

  function setSettingsDirty(flag) {
    triageState.settingsDirty = Boolean(flag);
    const pill = $('#settings-dirty-pill');
    if (pill) pill.hidden = !triageState.settingsDirty;
  }

  function switchSettingsSubTab(tab) {
    const allowed = ['wazuh', 'ollama', 'diptera', 'ipintel', 'prescoring', 'lanes', 'misp', 'dedup'];
    const mode = allowed.includes(tab) ? tab : 'wazuh';
    triageState.settingsTab = mode;
    for (const k of allowed) {
      $(`#set-mode-${k}`)?.classList.toggle('active', mode === k);
      $(`#set-mode-${k}`)?.setAttribute('aria-pressed', String(mode === k));
      if ($(`#settings-${k}-panel`)) $(`#settings-${k}-panel`).hidden = mode !== k;
    }
    if (!triageState.config) loadTriageConfig();
  }

  function fillTriageConfigForm(cfg) {
    if (!cfg) return;
    triageState.config = cfg;
    const w = cfg.wazuh || {};
    const o = cfg.ollama || {};
    const d = cfg.diptera || {};
    const ipi = cfg.ipIntel || {};
    if (typeof B.setDipteraConfig === 'function') {
      B.setDipteraConfig(d);
    }
    if ($('#trg-diptera-url')) $('#trg-diptera-url').value = d.url || '';
    if ($('#trg-diptera-ws')) $('#trg-diptera-ws').value = d.defaultWorkspace === 'soc' ? 'soc' : 'asoc';
    if ($('#trg-known-tenants')) {
      $('#trg-known-tenants').value = Array.isArray(cfg.knownTenants) ? cfg.knownTenants.join(', ') : '';
    }
    if ($('#trg-wazuh-url')) $('#trg-wazuh-url').value = w.url || '';
    if ($('#trg-wazuh-index')) $('#trg-wazuh-index').value = w.indexPattern || 'wazuh-alerts-*';
    if ($('#trg-wazuh-user')) $('#trg-wazuh-user').value = w.username || '';
    if ($('#trg-wazuh-pass')) {
      $('#trg-wazuh-pass').value = '';
      $('#trg-wazuh-pass').placeholder = w.hasPassword ? 'Tersimpan aman di server (isi hanya untuk ganti)' : 'Masukkan password read-only';
    }
    if ($('#trg-wazuh-insecure')) $('#trg-wazuh-insecure').checked = Boolean(w.allowSelfSigned);
    if ($('#trg-sev-preset')) $('#trg-sev-preset').value = w.severityPreset || 'medium_critical';
    if ($('#trg-min-level')) $('#trg-min-level').value = String(w.minRuleLevel ?? 7);
    if ($('#trg-max-level')) $('#trg-max-level').value = String(w.maxRuleLevel ?? 15);
    if ($('#trg-poll-min')) $('#trg-poll-min').value = String(w.pollIntervalMin ?? 3);
    if ($('#trg-live-sec')) $('#trg-live-sec').value = String(w.liveRefreshSec ?? 10);
    if ($('#trg-default-fetch-size')) $('#trg-default-fetch-size').value = String(w.defaultFetchSize ?? 0);
    if (!triageState.pollSizeTouched && $('#trg-poll-size')) {
      $('#trg-poll-size').value = String(w.defaultFetchSize ?? 0);
    }
    if (!triageState.b24SizeTouched && $('#b24-size')) {
      $('#b24-size').value = String(w.defaultFetchSize ?? 0);
    }
    if ($('#trg-tenant-mapping')) $('#trg-tenant-mapping').value = JSON.stringify(w.tenantMapping || {}, null, 2);
    if ($('#trg-worker-enabled')) $('#trg-worker-enabled').checked = Boolean(cfg.workerEnabled);
    if ($('#trg-ai-enabled')) $('#trg-ai-enabled').checked = cfg.aiEnabled !== false;

    if ($('#trg-ollama-url')) $('#trg-ollama-url').value = o.baseUrl || 'http://localhost:11434';
    if ($('#trg-ollama-model')) $('#trg-ollama-model').value = o.model || '';
    if ($('#trg-ollama-num-ctx')) $('#trg-ollama-num-ctx').value = String(o.numCtx ?? DEFAULT_OLLAMA_PARAMS.numCtx);
    if ($('#trg-ollama-num-predict')) $('#trg-ollama-num-predict').value = String(o.numPredict ?? DEFAULT_OLLAMA_PARAMS.numPredict);
    if ($('#trg-ollama-temp')) $('#trg-ollama-temp').value = String(o.temperature ?? DEFAULT_OLLAMA_PARAMS.temperature);
    if ($('#trg-ollama-top-p')) $('#trg-ollama-top-p').value = String(o.topP ?? DEFAULT_OLLAMA_PARAMS.topP);
    if ($('#trg-ollama-top-k')) $('#trg-ollama-top-k').value = String(o.topK ?? DEFAULT_OLLAMA_PARAMS.topK);
    if ($('#trg-ollama-repeat-penalty')) $('#trg-ollama-repeat-penalty').value = String(o.repeatPenalty ?? DEFAULT_OLLAMA_PARAMS.repeatPenalty);
    if ($('#trg-ollama-batch-size')) $('#trg-ollama-batch-size').value = String(o.microBatchSize ?? DEFAULT_OLLAMA_PARAMS.microBatchSize);
    if ($('#trg-ollama-timeout')) $('#trg-ollama-timeout').value = String(o.timeoutSec ?? DEFAULT_OLLAMA_PARAMS.timeoutSec);
    if ($('#trg-ollama-keep-alive')) $('#trg-ollama-keep-alive').value = o.keepAlive || DEFAULT_OLLAMA_PARAMS.keepAlive;
    if ($('#trg-ollama-think')) $('#trg-ollama-think').checked = Boolean(o.think);
    if ($('#trg-ollama-json-schema')) $('#trg-ollama-json-schema').checked = o.useJsonSchema !== false;
    if ($('#trg-system-prompt')) $('#trg-system-prompt').value = o.systemPrompt || '';

    const ipIntelMode = ipi.mode === 'postgres' ? 'postgres' : 'sidecar';
    if ($('#trg-ipintel-enabled')) $('#trg-ipintel-enabled').checked = Boolean(ipi.enabled);
    if ($('#trg-ipintel-mode')) $('#trg-ipintel-mode').value = ipIntelMode;
    if ($('#trg-ipintel-sidecar-url')) $('#trg-ipintel-sidecar-url').value = ipi.sidecarUrl || 'http://127.0.0.1:8899';
    if ($('#trg-ipintel-host')) $('#trg-ipintel-host').value = ipi.pgHost || '127.0.0.1';
    if ($('#trg-ipintel-port')) $('#trg-ipintel-port').value = String(ipi.pgPort ?? 5433);
    if ($('#trg-ipintel-db')) $('#trg-ipintel-db').value = ipi.pgDatabase || '';
    if ($('#trg-ipintel-user')) $('#trg-ipintel-user').value = ipi.pgUser || 'ip_intel_read_login';
    if ($('#trg-ipintel-pass')) {
      $('#trg-ipintel-pass').value = '';
      $('#trg-ipintel-pass').placeholder = ipi.hasPassword
        ? 'Tersimpan aman di server (isi hanya untuk ganti)'
        : 'Masukkan password role read-only';
    }
    if ($('#trg-ipintel-ssl')) $('#trg-ipintel-ssl').value = ipi.pgSslMode || 'disable';
    if ($('#trg-ipintel-timeout')) $('#trg-ipintel-timeout').value = String(ipi.queryTimeoutSec ?? 5);
    if ($('#trg-ipintel-cache-ttl')) $('#trg-ipintel-cache-ttl').value = String(ipi.cacheTtlSec ?? 300);
    if ($('#trg-ipintel-max-prompt')) $('#trg-ipintel-max-prompt').value = String(ipi.maxPromptIps ?? 5);
    syncIpIntelModeUi(ipIntelMode);

    const ps = cfg.preScoring || {};
    if ($('#trg-ps-enabled')) $('#trg-ps-enabled').checked = Boolean(ps.enabled);
    if ($('#trg-ps-rules-version')) $('#trg-ps-rules-version').value = ps.rulesVersion || 'v1.0';
    if ($('#trg-ps-direct-thresh')) $('#trg-ps-direct-thresh').value = String(ps.directSelectThreshold ?? 5);
    if ($('#trg-ps-grey-min')) $('#trg-ps-grey-min').value = String(ps.greyZoneMin ?? 2);
    if ($('#trg-ps-w-sev')) $('#trg-ps-w-sev').value = String(ps.weightHighSeverity ?? 3);
    if ($('#trg-ps-w-ioc')) $('#trg-ps-w-ioc').value = String(ps.weightIocMatch ?? 3);
    if ($('#trg-ps-w-ip-susp')) $('#trg-ps-w-ip-susp').value = String(ps.weightIpSuspicious ?? 2);
    if ($('#trg-ps-ip-high')) $('#trg-ps-ip-high').value = String(ps.ipIntelHighThreshold ?? 75);
    if ($('#trg-ps-ip-susp')) $('#trg-ps-ip-susp').value = String(ps.ipIntelSuspiciousThreshold ?? 40);
    if ($('#trg-ps-w-mitre')) $('#trg-ps-w-mitre').value = String(ps.weightMitrePriority ?? 2);
    if ($('#trg-ps-w-agent')) $('#trg-ps-w-agent').value = String(ps.weightCriticalAgent ?? 2);
    if ($('#trg-ps-w-spike')) $('#trg-ps-w-spike').value = String(ps.weightFrequencySpike ?? 2);
    if ($('#trg-ps-spike-mult')) $('#trg-ps-spike-mult').value = String(ps.spikeMultiplier ?? 3.0);
    if ($('#trg-ps-w-noise')) $('#trg-ps-w-noise').value = String(ps.weightKnownNoise ?? -3);
    if ($('#trg-ps-mitre-list')) $('#trg-ps-mitre-list').value = Array.isArray(ps.priorityMitreTechniques) ? ps.priorityMitreTechniques.join(', ') : '';
    if ($('#trg-ps-critical-agents')) $('#trg-ps-critical-agents').value = Array.isArray(ps.criticalAgents) ? ps.criticalAgents.join(', ') : '';
    if ($('#trg-ps-known-noise')) $('#trg-ps-known-noise').value = Array.isArray(ps.knownNoiseRuleIds) ? ps.knownNoiseRuleIds.join(', ') : '';
    if ($('#trg-ps-misp-enabled')) $('#trg-ps-misp-enabled').checked = Boolean(ps.mispEnabled);
    if ($('#trg-ps-misp-url')) $('#trg-ps-misp-url').value = ps.mispUrl || '';
    if ($('#trg-ps-misp-key')) {
      $('#trg-ps-misp-key').value = '';
      $('#trg-ps-misp-key').placeholder = ps.mispHasApiKey ? 'Tersimpan aman di server (isi hanya untuk ganti)' : 'Masukkan Auth Key MISP';
    }
    if ($('#trg-ps-misp-insecure')) $('#trg-ps-misp-insecure').checked = ps.mispAllowSelfSigned !== false;
    if ($('#trg-ps-misp-ttl')) $('#trg-ps-misp-ttl').value = String(ps.mispCacheTtlSec ?? 3600);
    if ($('#trg-ps-emb-enabled')) $('#trg-ps-emb-enabled').checked = Boolean(ps.embeddingDedupEnabled);
    if ($('#trg-ps-emb-model')) $('#trg-ps-emb-model').value = ps.embeddingModel || 'bge-m3';
    if ($('#trg-ps-emb-thresh')) $('#trg-ps-emb-thresh').value = String(ps.embeddingSimilarityThreshold ?? 0.90);

    const lr = cfg.laneRouting || {};
    const joinList = (arr) => Array.isArray(arr) ? arr.join(', ') : '';
    if ($('#trg-lr-enabled')) $('#trg-lr-enabled').checked = Boolean(lr.enabled);
    if ($('#trg-lr-neuropetra-autopass')) $('#trg-lr-neuropetra-autopass').checked = lr.neuropetraAutoPass !== false;
    if ($('#trg-lr-divert-a')) $('#trg-lr-divert-a').value = joinList(lr.divertVulnRuleIds);
    if ($('#trg-lr-divert-b')) $('#trg-lr-divert-b').value = joinList(lr.divertAgentHealthRuleIds);
    if ($('#trg-lr-lane2')) $('#trg-lr-lane2').value = joinList(lr.lane2WebVolumeRuleIds);
    if ($('#trg-lr-lane3')) $('#trg-lr-lane3').value = joinList(lr.lane3HostContextRuleIds);
    if ($('#trg-lr-dpkg')) $('#trg-lr-dpkg').value = joinList(lr.dpkgRuleIds);
    if ($('#trg-lr-lane4')) $('#trg-lr-lane4').value = joinList(lr.lane4AttackRuleIds);
    if ($('#trg-lr-official-noise')) $('#trg-lr-official-noise').value = joinList(lr.officialNoiseRuleIds);
    if ($('#trg-lr-always-report')) $('#trg-lr-always-report').value = joinList(lr.alwaysReportRuleIds);
    if ($('#trg-lr-approved-by')) $('#trg-lr-approved-by').value = lr.approvedBy || '';
    if ($('#trg-lr-approved-at')) {
      $('#trg-lr-approved-at').textContent = lr.approvedAt
        ? `Disetujui ${B.fmtWib(lr.approvedAt)}`
        : 'Belum disetujui';
    }

    triageState.exclusions = Array.isArray(cfg.exclusionRules) ? cfg.exclusionRules : [];
    setSettingsDirty(false);
    renderSetupReadinessBar();
    renderSidebarTenants();
    renderExclusionsPage();
    updateWorkerButtonsUi();
  }

  function buildWazuhConfigPayload() {
    let tenantMapping = {};
    const rawMap = ($('#trg-tenant-mapping')?.value || '{}').trim();
    if (rawMap) {
      try {
        const parsed = JSON.parse(rawMap);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Tenant Mapping harus objek JSON, mis. {"pradita-*":"pradita"}');
        }
        tenantMapping = parsed;
      } catch (e) {
        B.toast({ type: 'error', title: 'JSON Tenant Mapping tidak valid', body: e.message });
        return null;
      }
    }

    const wazuh = {
      url: ($('#trg-wazuh-url')?.value || '').trim(),
      indexPattern: ($('#trg-wazuh-index')?.value || 'wazuh-alerts-*').trim(),
      username: ($('#trg-wazuh-user')?.value || '').trim(),
      allowSelfSigned: Boolean($('#trg-wazuh-insecure')?.checked),
      severityPreset: $('#trg-sev-preset')?.value || 'medium_critical',
      minRuleLevel: parseNumOr($('#trg-min-level')?.value, 7),
      maxRuleLevel: parseNumOr($('#trg-max-level')?.value, 15),
      pollIntervalMin: parseNumOr($('#trg-poll-min')?.value, 3),
      liveRefreshSec: parseNumOr($('#trg-live-sec')?.value, 10),
      defaultFetchSize: parseNonNegInt($('#trg-default-fetch-size')?.value, 0),
      tenantMapping,
    };
    const passVal = $('#trg-wazuh-pass')?.value || '';
    if (passVal) wazuh.password = passVal;

    return {
      workerEnabled: Boolean($('#trg-worker-enabled')?.checked),
      wazuh,
    };
  }

  function buildOllamaConfigPayload() {
    return {
      aiEnabled: $('#trg-ai-enabled') ? Boolean($('#trg-ai-enabled').checked) : (triageState.config?.aiEnabled !== false),
      ollama: {
        baseUrl: ($('#trg-ollama-url')?.value || '').trim(),
        model: ($('#trg-ollama-model')?.value || '').trim(),
        numCtx: parseNumOr($('#trg-ollama-num-ctx')?.value, DEFAULT_OLLAMA_PARAMS.numCtx),
        numPredict: parseNumOr($('#trg-ollama-num-predict')?.value, DEFAULT_OLLAMA_PARAMS.numPredict),
        temperature: parseNumOr($('#trg-ollama-temp')?.value, DEFAULT_OLLAMA_PARAMS.temperature),
        topP: parseNumOr($('#trg-ollama-top-p')?.value, DEFAULT_OLLAMA_PARAMS.topP),
        topK: parseNumOr($('#trg-ollama-top-k')?.value, DEFAULT_OLLAMA_PARAMS.topK),
        repeatPenalty: parseNumOr($('#trg-ollama-repeat-penalty')?.value, DEFAULT_OLLAMA_PARAMS.repeatPenalty),
        microBatchSize: parseNumOr($('#trg-ollama-batch-size')?.value, DEFAULT_OLLAMA_PARAMS.microBatchSize),
        timeoutSec: parseNumOr($('#trg-ollama-timeout')?.value, DEFAULT_OLLAMA_PARAMS.timeoutSec),
        keepAlive: ($('#trg-ollama-keep-alive')?.value || DEFAULT_OLLAMA_PARAMS.keepAlive).trim(),
        think: Boolean($('#trg-ollama-think')?.checked),
        useJsonSchema: Boolean($('#trg-ollama-json-schema')?.checked),
        systemPrompt: $('#trg-system-prompt')?.value || '',
      },
    };
  }

  async function loadTriageConfig() {
    const seq = ++triageState.configLoadSeq;
    try {
      const res = await B.apiFetch('/api/triage/config');
      if (seq !== triageState.configLoadSeq) return;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
    } catch (err) {
      if (seq !== triageState.configLoadSeq) return;
      B.toast({ type: 'error', title: 'Gagal memuat konfigurasi triage', body: err.message });
    }
  }

  async function saveWazuhConfig() {
    const payload = buildWazuhConfigPayload();
    if (!payload) return;
    const btn = $('#btn-save-wazuh-cfg');
    if (btn) btn.disabled = true;
    try {
      const res = await B.apiFetch('/api/triage/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      triageState.configLoadSeq++;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
      B.toast({ type: 'success', title: 'Konfigurasi Wazuh Indexer disimpan' });
      fetchTriageQueue(true);
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal menyimpan konfigurasi Wazuh', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function saveOllamaConfig() {
    const payload = buildOllamaConfigPayload();
    const btn = $('#btn-save-ollama-cfg');
    if (btn) btn.disabled = true;
    try {
      const res = await B.apiFetch('/api/triage/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      triageState.configLoadSeq++;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
      B.toast({ type: 'success', title: 'Konfigurasi Ollama AI disimpan' });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal menyimpan konfigurasi Ollama', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function saveAllSettings() {
    const wazuhPayload = buildWazuhConfigPayload();
    if (!wazuhPayload) return;
    const ollamaPayload = buildOllamaConfigPayload();
    const dipteraPayload = buildDipteraConfigPayload();
    const ipIntelPayload = buildIpIntelConfigPayload();
    const preScoringPayload = buildPreScoringConfigPayload();
    const payload = {
      ...wazuhPayload,
      ...ollamaPayload,
      ...dipteraPayload,
      ...ipIntelPayload,
      ...preScoringPayload,
    };
    const btn = $('#btn-save-all-settings');
    if (btn) btn.disabled = true;
    try {
      const res = await B.apiFetch('/api/triage/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      triageState.configLoadSeq++;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
      B.toast({
        type: 'success',
        title: 'Semua pengaturan disimpan aman',
        body: 'Konfigurasi Wazuh, Ollama, Diptera, dan IP Intel tersimpan terenkripsi di server.',
      });
      fetchTriageQueue(true);
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal menyimpan semua pengaturan', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function buildDipteraConfigPayload() {
    const rawTenants = String($('#trg-known-tenants')?.value || '')
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      diptera: {
        url: ($('#trg-diptera-url')?.value || '').trim().replace(/\/+$/, ''),
        defaultWorkspace: $('#trg-diptera-ws')?.value === 'soc' ? 'soc' : 'asoc',
      },
      knownTenants: [...new Set(rawTenants)],
    };
  }

  async function saveDipteraConfig() {
    const payload = buildDipteraConfigPayload();
    const btn = $('#btn-save-diptera-cfg');
    if (btn) btn.disabled = true;
    try {
      const res = await B.apiFetch('/api/triage/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      triageState.configLoadSeq++;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
      B.toast({ type: 'success', title: 'Pengaturan integrasi Diptera & tenant disimpan' });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal menyimpan integrasi Diptera', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function testWazuh() {
    const msgEl = $('#trg-wazuh-test-msg');
    const payload = buildWazuhConfigPayload();
    if (!payload) return;
    showInlineStatus(msgEl, true, 'Menguji koneksi ke Wazuh Indexer…');
    try {
      const res = await B.apiFetch('/api/triage/test-wazuh', {
        method: 'POST',
        body: JSON.stringify({ wazuh: payload.wazuh }),
      });
      const countText = typeof res.docCount === 'number' ? ` · ${res.docCount} alert cocok` : '';
      showInlineStatus(msgEl, true, `Terhubung ke ${res.clusterName} (${res.status}) · ${res.latencyMs} ms${countText}`);
    } catch (err) {
      showInlineStatus(msgEl, false, err.message);
    }
  }

  async function handleResolveTenants(btnEl, msgEl) {
    const wazuhPayload = buildWazuhConfigPayload();
    if (!wazuhPayload) return;
    const dipteraPayload = buildDipteraConfigPayload();
    const targetMsg = msgEl || $('#trg-resolve-tenants-msg');
    if (btnEl) btnEl.disabled = true;
    showInlineStatus(targetMsg, true, 'Menemukan tenant dari Wazuh Indexer & riwayat alert…');
    try {
      const res = await B.apiFetch('/api/triage/resolve-tenants', {
        method: 'POST',
        body: JSON.stringify({
          wazuh: wazuhPayload.wazuh,
          tenantMapping: wazuhPayload.wazuh?.tenantMapping,
          knownTenants: dipteraPayload.knownTenants,
        }),
      });
      if (res?.config) fillTriageConfigForm(res.config);
      const added = Array.isArray(res?.addedTenants) ? res.addedTenants : [];
      const total = res?.discoveredCount ?? (res?.knownTenants?.length || 0);
      const reassigned = res?.reassignedGroups || 0;
      const scanned = res?.wazuhAgentsScanned || 0;
      const unmatched = Array.isArray(res?.unmatchedAgents) ? res.unmatchedAgents : [];
      const parts = [
        `${total} tenant aktif`,
        added.length ? `+${added.length} baru (${added.join(', ')})` : 'tidak ada tenant baru',
      ];
      if (reassigned > 0) parts.push(`${reassigned} grup di-remap`);
      if (res?.wazuhChecked) parts.push(`${scanned} agent Wazuh dipindai`);
      if (unmatched.length) parts.push(`${unmatched.length} agent belum terpetakan`);
      const summary = res?.warning ? `${parts.join(' · ')} — ${res.warning}` : parts.join(' · ');
      showInlineStatus(targetMsg, !res?.warning, summary);
      B.toast({
        type: res?.warning ? 'info' : 'success',
        title: 'Resolve Tenant selesai',
        body: summary,
      });
      fetchTriageQueue(true);
      fetchBatch24h(true);
    } catch (err) {
      showInlineStatus(targetMsg, false, err.message);
      B.toast({ type: 'error', title: 'Gagal resolve tenant', body: err.message });
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  async function testOllama() {
    const msgEl = $('#trg-ollama-test-msg');
    const payload = buildOllamaConfigPayload();
    showInlineStatus(msgEl, true, 'Menguji koneksi ke Ollama…');
    try {
      const res = await B.apiFetch('/api/triage/test-ollama', {
        method: 'POST',
        body: JSON.stringify({ ollama: payload.ollama }),
      });
      const datalist = $('#trg-ollama-models-list');
      if (datalist && Array.isArray(res.models)) {
        datalist.innerHTML = res.models.map((m) => `<option value="${B.esc(m)}"></option>`).join('');
      }
      const modelNote = res.modelAvailable
        ? 'model ditemukan'
        : `model belum terdaftar di /api/tags (${res.models?.length || 0} model tersedia)`;
      showInlineStatus(msgEl, true, `Ollama aktif (${res.latencyMs} ms) · ${modelNote}`);
    } catch (err) {
      showInlineStatus(msgEl, false, err.message);
    }
  }

  function syncIpIntelModeUi(modeVal) {
    const mode = modeVal === 'postgres' ? 'postgres' : 'sidecar';
    if ($('#trg-ipintel-sidecar-fields')) $('#trg-ipintel-sidecar-fields').hidden = mode !== 'sidecar';
    if ($('#trg-ipintel-pg-fields')) $('#trg-ipintel-pg-fields').hidden = mode !== 'postgres';
  }

  function buildIpIntelConfigPayload() {
    const mode = $('#trg-ipintel-mode')?.value === 'postgres' ? 'postgres' : 'sidecar';
    const ipIntel = {
      enabled: Boolean($('#trg-ipintel-enabled')?.checked),
      mode,
      sidecarUrl: ($('#trg-ipintel-sidecar-url')?.value || 'http://127.0.0.1:8899').trim().replace(/\/+$/, ''),
      pgHost: ($('#trg-ipintel-host')?.value || '127.0.0.1').trim(),
      pgPort: Number($('#trg-ipintel-port')?.value || 5433),
      pgDatabase: ($('#trg-ipintel-db')?.value || '').trim(),
      pgUser: ($('#trg-ipintel-user')?.value || 'ip_intel_read_login').trim(),
      pgSslMode: $('#trg-ipintel-ssl')?.value || 'disable',
      queryTimeoutSec: Number($('#trg-ipintel-timeout')?.value || 5),
      cacheTtlSec: Number($('#trg-ipintel-cache-ttl')?.value || 300),
      maxPromptIps: Number($('#trg-ipintel-max-prompt')?.value || 5),
    };
    const passVal = $('#trg-ipintel-pass')?.value || '';
    if (passVal) ipIntel.pgPassword = passVal;
    return { ipIntel };
  }

  function buildPreScoringConfigPayload() {
    const splitList = (sel) => [...new Set(String($(sel)?.value || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean))];
    const preScoring = {
      enabled: Boolean($('#trg-ps-enabled')?.checked),
      rulesVersion: ($('#trg-ps-rules-version')?.value || 'v1.0').trim() || 'v1.0',
      directSelectThreshold: parseNumOr($('#trg-ps-direct-thresh')?.value, 5),
      greyZoneMin: parseNumOr($('#trg-ps-grey-min')?.value, 2),
      weightHighSeverity: parseNumOr($('#trg-ps-w-sev')?.value, 3),
      weightIocMatch: parseNumOr($('#trg-ps-w-ioc')?.value, 3),
      weightIpSuspicious: parseNumOr($('#trg-ps-w-ip-susp')?.value, 2),
      ipIntelHighThreshold: parseNumOr($('#trg-ps-ip-high')?.value, 75),
      ipIntelSuspiciousThreshold: parseNumOr($('#trg-ps-ip-susp')?.value, 40),
      weightMitrePriority: parseNumOr($('#trg-ps-w-mitre')?.value, 2),
      weightCriticalAgent: parseNumOr($('#trg-ps-w-agent')?.value, 2),
      weightFrequencySpike: parseNumOr($('#trg-ps-w-spike')?.value, 2),
      weightKnownNoise: parseNumOr($('#trg-ps-w-noise')?.value, -3),
      spikeMultiplier: parseNumOr($('#trg-ps-spike-mult')?.value, 3.0),
      priorityMitreTechniques: splitList('#trg-ps-mitre-list').map((s) => s.toUpperCase()),
      criticalAgents: splitList('#trg-ps-critical-agents'),
      knownNoiseRuleIds: splitList('#trg-ps-known-noise'),
      mispEnabled: Boolean($('#trg-ps-misp-enabled')?.checked),
      mispUrl: ($('#trg-ps-misp-url')?.value || '').trim().replace(/\/+$/, ''),
      mispAllowSelfSigned: Boolean($('#trg-ps-misp-insecure')?.checked),
      mispCacheTtlSec: parseNumOr($('#trg-ps-misp-ttl')?.value, 3600),
      embeddingDedupEnabled: Boolean($('#trg-ps-emb-enabled')?.checked),
      embeddingModel: ($('#trg-ps-emb-model')?.value || 'bge-m3').trim() || 'bge-m3',
      embeddingSimilarityThreshold: parseNumOr($('#trg-ps-emb-thresh')?.value, 0.90),
    };
    const apiKey = $('#trg-ps-misp-key')?.value || '';
    if (apiKey) preScoring.mispApiKey = apiKey;
    const laneRouting = {
      enabled: Boolean($('#trg-lr-enabled')?.checked),
      neuropetraAutoPass: Boolean($('#trg-lr-neuropetra-autopass')?.checked),
      divertVulnRuleIds: splitList('#trg-lr-divert-a'),
      divertAgentHealthRuleIds: splitList('#trg-lr-divert-b'),
      lane2WebVolumeRuleIds: splitList('#trg-lr-lane2'),
      lane3HostContextRuleIds: splitList('#trg-lr-lane3'),
      dpkgRuleIds: splitList('#trg-lr-dpkg'),
      lane4AttackRuleIds: splitList('#trg-lr-lane4'),
      officialNoiseRuleIds: splitList('#trg-lr-official-noise'),
      alwaysReportRuleIds: splitList('#trg-lr-always-report'),
      approvedBy: ($('#trg-lr-approved-by')?.value || '').trim(),
    };
    return { preScoring, laneRouting };
  }

  async function savePreScoringConfig(triggerBtn = null) {
    const payload = buildPreScoringConfigPayload();
    const btn = triggerBtn || $('#btn-save-ps-cfg');
    if (btn) btn.disabled = true;
    try {
      const res = await B.apiFetch('/api/triage/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      triageState.configLoadSeq++;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
      B.toast({ type: 'success', title: 'Pengaturan triase disimpan' });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal menyimpan pengaturan', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function testMisp() {
    const msgEl = $('#trg-misp-test-msg');
    const payload = buildPreScoringConfigPayload();
    showInlineStatus(msgEl, true, 'Menguji koneksi ke MISP…');
    try {
      const res = await B.apiFetch('/api/triage/test-misp', {
        method: 'POST',
        body: JSON.stringify({ preScoring: payload.preScoring }),
      });
      showInlineStatus(msgEl, true, `${res.message || 'Terhubung'} (${res.latencyMs} ms)`);
    } catch (err) {
      showInlineStatus(msgEl, false, err.message);
    }
  }

  async function saveIpIntelConfig() {
    const payload = buildIpIntelConfigPayload();
    const btn = $('#btn-save-ipintel-cfg');
    if (btn) btn.disabled = true;
    try {
      const res = await B.apiFetch('/api/triage/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      triageState.configLoadSeq++;
      if (res?.config) {
        fillTriageConfigForm(res.config);
        syncConfigToSnapshot(res.config);
      }
      B.toast({ type: 'success', title: 'Pengaturan IP Intel Neuropetra disimpan' });
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal menyimpan pengaturan IP Intel', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function testIpIntel() {
    const msgEl = $('#trg-ipintel-test-msg');
    const payload = buildIpIntelConfigPayload();
    const isPg = payload.ipIntel.mode === 'postgres';
    showInlineStatus(
      msgEl,
      true,
      isPg ? 'Menguji koneksi ke PostgreSQL IP Intel…' : 'Menguji koneksi ke Neuropetra Sidecar (/ip-intel)…',
    );
    try {
      const res = await B.apiFetch('/api/triage/test-ip-intel', {
        method: 'POST',
        body: JSON.stringify({ ipIntel: payload.ipIntel }),
      });
      if (res.mode === 'sidecar') {
        const msg = `Neuropetra Sidecar terhubung (${res.latencyMs} ms) · ${res.sidecarUrl || payload.ipIntel.sidecarUrl} · Endpoint /ip-intel aktif`;
        showInlineStatus(msgEl, true, msg);
        return;
      }
      const tables = Array.isArray(res.tablesFound) && res.tablesFound.length
        ? res.tablesFound.join(', ')
        : 'tidak ada tabel ip_intel_* ditemukan';
      const counts = [];
      if (typeof res.cacheCount === 'number') counts.push(`cache: ${res.cacheCount}`);
      if (typeof res.reputationCount === 'number') counts.push(`rep: ${res.reputationCount}`);
      if (typeof res.eventsCount === 'number') counts.push(`events: ${res.eventsCount}`);
      const countText = counts.length ? ` · ${counts.join(', ')}` : '';
      const msg = `PostgreSQL terhubung (${res.latencyMs} ms) · Tabel: ${tables}${countText}${res.warning ? ` — ${res.warning}` : ''}`;
      showInlineStatus(msgEl, !res.warning, msg);
    } catch (err) {
      showInlineStatus(msgEl, false, err.message);
    }
  }

  async function enrichIpIntelQueue(btnEl) {
    const msgEl = $('#trg-ipintel-test-msg');
    if (btnEl) btnEl.disabled = true;
    showInlineStatus(msgEl, true, 'Memperkaya grup antrean aktif dengan IP Intel lokal…');
    try {
      const res = await B.apiFetch('/api/triage/enrich-ip-intel', {
        method: 'POST',
        body: '{}',
      });
      if (res?.snapshot) {
        setQueueSnapshot(res.snapshot, false);
        renderTriageView();
        refreshInspectorIfOpen();
      }
      await fetchBatch24h(true);
      const summary = `Selesai · ${res.enrichedIps || 0} IP cocok · ${res.updatedQueueGroups || 0} grup antrean & ${res.updatedBatchGroups || 0} grup 24h diperkaya`;
      showInlineStatus(msgEl, true, summary);
      B.toast({ type: 'success', title: 'Pengayaan IP Intel selesai', body: summary });
    } catch (err) {
      showInlineStatus(msgEl, false, err.message);
      B.toast({ type: 'error', title: 'Gagal memperkaya IP Intel', body: err.message });
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  function intelVerdictClass(verdict) {
    const v = String(verdict || '').toLowerCase();
    if (v.includes('malicious')) return 'intel-malicious';
    if (v.includes('suspicious')) return 'intel-suspicious';
    if (v.includes('low') || v.includes('cdn')) return 'intel-low';
    return 'intel-unknown';
  }

  function renderIpIntelCardBadges(ipIntel) {
    if (!Array.isArray(ipIntel) || !ipIntel.length) return '';
    const top = ipIntel[0];
    const cls = intelVerdictClass(top.verdict);
    const crit = ipIntel.some((x) => x.hasCriticalOutcome);
    const chips = [
      `<span class="chip ${cls}" title="Skor komposit IP Intel lokal (${B.esc(top.ip)})">Intel: ${B.esc(top.verdict || 'Unknown')} (${B.esc(top.compositeScore ?? 0)})</span>`,
    ];
    if (crit) {
      chips.push('<span class="chip intel-critical" title="IP memiliki histori outcome success/allowed (+35)">Critical Outcome</span>');
    }
    return chips.join('');
  }

  function renderIpIntelStripHtml(ipIntel) {
    if (!Array.isArray(ipIntel) || !ipIntel.length) return '';
    const pills = ipIntel.slice(0, 4).map((it) => {
      const cls = intelVerdictClass(it.verdict);
      const metaParts = [
        `${it.verdict || 'Unknown'} (${it.compositeScore ?? 0})`,
      ];
      if (typeof it.abuseScore === 'number') metaParts.push(`Abuse ${it.abuseScore}`);
      if (typeof it.vtMalicious === 'number' && it.vtMalicious > 0) metaParts.push(`VT ${it.vtMalicious}`);
      const origin = [it.countryCode, it.isp, it.asn].filter(Boolean).join(' · ');
      if (origin) metaParts.push(origin);
      if (it.hasCriticalOutcome) metaParts.push('Critical Outcome');
      return `<span class="ip-intel-chip ${cls}"><strong class="mono">${B.esc(it.ip)}</strong><span>${B.esc(metaParts.join(' · '))}</span></span>`;
    });
    if (ipIntel.length > 4) {
      pills.push(`<span class="ip-intel-chip">+${ipIntel.length - 4} IP lain</span>`);
    }
    return `<div class="ip-intel-strip">${pills.join('')}</div>`;
  }

  function renderIpIntelDossierHtml(ipIntel) {
    if (!Array.isArray(ipIntel) || !ipIntel.length) return '';
    return ipIntel.map((it) => {
      const cls = intelVerdictClass(it.verdict);
      const abuseTxt = typeof it.abuseScore === 'number' ? String(it.abuseScore) : '—';
      const vtTxt = typeof it.vtMalicious === 'number' ? String(it.vtMalicious) : '—';
      const originTxt = [it.countryCode, it.isp, it.asn].filter(Boolean).join(' · ') || '—';
      const outcomeEntries = it.outcomeCounts && typeof it.outcomeCounts === 'object'
        ? Object.entries(it.outcomeCounts).map(([k, v]) => `${k}:${v}`).join(', ')
        : '—';
      const subnetTxt = it.subnet24
        ? `${it.subnet24}${Array.isArray(it.relatedIps) && it.relatedIps.length ? ` (${it.relatedIps.length} IP lain)` : ''}`
        : '—';
      const targetTxt = Array.isArray(it.targetHosts) && it.targetHosts.length
        ? `${it.targetHosts.slice(0, 4).join(', ')}${it.targetHosts.length > 4 ? ` (+${it.targetHosts.length - 4})` : ''}`
        : '—';
      const tags = [
        ...(Array.isArray(it.attackTypes) ? it.attackTypes.slice(0, 4).map((a) => `<span class="chip">${B.esc(a)}</span>`) : []),
        ...(Array.isArray(it.mitreTactics) ? it.mitreTactics.slice(0, 4).map((m) => `<span class="chip ai-indigo">${B.esc(m)}</span>`) : []),
      ].join('');

      return `
        <div class="ip-intel-card ${cls}">
          <div class="ip-intel-card-head">
            <span class="ip-intel-card-ip">${B.esc(it.ip)}</span>
            <div class="triage-card-badges">
              <span class="chip ${cls}">${B.esc(it.verdict || 'Unknown')} (${B.esc(it.compositeScore ?? 0)})</span>
              ${it.reputationSource ? `<span class="chip">${B.esc(it.reputationSource)}</span>` : ''}
              ${it.hasCriticalOutcome ? '<span class="chip intel-critical">Critical Outcome (+35)</span>' : ''}
            </div>
          </div>
          <div class="ip-intel-card-grid">
            <div><span>Reputasi:</span> <strong>Abuse ${B.esc(abuseTxt)} · VT ${B.esc(vtTxt)}</strong></div>
            <div><span>Origin / ASN:</span> <strong>${B.esc(originTxt)}</strong></div>
            <div><span>Total Alert:</span> <strong>${B.esc(it.totalAlertCount ?? 0)}</strong></div>
            <div><span>Outcomes:</span> <strong class="mono">${B.esc(outcomeEntries || '—')}</strong></div>
            <div><span>Subnet /24:</span> <strong class="mono">${B.esc(subnetTxt)}</strong></div>
            <div><span>Target Hosts:</span> <strong>${B.esc(targetTxt)}</strong></div>
          </div>
          ${tags ? `<div class="ip-intel-card-tags">${tags}</div>` : ''}
        </div>
      `;
    }).join('');
  }

  function setQueueSnapshot(nextSnap, isBatch24h = false) {
    if (!nextSnap) return;
    if (Array.isArray(nextSnap.groups)) {
      nextSnap._groupsLoaded = true;
      mergeCachedAlerts(nextSnap.groups, isBatch24h);
    }
    if (isBatch24h) {
      triageState.batch24h.snapshot = nextSnap;
    } else {
      triageState.snapshot = nextSnap;
    }
  }

  function hasLoadedGroups(snap) {
    return Boolean(
      snap
      && Array.isArray(snap.groups)
      && (snap._groupsLoaded === true || snap.groups.length > 0 || Number(snap.counts?.total || 0) === 0),
    );
  }

  function normalizeGroupVerdict(g) {
    if (g?.verdict === 'TRUE_POSITIVE') return 'TRUE_POSITIVE';
    if (g?.verdict === 'FALSE_POSITIVE') return 'FALSE_POSITIVE';
    return 'NEEDS_REVIEW';
  }

  function filterGroupsIgnoringLane(groups, bucket) {
    const tf = (bucket?.tenantFilter || '').toLowerCase();
    const q = (bucket?.search || '').trim().toLowerCase();
    return (groups || []).filter((g) => {
      if (tf && String(g.tenant_mapped || '').toLowerCase() !== tf) return false;
      if (q) {
        const hay = [
          g.incident_title,
          g.ai_reasoning,
          g.tenant_mapped,
          ...(g.source_ips || []),
          ...(g.rule_ids || []),
          ...(g.agents || []).map((a) => a.name),
          ...(g.alerts || []).map((a) => a.alert_id),
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function filterGroupsIgnoringVerdict(groups, bucket) {
    const lf = String(bucket?.laneFilter || '').trim().toLowerCase();
    const base = filterGroupsIgnoringLane(groups, bucket);
    if (!lf) return base;
    if (lf === '__none__') return base.filter((g) => !g.lane);
    return base.filter((g) => String(g.lane || '').toLowerCase() === lf);
  }

  function countByLane(groups) {
    let c1 = 0;
    let c2 = 0;
    let c3 = 0;
    let c4 = 0;
    let cNone = 0;
    for (const g of groups || []) {
      const lane = String(g.lane || '').toLowerCase();
      if (lane === 'lane_1') c1 += 1;
      else if (lane === 'lane_2') c2 += 1;
      else if (lane === 'lane_3') c3 += 1;
      else if (lane === 'lane_4') c4 += 1;
      else cNone += 1;
    }
    return { c1, c2, c3, c4, cNone, total: (groups || []).length };
  }

  function groupsMatchingActiveFiltersIgnoringLane(groups, bucket) {
    const base = filterGroupsIgnoringLane(groups, bucket);
    const v = bucket?.verdictFilter;
    if (!v || v === 'ALL') return base;
    return base.filter((g) => normalizeGroupVerdict(g) === v);
  }

  function syncLaneFilterSelect(selEl, groups, bucket) {
    if (!selEl) return;
    const base = filterGroupsIgnoringLane(groups, bucket);
    const { c1, c2, c3, c4, cNone, total } = countByLane(base);
    const active = String(bucket?.laneFilter || '').trim().toLowerCase();
    const opts = [
      { value: '', label: `Semua Jalur (${total})` },
      { value: 'lane_1', label: `Jalur 1 · High/Crit (${c1})` },
      { value: 'lane_2', label: `Jalur 2 · Web Vol (${c2})` },
      { value: 'lane_3', label: `Jalur 3 · Host (${c3})` },
      { value: 'lane_4', label: `Jalur 4 · Serangan (${c4})` },
    ];
    if (cNone > 0 || active === '__none__') {
      opts.push({ value: '__none__', label: `Tanpa Jalur (${cNone})` });
    }
    selEl.innerHTML = opts.map((o) => `<option value="${o.value}">${B.esc(o.label)}</option>`).join('');
    selEl.value = opts.some((o) => o.value === active) ? active : '';
  }

  function syncSelectionControlsFor({ allGroups, visible, bucket, selectAllEl, selectLaneEl }) {
    const visibleIds = (visible || []).map((g) => g.group_id);
    const selectedVisibleCount = visibleIds.filter((id) => bucket.selectedGroupIds.has(id)).length;
    if (selectAllEl) {
      selectAllEl.disabled = visibleIds.length === 0;
      selectAllEl.checked = visibleIds.length > 0 && selectedVisibleCount === visibleIds.length;
      selectAllEl.indeterminate = selectedVisibleCount > 0 && selectedVisibleCount < visibleIds.length;
    }
    if (selectLaneEl) {
      const laneScope = groupsMatchingActiveFiltersIgnoringLane(allGroups, bucket);
      const { c1, c2, c3, c4, cNone } = countByLane(laneScope);
      const selectedCount = bucket.selectedGroupIds.size;
      const headLabel = selectedCount > 0 ? `Centang Jalur (${selectedCount} dipilih)…` : 'Centang Jalur…';
      const opts = [
        { value: '', label: headLabel },
        { value: 'ALL_VISIBLE', label: `Semua Tampil (${visibleIds.length})` },
        { value: 'lane_1', label: `Jalur 1 · High/Crit (${c1})` },
        { value: 'lane_2', label: `Jalur 2 · Web Vol (${c2})` },
        { value: 'lane_3', label: `Jalur 3 · Host (${c3})` },
        { value: 'lane_4', label: `Jalur 4 · Serangan (${c4})` },
      ];
      if (cNone > 0) {
        opts.push({ value: '__none__', label: `Tanpa Jalur (${cNone})` });
      }
      opts.push({ value: 'CLEAR', label: 'Bersihkan Pilihan' });
      selectLaneEl.innerHTML = opts.map((o) => `<option value="${o.value}">${B.esc(o.label)}</option>`).join('');
      selectLaneEl.value = '';
    }
  }

  function summarizeGroupsClient(groups) {
    let TRUE_POSITIVE = 0;
    let NEEDS_REVIEW = 0;
    let FALSE_POSITIVE = 0;
    let tpAlerts = 0;
    let revAlerts = 0;
    let fpAlerts = 0;
    for (const g of groups || []) {
      const v = normalizeGroupVerdict(g);
      const cnt = Number(g.alert_count || g.alerts?.length || 0);
      if (v === 'TRUE_POSITIVE') {
        TRUE_POSITIVE += 1;
        tpAlerts += cnt;
      } else if (v === 'FALSE_POSITIVE') {
        FALSE_POSITIVE += 1;
        fpAlerts += cnt;
      } else {
        NEEDS_REVIEW += 1;
        revAlerts += cnt;
      }
    }
    return {
      TRUE_POSITIVE,
      NEEDS_REVIEW,
      FALSE_POSITIVE,
      total: TRUE_POSITIVE + NEEDS_REVIEW + FALSE_POSITIVE,
      tpAlerts,
      revAlerts,
      fpAlerts,
      totalAlerts: tpAlerts + revAlerts + fpAlerts,
    };
  }

  /* ---------------- Triage Queue (View: triage) ---------------- */

  function updateVerdictCounts(prefix, snap, badgeSel, bucket = null) {
    if (!snap) return;
    const globalCounts = snap.counts || {};
    const badge = $(badgeSel);
    if (badge) {
      const activeCount = Number(globalCounts.TRUE_POSITIVE || 0) + Number(globalCounts.NEEDS_REVIEW || 0);
      badge.textContent = String(globalCounts.total ?? (snap.groups?.length || 0));
      badge.classList.toggle('has-pending', activeCount > 0);
    }
    if (prefix === 'trg') {
      const histBadge = $('#tab-triage-history-count');
      if (histBadge && typeof snap.historyCount === 'number') {
        histBadge.textContent = String(snap.historyCount);
      }
    }
    const c = (bucket && hasLoadedGroups(snap))
      ? summarizeGroupsClient(filterGroupsIgnoringVerdict(snap.groups, bucket))
      : globalCounts;
    const tpEl = $(`#${prefix}-count-tp`);
    const revEl = $(`#${prefix}-count-review`);
    const fpEl = $(`#${prefix}-count-fp`);
    const allEl = $(`#${prefix}-count-all`);
    if (tpEl) tpEl.textContent = String(c.TRUE_POSITIVE || 0);
    if (revEl) revEl.textContent = String(c.NEEDS_REVIEW || 0);
    if (fpEl) fpEl.textContent = String(c.FALSE_POSITIVE || 0);
    if (allEl) allEl.textContent = String(c.total || 0);
  }

  function updateSidebarBadges(snap) {
    updateVerdictCounts('trg', snap, '#tab-triage-count', triageState);
    if (snap && typeof snap.exclusionRulesCount === 'number') {
      syncExclusionBadge(snap.exclusionRulesCount);
    }
  }

  function updateWorkerButtonsUi() {
    const enabled = Boolean(triageState.snapshot?.workerEnabled ?? triageState.config?.workerEnabled);
    const aiEnabled = (triageState.snapshot?.aiEnabled ?? triageState.config?.aiEnabled) !== false;
    const ws = triageState.snapshot?.workerStatus || {};
    const running = Boolean(ws.running);
    const phase = String(ws.phase || (running ? 'fetching' : 'idle'));
    const manualWaiting = Boolean(
      $('#btn-triage-poll-now')?.disabled
      || $('#btn-trg-resume-catchup')?.disabled
      || $('#btn-trg-reanalyze-ai')?.disabled,
    );
    const activeRun = running || manualWaiting;

    const trgCancelBtn = $('#btn-triage-cancel');
    if (trgCancelBtn) trgCancelBtn.hidden = !activeRun;

    const workerToggleBtn = $('#btn-triage-worker-toggle');
    if (workerToggleBtn) {
      workerToggleBtn.classList.toggle('is-on', enabled);
      workerToggleBtn.setAttribute('aria-checked', String(enabled));
      if ($('#trg-worker-switch-state')) $('#trg-worker-switch-state').textContent = enabled ? 'ON' : 'OFF';
    }
    if ($('#trg-worker-enabled')) $('#trg-worker-enabled').checked = enabled;

    for (const [btnSel, stateSel] of [
      ['#btn-triage-ai-toggle', '#trg-ai-switch-state'],
      ['#btn-b24-ai-toggle', '#b24-ai-switch-state'],
    ]) {
      const aiBtn = $(btnSel);
      if (aiBtn) {
        aiBtn.classList.toggle('is-on', aiEnabled);
        aiBtn.setAttribute('aria-checked', String(aiEnabled));
        if ($(stateSel)) $(stateSel).textContent = aiEnabled ? 'ON' : 'OFF';
      }
    }
    if ($('#trg-ai-enabled')) $('#trg-ai-enabled').checked = aiEnabled;

    const aiPill = $('#trg-ai-pill');
    if (aiPill) {
      const ollamaCfg = triageState.config?.ollama || {};
      const aiConfigured = ws.ollamaConfigured ?? Boolean(String(ollamaCfg.baseUrl || '').trim() && String(ollamaCfg.model || '').trim());
      if (!aiEnabled) {
        aiPill.textContent = 'AI Nonaktif';
        aiPill.className = 'sync-pill idle';
      } else if (running && ws.aiActive) {
        const suffix = ws.activeTenant
          ? ` (${ws.activeTenant})`
          : (ws.totalChunks > 0 ? ` (${ws.processedChunks || 0}/${ws.totalChunks})` : '');
        aiPill.textContent = `AI Menganalisis${suffix}`;
        aiPill.className = 'sync-pill ai-active';
      } else if (ws.lastError && !running) {
        aiPill.textContent = 'AI / Poll Error';
        aiPill.className = 'sync-pill error';
      } else if (aiConfigured) {
        aiPill.textContent = 'AI Siap';
        aiPill.className = 'sync-pill';
      } else {
        aiPill.textContent = 'AI Belum Diatur';
        aiPill.className = 'sync-pill idle';
      }
    }

    const progBox = $('#trg-poll-progress');
    const progMsg = $('#trg-poll-progress-msg');
    const progPct = $('#trg-poll-progress-pct');
    const progTrack = $('#trg-poll-progress-track');
    const progFill = $('#trg-poll-progress-fill');
    if (progBox) {
      if (activeRun) {
        progBox.hidden = false;
        if (progMsg && ws.phaseMessage) progMsg.textContent = ws.phaseMessage;
        const totalChunks = Number(ws.totalChunks || 0);
        const doneChunks = Number(ws.processedChunks || 0);
        if ((phase === 'analyzing' || phase === 'analyzing_ai') && totalChunks > 0) {
          const pct = Math.max(5, Math.min(100, Math.round((doneChunks / totalChunks) * 100)));
          if (progPct) progPct.textContent = `${doneChunks}/${totalChunks} batch (${pct}%)`;
          if (progTrack) progTrack.setAttribute('aria-valuenow', String(pct));
          if (progFill) {
            progFill.className = 'triage-progress-fill';
            progFill.style.transform = `scaleX(${pct / 100})`;
          }
        } else {
          if (progPct) progPct.textContent = '';
          if (progTrack) progTrack.setAttribute('aria-valuenow', '0');
          if (progFill) {
            progFill.style.transform = '';
            progFill.className = 'triage-progress-fill is-indeterminate';
          }
        }
      } else {
        progBox.hidden = true;
        if (progPct) progPct.textContent = '';
        if (progTrack) progTrack.setAttribute('aria-valuenow', '0');
      }
    }

    const wazuhConfigured = ws.wazuhConfigured ?? Boolean(String(triageState.config?.wazuh?.url || '').trim());
    const pausedAt = triageState.snapshot?.workerPausedAt || ws.workerPausedAt || ws.lastSuccessAt || triageState.snapshot?.watermarkTimestamp || null;
    const pausedText = pausedAt ? ` sejak ${B.fmtWib(pausedAt)}` : '';
    const isPollingOff = wazuhConfigured && !enabled;
    renderSetupReadinessBar();

    const psWrap = $('#trg-prescore-summary');
    if (psWrap) {
      const psEnabled = Boolean(triageState.config?.preScoring?.enabled);
      const dCnt = Number(ws.preDirectCount || 0);
      const aCnt = Number(ws.running ? (ws.analyzedCount || 0) : (ws.lastAnalyzedCount ?? 0));
      const pCnt = Number(ws.preDroppedCount || 0);
      const eCnt = Number(ws.embeddingDedupSaved || 0) || Number(triageState.statsData?.summary?.embeddingDedupSavedTotal || 0);
      psWrap.hidden = !(psEnabled || dCnt > 0 || pCnt > 0 || eCnt > 0);
      if ($('#trg-ps-stat-direct')) $('#trg-ps-stat-direct').textContent = String(dCnt);
      if ($('#trg-ps-stat-ai')) $('#trg-ps-stat-ai').textContent = String(aCnt);
      if ($('#trg-ps-stat-dropped')) $('#trg-ps-stat-dropped').textContent = String(pCnt);
      if ($('#trg-ps-stat-dedup')) $('#trg-ps-stat-dedup').textContent = String(eCnt);
    }

    const liveBlindspot = $('#live-blindspot-banner');
    if (liveBlindspot) {
      liveBlindspot.hidden = !isPollingOff;
      const liveDesc = $('#live-blindspot-desc');
      if (liveDesc) {
        liveDesc.textContent = `Polling OFF${pausedText} — alert baru belum ditarik otomatis.`;
        liveDesc.title = `Alert tetap tersimpan di Wazuh Indexer${pausedText}. Gunakan Tarik Gap untuk mengejar alert terlewat.`;
      }
    }

    const unanalyzedCount = Number(
      triageState.snapshot?.unanalyzedCount ??
      (triageState.snapshot?.groups || []).filter((g) => g.unanalyzed).length ??
      0,
    );
    renderDashboardTelemetry();

    const trgReasons = Array.isArray(triageState.snapshot?.unanalyzedReasons) ? triageState.snapshot.unanalyzedReasons : [];
    const trgReasonTooltip = trgReasons.length
      ? `Penyebab: ${trgReasons.map((r) => `${r.reason} (${r.count}x)`).join(' · ')}`
      : '';
    const hasAiNotice = !aiEnabled || unanalyzedCount > 0;
    const unifiedBanner = $('#trg-unified-banner');
    if (unifiedBanner) {
      unifiedBanner.hidden = !isPollingOff && !hasAiNotice;
      const textEl = $('#trg-unified-banner-text');
      if (textEl) {
        let line = '';
        if (isPollingOff && hasAiNotice) {
          const aiPart = unanalyzedCount > 0 ? `${unanalyzedCount} grup menunggu analisis AI` : 'Analisis AI OFF';
          line = `Polling OFF${pausedText} • ${aiPart}.`;
        } else if (isPollingOff) {
          line = `Polling OFF${pausedText} (potensi blind spot).`;
        } else if (unanalyzedCount > 0) {
          line = `${unanalyzedCount} grup menunggu analisis AI (${!aiEnabled ? 'AI OFF' : 'AI sempat OFF'}).`;
        } else if (!aiEnabled) {
          line = 'Analisis AI OFF — alert baru masuk ke Perlu Ditinjau.';
        }
        textEl.textContent = line;
        textEl.title = trgReasonTooltip ? `${line} ${trgReasonTooltip}` : line;
      }
      const catchBtn = $('#btn-trg-resume-catchup');
      if (catchBtn) {
        catchBtn.hidden = !isPollingOff;
        catchBtn.disabled = running;
      }
      const reBtn = $('#btn-trg-reanalyze-ai');
      if (reBtn) {
        reBtn.hidden = unanalyzedCount === 0;
        reBtn.disabled = running;
        reBtn.textContent = `Analisis AI (${unanalyzedCount})`;
      }
      const gotoRevBtn = $('#btn-trg-goto-review');
      if (gotoRevBtn) {
        gotoRevBtn.hidden = isPollingOff || unanalyzedCount > 0 || aiEnabled;
      }
    }

    const b24Unanalyzed = Number(
      triageState.batch24h?.snapshot?.unanalyzedCount ??
      (triageState.batch24h?.snapshot?.groups || []).filter((g) => g.unanalyzed).length ??
      0,
    );
    const b24Reasons = Array.isArray(triageState.batch24h?.snapshot?.unanalyzedReasons) ? triageState.batch24h.snapshot.unanalyzedReasons : [];
    const b24ReasonTooltip = b24Reasons.length
      ? `Penyebab: ${b24Reasons.map((r) => `${r.reason} (${r.count}x)`).join(' · ')}`
      : '';
    const b24AiBanner = $('#b24-ai-notice-banner');
    if (b24AiBanner) {
      b24AiBanner.hidden = aiEnabled && b24Unanalyzed === 0;
      const b24Desc = $('#b24-ai-notice-desc');
      if (b24Desc) {
        const msg = b24Unanalyzed > 0
          ? `${b24Unanalyzed} grup 24 jam menunggu analisis AI (${!aiEnabled ? 'AI OFF' : 'AI sempat OFF'}).`
          : 'Analisis AI OFF — hasil 24 jam masuk ke Perlu Ditinjau.';
        b24Desc.textContent = msg;
        b24Desc.title = b24ReasonTooltip ? `${msg} ${b24ReasonTooltip}` : msg;
      }
      const b24ReBtn = $('#btn-b24-reanalyze-ai');
      if (b24ReBtn) {
        b24ReBtn.hidden = b24Unanalyzed === 0;
        b24ReBtn.textContent = `Analisis AI (${b24Unanalyzed})`;
      }
    }
  }

  function populateTriageTenantSelect(selectEl, tenants = []) {
    if (!selectEl) return;
    const prev = selectEl.value;
    selectEl.innerHTML = '<option value="">Semua Tenant</option>';
    for (const t of tenants) {
      const opt = document.createElement('option');
      opt.value = t;
      opt.textContent = t;
      selectEl.appendChild(opt);
    }
    if (tenants.includes(prev)) selectEl.value = prev;
  }

  function getSelectedSubAlerts(mapRef, groupId) {
    let set = mapRef.get(groupId);
    if (!set) {
      set = new Set();
      mapRef.set(groupId, set);
    }
    return set;
  }

  function reconcileSelectionMaps(allGroups, selectedGroupIds, selectedSubAlertsByGroup) {
    const validIds = new Set(allGroups.map((g) => g.group_id));
    for (const id of [...selectedGroupIds]) {
      if (!validIds.has(id)) selectedGroupIds.delete(id);
    }
    for (const [gid, set] of [...selectedSubAlertsByGroup.entries()]) {
      const grp = allGroups.find((g) => g.group_id === gid);
      if (!grp) {
        selectedSubAlertsByGroup.delete(gid);
      } else if (Array.isArray(grp.alerts) && grp.alerts.length > 0) {
        const alertSet = new Set(grp.alerts.map((a) => a.alert_id));
        for (const aid of [...set]) {
          if (!alertSet.has(aid)) set.delete(aid);
        }
        if (set.size === 0) selectedSubAlertsByGroup.delete(gid);
      }
    }
  }

  function updateMergeBarFor({ groups, selectedGroupIds, barEl, mergeBtnEl, bulkVerdictBtnEl, msgEl }) {
    if (!barEl || !msgEl) return;
    const selected = groups.filter((g) => selectedGroupIds.has(g.group_id));
    if (selected.length === 0) {
      barEl.hidden = true;
      return;
    }
    barEl.hidden = false;
    const totalAlerts = selected.reduce((s, g) => s + Number(g.alert_count || g.alerts?.length || 0), 0);
    const tenants = [...new Set(selected.map((g) => String(g.tenant_mapped || '').toLowerCase()))];
    const crossTenant = tenants.length > 1;
    if (bulkVerdictBtnEl) bulkVerdictBtnEl.disabled = false;
    if (mergeBtnEl) {
      if (selected.length < 2) {
        mergeBtnEl.hidden = true;
        mergeBtnEl.disabled = true;
      } else {
        mergeBtnEl.hidden = false;
        mergeBtnEl.disabled = crossTenant;
      }
    }
    if (selected.length >= 2 && crossTenant) {
      msgEl.textContent = `${selected.length} grup dipilih (${totalAlerts} alert) — beda tenant (${tenants.join(', ')}), gabung grup dinonaktifkan.`;
      msgEl.className = 'field-msg err';
    } else if (selected.length >= 2) {
      msgEl.textContent = `${selected.length} grup dipilih (${totalAlerts} alert) pada tenant "${tenants[0] || 'unassigned'}".`;
      msgEl.className = 'field-msg auto';
    } else {
      msgEl.textContent = `1 grup dipilih (${totalAlerts} alert) pada tenant "${tenants[0] || 'unassigned'}".`;
      msgEl.className = 'field-msg auto';
    }
  }

  async function changeGroupsVerdict({ groupIds, verdict, isBatch24h = false, clearSelection = false, onErrorRestore = null }) {
    const ids = (groupIds || []).map((s) => String(s || '').trim()).filter(Boolean);
    const v = String(verdict || '').trim().toUpperCase();
    const vMeta = VERDICT_META[v];
    if (!ids.length || !vMeta) return false;
    const apiPrefix = isBatch24h ? '/api/triage/batch24h' : '/api/triage';
    const bucket = isBatch24h ? triageState.batch24h : triageState;
    try {
      const res = await B.apiFetch(`${apiPrefix}/verdict`, {
        method: 'POST',
        body: JSON.stringify({ groupIds: ids, verdict: v }),
      });
      mergeCachedAlerts(res.snapshot?.groups, isBatch24h);
      if (clearSelection) {
        bucket.selectedGroupIds.clear();
      }
      setQueueSnapshot(res.snapshot, isBatch24h);
      if (isBatch24h) renderBatch24hView();
      else renderTriageView();
      const cnt = Number(res.updatedGroups || ids.length);
      B.toast({
        type: 'success',
        title: cnt === 1 ? `Outcome diubah ke ${vMeta.label}` : `${cnt} grup diubah ke ${vMeta.label}`,
      });
      return true;
    } catch (err) {
      if (typeof onErrorRestore === 'function') onErrorRestore();
      B.toast({ type: 'error', title: 'Gagal mengubah outcome', body: err.message });
      return false;
    }
  }

  function renderOutcomeSwitcherHtml(currentVerdict, extraClass = '') {
    const cur = String(currentVerdict || 'NEEDS_REVIEW').toUpperCase();
    return `
      <div class="triage-card-outcome-switch ${B.esc(extraClass)}" role="group" aria-label="Ubah outcome grup">
        <button type="button" class="triage-outcome-opt is-tp${cur === 'TRUE_POSITIVE' ? ' is-active' : ''}" data-verdict="TRUE_POSITIVE" aria-pressed="${cur === 'TRUE_POSITIVE'}">True Positive</button>
        <button type="button" class="triage-outcome-opt is-review${cur === 'NEEDS_REVIEW' ? ' is-active' : ''}" data-verdict="NEEDS_REVIEW" aria-pressed="${cur === 'NEEDS_REVIEW'}">Perlu Ditinjau</button>
        <button type="button" class="triage-outcome-opt is-fp${cur === 'FALSE_POSITIVE' ? ' is-active' : ''}" data-verdict="FALSE_POSITIVE" aria-pressed="${cur === 'FALSE_POSITIVE'}">False Positive</button>
      </div>
    `;
  }

  function wireOutcomeSwitcher(rootEl, { groupId, currentVerdict, isBatch24h }) {
    if (!rootEl || !groupId) return;
    const btns = [...rootEl.querySelectorAll('.triage-outcome-opt[data-verdict]')];
    btns.forEach((btn) => {
      btn.addEventListener('click', async () => {
        const nextVerdict = btn.dataset.verdict;
        if (!nextVerdict || nextVerdict === currentVerdict) return;
        btns.forEach((b) => { b.disabled = true; });
        const ok = await changeGroupsVerdict({
          groupIds: [groupId],
          verdict: nextVerdict,
          isBatch24h,
        });
        if (!ok) {
          btns.forEach((b) => { b.disabled = false; });
        }
      });
    });
  }

  function filterVisibleGroupsFor(groups, bucket) {
    const v = bucket.verdictFilter;
    const base = filterGroupsIgnoringVerdict(groups, bucket);
    if (!v || v === 'ALL') return base;
    return base.filter((g) => normalizeGroupVerdict(g) === v);
  }

  function applyPromoteResult(res, targetWs, isBatch24h) {
    const promoInfo = B.promoteTriageAlertsToForm({
      tenant: res.tenant,
      chunks: res.chunks,
      incidentTitle: res.incidentTitle,
      workspace: targetWs,
      handoffToken: res.handoffToken,
      ipIntel: res.ipIntel || [],
      ipIntelSummary: res.ipIntelSummary || '',
    });
    if (res.snapshot) {
      if (isBatch24h) {
        setQueueSnapshot(res.snapshot, true);
        triageState.batch24h.selectedGroupIds.clear();
        renderBatch24hView();
      } else {
        setQueueSnapshot(res.snapshot, false);
        triageState.selectedGroupIds.clear();
        renderTriageView();
      }
      refreshInspectorIfOpen();
    }
    B.toast({
      type: 'success',
      title: `${promoInfo.cardCount} kartu form dibuat (${res.tenant})`,
      body: isBatch24h
        ? 'Wazuh Alert ID dicatat ke Audit Triage (antrean AI Triage utama tidak terganggu).'
        : 'Grup yang dibuat case dihapus dari antrean & dicatat ke Audit Triage (grup lain tetap aman).',
    });
  }

  async function promoteFromTriage(opts) {
    try {
      const targetWs = opts.workspace || B.getActiveWorkspace();
      let candidateTenant = opts.tenant || '';
      const isBatch24h = Boolean(opts.isBatch24h);
      const srcGroups = isBatch24h ? triageState.batch24h.snapshot?.groups : triageState.snapshot?.groups;
      if (!candidateTenant && opts.groupId && srcGroups) {
        const grp = srcGroups.find((g) => g.group_id === opts.groupId);
        if (grp) candidateTenant = grp.tenant_mapped || '';
      }
      const preview = B.previewNextCardMeta ? B.previewNextCardMeta(candidateTenant, targetWs) : {};
      const payload = {
        ...opts,
        workspace: targetWs,
        irisTicketNumber: opts.irisTicketNumber || preview.ticketNumber || null,
        irisCaseId: opts.irisCaseId || preview.irisCaseId || null,
      };
      const endpoint = isBatch24h ? '/api/triage/batch24h/promote' : '/api/triage/promote';
      const res = await B.apiFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      applyPromoteResult(res, targetWs, isBatch24h);
    } catch (err) {
      B.toast({ type: 'error', title: 'Gagal membuat case dari triage', body: err.message });
    }
  }

  /* ---------------- Shared Inspector & Ignore+Exclude Actions ---------------- */

  function normalizeSubAlertRow(al, tenantFallback = '—') {
    const raw = al?.raw_wazuh_alert || {};
    const lv = Number(raw.rule?.level || 0);
    const sev = lv >= 15 ? 'Critical' : lv >= 12 ? 'High' : lv >= 7 ? 'Medium' : 'Low';
    return {
      alert_id: al.alert_id,
      timestamp: raw['@timestamp'] || raw.timestamp || raw.ts || null,
      tenant: tenantFallback || raw.agent?.labels?.tenant || '—',
      agent_name: raw.agent?.name || '—',
      rule_id: String(raw.rule?.id || '—'),
      rule_level: lv,
      severity_label: sev,
      rule_description: raw.rule?.description || '—',
      src_ip: raw.data?.srcip || raw.data?.src_ip || raw.data?.win?.eventdata?.ipAddress || '—',
      path: raw.data?.url || raw.data?.uri || raw.data?.http?.url || '',
      http_status: String(raw.data?.http_status || raw.data?.status || raw.data?.http?.status_code || ''),
      full_log: String(raw.full_log || ''),
      raw_wazuh_alert: raw,
    };
  }

  function renderExcludePreviewRows(rules = []) {
    const listEl = $('#ex-modal-list');
    if (!listEl) return;
    const dlEl = $('#ex-tenant-list');
    if (dlEl) {
      dlEl.innerHTML = getKnownTenantOptions(rules).map((t) => `<option value="${B.esc(t)}"></option>`).join('');
    }
    listEl.innerHTML = '';
    for (const rule of rules) {
      const card = document.createElement('div');
      card.className = 'wzh-ex-card-row';
      card.dataset.source = rule.source || 'auto_ignore';
      card.innerHTML = `
        <div class="wzh-ex-card-top">
          <label class="wzh-ex-lock-field">
            <span class="field-label">Pakai</span>
            <input type="checkbox" class="exm-enabled" ${rule.enabled !== false ? 'checked' : ''} aria-label="Gunakan rule ini" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Tenant</span>
            <input type="text" class="exm-tenant mono" list="ex-tenant-list" value="${B.esc(rule.tenant || '')}" placeholder="Global" spellcheck="false" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Target</span>
            <select class="exm-target">${buildSelectOptions(EXCLUSION_TARGET_OPTIONS, rule.target || 'path')}</select>
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Mode</span>
            <select class="exm-mode">${buildSelectOptions(EXCLUSION_MODE_OPTIONS, rule.mode || 'wildcard')}</select>
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Pola Utama</span>
            <input type="text" class="exm-pattern mono" value="${B.esc(rule.pattern || '')}" placeholder="/app/item/*/status atau *.log" spellcheck="false" />
          </label>
          <button type="button" class="btn danger btn-xs exm-del">Hapus</button>
        </div>
        <div class="wzh-ex-card-locks">
          <label class="wzh-ex-lock-field">
            <span class="field-label">Kunci Rule ID (AND)</span>
            <input type="text" class="exm-rule-ids mono" value="${B.esc(formatCsvValue(rule.ruleIds))}" placeholder="mis. 31153, 31154" spellcheck="false" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Kunci HTTP Status (AND)</span>
            <input type="text" class="exm-statuses mono" value="${B.esc(formatCsvValue(rule.httpStatuses))}" placeholder="mis. 200, 303, 419" spellcheck="false" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Kunci Source IP (AND)</span>
            <input type="text" class="exm-src-ips mono" value="${B.esc(formatCsvValue(rule.srcIps))}" placeholder="mis. 192.0.2.10" spellcheck="false" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Kunci User-Agent (AND)</span>
            <input type="text" class="exm-ua mono" value="${B.esc(rule.userAgent || '')}" placeholder="mis. MobileApp / HealthCheck" spellcheck="false" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Kunci Referer (AND)</span>
            <input type="text" class="exm-referer mono" value="${B.esc(rule.referer || '')}" placeholder="mis. portal.example.com" spellcheck="false" />
          </label>
          <label class="wzh-ex-lock-field">
            <span class="field-label">Keterangan</span>
            <input type="text" class="exm-note" value="${B.esc(rule.note || '')}" placeholder="Alasan / konteks SOC" />
          </label>
        </div>
      `;
      $('.exm-del', card)?.addEventListener('click', () => card.remove());
      listEl.appendChild(card);
    }
  }

  function collectExcludePreviewRows(includeDisabled = false) {
    const listEl = $('#ex-modal-list');
    if (!listEl) return [];
    const out = [];
    listEl.querySelectorAll('.wzh-ex-card-row').forEach((card) => {
      const enabled = Boolean($('.exm-enabled', card)?.checked);
      const pattern = ($('.exm-pattern', card)?.value || '').trim();
      if (!includeDisabled && (!enabled || !pattern)) return;
      out.push({
        enabled,
        tenant: ($('.exm-tenant', card)?.value || '').trim(),
        target: $('.exm-target', card)?.value || 'path',
        mode: $('.exm-mode', card)?.value || 'wildcard',
        pattern,
        ruleIds: splitCsvInput($('.exm-rule-ids', card)?.value),
        httpStatuses: splitCsvInput($('.exm-statuses', card)?.value),
        srcIps: splitCsvInput($('.exm-src-ips', card)?.value),
        userAgent: ($('.exm-ua', card)?.value || '').trim(),
        referer: ($('.exm-referer', card)?.value || '').trim(),
        source: card.dataset.source || 'auto_ignore',
        note: ($('.exm-note', card)?.value || '').trim(),
      });
    });
    return out;
  }

  function closeExcludePreviewModal() {
    const modal = $('#exclude-preview-modal');
    if (modal) modal.hidden = true;
    triageState.excludePreviewCtx = null;
    if (triageState.lastFocusExModal && typeof triageState.lastFocusExModal.focus === 'function') {
      try { triageState.lastFocusExModal.focus(); } catch {}
    }
    triageState.lastFocusExModal = null;
  }

  async function openExcludePreviewModal(ctx) {
    const modal = $('#exclude-preview-modal');
    if (!modal) return;
    triageState.lastFocusExModal = document.activeElement;
    triageState.excludePreviewCtx = ctx;
    const msgEl = $('#ex-modal-ai-msg');
    showInlineStatus(msgEl, true, '');
    if ($('#ex-modal-subtitle')) {
      $('#ex-modal-subtitle').textContent = ctx.subtitle || 'Tinjau tenant, pola utama, dan syarat pengunci AND sebelum menyimpan.';
    }
    if ($('#btn-ex-modal-confirm')) {
      $('#btn-ex-modal-confirm').textContent = ctx.source === 'live' ? 'Simpan Rule Exclude' : 'Simpan Rule & Abaikan';
    }
    renderExcludePreviewRows([]);
    modal.hidden = false;
    $('#btn-close-ex-modal')?.focus();

    try {
      const res = await B.apiFetch('/api/triage/exclusions/suggest', {
        method: 'POST',
        body: JSON.stringify({
          source: ctx.source,
          tenant: ctx.tenant || '',
          groupId: ctx.groupId,
          groupIds: ctx.groupIds,
          alertIds: ctx.alertIds,
          rawAlerts: ctx.rawAlerts,
          title: ctx.title,
        }),
      });
      if (ctx && !ctx.tenant && res.tenant) ctx.tenant = res.tenant;
      renderExcludePreviewRows(res.rules || []);
    } catch (err) {
      showInlineStatus(msgEl, false, err.message);
      renderExcludePreviewRows([{ enabled: true, tenant: ctx.tenant || '', target: 'path', mode: 'wildcard', pattern: '', note: '', source: 'manual' }]);
    }
  }

  function showIgnoreExcludeToast(res, fallbackPrefix) {
    const added = res.rulesAdded || [];
    const existing = res.rulesExisting || [];
    if (added.length > 1) {
      const preview = added.slice(0, 3).map((r) => r.pattern).join(', ') + (added.length > 3 ? ` (+${added.length - 3} lainnya)` : '');
      B.toast({
        type: 'success',
        title: `${fallbackPrefix}: ${added.length} Rule Exclude spesifik dibuat`,
        body: preview,
      });
    } else if (added.length === 1) {
      const rule = added[0];
      B.toast({
        type: 'success',
        title: `${fallbackPrefix}: Rule Exclude otomatis dibuat`,
        body: `${rule.target} [${rule.mode}]: ${rule.pattern}`,
      });
    } else if (existing.length) {
      const rule = existing[0];
      B.toast({
        type: 'info',
        title: `${fallbackPrefix} (rule sudah terdaftar)`,
        body: `${rule.target} [${rule.mode}]: ${rule.pattern}`,
      });
    } else {
      B.toast({ type: 'info', title: `${fallbackPrefix} selesai` });
    }
  }

  function syncSnapshotAndExclusions(res, isBatch24h) {
    if (Array.isArray(res?.exclusionRules)) {
      triageState.exclusions = res.exclusionRules;
      if (triageState.config) triageState.config.exclusionRules = res.exclusionRules;
      renderExclusionsPage();
    }
    if (res?.snapshot) {
      if (isBatch24h) {
        setQueueSnapshot(res.snapshot, true);
        renderBatch24hView();
      } else {
        setQueueSnapshot(res.snapshot, false);
        renderTriageView();
      }
    }
  }

  function mergeCachedAlerts(groups, isBatch24h = false) {
    if (!Array.isArray(groups)) return;
    const prefix = isBatch24h ? 'b24:' : 'queue:';
    for (const g of groups) {
      if (!g || !g.group_id) continue;
      const key = prefix + g.group_id;
      const expectedCount = Number(g.alert_count || g.alerts?.length || 0);
      if (Array.isArray(g.alerts) && g.alerts.length > 0) {
        triageState.groupAlertsCache.set(key, {
          alertCount: expectedCount || g.alerts.length,
          alerts: g.alerts,
        });
      } else {
        const cached = triageState.groupAlertsCache.get(key);
        if (cached && cached.alertCount === expectedCount) {
          g.alerts = cached.alerts;
        } else if (cached) {
          triageState.groupAlertsCache.delete(key);
        }
      }
    }
  }

  async function ensureGroupAlertsLoaded(groupId, isBatch24h = false) {
    if (!groupId) return null;
    const srcGroups = isBatch24h ? triageState.batch24h.snapshot?.groups : triageState.snapshot?.groups;
    const grp = (srcGroups || []).find((g) => g.group_id === groupId);
    if (!grp) return null;
    if (Array.isArray(grp.alerts) && grp.alerts.length > 0) {
      mergeCachedAlerts([grp], isBatch24h);
      return grp;
    }
    const sourceParam = isBatch24h ? 'batch24h' : 'queue';
    const res = await B.apiFetch(`/api/triage/groups/${encodeURIComponent(groupId)}?source=${sourceParam}`);
    if (res?.group) {
      const alerts = Array.isArray(res.group.alerts) ? res.group.alerts : [];
      const count = Number(res.group.alert_count || alerts.length || 0);
      grp.alerts = alerts;
      grp.alert_count = count;
      triageState.groupAlertsCache.set((isBatch24h ? 'b24:' : 'queue:') + groupId, {
        alertCount: count,
        alerts,
      });
      return grp;
    }
    return grp;
  }

  function openAlertInspector(opts) {
    const insp = triageState.inspector;
    insp.source = opts.source || 'queue';
    insp.returnView = opts.returnView || (insp.source === 'batch24h' ? 'triage-24h' : insp.source === 'history' ? 'triage-history' : 'triage');
    insp.groupId = opts.groupId || null;
    insp.search = '';
    insp.loading = false;
    insp.selectedIds.clear();
    insp.expandedIds.clear();
    if ($('#insp-search')) $('#insp-search').value = '';

    if (insp.source === 'history') {
      insp.title = opts.title || 'Detail Alert Riwayat';
      insp.tenant = opts.tenant || '—';
      insp.ipIntel = [];
      insp.alerts = (opts.alerts || []).map((a) => normalizeSubAlertRow(a, opts.tenant));
      insp.badges = opts.badges || [];
    } else {
      const isBatch24h = insp.source === 'batch24h';
      const srcGroups = isBatch24h ? triageState.batch24h.snapshot?.groups : triageState.snapshot?.groups;
      const grp = (srcGroups || []).find((g) => g.group_id === insp.groupId);
      if (!grp) {
        B.toast({ type: 'info', title: 'Grup sudah diproses atau dihapus' });
        B.switchView(insp.returnView);
        return;
      }
      insp.title = grp.incident_title || 'Security Incident';
      insp.tenant = grp.tenant_mapped || 'unassigned';
      insp.ipIntel = Array.isArray(grp.ip_intel) ? grp.ip_intel : [];
      insp.alerts = (grp.alerts || []).map((a) => normalizeSubAlertRow(a, insp.tenant));
      const vMeta = VERDICT_META[grp.verdict] || VERDICT_META.NEEDS_REVIEW;
      insp.badges = [
        { text: vMeta.label, cls: vMeta.cls },
        { text: `${grp.severity_label || 'Medium'} (Lv ${grp.max_rule_level ?? '?'})`, cls: 'sev-' + String(grp.severity_label || 'MEDIUM').toUpperCase() },
        { text: insp.tenant, cls: 'mode-reporting' },
      ];
      if (!insp.alerts.length && (grp.alert_count || 0) > 0) {
        insp.loading = true;
        const reqGid = insp.groupId;
        const reqSource = insp.source;
        ensureGroupAlertsLoaded(reqGid, isBatch24h)
          .then((loaded) => {
            if (triageState.inspector.groupId !== reqGid || triageState.inspector.source !== reqSource) return;
            insp.loading = false;
            insp.alerts = (loaded?.alerts || []).map((a) => normalizeSubAlertRow(a, insp.tenant));
            if (insp.alerts.length === 1) insp.expandedIds.add(insp.alerts[0].alert_id);
            renderInspectorView();
          })
          .catch((err) => {
            if (triageState.inspector.groupId !== reqGid || triageState.inspector.source !== reqSource) return;
            insp.loading = false;
            renderInspectorView();
            B.toast({ type: 'error', title: 'Gagal memuat detail alert', body: err.message });
          });
      }
    }

    if (insp.alerts.length === 1) insp.expandedIds.add(insp.alerts[0].alert_id);
    renderInspectorView();
    B.switchView('triage-inspector');
  }

  function refreshInspectorIfOpen() {
    const insp = triageState.inspector;
    if (insp.source === 'history' || !insp.groupId) return;
    if ($('#view-triage-inspector')?.hidden) return;
    const isBatch24h = insp.source === 'batch24h';
    const srcGroups = isBatch24h ? triageState.batch24h.snapshot?.groups : triageState.snapshot?.groups;
    const grp = (srcGroups || []).find((g) => g.group_id === insp.groupId);
    if (!grp) {
      B.switchView(insp.returnView);
      return;
    }
    insp.title = grp.incident_title || 'Security Incident';
    insp.tenant = grp.tenant_mapped || 'unassigned';
    insp.ipIntel = Array.isArray(grp.ip_intel) ? grp.ip_intel : [];
    const rawAlerts = grp.alerts || [];
    if (!rawAlerts.length && (grp.alert_count || 0) > 0) {
      insp.loading = true;
      const reqGid = insp.groupId;
      const reqSource = insp.source;
      renderInspectorView();
      ensureGroupAlertsLoaded(reqGid, isBatch24h)
        .then((loaded) => {
          if (triageState.inspector.groupId !== reqGid || triageState.inspector.source !== reqSource) return;
          insp.loading = false;
          insp.alerts = (loaded?.alerts || []).map((a) => normalizeSubAlertRow(a, insp.tenant));
          if (insp.alerts.length === 1) insp.expandedIds.add(insp.alerts[0].alert_id);
          renderInspectorView();
        })
        .catch(() => {
          if (triageState.inspector.groupId === reqGid) {
            insp.loading = false;
            renderInspectorView();
          }
        });
      return;
    }
    insp.loading = false;
    insp.alerts = rawAlerts.map((a) => normalizeSubAlertRow(a, insp.tenant));
    const validIds = new Set(insp.alerts.map((a) => a.alert_id));
    for (const id of [...insp.selectedIds]) {
      if (!validIds.has(id)) insp.selectedIds.delete(id);
    }
    renderInspectorView();
  }

  function renderInspectorView() {
    const insp = triageState.inspector;
    const isHistory = insp.source === 'history';
    const apiPrefix = insp.source === 'batch24h' ? '/api/triage/batch24h' : '/api/triage';
    const isBatch24h = insp.source === 'batch24h';

    if ($('#insp-title')) $('#insp-title').textContent = `${insp.title} (${insp.alerts.length} alert)`;
    const badgesEl = $('#insp-badges');
    if (badgesEl) {
      badgesEl.innerHTML = insp.badges.map((b) => `<span class="chip ${B.esc(b.cls || '')}">${B.esc(b.text)}</span>`).join('');
    }
    const inspIntelEl = $('#insp-ip-intel');
    if (inspIntelEl) {
      const intelHtml = !isHistory ? renderIpIntelDossierHtml(insp.ipIntel) : '';
      inspIntelEl.innerHTML = intelHtml;
      inspIntelEl.hidden = !intelHtml;
    }

    if ($('#btn-insp-group-promote')) $('#btn-insp-group-promote').hidden = isHistory;
    if ($('#btn-insp-group-ignore')) $('#btn-insp-group-ignore').hidden = isHistory;
    if ($('#btn-insp-group-dismiss')) $('#btn-insp-group-dismiss').hidden = isHistory;
    if ($('#insp-bulk-actions')) $('#insp-bulk-actions').hidden = isHistory;

    const fieldsPanel = $('#insp-fields-panel');
    if (fieldsPanel) {
      fieldsPanel.hidden = !insp.fieldsOpen;
      if (insp.fieldsOpen) {
        renderFieldPickerPanel(fieldsPanel, insp.fields, DEFAULT_INSP_FIELDS, {
          allowStatus: false,
          onChange: (next) => {
            insp.fields = next;
            saveStoredFields(INSP_FIELDS_KEY, next);
            renderInspectorView();
          },
          onClose: () => {
            insp.fieldsOpen = false;
            renderInspectorView();
          },
        });
      }
    }

    const q = (insp.search || '').trim().toLowerCase();
    const visible = insp.alerts.filter((row) => {
      if (!q) return true;
      const hay = [
        row.alert_id,
        row.rule_id,
        row.rule_description,
        row.agent_name,
        row.src_ip,
        row.path,
        row.full_log,
      ].join(' ').toLowerCase();
      return hay.includes(q);
    });

    const selectedVisible = visible.filter((r) => insp.selectedIds.has(r.alert_id)).map((r) => r.alert_id);
    const allChecked = !isHistory && visible.length > 0 && selectedVisible.length === visible.length;
    if ($('#insp-select-all')) {
      $('#insp-select-all').hidden = isHistory;
      $('#insp-select-all').checked = allChecked;
    }
    if ($('#insp-sel-count')) {
      $('#insp-sel-count').textContent = insp.loading
        ? 'Memuat detail alert dari server…'
        : isHistory
          ? `${visible.length} dokumen Wazuh`
          : (selectedVisible.length ? `${selectedVisible.length} dari ${visible.length} alert dipilih` : `${visible.length} alert (klik baris untuk detail Table / JSON)`);
    }
    if (!isHistory) {
      if ($('#btn-insp-split')) $('#btn-insp-split').disabled = !(selectedVisible.length > 0 && selectedVisible.length < insp.alerts.length);
      if ($('#btn-insp-ignore-sel')) $('#btn-insp-ignore-sel').disabled = selectedVisible.length === 0;
      if ($('#btn-insp-remove-sel')) $('#btn-insp-remove-sel').disabled = selectedVisible.length === 0;
      if ($('#btn-insp-promote-sel')) $('#btn-insp-promote-sel').disabled = selectedVisible.length === 0;
    }

    const emptyEl = $('#insp-empty');
    const tbody = $('#insp-tbody');
    const thead = $('#insp-thead');
    const tableEl = $('#insp-discover-table');
    if (!tbody || !thead || !tableEl || !emptyEl) return;

    if (!visible.length) {
      tbody.innerHTML = '';
      emptyEl.hidden = false;
      return;
    }
    emptyEl.hidden = true;

    renderDiscoverTable({
      tableEl,
      theadEl: thead,
      tbodyEl: tbody,
      rows: visible,
      columns: insp.fields,
      expandedIds: insp.expandedIds,
      docTabById: insp.docTabById,
      fieldFilterById: insp.fieldFilterById,
      showCheckbox: !isHistory,
      selectedIds: insp.selectedIds,
      onToggleSelect: (id, checked) => {
        if (checked) insp.selectedIds.add(id);
        else insp.selectedIds.delete(id);
        renderInspectorView();
      },
      onToggleExpand: (id) => {
        if (insp.expandedIds.has(id)) insp.expandedIds.delete(id);
        else insp.expandedIds.add(id);
        renderInspectorView();
      },
      onToggleColumn: (colKey) => {
        if (isBlockedColumnKey(colKey)) return;
        const meta = WAZUH_FIELD_CATALOG.find((m) => (m.aliases || []).includes(colKey));
        const normalizedKey = meta ? meta.key : colKey;
        if (insp.fields.includes(normalizedKey)) {
          if (insp.fields.length === 1) return B.toast({ type: 'info', title: 'Minimal 1 kolom harus aktif' });
          insp.fields = insp.fields.filter((k) => k !== normalizedKey);
        } else {
          insp.fields = [...insp.fields, normalizedKey];
        }
        saveStoredFields(INSP_FIELDS_KEY, insp.fields);
        renderInspectorView();
      },
      onRerender: renderInspectorView,
      renderRowActions: isHistory
        ? null
        : () => `<button type="button" class="btn accent btn-xs act-insp-row-case">Case</button>`,
      renderExpandedActions: isHistory
        ? null
        : () => `
          ${insp.alerts.length > 1 ? '<button type="button" class="btn ghost btn-xs act-insp-doc-split">Pisah</button>' : ''}
          <button type="button" class="btn ghost btn-xs act-insp-doc-ignore">Abaikan + Exclude</button>
          <button type="button" class="btn danger btn-xs act-insp-doc-remove">Hapus</button>
          <button type="button" class="btn accent btn-xs act-insp-doc-case">Buat Case Ini</button>
        `,
    });

    // Attach row & expanded document action handlers cleanly
    tbody.querySelectorAll('.wzh-summary-row').forEach((tr, idx) => {
      const row = visible[idx];
      if (!row) return;
      $('.act-insp-row-case', tr)?.addEventListener('click', (e) => {
        e.stopPropagation();
        promoteFromTriage({
          groupId: insp.groupId,
          alertIds: [row.alert_id],
          workspace: B.getActiveWorkspace(),
          resetWatermark: false,
          isBatch24h,
        });
      });
    });

    tbody.querySelectorAll('.wzh-expanded-row').forEach((expTr) => {
      const prevTr = expTr.previousElementSibling;
      const rowIdx = [...tbody.querySelectorAll('.wzh-summary-row')].indexOf(prevTr);
      const row = visible[rowIdx];
      if (!row || isHistory) return;

      $('.act-insp-doc-split', expTr)?.addEventListener('click', async () => {
        try {
          const res = await B.apiFetch(`${apiPrefix}/split`, {
            method: 'POST',
            body: JSON.stringify({ groupId: insp.groupId, alertIds: [row.alert_id] }),
          });
          syncSnapshotAndExclusions(res, isBatch24h);
          refreshInspectorIfOpen();
          B.toast({ type: 'success', title: 'Alert dipisahkan ke grup baru', body: res.newGroup?.incident_title || '' });
        } catch (err) {
          B.toast({ type: 'error', title: 'Gagal memisahkan alert', body: err.message });
        }
      });

      $('.act-insp-doc-ignore', expTr)?.addEventListener('click', () => {
        openExcludePreviewModal({
          source: insp.source,
          isBatch24h,
          tenant: row.tenant && row.tenant !== '—' ? row.tenant : (insp.tenant || ''),
          groupId: insp.groupId,
          alertIds: [row.alert_id],
          title: row.rule_description || insp.title,
          subtitle: 'Pratinjau rule exclude untuk 1 alert terpilih.',
          toastTitle: 'Alert diabaikan',
        });
      });

      wireDoubleConfirm($('.act-insp-doc-remove', expTr), 'Klik lagi untuk Hapus', async () => {
        try {
          const res = await B.apiFetch(`${apiPrefix}/remove-alerts`, {
            method: 'POST',
            body: JSON.stringify({ groupId: insp.groupId, alertIds: [row.alert_id] }),
          });
          syncSnapshotAndExclusions(res, isBatch24h);
          refreshInspectorIfOpen();
          B.toast({ type: 'info', title: 'Alert dihapus dari grup' });
        } catch (err) {
          B.toast({ type: 'error', title: 'Gagal menghapus alert', body: err.message });
        }
      });

      $('.act-insp-doc-case', expTr)?.addEventListener('click', () => {
        promoteFromTriage({
          groupId: insp.groupId,
          alertIds: [row.alert_id],
          workspace: B.getActiveWorkspace(),
          resetWatermark: false,
          isBatch24h,
        });
      });
    });
  }

  function renderSidebarTenants() {
    const sel = $('#sidebar-tenant-select');
    if (!sel) return;
    const groups = triageState.snapshot?.groups || [];
    const batchGroups = triageState.batch24h?.snapshot?.groups || [];
    const counts = new Map();
    for (const g of groups) {
      const slug = String(g.tenant_mapped || '').trim();
      if (!slug) continue;
      counts.set(slug, (counts.get(slug) || 0) + 1);
    }
    const snapTenants = (triageState.snapshot?.tenants || []).map((t) => String(t || '').trim()).filter(Boolean);
    const overviewTenants = (triageState.overview?.tenants || []).map((t) => String(t || '').trim()).filter(Boolean);
    const batchTenants = batchGroups.map((g) => String(g.tenant_mapped || '').trim()).filter(Boolean);
    const exTenants = (triageState.exclusions || []).map((r) => String(r.tenant || '').trim()).filter(Boolean);
    const known = getKnownTenantOptions();
    const allTenants = [...new Set([...known, ...overviewTenants, ...snapTenants, ...batchTenants, ...exTenants, ...counts.keys()])]
      .filter(Boolean)
      .sort();

    const activeTf = String(triageState.tenantFilter || '');
    const optionsHtml = [
      `<option value="">Semua Tenant (${groups.length})</option>`,
      ...allTenants.map((t) => `<option value="${B.esc(t)}">${B.esc(t)} (${counts.get(t) || 0})</option>`),
    ].join('');
    sel.innerHTML = optionsHtml;
    const matched = allTenants.find((t) => t.toLowerCase() === activeTf.toLowerCase());
    sel.value = matched || '';
  }

  function renderDashboardTelemetry() {
    const snap = triageState.snapshot;
    const groups = snap?.groups || [];
    const c = snap?.counts || {};
    const ws = snap?.workerStatus || {};

    const scopedStats = hasLoadedGroups(snap)
      ? summarizeGroupsClient(filterGroupsIgnoringVerdict(groups, triageState))
      : null;

    const tpAlerts = scopedStats ? scopedStats.tpAlerts : 0;
    const revAlerts = scopedStats ? scopedStats.revAlerts : 0;
    const fpAlerts = scopedStats ? scopedStats.fpAlerts : 0;

    const tpGroups = scopedStats ? scopedStats.TRUE_POSITIVE : Number(c.TRUE_POSITIVE || 0);
    const revGroups = scopedStats ? scopedStats.NEEDS_REVIEW : Number(c.NEEDS_REVIEW || 0);
    const fpGroups = scopedStats ? scopedStats.FALSE_POSITIVE : Number(c.FALSE_POSITIVE || 0);
    const exAlerts = Number(triageState.statsData?.summary?.excludedAlerts ?? ws.lastExcludedCount ?? 0);
    const activeExRules = Number(
      triageState.statsData?.summary?.activeExclusionRules
      ?? (triageState.exclusions || []).filter((r) => r.enabled !== false).length
      ?? 0,
    );

    if ($('#kpi-tp-val')) $('#kpi-tp-val').textContent = String(tpGroups);
    if ($('#kpi-tp-sub')) $('#kpi-tp-sub').textContent = `${tpAlerts} alert`;
    if ($('#kpi-review-val')) $('#kpi-review-val').textContent = String(revGroups);
    if ($('#kpi-review-sub')) $('#kpi-review-sub').textContent = `${revAlerts} alert`;
    if ($('#kpi-fp-val')) $('#kpi-fp-val').textContent = String(fpGroups);
    if ($('#kpi-fp-sub')) $('#kpi-fp-sub').textContent = `${fpAlerts} alert`;
    if ($('#kpi-excluded-val')) $('#kpi-excluded-val').textContent = String(exAlerts);
    if ($('#kpi-excluded-sub')) $('#kpi-excluded-sub').textContent = `${activeExRules} aturan aktif`;

    document.querySelectorAll('#trg-kpi-strip [data-kpi-verdict]').forEach((el) => {
      el.classList.toggle('is-active', el.dataset.kpiVerdict === triageState.verdictFilter);
    });

    // Donut Chart (TP vs Needs Review vs FP)
    const donutSvg = $('#trg-donut-svg');
    const donutTotal = $('#trg-donut-total');
    const donutLegend = $('#trg-donut-legend');
    const totalGroups = tpGroups + revGroups + fpGroups;
    if (donutTotal) donutTotal.textContent = String(totalGroups);
    if (donutSvg && donutLegend) {
      const r = 44;
      const circ = 2 * Math.PI * r;
      const segments = [
        { key: 'TRUE_POSITIVE', label: 'True Positive', count: tpGroups, segCls: 'donut-seg-tp', swatchCls: 'is-tp' },
        { key: 'NEEDS_REVIEW', label: 'Needs Review', count: revGroups, segCls: 'donut-seg-review', swatchCls: 'is-review' },
        { key: 'FALSE_POSITIVE', label: 'False Positive', count: fpGroups, segCls: 'donut-seg-fp', swatchCls: 'is-fp' },
      ];
      let offset = 0;
      const circles = [`<circle class="donut-track-circle" cx="60" cy="60" r="${r}" fill="none" stroke-width="11" />`];
      if (totalGroups > 0) {
        for (const seg of segments) {
          if (seg.count <= 0) continue;
          const dash = (seg.count / totalGroups) * circ;
          circles.push(
            `<circle class="${seg.segCls}" cx="60" cy="60" r="${r}" fill="none" stroke-width="11" stroke-dasharray="${dash.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" stroke-linecap="butt" />`,
          );
          offset += dash;
        }
      }
      donutSvg.innerHTML = circles.join('');
      donutLegend.innerHTML = segments.map((seg) => {
        const pct = totalGroups > 0 ? Math.round((seg.count / totalGroups) * 100) : 0;
        return `
          <div class="donut-legend-row">
            <span class="donut-legend-name"><span class="donut-swatch ${seg.swatchCls}"></span>${seg.label}</span>
            <span class="donut-legend-val">${seg.count} (${pct}%)</span>
          </div>
        `;
      }).join('');
    }

    // Ollama Micro-Batch Health
    const fullModel = String(ws.aiModel || triageState.config?.ollama?.model || '').trim();
    if ($('#ohl-model')) {
      const tail = fullModel.includes('/') ? fullModel.split('/').pop() : (fullModel || '—');
      $('#ohl-model').textContent = tail.length > 22 ? `${tail.slice(0, 19)}…` : tail;
      $('#ohl-model').title = fullModel || 'Belum diatur';
    }
    const aiEnabled = (snap?.aiEnabled ?? triageState.config?.aiEnabled) !== false;
    const ollamaCfg = triageState.config?.ollama || {};
    const aiConfigured = ws.ollamaConfigured ?? Boolean(String(ollamaCfg.baseUrl || '').trim() && String(ollamaCfg.model || '').trim());
    if ($('#ohl-status')) {
      $('#ohl-status').textContent = !aiEnabled
        ? 'AI OFF'
        : (ws.running && ws.aiActive)
          ? 'Analyzing…'
          : ws.running
            ? 'Running…'
            : ws.lastError
              ? 'Error'
              : (aiConfigured ? 'Ready' : 'Unconfigured');
    }
    if ($('#ohl-latency')) {
      $('#ohl-latency').textContent = ws.lastDurationMs > 0 ? `${(ws.lastDurationMs / 1000).toFixed(1)}s` : '—';
    }
    const fetched = Number(ws.running ? (ws.fetchedCount || 0) : (ws.lastBatchCount ?? 0));
    const skippedSeen = Number(ws.skippedSeenCount || 0);
    const excluded = Number(ws.running ? (ws.excludedCount || 0) : (ws.lastExcludedCount ?? 0));
    const preDirect = Number(ws.preDirectCount || 0);
    const analyzed = Number(ws.running ? (ws.analyzedCount || 0) : (ws.lastAnalyzedCount ?? 0));
    const preDropped = Number(ws.preDroppedCount || 0);
    const laneActive = Boolean(ws.laneRoutingActive ?? triageState.config?.laneRouting?.enabled);
    const psEnabled = Boolean(triageState.config?.preScoring?.enabled);
    const embEnabled = Boolean(triageState.config?.preScoring?.embeddingDedupEnabled);
    const divA = Number(ws.divertedACount || 0);
    const divB = Number(ws.divertedBCount || 0);
    const l1 = Number(ws.lane1Count || 0);
    const l2 = Number(ws.lane2Count || 0);
    const l3 = Number(ws.lane3Count || 0);
    const l4 = Number(ws.lane4Count || 0);
    const lGroups = Number(ws.laneGroupsCount || 0);
    const laneAlertTotal = l1 + l2 + l3 + l4;
    const dedupSaved = Number(ws.embeddingDedupSaved || 0);

    const rows = [
      { label: 'Fetched', val: fetched, cls: 'is-fetched' },
    ];
    if (skippedSeen > 0) {
      rows.push({ label: 'Duplikat', val: skippedSeen, cls: 'is-seen' });
    }
    rows.push({ label: 'Excluded', val: excluded, cls: 'is-excluded' });
    if (laneActive || divA > 0 || divB > 0) {
      rows.push({ label: 'Dialihkan A', val: divA, cls: 'is-diverted-a' });
      rows.push({ label: 'Dialihkan B', val: divB, cls: 'is-diverted-b' });
    }
    if (psEnabled || laneActive || preDirect > 0) {
      rows.push({
        label: laneActive && !psEnabled ? 'Lolos Otomatis' : 'Bypass LLM',
        val: preDirect,
        cls: 'is-direct',
      });
    }
    rows.push({ label: 'AI Analyzed', val: analyzed, cls: 'is-analyzed' });
    if (psEnabled || preDropped > 0) {
      rows.push({ label: 'Pre-Skip', val: preDropped, cls: 'is-dropped' });
    }
    if (embEnabled || dedupSaved > 0) {
      rows.push({ label: 'Dedup', val: dedupSaved, cls: 'is-dedup' });
    }

    const hasLaneData = laneActive || (l1 + l2 + l3 + l4) > 0;
    const laneRows = hasLaneData
      ? [
          { label: 'J1 High/Crit', val: l1, cls: 'is-lane-1' },
          { label: 'J2 Web Vol', val: l2, cls: 'is-lane-2' },
          { label: 'J3 Host', val: l3, cls: 'is-lane-3' },
          { label: 'J4 Serangan', val: l4, cls: 'is-lane-4' },
        ]
      : [];

    const maxVal = Math.max(1, ...rows.map((r) => r.val), ...laneRows.map((r) => r.val));
    const renderBarRow = (row) => `
      <div class="ollama-bar-row">
        <span class="ollama-bar-label">${row.label}</span>
        <div class="ollama-bar-track"><div class="ollama-bar-fill ${row.cls}" style="transform:scaleX(${(row.val / maxVal).toFixed(3)})"></div></div>
        <span class="ollama-bar-val">${row.val}</span>
      </div>
    `;
    if ($('#ohl-bars')) {
      const dividerHtml = laneRows.length ? '<div class="ollama-bars-divider" role="separator"></div>' : '';
      $('#ohl-bars').innerHTML = rows.map(renderBarRow).join('') + dividerHtml + laneRows.map(renderBarRow).join('');
    }
    if ($('#ohl-batch-meta')) {
      const doneChunks = Number(ws.processedChunks || 0);
      const totalChunks = Number(ws.totalChunks || 0);
      const tenantSuffix = ws.activeTenant ? ` · ${ws.activeTenant}` : '';
      const grpSuffix = lGroups > 0 ? ` · ${lGroups} grup (${laneAlertTotal} alert)` : '';
      if (ws.running) {
        $('#ohl-batch-meta').textContent = `Batch aktif: ${doneChunks}/${totalChunks}${tenantSuffix}${grpSuffix}`;
      } else {
        $('#ohl-batch-meta').textContent = totalChunks > 0
          ? `Batch terakhir: ${doneChunks}/${totalChunks}${grpSuffix}`
          : (lGroups > 0 ? `Siklus terakhir · ${lGroups} grup (${laneAlertTotal} alert kandidat)` : 'Siap · belum ada batch');
      }
    }
  }

  /* ---------------- Slide-Over Log Drawer ---------------- */

  function highlightLogHtml(text, extraTokens = []) {
    const rawStr = String(text ?? '—');
    const fixedTerms = [
      'UNION SELECT', 'SELECT ', 'DROP TABLE', 'TRUE_POSITIVE', 'NEEDS_REVIEW',
      '/.env', '/.git', '/phpmyadmin', 'sqlmap', 'nikto', 'nmap',
      '401', '403', '404', '500', '419',
    ];
    const cleanTokens = [...new Set([...extraTokens, ...fixedTerms])]
      .map((t) => String(t || '').trim())
      .filter((t) => t.length >= 2 && t !== '—');
    if (!cleanTokens.length) return B.esc(rawStr);

    cleanTokens.sort((a, b) => b.length - a.length);
    const escapedTokens = cleanTokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const re = new RegExp(`(${escapedTokens.join('|')})`, 'gi');
    let out = '';
    let lastIdx = 0;
    for (const m of rawStr.matchAll(re)) {
      const idx = m.index ?? 0;
      if (idx > lastIdx) out += B.esc(rawStr.slice(lastIdx, idx));
      out += `<mark class="log-hl">${B.esc(m[0])}</mark>`;
      lastIdx = idx + m[0].length;
    }
    if (lastIdx < rawStr.length) out += B.esc(rawStr.slice(lastIdx));
    return out;
  }

  function closeTriageDrawer() {
    triageState.drawerGroupId = null;
    const drawer = $('#triage-drawer');
    const backdrop = $('#triage-drawer-backdrop');
    if (drawer) drawer.hidden = true;
    if (backdrop) backdrop.hidden = true;
  }

  function openTriageDrawer(groupId, isBatch24h = false) {
    triageState.drawerGroupId = groupId;
    triageState.drawerIsBatch24h = Boolean(isBatch24h);
    triageState.drawerAlertIdx = 0;
    triageState.drawerLoading = false;
    const groups = isBatch24h ? (triageState.batch24h.snapshot?.groups || []) : (triageState.snapshot?.groups || []);
    const grp = groups.find((g) => g.group_id === groupId);
    const needsLoad = Boolean(grp && (!Array.isArray(grp.alerts) || grp.alerts.length === 0) && Number(grp.alert_count || 0) > 0);
    if (needsLoad) triageState.drawerLoading = true;
    renderTriageDrawer();
    const drawer = $('#triage-drawer');
    const backdrop = $('#triage-drawer-backdrop');
    if (backdrop) backdrop.hidden = false;
    if (drawer) drawer.hidden = false;
    $('#btn-close-drawer')?.focus();
    if (needsLoad) {
      ensureGroupAlertsLoaded(groupId, isBatch24h)
        .then(() => {
          if (triageState.drawerGroupId !== groupId || $('#triage-drawer')?.hidden) return;
          triageState.drawerLoading = false;
          renderTriageDrawer();
        })
        .catch((err) => {
          if (triageState.drawerGroupId !== groupId || $('#triage-drawer')?.hidden) return;
          triageState.drawerLoading = false;
          renderTriageDrawer();
          B.toast({ type: 'error', title: 'Gagal memuat detail log alert', body: err.message });
        });
    }
  }

  function syncDrawerIfOpen() {
    const gid = triageState.drawerGroupId;
    if (!gid || $('#triage-drawer')?.hidden) return;
    const isBatch24h = Boolean(triageState.drawerIsBatch24h);
    const groups = isBatch24h ? (triageState.batch24h.snapshot?.groups || []) : (triageState.snapshot?.groups || []);
    const grp = groups.find((g) => g.group_id === gid);
    if (grp && (!Array.isArray(grp.alerts) || grp.alerts.length === 0) && Number(grp.alert_count || 0) > 0 && !triageState.drawerLoading) {
      triageState.drawerLoading = true;
      renderTriageDrawer();
      ensureGroupAlertsLoaded(gid, isBatch24h)
        .then(() => {
          if (triageState.drawerGroupId !== gid || $('#triage-drawer')?.hidden) return;
          triageState.drawerLoading = false;
          renderTriageDrawer();
        })
        .catch(() => {
          if (triageState.drawerGroupId === gid) {
            triageState.drawerLoading = false;
            renderTriageDrawer();
          }
        });
      return;
    }
    renderTriageDrawer();
  }

  function renderPreScoreChipHtml(g) {
    const chips = [];
    if (g?.lane) {
      const laneNames = {
        lane_1: 'Jalur 1 · High/Crit',
        lane_2: 'Jalur 2 · Web Vol',
        lane_3: 'Jalur 3 · Host',
        lane_4: 'Jalur 4 · Serangan',
      };
      const laneTitleParts = [];
      if (g.lane_group_key) laneTitleParts.push(`Grup: ${g.lane_group_key}`);
      if (g.unique_values?.length) laneTitleParts.push(`Nilai: ${g.unique_values.slice(0, 5).join(', ')}`);
      chips.push(`<span class="chip mode-reporting" title="${B.esc(laneTitleParts.join(' · '))}">${B.esc(laneNames[g.lane] || g.lane)}</span>`);
    }
    if (g?.pre_score_route === 'lane_auto_pass') {
      chips.push('<span class="chip verdict-tp">Lolos Otomatis</span>');
    }
    if (g?.ip_also_in_lane4) {
      chips.push('<span class="chip verdict-review" title="Source IP juga aktif pada Jalur 4 dalam 24 jam">IP di Jalur 4 (24j)</span>');
    }
    if (Array.isArray(g?.dpkg_same_hour) && g.dpkg_same_hour.length > 0) {
      chips.push(`<span class="chip mode-reporting" title="${B.esc(g.dpkg_same_hour.join(', '))}">dpkg (${g.dpkg_same_hour.length} paket)</span>`);
    }
    if (g?.pre_score != null) {
      const s = Number(g.pre_score);
      const scoreTxt = s >= 0 ? `+${s}` : String(s);
      const routeTxt = g.pre_score_route === 'direct_select' ? 'Bypass LLM' : 'Zona Abu-abu';
      const sigs = Array.isArray(g.score_signals) && g.score_signals.length
        ? g.score_signals.map((sig) => `${sig.label}: ${sig.weight >= 0 ? '+' : ''}${sig.weight} (${sig.detail})`).join(' · ')
        : '';
      const cls = g.pre_score_route === 'direct_select' ? 'verdict-tp' : 'mode-reporting';
      chips.push(`<span class="chip ${cls}" title="${B.esc(sigs)}">Skor ${B.esc(scoreTxt)} · ${B.esc(routeTxt)}</span>`);
    }
    return chips.join(' ');
  }

  function renderTriageDrawer() {
    const gid = triageState.drawerGroupId;
    if (!gid) return;
    const groups = triageState.drawerIsBatch24h
      ? (triageState.batch24h.snapshot?.groups || [])
      : (triageState.snapshot?.groups || []);
    const grp = groups.find((g) => g.group_id === gid);
    if (!grp) {
      closeTriageDrawer();
      return;
    }

    const vMeta = VERDICT_META[grp.verdict] || VERDICT_META.NEEDS_REVIEW;
    const sevCls = 'sev-' + String(grp.severity_label || 'MEDIUM').toUpperCase();
    if ($('#drawer-title')) $('#drawer-title').textContent = grp.incident_title || 'Security Incident';
    if ($('#drawer-badges')) {
      $('#drawer-badges').innerHTML = [
        `<span class="chip ${vMeta.cls}">${B.esc(vMeta.label)}</span>`,
        `<span class="chip ${sevCls}">${B.esc(grp.severity_label || 'Medium')} (Lv ${B.esc(grp.max_rule_level ?? '?')})</span>`,
        `<span class="chip mode-reporting">${B.esc(grp.tenant_mapped || 'unassigned')}</span>`,
        renderPreScoreChipHtml(grp),
        grp.unanalyzed ? '<span class="chip verdict-unanalyzed">Unanalyzed</span>' : '',
        renderOutcomeSwitcherHtml(normalizeGroupVerdict(grp), 'is-drawer'),
      ].join('');
      wireOutcomeSwitcher($('#drawer-badges .triage-card-outcome-switch'), {
        groupId: grp.group_id,
        currentVerdict: normalizeGroupVerdict(grp),
        isBatch24h: Boolean(triageState.drawerIsBatch24h),
      });
    }

    const agents = (grp.agents || []).map((a) => a.name).filter(Boolean).join(', ') || '—';
    const srcIps = (grp.source_ips || []).join(', ') || '—';
    const ruleIds = (grp.rule_ids || []).join(', ') || '—';
    if ($('#drawer-kv')) {
      $('#drawer-kv').innerHTML = `
        <div class="drawer-kv-box"><span>Tenant &amp; Agent</span><strong>${B.esc(grp.tenant_mapped || '—')} · ${B.esc(agents)}</strong></div>
        <div class="drawer-kv-box"><span>Source IP</span><strong class="mono">${B.esc(srcIps)}</strong></div>
        <div class="drawer-kv-box"><span>Rule IDs</span><strong class="mono">${B.esc(ruleIds)}</strong></div>
        <div class="drawer-kv-box"><span>Rentang Waktu</span><strong class="mono">${B.esc(B.fmtWib(grp.first_seen))} – ${B.esc(B.fmtWib(grp.last_seen))}</strong></div>
      `;
    }
    if ($('#drawer-reasoning')) {
      $('#drawer-reasoning').textContent = grp.ai_reasoning || 'Belum ada alasan keputusan AI Ollama.';
    }
    const drawerIntelEl = $('#drawer-ip-intel');
    if (drawerIntelEl) {
      const intelHtml = renderIpIntelDossierHtml(grp.ip_intel);
      drawerIntelEl.innerHTML = intelHtml;
      drawerIntelEl.hidden = !intelHtml;
    }

    const alerts = Array.isArray(grp.alerts) ? grp.alerts : [];
    const safeIdx = Math.min(Math.max(0, triageState.drawerAlertIdx), Math.max(0, alerts.length - 1));
    triageState.drawerAlertIdx = safeIdx;

    const tabsEl = $('#drawer-alert-tabs');
    if (tabsEl) {
      tabsEl.innerHTML = '';
      alerts.slice(0, 12).forEach((al, idx) => {
        const pill = document.createElement('button');
        pill.type = 'button';
        pill.className = 'drawer-alert-pill' + (idx === safeIdx ? ' active' : '');
        pill.textContent = `#${idx + 1} · ${al.alert_id ? String(al.alert_id).slice(-6) : 'alert'}`;
        pill.addEventListener('click', () => {
          triageState.drawerAlertIdx = idx;
          renderTriageDrawer();
        });
        tabsEl.appendChild(pill);
      });
      if (alerts.length > 12) {
        const morePill = document.createElement('button');
        morePill.type = 'button';
        morePill.className = 'drawer-alert-pill';
        morePill.textContent = `+${alerts.length - 12} lagi · buka Inspector`;
        morePill.addEventListener('click', () => $('#btn-drawer-inspect')?.click());
        tabsEl.appendChild(morePill);
      }
    }

    const curAlert = alerts[safeIdx];
    const raw = curAlert?.raw_wazuh_alert || {};
    const srcIp = raw.data?.srcip || raw.data?.src_ip || (grp.source_ips || [])[0] || '';
    const reqPath = raw.data?.url || raw.data?.uri || raw.data?.http?.url || '';
    const httpStatus = String(raw.data?.http_status || raw.data?.status || raw.data?.http?.status_code || '');
    const ruleId = String(raw.rule?.id || (grp.rule_ids || [])[0] || '');
    if ($('#drawer-log-meta')) {
      $('#drawer-log-meta').textContent = triageState.drawerLoading
        ? `Memuat ${grp.alert_count || 0} detail alert…`
        : curAlert
          ? `alert_id: ${curAlert.alert_id || '—'} · rule: ${ruleId || '—'} · status: ${httpStatus || '—'} · path: ${reqPath || '—'}`
          : 'Tidak ada payload alert';
    }
    if ($('#drawer-log-block')) {
      if (triageState.drawerLoading) {
        $('#drawer-log-block').textContent = 'Memuat payload alert dari server…';
      } else {
        const logContent = raw.full_log || JSON.stringify(raw, null, 2) || '—';
        $('#drawer-log-block').innerHTML = highlightLogHtml(logContent, [srcIp, reqPath, httpStatus, ruleId]);
      }
    }
  }

  function renderGroupCardsInto(ctx) {
    const {
      allGroups = [],
      visible,
      listEl,
      emptyEl,
      paginationEl,
      bucket,
      apiPrefix,
      isBatch24h,
      onRerender,
    } = ctx;

    listEl.innerHTML = '';
    if (!visible.length) {
      listEl.hidden = true;
      emptyEl.hidden = false;
      if (paginationEl) paginationEl.hidden = true;

      const filteredOut = Array.isArray(allGroups) && allGroups.length > 0;
      if (isBatch24h) {
        if ($('#b24-empty-title')) {
          $('#b24-empty-title').textContent = filteredOut ? 'Tidak ada grup yang cocok dengan filter' : 'Belum ada data di menu Tarik 24 Jam';
        }
        if ($('#b24-empty-desc')) {
          $('#b24-empty-desc').textContent = filteredOut
            ? 'Coba ubah tab verdict, tenant aktif, atau kata kunci pencarian.'
            : 'Pilih rentang waktu lalu tekan Mulai Tarik. Hasil penarikan di sini terpisah dari antrean utama.';
        }
        if ($('#btn-b24-empty-run')) $('#btn-b24-empty-run').hidden = filteredOut;
        if ($('#btn-b24-empty-reset-filter')) $('#btn-b24-empty-reset-filter').hidden = !filteredOut;
      } else {
        if ($('#triage-empty-title')) {
          $('#triage-empty-title').textContent = filteredOut ? 'Tidak ada grup yang cocok dengan filter' : 'Belum ada grup alert di antrean triage';
        }
        if ($('#triage-empty-desc')) {
          $('#triage-empty-desc').textContent = filteredOut
            ? 'Coba ganti tab verdict, tenant aktif, atau kata kunci pencarian.'
            : 'Tarik alert secara manual atau aktifkan Auto-Poll setelah Wazuh Indexer dan Ollama terhubung.';
        }
        if ($('#btn-empty-pull-now')) $('#btn-empty-pull-now').hidden = filteredOut;
        if ($('#btn-empty-open-settings')) $('#btn-empty-open-settings').hidden = filteredOut;
        if ($('#btn-empty-reset-filter')) $('#btn-empty-reset-filter').hidden = !filteredOut;
      }
      return;
    }

    listEl.hidden = false;
    emptyEl.hidden = true;

    const pageSize = 25;
    const total = visible.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(Math.max(1, Number(bucket.page || 1)), totalPages);
    bucket.page = page;
    const startIdx = (page - 1) * pageSize;
    const pageItems = visible.slice(startIdx, startIdx + pageSize);

    if (paginationEl) {
      if (total <= pageSize) {
        paginationEl.hidden = true;
        paginationEl.innerHTML = '';
      } else {
        const endIdx = Math.min(total, startIdx + pageItems.length);
        paginationEl.hidden = false;
        paginationEl.innerHTML = `
          <span class="triage-pagination-info">Menampilkan ${startIdx + 1}–${endIdx} dari ${total} grup</span>
          <div class="triage-pagination-controls">
            <button type="button" class="btn ghost btn-sm act-page-prev" ${page <= 1 ? 'disabled' : ''}>Sebelumnya</button>
            <span class="mono">Hal ${page} / ${totalPages}</span>
            <button type="button" class="btn ghost btn-sm act-page-next" ${page >= totalPages ? 'disabled' : ''}>Berikutnya</button>
          </div>
        `;
        $('.act-page-prev', paginationEl)?.addEventListener('click', () => {
          bucket.page = Math.max(1, page - 1);
          onRerender();
          listEl.scrollIntoView({ block: 'start', behavior: 'smooth' });
        });
        $('.act-page-next', paginationEl)?.addEventListener('click', () => {
          bucket.page = Math.min(totalPages, page + 1);
          onRerender();
          listEl.scrollIntoView({ block: 'start', behavior: 'smooth' });
        });
      }
    }

    for (const g of pageItems) {
      const vMeta = VERDICT_META[g.verdict] || VERDICT_META.NEEDS_REVIEW;
      const isSelected = bucket.selectedGroupIds.has(g.group_id);
      const sevCls = 'sev-' + String(g.severity_label || 'MEDIUM').toUpperCase();
      const agentList = (g.agents || []).map((a) => a.name).filter(Boolean);

      const card = document.createElement('article');
      card.className = 'triage-card ' + vMeta.cls + (isSelected ? ' is-selected' : '');
      card.innerHTML = `
        <div class="triage-card-head">
          <div class="triage-card-badges">
            <label class="triage-select-wrap" title="Pilih grup untuk ubah outcome atau digabung">
              <input type="checkbox" class="trg-group-check" aria-label="Pilih grup ${B.esc(g.incident_title || g.group_id)}" ${isSelected ? 'checked' : ''} />
            </label>
            <span class="chip ${vMeta.cls}">${B.esc(vMeta.label)}</span>
            ${g.unanalyzed ? '<span class="chip verdict-unanalyzed">Unanalyzed</span>' : ''}
            <span class="chip ${sevCls}">${B.esc(g.severity_label || 'Medium')} (Lv ${B.esc(g.max_rule_level ?? '?')})</span>
            <span class="chip mode-reporting">${B.esc(g.tenant_mapped || 'unassigned')}</span>
            <span class="chip">${B.esc(g.alert_count || g.alerts?.length || 0)} alert</span>
            ${renderPreScoreChipHtml(g)}
            ${renderIpIntelCardBadges(g.ip_intel)}
          </div>
          <div class="triage-card-time">
            <span>${B.esc(B.fmtWib(g.first_seen))} – ${B.esc(B.fmtWib(g.last_seen))}</span>
          </div>
        </div>

        <h3 class="triage-card-title">${B.esc(g.incident_title || 'Security Incident')}</h3>

        <div class="approval-kv-row">
          <span class="approval-kv-item"><strong>Agent:</strong> ${B.esc(agentList.join(', ') || '—')}</span>
          <span class="approval-kv-item"><strong>IP Sumber:</strong> <span class="mono">${B.esc((g.source_ips || []).join(', ') || '—')}</span></span>
          <span class="approval-kv-item"><strong>Rule ID:</strong> <span class="mono">${B.esc((g.rule_ids || []).join(', ') || '—')}</span></span>
        </div>

        ${renderIpIntelStripHtml(g.ip_intel)}
        <div class="approval-summary-box">${B.esc(g.ai_reasoning || '—')}</div>

        <div class="triage-card-actions">
          <button type="button" class="btn primary btn-sm act-trg-promote">Buat Case</button>
          <button type="button" class="btn ghost btn-sm act-trg-drawer">Quick Log</button>
          <button type="button" class="btn ai btn-sm act-trg-eval">Nilai AI</button>
          <button type="button" class="btn ghost btn-sm act-trg-inspect">Lihat ${g.alert_count || g.alerts?.length || 0} Alert</button>
          <button type="button" class="btn ghost btn-sm act-trg-ignore-exclude">Exclude</button>
          <button type="button" class="btn danger btn-sm act-trg-dismiss">Hapus</button>
          ${renderOutcomeSwitcherHtml(normalizeGroupVerdict(g))}
        </div>
      `;

      card.addEventListener('click', (e) => {
        if (e.target.closest('button, input, a, select, label')) return;
        openTriageDrawer(g.group_id, isBatch24h);
      });

      $('.act-trg-drawer', card)?.addEventListener('click', () => {
        openTriageDrawer(g.group_id, isBatch24h);
      });

      $('.act-trg-eval', card)?.addEventListener('click', () => {
        const existingEval = (triageState.evaluationsData?.items || []).find((e) => e.groupId === g.group_id);
        openEvalModal({
          groupId: g.group_id,
          source: isBatch24h ? 'batch24h' : 'queue',
          tenant: g.tenant_mapped || '',
          incidentTitle: g.incident_title || 'Security Incident',
          aiVerdict: existingEval?.aiVerdict || g.verdict,
          aiModel: g.ai_model || triageState.config?.ollama?.model || '',
          aiReasoning: g.ai_reasoning || '',
          existingVerdict: existingEval?.analystVerdict || g.verdict,
          existingScore: existingEval?.score,
          existingNote: existingEval?.note || '',
        });
      });

      wireOutcomeSwitcher($('.triage-card-outcome-switch', card), {
        groupId: g.group_id,
        currentVerdict: normalizeGroupVerdict(g),
        isBatch24h,
      });

      $('.trg-group-check', card)?.addEventListener('change', (e) => {
        if (e.target.checked) bucket.selectedGroupIds.add(g.group_id);
        else bucket.selectedGroupIds.delete(g.group_id);
        onRerender(true);
      });

      $('.act-trg-promote', card)?.addEventListener('click', () => {
        promoteFromTriage({
          groupId: g.group_id,
          workspace: B.getActiveWorkspace(),
          resetWatermark: false,
          isBatch24h,
        });
      });

      $('.act-trg-inspect', card)?.addEventListener('click', () => {
        openAlertInspector({
          source: isBatch24h ? 'batch24h' : 'queue',
          returnView: isBatch24h ? 'triage-24h' : 'triage',
          groupId: g.group_id,
        });
      });

      $('.act-trg-ignore-exclude', card)?.addEventListener('click', () => {
        openExcludePreviewModal({
          source: isBatch24h ? 'batch24h' : 'queue',
          isBatch24h,
          tenant: g.tenant_mapped || '',
          groupIds: [g.group_id],
          title: g.incident_title || 'Security Incident',
          subtitle: `Pratinjau rule exclude untuk grup "${g.incident_title || g.group_id}" (${g.alert_count || g.alerts?.length || 0} alert).`,
          toastTitle: 'Grup diabaikan',
        });
      });

      wireDoubleConfirm($('.act-trg-dismiss', card), 'Klik lagi untuk Hapus', async () => {
        try {
          const res = await B.apiFetch(`${apiPrefix}/dismiss`, {
            method: 'POST',
            body: JSON.stringify({ groupIds: [g.group_id] }),
          });
          mergeCachedAlerts(res.snapshot?.groups, isBatch24h);
          bucket.snapshot = res.snapshot;
          onRerender();
          B.toast({ type: 'info', title: 'Grup dihapus dari antrean (tanpa rule exclude)' });
        } catch (err) {
          B.toast({ type: 'error', title: 'Gagal menghapus grup', body: err.message });
        }
      });

      listEl.appendChild(card);
    }
  }

  function renderSetupReadinessBar() {
    const bar = $('#trg-readiness-bar');
    if (!bar) return;
    const cfg = triageState.config || {};
    const ws = triageState.snapshot?.workerStatus || triageState.overview?.workerStatus || {};
    const wazuhOk = Boolean(ws.wazuhConfigured ?? String(cfg.wazuh?.url || '').trim());
    const ollamaOk = Boolean(ws.ollamaConfigured ?? (String(cfg.ollama?.baseUrl || '').trim() && String(cfg.ollama?.model || '').trim()));
    const dipteraOk = Boolean(String(cfg.diptera?.baseUrl || '').trim());

    const syncPill = (sel, label, ok, optional = false) => {
      const el = $(sel);
      if (!el) return;
      el.classList.toggle('is-ok', ok);
      el.classList.toggle('is-missing', !ok && !optional);
      el.textContent = ok ? `${label}: Siap` : (optional ? `${label}: Opsional` : `${label}: Belum diatur`);
    };
    syncPill('#rd-wazuh', 'Wazuh Indexer', wazuhOk);
    syncPill('#rd-ollama', 'Ollama AI', ollamaOk);
    syncPill('#rd-diptera', 'Diptera', dipteraOk, true);
    bar.hidden = wazuhOk && ollamaOk;
  }

  function hydrateFiltersFromUrl() {
    const params = new URLSearchParams(window.location.search || '');
    const cleanPath = (window.location.pathname || '/').replace(/\/+$/, '') || '/';
    const isB24 = cleanPath === '/batch-24h';
    const bucket = isB24 ? triageState.batch24h : triageState;
    const verdict = (params.get('verdict') || '').toUpperCase();
    if (['TRUE_POSITIVE', 'NEEDS_REVIEW', 'FALSE_POSITIVE', 'ALL'].includes(verdict)) {
      bucket.verdictFilter = verdict;
    }
    const tenant = params.get('tenant');
    if (tenant !== null) {
      bucket.tenantFilter = tenant;
      triageState.tenantFilter = tenant;
    }
    const lane = (params.get('lane') || '').trim().toLowerCase();
    if (['lane_1', 'lane_2', 'lane_3', 'lane_4', '__none__'].includes(lane)) {
      bucket.laneFilter = lane;
      if (isB24 && $('#b24-lane-filter')) $('#b24-lane-filter').value = lane;
      if (!isB24 && $('#trg-lane-filter')) $('#trg-lane-filter').value = lane;
    }
    const q = params.get('q');
    if (q !== null) {
      bucket.search = q;
      if (isB24 && $('#b24-search')) $('#b24-search').value = q;
      if (!isB24 && $('#trg-search')) $('#trg-search').value = q;
      if ($('#global-search')) $('#global-search').value = q;
    }
    const pg = Number(params.get('page') || 1);
    if (Number.isFinite(pg) && pg >= 1) bucket.page = Math.floor(pg);
  }

  function syncFiltersToUrl(bucket, expectedPath) {
    if (!window.history || typeof window.history.replaceState !== 'function') return;
    const cleanPath = (window.location.pathname || '/').replace(/\/+$/, '') || '/';
    if (cleanPath !== expectedPath && !(expectedPath === '/triage' && (cleanPath === '/' || cleanPath === '/index.html'))) return;
    const params = new URLSearchParams();
    if (bucket.verdictFilter && bucket.verdictFilter !== 'TRUE_POSITIVE') params.set('verdict', bucket.verdictFilter);
    if (bucket.tenantFilter) params.set('tenant', bucket.tenantFilter);
    if (bucket.laneFilter) params.set('lane', bucket.laneFilter);
    if (bucket.search && bucket.search.trim()) params.set('q', bucket.search.trim());
    if (bucket.page > 1) params.set('page', String(bucket.page));
    const qs = params.toString();
    const nextUrl = expectedPath + (qs ? `?${qs}` : '');
    if ((window.location.pathname + window.location.search) !== nextUrl) {
      window.history.replaceState({ view: expectedPath === '/batch-24h' ? 'triage-24h' : 'triage' }, '', nextUrl);
    }
  }

  function renderTriageView(mergeOnly = false) {
    if ($('#triage-skeleton')) $('#triage-skeleton').hidden = true;
    const snap = triageState.snapshot;
    updateSidebarBadges(snap);
    renderSidebarTenants();
    updateWorkerButtonsUi();
    syncDrawerIfOpen();
    renderPreScoringResultsPage();
    if (!mergeOnly) syncFiltersToUrl(triageState, '/triage');

    const wmEl = $('#trg-watermark-info');
    if (wmEl) {
      const ws = snap?.workerStatus || {};
      const wmText = snap?.watermarkTimestamp ? B.fmtWib(snap.watermarkTimestamp) : 'Awal';
      wmEl.textContent = `Watermark: ${wmText}`;
      wmEl.title = ws.lastError ? `Watermark: ${wmText} · Error terakhir: ${ws.lastError}` : `Watermark antrean: ${wmText}`;
    }

    document.querySelectorAll('.trg-verdict-btn[data-verdict]').forEach((btn) => {
      const active = btn.dataset.verdict === triageState.verdictFilter;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });

    const allGroups = snap?.groups || [];
    syncLaneFilterSelect($('#trg-lane-filter'), allGroups, triageState);
    reconcileSelectionMaps(allGroups, triageState.selectedGroupIds, triageState.selectedSubAlertsByGroup);
    const visible = filterVisibleGroupsFor(allGroups, triageState);
    syncSelectionControlsFor({
      allGroups,
      visible,
      bucket: triageState,
      selectAllEl: $('#trg-select-all'),
      selectLaneEl: $('#trg-select-lane'),
    });
    updateMergeBarFor({
      groups: allGroups,
      selectedGroupIds: triageState.selectedGroupIds,
      barEl: $('#trg-merge-bar'),
      mergeBtnEl: $('#btn-triage-merge'),
      bulkVerdictBtnEl: $('#btn-triage-bulk-verdict'),
      msgEl: $('#trg-merge-msg'),
    });
    if (mergeOnly === true) return;

    const listEl = $('#triage-groups-list');
    const emptyEl = $('#triage-empty');
    if (!listEl || !emptyEl) return;

    renderGroupCardsInto({
      allGroups,
      visible,
      listEl,
      emptyEl,
      paginationEl: $('#trg-pagination'),
      bucket: triageState,
      apiPrefix: '/api/triage',
      isBatch24h: false,
      onRerender: renderTriageView,
    });
  }

  function stopBatch24hProgressTimer() {
    if (triageState.batch24h.pollTimer) {
      clearInterval(triageState.batch24h.pollTimer);
      triageState.batch24h.pollTimer = null;
    }
  }

  function ensureBatch24hProgressTimer() {
    const running = Boolean(triageState.batch24h.snapshot?.job?.running);
    if (!running) {
      stopBatch24hProgressTimer();
      return;
    }
    if (!triageState.batch24h.pollTimer) {
      triageState.batch24h.pollTimer = setInterval(() => {
        fetchBatch24h(true);
      }, 1500);
    }
  }

  function renderBatch24hProgress(job) {
    const pill = $('#b24-status-pill');
    const runBtn = $('#btn-b24-run');
    const cancelBtn = $('#btn-b24-cancel');
    const box = $('#b24-progress-box');
    const msgEl = $('#b24-progress-msg');
    const pctEl = $('#b24-progress-pct');
    const trackEl = $('#b24-progress-track');
    const fillEl = $('#b24-progress-fill');
    const metaEl = $('#b24-progress-meta');

    const phase = job?.phase || 'idle';
    const running = Boolean(job?.running);
    const pct = Math.max(0, Math.min(100, Number(job?.percent || 0)));

    if (runBtn) runBtn.disabled = running;
    if (cancelBtn) cancelBtn.hidden = !running;

    if (pill) {
      if (running) {
        pill.textContent = `Berjalan (${pct}%)`;
        pill.className = 'sync-pill';
      } else if (phase === 'done') {
        pill.textContent = 'Selesai';
        pill.className = 'sync-pill';
      } else if (phase === 'error') {
        pill.textContent = 'Gagal';
        pill.className = 'sync-pill error';
      } else if (phase === 'cancelled') {
        pill.textContent = 'Dibatalkan';
        pill.className = 'sync-pill offline';
      } else {
        pill.textContent = 'Siap';
        pill.className = 'sync-pill idle';
      }
    }

    if (!box) return;
    if (!running && phase === 'idle') {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    if (msgEl) msgEl.textContent = job?.message || 'Memproses…';
    if (pctEl) pctEl.textContent = `${pct}%`;
    if (trackEl) trackEl.setAttribute('aria-valuenow', String(pct));
    if (fillEl) {
      fillEl.style.transform = `scaleX(${pct / 100})`;
      fillEl.className = 'triage-progress-fill' + (
        phase === 'done'
          ? ' is-done'
          : phase === 'error'
            ? ' is-error'
            : phase === 'cancelled'
              ? ' is-cancelled'
              : ''
      );
    }
    if (metaEl) {
      if ($('#b24-meta-fetched')) $('#b24-meta-fetched').textContent = String(job?.fetchedCount || 0);
      if ($('#b24-meta-excluded')) $('#b24-meta-excluded').textContent = String(job?.excludedCount || 0);
      if ($('#b24-meta-chunks')) {
        const tenantSuffix = job?.currentTenant ? ` (${job.currentTenant})` : '';
        $('#b24-meta-chunks').textContent = `${job?.processedChunks || 0}/${job?.totalChunks || 0}${tenantSuffix}`;
      }
    }
  }

  function renderBatch24hView(mergeOnly = false) {
    if ($('#b24-skeleton')) $('#b24-skeleton').hidden = true;
    const bucket = triageState.batch24h;
    const snap = bucket.snapshot;
    if (!mergeOnly) syncFiltersToUrl(bucket, '/batch-24h');
    if (snap && typeof snap.aiEnabled === 'boolean' && triageState.config) {
      triageState.config.aiEnabled = snap.aiEnabled;
    }
    updateWorkerButtonsUi();
    updateVerdictCounts('b24', snap, '#tab-triage-24h-count', bucket);
    renderBatch24hProgress(snap?.job);
    ensureBatch24hProgressTimer();
    syncDrawerIfOpen();

    document.querySelectorAll('.b24-verdict-btn[data-verdict]').forEach((btn) => {
      const active = btn.dataset.verdict === bucket.verdictFilter;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });

    const allGroups = snap?.groups || [];
    syncLaneFilterSelect($('#b24-lane-filter'), allGroups, bucket);
    reconcileSelectionMaps(allGroups, bucket.selectedGroupIds, bucket.selectedSubAlertsByGroup);
    const visible = filterVisibleGroupsFor(allGroups, bucket);
    syncSelectionControlsFor({
      allGroups,
      visible,
      bucket,
      selectAllEl: $('#b24-select-all'),
      selectLaneEl: $('#b24-select-lane'),
    });
    updateMergeBarFor({
      groups: allGroups,
      selectedGroupIds: bucket.selectedGroupIds,
      barEl: $('#b24-merge-bar'),
      mergeBtnEl: $('#btn-b24-merge'),
      bulkVerdictBtnEl: $('#btn-b24-bulk-verdict'),
      msgEl: $('#b24-merge-msg'),
    });
    if (mergeOnly === true) return;

    const listEl = $('#b24-groups-list');
    const emptyEl = $('#b24-empty');
    if (!listEl || !emptyEl) return;

    renderGroupCardsInto({
      allGroups,
      visible,
      listEl,
      emptyEl,
      paginationEl: $('#b24-pagination'),
      bucket,
      apiPrefix: '/api/triage/batch24h',
      isBatch24h: true,
      onRerender: renderBatch24hView,
    });
  }

  function applyOverview(ov) {
    if (!ov) return;
    triageState.overview = ov;
    let shouldRefreshQueue = false;
    if (!triageState.snapshot) {
      triageState.snapshot = {
        groups: [],
        _groupsLoaded: false,
        counts: ov.counts || {},
        tenants: ov.tenants || [],
        workerEnabled: ov.workerEnabled,
        aiEnabled: ov.aiEnabled,
        workerPausedAt: ov.workerPausedAt,
        workerStatus: ov.workerStatus || {},
        exclusionRulesCount: ov.exclusionRulesCount || 0,
      };
    } else {
      const groupsWereLoaded = Boolean(triageState.snapshot._groupsLoaded);
      const loadedLen = (triageState.snapshot.groups || []).length;
      const ovTotal = Number(ov.counts?.total ?? loadedLen);
      if (!groupsWereLoaded) {
        triageState.snapshot.counts = ov.counts || triageState.snapshot.counts;
      } else if (typeof ov.counts?.total === 'number' && ovTotal !== loadedLen) {
        if (!$('#view-triage')?.hidden) {
          shouldRefreshQueue = true;
        } else {
          triageState.snapshot._groupsLoaded = false;
          triageState.snapshot.counts = ov.counts || triageState.snapshot.counts;
        }
      }
      triageState.snapshot.tenants = ov.tenants || triageState.snapshot.tenants;
      triageState.snapshot.workerEnabled = ov.workerEnabled;
      triageState.snapshot.aiEnabled = ov.aiEnabled;
      triageState.snapshot.workerPausedAt = ov.workerPausedAt;
      triageState.snapshot.workerStatus = ov.workerStatus || triageState.snapshot.workerStatus;
      triageState.snapshot.exclusionRulesCount = ov.exclusionRulesCount;
    }
    if (!triageState.batch24h.snapshot) {
      triageState.batch24h.snapshot = {
        groups: [],
        _groupsLoaded: false,
        counts: ov.batch24hCounts || {},
        tenants: ov.tenants || [],
        job: {
          running: Boolean(ov.batch24hRunning),
          phase: ov.batch24hRunning ? 'running' : 'idle',
          percent: 0,
        },
      };
    }
    updateSidebarBadges(triageState.snapshot);
    if ($('#tab-triage-24h-count')) $('#tab-triage-24h-count').textContent = String(ov.batch24hCounts?.total ?? 0);
    if ($('#tab-triage-history-count')) $('#tab-triage-history-count').textContent = String(ov.historyCount ?? 0);
    if ($('#tab-triage-evaluations-count')) $('#tab-triage-evaluations-count').textContent = String(ov.evaluationsCount ?? 0);
    renderSidebarTenants();
    updateWorkerButtonsUi();
    if (shouldRefreshQueue) {
      fetchTriageQueue(true);
    }
  }

  async function fetchOverview(silent = false) {
    try {
      const ov = await B.apiFetch('/api/triage/overview');
      applyOverview(ov);
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat ringkasan sidebar', body: err.message });
    }
  }

  async function fetchBatch24h(silent = false) {
    const skel = $('#b24-skeleton');
    if (skel && !silent && !(triageState.batch24h.snapshot?.groups?.length)) {
      skel.hidden = false;
      if ($('#b24-empty')) $('#b24-empty').hidden = true;
    }
    try {
      const snap = await B.apiFetch('/api/triage/batch24h?compact=1');
      setQueueSnapshot(snap, true);
      renderBatch24hView();
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat data Tarik 24 Jam', body: err.message });
    } finally {
      if (skel) skel.hidden = true;
    }
  }

  async function fetchTriageQueue(silent = false) {
    const skel = $('#triage-skeleton');
    if (skel && !silent && !(triageState.snapshot?.groups?.length)) {
      skel.hidden = false;
      if ($('#triage-empty')) $('#triage-empty').hidden = true;
    }
    try {
      const snap = await B.apiFetch('/api/triage/queue?compact=1');
      setQueueSnapshot(snap, false);
      renderTriageView();
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat antrean triage', body: err.message });
    } finally {
      if (skel) skel.hidden = true;
    }
  }

  /* ---------------- Realtime Live Feed 1:1 (View: live-feed) ---------------- */

  function renderLiveFeed() {
    const data = triageState.liveData;
    const parityEl = $('#live-parity-pill');
    const tableEl = $('#live-discover-table');
    const thead = $('#live-feed-thead');
    const tbody = $('#live-feed-tbody');
    const emptyEl = $('#live-feed-empty');
    if (!tableEl || !thead || !tbody || !emptyEl) return;

    const fieldsPanel = $('#live-fields-panel');
    if (fieldsPanel) {
      fieldsPanel.hidden = !triageState.liveFieldsOpen;
      if (triageState.liveFieldsOpen) {
        renderFieldPickerPanel(fieldsPanel, triageState.liveFields, DEFAULT_LIVE_FIELDS, {
          allowStatus: true,
          onChange: (next) => {
            triageState.liveFields = next;
            saveStoredFields(LIVE_FIELDS_KEY, next);
            renderLiveFeed();
          },
          onClose: () => {
            triageState.liveFieldsOpen = false;
            renderLiveFeed();
          },
        });
      }
    }

    if (!data) {
      if (parityEl) {
        parityEl.textContent = 'Belum dimuat (klik Segarkan Live)';
        parityEl.className = 'sync-pill offline';
      }
      const tabCount = $('#tab-live-count');
      if (tabCount) tabCount.textContent = '0';
      thead.innerHTML = '';
      tbody.innerHTML = '';
      emptyEl.hidden = false;
      return;
    }

    const rawItems = data.items || [];
    const tenants = [...new Set(rawItems.map((i) => i.tenant).filter(Boolean))].sort();
    populateTriageTenantSelect($('#live-filter-tenant'), tenants);

    const tenantFilter = ($('#live-filter-tenant')?.value || '').trim().toLowerCase();
    const statusFilter = ($('#live-filter-status')?.value || '').trim();
    const q = ($('#live-search')?.value || '').trim().toLowerCase();

    const items = rawItems.filter((it) => {
      if (tenantFilter && String(it.tenant || '').toLowerCase() !== tenantFilter) return false;
      if (statusFilter && it.status_code !== statusFilter) return false;
      if (q) {
        const hay = [
          it.alert_id,
          it.tenant,
          it.agent_name,
          it.rule_id,
          it.rule_description,
          it.src_ip,
          it.path,
          it.status_label,
          it.raw_wazuh_alert?.full_log,
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (parityEl) {
      const matchTag = data.parityMatch ? '1:1 Match' : 'Terfilter';
      parityEl.textContent = `Wazuh Hits: ${data.totalHits} | Ditampilkan: ${items.length} (${matchTag})`;
      parityEl.className = 'sync-pill ' + (data.parityMatch ? '' : 'offline');
    }

    const tabCount = $('#tab-live-count');
    if (tabCount) tabCount.textContent = String(data.totalHits ?? data.rawCount ?? 0);

    if (!items.length) {
      thead.innerHTML = '';
      tbody.innerHTML = '';
      emptyEl.hidden = false;
      return;
    }
    emptyEl.hidden = true;

    renderDiscoverTable({
      tableEl,
      theadEl: thead,
      tbodyEl: tbody,
      rows: items,
      columns: triageState.liveFields,
      expandedIds: triageState.liveExpandedIds,
      docTabById: triageState.liveDocTabById,
      fieldFilterById: triageState.liveFieldFilterById,
      showCheckbox: false,
      onToggleExpand: (id) => {
        if (triageState.liveExpandedIds.has(id)) triageState.liveExpandedIds.delete(id);
        else triageState.liveExpandedIds.add(id);
        renderLiveFeed();
      },
      onToggleColumn: (colKey) => {
        if (isBlockedColumnKey(colKey)) return;
        const meta = WAZUH_FIELD_CATALOG.find((m) => (m.aliases || []).includes(colKey));
        const normalizedKey = meta ? meta.key : colKey;
        if (triageState.liveFields.includes(normalizedKey)) {
          if (triageState.liveFields.length === 1) return B.toast({ type: 'info', title: 'Minimal 1 kolom harus aktif' });
          triageState.liveFields = triageState.liveFields.filter((k) => k !== normalizedKey);
        } else {
          triageState.liveFields = [...triageState.liveFields, normalizedKey];
        }
        saveStoredFields(LIVE_FIELDS_KEY, triageState.liveFields);
        renderLiveFeed();
      },
      onRerender: renderLiveFeed,
      renderRowActions: () => `<button type="button" class="btn accent btn-xs act-live-promote">Ke Form</button>`,
      renderExpandedActions: () => `
        <button type="button" class="btn ghost btn-xs act-live-doc-exclude">Exclude Pola Ini</button>
        <button type="button" class="btn accent btn-xs act-live-doc-promote">Kirim ke Form</button>
      `,
    });

    tbody.querySelectorAll('.wzh-summary-row').forEach((tr, idx) => {
      const it = items[idx];
      if (!it) return;
      $('.act-live-promote', tr)?.addEventListener('click', (e) => {
        e.stopPropagation();
        promoteFromTriage({
          rawAlerts: [{ alert_id: it.alert_id, raw_wazuh_alert: it.raw_wazuh_alert }],
          tenant: it.tenant,
          incidentTitle: it.rule_description,
          aiVerdict: 'MANUAL_PROMOTE',
          workspace: B.getActiveWorkspace(),
          resetWatermark: false,
        });
      });
    });

    tbody.querySelectorAll('.wzh-expanded-row').forEach((expTr) => {
      const prevTr = expTr.previousElementSibling;
      const rowIdx = [...tbody.querySelectorAll('.wzh-summary-row')].indexOf(prevTr);
      const it = items[rowIdx];
      if (!it) return;

      $('.act-live-doc-promote', expTr)?.addEventListener('click', () => {
        promoteFromTriage({
          rawAlerts: [{ alert_id: it.alert_id, raw_wazuh_alert: it.raw_wazuh_alert }],
          tenant: it.tenant,
          incidentTitle: it.rule_description,
          aiVerdict: 'MANUAL_PROMOTE',
          workspace: B.getActiveWorkspace(),
          resetWatermark: false,
        });
      });

      $('.act-live-doc-exclude', expTr)?.addEventListener('click', () => {
        openExcludePreviewModal({
          source: 'live',
          tenant: it.tenant && it.tenant !== '—' ? it.tenant : '',
          rawAlerts: [{ alert_id: it.alert_id, raw_wazuh_alert: it.raw_wazuh_alert }],
          title: it.rule_description || 'Live Wazuh Alert',
          subtitle: 'Pratinjau rule exclude dari alert Live Wazuh (dapat diedit manual atau analisis AI).',
          toastTitle: 'Rule Exclude ditambahkan',
        });
      });
    });
  }

  async function fetchLiveFeed(silent = false) {
    const seq = ++triageState.liveFetchSeq;
    const range = $('#live-scope-select')?.value || 'watermark';
    const params = new URLSearchParams({ range, scope: range });
    params.set('size', String(parseNonNegInt($('#live-size')?.value, 500)));

    if (range === 'custom') {
      const fromIso = readWibPickerIso('live-from', false);
      const toIso = readWibPickerIso('live-to', true);
      if (!fromIso && !toIso) {
        if (!silent) B.toast({ type: 'error', title: 'Rentang waktu kosong', body: 'Isi minimal waktu Dari atau Sampai untuk Live Wazuh.' });
        return;
      }
      if (fromIso && toIso && fromIso > toIso) {
        if (!silent) B.toast({ type: 'error', title: 'Rentang waktu tidak valid', body: 'Waktu Dari tidak boleh lebih besar daripada waktu Sampai.' });
        return;
      }
      if (fromIso) params.set('from', fromIso);
      if (toIso) params.set('to', toIso);
    }

    try {
      const data = await B.apiFetch('/api/triage/live?' + params.toString());
      if (seq !== triageState.liveFetchSeq) return;
      triageState.liveData = data;
      renderLiveFeed();
    } catch (err) {
      if (seq !== triageState.liveFetchSeq) return;
      if (!silent) B.toast({ type: 'error', title: 'Gagal menarik Realtime Wazuh Feed', body: err.message });
    }
  }

  function stopLiveRefresh() {
    if (triageState.liveTimer) {
      clearInterval(triageState.liveTimer);
      triageState.liveTimer = null;
    }
  }

  function startLiveRefreshIfActive() {
    stopLiveRefresh();
    const cb = $('#live-auto-refresh');
    if (!cb || !cb.checked) return;
    const sec = Math.max(3, Number(triageState.config?.wazuh?.liveRefreshSec || 10));
    triageState.liveTimer = setInterval(() => {
      const curCb = $('#live-auto-refresh');
      if (curCb?.checked && !$('#view-live-feed')?.hidden) {
        fetchLiveFeed(true);
      } else if (!curCb?.checked) {
        stopLiveRefresh();
      }
    }, sec * 1000);
  }

  /* ---------------- Case Audit History (View: triage-history) ---------------- */

  function renderTriageHistory() {
    const data = triageState.historyData;
    const listEl = $('#triage-history-list');
    const emptyEl = $('#triage-history-empty');
    if (!listEl || !emptyEl) return;

    if (data && typeof data.total === 'number') {
      const badge = $('#tab-triage-history-count');
      if (badge) badge.textContent = String(data.total);
    }

    populateTriageTenantSelect($('#trghist-filter-tenant'), data?.tenants || []);

    const items = data?.items || [];
    listEl.innerHTML = '';
    if (!items.length) {
      listEl.hidden = true;
      emptyEl.hidden = false;
      return;
    }
    listEl.hidden = false;
    emptyEl.hidden = true;

    for (const entry of items) {
      const ids = entry.wazuh_alert_ids || [];
      const dql = '_id:(' + ids.map((id) => `"${id}"`).join(' OR ') + ')';
      const vMeta = VERDICT_META[entry.ai_verdict] || { label: entry.ai_verdict || 'Manual', cls: '' };

      const card = document.createElement('article');
      card.className = 'triage-card';
      card.innerHTML = `
        <div class="triage-card-head">
          <div class="triage-card-badges">
            <span class="chip mode-reporting">${B.esc(entry.tenant || '—')}</span>
            <span class="chip ${vMeta.cls}">${B.esc(vMeta.label)}</span>
            ${entry.iris_case_id ? `<span class="chip mono">IRIS ${B.esc(entry.iris_case_id)}</span>` : ''}
            <span class="chip">${B.esc(entry.alert_count || ids.length)} alert</span>
          </div>
          <div class="triage-card-time">
            <span>${B.esc(B.fmtWib(entry.created_at))}</span>
            ${entry.created_by ? `<span>· ${B.esc(entry.created_by)}</span>` : ''}
          </div>
        </div>

        <h3 class="triage-card-title">${B.esc(entry.incident_title || 'Security Incident')}</h3>

        <div class="approval-kv-row">
          <span class="approval-kv-item"><strong>Agent:</strong> ${B.esc((entry.agents || []).join(', ') || '—')}</span>
          <span class="approval-kv-item"><strong>IP Sumber:</strong> <span class="mono">${B.esc((entry.source_ips || []).join(', ') || '—')}</span></span>
          <span class="approval-kv-item"><strong>Rule ID:</strong> <span class="mono">${B.esc((entry.rule_ids || []).join(', ') || '—')}</span></span>
        </div>

        <div class="approval-summary-box mono">${B.esc(ids.join(', ') || '—')}</div>

        <div class="triage-card-actions">
          <button type="button" class="btn ghost btn-xs act-hist-copy-ids">Copy Alert IDs</button>
          <button type="button" class="btn ghost btn-xs act-hist-copy-dql">Copy Wazuh DQL Query</button>
          <button type="button" class="btn primary btn-xs act-hist-fetch-wazuh">Cek Detail di Wazuh</button>
        </div>
      `;

      $('.act-hist-copy-ids', card)?.addEventListener('click', () => B.copyText(ids.join(', '), 'Wazuh Alert IDs'));
      $('.act-hist-copy-dql', card)?.addEventListener('click', () => B.copyText(dql, 'Wazuh DQL Query'));
      $('.act-hist-fetch-wazuh', card)?.addEventListener('click', async () => {
        try {
          const res = await B.apiFetch('/api/triage/history/' + encodeURIComponent(entry.history_id) + '/fetch-wazuh', {
            method: 'POST',
            body: '{}',
          });
          openAlertInspector({
            source: 'history',
            returnView: 'triage-history',
            title: entry.incident_title || `Audit Triage (${entry.tenant})`,
            tenant: entry.tenant,
            badges: [
              { text: entry.tenant || '—', cls: 'mode-reporting' },
              { text: vMeta.label, cls: vMeta.cls },
              ...(entry.iris_case_id ? [{ text: `IRIS ${entry.iris_case_id}`, cls: 'mono' }] : []),
            ],
            alerts: res.alerts || [],
          });
        } catch (err) {
          B.toast({ type: 'error', title: 'Gagal menarik detail dari Wazuh', body: err.message });
        }
      });

      listEl.appendChild(card);
    }
  }

  async function fetchTriageHistory(silent = false) {
    const tenant = $('#trghist-filter-tenant')?.value || '';
    const q = ($('#trghist-search')?.value || '').trim();
    const params = new URLSearchParams({ tenant, q });
    try {
      const data = await B.apiFetch('/api/triage/history?' + params.toString());
      triageState.historyData = data;
      renderTriageHistory();
    } catch (err) {
      if (!silent) B.toast({ type: 'error', title: 'Gagal memuat Audit Triage', body: err.message });
    }
  }

  /* ---------------- SSE & Event Binding ---------------- */

  function setSseStatus(status, label) {
    const pill = $('#sse-status-pill');
    const txt = $('#sse-status-text');
    const sideDot = $('#sidebar-sse-dot');
    if (pill) {
      pill.classList.toggle('is-live', status === 'connected');
      pill.classList.toggle('is-reconnecting', status === 'reconnecting');
    }
    if (txt) txt.textContent = label || 'SSE Offline';
    if (sideDot) sideDot.classList.toggle('is-live', status === 'connected');
  }

  function closeSse() {
    if (triageState.sseReconnectTimer) {
      clearTimeout(triageState.sseReconnectTimer);
      triageState.sseReconnectTimer = null;
    }
    if (triageState.sse) {
      try { triageState.sse.close(); } catch {}
      triageState.sse = null;
    }
    setSseStatus('offline', 'SSE Offline');
  }

  function connectSse(scope = 'triage') {
    closeSse();
    triageState.sseScope = scope || 'triage';
    if (typeof EventSource === 'undefined') return;
    setSseStatus('reconnecting', 'SSE Connecting…');
    try {
      const url = `/api/triage/stream?scope=${encodeURIComponent(triageState.sseScope)}&compact=1&initial=0`;
      const es = new EventSource(url, { withCredentials: true });
      es.onopen = () => {
        triageState.sseRetryMs = 2000;
        setSseStatus('connected', 'SSE Connected');
      };
      es.onerror = () => {
        setSseStatus('reconnecting', 'SSE Reconnecting…');
        if (es.readyState === EventSource.CLOSED && !triageState.sseReconnectTimer) {
          const delay = triageState.sseRetryMs;
          const expectedScope = triageState.sseScope;
          triageState.sseRetryMs = Math.min(10000, Math.round(delay * 2.5));
          triageState.sseReconnectTimer = setTimeout(() => {
            triageState.sseReconnectTimer = null;
            if (triageState.sseScope && triageState.sseScope === expectedScope) {
              connectSse(expectedScope);
            }
          }, delay);
        }
      };
      es.addEventListener('state', (ev) => {
        try {
          const prevY = window.scrollY;
          const nextSnap = JSON.parse(ev.data);
          setQueueSnapshot(nextSnap, false);
          renderTriageView();
          refreshInspectorIfOpen();
          if (!$('#view-triage-stats')?.hidden) fetchTriageStats(true);
          requestAnimationFrame(() => window.scrollTo(0, prevY));
        } catch {}
      });
      es.addEventListener('batch24h', (ev) => {
        try {
          const prevY = window.scrollY;
          const nextSnap = JSON.parse(ev.data);
          setQueueSnapshot(nextSnap, true);
          renderBatch24hView();
          refreshInspectorIfOpen();
          requestAnimationFrame(() => window.scrollTo(0, prevY));
        } catch {}
      });
      es.addEventListener('worker', (ev) => {
        try {
          const ws = JSON.parse(ev.data);
          if (!triageState.snapshot) {
            triageState.snapshot = { groups: [], counts: {}, workerStatus: ws };
          } else {
            triageState.snapshot.workerStatus = { ...triageState.snapshot.workerStatus, ...ws };
          }
          if (typeof ws.workerEnabled === 'boolean') {
            triageState.snapshot.workerEnabled = ws.workerEnabled;
            if (triageState.config) triageState.config.workerEnabled = ws.workerEnabled;
          }
          if (typeof ws.aiEnabled === 'boolean') {
            triageState.snapshot.aiEnabled = ws.aiEnabled;
            if (triageState.config) triageState.config.aiEnabled = ws.aiEnabled;
          }
          updateWorkerButtonsUi();
        } catch {}
      });
      triageState.sse = es;
    } catch {
      setSseStatus('offline', 'SSE Offline');
    }
  }

  function syncSseForView(view) {
    let targetScope = null;
    if (view === 'triage' || view === 'triage-monitor') targetScope = 'triage';
    else if (view === 'triage-24h') targetScope = 'batch24h';
    else if (view === 'triage-inspector') {
      if (triageState.inspector.source === 'queue') targetScope = 'triage';
      else if (triageState.inspector.source === 'batch24h') targetScope = 'batch24h';
    }

    if (!targetScope) {
      triageState.sseScope = null;
      closeSse();
      return;
    }
    if (triageState.sse && triageState.sseScope === targetScope && triageState.sse.readyState !== EventSource.CLOSED) {
      return;
    }
    connectSse(targetScope);
  }

  function bindEvents() {
    $('#tab-triage')?.addEventListener('click', () => B.switchView('triage'));
    $('#tab-triage-monitor')?.addEventListener('click', () => B.switchView('triage-monitor'));
    $('#btn-monitor-refresh')?.addEventListener('click', () => {
      Promise.all([fetchTriageQueue(false), fetchTriageStats(true)]);
    });
    $('#tab-triage-24h')?.addEventListener('click', () => B.switchView('triage-24h'));
    $('#tab-live-feed')?.addEventListener('click', () => B.switchView('live-feed'));
    $('#tab-triage-history')?.addEventListener('click', () => B.switchView('triage-history'));
    $('#tab-triage-exclusions')?.addEventListener('click', () => B.switchView('triage-exclusions'));
    $('#tab-triage-prescoring')?.addEventListener('click', () => B.switchView('triage-prescoring'));
    $('#tab-triage-stats')?.addEventListener('click', () => B.switchView('triage-stats'));
    $('#btn-stats-refresh')?.addEventListener('click', () => fetchTriageStats(false));
    document.querySelectorAll('.ps-res-tab-btn[data-ps-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        triageState.preScoreTab = btn.dataset.psTab || 'dropped';
        renderPreScoringResultsPage();
      });
    });
    $('#ps-res-search')?.addEventListener('input', (e) => {
      triageState.preScoreSearch = e.target.value || '';
      renderPreScoringResultsPage();
    });
    $('#btn-ps-res-open-settings')?.addEventListener('click', () => {
      B.switchView('settings');
      const useLanes = Boolean(triageState.config?.laneRouting?.enabled) && !triageState.config?.preScoring?.enabled;
      switchSettingsSubTab(useLanes ? 'lanes' : 'prescoring');
    });
    $('#btn-ps-res-refresh')?.addEventListener('click', async () => {
      await Promise.all([fetchTriageQueue(false), fetchTriageStats(false)]);
      renderPreScoringResultsPage();
    });
    $('#btn-ps-export-diva')?.addEventListener('click', () => {
      downloadDivertedExport('diverted_a', 'providence-vulnerability-report.json');
    });
    $('#btn-ps-export-divb')?.addEventListener('click', () => {
      downloadDivertedExport('diverted_b', 'providence-agent-health-notifications.json');
    });
    $('#tab-triage-evaluations')?.addEventListener('click', () => B.switchView('triage-evaluations'));
    $('#btn-eval-refresh')?.addEventListener('click', () => fetchEvaluations(false));
    $('#eval-filter-model')?.addEventListener('change', () => fetchEvaluations(false));
    $('#eval-filter-tenant')?.addEventListener('change', () => fetchEvaluations(false));
    $('#eval-filter-status')?.addEventListener('change', () => fetchEvaluations(false));
    let evalSearchTimer = null;
    $('#eval-search')?.addEventListener('input', () => {
      clearTimeout(evalSearchTimer);
      evalSearchTimer = setTimeout(() => fetchEvaluations(true), 200);
    });
    $('#btn-close-eval-modal')?.addEventListener('click', closeEvalModal);
    $('#btn-eval-modal-cancel')?.addEventListener('click', closeEvalModal);
    $('#eval-modal')?.addEventListener('click', (e) => {
      if (e.target === $('#eval-modal')) closeEvalModal();
    });
    $('#eval-modal-verdict')?.addEventListener('change', (e) => {
      const ctx = triageState.evalModalCtx;
      if (!ctx || !$('#eval-modal-score')) return;
      $('#eval-modal-score').value = e.target.value === ctx.aiVerdict ? '5' : '2';
    });
    $('#btn-eval-modal-save')?.addEventListener('click', async () => {
      const ctx = triageState.evalModalCtx;
      if (!ctx) return;
      const btn = $('#btn-eval-modal-save');
      if (btn) btn.disabled = true;
      try {
        await submitEvaluation({
          groupId: ctx.groupId,
          source: ctx.source,
          analystVerdict: $('#eval-modal-verdict')?.value || ctx.aiVerdict,
          score: Number($('#eval-modal-score')?.value || 5),
          note: ($('#eval-modal-note')?.value || '').trim(),
          applyVerdict: Boolean($('#eval-modal-apply')?.checked),
        });
        closeEvalModal();
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menyimpan penilaian', body: err.message });
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // Progressive Disclosure Queue Dropdowns (⋮ Opsi Antrean & ⋮ Opsi 24 Jam)
    const wireQueueMenu = (btnSel, menuSel, wrapSel) => {
      const btn = $(btnSel);
      const menu = $(menuSel);
      const wrap = $(wrapSel);
      if (!btn || !menu || !wrap) return;
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const willOpen = menu.hidden;
        menu.hidden = !willOpen;
        btn.setAttribute('aria-expanded', String(willOpen));
      });
      document.addEventListener('click', (e) => {
        if (!menu.hidden && !wrap.contains(e.target)) {
          menu.hidden = true;
          btn.setAttribute('aria-expanded', 'false');
        }
      });
    };
    wireQueueMenu('#btn-triage-queue-menu', '#triage-queue-menu', '#trg-queue-menu-wrap');
    wireQueueMenu('#btn-b24-queue-menu', '#b24-queue-menu', '#b24-queue-menu-wrap');
    $('#triage-queue-menu')?.addEventListener('click', (e) => {
      if (e.target.closest('.queue-menu-field')) e.stopPropagation();
    });
    $('#btn-trg-open-setup')?.addEventListener('click', () => B.switchView('settings'));
    $('#btn-trg-goto-direct')?.addEventListener('click', () => {
      triageState.preScoreTab = 'direct';
      B.switchView('triage-prescoring');
    });
    $('#btn-trg-goto-dropped')?.addEventListener('click', () => {
      triageState.preScoreTab = 'dropped';
      B.switchView('triage-prescoring');
    });
    $('#btn-trg-goto-dedup')?.addEventListener('click', () => {
      triageState.preScoreTab = 'dedup';
      B.switchView('triage-prescoring');
    });
    $('#btn-empty-open-settings')?.addEventListener('click', () => B.switchView('settings'));
    $('#btn-empty-pull-now')?.addEventListener('click', () => {
      if ($('#trg-poll-range')) $('#trg-poll-range').value = '1h';
      $('#btn-triage-poll-now')?.click();
    });
    $('#btn-empty-reset-filter')?.addEventListener('click', () => {
      triageState.verdictFilter = 'ALL';
      triageState.tenantFilter = '';
      triageState.laneFilter = '';
      triageState.search = '';
      triageState.page = 1;
      if ($('#trg-lane-filter')) $('#trg-lane-filter').value = '';
      if ($('#trg-search')) $('#trg-search').value = '';
      if ($('#global-search')) $('#global-search').value = '';
      if ($('#sidebar-tenant-select')) $('#sidebar-tenant-select').value = '';
      renderTriageView();
    });
    $('#btn-b24-empty-run')?.addEventListener('click', () => $('#btn-b24-run')?.click());
    $('#btn-b24-empty-reset-filter')?.addEventListener('click', () => {
      triageState.batch24h.verdictFilter = 'ALL';
      triageState.batch24h.tenantFilter = '';
      triageState.tenantFilter = '';
      triageState.batch24h.laneFilter = '';
      triageState.batch24h.search = '';
      triageState.batch24h.page = 1;
      if ($('#b24-lane-filter')) $('#b24-lane-filter').value = '';
      if ($('#b24-search')) $('#b24-search').value = '';
      if ($('#global-search')) $('#global-search').value = '';
      if ($('#sidebar-tenant-select')) $('#sidebar-tenant-select').value = '';
      renderBatch24hView();
    });
    document.querySelectorAll('#trg-kpi-strip [data-kpi-verdict]').forEach((btn) => {
      btn.addEventListener('click', () => {
        triageState.verdictFilter = btn.dataset.kpiVerdict || 'TRUE_POSITIVE';
        renderTriageView();
      });
    });
    $('#btn-kpi-excluded')?.addEventListener('click', () => B.switchView('triage-exclusions'));

    // Exclusion View Toggle (Node Canvas vs Table)
    $('#btn-ex-view-canvas')?.addEventListener('click', () => {
      triageState.exViewMode = 'canvas';
      triageState.exEditingId = null;
      renderExclusionsPage();
    });
    $('#btn-ex-view-table')?.addEventListener('click', () => {
      triageState.exViewMode = 'table';
      renderExclusionsPage();
    });

    // Slide-Over Log Drawer Controls
    $('#btn-close-drawer')?.addEventListener('click', closeTriageDrawer);
    $('#triage-drawer-backdrop')?.addEventListener('click', closeTriageDrawer);
    $('#btn-drawer-promote')?.addEventListener('click', () => {
      if (!triageState.drawerGroupId) return;
      promoteFromTriage({
        groupId: triageState.drawerGroupId,
        workspace: B.getActiveWorkspace(),
        resetWatermark: false,
        isBatch24h: triageState.drawerIsBatch24h,
      });
    });
    $('#btn-drawer-eval')?.addEventListener('click', () => {
      const gid = triageState.drawerGroupId;
      if (!gid) return;
      const isB24 = triageState.drawerIsBatch24h;
      const groups = isB24
        ? (triageState.batch24h.snapshot?.groups || [])
        : (triageState.snapshot?.groups || []);
      const grp = groups.find((g) => g.group_id === gid);
      if (!grp) return;
      const existingEval = (triageState.evaluationsData?.items || []).find((e) => e.groupId === grp.group_id);
      openEvalModal({
        groupId: grp.group_id,
        source: isB24 ? 'batch24h' : 'queue',
        tenant: grp.tenant_mapped || '',
        incidentTitle: grp.incident_title || 'Security Incident',
        aiVerdict: existingEval?.aiVerdict || grp.verdict,
        aiModel: grp.ai_model || triageState.config?.ollama?.model || '',
        aiReasoning: grp.ai_reasoning || '',
        existingVerdict: existingEval?.analystVerdict || grp.verdict,
        existingScore: existingEval?.score,
        existingNote: existingEval?.note || '',
      });
    });
    $('#btn-drawer-exclude')?.addEventListener('click', () => {
      const gid = triageState.drawerGroupId;
      if (!gid) return;
      const groups = triageState.drawerIsBatch24h
        ? (triageState.batch24h.snapshot?.groups || [])
        : (triageState.snapshot?.groups || []);
      const grp = groups.find((g) => g.group_id === gid);
      if (!grp) return;
      openExcludePreviewModal({
        source: triageState.drawerIsBatch24h ? 'batch24h' : 'queue',
        isBatch24h: triageState.drawerIsBatch24h,
        tenant: grp.tenant_mapped || '',
        groupIds: [grp.group_id],
        title: grp.incident_title || 'Security Incident',
        subtitle: `Pratinjau rule exclude untuk grup "${grp.incident_title || grp.group_id}" (${grp.alert_count || grp.alerts?.length || 0} alert).`,
        toastTitle: 'Grup diabaikan',
      });
    });
    $('#btn-drawer-inspect')?.addEventListener('click', () => {
      if (!triageState.drawerGroupId) return;
      const gid = triageState.drawerGroupId;
      const isB24 = triageState.drawerIsBatch24h;
      closeTriageDrawer();
      openAlertInspector({
        source: isB24 ? 'batch24h' : 'queue',
        returnView: isB24 ? 'triage-24h' : 'triage',
        groupId: gid,
      });
    });
    wireDoubleConfirm($('#btn-drawer-dismiss'), 'Konfirmasi Hapus', async () => {
      const gid = triageState.drawerGroupId;
      if (!gid) return;
      const isB24 = triageState.drawerIsBatch24h;
      const apiPrefix = isB24 ? '/api/triage/batch24h' : '/api/triage';
      try {
        const res = await B.apiFetch(`${apiPrefix}/dismiss`, {
          method: 'POST',
          body: JSON.stringify({ groupIds: [gid] }),
        });
        if (isB24) {
          setQueueSnapshot(res.snapshot, true);
          renderBatch24hView();
        } else {
          setQueueSnapshot(res.snapshot, false);
          renderTriageView();
        }
        closeTriageDrawer();
        B.toast({ type: 'info', title: 'Grup dihapus dari antrean' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menghapus grup', body: err.message });
      }
    });

    $('#btn-save-all-settings')?.addEventListener('click', saveAllSettings);
    $('#view-settings')?.addEventListener('input', (e) => {
      if (e.target && e.target.closest('input, textarea, select')) setSettingsDirty(true);
    });
    $('#view-settings')?.addEventListener('change', (e) => {
      if (e.target && e.target.closest('input, textarea, select')) setSettingsDirty(true);
    });
    $('#set-mode-wazuh')?.addEventListener('click', () => switchSettingsSubTab('wazuh'));
    $('#set-mode-ollama')?.addEventListener('click', () => switchSettingsSubTab('ollama'));
    $('#set-mode-diptera')?.addEventListener('click', () => switchSettingsSubTab('diptera'));
    $('#set-mode-ipintel')?.addEventListener('click', () => switchSettingsSubTab('ipintel'));
    $('#set-mode-prescoring')?.addEventListener('click', () => switchSettingsSubTab('prescoring'));
    $('#set-mode-lanes')?.addEventListener('click', () => switchSettingsSubTab('lanes'));
    $('#set-mode-misp')?.addEventListener('click', () => switchSettingsSubTab('misp'));
    $('#set-mode-dedup')?.addEventListener('click', () => switchSettingsSubTab('dedup'));
    $('#btn-test-misp')?.addEventListener('click', testMisp);
    $('#btn-save-ps-cfg')?.addEventListener('click', (e) => savePreScoringConfig(e.currentTarget));
    $('#btn-reset-lanes-defaults')?.addEventListener('click', () => {
      const def = triageState.config?.laneRoutingDefaults;
      if (!def) {
        B.toast({ type: 'error', title: 'Default routing belum tersedia', body: 'Muat ulang konfigurasi terlebih dahulu.' });
        return;
      }
      const joinList = (arr) => Array.isArray(arr) ? arr.join(', ') : '';
      if ($('#trg-lr-divert-a')) $('#trg-lr-divert-a').value = joinList(def.divertVulnRuleIds);
      if ($('#trg-lr-divert-b')) $('#trg-lr-divert-b').value = joinList(def.divertAgentHealthRuleIds);
      if ($('#trg-lr-lane2')) $('#trg-lr-lane2').value = joinList(def.lane2WebVolumeRuleIds);
      if ($('#trg-lr-lane3')) $('#trg-lr-lane3').value = joinList(def.lane3HostContextRuleIds);
      if ($('#trg-lr-dpkg')) $('#trg-lr-dpkg').value = joinList(def.dpkgRuleIds);
      if ($('#trg-lr-lane4')) $('#trg-lr-lane4').value = joinList(def.lane4AttackRuleIds);
      if ($('#trg-lr-official-noise')) $('#trg-lr-official-noise').value = joinList(def.officialNoiseRuleIds);
      if ($('#trg-lr-always-report')) $('#trg-lr-always-report').value = joinList(def.alwaysReportRuleIds);
      setSettingsDirty(true);
      B.toast({
        type: 'info',
        title: 'Default rekomendasi dimuat ke form',
        body: 'Anda masih bisa mengedit ID secara bebas, lalu klik Simpan Routing Jalur untuk menerapkan.',
      });
    });
    $('#btn-save-lanes-cfg')?.addEventListener('click', (e) => savePreScoringConfig(e.currentTarget));
    $('#btn-save-misp-cfg')?.addEventListener('click', (e) => savePreScoringConfig(e.currentTarget));
    $('#btn-save-dedup-cfg')?.addEventListener('click', (e) => savePreScoringConfig(e.currentTarget));
    $('#btn-save-diptera-cfg')?.addEventListener('click', saveDipteraConfig);
    $('#trg-ipintel-mode')?.addEventListener('change', (e) => syncIpIntelModeUi(e.target.value));
    $('#btn-test-ipintel')?.addEventListener('click', testIpIntel);
    $('#btn-enrich-ipintel')?.addEventListener('click', (e) => enrichIpIntelQueue(e.currentTarget));
    $('#btn-save-ipintel-cfg')?.addEventListener('click', saveIpIntelConfig);
    $('#trg-sev-preset')?.addEventListener('change', (e) => {
      const val = e.target.value;
      if (val === 'medium_critical') {
        if ($('#trg-min-level')) $('#trg-min-level').value = '7';
        if ($('#trg-max-level')) $('#trg-max-level').value = '15';
      } else if (val === 'high_critical') {
        if ($('#trg-min-level')) $('#trg-min-level').value = '12';
        if ($('#trg-max-level')) $('#trg-max-level').value = '15';
      }
    });
    $('#btn-test-wazuh')?.addEventListener('click', testWazuh);
    $('#btn-resolve-tenants-wazuh')?.addEventListener('click', (e) => {
      handleResolveTenants(e.currentTarget, $('#trg-wazuh-test-msg'));
    });
    $('#btn-resolve-tenants')?.addEventListener('click', (e) => {
      handleResolveTenants(e.currentTarget, $('#trg-resolve-tenants-msg'));
    });
    $('#btn-save-wazuh-cfg')?.addEventListener('click', saveWazuhConfig);
    $('#btn-test-ollama')?.addEventListener('click', testOllama);
    $('#btn-save-ollama-cfg')?.addEventListener('click', saveOllamaConfig);
    $('#btn-reset-ollama-params')?.addEventListener('click', () => {
      if ($('#trg-ollama-num-ctx')) $('#trg-ollama-num-ctx').value = String(DEFAULT_OLLAMA_PARAMS.numCtx);
      if ($('#trg-ollama-num-predict')) $('#trg-ollama-num-predict').value = String(DEFAULT_OLLAMA_PARAMS.numPredict);
      if ($('#trg-ollama-temp')) $('#trg-ollama-temp').value = String(DEFAULT_OLLAMA_PARAMS.temperature);
      if ($('#trg-ollama-top-p')) $('#trg-ollama-top-p').value = String(DEFAULT_OLLAMA_PARAMS.topP);
      if ($('#trg-ollama-top-k')) $('#trg-ollama-top-k').value = String(DEFAULT_OLLAMA_PARAMS.topK);
      if ($('#trg-ollama-repeat-penalty')) $('#trg-ollama-repeat-penalty').value = String(DEFAULT_OLLAMA_PARAMS.repeatPenalty);
      if ($('#trg-ollama-batch-size')) $('#trg-ollama-batch-size').value = String(DEFAULT_OLLAMA_PARAMS.microBatchSize);
      if ($('#trg-ollama-timeout')) $('#trg-ollama-timeout').value = String(DEFAULT_OLLAMA_PARAMS.timeoutSec);
      if ($('#trg-ollama-keep-alive')) $('#trg-ollama-keep-alive').value = DEFAULT_OLLAMA_PARAMS.keepAlive;
      if ($('#trg-ollama-think')) $('#trg-ollama-think').checked = DEFAULT_OLLAMA_PARAMS.think;
      if ($('#trg-ollama-json-schema')) $('#trg-ollama-json-schema').checked = DEFAULT_OLLAMA_PARAMS.useJsonSchema;
      B.toast({ type: 'info', title: 'Parameter Ollama dikembalikan ke default (klik Simpan untuk menerapkan)' });
    });
    $('#btn-reset-prompt')?.addEventListener('click', () => {
      if ($('#trg-system-prompt')) {
        $('#trg-system-prompt').value = 'Anda adalah Analis SOC L1 Senior yang melakukan pre-triage dan korelasi insiden alert Wazuh (level >= 7) secara micro-batch untuk SATU tenant.\nAnalisis bukti nyata pada log (URI/path, payload, HTTP status, ukuran respons/bytes, User-Agent, source IP, target host, rule.groups, decoder, location, dan full_log). DILARANG hanya menyalin atau percaya mentah-mentah pada rule.id atau rule.description.\n\n=== SKALA SEVERITY WAZUH RESMI (WAJIB DIPATUHI) ===\n- Level 0–6  : Low\n- Level 7–11 : Medium (contoh: Level 10 adalah Medium, BUKAN High/Critical)\n- Level 12–14: High\n- Level 15+  : Critical\n\n=== MATRIKS KLASIFIKASI (INTENT × OUTCOME) ===\n1. TRUE_POSITIVE:\n   - Serangan/eksploitasi aktif atau berhasil: SQLi, XSS, RCE, LFI/RFI, webshell upload, brute-force berhasil, akses sukses (HTTP 200/302) ke file sensitif (/.env, /.git, /heapdump, /.aws/credentials), atau IP sumber berstatus Malicious / `critical_outcome: true` pada IP Intel lokal.\n   - Serangan otomatis yang jelas berniat jahat meskipun gagal (HTTP 400/403/404): probing celah CVE spesifik (misal: /xmlrpc.php dengan Python-xmlrpc, /admin/tool/installaddon, /spaces/viewdefaultdecorator.action, action=wdpsso_step1, path judol/backdoor).\n   *Catatan dampak:* Jika semua respons 404/403, tetap klasifikasikan TRUE_POSITIVE namun jelaskan di reasoning bahwa serangan GAGAL / Low Impact (Reconnaissance).\n\n2. NEEDS_REVIEW:\n   - Anomali yang ambigu atau berpotensi mengganggu operasional: lonjakan HTTP 500/503 saat pemindaian (perlu verifikasi apakah blokir WAF, PHP-FPM overload, atau unhandled exception yang membocorkan stack trace).\n   - Perubahan file/konfigurasi sistem (FIM/syscheck), anomali kesehatan/flooding agent seperti `agent_flooding` / agent buffer 90%–100% / event queue overflow, atau aktivitas login/SSH tidak biasa dari IP internal/tidak dikenal yang butuh konfirmasi tim sysadmin.\n   - Pemindaian umum tanpa payload eksploitasi yang jelas dan tidak dapat dipastikan apakah scanner internal atau eksternal.\n\n3. FALSE_POSITIVE:\n   - Trafik web legit yang memicu rule sensitif: error 400/404/422 pada endpoint aplikasi valid (misal: /login, /api/*, /mhs/*, /krs/*), kesalahan input user, atau crawler sah (Googlebot terverifikasi, healthcheck internal).\n   - Noise bawaan OS/Container (Host-based): Wazuh rootcheck pada mount point virtual container (seperti /dev/.lxc/proc/*, /dev/.udev/*), log AppArmor rutin (ubuntu_pro_esm_cache), atau perubahan file temporary/cache aplikasi yang normal.\n\n=== ATURAN ANALISA & PENGELOMPOKAN INSIDEN ===\n- Cek konsistensi ukuran respons (`response_bytes`): HTTP 500/503 dengan ukuran bytes yang hampir identik di banyak path acak menandakan halaman error/WAF kustom, bukan kebocoran data.\n- JANGAN sekadar mengelompokkan rule_id yang sama: korelasikan beberapa kandidat yang merupakan tahapan atau gejala dari SATU kejadian/insiden ke `group_key` yang SAMA (contoh: `agent_flooding` Rule 202 buffer 90% dan Rule 203 queue overflow pada host yang sama -> satukan menjadi 1 insiden `NEEDS_REVIEW`; atau probing -> exploit -> brute-force dari IP/kampanye yang sama atau subnet `/24`/ASN yang sama pada IP Intel lokal -> satukan ke 1 `group_key`).\n- Pisahkan `group_key` antara trafik legit dan aktivitas serangan meskipun memiliki `rule.id` yang sama.\n- Gabungkan aktivitas dari kampanye/IP penyerang yang sama ke dalam satu insiden walaupun menyasar beberapa agent berbeda di dalam tenant ini.\n- DILARANG mengatribusikan ke kelompok APT/negara tertentu tanpa bukti eksplisit di log.\n- Setiap reasoning WAJIB menyebut bukti konkret dari log (IP, path/file, HTTP status, bytes, host/agent, rule group, atau User-Agent).\n\nKeluarkan output HANYA dalam format JSON valid sesuai skema yang diminta.';
        setSettingsDirty(true);
      }
    });

    populateWibTimeSelects();

    document.querySelectorAll('[data-wib-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.dataset.wibTarget || '';
        const preset = btn.dataset.wibPreset || '';
        if (!target) return;
        if (preset === 'end') setWibNowMode(target, false);
        const dateEl = $(`#${target}-date`);
        if (dateEl && !dateEl.value) {
          const pairedFrom = target.endsWith('-to') ? $(`#${target.replace(/-to$/, '-from')}-date`)?.value : '';
          dateEl.value = pairedFrom || getWibParts(new Date()).date;
        }
        const hEl = $(`#${target}-hour`);
        const mEl = $(`#${target}-min`);
        if (preset === 'start') {
          if (hEl) hEl.value = '00';
          if (mEl) mEl.value = '00';
        } else if (preset === 'end') {
          if (hEl) hEl.value = '23';
          if (mEl) mEl.value = '59';
        }
      });
    });

    document.querySelectorAll('[data-wib-now]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.dataset.wibNow || '';
        if (!target) return;
        setWibNowMode(target, !isWibNowMode(target));
      });
    });

    // Triage Queue Toolbar
    $('#trg-poll-range')?.addEventListener('change', (e) => {
      const customBar = $('#trg-custom-range-bar');
      const isCustom = e.target.value === 'custom';
      if (customBar) customBar.hidden = !isCustom;
      if (isCustom) {
        const now = new Date();
        const oneHourAgo = new Date(now.getTime() - 3600 * 1000);
        if (!hasWibPickerValue('trg-poll-from')) setWibPickerDate('trg-poll-from', oneHourAgo);
        if (!hasWibPickerValue('trg-poll-to') && !isWibNowMode('trg-poll-to')) setWibNowMode('trg-poll-to', true);
      }
    });

    $('#trg-poll-size')?.addEventListener('input', () => {
      triageState.pollSizeTouched = true;
    });
    $('#b24-size')?.addEventListener('input', () => {
      triageState.b24SizeTouched = true;
    });

    const cancelActiveTriagePoll = async () => {
      const topBtn = $('#btn-triage-cancel');
      if (topBtn) {
        topBtn.disabled = true;
        topBtn.textContent = 'Membatalkan…';
      }
      try {
        const res = await B.apiFetch('/api/triage/worker', {
          method: 'POST',
          body: JSON.stringify({ action: 'cancel' }),
        });
        if (res.snapshot) {
          setQueueSnapshot(res.snapshot, false);
        }
        renderTriageView();
        B.toast({
          type: 'info',
          title: 'AI Triage dibatalkan',
          body: res.wasRunning
            ? 'Proses penarikan dan analisis AI yang sedang berjalan dihentikan.'
            : 'Tidak ada proses AI Triage aktif yang berjalan.',
        });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal membatalkan AI Triage', body: err.message });
      } finally {
        if (topBtn) {
          topBtn.disabled = false;
          topBtn.textContent = 'Batalkan';
        }
        updateWorkerButtonsUi();
      }
    };
    $('#btn-triage-cancel')?.addEventListener('click', cancelActiveTriagePoll);

    $('#btn-triage-poll-now')?.addEventListener('click', async () => {
      const btn = $('#btn-triage-poll-now');
      const progBox = $('#trg-poll-progress');
      const progMsg = $('#trg-poll-progress-msg');
      const range = $('#trg-poll-range')?.value || '1h';
      const pollBody = { action: 'poll_now', range };
      pollBody.size = parseNonNegInt($('#trg-poll-size')?.value, triageState.config?.wazuh?.defaultFetchSize ?? 0);

      if (range === 'custom') {
        const fromIso = readWibPickerIso('trg-poll-from', false);
        const toIso = readWibPickerIso('trg-poll-to', true);
        if (!fromIso && !toIso) {
          B.toast({ type: 'error', title: 'Rentang waktu kosong', body: 'Isi minimal waktu Dari atau Sampai untuk menarik alert.' });
          return;
        }
        if (fromIso && toIso && fromIso > toIso) {
          B.toast({ type: 'error', title: 'Rentang waktu tidak valid', body: 'Waktu Dari tidak boleh lebih besar daripada waktu Sampai.' });
          return;
        }
        if (fromIso) pollBody.from = fromIso;
        if (toIso) pollBody.to = toIso;
      }

      if (btn) btn.disabled = true;
      updateWorkerButtonsUi();
      if (progBox) progBox.hidden = false;
      if (progMsg) progMsg.textContent = `Menarik & menganalisis alert (${range})…`;
      try {
        const res = await B.apiFetch('/api/triage/worker', {
          method: 'POST',
          body: JSON.stringify(pollBody),
        });
        if (res.skipped) {
          B.toast({ type: 'info', title: 'Wazuh URL belum diatur', body: 'Isi konfigurasi Wazuh Indexer di Pengaturan → Wazuh Indexer.' });
        } else if (res.aborted || res.cancelled) {
          if (res.snapshot) {
            setQueueSnapshot(res.snapshot, false);
          }
          renderTriageView();
          B.toast({ type: 'info', title: 'AI Triage dibatalkan' });
        } else {
          if (res.snapshot) {
            setQueueSnapshot(res.snapshot, false);
          }
          renderTriageView();
          B.toast({
            type: 'success',
            title: 'Triage selesai',
            body: `Ditarik ${res.fetchedCount} alert · Excluded ${res.excludedCount} · Dianalisis ${res.analyzedCount}`,
          });
        }
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menarik dari Wazuh Indexer', body: err.message });
      } finally {
        if (btn) btn.disabled = false;
        updateWorkerButtonsUi();
      }
    });

    $('#btn-triage-worker-toggle')?.addEventListener('click', async () => {
      const btn = $('#btn-triage-worker-toggle');
      const enabled = Boolean(triageState.snapshot?.workerEnabled ?? triageState.config?.workerEnabled);
      if (btn) btn.disabled = true;
      try {
        const res = await B.apiFetch('/api/triage/worker', {
          method: 'POST',
          body: JSON.stringify({ action: enabled ? 'pause' : 'start' }),
        });
        if (res.config) triageState.config = res.config;
        if (res.snapshot) setQueueSnapshot(res.snapshot, false);
        renderTriageView();
        B.toast({
          type: 'info',
          title: enabled ? 'Polling Wazuh: OFF' : 'Polling Wazuh: ON',
          body: enabled ? 'Penarikan alert otomatis dijeda.' : 'Penarikan alert otomatis aktif sesuai jadwal.',
        });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal mengubah status Polling Wazuh', body: err.message });
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    const handleToggleAi = async (clickedBtn) => {
      const aiEnabled = (triageState.snapshot?.aiEnabled ?? triageState.config?.aiEnabled) !== false;
      if (clickedBtn) clickedBtn.disabled = true;
      try {
        const res = await B.apiFetch('/api/triage/worker', {
          method: 'POST',
          body: JSON.stringify({ action: aiEnabled ? 'ai_off' : 'ai_on' }),
        });
        if (res.config) triageState.config = res.config;
        if (res.snapshot) setQueueSnapshot(res.snapshot, false);
        updateWorkerButtonsUi();
        B.toast({
          type: 'info',
          title: aiEnabled ? 'AI Ollama: OFF' : 'AI Ollama: ON',
          body: aiEnabled
            ? 'Alert ditarik dan dikelompokkan otomatis ke Perlu Ditinjau tanpa memanggil Ollama.'
            : 'Analisis AI Ollama diaktifkan untuk klasifikasi alert berikutnya.',
        });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal mengubah status AI Ollama', body: err.message });
      } finally {
        if (clickedBtn) clickedBtn.disabled = false;
      }
    };
    $('#btn-triage-ai-toggle')?.addEventListener('click', (e) => handleToggleAi(e.currentTarget));
    $('#btn-b24-ai-toggle')?.addEventListener('click', (e) => handleToggleAi(e.currentTarget));

    const handleResumeCatchUp = async (clickedBtn) => {
      if (clickedBtn) clickedBtn.disabled = true;
      updateWorkerButtonsUi();
      try {
        const res = await B.apiFetch('/api/triage/worker', {
          method: 'POST',
          body: JSON.stringify({ action: 'resume_catch_up' }),
        });
        if (res.config) triageState.config = res.config;
        if (res.snapshot) {
          setQueueSnapshot(res.snapshot, false);
        }
        renderTriageView();
        if (res.aborted || res.cancelled) {
          B.toast({ type: 'info', title: 'Catch-up AI Triage dibatalkan' });
        } else {
          B.toast({
            type: 'success',
            title: 'Polling Wazuh aktif & catch-up selesai',
            body: res.skipped
              ? res.reason
              : `Ditarik ${res.fetchedCount || 0} alert (${res.pages || 0} halaman) · Excluded ${res.excludedCount || 0} · Diproses ${res.analyzedCount || 0}`,
          });
        }
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal melakukan catch-up gap', body: err.message });
      } finally {
        if (clickedBtn) clickedBtn.disabled = false;
        updateWorkerButtonsUi();
      }
    };
    $('#btn-trg-resume-catchup')?.addEventListener('click', (e) => handleResumeCatchUp(e.currentTarget));
    $('#btn-live-resume-catchup')?.addEventListener('click', (e) => handleResumeCatchUp(e.currentTarget));

    $('#btn-trg-goto-review')?.addEventListener('click', () => {
      triageState.verdictFilter = 'NEEDS_REVIEW';
      renderTriageView();
    });
    $('#btn-b24-goto-review')?.addEventListener('click', () => {
      triageState.batch24h.verdictFilter = 'NEEDS_REVIEW';
      renderBatch24hView();
    });

    const handleReanalyzeAi = async (source, clickedBtn) => {
      if (clickedBtn) clickedBtn.disabled = true;
      updateWorkerButtonsUi();
      try {
        const res = await B.apiFetch('/api/triage/worker', {
          method: 'POST',
          body: JSON.stringify({ action: 'reanalyze_ai', source, enableAi: true }),
        });
        if (res.config) triageState.config = res.config;
        if (source === 'batch24h') {
          if (res.snapshot) {
            setQueueSnapshot(res.snapshot, true);
          }
          renderBatch24hView();
        } else {
          if (res.snapshot) {
            setQueueSnapshot(res.snapshot, false);
          }
          renderTriageView();
        }
        if (res.aborted || res.cancelled) {
          B.toast({ type: 'info', title: 'Analisis ulang AI dibatalkan' });
        } else {
          B.toast({
            type: 'success',
            title: 'Analisis ulang AI selesai',
            body: `${res.reanalyzedGroups || 0} grup (${res.analyzedAlerts || 0} alert) dianalisis ulang dengan Ollama.`,
          });
        }
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal analisis ulang AI', body: err.message });
      } finally {
        if (clickedBtn) clickedBtn.disabled = false;
        updateWorkerButtonsUi();
      }
    };
    $('#btn-trg-reanalyze-ai')?.addEventListener('click', (e) => handleReanalyzeAi('queue', e.currentTarget));
    $('#btn-b24-reanalyze-ai')?.addEventListener('click', (e) => handleReanalyzeAi('batch24h', e.currentTarget));

    wireDoubleConfirm($('#btn-triage-dismiss-fp'), 'Klik lagi untuk Hapus FP', async () => {
      try {
        const res = await B.apiFetch('/api/triage/dismiss', {
          method: 'POST',
          body: JSON.stringify({ verdict: 'FALSE_POSITIVE' }),
        });
        setQueueSnapshot(res.snapshot, false);
        renderTriageView();
        B.toast({ type: 'info', title: `${res.dismissedGroups} grup False Positive dihapus` });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menghapus False Positive', body: err.message });
      }
    });

    wireDoubleConfirm($('#btn-triage-reset'), 'Konfirmasi Reset Watermark', async () => {
      try {
        const res = await B.apiFetch('/api/triage/reset', {
          method: 'POST',
          body: JSON.stringify({}),
        });
        setQueueSnapshot(res.snapshot, false);
        triageState.selectedGroupIds.clear();
        triageState.selectedSubAlertsByGroup.clear();
        renderTriageView();
        B.toast({ type: 'info', title: 'Antrean dibersihkan & watermark direset' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal mereset antrean', body: err.message });
      }
    });

    const purgeTriageStateUi = async () => {
      try {
        const res = await B.apiFetch('/api/triage/purge', {
          method: 'POST',
          body: JSON.stringify({ clearState: true, includeHistory: false }),
        });
        setQueueSnapshot(res.snapshot, false);
        triageState.selectedGroupIds.clear();
        triageState.expandedGroupIds.clear();
        triageState.selectedSubAlertsByGroup.clear();
        renderTriageView();
        B.toast({
          type: 'success',
          title: 'Database Triage dikosongkan',
          body: `${res.clearedGroups || 0} grup & ${res.clearedProcessed || 0} riwayat dedup alert dihapus. Konfigurasi Wazuh/Ollama tetap aman.`,
        });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menghapus database triage', body: err.message });
      }
    };

    const purgeTriageAuditUi = async () => {
      try {
        const res = await B.apiFetch('/api/triage/purge', {
          method: 'POST',
          body: JSON.stringify({ clearState: false, includeHistory: true }),
        });
        if (res.snapshot) {
          setQueueSnapshot(res.snapshot, false);
          updateSidebarBadges(res.snapshot);
        }
        await fetchTriageHistory(true);
        B.toast({
          type: 'info',
          title: 'Audit Triage dikosongkan',
          body: `${res.clearedHistory || 0} entri audit dihapus.`,
        });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menghapus Audit Triage', body: err.message });
      }
    };

    wireDoubleConfirm($('#btn-triage-purge'), 'Klik lagi untuk Hapus DB Triage', purgeTriageStateUi);
    wireDoubleConfirm($('#btn-set-purge-triage'), 'Klik lagi untuk Kosongkan DB Triage', purgeTriageStateUi);
    wireDoubleConfirm($('#btn-triage-purge-history'), 'Klik lagi untuk Hapus Audit', purgeTriageAuditUi);
    wireDoubleConfirm($('#btn-set-purge-audit'), 'Klik lagi untuk Kosongkan Audit', purgeTriageAuditUi);

    document.querySelectorAll('.trg-verdict-btn[data-verdict]').forEach((btn) => {
      btn.addEventListener('click', () => {
        triageState.verdictFilter = btn.dataset.verdict || 'TRUE_POSITIVE';
        triageState.page = 1;
        renderTriageView();
      });
    });

    $('#sidebar-tenant-select')?.addEventListener('change', (e) => {
      const slug = e.target.value || '';
      triageState.tenantFilter = slug;
      triageState.page = 1;
      triageState.batch24h.tenantFilter = slug;
      triageState.batch24h.page = 1;
      if (!$('#view-triage-24h')?.hidden) {
        renderBatch24hView();
      } else if (!$('#view-live-feed')?.hidden) {
        if ($('#live-filter-tenant')) $('#live-filter-tenant').value = slug;
        renderLiveFeed();
      } else if (!$('#view-triage-history')?.hidden) {
        if ($('#trghist-filter-tenant')) $('#trghist-filter-tenant').value = slug;
        fetchTriageHistory(true);
      } else if (!$('#view-triage-exclusions')?.hidden) {
        triageState.exFilterTenant = slug || 'all';
        if ($('#ex-filter-tenant')) $('#ex-filter-tenant').value = slug || 'all';
        renderExclusionsPage();
      } else if (!$('#view-triage-prescoring')?.hidden) {
        renderPreScoringResultsPage();
      } else if (!$('#view-triage-monitor')?.hidden) {
        renderDashboardTelemetry();
      } else if ($('#view-triage')?.hidden) {
        B.switchView('triage');
      } else {
        renderTriageView();
      }
    });

    function wireSelectionAndBulkControls({
      isBatch24h,
      selectAllSel,
      selectLaneSel,
      bulkVerdictSel,
      bulkVerdictBtnSel,
      clearSelectBtnSel,
      onRerender,
    }) {
      const bucket = isBatch24h ? triageState.batch24h : triageState;
      $(selectAllSel)?.addEventListener('change', (e) => {
        const allGroups = bucket.snapshot?.groups || [];
        const visible = filterVisibleGroupsFor(allGroups, bucket);
        if (e.target.checked) {
          for (const g of visible) bucket.selectedGroupIds.add(g.group_id);
        } else {
          for (const g of visible) bucket.selectedGroupIds.delete(g.group_id);
        }
        onRerender();
      });

      $(selectLaneSel)?.addEventListener('change', (e) => {
        const val = e.target.value;
        e.target.value = '';
        if (!val) return;
        const allGroups = bucket.snapshot?.groups || [];
        if (val === 'CLEAR') {
          bucket.selectedGroupIds.clear();
          onRerender();
          return;
        }
        if (val === 'ALL_VISIBLE') {
          const visible = filterVisibleGroupsFor(allGroups, bucket);
          for (const g of visible) bucket.selectedGroupIds.add(g.group_id);
          B.toast({ type: 'info', title: `${visible.length} grup dicentang` });
          onRerender();
          return;
        }
        const laneScope = groupsMatchingActiveFiltersIgnoringLane(allGroups, bucket);
        const matching = val === '__none__'
          ? laneScope.filter((g) => !g.lane)
          : laneScope.filter((g) => String(g.lane || '').toLowerCase() === val);
        bucket.selectedGroupIds.clear();
        for (const g of matching) bucket.selectedGroupIds.add(g.group_id);
        if (bucket.laneFilter && bucket.laneFilter !== val) {
          bucket.laneFilter = val;
          bucket.page = 1;
        }
        B.toast({ type: 'info', title: `${matching.length} grup pada jalur terpilih dicentang` });
        onRerender();
      });

      $(bulkVerdictBtnSel)?.addEventListener('click', async () => {
        const nextVerdict = $(bulkVerdictSel)?.value || '';
        const ids = [...bucket.selectedGroupIds];
        if (!ids.length || !nextVerdict) return;
        const btn = $(bulkVerdictBtnSel);
        if (btn) btn.disabled = true;
        await changeGroupsVerdict({
          groupIds: ids,
          verdict: nextVerdict,
          isBatch24h,
          clearSelection: true,
        });
        if (btn) btn.disabled = false;
      });

      $(clearSelectBtnSel)?.addEventListener('click', () => {
        bucket.selectedGroupIds.clear();
        onRerender();
      });
    }

    wireSelectionAndBulkControls({
      isBatch24h: false,
      selectAllSel: '#trg-select-all',
      selectLaneSel: '#trg-select-lane',
      bulkVerdictSel: '#trg-bulk-verdict-select',
      bulkVerdictBtnSel: '#btn-triage-bulk-verdict',
      clearSelectBtnSel: '#btn-triage-clear-select',
      onRerender: renderTriageView,
    });

    wireSelectionAndBulkControls({
      isBatch24h: true,
      selectAllSel: '#b24-select-all',
      selectLaneSel: '#b24-select-lane',
      bulkVerdictSel: '#b24-bulk-verdict-select',
      bulkVerdictBtnSel: '#btn-b24-bulk-verdict',
      clearSelectBtnSel: '#btn-b24-clear-select',
      onRerender: renderBatch24hView,
    });

    $('#trg-lane-filter')?.addEventListener('change', (e) => {
      triageState.laneFilter = e.target.value || '';
      triageState.page = 1;
      renderTriageView();
    });

    $('#trg-search')?.addEventListener('input', (e) => {
      triageState.search = e.target.value;
      triageState.page = 1;
      renderTriageView();
    });

    $('#btn-triage-merge')?.addEventListener('click', async () => {
      try {
        const res = await B.apiFetch('/api/triage/merge', {
          method: 'POST',
          body: JSON.stringify({ groupIds: [...triageState.selectedGroupIds] }),
        });
        triageState.selectedGroupIds.clear();
        setQueueSnapshot(res.snapshot, false);
        renderTriageView();
        B.toast({ type: 'success', title: 'Grup berhasil digabungkan dalam 1 tenant' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menggabungkan grup', body: err.message });
      }
    });

    // Tarik 24 Jam Terakhir Controls
    $('#b24-range')?.addEventListener('change', (e) => {
      const customBar = $('#b24-custom-range-bar');
      const isCustom = e.target.value === 'custom';
      if (customBar) customBar.hidden = !isCustom;
      if (isCustom) {
        const now = new Date();
        const dayAgo = new Date(now.getTime() - 24 * 3600 * 1000);
        if (!hasWibPickerValue('b24-from')) setWibPickerDate('b24-from', dayAgo);
        if (!hasWibPickerValue('b24-to') && !isWibNowMode('b24-to')) setWibNowMode('b24-to', true);
      }
    });

    $('#btn-b24-run')?.addEventListener('click', async () => {
      const range = $('#b24-range')?.value || '24h';
      const tenantFilter = ($('#b24-target-tenant')?.value || '').trim();
      const body = {
        range,
        size: parseNonNegInt($('#b24-size')?.value, triageState.config?.wazuh?.defaultFetchSize ?? 0),
        tenantFilter,
      };

      if (range === 'custom') {
        const fromIso = readWibPickerIso('b24-from', false);
        const toIso = readWibPickerIso('b24-to', true);
        if (!fromIso && !toIso) {
          B.toast({ type: 'error', title: 'Rentang waktu kosong', body: 'Isi minimal waktu Dari atau Sampai.' });
          return;
        }
        if (fromIso && toIso && fromIso > toIso) {
          B.toast({ type: 'error', title: 'Rentang waktu tidak valid', body: 'Waktu Dari tidak boleh lebih besar daripada waktu Sampai.' });
          return;
        }
        if (fromIso) body.from = fromIso;
        if (toIso) body.to = toIso;
      }

      try {
        const res = await B.apiFetch('/api/triage/batch24h/run', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        if (res.snapshot) {
          setQueueSnapshot(res.snapshot, true);
          renderBatch24hView();
        }
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal memulai penarikan 24 jam', body: err.message });
      }
    });

    $('#btn-b24-cancel')?.addEventListener('click', async () => {
      try {
        const res = await B.apiFetch('/api/triage/batch24h/cancel', { method: 'POST', body: '{}' });
        if (res.snapshot) setQueueSnapshot(res.snapshot, true);
        renderBatch24hView();
        B.toast({ type: 'info', title: 'Penarikan 24 jam dibatalkan' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal membatalkan', body: err.message });
      }
    });

    wireDoubleConfirm($('#btn-b24-dismiss-fp'), 'Klik lagi untuk Hapus FP', async () => {
      try {
        const res = await B.apiFetch('/api/triage/batch24h/dismiss', {
          method: 'POST',
          body: JSON.stringify({ verdict: 'FALSE_POSITIVE' }),
        });
        setQueueSnapshot(res.snapshot, true);
        renderBatch24hView();
        B.toast({ type: 'info', title: `${res.dismissedGroups} grup False Positive dihapus` });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menghapus False Positive', body: err.message });
      }
    });

    wireDoubleConfirm($('#btn-b24-clear'), 'Klik lagi untuk Kosongkan 24 Jam', async () => {
      try {
        const res = await B.apiFetch('/api/triage/batch24h/clear', { method: 'POST', body: '{}' });
        setQueueSnapshot(res.snapshot, true);
        triageState.batch24h.selectedGroupIds.clear();
        triageState.batch24h.expandedGroupIds.clear();
        triageState.batch24h.selectedSubAlertsByGroup.clear();
        renderBatch24hView();
        B.toast({ type: 'info', title: 'Hasil Tarik 24 Jam dikosongkan' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal mengosongkan Tarik 24 Jam', body: err.message });
      }
    });

    document.querySelectorAll('.b24-verdict-btn[data-verdict]').forEach((btn) => {
      btn.addEventListener('click', () => {
        triageState.batch24h.verdictFilter = btn.dataset.verdict || 'TRUE_POSITIVE';
        triageState.batch24h.page = 1;
        renderBatch24hView();
      });
    });
    $('#b24-lane-filter')?.addEventListener('change', (e) => {
      triageState.batch24h.laneFilter = e.target.value || '';
      triageState.batch24h.page = 1;
      renderBatch24hView();
    });
    $('#b24-search')?.addEventListener('input', (e) => {
      triageState.batch24h.search = e.target.value;
      triageState.batch24h.page = 1;
      renderBatch24hView();
    });
    $('#btn-b24-merge')?.addEventListener('click', async () => {
      try {
        const res = await B.apiFetch('/api/triage/batch24h/merge', {
          method: 'POST',
          body: JSON.stringify({ groupIds: [...triageState.batch24h.selectedGroupIds] }),
        });
        triageState.batch24h.selectedGroupIds.clear();
        setQueueSnapshot(res.snapshot, true);
        renderBatch24hView();
        B.toast({ type: 'success', title: 'Grup 24 jam berhasil digabungkan dalam 1 tenant' });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menggabungkan grup', body: err.message });
      }
    });

    // Live Feed Controls
    if ($('#live-auto-refresh')) {
      $('#live-auto-refresh').checked = Boolean(triageState.liveAutoRefresh);
    }
    $('#btn-live-fields')?.addEventListener('click', () => {
      triageState.liveFieldsOpen = !triageState.liveFieldsOpen;
      renderLiveFeed();
    });
    $('#btn-live-refresh')?.addEventListener('click', () => fetchLiveFeed(false));
    $('#btn-live-apply-custom')?.addEventListener('click', () => fetchLiveFeed(false));
    $('#btn-live-clear')?.addEventListener('click', () => {
      stopLiveRefresh();
      triageState.liveFetchSeq++;
      triageState.liveAutoRefresh = false;
      if ($('#live-auto-refresh')) $('#live-auto-refresh').checked = false;
      try { localStorage.setItem(LIVE_AUTO_REFRESH_KEY, '0'); } catch {}
      triageState.liveData = null;
      triageState.liveExpandedIds.clear();
      renderLiveFeed();
      B.toast({ type: 'info', title: 'Tampilan Live Wazuh dikosongkan' });
    });
    $('#live-scope-select')?.addEventListener('change', (e) => {
      const val = e.target.value;
      const customBar = $('#live-custom-range-bar');
      const isCustom = val === 'custom';
      if (customBar) customBar.hidden = !isCustom;
      if (isCustom) {
        const now = new Date();
        const oneHourAgo = new Date(now.getTime() - 3600 * 1000);
        if (!hasWibPickerValue('live-from')) setWibPickerDate('live-from', oneHourAgo);
        if (!hasWibPickerValue('live-to') && !isWibNowMode('live-to')) setWibNowMode('live-to', true);
        return;
      }
      if (triageState.liveData !== null || $('#live-auto-refresh')?.checked) {
        fetchLiveFeed(false);
      }
    });
    $('#live-filter-tenant')?.addEventListener('change', () => renderLiveFeed());
    $('#live-filter-status')?.addEventListener('change', () => renderLiveFeed());
    $('#live-search')?.addEventListener('input', () => renderLiveFeed());
    $('#live-auto-refresh')?.addEventListener('change', (e) => {
      const enabled = Boolean(e.target.checked);
      triageState.liveAutoRefresh = enabled;
      try { localStorage.setItem(LIVE_AUTO_REFRESH_KEY, enabled ? '1' : '0'); } catch {}
      if (!enabled) {
        stopLiveRefresh();
        triageState.liveFetchSeq++;
      } else {
        fetchLiveFeed(true);
        startLiveRefreshIfActive();
      }
    });

    // Daftar Exclusion Rules Controls
    $('#btn-ex-new-toggle')?.addEventListener('click', () => {
      const form = $('#ex-add-form');
      if (form) form.hidden = !form.hidden;
    });
    $('#btn-ex-cancel-new')?.addEventListener('click', () => {
      if ($('#ex-add-form')) $('#ex-add-form').hidden = true;
    });
    $('#btn-ex-refresh')?.addEventListener('click', () => fetchExclusionRules(false));
    $('#ex-search')?.addEventListener('input', (e) => {
      triageState.exSearch = e.target.value;
      renderExclusionsPage();
    });
    $('#ex-filter-tenant')?.addEventListener('change', (e) => {
      triageState.exFilterTenant = e.target.value;
      renderExclusionsPage();
    });
    $('#ex-filter-mode')?.addEventListener('change', (e) => {
      triageState.exFilterMode = e.target.value;
      renderExclusionsPage();
    });
    $('#btn-ex-save-new')?.addEventListener('click', async () => {
      const pattern = ($('#ex-new-pattern')?.value || '').trim();
      if (!pattern) {
        B.toast({ type: 'error', title: 'Pola wajib diisi' });
        return;
      }
      try {
        const res = await B.apiFetch('/api/triage/exclusions', {
          method: 'POST',
          body: JSON.stringify({
            tenant: ($('#ex-new-tenant')?.value || '').trim(),
            target: $('#ex-new-target')?.value || 'path',
            mode: $('#ex-new-mode')?.value || 'wildcard',
            pattern,
            ruleIds: splitCsvInput($('#ex-new-rule-ids')?.value),
            httpStatuses: splitCsvInput($('#ex-new-statuses')?.value),
            srcIps: splitCsvInput($('#ex-new-src-ips')?.value),
            userAgent: ($('#ex-new-ua')?.value || '').trim(),
            referer: ($('#ex-new-referer')?.value || '').trim(),
            note: ($('#ex-new-note')?.value || '').trim(),
          }),
        });
        if ($('#ex-new-tenant')) $('#ex-new-tenant').value = '';
        if ($('#ex-new-pattern')) $('#ex-new-pattern').value = '';
        if ($('#ex-new-rule-ids')) $('#ex-new-rule-ids').value = '';
        if ($('#ex-new-statuses')) $('#ex-new-statuses').value = '';
        if ($('#ex-new-src-ips')) $('#ex-new-src-ips').value = '';
        if ($('#ex-new-ua')) $('#ex-new-ua').value = '';
        if ($('#ex-new-referer')) $('#ex-new-referer').value = '';
        if ($('#ex-new-note')) $('#ex-new-note').value = '';
        if ($('#ex-add-form')) $('#ex-add-form').hidden = true;
        if (res.rules) {
          triageState.exclusions = res.rules;
          if (triageState.config) triageState.config.exclusionRules = res.rules;
        }
        renderExclusionsPage();
        B.toast({
          type: res.alreadyExisted ? 'info' : 'success',
          title: res.alreadyExisted ? 'Rule Exclude sudah ada (diaktifkan)' : 'Rule Exclude baru disimpan',
        });
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menyimpan rule exclude', body: err.message });
      }
    });

    // Inspector Alert (Wazuh Discover View) Controls
    $('#btn-insp-back')?.addEventListener('click', () => B.switchView(triageState.inspector.returnView || 'triage'));
    $('#btn-insp-fields')?.addEventListener('click', () => {
      triageState.inspector.fieldsOpen = !triageState.inspector.fieldsOpen;
      renderInspectorView();
    });
    $('#insp-search')?.addEventListener('input', (e) => {
      triageState.inspector.search = e.target.value;
      renderInspectorView();
    });
    $('#insp-select-all')?.addEventListener('change', (e) => {
      const insp = triageState.inspector;
      const q = (insp.search || '').trim().toLowerCase();
      const visible = insp.alerts.filter((row) => !q || [row.alert_id, row.rule_id, row.rule_description, row.agent_name, row.src_ip, row.path, row.full_log].join(' ').toLowerCase().includes(q));
      if (e.target.checked) visible.forEach((r) => insp.selectedIds.add(r.alert_id));
      else visible.forEach((r) => insp.selectedIds.delete(r.alert_id));
      renderInspectorView();
    });

    const runInspectorGroupAction = async (endpoint, body, okTitle, isIgnore = false) => {
      const insp = triageState.inspector;
      const isBatch24h = insp.source === 'batch24h';
      const prefix = isBatch24h ? '/api/triage/batch24h' : '/api/triage';
      try {
        const res = await B.apiFetch(prefix + endpoint, { method: 'POST', body: JSON.stringify(body) });
        syncSnapshotAndExclusions(res, isBatch24h);
        if (isIgnore) showIgnoreExcludeToast(res, okTitle);
        else B.toast({ type: 'info', title: okTitle });
        refreshInspectorIfOpen();
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal memproses aksi inspector', body: err.message });
      }
    };

    $('#btn-insp-group-promote')?.addEventListener('click', () => {
      const insp = triageState.inspector;
      const isBatch24h = insp.source === 'batch24h';
      promoteFromTriage({
        groupId: insp.groupId,
        workspace: B.getActiveWorkspace(),
        resetWatermark: false,
        isBatch24h,
      });
    });
    $('#btn-insp-group-ignore')?.addEventListener('click', () => {
      const insp = triageState.inspector;
      openExcludePreviewModal({
        source: insp.source,
        isBatch24h: insp.source === 'batch24h',
        tenant: insp.tenant && insp.tenant !== '—' ? insp.tenant : '',
        groupIds: [insp.groupId],
        title: insp.title,
        subtitle: `Pratinjau rule exclude untuk seluruh grup "${insp.title}" (${insp.alerts.length} alert).`,
        toastTitle: 'Grup diabaikan',
      });
    });
    wireDoubleConfirm($('#btn-insp-group-dismiss'), 'Klik lagi untuk Hapus Grup', () => {
      runInspectorGroupAction('/dismiss', { groupIds: [triageState.inspector.groupId] }, 'Grup dihapus dari antrean', false);
    });
    $('#btn-insp-split')?.addEventListener('click', () => {
      const insp = triageState.inspector;
      const ids = [...insp.selectedIds];
      if (!ids.length) return;
      runInspectorGroupAction('/split', { groupId: insp.groupId, alertIds: ids }, `${ids.length} alert dipisahkan ke grup baru`, false);
    });
    $('#btn-insp-ignore-sel')?.addEventListener('click', () => {
      const insp = triageState.inspector;
      const ids = [...insp.selectedIds];
      if (!ids.length) return;
      openExcludePreviewModal({
        source: insp.source,
        isBatch24h: insp.source === 'batch24h',
        tenant: insp.tenant && insp.tenant !== '—' ? insp.tenant : '',
        groupId: insp.groupId,
        alertIds: ids,
        title: insp.title,
        subtitle: `Pratinjau rule exclude untuk ${ids.length} alert terpilih.`,
        toastTitle: `${ids.length} alert diabaikan`,
      });
    });
    wireDoubleConfirm($('#btn-insp-remove-sel'), 'Klik lagi untuk Hapus Terpilih', () => {
      const insp = triageState.inspector;
      const ids = [...insp.selectedIds];
      if (!ids.length) return;
      runInspectorGroupAction('/remove-alerts', { groupId: insp.groupId, alertIds: ids }, `${ids.length} alert dihapus`, false);
    });
    $('#btn-insp-promote-sel')?.addEventListener('click', () => {
      const insp = triageState.inspector;
      const isBatch24h = insp.source === 'batch24h';
      const ids = [...insp.selectedIds];
      if (!ids.length) return;
      promoteFromTriage({
        groupId: insp.groupId,
        alertIds: ids,
        workspace: B.getActiveWorkspace(),
        resetWatermark: false,
        isBatch24h,
      });
    });

    // Case Audit History Controls
    $('#btn-trghist-refresh')?.addEventListener('click', () => fetchTriageHistory(false));
    $('#trghist-filter-tenant')?.addEventListener('change', () => fetchTriageHistory(false));
    let trgHistSearchTimer = null;
    $('#trghist-search')?.addEventListener('input', () => {
      clearTimeout(trgHistSearchTimer);
      trgHistSearchTimer = setTimeout(() => fetchTriageHistory(true), 200);
    });

    // Raw JSON Modal
    $('#btn-close-raw-json')?.addEventListener('click', closeRawJsonModal);
    $('#btn-copy-raw-json')?.addEventListener('click', () => B.copyText($('#raw-json-pre')?.textContent || '', 'Raw Wazuh JSON'));
    $('#raw-json-modal')?.addEventListener('click', (e) => {
      if (e.target === $('#raw-json-modal')) closeRawJsonModal();
    });

    // Exclude Preview Modal Controls (AI Analisis Exclude + Manual Edit)
    $('#btn-close-ex-modal')?.addEventListener('click', closeExcludePreviewModal);
    $('#btn-ex-modal-cancel')?.addEventListener('click', closeExcludePreviewModal);
    $('#exclude-preview-modal')?.addEventListener('click', (e) => {
      if (e.target === $('#exclude-preview-modal')) closeExcludePreviewModal();
    });
    $('#btn-ex-modal-add')?.addEventListener('click', () => {
      const ctx = triageState.excludePreviewCtx;
      const existing = collectExcludePreviewRows(true);
      existing.push({
        enabled: true,
        tenant: ctx?.tenant || '',
        target: 'path',
        mode: 'wildcard',
        pattern: '',
        note: 'Aturan manual analis',
        source: 'manual',
      });
      renderExcludePreviewRows(existing);
    });
    $('#btn-ex-modal-ai')?.addEventListener('click', async () => {
      const ctx = triageState.excludePreviewCtx;
      if (!ctx) return;
      const btn = $('#btn-ex-modal-ai');
      const msgEl = $('#ex-modal-ai-msg');
      const prevText = btn?.textContent || 'AI Analisis Exclude';
      if (btn) {
        btn.disabled = true;
        btn.textContent = 'Menganalisis AI…';
      }
      showInlineStatus(msgEl, true, 'Mengirim sampel alert ke AI Ollama untuk merumuskan rule exclude presisi…');
      try {
        const res = await B.apiFetch('/api/triage/exclusions/ai-suggest', {
          method: 'POST',
          body: JSON.stringify({
            source: ctx.source,
            tenant: ctx.tenant || '',
            groupId: ctx.groupId,
            groupIds: ctx.groupIds,
            alertIds: ctx.alertIds,
            rawAlerts: ctx.rawAlerts,
            title: ctx.title,
          }),
        });
        renderExcludePreviewRows((res.rules || []).map((r) => ({ ...r, tenant: r.tenant || ctx.tenant || '', enabled: true, source: 'ai_suggest' })));
        showInlineStatus(msgEl, true, res.reasoning || 'Saran AI berhasil dimuat. Anda dapat mengedit pola sebelum menyimpan.');
      } catch (err) {
        showInlineStatus(msgEl, false, err.message);
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = prevText;
        }
      }
    });
    $('#btn-ex-modal-confirm')?.addEventListener('click', async () => {
      const ctx = triageState.excludePreviewCtx;
      if (!ctx) return;
      const rules = collectExcludePreviewRows();
      if (!rules.length) {
        B.toast({ type: 'error', title: 'Pilih atau isi minimal 1 pola rule exclude' });
        return;
      }
      const btn = $('#btn-ex-modal-confirm');
      if (btn) btn.disabled = true;
      try {
        if (ctx.source === 'live') {
          let lastRes = null;
          for (const r of rules) {
            lastRes = await B.apiFetch('/api/triage/exclusions', {
              method: 'POST',
              body: JSON.stringify(r),
            });
          }
          if (Array.isArray(lastRes?.rules)) {
            triageState.exclusions = lastRes.rules;
            if (triageState.config) triageState.config.exclusionRules = lastRes.rules;
            renderExclusionsPage();
          }
          closeExcludePreviewModal();
          B.toast({ type: 'success', title: `${rules.length} Rule Exclude disimpan` });
          fetchLiveFeed(true);
        } else {
          const apiPrefix = ctx.isBatch24h ? '/api/triage/batch24h' : '/api/triage';
          const res = await B.apiFetch(`${apiPrefix}/ignore-exclude`, {
            method: 'POST',
            body: JSON.stringify({
              groupId: ctx.groupId,
              groupIds: ctx.groupIds,
              alertIds: ctx.alertIds,
              rules,
            }),
          });
          syncSnapshotAndExclusions(res, ctx.isBatch24h);
          closeExcludePreviewModal();
          refreshInspectorIfOpen();
          showIgnoreExcludeToast(res, ctx.toastTitle || 'Diabaikan');
        }
      } catch (err) {
        B.toast({ type: 'error', title: 'Gagal menyimpan rule exclude', body: err.message });
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  function loadViewData(view) {
    stopLiveRefresh();
    syncSseForView(view);
    if (view === 'triage') {
      if (!triageState.config) loadTriageConfig();
      fetchTriageQueue(false);
    } else if (view === 'triage-monitor') {
      if (!triageState.config) loadTriageConfig();
      renderDashboardTelemetry();
      fetchTriageQueue(false);
    } else if (view === 'triage-24h') {
      if (!triageState.config) loadTriageConfig();
      fetchBatch24h(false);
    } else if (view === 'live-feed') {
      renderLiveFeed();
      if ($('#live-auto-refresh')?.checked) {
        fetchLiveFeed(false);
        startLiveRefreshIfActive();
      }
    } else if (view === 'triage-history') {
      fetchTriageHistory(false);
    } else if (view === 'triage-exclusions') {
      if (!triageState.config) loadTriageConfig();
      fetchExclusionRules(false);
    } else if (view === 'triage-prescoring') {
      if (!triageState.config) loadTriageConfig();
      renderPreScoringResultsPage();
      Promise.all([fetchTriageQueue(true), fetchTriageStats(true)]).then(() => {
        renderPreScoringResultsPage();
      });
    } else if (view === 'triage-stats') {
      fetchTriageStats(false);
    } else if (view === 'triage-evaluations') {
      fetchEvaluations(false);
    } else if (view === 'triage-inspector') {
      renderInspectorView();
    } else if (view === 'settings') {
      if (!triageState.settingsDirty) loadTriageConfig();
    }
  }

  B.onViewChange((view) => {
    if (!triageState.authInitialized) return;
    loadViewData(view);
  });

  B.onAuthReady(() => {
    triageState.authInitialized = true;
    hydrateFiltersFromUrl();
    fetchOverview(true);
    loadTriageConfig();
    loadViewData(B.getView ? B.getView() : 'triage');
  });

  B.onLogout(() => {
    triageState.authInitialized = false;
    triageState.sseScope = null;
    triageState.groupAlertsCache.clear();
    stopLiveRefresh();
    stopBatch24hProgressTimer();
    closeSse();
    closeTriageDrawer();
    closeRawJsonModal();
    closeExcludePreviewModal();
    closeEvalModal();
  });

  bindEvents();
})();
