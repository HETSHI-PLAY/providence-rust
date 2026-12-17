/* Providence Shell Controller — Auth, Navigation, Diptera Handoff & Bridge for triage-ui.js */
'use strict';

(function () {
  const CONFIG = window.PROVIDENCE_CONFIG || window.DIPTERA_CONFIG || {};
  const $ = (sel, root = document) => root.querySelector(sel);

  function esc(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function safeJson(text) {
    try { return JSON.parse(text); } catch { return null; }
  }

  function fmtWib(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const wib = new Date(d.getTime() + 7 * 3600 * 1000);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(wib.getUTCDate())}/${p(wib.getUTCMonth() + 1)} ${p(wib.getUTCHours())}:${p(wib.getUTCMinutes())}`;
  }

  async function copyText(text, label) {
    const str = String(text ?? '');
    if (!str) return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(str);
      } else {
        const ta = document.createElement('textarea');
        ta.value = str;
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      toast({ type: 'info', title: (label || 'Teks') + ' disalin' });
      return true;
    } catch {
      toast({ type: 'error', title: 'Gagal menyalin ke clipboard' });
      return false;
    }
  }

  function toast(opts) {
    const wrap = $('#toasts');
    if (!wrap) return;
    const el = document.createElement('div');
    el.className = 'toast ' + (opts.type || 'info');
    if (opts.type === 'error') el.setAttribute('role', 'alert');
    const bodyHtml = opts.body ? `<div class="toast-body">${esc(opts.body)}</div>` : '';
    if (opts.actionLabel && typeof opts.onAction === 'function') {
      el.innerHTML = `<div class="toast-row"><div><div class="toast-title">${esc(opts.title || '')}</div>${bodyHtml}</div><button class="toast-action" type="button">${esc(opts.actionLabel)}</button></div>`;
      $('.toast-action', el).addEventListener('click', (e) => {
        e.stopPropagation();
        opts.onAction();
        el.remove();
      });
    } else {
      el.innerHTML = `<div class="toast-title">${esc(opts.title || '')}</div>` + bodyHtml;
    }
    el.addEventListener('click', () => el.remove());
    wrap.appendChild(el);
    setTimeout(() => el.remove(), opts.actionLabel ? 6500 : 5500);
  }

  const VIEW_PATH_MAP = {
    triage: '/triage',
    'triage-monitor': '/monitor',
    'triage-24h': '/batch-24h',
    'live-feed': '/live',
    'triage-history': '/history',
    'triage-exclusions': '/exclusions',
    'triage-prescoring': '/prescoring',
    'triage-stats': '/stats',
    'triage-evaluations': '/evaluations',
    settings: '/settings',
  };

  function viewFromPathname(pathname) {
    const clean = String(pathname || '/').replace(/\/+$/, '') || '/';
    if (clean === '/' || clean === '/index.html') return 'triage';
    for (const [viewKey, path] of Object.entries(VIEW_PATH_MAP)) {
      if (clean === path) return viewKey;
    }
    return 'triage';
  }

  let state = {
    view: viewFromPathname(window.location.pathname),
    authEnabled: Boolean(CONFIG.authEnabled),
    currentUser: null,
    appStarted: false,
    users: [],
    resetPwTargetUser: null,
    lastFocusBeforeModal: null,
    lastFocusHandoff: null,
    handoffChunks: [],
    handoffToken: '',
    handoffEndpoint: '',
    handoffIntelSummary: '',
    handoffTtlTimer: null,
    activeHandoffChunkIdx: 0,
    dipteraUrl: String(CONFIG.dipteraUrl || '').trim().replace(/\/+$/, ''),
    defaultWorkspace: CONFIG.defaultWorkspace === 'soc' ? 'soc' : 'asoc',
  };

  const VIEW_SEARCH_MAP = {
    triage: { sel: '#trg-search', placeholder: 'Cari insiden, IP, Rule ID…' },
    'triage-24h': { sel: '#b24-search', placeholder: 'Cari di Tarik Historis (24 Jam)…' },
    'live-feed': { sel: '#live-search', placeholder: 'Cari Rule ID, path, IP, full_log…' },
    'triage-history': { sel: '#trghist-search', placeholder: 'Cari Alert ID, Case ID, Tenant…' },
    'triage-exclusions': { sel: '#ex-search', placeholder: 'Cari pola exclude, tenant, keterangan…' },
    'triage-prescoring': { sel: '#ps-res-search', placeholder: 'Cari rule, tenant, IP, agent, sinyal…' },
    'triage-evaluations': { sel: '#eval-search', placeholder: 'Cari penilaian, model, insiden, catatan…' },
    'triage-inspector': { sel: '#insp-search', placeholder: 'Filter alert di grup ini…' },
  };

  const VIEW_META = {
    triage: {
      title: 'AI Triage',
      subtitle: 'Tarik alert Wazuh (1 jam, 24 jam, atau rentang kustom WIB), tinjau hasil AI, lalu buat case atau aturan exclude.',
      navId: '#tab-triage',
      hubId: null,
    },
    'triage-24h': {
      title: 'AI Triage',
      subtitle: 'Tarik alert Wazuh (1 jam, 24 jam, atau rentang kustom WIB), tinjau hasil AI, lalu buat case atau aturan exclude.',
      navId: '#tab-triage',
      hubId: null,
    },
    'live-feed': {
      title: 'Live Feed Wazuh',
      subtitle: 'Pantau aliran event mentah Wazuh secara 1:1 untuk pemeriksaan cepat sebelum atau sesudah triage.',
      navId: '#tab-live-feed',
      hubId: null,
    },
    'triage-monitor': {
      title: 'Monitor & Laporan · Live AI',
      subtitle: 'Pantau distribusi verdict antrean dan kesehatan micro-batch Ollama AI secara langsung.',
      navId: '#tab-monitor-hub',
      hubId: '#hub-tabs-monitor',
    },
    'triage-stats': {
      title: 'Monitor & Laporan · Ringkasan & KPI',
      subtitle: 'Rekap jumlah alert masuk, case dibuat ke Diptera, tenant aktif, dan efektivitas aturan exclude.',
      navId: '#tab-monitor-hub',
      hubId: '#hub-tabs-monitor',
    },
    'triage-prescoring': {
      title: 'Monitor & Laporan · Filter & Jalur',
      subtitle: 'Transparansi penyaringan: lihat alert Bypass LLM, Pre-Skip, Deduplikasi, dan pengalihan Jalur A/B.',
      navId: '#tab-monitor-hub',
      hubId: '#hub-tabs-monitor',
    },
    'triage-exclusions': {
      title: 'Daftar Exclude',
      subtitle: 'Kelola aturan pengecualian otomatis agar alert normal/noise tidak membebani analis dan AI.',
      navId: '#tab-triage-exclusions',
      hubId: null,
    },
    'triage-history': {
      title: 'Audit & Evaluasi · Riwayat Case',
      subtitle: 'Daftar case yang pernah dikirim ke Diptera beserta riwayat Wazuh Alert ID terkait.',
      navId: '#tab-audit-hub',
      hubId: '#hub-tabs-audit',
    },
    'triage-evaluations': {
      title: 'Audit & Evaluasi · Penilaian AI',
      subtitle: 'Koreksi prediksi AI dan ukur akurasi/recall model Ollama dari umpan balik analis.',
      navId: '#tab-audit-hub',
      hubId: '#hub-tabs-audit',
    },
    'triage-inspector': {
      title: 'Inspector Alert',
      subtitle: 'Lihat rincian alert 1-per-1 di dalam grup, pisahkan alert, atau kirim/exclude sebagian log saja.',
      navId: '#tab-triage',
      hubId: null,
    },
    settings: {
      title: 'Pengaturan Sistem',
      subtitle: 'Konfigurasi koneksi Wazuh Indexer, Ollama AI, Diptera, MISP/IP Intel, Routing Jalur, dan filter.',
      navId: '#tab-settings',
      hubId: null,
    },
  };

  const ONBOARDING_DISMISS_KEY = 'providence_onboarding_dismissed_v1';
  let lastFocusBeforeGuide = null;

  const bridgeViewListeners = [];
  const bridgeAuthListeners = [];
  const bridgeLogoutListeners = [];

  async function apiFetch(path, opts = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      cache: 'no-store',
      ...opts,
      headers: { 'content-type': 'application/json', ...(opts.headers || {}) },
    });
    const text = await res.text();
    const json = safeJson(text);
    if (res.status === 401 && json?.code === 'AUTH_REQUIRED') {
      handleUnauthorized();
    }
    if (!res.ok) throw new Error(json?.error || ('HTTP ' + res.status));
    return json;
  }

  function resolveDynamicUrl(rawUrl) {
    let str = String(rawUrl || '').trim().replace(/\/+$/, '');
    if (!str) return '';
    const currentHost = window.location.hostname || 'localhost';
    const currentProto = window.location.protocol === 'https:' ? 'https:' : 'http:';
    if (/^:\d{1,5}$/.test(str)) {
      return `${currentProto}//${currentHost}${str}`;
    }
    if (/\{host\}/i.test(str)) {
      str = str.replace(/\{host\}/gi, currentHost);
    }
    try {
      const u = new URL(str);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        return '';
      }
      const isRemoteClient =
        currentHost !== 'localhost' &&
        currentHost !== '127.0.0.1' &&
        currentHost !== '::1' &&
        currentHost !== '[::1]';
      if (isRemoteClient && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) {
        u.hostname = currentHost;
      }
      return u.toString().replace(/\/+$/, '');
    } catch {
      return '';
    }
  }

  function updateDipteraLink() {
    const link = $('#link-open-diptera');
    if (!link) return;
    const resolved = resolveDynamicUrl(state.dipteraUrl);
    if (resolved) {
      link.href = resolved;
      link.hidden = false;
    } else {
      link.href = '#';
      link.hidden = true;
    }
  }

  function setDipteraConfig(dipCfg = {}) {
    if (dipCfg.url !== undefined) {
      state.dipteraUrl = String(dipCfg.url || '').trim().replace(/\/+$/, '');
    }
    if (dipCfg.defaultWorkspace !== undefined) {
      state.defaultWorkspace = dipCfg.defaultWorkspace === 'soc' ? 'soc' : 'asoc';
    }
    updateDipteraLink();
  }

  /* ---------------- Auth & User Management ---------------- */

  function handleUnauthorized() {
    if (!state.authEnabled) return;
    const hadUser = Boolean(state.currentUser);
    state.currentUser = null;
    for (const fn of bridgeLogoutListeners) { try { fn(); } catch {} }
    setAuthUiState(null, true);
    if (hadUser) {
      toast({ type: 'info', title: 'Sesi berakhir', body: 'Silakan login kembali untuk melanjutkan.' });
    }
  }

  function setAuthUiState(user, authEnabled = state.authEnabled) {
    state.authEnabled = Boolean(authEnabled);
    state.currentUser = user || null;

    const topbar = $('.topbar');
    const appShell = $('#app-shell');
    const mainEl = $('main');
    const authScreen = $('#auth-screen');
    const userBar = $('#user-bar');
    const umTabUsers = $('#um-tab-users');
    const navUsersBtn = $('#nav-users');

    const lockedOut = state.authEnabled && !state.currentUser;
    if (authScreen) authScreen.hidden = !lockedOut;
    if (topbar) topbar.hidden = lockedOut;
    if (appShell) appShell.hidden = lockedOut;
    if (mainEl) mainEl.hidden = lockedOut;

    if (lockedOut) {
      if ($('#user-modal')) $('#user-modal').hidden = true;
      if ($('#guide-modal')) $('#guide-modal').hidden = true;
      if ($('#handoff-modal')) $('#handoff-modal').hidden = true;
      if ($('#view-settings')) $('#view-settings').hidden = true;
      const uInp = $('#login-username');
      if (uInp) setTimeout(() => uInp.focus(), 30);
      return;
    }

    if (state.currentUser) {
      const u = state.currentUser;
      const display = u.displayName || u.username;
      const initials = display.slice(0, 2).toUpperCase();
      if (userBar) userBar.hidden = false;
      if ($('#user-avatar')) $('#user-avatar').textContent = initials;
      if ($('#user-display-name')) $('#user-display-name').textContent = display;
      const badge = $('#user-role-badge');
      if (badge) {
        badge.textContent = u.role === 'admin' ? 'Admin' : 'Analyst';
        badge.className = 'role-badge ' + (u.role === 'admin' ? 'role-admin' : 'role-analyst');
      }
      if (umTabUsers) umTabUsers.hidden = u.role !== 'admin';
      if (navUsersBtn) navUsersBtn.hidden = u.role !== 'admin';
    } else {
      if (userBar) userBar.hidden = true;
      if (umTabUsers) umTabUsers.hidden = true;
      if (navUsersBtn) navUsersBtn.hidden = true;
    }
  }

  function showInlineMsg(el, type, msg) {
    if (!el) return;
    if (!msg) {
      el.hidden = true;
      el.textContent = '';
      el.className = 'um-msg';
      return;
    }
    el.hidden = false;
    el.textContent = msg;
    el.className = 'um-msg ' + (type === 'ok' ? 'ok' : 'err');
  }

  async function handleLoginSubmit(e) {
    e.preventDefault();
    const errEl = $('#login-error');
    const submitBtn = $('#btn-login-submit');
    const username = ($('#login-username')?.value || '').trim();
    const password = $('#login-password')?.value || '';

    if (!username || !password) {
      if (errEl) {
        errEl.textContent = 'Username dan password wajib diisi.';
        errEl.hidden = false;
      }
      return;
    }

    if (errEl) errEl.hidden = true;
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'Memproses…';
    }
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      if ($('#login-password')) $('#login-password').value = '';
      setAuthUiState(res.user, true);
      await startAppSession();
      toast({ type: 'success', title: 'Login berhasil', body: `Selamat datang, ${res.user.displayName || res.user.username}.` });
    } catch (err) {
      if (errEl) {
        errEl.textContent = err.message || 'Gagal login';
        errEl.hidden = false;
      }
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Masuk';
      }
    }
  }

  async function handleLogout() {
    if (state.handoffTtlTimer) {
      clearInterval(state.handoffTtlTimer);
      state.handoffTtlTimer = null;
    }
    try {
      await apiFetch('/api/auth/logout', { method: 'POST', body: '{}' });
    } catch {}
    for (const fn of bridgeLogoutListeners) { try { fn(); } catch {} }
    state.users = [];
    setAuthUiState(null, state.authEnabled);
    toast({ type: 'info', title: 'Berhasil keluar' });
  }

  function switchUserModalTab(tab) {
    const isUsers = tab === 'users' && state.currentUser?.role === 'admin';
    $('#um-tab-account')?.classList.toggle('active', !isUsers);
    $('#um-tab-account')?.setAttribute('aria-selected', String(!isUsers));
    $('#um-tab-users')?.classList.toggle('active', isUsers);
    $('#um-tab-users')?.setAttribute('aria-selected', String(isUsers));
    if ($('#um-panel-account')) $('#um-panel-account').hidden = isUsers;
    if ($('#um-panel-users')) $('#um-panel-users').hidden = !isUsers;
    if (isUsers) fetchUsers();
  }

  function openUserModal(defaultTab = 'account') {
    if (!state.currentUser) return;
    state.lastFocusBeforeModal = document.activeElement;
    const u = state.currentUser;
    if ($('#um-profile-name')) $('#um-profile-name').textContent = u.displayName || u.username;
    if ($('#um-profile-username')) $('#um-profile-username').textContent = '@' + u.username;
    const roleBadge = $('#um-profile-role');
    if (roleBadge) {
      roleBadge.textContent = u.role === 'admin' ? 'Admin' : 'Analyst';
      roleBadge.className = 'role-badge ' + (u.role === 'admin' ? 'role-admin' : 'role-analyst');
    }
    showInlineMsg($('#pw-msg'), '', '');
    showInlineMsg($('#create-user-msg'), '', '');
    if ($('#form-change-pw')) $('#form-change-pw').reset();
    if ($('#admin-reset-pw-box')) $('#admin-reset-pw-box').hidden = true;
    state.resetPwTargetUser = null;
    if ($('#user-modal')) $('#user-modal').hidden = false;
    switchUserModalTab(defaultTab);
    $('#btn-close-user-modal')?.focus();
  }

  function closeUserModal() {
    if ($('#user-modal')) $('#user-modal').hidden = true;
    state.resetPwTargetUser = null;
    if (state.lastFocusBeforeModal && typeof state.lastFocusBeforeModal.focus === 'function') {
      try { state.lastFocusBeforeModal.focus(); } catch {}
    }
    state.lastFocusBeforeModal = null;
  }

  async function handleChangeOwnPassword(e) {
    e.preventDefault();
    const msgEl = $('#pw-msg');
    const currentPassword = $('#pw-current')?.value || '';
    const newPassword = $('#pw-new')?.value || '';
    const confirmPassword = $('#pw-confirm')?.value || '';

    if (newPassword.length < 6) {
      showInlineMsg(msgEl, 'err', 'Password baru minimal 6 karakter.');
      return;
    }
    if (newPassword !== confirmPassword) {
      showInlineMsg(msgEl, 'err', 'Konfirmasi password baru tidak cocok.');
      return;
    }

    const btn = $('#btn-save-pw');
    if (btn) btn.disabled = true;
    try {
      await apiFetch('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      if ($('#form-change-pw')) $('#form-change-pw').reset();
      showInlineMsg(msgEl, 'ok', 'Password berhasil diperbarui.');
      toast({ type: 'success', title: 'Password diperbarui' });
    } catch (err) {
      showInlineMsg(msgEl, 'err', err.message || 'Gagal mengganti password');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function fetchUsers() {
    if (state.currentUser?.role !== 'admin') return;
    const tbody = $('#users-tbody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="5" class="hist-loading-cell">Memuat daftar user…</td></tr>';
    try {
      const res = await apiFetch('/api/users');
      state.users = Array.isArray(res?.users) ? res.users : [];
      renderUsersTable();
    } catch (err) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="5" class="hist-loading-cell">${esc(err.message)}</td></tr>`;
    }
  }

  function renderUsersTable() {
    const tbody = $('#users-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';
    if (!state.users.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="hist-loading-cell">Belum ada user.</td></tr>';
      return;
    }
    const selfId = state.currentUser?.id;
    for (const u of state.users) {
      const isSelf = u.id === selfId;
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>
          <div><strong>${esc(u.displayName || u.username)}</strong>${isSelf ? ' <span class="chip">Anda</span>' : ''}</div>
          <div class="mono field-hint">@${esc(u.username)}</div>
        </td>
        <td><span class="role-badge ${u.role === 'admin' ? 'role-admin' : 'role-analyst'}">${esc(u.role === 'admin' ? 'Admin' : 'Analyst')}</span></td>
        <td><span class="chip ${u.isActive ? 'appr-approved' : 'appr-denied'}">${u.isActive ? 'Aktif' : 'Nonaktif'}</span></td>
        <td class="mono">${esc(fmtWib(u.createdAt))}</td>
        <td>
          <div class="hist-actions">
            <button type="button" class="btn ghost btn-xs act-user-reset-pw">Ganti Password</button>
            <button type="button" class="btn ghost btn-xs act-user-role">${u.role === 'admin' ? 'Jadikan Analyst' : 'Jadikan Admin'}</button>
            ${!isSelf ? '<button type="button" class="btn danger btn-xs act-user-del">Hapus</button>' : ''}
          </div>
        </td>
      `;

      $('.act-user-reset-pw', tr)?.addEventListener('click', () => openAdminResetPw(u));
      $('.act-user-role', tr)?.addEventListener('click', () => handleToggleUserRole(u));
      const delBtn = $('.act-user-del', tr);
      if (delBtn) {
        delBtn.addEventListener('click', () => {
          if (delBtn.dataset.confirm !== '1') {
            delBtn.dataset.confirm = '1';
            delBtn.textContent = 'Yakin Hapus?';
            setTimeout(() => {
              delete delBtn.dataset.confirm;
              delBtn.textContent = 'Hapus';
            }, 3500);
            return;
          }
          handleDeleteUser(u);
        });
      }
      tbody.appendChild(tr);
    }
  }

  async function handleCreateUser(e) {
    e.preventDefault();
    const msgEl = $('#create-user-msg');
    const username = ($('#new-user-username')?.value || '').trim();
    const displayName = ($('#new-user-displayname')?.value || '').trim();
    const role = $('#new-user-role')?.value || 'analyst';
    const password = $('#new-user-password')?.value || '';

    const btn = $('#btn-create-user');
    if (btn) btn.disabled = true;
    try {
      await apiFetch('/api/users', {
        method: 'POST',
        body: JSON.stringify({ username, displayName, role, password }),
      });
      if ($('#form-create-user')) $('#form-create-user').reset();
      showInlineMsg(msgEl, 'ok', `User "${username}" berhasil dibuat.`);
      toast({ type: 'success', title: 'User ditambahkan', body: `${displayName || username} (@${username})` });
      await fetchUsers();
    } catch (err) {
      showInlineMsg(msgEl, 'err', err.message || 'Gagal membuat user');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleToggleUserRole(u) {
    const nextRole = u.role === 'admin' ? 'analyst' : 'admin';
    try {
      const res = await apiFetch('/api/users/' + encodeURIComponent(u.id), {
        method: 'PATCH',
        body: JSON.stringify({ role: nextRole }),
      });
      if (u.id === state.currentUser?.id && res?.user) {
        setAuthUiState(res.user, true);
      }
      toast({ type: 'info', title: 'Role diperbarui', body: `@${u.username} sekarang ${nextRole === 'admin' ? 'Admin' : 'Analyst'}` });
      await fetchUsers();
    } catch (err) {
      toast({ type: 'error', title: 'Gagal mengubah role', body: err.message });
    }
  }

  function openAdminResetPw(u) {
    state.resetPwTargetUser = u;
    const box = $('#admin-reset-pw-box');
    const lbl = $('#reset-pw-target-label');
    const inp = $('#reset-pw-input');
    if (lbl) lbl.textContent = `Ganti password untuk ${u.displayName || u.username} (@${u.username})`;
    if (inp) inp.value = '';
    if (box) box.hidden = false;
    if (inp) inp.focus();
  }

  async function handleAdminResetPwSubmit() {
    const u = state.resetPwTargetUser;
    if (!u) return;
    const newPassword = $('#reset-pw-input')?.value || '';
    if (newPassword.length < 6) {
      toast({ type: 'error', title: 'Password terlalu pendek', body: 'Minimal 6 karakter.' });
      return;
    }
    const btn = $('#btn-reset-pw-confirm');
    if (btn) btn.disabled = true;
    try {
      await apiFetch('/api/users/' + encodeURIComponent(u.id), {
        method: 'PATCH',
        body: JSON.stringify({ password: newPassword }),
      });
      if ($('#admin-reset-pw-box')) $('#admin-reset-pw-box').hidden = true;
      state.resetPwTargetUser = null;
      toast({ type: 'success', title: 'Password direset', body: `Password @${u.username} telah diperbarui.` });
    } catch (err) {
      toast({ type: 'error', title: 'Gagal reset password', body: err.message });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleDeleteUser(u) {
    try {
      await apiFetch('/api/users/' + encodeURIComponent(u.id), { method: 'DELETE' });
      toast({ type: 'info', title: 'User dihapus', body: `@${u.username} telah dihapus.` });
      await fetchUsers();
    } catch (err) {
      toast({ type: 'error', title: 'Gagal menghapus user', body: err.message });
    }
  }

  /* ---------------- Navigation & Layout ---------------- */

  const isMobileViewport = () => window.matchMedia('(max-width: 900px)').matches;

  function setSidebarOpen(open) {
    const shell = $('#app-shell');
    const btn = $('#btn-sidebar-toggle');
    const backdrop = $('#sidebar-backdrop');
    const isOpen = Boolean(open);
    if (shell) shell.classList.toggle('sidebar-open', isOpen);
    if (btn && isMobileViewport()) btn.setAttribute('aria-expanded', String(isOpen));
    if (backdrop) backdrop.hidden = !isOpen;
  }

  function toggleSidebar() {
    const shell = $('#app-shell');
    const btn = $('#btn-sidebar-toggle');
    if (!shell) return;
    if (isMobileViewport()) {
      setSidebarOpen(!shell.classList.contains('sidebar-open'));
      return;
    }
    const collapsed = shell.classList.toggle('sidebar-collapsed');
    shell.classList.remove('sidebar-open');
    if ($('#sidebar-backdrop')) $('#sidebar-backdrop').hidden = true;
    if (btn) btn.setAttribute('aria-expanded', String(!collapsed));
  }

  function syncSidebarItemState(btn, active) {
    if (!btn) return;
    btn.classList.toggle('active', active);
    if (active) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  }

  function syncOnboardingBannerUi() {
    const banner = $('#onboarding-banner');
    if (!banner) return;
    let dismissed = false;
    try {
      dismissed = window.localStorage.getItem(ONBOARDING_DISMISS_KEY) === '1';
    } catch {}
    banner.hidden = dismissed;
  }

  function openGuideModal() {
    const modal = $('#guide-modal');
    if (!modal) return;
    lastFocusBeforeGuide = document.activeElement;
    modal.hidden = false;
    $('#btn-close-guide-modal')?.focus();
  }

  function closeGuideModal() {
    const modal = $('#guide-modal');
    if (!modal) return;
    modal.hidden = true;
    if (lastFocusBeforeGuide && typeof lastFocusBeforeGuide.focus === 'function') {
      try { lastFocusBeforeGuide.focus(); } catch {}
    }
    lastFocusBeforeGuide = null;
  }

  function updateViewHeading() {
    const meta = VIEW_META[state.view] || VIEW_META.triage;
    const heading = $('#view-heading');
    const subtitle = $('#view-subtitle');
    if (heading) heading.textContent = meta.title;
    if (subtitle) subtitle.textContent = meta.subtitle;
  }

  function switchView(view, opts = {}) {
    const allowed = ['triage', 'triage-monitor', 'triage-24h', 'live-feed', 'triage-history', 'triage-exclusions', 'triage-prescoring', 'triage-stats', 'triage-evaluations', 'triage-inspector', 'settings'];
    let targetView = allowed.includes(view) ? view : 'triage';
    if (targetView === 'triage-24h') {
      targetView = 'triage';
      const pollRange = $('#trg-poll-range');
      if (pollRange) pollRange.value = '24h';
      if ($('#trg-custom-range-bar')) $('#trg-custom-range-bar').hidden = true;
    }
    state.view = targetView;

    const targetPath = VIEW_PATH_MAP[state.view];
    if (!opts.skipHistory && targetPath && window.history && typeof window.history.pushState === 'function') {
      const currentClean = (window.location.pathname || '/').replace(/\/+$/, '') || '/';
      if (opts.replaceHistory) {
        const nextUrl = targetPath + (window.location.search || '');
        if ((currentClean + (window.location.search || '')) !== nextUrl) {
          window.history.replaceState({ view: state.view }, '', nextUrl);
        }
      } else if (currentClean !== targetPath) {
        window.history.pushState({ view: state.view }, '', targetPath);
      }
    }

    const isTriage = state.view === 'triage';
    const isTrgMonitor = state.view === 'triage-monitor';
    const isTriage24h = state.view === 'triage-24h';
    const isLive = state.view === 'live-feed';
    const isTrgHist = state.view === 'triage-history';
    const isTrgEx = state.view === 'triage-exclusions';
    const isTrgPs = state.view === 'triage-prescoring';
    const isTrgStats = state.view === 'triage-stats';
    const isTrgEval = state.view === 'triage-evaluations';
    const isTrgInsp = state.view === 'triage-inspector';
    const isSettings = state.view === 'settings';

    if ($('#view-triage')) $('#view-triage').hidden = !isTriage;
    if ($('#view-triage-monitor')) $('#view-triage-monitor').hidden = !isTrgMonitor;
    if ($('#view-triage-24h')) $('#view-triage-24h').hidden = !isTriage24h;
    if ($('#view-live-feed')) $('#view-live-feed').hidden = !isLive;
    if ($('#view-triage-history')) $('#view-triage-history').hidden = !isTrgHist;
    if ($('#view-triage-exclusions')) $('#view-triage-exclusions').hidden = !isTrgEx;
    if ($('#view-triage-prescoring')) $('#view-triage-prescoring').hidden = !isTrgPs;
    if ($('#view-triage-stats')) $('#view-triage-stats').hidden = !isTrgStats;
    if ($('#view-triage-evaluations')) $('#view-triage-evaluations').hidden = !isTrgEval;
    if ($('#view-triage-inspector')) $('#view-triage-inspector').hidden = !isTrgInsp;
    if ($('#view-settings')) $('#view-settings').hidden = !isSettings;

    const meta = VIEW_META[state.view] || VIEW_META.triage;
    const sidebarNavIds = ['#tab-triage', '#tab-live-feed', '#tab-monitor-hub', '#tab-triage-exclusions', '#tab-audit-hub', '#tab-settings'];
    for (const navId of sidebarNavIds) {
      syncSidebarItemState($(navId), meta.navId === navId);
    }

    const hubIds = ['#hub-tabs-monitor', '#hub-tabs-audit'];
    for (const hubId of hubIds) {
      const hubEl = $(hubId);
      if (!hubEl) continue;
      const showHub = meta.hubId === hubId;
      hubEl.hidden = !showHub;
      if (showHub) {
        hubEl.querySelectorAll('.hub-subtab-btn[data-view]').forEach((btn) => {
          const isMatch = btn.dataset.view === state.view;
          btn.classList.toggle('active', isMatch);
          btn.setAttribute('aria-pressed', String(isMatch));
        });
      }
    }

    if (isMobileViewport()) setSidebarOpen(false);
    updateViewHeading();
    const gs = $('#global-search');
    const searchMeta = VIEW_SEARCH_MAP[state.view];
    if (gs) {
      if (searchMeta) {
        gs.disabled = false;
        gs.placeholder = searchMeta.placeholder;
        gs.value = $(searchMeta.sel)?.value || '';
      } else {
        gs.disabled = true;
        gs.value = '';
        gs.placeholder = 'Pencarian global tidak tersedia di halaman ini';
      }
    }
    for (const fn of bridgeViewListeners) { try { fn(state.view); } catch {} }
  }

  /* ---------------- Diptera Handoff & Modal ---------------- */

  function stopHandoffTtlTimer() {
    if (state.handoffTtlTimer) {
      clearInterval(state.handoffTtlTimer);
      state.handoffTtlTimer = null;
    }
  }

  function renderHandoffPreviewChunk(idx) {
    state.activeHandoffChunkIdx = idx;
    const previewEl = $('#handoff-json-preview');
    if (previewEl) {
      const text = state.handoffChunks[idx] || '[]';
      previewEl.textContent = text.length > 12000 ? text.slice(0, 12000) + '\n… (terpotong untuk pratinjau; tombol Salin mengambil JSON penuh)' : text;
    }
    const list = $('#handoff-chunks-list');
    if (list) {
      list.querySelectorAll('.handoff-chunk-card').forEach((btn, i) => {
        btn.classList.toggle('is-active', i === idx);
      });
    }
  }

  function openHandoffModal({ tenant, chunks, incidentTitle, workspace, dipteraTargetUrl, handoffToken, handoffEndpoint, ipIntelSummary }) {
    const modal = $('#handoff-modal');
    if (!modal) return;
    stopHandoffTtlTimer();
    state.lastFocusHandoff = document.activeElement;
    const listChunks = Array.isArray(chunks) ? chunks : [];
    const totalAlerts = listChunks.reduce((sum, ch) => sum + (Array.isArray(ch) ? ch.length : 1), 0);
    state.handoffChunks = listChunks.map((ch) => (ch.length === 1 ? JSON.stringify(ch[0], null, 2) : JSON.stringify(ch, null, 2)));
    state.handoffToken = String(handoffToken || '');
    state.handoffEndpoint = String(handoffEndpoint || '');
    state.handoffIntelSummary = String(ipIntelSummary || '').trim();
    state.activeHandoffChunkIdx = 0;

    if ($('#handoff-modal-meta')) {
      $('#handoff-modal-meta').textContent = `Tenant: ${tenant || '—'} · Workspace: ${String(workspace || state.defaultWorkspace).toUpperCase()} · ${totalAlerts} alert (${listChunks.length} batch form) · ${incidentTitle || 'Case Triage'}`;
    }

    const tokenBar = $('#handoff-token-bar');
    const tokenSnippet = $('#handoff-token-snippet');
    const ttlEl = $('#handoff-ttl-countdown');
    if (tokenBar) {
      if (state.handoffToken) {
        tokenBar.hidden = false;
        const tok = state.handoffToken;
        if (tokenSnippet) {
          tokenSnippet.textContent = tok.length > 18 ? `${tok.slice(0, 10)}…${tok.slice(-6)}` : tok;
        }
        let remainingSec = 900;
        const syncTtl = () => {
          if (!ttlEl) return;
          if (remainingSec <= 0) {
            ttlEl.textContent = 'Expired';
            stopHandoffTtlTimer();
            return;
          }
          const mm = String(Math.floor(remainingSec / 60)).padStart(2, '0');
          const ss = String(remainingSec % 60).padStart(2, '0');
          ttlEl.textContent = `TTL ${mm}:${ss}`;
        };
        syncTtl();
        state.handoffTtlTimer = setInterval(() => {
          remainingSec -= 1;
          syncTtl();
        }, 1000);
      } else {
        tokenBar.hidden = true;
      }
    }

    const openBtn = $('#btn-handoff-open-diptera');
    const warnEl = $('#handoff-warning');
    if (openBtn) {
      if (dipteraTargetUrl) {
        openBtn.href = dipteraTargetUrl;
        openBtn.hidden = false;
      } else {
        openBtn.href = '#';
        openBtn.hidden = true;
      }
    }
    if (warnEl) {
      if (!dipteraTargetUrl) {
        warnEl.hidden = false;
        warnEl.textContent = 'Diptera Base URL belum diatur di Pengaturan -> Integrasi Diptera & Tenant. Anda tetap bisa menyalin Raw Alert JSON di bawah dan menempelkannya secara manual di Diptera.';
      } else {
        warnEl.hidden = true;
        warnEl.textContent = '';
      }
    }

    const intelWrap = $('#handoff-intel-wrap');
    const intelPre = $('#handoff-intel-preview');
    if (intelWrap && intelPre) {
      if (state.handoffIntelSummary) {
        intelWrap.hidden = false;
        intelPre.textContent = state.handoffIntelSummary;
      } else {
        intelWrap.hidden = true;
        intelPre.textContent = '';
      }
    }

    const chunksWrap = $('#handoff-chunks-wrap');
    const chunksList = $('#handoff-chunks-list');
    if (chunksWrap && chunksList) {
      chunksList.innerHTML = '';
      if (state.handoffChunks.length >= 1) {
        chunksWrap.hidden = false;
        state.handoffChunks.forEach((jsonStr, idx) => {
          const alertCnt = Array.isArray(listChunks[idx]) ? listChunks[idx].length : 1;
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'handoff-chunk-card' + (idx === 0 ? ' is-active' : '');
          btn.textContent = `Batch ${idx + 1} (${alertCnt} alert)`;
          btn.addEventListener('click', () => {
            renderHandoffPreviewChunk(idx);
            copyText(jsonStr, `Raw Alert JSON Batch ${idx + 1}`);
          });
          chunksList.appendChild(btn);
        });
      } else {
        chunksWrap.hidden = true;
      }
    }

    renderHandoffPreviewChunk(0);

    modal.hidden = false;
    $('#btn-close-handoff-modal')?.focus();
  }

  function closeHandoffModal() {
    stopHandoffTtlTimer();
    const modal = $('#handoff-modal');
    if (modal) modal.hidden = true;
    if (state.lastFocusHandoff && typeof state.lastFocusHandoff.focus === 'function') {
      try { state.lastFocusHandoff.focus(); } catch {}
    }
    state.lastFocusHandoff = null;
  }

  function openDipteraHandoff({ tenant, chunks, incidentTitle, workspace, handoffToken, ipIntelSummary } = {}) {
    const listChunks = Array.isArray(chunks) ? chunks : [];
    const targetWs = workspace === 'soc' ? 'soc' : (workspace === 'asoc' ? 'asoc' : state.defaultWorkspace);
    const pubBase = resolveDynamicUrl(CONFIG.publicUrl || window.location.origin) || window.location.origin;
    const handoffEndpoint = handoffToken ? (pubBase + '/api/triage/handoff/' + encodeURIComponent(handoffToken)) : '';
    const resolvedDipteraBase = resolveDynamicUrl(state.dipteraUrl);
    let dipteraTargetUrl = '';
    if (resolvedDipteraBase && handoffEndpoint) {
      dipteraTargetUrl = resolvedDipteraBase + '/?providenceHandoff=' + encodeURIComponent(handoffEndpoint);
      try {
        window.open(dipteraTargetUrl, '_blank', 'noopener');
      } catch {}
    }

    openHandoffModal({
      tenant,
      chunks: listChunks,
      incidentTitle,
      workspace: targetWs,
      dipteraTargetUrl,
      handoffToken,
      handoffEndpoint,
      ipIntelSummary,
    });

    return {
      workspace: targetWs,
      tenant,
      cardCount: listChunks.length,
      dipteraTargetUrl,
    };
  }

  /* ---------------- Bridge for triage-ui.js ---------------- */

  window.DipteraBridge = {
    apiFetch,
    toast,
    copyText,
    fmtWib,
    esc,
    switchView,
    getView: () => state.view,
    setDipteraConfig,
    previewNextCardMeta: (tenant, ws) => ({
      workspace: ws === 'soc' ? 'soc' : (ws === 'asoc' ? 'asoc' : state.defaultWorkspace),
      tenant: String(tenant || '').trim(),
      ticketNumber: null,
      irisCaseId: null,
    }),
    promoteTriageAlertsToForm: openDipteraHandoff,
    getActiveWorkspace: () => state.defaultWorkspace,
    onViewChange: (fn) => { if (typeof fn === 'function') bridgeViewListeners.push(fn); },
    onAuthReady: (fn) => {
      if (typeof fn === 'function') {
        bridgeAuthListeners.push(fn);
        if (state.appStarted) fn(state.currentUser);
      }
    },
    onLogout: (fn) => { if (typeof fn === 'function') bridgeLogoutListeners.push(fn); },
  };
  window.ProvidenceBridge = window.DipteraBridge;

  function bindEvents() {
    $('#tab-settings')?.addEventListener('click', () => switchView('settings'));
    $('#tab-monitor-hub')?.addEventListener('click', () => {
      const monitorViews = ['triage-monitor', 'triage-stats', 'triage-prescoring'];
      switchView(monitorViews.includes(state.view) ? state.view : 'triage-monitor');
    });
    $('#tab-audit-hub')?.addEventListener('click', () => {
      const auditViews = ['triage-history', 'triage-evaluations'];
      switchView(auditViews.includes(state.view) ? state.view : 'triage-history');
    });
    document.querySelectorAll('.hub-subtab-btn[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (btn.dataset.view) switchView(btn.dataset.view);
      });
    });

    $('#btn-open-guide')?.addEventListener('click', openGuideModal);
    $('#btn-onboarding-guide')?.addEventListener('click', openGuideModal);
    $('#btn-close-guide-modal')?.addEventListener('click', closeGuideModal);
    $('#btn-guide-ok')?.addEventListener('click', closeGuideModal);
    $('#guide-modal')?.addEventListener('click', (e) => {
      if (e.target === $('#guide-modal')) closeGuideModal();
    });
    $('#btn-onboarding-dismiss')?.addEventListener('click', () => {
      try { window.localStorage.setItem(ONBOARDING_DISMISS_KEY, '1'); } catch {}
      if ($('#onboarding-banner')) $('#onboarding-banner').hidden = true;
    });
    $('#btn-guide-restore-onboarding')?.addEventListener('click', () => {
      try { window.localStorage.removeItem(ONBOARDING_DISMISS_KEY); } catch {}
      if ($('#onboarding-banner')) $('#onboarding-banner').hidden = false;
      closeGuideModal();
      if (state.view !== 'triage') switchView('triage');
    });

    $('#nav-users')?.addEventListener('click', () => {
      if (isMobileViewport()) setSidebarOpen(false);
      openUserModal('users');
    });
    $('#btn-sidebar-toggle')?.addEventListener('click', toggleSidebar);
    $('#sidebar-backdrop')?.addEventListener('click', () => setSidebarOpen(false));
    window.addEventListener('resize', () => {
      const shell = $('#app-shell');
      const btn = $('#btn-sidebar-toggle');
      if (!isMobileViewport()) {
        shell?.classList.remove('sidebar-open');
        if ($('#sidebar-backdrop')) $('#sidebar-backdrop').hidden = true;
        if (btn) btn.setAttribute('aria-expanded', String(!shell?.classList.contains('sidebar-collapsed')));
      } else if (btn) {
        btn.setAttribute('aria-expanded', String(Boolean(shell?.classList.contains('sidebar-open'))));
      }
    });

    $('#login-form')?.addEventListener('submit', handleLoginSubmit);
    $('#btn-toggle-login-pw')?.addEventListener('click', () => {
      const inp = $('#login-password');
      const btn = $('#btn-toggle-login-pw');
      if (!inp || !btn) return;
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Sembunyikan' : 'Lihat';
    });
    $('#btn-logout')?.addEventListener('click', handleLogout);
    $('#btn-user-modal')?.addEventListener('click', () => openUserModal('account'));
    $('#btn-close-user-modal')?.addEventListener('click', closeUserModal);
    $('#user-modal')?.addEventListener('click', (e) => {
      if (e.target === $('#user-modal')) closeUserModal();
    });
    $('#um-tab-account')?.addEventListener('click', () => switchUserModalTab('account'));
    $('#um-tab-users')?.addEventListener('click', () => switchUserModalTab('users'));
    $('#form-change-pw')?.addEventListener('submit', handleChangeOwnPassword);
    $('#form-create-user')?.addEventListener('submit', handleCreateUser);
    $('#btn-reset-pw-confirm')?.addEventListener('click', handleAdminResetPwSubmit);
    $('#btn-reset-pw-cancel')?.addEventListener('click', () => {
      if ($('#admin-reset-pw-box')) $('#admin-reset-pw-box').hidden = true;
      state.resetPwTargetUser = null;
    });

    $('#btn-close-handoff-modal')?.addEventListener('click', closeHandoffModal);
    $('#handoff-modal')?.addEventListener('click', (e) => {
      if (e.target === $('#handoff-modal')) closeHandoffModal();
    });
    $('#btn-handoff-copy-json')?.addEventListener('click', () => {
      const allText = state.handoffChunks.length === 1
        ? state.handoffChunks[0]
        : JSON.stringify(state.handoffChunks.map((s) => safeJson(s) || s), null, 2);
      copyText(allText, 'Raw Alert JSON');
    });
    $('#btn-handoff-copy-url')?.addEventListener('click', () => {
      copyText(state.handoffEndpoint || '', 'URL Handoff Diptera');
    });
    $('#btn-handoff-copy-intel')?.addEventListener('click', () => {
      if (state.handoffIntelSummary) {
        copyText(state.handoffIntelSummary, 'Ringkasan IP Intel (Markdown)');
      }
    });

    const gsInput = $('#global-search');
    if (gsInput) {
      gsInput.addEventListener('input', () => {
        const meta = VIEW_SEARCH_MAP[state.view];
        const target = meta ? $(meta.sel) : null;
        if (!target) return;
        target.value = gsInput.value;
        target.dispatchEvent(new Event('input', { bubbles: true }));
      });
    }
    for (const [viewKey, meta] of Object.entries(VIEW_SEARCH_MAP)) {
      const inp = $(meta.sel);
      if (inp) {
        inp.addEventListener('input', () => {
          if (state.view === viewKey && gsInput && gsInput.value !== inp.value) {
            gsInput.value = inp.value;
          }
        });
      }
    }

    window.addEventListener('popstate', (e) => {
      const nextView = (e.state && e.state.view) || viewFromPathname(window.location.pathname);
      switchView(nextView, { skipHistory: true });
    });

    document.addEventListener('keydown', (e) => {
      const authVisible = $('#auth-screen') && !$('#auth-screen').hidden;
      const rawModalOpen = $('#raw-json-modal') && !$('#raw-json-modal').hidden;
      const exModalOpen = $('#exclude-preview-modal') && !$('#exclude-preview-modal').hidden;
      const handoffModalOpen = $('#handoff-modal') && !$('#handoff-modal').hidden;
      const userModalOpen = $('#user-modal') && !$('#user-modal').hidden;
      const guideModalOpen = $('#guide-modal') && !$('#guide-modal').hidden;
      const drawerOpen = $('#triage-drawer') && !$('#triage-drawer').hidden;
      const anyModalOpen = rawModalOpen || exModalOpen || handoffModalOpen || userModalOpen || guideModalOpen;

      if (e.key === 'Escape') {
        const openQueueMenus = [...document.querySelectorAll('.queue-menu-popover')].filter((el) => !el.hidden);
        if (guideModalOpen) {
          e.preventDefault();
          closeGuideModal();
        } else if (rawModalOpen) {
          e.preventDefault();
          $('#btn-close-raw-json')?.click();
        } else if (exModalOpen) {
          e.preventDefault();
          $('#btn-close-ex-modal')?.click();
        } else if (handoffModalOpen) {
          e.preventDefault();
          closeHandoffModal();
        } else if (drawerOpen) {
          e.preventDefault();
          $('#btn-close-drawer')?.click();
        } else if (openQueueMenus.length) {
          e.preventDefault();
          for (const menu of openQueueMenus) {
            menu.hidden = true;
            const ctrl = document.querySelector(`[aria-controls="${menu.id}"]`);
            if (ctrl) ctrl.setAttribute('aria-expanded', 'false');
          }
        } else if ($('#app-shell')?.classList.contains('sidebar-open')) {
          e.preventDefault();
          setSidebarOpen(false);
        } else if (userModalOpen) {
          e.preventDefault();
          closeUserModal();
        } else if (state.view === 'settings') {
          const tag = document.activeElement?.tagName || '';
          if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) {
            e.preventDefault();
            switchView('triage');
            $('#tab-settings')?.focus();
          }
        }
        return;
      }

      if (authVisible || anyModalOpen) return;

      if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const tag = document.activeElement?.tagName || '';
        if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) {
          const gs = $('#global-search');
          const gsVisible = gs && !gs.disabled && gs.offsetParent !== null;
          const meta = VIEW_SEARCH_MAP[state.view];
          const targetSearch = gsVisible ? gs : (meta ? $(meta.sel) : null);
          if (targetSearch && !targetSearch.hidden) {
            e.preventDefault();
            targetSearch.focus();
          }
        }
      }
    });
  }

  async function startAppSession() {
    syncOnboardingBannerUi();
    if (!state.appStarted) {
      state.appStarted = true;
      updateDipteraLink();
      switchView(state.view, { replaceHistory: true });
    }
    for (const fn of bridgeAuthListeners) { try { fn(state.currentUser); } catch {} }
  }

  async function init() {
    bindEvents();
    try {
      const me = await apiFetch('/api/auth/me');
      const authEnabled = Boolean(me?.authEnabled);
      if (authEnabled && !me?.authenticated) {
        setAuthUiState(null, true);
        return;
      }
      setAuthUiState(me?.user || null, authEnabled);
      await startAppSession();
    } catch {
      if (state.authEnabled) {
        setAuthUiState(null, true);
      } else {
        setAuthUiState(null, false);
        await startAppSession();
      }
    }
  }

  init();
})();
