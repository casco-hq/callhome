import {
  buildInstallSnippets,
  buildTraceTableHtml,
  copyText,
  resolveApiBase,
  resolveDisplayMcpUrl,
  SAMPLE_TRACES,
} from './trace-view.js';

const DEFAULT_API_BASE = resolveApiBase();
const DISPLAY_MCP_URL = resolveDisplayMcpUrl();
const INSTALL_SNIPPETS = buildInstallSnippets(DISPLAY_MCP_URL);

const state = {
  client: 'claude',
  filter: 'all',
  liveInbox: null,
  interactions: [...SAMPLE_TRACES],
  expandedId: null,
  detailsCache: new Map(),
  streamAbort: null,
};

const els = {
  endpointHint: document.getElementById('mcp-endpoint-hint'),
  installCode: document.getElementById('install-code'),
  copyInstallBtn: document.getElementById('copy-install-btn'),
  createInboxBtn: document.getElementById('create-inbox-btn'),
  liveDrawer: document.getElementById('live-drawer'),
  liveInboxTitle: document.getElementById('live-inbox-title'),
  sseDot: document.getElementById('sse-dot'),
  liveHttpsUrl: document.getElementById('live-https-url'),
  liveDnsHost: document.getElementById('live-dns-host'),
  livePathUrl: document.getElementById('live-path-url'),
  liveSecretToken: document.getElementById('live-secret-token'),
  liveExpiresMeta: document.getElementById('live-expires-meta'),
  liveError: document.getElementById('live-error'),
  sendTestHitBtn: document.getElementById('send-test-hit-btn'),
  copyCurlBtn: document.getElementById('copy-curl-btn'),
  copyDigBtn: document.getElementById('copy-dig-btn'),
  deleteInboxBtn: document.getElementById('delete-inbox-btn'),
  traceModeDot: document.getElementById('trace-mode-dot'),
  traceModeLabel: document.getElementById('trace-mode-label'),
  traceTbody: document.getElementById('trace-tbody'),
  busCaptureDomain: document.getElementById('bus-capture-domain'),
  busNodes: [
    document.getElementById('bus-node-1'),
    document.getElementById('bus-node-2'),
    document.getElementById('bus-node-3'),
  ],
  busWires: [document.getElementById('bus-wire-1'), document.getElementById('bus-wire-2')],
};

function setError(msg) {
  if (!msg) {
    els.liveError.hidden = true;
    els.liveError.textContent = '';
    return;
  }
  els.liveError.hidden = false;
  els.liveError.textContent = msg;
}

function renderInstallTab() {
  els.installCode.textContent = INSTALL_SNIPPETS[state.client];
  els.installCode.setAttribute('aria-labelledby', `tab-${state.client}`);
  document.querySelectorAll('.install-tab').forEach((tab) => {
    tab.setAttribute('aria-selected', String(tab.dataset.client === state.client));
  });
}

function renderTraceTable(flashId) {
  const focusedRow = document.activeElement?.closest?.('.trace-row');
  const focusedId = focusedRow?.dataset.id;
  els.traceTbody.innerHTML = buildTraceTableHtml(state, flashId);
  if (focusedId !== undefined) {
    els.traceTbody.querySelector(`.trace-row[data-id="${CSS.escape(focusedId)}"]`)?.focus();
  }
}

function pulseSignalBus() {
  const seq = [
    () => {
      els.busNodes[0]?.classList.add('is-active');
    },
    () => {
      els.busWires[0]?.classList.add('is-pulsing');
    },
    () => {
      els.busNodes[1]?.classList.add('is-active');
    },
    () => {
      els.busWires[1]?.classList.add('is-pulsing');
    },
    () => {
      els.busNodes[2]?.classList.add('is-active');
    },
  ];
  seq.forEach((stepFn, idx) => {
    setTimeout(stepFn, idx * 90);
  });
  setTimeout(() => {
    els.busNodes.forEach((node) => {
      node?.classList.remove('is-active');
    });
    els.busWires.forEach((wire) => {
      wire?.classList.remove('is-pulsing');
    });
  }, 1100);
}

async function toggleRowDetail(id) {
  if (state.expandedId === id) {
    state.expandedId = null;
    renderTraceTable();
    return;
  }
  state.expandedId = id;
  renderTraceTable();

  const interaction = state.interactions.find((item) => item.id === id);
  if (!interaction || interaction.sample || state.detailsCache.has(id) || !state.liveInbox) {
    return;
  }
  try {
    const res = await fetch(
      `${DEFAULT_API_BASE}/v1/inboxes/${encodeURIComponent(state.liveInbox.inbox_id)}/interactions/${encodeURIComponent(id)}?include_raw_wire=true`,
      {
        headers: { Authorization: `Bearer ${state.liveInbox.secret_token}` },
      },
    );
    if (res.ok) {
      const detail = await res.json();
      state.detailsCache.set(id, detail);
      renderTraceTable();
    }
  } catch {
    // Keep summary visible if detail fetch fails.
  }
}

function processSseFrame(frame) {
  const dataLines = frame
    .split('\n')
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).trim());
  if (dataLines.length === 0) {
    return;
  }
  try {
    const ev = JSON.parse(dataLines.join('\n'));
    if (!state.interactions.some((existing) => existing.id === ev.id)) {
      state.interactions = [ev, ...state.interactions].slice(0, 50);
      pulseSignalBus();
      renderTraceTable(ev.id);
    }
  } catch {
    // Ignore heartbeat or malformed frames.
  }
}

async function connectLiveStream(inbox) {
  if (state.streamAbort) {
    state.streamAbort.abort();
  }
  const ctrl = new AbortController();
  state.streamAbort = ctrl;

  try {
    const res = await fetch(`${DEFAULT_API_BASE}/v1/inboxes/${encodeURIComponent(inbox.inbox_id)}/stream`, {
      headers: { Authorization: `Bearer ${inbox.secret_token}` },
      signal: ctrl.signal,
    });
    if (!res.ok || !res.body) {
      throw new Error(`Stream error (${res.status})`);
    }
    els.sseDot.classList.add('connected');
    els.traceModeDot.classList.add('connected');
    els.traceModeLabel.textContent = `LIVE SSE CONNECTED · INBOX ${inbox.inbox_id}`;

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const frames = buffer.split('\n\n');
      buffer = frames.pop() || '';
      for (const frame of frames) {
        processSseFrame(frame);
      }
    }
  } catch (err) {
    if (err.name !== 'AbortError') {
      els.sseDot.classList.remove('connected');
      setError(`SSE stream disconnected (${err.message}). Refresh or create a new inbox to reconnect.`);
    }
  }
}

async function createLiveInbox() {
  setError('');
  els.createInboxBtn.disabled = true;
  els.createInboxBtn.textContent = 'Creating live inbox...';
  try {
    const res = await fetch(`${DEFAULT_API_BASE}/v1/inboxes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        label: 'web-demo',
        ttl_seconds: 1800,
        redact_sensitive_headers: true,
      }),
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      throw new Error(errBody.error || `HTTP ${res.status}`);
    }
    const inbox = await res.json();
    state.liveInbox = inbox;
    state.interactions = [];
    state.expandedId = null;
    state.detailsCache.clear();

    const captureDomain = inbox.dns_host.split('.').slice(1).join('.');
    els.busCaptureDomain.textContent = `(*.${captureDomain})`;
    els.liveInboxTitle.textContent = `LIVE INBOX · ${inbox.inbox_id}`;
    els.liveHttpsUrl.textContent = inbox.https_url;
    els.liveDnsHost.textContent = inbox.dns_host;
    els.livePathUrl.textContent = inbox.path_url;
    els.liveSecretToken.textContent = inbox.secret_token;
    els.liveExpiresMeta.textContent = `Expires ${new Date(inbox.expires_at).toLocaleTimeString()} · redact_sensitive_headers=true`;
    els.liveDrawer.hidden = false;

    renderTraceTable();
    pulseSignalBus();
    void connectLiveStream(inbox);
  } catch (err) {
    setError(`Could not reach ${DEFAULT_API_BASE}/v1/inboxes: ${err.message}`);
  } finally {
    els.createInboxBtn.disabled = false;
    els.createInboxBtn.textContent = state.liveInbox ? 'Create another inbox' : 'Create live inbox';
  }
}

async function sendTestHit() {
  if (!state.liveInbox) {
    return;
  }
  setError('');
  els.sendTestHitBtn.disabled = true;
  els.sendTestHitBtn.textContent = 'Sending...';
  try {
    const target = `${state.liveInbox.https_url}demo-hit?from=callhome-site`;
    // Capture plane intentionally omits permissive CORS headers, so no-cors sends a real HTTPS hit cleanly.
    await fetch(target, {
      method: 'POST',
      mode: 'no-cors',
      body: JSON.stringify({ source: 'callhome.dev', sent_at: new Date().toISOString() }),
    });
  } catch (err) {
    setError(`Browser test hit blocked: ${err.message}. Use Copy curl or Copy dig instead.`);
  } finally {
    setTimeout(() => {
      els.sendTestHitBtn.disabled = false;
      els.sendTestHitBtn.textContent = 'Send test HTTPS hit';
    }, 400);
  }
}

async function deleteLiveInbox() {
  if (!state.liveInbox) {
    return;
  }
  const inbox = state.liveInbox;
  if (state.streamAbort) {
    state.streamAbort.abort();
    state.streamAbort = null;
  }
  try {
    await fetch(`${DEFAULT_API_BASE}/v1/inboxes/${encodeURIComponent(inbox.inbox_id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${inbox.secret_token}` },
    });
  } catch {
    // Best-effort purge.
  }
  state.liveInbox = null;
  state.interactions = [...SAMPLE_TRACES];
  state.expandedId = null;
  state.detailsCache.clear();
  els.liveDrawer.hidden = true;
  els.sseDot.classList.remove('connected');
  els.traceModeDot.classList.remove('connected');
  els.traceModeLabel.textContent = 'SAMPLE TRACE (CLICK "CREATE LIVE INBOX" FOR REAL CAPTURE)';
  els.createInboxBtn.textContent = 'Create live inbox';
  renderTraceTable();
}

function wireEvents() {
  els.endpointHint.textContent = DISPLAY_MCP_URL;
  renderInstallTab();
  renderTraceTable();

  document.querySelectorAll('.install-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.client = tab.dataset.client;
      renderInstallTab();
    });
  });

  els.copyInstallBtn.addEventListener('click', () => {
    void copyText(INSTALL_SNIPPETS[state.client], els.copyInstallBtn);
  });

  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (target) {
        void copyText(target.textContent.trim(), btn);
      }
    });
  });

  document.querySelectorAll('.filter-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.filter = chip.dataset.filter;
      document.querySelectorAll('.filter-chip').forEach((otherChip) => {
        otherChip.setAttribute('aria-pressed', String(otherChip === chip));
      });
      renderTraceTable();
    });
  });

  els.traceTbody.addEventListener('click', (clickEvent) => {
    const row = clickEvent.target.closest('.trace-row');
    if (row) {
      void toggleRowDetail(row.dataset.id);
    }
  });

  els.traceTbody.addEventListener('keydown', (keyEvent) => {
    if (keyEvent.key === 'Enter' || keyEvent.key === ' ') {
      const row = keyEvent.target.closest('.trace-row');
      if (row) {
        keyEvent.preventDefault();
        void toggleRowDetail(row.dataset.id);
      }
    }
  });

  els.createInboxBtn.addEventListener('click', createLiveInbox);
  els.sendTestHitBtn.addEventListener('click', sendTestHit);
  els.deleteInboxBtn.addEventListener('click', deleteLiveInbox);

  els.copyCurlBtn.addEventListener('click', () => {
    if (!state.liveInbox) {
      return;
    }
    const cmd = `curl -X POST "${state.liveInbox.https_url}webhook" -H "Content-Type: application/json" -d '{"hello":"callhome"}'`;
    void copyText(cmd, els.copyCurlBtn);
  });

  els.copyDigBtn.addEventListener('click', () => {
    if (!state.liveInbox) {
      return;
    }
    const cmd = `dig +short A probe.${state.liveInbox.dns_host}`;
    void copyText(cmd, els.copyDigBtn);
  });

  setInterval(() => {
    if (!state.expandedId && state.interactions.length > 0) {
      renderTraceTable();
    }
  }, 5000);
}

wireEvents();
