export function resolveApiBase() {
  if (window.location.protocol === 'https:' || window.location.protocol === 'http:') {
    return window.location.origin;
  }
  return 'https://callhome.dev';
}

export function resolveDisplayMcpUrl() {
  if (window.location.protocol === 'https:') {
    const host = window.location.hostname;
    if (host.startsWith('mcp.')) {
      return window.location.origin;
    }
    const apex = host.replace(/^www\./, '');
    return `https://mcp.${apex}`;
  }
  return 'https://mcp.callhome.dev';
}

export function buildInstallSnippets(displayMcpUrl) {
  return {
    claude: `claude mcp add --transport http callhome ${displayMcpUrl}`,
    cursor: JSON.stringify(
      {
        mcpServers: {
          callhome: {
            url: displayMcpUrl,
          },
        },
      },
      null,
      2,
    ),
    codex: `[mcp_servers.callhome]\nurl = "${displayMcpUrl}"`,
    antigravity: JSON.stringify(
      {
        mcpServers: {
          callhome: {
            serverUrl: displayMcpUrl,
          },
        },
      },
      null,
      2,
    ),
  };
}

export async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    document.execCommand('copy');
    textarea.remove();
  }
  if (!btn) {
    return;
  }
  const original = btn.dataset.copied === 'true' ? btn.dataset.label : btn.textContent;
  btn.dataset.label = original;
  clearTimeout(Number(btn.dataset.copyTimer));
  btn.dataset.copied = 'true';
  btn.textContent = 'Copied';
  btn.dataset.copyTimer = String(
    setTimeout(() => {
      delete btn.dataset.copied;
      btn.textContent = original;
    }, 1500),
  );
}

export const SAMPLE_TRACES = [
  {
    id: 'sample_1',
    seq: 3,
    sample: true,
    protocol: 'https',
    label: 'avatar-fetch',
    received_at: new Date(Date.now() - 2000).toISOString(),
    source: { ip: '54.210.12.34', asn: 'AS14618', org: 'Amazon.com, Inc.', cloud: 'aws' },
    http: {
      method: 'POST',
      host: 'avatar-fetch--d9txem6z8krxq09fkb0c.cbrecv.net',
      path: '/webhook',
      content_type: 'application/json',
      user_agent: 'Go-http-client/1.1',
      body_bytes: 28,
      body_preview: '{"event":"avatar.sync"}',
    },
    tls: {
      sni: 'avatar-fetch--d9txem6z8krxq09fkb0c.cbrecv.net',
      version: 'TLS1.3',
      alpn: 'http/1.1',
      ja4: 't13d1312h2_f57a46bbacb6_f50d94e863eb',
    },
    sampleDetail: {
      headers: [
        { name: 'Host', value: 'avatar-fetch--d9txem6z8krxq09fkb0c.cbrecv.net' },
        { name: 'Content-Type', value: 'application/json' },
        { name: 'Authorization', value: 'redacted:sha256:9f4a21c8b0e3d117' },
        { name: 'User-Agent', value: 'Go-http-client/1.1' },
      ],
      body_slice: '{\n  "event": "avatar.sync"\n}',
    },
  },
  {
    id: 'sample_2',
    seq: 2,
    sample: true,
    protocol: 'dns',
    label: 'egress-check',
    received_at: new Date(Date.now() - 6000).toISOString(),
    source: { ip: '172.217.34.11', cloud: 'google:dns' },
    dns: {
      qname: 'egress-check.d9txem6z8krxq09fkb0c.cbrecv.net',
      qtype: 'A',
      rcode: 'NOERROR',
      transport: 'udp',
    },
    sampleDetail: {
      raw_dns_query:
        ';; QUESTION SECTION:\n;egress-check.d9txem6z8krxq09fkb0c.cbrecv.net. IN A\n\n;; ANSWER SECTION:\negress-check.d9txem6z8krxq09fkb0c.cbrecv.net. 5 IN A 198.51.100.42',
    },
  },
  {
    id: 'sample_3',
    seq: 1,
    sample: true,
    protocol: 'http',
    label: 'pdf-render',
    received_at: new Date(Date.now() - 12000).toISOString(),
    source: { ip: '198.51.100.14' },
    http: {
      method: 'GET',
      host: 'pdf-render--d9txem6z8krxq09fkb0c.cbrecv.net',
      path: '/logo.png',
      user_agent: 'HeadlessChrome/131.0',
      body_bytes: 0,
    },
    sampleDetail: {
      headers: [
        { name: 'Host', value: 'pdf-render--d9txem6z8krxq09fkb0c.cbrecv.net' },
        { name: 'User-Agent', value: 'HeadlessChrome/131.0' },
        { name: 'Accept', value: 'image/avif,image/webp,image/png,*/*' },
      ],
      body_slice: '(empty body)',
    },
  },
];

export function formatRelativeTime(iso) {
  const diffSec = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 2) {
    return 'just now';
  }
  if (diffSec < 60) {
    return `${diffSec}s ago`;
  }
  const mins = Math.floor(diffSec / 60);
  return `${mins}m ago`;
}

export function formatTargetCell(interaction) {
  if (interaction.protocol === 'dns' && interaction.dns) {
    return `${interaction.dns.qtype} ${interaction.dns.qname}`;
  }
  if (interaction.http) {
    const labelPrefix = interaction.label ? `[${interaction.label}] ` : '';
    return `${labelPrefix}${interaction.http.method} ${interaction.http.path}`;
  }
  return interaction.id;
}

export function formatDetailCell(interaction) {
  if (interaction.protocol === 'dns' && interaction.dns) {
    const src = interaction.source?.ip ? ` · ${interaction.source.ip}` : '';
    const cloud = interaction.source?.cloud ? ` (${interaction.source.cloud})` : '';
    return `${interaction.dns.rcode} (${interaction.dns.transport.toUpperCase()})${src}${cloud}`;
  }
  if (interaction.tls?.ja4) {
    return `JA4 ${interaction.tls.ja4} · ${interaction.source?.ip || ''}`;
  }
  if (interaction.http) {
    const size = interaction.http.body_bytes ? `${interaction.http.body_bytes} B` : '0 B';
    return `${size} · ${interaction.http.user_agent || interaction.source?.ip || ''}`;
  }
  return interaction.source?.ip || '';
}

export function escapeHtml(str) {
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderExpandedDetailRow(interaction, cached) {
  if (!cached) {
    return `
      <tr class="trace-detail-row">
        <td colspan="5"><div class="empty-trace">Loading interaction details...</div></td>
      </tr>
    `;
  }
  const leftHeading = interaction.protocol === 'dns' ? 'DNS Packet' : 'Wire Headers';
  const leftContent =
    interaction.protocol === 'dns'
      ? cached.raw_dns_query || JSON.stringify(interaction.dns, null, 2)
      : (cached.headers || []).map((header) => `${header.name}: ${header.value}`).join('\n') || '(no headers)';

  const rightHeading = interaction.protocol === 'dns' ? 'Summary JSON' : 'Body / TLS Telemetry';
  const rightContent =
    interaction.protocol === 'dns'
      ? JSON.stringify(interaction, null, 2)
      : cached.body_slice || (cached.parsed_json ? JSON.stringify(cached.parsed_json, null, 2) : '(empty body)');

  return `
    <tr class="trace-detail-row">
      <td colspan="5">
        <div class="trace-detail-box">
          <div class="detail-block">
            <h4>${escapeHtml(leftHeading)}</h4>
            <pre class="detail-pre">${escapeHtml(leftContent)}</pre>
          </div>
          <div class="detail-block">
            <h4>${escapeHtml(rightHeading)}</h4>
            <pre class="detail-pre">${escapeHtml(rightContent)}</pre>
          </div>
        </div>
      </td>
    </tr>
  `;
}

export function buildTraceTableHtml(state, flashId) {
  const filtered = state.interactions.filter(
    (interaction) => state.filter === 'all' || interaction.protocol === state.filter,
  );

  if (filtered.length === 0) {
    const emptyMsg = state.liveInbox
      ? 'Listening via SSE. Click "Send test HTTPS hit" or run curl/dig against your live inbox.'
      : 'No interactions match this protocol filter.';
    return `<tr><td colspan="5" class="empty-trace">${emptyMsg}</td></tr>`;
  }

  const rows = [];
  for (const interaction of filtered) {
    const isSample = Boolean(interaction.sample);
    const isExpanded = state.expandedId === interaction.id;
    const statusHtml = isSample
      ? `<span class="status-cell sample"><span class="hero-meta-dot"></span>SAMPLE</span>`
      : `<span class="status-cell live"><span class="pulse-dot"></span>LIVE #${escapeHtml(interaction.seq)}</span>`;

    rows.push(`
      <tr class="trace-row ${flashId === interaction.id ? 'is-new' : ''}" data-id="${escapeHtml(interaction.id)}" tabindex="0" aria-expanded="${isExpanded}">
        <td>${statusHtml}</td>
        <td><span class="proto-pill ${escapeHtml(interaction.protocol)}">${escapeHtml(interaction.protocol)}</span></td>
        <td class="mono-cell">${escapeHtml(formatTargetCell(interaction))}</td>
        <td class="mono-cell muted-cell">${escapeHtml(formatDetailCell(interaction))}</td>
        <td class="time-cell tabular">${escapeHtml(formatRelativeTime(interaction.received_at))}</td>
      </tr>
    `);

    if (isExpanded) {
      const cached = state.detailsCache.get(interaction.id) || interaction.sampleDetail;
      rows.push(renderExpandedDetailRow(interaction, cached));
    }
  }
  return rows.join('');
}
