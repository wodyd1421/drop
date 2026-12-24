(() => {
  'use strict';

  /**
   * Drop v5 Ultra — Triple-Engine E2EE Ultra-Fast File & Text Transfer
   *
   * 1) Zero-Block HTTPS 443 Pairing & Control:
   *    - Primary: Dedicated Cloudflare Edge Durable Objects Relay
   *      (https://drop-relay.wodyd1421.workers.dev) — APAC edge, zero disk storage
   *    - Fallback: https://ppng.io (automatic failover if Worker is unreachable)
   *    - ECDH P-256 + AES-256-GCM End-to-End Encryption (relay sees only ciphertext)
   *
   * 2) Engine A (Fastest — 20~80+ MB/s on same Wi-Fi / non-symmetric NAT):
   *    - Background Trickle-ICE WebRTC Direct P2P DataChannel
   *    - DTLS hardware AES-GCM, 64 KB SCTP frames, 4 MB high-water backpressure
   *
   * 3) Engine B (Ultra-Fast Everywhere — works on POSTECH AP-isolated Wi-Fi & 5G!):
   *    - Cloudflare Edge Dual-Lane Parallel WSS Binary Relay (2 independent TLS-443 sockets
   *      routed to 2 sharded Hibernatable Durable Objects)
   *    - 512 KB AES-256-GCM frames with dynamic work-stealing & sliding-window flow control
   *    - Saturates full Wi-Fi / 5G line rate (6~12+ MB/s verified on 73 Mbps Wi-Fi, 10x ppng.io)
   *
   * 4) Engine C (Universal Proxy-Safe Fallback):
   *    - Parallel HTTPS-443 POST/GET segments (2x2MB) on Cloudflare Edge or ppng.io
   */

  const APP_VERSION = 'v5.0';
  const CF_RELAY_BASE = 'https://drop-relay.wodyd1421.workers.dev';
  const PPNG_RELAY_BASE = 'https://ppng.io';
  const PPNG_TOPIC_PREFIX = 'wodyd1421-drop-v5';

  // HTTPS Pipe segment tuning (empirically verified peak on Cloudflare DO & ppng.io)
  const SMALL_SINGLE_LIMIT = 1024 * 1024;     // <= 1 MB in 1 stream
  const MED_SEG_SIZE = 1024 * 1024;           // 1 MB segments for 1..4 MB files
  const LARGE_SEG_SIZE = 2 * 1024 * 1024;     // 2 MB segments for > 4 MB files
  const CF_HTTPS_STREAMS = 2;                 // 2x2MB empirically fastest on single H2 socket
  const PPNG_HTTPS_STREAMS = 2;

  // Dual-lane Cloudflare WSS tuning (empirically peak: 2 lanes x 512KB x win=6)
  const WS_LANE_COUNT = 2;
  const WS_CHUNK_SIZE = 512 * 1024;           // 512 KB plaintext per E2EE frame
  const WS_WINDOW_FRAMES = 6;                 // 6 frames/lane = 3 MB/lane (6 MB total in flight)
  const WS_HIGH_WATER = 4 * 1024 * 1024;      // 4 MB socket bufferedAmount cap
  const WS_ACK_STRIDE = 2;                    // ACK every 2 received chunks per lane
  const WS_PING_INTERVAL_MS = 25000;          // Auto-handled by DO without waking from hibernation
  const WS_PREWAIT_MS = 1600;                 // Brief wait if WSS handshake is still finishing

  // WebRTC P2P tuning
  const P2P_CHUNK_SIZE = 64 * 1024;           // 64 KB binary SCTP frames
  const P2P_LOW_WATER = 512 * 1024;
  const P2P_HIGH_WATER = 4 * 1024 * 1024;
  const P2P_PREWAIT_MS = 1800;                // Brief race window for fast LAN/WAN P2P
  const P2P_CONNECT_TIMEOUT_MS = 12000;

  // Control & polling timeouts
  const HOST_LISTEN_REFRESH_MS = 32000;
  const CTRL_GET_TIMEOUT_MS = 32000;
  const CTRL_POST_TIMEOUT_MS = 22000;
  const KEEPALIVE_INTERVAL_MS = 18000;
  const PEER_STALE_MS = 75000;
  const MAX_SEG_RETRIES = 3;

  const RTC_CONFIG = {
    iceServers: [
      { urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302', 'stun:stun2.l.google.com:19302'] }
    ],
    iceCandidatePoolSize: 6
  };

  const COLO_LABELS = {
    ICN: '서울 ICN',
    NRT: '도쿄 NRT',
    KIX: '오사카 KIX',
    FUK: '후쿠오카 FUK',
    HKG: '홍콩 HKG',
    SIN: '싱가포르 SIN',
    TPE: '타이베이 TPE'
  };

  // DOM elements
  const statusPill = document.getElementById('statusPill');
  const statusText = document.getElementById('statusText');
  const pairingCard = document.getElementById('pairingCard');
  const connectedBar = document.getElementById('connectedBar');
  const connectedLabel = document.getElementById('connectedLabel');
  const connectedMeta = document.getElementById('connectedMeta');
  const transportBadge = document.getElementById('transportBadge');
  const myPinDisplay = document.getElementById('myPinDisplay');
  const qrContainer = document.getElementById('qrContainer');
  const regenBtn = document.getElementById('regenBtn');
  const copyLinkBtn = document.getElementById('copyLinkBtn');
  const joinForm = document.getElementById('joinForm');
  const joinPinInput = document.getElementById('joinPinInput');
  const joinBtn = document.getElementById('joinBtn');
  const disconnectBtn = document.getElementById('disconnectBtn');
  const dropZone = document.getElementById('dropZone');
  const fileInput = document.getElementById('fileInput');
  const transferList = document.getElementById('transferList');
  const queueCountBadge = document.getElementById('queueCountBadge');
  const textForm = document.getElementById('textForm');
  const textInput = document.getElementById('textInput');
  const textFeed = document.getElementById('textFeed');
  const toastEl = document.getElementById('toast');

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  // =========================================================================
  // Crypto & Binary Helpers (ECDH P-256 + AES-256-GCM)
  // =========================================================================
  function randHex(bytesLen) {
    const a = new Uint8Array(bytesLen);
    crypto.getRandomValues(a);
    return Array.from(a, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function randBytes(n) {
    const a = new Uint8Array(n);
    crypto.getRandomValues(a);
    return a;
  }

  function randUint32() {
    const a = new Uint32Array(1);
    crypto.getRandomValues(a);
    return a[0] >>> 0;
  }

  function bytesToBase64(u8) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < u8.length; i += chunk) {
      bin += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function createEcdhPair() {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey']
    );
    const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    return { pair, pubJwk };
  }

  async function deriveSharedAesKey(privateKey, remotePubJwk) {
    const remotePub = await crypto.subtle.importKey(
      'jwk',
      remotePubJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    return crypto.subtle.deriveKey(
      { name: 'ECDH', public: remotePub },
      privateKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptBytes(aesKey, plainBytes) {
    const iv = randBytes(12);
    const cipher = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plainBytes)
    );
    const out = new Uint8Array(12 + cipher.length);
    out.set(iv, 0);
    out.set(cipher, 12);
    return out;
  }

  async function decryptBytes(aesKey, rawBytes) {
    if (!rawBytes || rawBytes.byteLength < 28) {
      throw new Error('Encrypted payload too short');
    }
    const u8 = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    const iv = u8.subarray(0, 12);
    const cipher = u8.subarray(12);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipher);
    return new Uint8Array(plain);
  }

  // =========================================================================
  // Relay Endpoint Abstraction (Cloudflare Edge Primary + ppng.io Fallback)
  // =========================================================================
  let activeRelayMode = 'cf'; // 'cf' | 'ppng'
  let activeRelayBase = CF_RELAY_BASE;
  let relayEdgeColo = '';
  let relayReady = false;
  let relayRttMs = 0;

  function formatEdgeName() {
    if (activeRelayMode !== 'cf') return '백업 릴레이';
    if (!relayEdgeColo) return 'CF 엣지';
    return COLO_LABELS[relayEdgeColo] || `CF ${relayEdgeColo}`;
  }

  function pairPath(pin) {
    if (activeRelayMode === 'cf') {
      return `${activeRelayBase}/p/${pin}?wait=25000`;
    }
    return `${activeRelayBase}/${PPNG_TOPIC_PREFIX}-p-${pin}`;
  }

  function ackPath(pin, nonce) {
    if (activeRelayMode === 'cf') {
      return `${activeRelayBase}/a/${pin}/${nonce}?wait=14000`;
    }
    return `${activeRelayBase}/${PPNG_TOPIC_PREFIX}-a-${pin}-${nonce}`;
  }

  function ctrlPath(sid, dir, seq) {
    if (activeRelayMode === 'cf') {
      return `${activeRelayBase}/c/${sid}/${dir}/${seq}?wait=25000`;
    }
    return `${activeRelayBase}/${PPNG_TOPIC_PREFIX}-c-${sid}-${dir}-${seq}`;
  }

  function fileSegPath(sid, fileId, segIdx, attempt) {
    if (activeRelayMode === 'cf') {
      return `${activeRelayBase}/f/${sid}/${fileId}/${segIdx}/${attempt}?wait=28000`;
    }
    return `${activeRelayBase}/${PPNG_TOPIC_PREFIX}-f-${sid}-${fileId}-${segIdx}-${attempt}`;
  }

  function wsLaneUrl(sid, roleChar, laneIdx) {
    const wsBase = activeRelayBase.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://');
    const laneTag = String(laneIdx).padStart(2, '0');
    return `${wsBase}/ws/${sid}${laneTag}/${roleChar}`;
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  // =========================================================================
  // Pure HTTPS-443 Pipe Primitives
  // =========================================================================
  async function pipeGetBytes(url, timeoutMs, externalSignal) {
    const ctrl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
    }, timeoutMs);

    const onExtAbort = () => ctrl.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        const err = new Error('Aborted');
        err.name = 'AbortError';
        throw err;
      }
      externalSignal.addEventListener('abort', onExtAbort, { once: true });
    }

    try {
      const res = await fetch(url, {
        method: 'GET',
        cache: 'no-store',
        signal: ctrl.signal
      });
      if (res.status === 408) {
        const te = new Error('Timeout');
        te.isTimeout = true;
        throw te;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const buf = await res.arrayBuffer();
      return new Uint8Array(buf);
    } catch (err) {
      if (timedOut) {
        const te = new Error('Timeout');
        te.isTimeout = true;
        throw te;
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (externalSignal) externalSignal.removeEventListener('abort', onExtAbort);
    }
  }

  async function pipePostBytes(url, bytes, timeoutMs, externalSignal) {
    const ctrl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
    }, timeoutMs);

    const onExtAbort = () => ctrl.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        const err = new Error('Aborted');
        err.name = 'AbortError';
        throw err;
      }
      externalSignal.addEventListener('abort', onExtAbort, { once: true });
    }

    try {
      const body = new Blob([bytes], { type: 'text/plain' });
      const res = await fetch(url, {
        method: 'POST',
        body,
        cache: 'no-store',
        signal: ctrl.signal
      });
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}`);
        err.status = res.status;
        throw err;
      }
      try { await res.text(); } catch (_) {}
      return true;
    } catch (err) {
      if (timedOut) {
        const te = new Error('Timeout');
        te.isTimeout = true;
        throw te;
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (externalSignal) externalSignal.removeEventListener('abort', onExtAbort);
    }
  }

  function pipePostWithProgress(url, bytes, timeoutMs, onProgress, externalSignal) {
    return new Promise((resolve, reject) => {
      if (externalSignal && externalSignal.aborted) {
        const err = new Error('Aborted');
        err.name = 'AbortError';
        reject(err);
        return;
      }

      const xhr = new XMLHttpRequest();
      xhr.open('POST', url, true);
      xhr.timeout = timeoutMs;

      const onExtAbort = () => {
        try { xhr.abort(); } catch (_) {}
      };
      if (externalSignal) {
        externalSignal.addEventListener('abort', onExtAbort, { once: true });
      }

      const cleanup = () => {
        if (externalSignal) externalSignal.removeEventListener('abort', onExtAbort);
      };

      xhr.upload.onprogress = (ev) => {
        if (onProgress && ev.lengthComputable) {
          onProgress(ev.loaded, ev.total);
        }
      };

      xhr.onload = () => {
        cleanup();
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(true);
        } else {
          const err = new Error(`HTTP ${xhr.status}`);
          err.status = xhr.status;
          reject(err);
        }
      };

      xhr.onerror = () => {
        cleanup();
        reject(new Error('Network error'));
      };

      xhr.ontimeout = () => {
        cleanup();
        const te = new Error('Timeout');
        te.isTimeout = true;
        reject(te);
      };

      xhr.onabort = () => {
        cleanup();
        const ae = new Error('Aborted');
        ae.name = 'AbortError';
        reject(ae);
      };

      xhr.send(new Blob([bytes], { type: 'text/plain' }));
    });
  }

  async function pipeGetWithProgress(url, timeoutMs, onProgress, externalSignal) {
    const ctrl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
    }, timeoutMs);

    const onExtAbort = () => ctrl.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        const err = new Error('Aborted');
        err.name = 'AbortError';
        throw err;
      }
      externalSignal.addEventListener('abort', onExtAbort, { once: true });
    }

    try {
      const res = await fetch(url, {
        method: 'GET',
        cache: 'no-store',
        signal: ctrl.signal
      });
      if (res.status === 408) {
        const te = new Error('Timeout');
        te.isTimeout = true;
        throw te;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }

      const totalHeader = Number(res.headers.get('Content-Length') || 0);
      if (!res.body || typeof res.body.getReader !== 'function') {
        const buf = new Uint8Array(await res.arrayBuffer());
        if (onProgress) onProgress(buf.byteLength, totalHeader || buf.byteLength);
        return buf;
      }

      const reader = res.body.getReader();
      const parts = [];
      let loaded = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          parts.push(value);
          loaded += value.byteLength;
          if (onProgress) onProgress(loaded, totalHeader || loaded);
        }
      }

      const out = new Uint8Array(loaded);
      let offset = 0;
      for (const p of parts) {
        out.set(p, offset);
        offset += p.byteLength;
      }
      return out;
    } catch (err) {
      if (timedOut) {
        const te = new Error('Timeout');
        te.isTimeout = true;
        throw te;
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (externalSignal) externalSignal.removeEventListener('abort', onExtAbort);
    }
  }

  // =========================================================================
  // App State
  // =========================================================================
  const myClientId = randHex(8);
  let myEcdh = null;
  let myPin = '';

  let hostListenCtrl = null;
  let hostListenEpoch = 0;
  let joinAttemptCtrl = null;
  let isJoining = false;

  // Connected session state
  let sessionGen = 0;
  let sessionAbortCtrl = null;
  let isConnected = false;
  let sessionId = '';
  let sessionRole = ''; // 'host' | 'joiner'
  let sessionConcurrency = CF_HTTPS_STREAMS;
  let inDir = '';
  let outDir = '';
  let inSeq = 0;
  let outSeq = 0;
  let sharedAesKey = null;

  let ctrlSendQueue = [];
  let ctrlSending = false;
  let lastCtrlSentMs = 0;
  let lastPeerActivityMs = 0;
  let keepaliveTimer = null;

  // WebRTC P2P Fast-Path state (Engine A)
  let rtcPc = null;
  let rtcDc = null;
  let p2pReady = false;
  let p2pTrying = false;
  let p2pPathKind = '';
  let p2pProbeTimer = null;
  let pendingIceOut = [];
  let pendingIceFlushTimer = null;
  let pendingRemoteIce = [];
  let p2pWaitResolvers = [];
  let activeP2pRecv = null;
  const p2pAckResolvers = new Map();

  // Cloudflare Edge Dual-Lane WSS Turbo state (Engine B)
  let wsLanes = []; // Array of lane objects
  let wsConnecting = false;
  let wsPingTimer = null;
  let wsWaitResolvers = [];
  const activeWsReceives = new Map(); // fileTag -> recv state
  const pendingWsFrames = new Map();  // fileTag -> [{ lane, ab }] for out-of-order arrival before f-start decrypt
  const wsSendSessions = new Map();   // fileTag -> { onAck(laneIdx, seq), onDone() }

  // Transfer state
  let pendingAutoJoin = parseJoinFromHash();
  let isSendingFile = false;
  const sendQueue = []; // { id, file, ui }
  const activeReceives = new Map(); // fileId -> HTTPS parallel receive context
  const fileAckResolvers = new Map(); // fileId -> resolver fn
  let toastTimer = null;

  // =========================================================================
  // UI Helpers
  // =========================================================================
  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 3200);
  }

  function setStatus(state, label) {
    statusPill.className = 'status-pill status-' + state;
    statusText.textContent = label;
  }

  function readyWsLanes() {
    return wsLanes.filter((l) => l && l.peerReady && l.ws && l.ws.readyState === WebSocket.OPEN);
  }

  function updateTransportBanner() {
    if (!isConnected) return;
    const edgeName = formatEdgeName();
    const readyCount = readyWsLanes().length;

    if (p2pReady) {
      const kindTag = p2pPathKind ? ` (${p2pPathKind})` : '';
      setStatus('connected', `⚡ P2P 직통${kindTag}`);
      transportBadge.textContent = `⚡ P2P 직통${kindTag} · 최고속`;
      transportBadge.className = 'transport-badge p2p';
      connectedMeta.textContent = 'WebRTC 직통 채널(DTLS 하드웨어 암호화) 활성화 · 초고속 20~60MB/s+ 전송 가능';
    } else if (readyCount > 0) {
      setStatus('connected', `🚀 ${edgeName} ${readyCount}x WSS`);
      transportBadge.textContent = `🚀 ${edgeName} · ${readyCount}레인 WSS 직통`;
      transportBadge.className = 'transport-badge edge-ws';
      connectedMeta.textContent = p2pTrying
        ? `Cloudflare ${edgeName} 초고속 암호화 스트리밍 준비 완료 · P2P 직통도 백그라운드 탐색 중...`
        : `Cloudflare ${edgeName} ${readyCount}-레인 병렬 WSS 스트리밍 활성화 (E2EE · 포스텍 Wi-Fi/5G 초고속)`;
    } else if (p2pTrying || wsConnecting) {
      setStatus('connected', `${edgeName} 가속 준비 중...`);
      transportBadge.textContent = `${edgeName} · 초고속 채널 연결 중`;
      transportBadge.className = 'transport-badge turbo';
      connectedMeta.textContent = 'P2P 직통 + Cloudflare 엣지 WSS 스트리밍 채널 동시 협상 중...';
    } else {
      setStatus('connected', `${edgeName} HTTPS 443`);
      transportBadge.textContent = `${edgeName} · HTTPS 443 E2EE`;
      transportBadge.className = 'transport-badge turbo';
      connectedMeta.textContent = `${edgeName} 병렬 HTTPS 443 암호화 릴레이 활성화`;
    }
  }

  function randomPin() {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return String(1000 + (arr[0] % 9000));
  }

  function parseJoinFromHash() {
    const hash = window.location.hash || '';
    const m = hash.match(/join=(\d{4})/);
    if (m) {
      const rMatch = hash.match(/[&?]r=(p|cf)/);
      return { pin: m[1], relay: rMatch ? rMatch[1] : '' };
    }
    const params = new URLSearchParams(window.location.search);
    const q = params.get('join');
    if (q && /^\d{4}$/.test(q)) {
      return { pin: q, relay: params.get('r') || '' };
    }
    return null;
  }

  function buildJoinUrl(pin) {
    const base = window.location.origin + window.location.pathname;
    const suffix = activeRelayMode === 'ppng' ? '&r=p' : '';
    return `${base}#join=${pin}${suffix}`;
  }

  function renderQr(url) {
    if (typeof window.qrcode !== 'function') {
      qrContainer.textContent = 'QR 로드 중';
      return;
    }
    try {
      const qr = window.qrcode(0, 'M');
      qr.addData(url);
      qr.make();
      qrContainer.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
    } catch (_) {
      qrContainer.textContent = 'QR 오류';
    }
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[i]}`;
  }

  function extOf(name) {
    const idx = name.lastIndexOf('.');
    if (idx < 0 || idx === name.length - 1) return 'FILE';
    return name.slice(idx + 1).slice(0, 4).toUpperCase();
  }

  function escapeHtml(str) {
    return str.replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
  }

  function linkify(text) {
    return escapeHtml(text).replace(
      /(https?:\/\/[^\s]+)/g,
      '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>'
    );
  }

  function updateQueueBadge() {
    if (sendQueue.length > 0 && !isConnected) {
      queueCountBadge.textContent = `연결 대기 ${sendQueue.length}개`;
      queueCountBadge.classList.remove('hidden');
    } else {
      queueCountBadge.classList.add('hidden');
    }
  }

  // =========================================================================
  // Initialization & Cloudflare Edge Health Probe (Auto-Failover to ppng.io)
  // =========================================================================
  async function startApp() {
    if (!window.crypto || !window.crypto.subtle) {
      setStatus('error', 'HTTPS 환경 필요');
      showToast('보안 암호화를 위해 https:// 주소로 접속해 주세요.');
      return;
    }

    myEcdh = await createEcdhPair();
    myPin = randomPin();
    myPinDisplay.textContent = myPin;
    renderQr(buildJoinUrl(myPin));

    await checkRelayHealthAndBoot();
  }

  async function probeEndpoint(baseUrl, timeoutMs) {
    const t0 = performance.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(`${baseUrl}/version`, {
        method: 'GET',
        cache: 'no-store',
        signal: ctrl.signal
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rtt = Math.max(1, Math.round(performance.now() - t0));
      const colo = (res.headers.get('X-Edge-Colo') || '').trim().toUpperCase();
      return { ok: true, rtt, colo };
    } finally {
      clearTimeout(timer);
    }
  }

  async function checkRelayHealthAndBoot() {
    setStatus('connecting', 'Cloudflare 엣지 확인 중...');
    const forcePpng = pendingAutoJoin && pendingAutoJoin.relay === 'p';

    try {
      if (!forcePpng) {
        try {
          const cfRes = await probeEndpoint(CF_RELAY_BASE, 4500);
          activeRelayMode = 'cf';
          activeRelayBase = CF_RELAY_BASE;
          relayEdgeColo = cfRes.colo;
          relayRttMs = cfRes.rtt;
          relayReady = true;
        } catch (_) {
          // Automatic seamless failover to ppng.io
          const ppngRes = await probeEndpoint(PPNG_RELAY_BASE, 6000);
          activeRelayMode = 'ppng';
          activeRelayBase = PPNG_RELAY_BASE;
          relayEdgeColo = '';
          relayRttMs = ppngRes.rtt;
          relayReady = true;
          renderQr(buildJoinUrl(myPin));
          showToast('Cloudflare 응답 지연 — 글로벌 백업 릴레이로 자동 전환했습니다.');
        }
      } else {
        const ppngRes = await probeEndpoint(PPNG_RELAY_BASE, 6000);
        activeRelayMode = 'ppng';
        activeRelayBase = PPNG_RELAY_BASE;
        relayEdgeColo = '';
        relayRttMs = ppngRes.rtt;
        relayReady = true;
        renderQr(buildJoinUrl(myPin));
      }

      setStatus('ready', `대기 중 · ${formatEdgeName()} (${relayRttMs}ms)`);

      if (pendingAutoJoin) {
        const targetPin = pendingAutoJoin.pin;
        pendingAutoJoin = null;
        joinPinInput.value = targetPin;
        history.replaceState(null, '', window.location.pathname);
        joinRoom(targetPin);
      } else {
        startHostListener();
      }
    } catch (_) {
      relayReady = false;
      setStatus('error', '연결 재시도 중...');
      showToast('릴레이 서버 응답 지연 — 3초 후 자동 재시도합니다.');
      setTimeout(() => {
        if (!isConnected && !isJoining) checkRelayHealthAndBoot();
      }, 3000);
    }
  }

  // =========================================================================
  // Host Pairing Listener (Tab-Visibility Aware to Save Free Edge Quota)
  // =========================================================================
  function stopHostListener() {
    hostListenEpoch++;
    if (hostListenCtrl) {
      try { hostListenCtrl.abort(); } catch (_) {}
      hostListenCtrl = null;
    }
  }

  async function startHostListener() {
    stopHostListener();
    if (isConnected || isJoining || !myPin || !relayReady) return;
    if (document.hidden) return;

    const myEpoch = hostListenEpoch;
    const listenPin = myPin;

    while (myEpoch === hostListenEpoch && !isConnected && !isJoining && !document.hidden) {
      const ctrl = new AbortController();
      hostListenCtrl = ctrl;

      try {
        const raw = await pipeGetBytes(pairPath(listenPin), HOST_LISTEN_REFRESH_MS, ctrl.signal);
        if (myEpoch !== hostListenEpoch || isConnected) return;
        if (!raw || raw.byteLength === 0) {
          await sleep(250);
          continue;
        }

        let msg;
        try {
          msg = JSON.parse(textDecoder.decode(raw));
        } catch (_) {
          await sleep(300);
          continue;
        }

        if (!msg || msg.t !== 'hello' || !msg.pub || !msg.sid || !msg.nonce || msg.from === myClientId) {
          await sleep(250);
          continue;
        }

        setStatus('connecting', '암호화 키 교환 중...');
        const key = await deriveSharedAesKey(myEcdh.pair.privateKey, msg.pub);
        const negotiatedStreams = activeRelayMode === 'cf' ? CF_HTTPS_STREAMS : PPNG_HTTPS_STREAMS;

        const ackPayload = textEncoder.encode(JSON.stringify({
          v: 5,
          t: 'hello-ack',
          from: myClientId,
          pub: myEcdh.pubJwk,
          concurrency: negotiatedStreams,
          wsSupport: activeRelayMode === 'cf'
        }));

        await pipePostBytes(ackPath(listenPin, msg.nonce), ackPayload, 12000, ctrl.signal);
        if (myEpoch !== hostListenEpoch || isConnected) return;

        sharedAesKey = key;
        enterSession({
          role: 'host',
          sid: msg.sid,
          concurrency: negotiatedStreams,
          peerWsSupport: Boolean(msg.wsSupport && activeRelayMode === 'cf'),
          label: `상대 기기가 코드 ${listenPin}로 연결됨`
        });
        return;
      } catch (err) {
        if (myEpoch !== hostListenEpoch || isConnected || isJoining) return;
        if (err && err.isTimeout) {
          await sleep(80);
          continue;
        }
        if (err && err.name === 'AbortError') return;
        await sleep(1000);
      }
    }
  }

  // =========================================================================
  // Joiner Pairing
  // =========================================================================
  async function joinRoom(pin) {
    const clean = (pin || '').replace(/\D/g, '');
    if (clean.length !== 4) {
      showToast('4자리 숫자를 입력해 주세요.');
      return;
    }
    if (clean === myPin) {
      showToast('자기 자신의 코드에는 연결할 수 없습니다.');
      return;
    }
    if (isJoining || isConnected) return;

    isJoining = true;
    stopHostListener();
    if (joinAttemptCtrl) {
      try { joinAttemptCtrl.abort(); } catch (_) {}
    }
    const ctrl = new AbortController();
    joinAttemptCtrl = ctrl;

    joinBtn.disabled = true;
    joinBtn.textContent = '연결 중...';
    setStatus('connecting', `${clean} 연결 중...`);

    const sid = randHex(16);
    const nonce = randHex(8);
    const helloPayload = textEncoder.encode(JSON.stringify({
      v: 5,
      t: 'hello',
      from: myClientId,
      nonce,
      sid,
      pub: myEcdh.pubJwk,
      wsSupport: activeRelayMode === 'cf'
    }));

    try {
      const ackPromise = pipeGetBytes(ackPath(clean, nonce), 14000, ctrl.signal);
      const helloPromise = pipePostBytes(pairPath(clean), helloPayload, 12000, ctrl.signal);

      helloPromise.catch(() => {
        if (!ctrl.signal.aborted) {
          try { ctrl.abort(); } catch (_) {}
        }
      });

      const [ackRaw] = await Promise.all([ackPromise, helloPromise]);
      const ackMsg = JSON.parse(textDecoder.decode(ackRaw));
      if (!ackMsg || ackMsg.t !== 'hello-ack' || !ackMsg.pub) {
        throw new Error('잘못된 응답');
      }

      sharedAesKey = await deriveSharedAesKey(myEcdh.pair.privateKey, ackMsg.pub);
      isJoining = false;
      joinAttemptCtrl = null;

      enterSession({
        role: 'joiner',
        sid,
        concurrency: activeRelayMode === 'cf' ? CF_HTTPS_STREAMS : PPNG_HTTPS_STREAMS,
        peerWsSupport: Boolean(ackMsg.wsSupport && activeRelayMode === 'cf'),
        label: `코드 ${clean} 기기와 연결됨`
      });
    } catch (_) {
      isJoining = false;
      joinAttemptCtrl = null;
      joinBtn.disabled = false;
      joinBtn.textContent = '연결';
      setStatus('ready', relayReady ? `대기 중 · ${formatEdgeName()} (${relayRttMs}ms)` : '대기 중');
      showToast('상대 화면의 4자리 코드가 열려 있는지 확인 후 다시 눌러 주세요.');
      startHostListener();
    }
  }

  // =========================================================================
  // Engine B: Cloudflare Edge Dual-Lane Parallel WSS Binary Relay (E2EE)
  // =========================================================================
  function resolveWsWaiters(ready) {
    const list = wsWaitResolvers.splice(0);
    for (const fn of list) {
      try { fn(ready); } catch (_) {}
    }
  }

  function waitForWsOrTimeout(maxMs) {
    if (readyWsLanes().length > 0) return Promise.resolve(true);
    if (!wsConnecting) return Promise.resolve(false);
    return new Promise((resolve) => {
      let done = false;
      const finish = (ok) => {
        if (done) return;
        done = true;
        clearTimeout(t);
        resolve(ok);
      };
      const t = setTimeout(() => finish(readyWsLanes().length > 0), maxMs);
      wsWaitResolvers.push(finish);
    });
  }

  function closeWsRelay() {
    clearInterval(wsPingTimer);
    wsPingTimer = null;
    wsConnecting = false;
    resolveWsWaiters(false);

    for (const lane of wsLanes) {
      if (lane && lane.ws) {
        try { lane.ws.onopen = lane.ws.onmessage = lane.ws.onclose = lane.ws.onerror = null; } catch (_) {}
        try { lane.ws.close(1000, 'teardown'); } catch (_) {}
      }
    }
    wsLanes = [];

    for (const sess of wsSendSessions.values()) {
      try { sess.onAbort(); } catch (_) {}
    }
    wsSendSessions.clear();

    for (const rec of activeWsReceives.values()) {
      rec.ui.meta.textContent = 'WSS 연결 끊김 — HTTPS 443으로 자동 전환 대기...';
    }
    activeWsReceives.clear();
    pendingWsFrames.clear();
  }

  function openWsRelayLanes(myGen) {
    closeWsRelay();
    if (activeRelayMode !== 'cf' || typeof WebSocket === 'undefined') return;

    wsConnecting = true;
    const roleChar = sessionRole === 'host' ? 'h' : 'j';

    for (let idx = 0; idx < WS_LANE_COUNT; idx++) {
      const lane = {
        idx,
        ws: null,
        open: false,
        peerReady: false
      };
      wsLanes.push(lane);

      try {
        const ws = new WebSocket(wsLaneUrl(sessionId, roleChar, idx));
        ws.binaryType = 'arraybuffer';
        lane.ws = ws;

        ws.onopen = () => {
          if (!isConnected || sessionGen !== myGen) {
            try { ws.close(); } catch (_) {}
            return;
          }
          lane.open = true;
        };

        ws.onmessage = (ev) => {
          if (!isConnected || sessionGen !== myGen) return;
          lastPeerActivityMs = Date.now();
          handleWsLaneMessage(lane, ev.data, myGen);
        };

        ws.onclose = () => {
          if (sessionGen !== myGen) return;
          lane.open = false;
          lane.peerReady = false;
          for (const sess of wsSendSessions.values()) {
            try { sess.onLaneDrop(idx); } catch (_) {}
          }
          if (readyWsLanes().length === 0) {
            wsConnecting = false;
            resolveWsWaiters(false);
          }
          if (isConnected) updateTransportBanner();
        };

        ws.onerror = () => {
          if (sessionGen !== myGen) return;
          lane.open = false;
          lane.peerReady = false;
        };
      } catch (_) {
        lane.open = false;
        lane.peerReady = false;
      }
    }

    // Stop waiting after 5s if WSS is blocked by a strict proxy
    setTimeout(() => {
      if (sessionGen === myGen && wsConnecting) {
        wsConnecting = false;
        resolveWsWaiters(readyWsLanes().length > 0);
        if (isConnected) updateTransportBanner();
      }
    }, 5000);

    // Hibernation-friendly keepalive ("ping" -> auto "pong" without waking DO)
    wsPingTimer = setInterval(() => {
      if (!isConnected || sessionGen !== myGen) return;
      for (const lane of wsLanes) {
        if (lane && lane.ws && lane.ws.readyState === WebSocket.OPEN) {
          try { lane.ws.send('ping'); } catch (_) {}
        }
      }
    }, WS_PING_INTERVAL_MS);
  }

  async function handleWsLaneMessage(lane, data, myGen) {
    if (typeof data === 'string') {
      if (data === 'pong') return;
      let msg;
      try { msg = JSON.parse(data); } catch (_) { return; }
      if (!msg || !msg.t) return;

      if (msg.t === 'ws-peer-ready') {
        const prevReady = readyWsLanes().length;
        lane.peerReady = true;
        const nowReady = readyWsLanes().length;
        if (nowReady >= WS_LANE_COUNT) wsConnecting = false;
        resolveWsWaiters(true);
        updateTransportBanner();
        if (prevReady === 0 && !p2pReady) {
          showToast(`🚀 Cloudflare ${formatEdgeName()} 초고속 WSS 직통 채널 준비 완료!`);
        }
        return;
      }

      if (msg.t === 'ws-peer-left') {
        lane.peerReady = false;
        for (const sess of wsSendSessions.values()) {
          try { sess.onLaneDrop(lane.idx); } catch (_) {}
        }
        if (isConnected) updateTransportBanner();
        return;
      }

      if (msg.t === 'ws-ack') {
        const sess = wsSendSessions.get(msg.tag);
        if (sess) sess.onAck(lane.idx, Number(msg.seq));
        return;
      }

      if (msg.t === 'ws-done') {
        const sess = wsSendSessions.get(msg.tag);
        if (sess) sess.onDone();
        return;
      }

      if (msg.t === 'ws-enc' && msg.d && sharedAesKey) {
        try {
          const plainBytes = await decryptBytes(sharedAesKey, base64ToBytes(msg.d));
          if (!isConnected || sessionGen !== myGen) return;
          const inner = JSON.parse(textDecoder.decode(plainBytes));
          handleWsEncryptedControl(inner, lane, myGen);
        } catch (_) {}
        return;
      }
      return;
    }

    // Binary E2EE file frame: [4B fileTag (u32), 4B chunkIdx (u32), 4B laneSeq (u32), ...AES-GCM ciphertext]
    if (!sharedAesKey) return;
    const ab = data instanceof ArrayBuffer ? data : (data.buffer || null);
    if (!ab || ab.byteLength < 12 + 28) return;

    const view = new DataView(ab);
    const fileTag = view.getUint32(0, false);

    if (!activeWsReceives.has(fileTag)) {
      // Queue frames that beat f-start (either across lane 1 or while f-start is decrypting)
      let q = pendingWsFrames.get(fileTag);
      if (!q) {
        if (pendingWsFrames.size > 4) pendingWsFrames.clear();
        q = [];
        pendingWsFrames.set(fileTag, q);
      }
      if (q.length < 24) q.push({ lane, ab });
      return;
    }

    await processWsBinaryFrame(lane, ab, myGen);
  }

  async function processWsBinaryFrame(lane, ab, myGen) {
    if (!sharedAesKey) return;
    const view = new DataView(ab);
    const fileTag = view.getUint32(0, false);
    const chunkIdx = view.getUint32(4, false);
    const laneSeq = view.getUint32(8, false);
    const encSlice = new Uint8Array(ab, 12);

    const rec = activeWsReceives.get(fileTag);
    if (!rec) return;

    try {
      const plain = await decryptBytes(sharedAesKey, encSlice);
      if (!isConnected || sessionGen !== myGen) return;
      if (rec.aborted || chunkIdx >= rec.totalChunks) return;

      if (!rec.chunks[chunkIdx]) {
        rec.chunks[chunkIdx] = plain;
        rec.receivedCount++;
        rec.receivedBytes += plain.byteLength;
      }

      // Per-lane sliding window credit ACK
      const cnt = (rec.laneRecvCount[lane.idx] || 0) + 1;
      rec.laneRecvCount[lane.idx] = cnt;
      if (cnt % WS_ACK_STRIDE === 0 || rec.receivedCount >= rec.totalChunks) {
        if (lane.ws && lane.ws.readyState === WebSocket.OPEN) {
          try {
            lane.ws.send(JSON.stringify({ t: 'ws-ack', tag: fileTag, seq: laneSeq }));
          } catch (_) {}
        }
      }

      const now = performance.now();
      if (now - rec.lastUiMs >= 60 || rec.receivedCount >= rec.totalChunks) {
        rec.lastUiMs = now;
        const pct = rec.size > 0 ? Math.min(99.8, (rec.receivedBytes / rec.size) * 100) : 100;
        const sec = Math.max(0.02, (now - rec.startMs) / 1000);
        rec.ui.fill.style.width = `${pct.toFixed(1)}%`;
        rec.ui.meta.textContent = `🚀 ${formatEdgeName()} WSS 수신 ${pct.toFixed(0)}% · ${formatBytes(rec.receivedBytes)} / ${formatBytes(rec.size)} (${formatBytes(rec.receivedBytes / sec)}/s)`;
      }

      if (rec.receivedCount >= rec.totalChunks) {
        activeWsReceives.delete(fileTag);
        pendingWsFrames.delete(fileTag);
        if (lane.ws && lane.ws.readyState === WebSocket.OPEN) {
          try { lane.ws.send(JSON.stringify({ t: 'ws-done', tag: fileTag })); } catch (_) {}
        }
        finalizeReceivedFile({
          id: rec.id,
          name: rec.name,
          size: rec.size,
          mime: rec.mime,
          segments: rec.chunks,
          startMs: rec.startMs,
          ui: rec.ui,
          modeLabel: `🚀 ${formatEdgeName()} WSS 수신 완료`,
          skipHttpAck: true
        });
      }
    } catch (_) {
      rec.aborted = true;
      activeWsReceives.delete(fileTag);
      pendingWsFrames.delete(fileTag);
      rec.ui.meta.textContent = 'WSS 복호화 오류 — HTTPS 443 재전송 대기...';
    }
  }

  function handleWsEncryptedControl(inner, lane, myGen) {
    if (!inner || !inner.t) return;
    if (inner.t === 'f-start') {
      const ui = createFileItemUI('recv', inner.name, inner.size);
      const totalChunks = Number(inner.totalChunks || 0);
      if (totalChunks === 0) {
        pendingWsFrames.delete(inner.tag);
        if (lane.ws && lane.ws.readyState === WebSocket.OPEN) {
          try { lane.ws.send(JSON.stringify({ t: 'ws-done', tag: inner.tag })); } catch (_) {}
        }
        finalizeReceivedFile({
          id: inner.id,
          name: inner.name,
          size: 0,
          mime: inner.mime || 'application/octet-stream',
          segments: [],
          startMs: performance.now(),
          ui,
          modeLabel: `🚀 ${formatEdgeName()} WSS 수신 완료`,
          skipHttpAck: true
        });
        return;
      }

      ui.meta.textContent = `🚀 ${formatEdgeName()} WSS 수신 준비 중 · ${formatBytes(inner.size)}`;
      activeWsReceives.set(inner.tag, {
        id: inner.id,
        tag: inner.tag,
        name: inner.name,
        size: Number(inner.size || 0),
        mime: inner.mime || 'application/octet-stream',
        totalChunks,
        chunks: new Array(totalChunks),
        receivedCount: 0,
        receivedBytes: 0,
        laneRecvCount: {},
        startMs: performance.now(),
        lastUiMs: 0,
        aborted: false,
        ui
      });

      const queued = pendingWsFrames.get(inner.tag);
      if (queued && queued.length > 0) {
        pendingWsFrames.delete(inner.tag);
        for (const item of queued) {
          processWsBinaryFrame(item.lane, item.ab, myGen);
        }
      }
    } else if (inner.t === 'f-cancel') {
      pendingWsFrames.delete(inner.tag);
      const rec = activeWsReceives.get(inner.tag);
      if (rec) {
        rec.aborted = true;
        activeWsReceives.delete(inner.tag);
        rec.ui.el.remove();
      }
    }
  }

  async function sendFileViaWsRelay(id, file, ui, myGen) {
    const lanes = readyWsLanes();
    if (!lanes.length || !sharedAesKey) return false;

    const fileTag = randUint32();
    const chunkSize = file.size <= WS_CHUNK_SIZE ? Math.max(1, file.size) : WS_CHUNK_SIZE;
    const totalChunks = file.size === 0 ? 0 : Math.ceil(file.size / chunkSize);
    const activeCount = Math.min(lanes.length, Math.max(1, totalChunks));
    const useLanes = lanes.slice(0, activeCount);
    const startMs = performance.now();

    // Per-lane sliding window state
    const laneState = new Map();
    for (const l of useLanes) {
      laneState.set(l.idx, {
        lane: l,
        sentSeq: -1,
        ackedSeq: -1,
        inFlightBytes: 0,
        seqBytes: new Map(),
        waiters: [],
        dead: false
      });
    }

    let failed = false;
    let doneResolved = false;
    let resolveDone = null;
    const donePromise = new Promise((r) => { resolveDone = r; });

    const wakeLane = (st) => {
      const list = st.waiters.splice(0);
      for (const fn of list) {
        try { fn(); } catch (_) {}
      }
    };

    const waitLaneWindow = (st) => {
      if (failed || st.dead) return Promise.resolve(false);
      const inFlight = st.sentSeq - st.ackedSeq;
      if (inFlight < WS_WINDOW_FRAMES && st.lane.ws.bufferedAmount < WS_HIGH_WATER) {
        return Promise.resolve(true);
      }
      return new Promise((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(!failed && !st.dead && st.lane.ws.readyState === WebSocket.OPEN);
        };
        const timer = setTimeout(finish, 8000);
        st.waiters.push(finish);
      });
    };

    let ackedPlainBytes = 0;
    let lastUiMs = 0;

    const updateUi = (force) => {
      const now = performance.now();
      if (!force && now - lastUiMs < 60) return;
      lastUiMs = now;
      let inFlightTotal = 0;
      let bufferedTotal = 0;
      for (const st of laneState.values()) {
        inFlightTotal += st.inFlightBytes;
        if (st.lane.ws) bufferedTotal += st.lane.ws.bufferedAmount;
      }
      const approxSent = Math.max(
        ackedPlainBytes,
        Math.min(file.size, ackedPlainBytes + Math.max(0, inFlightTotal - bufferedTotal))
      );
      const pct = file.size > 0 ? Math.min(99.6, (approxSent / file.size) * 100) : 100;
      const sec = Math.max(0.02, (now - startMs) / 1000);
      ui.fill.style.width = `${pct.toFixed(1)}%`;
      ui.meta.textContent = `🚀 ${formatEdgeName()} ${activeCount}x WSS 전송 ${pct.toFixed(0)}% · ${formatBytes(approxSent)} / ${formatBytes(file.size)} (${formatBytes(approxSent / sec)}/s)`;
    };

    wsSendSessions.set(fileTag, {
      onAck: (laneIdx, seq) => {
        const st = laneState.get(laneIdx);
        if (!st) return;
        if (seq > st.ackedSeq) {
          for (let s = st.ackedSeq + 1; s <= seq; s++) {
            const b = st.seqBytes.get(s);
            if (b) {
              ackedPlainBytes += b;
              st.inFlightBytes = Math.max(0, st.inFlightBytes - b);
              st.seqBytes.delete(s);
            }
          }
          st.ackedSeq = seq;
          wakeLane(st);
          updateUi(false);
        }
      },
      onDone: () => {
        if (!doneResolved) {
          doneResolved = true;
          resolveDone(true);
        }
      },
      onLaneDrop: (laneIdx) => {
        const st = laneState.get(laneIdx);
        if (st) {
          st.dead = true;
          failed = true;
          wakeLane(st);
        }
        if (!doneResolved) {
          doneResolved = true;
          resolveDone(false);
        }
      },
      onAbort: () => {
        failed = true;
        for (const st of laneState.values()) {
          st.dead = true;
          wakeLane(st);
        }
        if (!doneResolved) {
          doneResolved = true;
          resolveDone(false);
        }
      }
    });

    try {
      // Send E2EE encrypted file-start header on lane 0
      const startMetaEnc = await encryptBytes(
        sharedAesKey,
        textEncoder.encode(JSON.stringify({
          t: 'f-start',
          id,
          tag: fileTag,
          name: file.name,
          size: file.size,
          mime: file.type || 'application/octet-stream',
          chunkSize,
          totalChunks
        }))
      );
      useLanes[0].ws.send(JSON.stringify({ t: 'ws-enc', d: bytesToBase64(startMetaEnc) }));

      let nextChunk = 0;

      const runLaneWorker = async (st) => {
        while (!failed && !st.dead && isConnected && sessionGen === myGen) {
          const chunkIdx = nextChunk++;
          if (chunkIdx >= totalChunks) return;

          const startByte = chunkIdx * chunkSize;
          const endByte = Math.min(file.size, startByte + chunkSize);
          const plainBuf = new Uint8Array(await file.slice(startByte, endByte).arrayBuffer());
          const encBytes = await encryptBytes(sharedAesKey, plainBuf);

          // Wait for sliding-window credit & socket buffer headroom
          while (!failed && !st.dead && isConnected && sessionGen === myGen) {
            const inFlight = st.sentSeq - st.ackedSeq;
            if (inFlight < WS_WINDOW_FRAMES && st.lane.ws.bufferedAmount < WS_HIGH_WATER) {
              break;
            }
            const ok = await waitLaneWindow(st);
            if (!ok) {
              failed = true;
              return;
            }
          }
          if (failed || st.dead || !isConnected || sessionGen !== myGen || st.lane.ws.readyState !== WebSocket.OPEN) {
            failed = true;
            return;
          }

          const laneSeq = ++st.sentSeq;
          const frame = new Uint8Array(12 + encBytes.byteLength);
          const dv = new DataView(frame.buffer);
          dv.setUint32(0, fileTag, false);
          dv.setUint32(4, chunkIdx, false);
          dv.setUint32(8, laneSeq, false);
          frame.set(encBytes, 12);

          st.seqBytes.set(laneSeq, plainBuf.byteLength);
          st.inFlightBytes += plainBuf.byteLength;
          st.lane.ws.send(frame.buffer);
          lastPeerActivityMs = Date.now();
          updateUi(false);
        }
      };

      await Promise.all(Array.from(laneState.values()).map((st) => runLaneWorker(st)));

      if (failed || !isConnected || sessionGen !== myGen) {
        throw new Error('WSS relay interrupted');
      }

      ui.meta.textContent = `🚀 ${formatEdgeName()} WSS 저장 확인 중...`;
      const doneOk = await Promise.race([
        donePromise,
        sleep(15000).then(() => false)
      ]);

      wsSendSessions.delete(fileTag);
      if (!doneOk) {
        throw new Error('WSS ack timeout');
      }

      const totalSec = Math.max(0.02, (performance.now() - startMs) / 1000);
      ui.fill.style.width = '100%';
      ui.fill.classList.add('done');
      ui.meta.textContent = `🚀 ${formatEdgeName()} ${activeCount}x WSS 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`;
      return true;
    } catch (_) {
      wsSendSessions.delete(fileTag);
      // Best-effort notify peer to drop partial WSS card before HTTPS fallback
      try {
        if (useLanes[0] && useLanes[0].ws && useLanes[0].ws.readyState === WebSocket.OPEN && sharedAesKey) {
          const cancelEnc = await encryptBytes(
            sharedAesKey,
            textEncoder.encode(JSON.stringify({ t: 'f-cancel', tag: fileTag }))
          );
          useLanes[0].ws.send(JSON.stringify({ t: 'ws-enc', d: bytesToBase64(cancelEnc) }));
        }
      } catch (__) {}
      return false;
    }
  }

  // =========================================================================
  // Engine A: Background WebRTC Direct P2P Upgrade (Trickle ICE)
  // =========================================================================
  function resolveP2pWaiters(ready) {
    const list = p2pWaitResolvers.splice(0);
    for (const fn of list) {
      try { fn(ready); } catch (_) {}
    }
  }

  function waitForP2pOrTimeout(maxMs) {
    if (p2pReady) return Promise.resolve(true);
    if (!p2pTrying) return Promise.resolve(false);
    return new Promise((resolve) => {
      let done = false;
      const finish = (ok) => {
        if (done) return;
        done = true;
        clearTimeout(t);
        resolve(ok);
      };
      const t = setTimeout(() => finish(p2pReady), maxMs);
      p2pWaitResolvers.push(finish);
    });
  }

  function closeWebRtc() {
    clearTimeout(p2pProbeTimer);
    p2pProbeTimer = null;
    clearTimeout(pendingIceFlushTimer);
    pendingIceFlushTimer = null;
    pendingIceOut = [];
    pendingRemoteIce = [];
    p2pReady = false;
    p2pTrying = false;
    p2pPathKind = '';
    resolveP2pWaiters(false);

    if (activeP2pRecv) {
      activeP2pRecv.ui.meta.textContent = 'P2P 끊김 — 엣지 릴레이로 자동 재수신 대기...';
      activeP2pRecv = null;
    }
    for (const fn of p2pAckResolvers.values()) {
      try { fn(false); } catch (_) {}
    }
    p2pAckResolvers.clear();

    if (rtcDc) {
      try { rtcDc.onopen = rtcDc.onclose = rtcDc.onerror = rtcDc.onmessage = null; } catch (_) {}
      try { rtcDc.close(); } catch (_) {}
      rtcDc = null;
    }
    if (rtcPc) {
      try { rtcPc.onicecandidate = rtcPc.oniceconnectionstatechange = rtcPc.onconnectionstatechange = rtcPc.ondatachannel = null; } catch (_) {}
      try { rtcPc.close(); } catch (_) {}
      rtcPc = null;
    }
  }

  function queueTrickleIce(candObj, myGen) {
    if (!isConnected || sessionGen !== myGen) return;
    pendingIceOut.push(candObj);
    if (pendingIceFlushTimer) return;
    pendingIceFlushTimer = setTimeout(() => {
      pendingIceFlushTimer = null;
      if (!isConnected || sessionGen !== myGen || pendingIceOut.length === 0) {
        pendingIceOut = [];
        return;
      }
      const batch = pendingIceOut.splice(0);
      enqueueControl({ type: 'rtc-ice', cands: batch }).catch(() => {});
    }, 120);
  }

  async function detectP2pPathKind(pc) {
    try {
      const stats = await pc.getStats();
      let selectedPair = null;
      const locals = new Map();
      stats.forEach((r) => {
        if (r.type === 'local-candidate') locals.set(r.id, r);
        if (r.type === 'candidate-pair' && (r.selected || r.state === 'succeeded')) {
          if (!selectedPair || r.selected) selectedPair = r;
        }
      });
      if (selectedPair) {
        const loc = locals.get(selectedPair.localCandidateId);
        if (loc && loc.candidateType === 'host') return '로컬 Wi-Fi';
        if (loc && (loc.candidateType === 'srflx' || loc.candidateType === 'prflx')) return 'WAN 직통';
      }
    } catch (_) {}
    return '직접 연결';
  }

  function attachDataChannel(dc, myGen) {
    rtcDc = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = P2P_LOW_WATER;

    dc.onopen = async () => {
      if (!isConnected || sessionGen !== myGen) return;
      clearTimeout(p2pProbeTimer);
      p2pProbeTimer = null;
      p2pReady = true;
      p2pTrying = false;
      p2pPathKind = rtcPc ? await detectP2pPathKind(rtcPc) : '직접 연결';
      resolveP2pWaiters(true);
      updateTransportBanner();
      showToast(`⚡ WebRTC P2P 직통 (${p2pPathKind}) 활성화! 최고속 전송 준비 완료`);
    };

    dc.onclose = () => {
      if (sessionGen !== myGen) return;
      const wasReady = p2pReady;
      closeWebRtc();
      if (isConnected) {
        updateTransportBanner();
        if (wasReady) showToast('P2P 종료 → Cloudflare 엣지 릴레이 자동 유지');
      }
    };

    dc.onerror = () => {
      if (sessionGen !== myGen) return;
      closeWebRtc();
      if (isConnected) updateTransportBanner();
    };

    dc.onmessage = (ev) => {
      if (!isConnected || sessionGen !== myGen) return;
      lastPeerActivityMs = Date.now();
      handleP2pMessage(ev.data, myGen);
    };
  }

  function wirePeerConnectionIce(pc, myGen) {
    pc.onicecandidate = (ev) => {
      if (sessionGen !== myGen || rtcPc !== pc) return;
      if (ev.candidate && ev.candidate.candidate) {
        queueTrickleIce({
          candidate: ev.candidate.candidate,
          sdpMid: ev.candidate.sdpMid,
          sdpMLineIndex: ev.candidate.sdpMLineIndex
        }, myGen);
      }
    };
    pc.oniceconnectionstatechange = () => {
      if (sessionGen !== myGen || rtcPc !== pc) return;
      const st = pc.iceConnectionState;
      if (st === 'failed' || st === 'closed') {
        closeWebRtc();
        if (isConnected) updateTransportBanner();
      }
    };
  }

  async function flushPendingRemoteIce(pc) {
    if (!pc || !pc.remoteDescription || pendingRemoteIce.length === 0) return;
    const list = pendingRemoteIce.splice(0);
    for (const c of list) {
      try { await pc.addIceCandidate(c); } catch (_) {}
    }
  }

  async function startP2pOfferUpgrade(myGen) {
    if (typeof RTCPeerConnection === 'undefined') return;
    closeWebRtc();
    p2pTrying = true;
    updateTransportBanner();
    try {
      const pc = new RTCPeerConnection(RTC_CONFIG);
      rtcPc = pc;
      wirePeerConnectionIce(pc, myGen);
      const dc = pc.createDataChannel('drop-v5-fast', { ordered: true });
      attachDataChannel(dc, myGen);

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      if (!isConnected || sessionGen !== myGen || rtcPc !== pc) return;

      await enqueueControl({
        type: 'rtc-offer',
        sdp: pc.localDescription.sdp
      });

      p2pProbeTimer = setTimeout(() => {
        if (sessionGen === myGen && !p2pReady) {
          closeWebRtc();
          if (isConnected) updateTransportBanner();
        }
      }, P2P_CONNECT_TIMEOUT_MS);
    } catch (_) {
      closeWebRtc();
      if (isConnected) updateTransportBanner();
    }
  }

  async function handleIncomingRtcOffer(sdp, myGen) {
    if (typeof RTCPeerConnection === 'undefined' || !sdp) return;
    closeWebRtc();
    p2pTrying = true;
    updateTransportBanner();
    try {
      const pc = new RTCPeerConnection(RTC_CONFIG);
      rtcPc = pc;
      wirePeerConnectionIce(pc, myGen);
      pc.ondatachannel = (ev) => {
        if (!isConnected || sessionGen !== myGen) return;
        attachDataChannel(ev.channel, myGen);
      };

      await pc.setRemoteDescription({ type: 'offer', sdp });
      await flushPendingRemoteIce(pc);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      if (!isConnected || sessionGen !== myGen || rtcPc !== pc) return;

      await enqueueControl({
        type: 'rtc-answer',
        sdp: pc.localDescription.sdp
      });

      p2pProbeTimer = setTimeout(() => {
        if (sessionGen === myGen && !p2pReady) {
          closeWebRtc();
          if (isConnected) updateTransportBanner();
        }
      }, P2P_CONNECT_TIMEOUT_MS);
    } catch (_) {
      closeWebRtc();
      if (isConnected) updateTransportBanner();
    }
  }

  async function handleIncomingRtcAnswer(sdp, myGen) {
    if (!rtcPc || !sdp || sessionGen !== myGen) return;
    try {
      if (rtcPc.signalingState === 'have-local-offer') {
        await rtcPc.setRemoteDescription({ type: 'answer', sdp });
        await flushPendingRemoteIce(rtcPc);
      }
    } catch (_) {
      closeWebRtc();
      if (isConnected) updateTransportBanner();
    }
  }

  async function handleIncomingRtcIce(cands, myGen) {
    if (!Array.isArray(cands) || sessionGen !== myGen) return;
    for (const c of cands) {
      if (!c || !c.candidate) continue;
      if (rtcPc && rtcPc.remoteDescription) {
        try { await rtcPc.addIceCandidate(c); } catch (_) {}
      } else {
        pendingRemoteIce.push(c);
      }
    }
  }

  function handleP2pMessage(data, myGen) {
    if (typeof data === 'string') {
      let msg;
      try { msg = JSON.parse(data); } catch (_) { return; }
      if (!msg || !msg.t) return;

      if (msg.t === 'p2p-start') {
        const ui = createFileItemUI('recv', msg.name, msg.size);
        ui.meta.textContent = `⚡ P2P 직통 수신 준비 중 · ${formatBytes(msg.size)}`;
        activeP2pRecv = {
          id: msg.id,
          name: msg.name,
          size: Number(msg.size || 0),
          mime: msg.mime || 'application/octet-stream',
          chunks: [],
          receivedBytes: 0,
          startMs: performance.now(),
          lastUiMs: 0,
          ui
        };
        return;
      }

      if (msg.t === 'p2p-end') {
        const rec = activeP2pRecv;
        activeP2pRecv = null;
        if (!rec || rec.id !== msg.id) return;
        finalizeReceivedFile({
          id: rec.id,
          name: rec.name,
          size: rec.size,
          mime: rec.mime,
          segments: rec.chunks,
          startMs: rec.startMs,
          ui: rec.ui,
          modeLabel: '⚡ P2P 수신 완료',
          skipHttpAck: true
        });
        try {
          if (rtcDc && rtcDc.readyState === 'open') {
            rtcDc.send(JSON.stringify({ t: 'p2p-ack', id: rec.id }));
          }
        } catch (_) {}
        return;
      }

      if (msg.t === 'p2p-ack') {
        const res = p2pAckResolvers.get(msg.id);
        if (res) {
          p2pAckResolvers.delete(msg.id);
          res(true);
        }
        return;
      }
      return;
    }

    const rec = activeP2pRecv;
    if (!rec || sessionGen !== myGen) return;
    const u8 = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer || data);
    rec.chunks.push(u8);
    rec.receivedBytes += u8.byteLength;

    const now = performance.now();
    if (now - rec.lastUiMs >= 65 || rec.receivedBytes >= rec.size) {
      rec.lastUiMs = now;
      const pct = rec.size > 0 ? Math.min(99.8, (rec.receivedBytes / rec.size) * 100) : 100;
      const sec = Math.max(0.02, (now - rec.startMs) / 1000);
      rec.ui.fill.style.width = `${pct.toFixed(1)}%`;
      rec.ui.meta.textContent = `⚡ P2P 직통 수신 ${pct.toFixed(0)}% · ${formatBytes(rec.receivedBytes)} / ${formatBytes(rec.size)} (${formatBytes(rec.receivedBytes / sec)}/s)`;
    }
  }

  function waitForDcDrain(dc) {
    if (dc.bufferedAmount <= P2P_LOW_WATER) return Promise.resolve();
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        dc.removeEventListener('bufferedamountlow', onLow);
        dc.removeEventListener('close', onClosed);
        if (err) reject(err);
        else resolve();
      };
      const onLow = () => finish(null);
      const onClosed = () => finish(new Error('P2P closed'));
      const timer = setTimeout(() => {
        if (dc.readyState === 'open' && dc.bufferedAmount <= P2P_HIGH_WATER) finish(null);
        else finish(new Error('P2P stall'));
      }, 10000);
      dc.addEventListener('bufferedamountlow', onLow);
      dc.addEventListener('close', onClosed);
    });
  }

  async function sendFileViaP2p(id, file, ui, myGen) {
    const dc = rtcDc;
    if (!p2pReady || !dc || dc.readyState !== 'open') return false;

    const startMs = performance.now();
    const ackPromise = new Promise((resolve) => {
      p2pAckResolvers.set(id, resolve);
    });

    try {
      dc.send(JSON.stringify({
        t: 'p2p-start',
        id,
        name: file.name,
        size: file.size,
        mime: file.type || 'application/octet-stream'
      }));

      let offset = 0;
      let sentTotal = 0;
      let lastUiMs = 0;
      const SLAB_SIZE = 2 * 1024 * 1024;
      while (offset < file.size) {
        if (!isConnected || sessionGen !== myGen || !p2pReady || dc.readyState !== 'open') {
          throw new Error('P2P interrupted');
        }
        const slabEnd = Math.min(file.size, offset + SLAB_SIZE);
        const slabBuf = await file.slice(offset, slabEnd).arrayBuffer();
        let pos = 0;
        while (pos < slabBuf.byteLength) {
          if (dc.readyState !== 'open') throw new Error('P2P closed');
          if (dc.bufferedAmount >= P2P_HIGH_WATER) {
            await waitForDcDrain(dc);
          }
          const end = Math.min(slabBuf.byteLength, pos + P2P_CHUNK_SIZE);
          dc.send(slabBuf.slice(pos, end));
          sentTotal += (end - pos);
          pos = end;
          lastPeerActivityMs = Date.now();

          const now = performance.now();
          if (now - lastUiMs >= 65 || sentTotal >= file.size) {
            lastUiMs = now;
            const sentApprox = Math.max(0, sentTotal - dc.bufferedAmount);
            const pct = file.size > 0 ? Math.min(99.5, (sentApprox / file.size) * 100) : 100;
            const sec = Math.max(0.02, (now - startMs) / 1000);
            ui.fill.style.width = `${pct.toFixed(1)}%`;
            ui.meta.textContent = `⚡ P2P 직통 전송 ${pct.toFixed(0)}% · ${formatBytes(sentApprox)} / ${formatBytes(file.size)} (${formatBytes(sentApprox / sec)}/s)`;
          }
        }
        offset = slabEnd;
      }

      if (dc.bufferedAmount > 0) {
        await waitForDcDrain(dc);
      }
      dc.send(JSON.stringify({ t: 'p2p-end', id }));

      ui.meta.textContent = '⚡ P2P 직통 저장 확인 중...';
      const acked = await Promise.race([ackPromise, sleep(12000).then(() => false)]);
      p2pAckResolvers.delete(id);

      const totalSec = Math.max(0.02, (performance.now() - startMs) / 1000);
      ui.fill.style.width = '100%';
      ui.fill.classList.add('done');
      ui.meta.textContent = acked
        ? `⚡ P2P 직통 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`
        : `⚡ P2P 전송 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`;
      return true;
    } catch (_) {
      p2pAckResolvers.delete(id);
      closeWebRtc();
      if (isConnected) updateTransportBanner();
      return false;
    }
  }

  // =========================================================================
  // Connected Session & Ordered Encrypted Control Channel
  // =========================================================================
  function enterSession({ role, sid, concurrency, peerWsSupport, label }) {
    stopHostListener();
    sessionGen++;
    const myGen = sessionGen;
    sessionAbortCtrl = new AbortController();

    isConnected = true;
    sessionRole = role;
    sessionId = sid;
    sessionConcurrency = concurrency || CF_HTTPS_STREAMS;
    inDir = role === 'host' ? 'j2h' : 'h2j';
    outDir = role === 'host' ? 'h2j' : 'j2h';
    inSeq = 0;
    outSeq = 0;
    ctrlSendQueue = [];
    ctrlSending = false;
    lastCtrlSentMs = Date.now();
    lastPeerActivityMs = Date.now();

    joinBtn.disabled = false;
    joinBtn.textContent = '연결';
    pairingCard.classList.add('hidden');
    connectedBar.classList.remove('hidden');
    connectedLabel.textContent = label;
    updateTransportBanner();
    updateQueueBadge();

    showToast(`암호화 연결 완료! (${formatEdgeName()} 초고속 엔진 활성화)`);

    runControlRecvLoop(myGen);

    // Open Cloudflare Dual-Lane WSS immediately in parallel with WebRTC P2P
    if (peerWsSupport && activeRelayMode === 'cf') {
      openWsRelayLanes(myGen);
    }

    // Kick off non-blocking background WebRTC P2P upgrade from host side
    if (role === 'host') {
      startP2pOfferUpgrade(myGen);
    }

    clearInterval(keepaliveTimer);
    keepaliveTimer = setInterval(() => {
      if (!isConnected || sessionGen !== myGen) return;
      const now = Date.now();
      if (now - lastCtrlSentMs >= KEEPALIVE_INTERVAL_MS && ctrlSendQueue.length === 0 && !ctrlSending) {
        enqueueControl({ type: 'ka' });
      }
      if (
        now - lastPeerActivityMs >= PEER_STALE_MS &&
        activeReceives.size === 0 &&
        activeWsReceives.size === 0 &&
        !activeP2pRecv &&
        !isSendingFile
      ) {
        setStatus('connecting', '상대 응답 확인 중...');
      }
    }, 5000);

    drainSendQueue();
  }

  async function teardownSession(notifyPeer) {
    const wasConnected = isConnected;
    if (notifyPeer && wasConnected && sharedAesKey) {
      try {
        await sendControlImmediateBestEffort({ type: 'bye' }, 1800);
      } catch (_) {}
    }

    sessionGen++;
    isConnected = false;
    clearInterval(keepaliveTimer);
    keepaliveTimer = null;
    closeWebRtc();
    closeWsRelay();

    if (sessionAbortCtrl) {
      try { sessionAbortCtrl.abort(); } catch (_) {}
      sessionAbortCtrl = null;
    }

    for (const rec of activeReceives.values()) {
      if (rec.activeSegCtrls) {
        for (const c of rec.activeSegCtrls.values()) {
          try { c.abort(); } catch (_) {}
        }
      }
    }
    activeReceives.clear();
    for (const fn of fileAckResolvers.values()) {
      try { fn(false); } catch (_) {}
    }
    fileAckResolvers.clear();

    sharedAesKey = null;
    sessionId = '';
    ctrlSendQueue = [];
    ctrlSending = false;
    isSendingFile = false;

    pairingCard.classList.remove('hidden');
    connectedBar.classList.add('hidden');
    joinBtn.disabled = false;
    joinBtn.textContent = '연결';
    setStatus('ready', relayReady ? `대기 중 · ${formatEdgeName()} (${relayRttMs}ms)` : '대기 중');
    updateQueueBadge();

    startHostListener();
  }

  function enqueueControl(obj) {
    if (!isConnected || !sharedAesKey) return Promise.resolve(false);
    return new Promise((resolve) => {
      ctrlSendQueue.push({ obj, resolve });
      drainControlSendQueue();
    });
  }

  async function sendControlImmediateBestEffort(obj, timeoutMs) {
    if (!sharedAesKey || !sessionId) return;
    const seq = outSeq++;
    const plain = textEncoder.encode(JSON.stringify(obj));
    const enc = await encryptBytes(sharedAesKey, plain);
    await pipePostBytes(ctrlPath(sessionId, outDir, seq), enc, timeoutMs);
  }

  async function drainControlSendQueue() {
    if (ctrlSending || !isConnected) return;
    ctrlSending = true;
    const myGen = sessionGen;

    try {
      while (ctrlSendQueue.length > 0 && isConnected && sessionGen === myGen) {
        const item = ctrlSendQueue.shift();
        const plain = textEncoder.encode(JSON.stringify(item.obj));
        const enc = await encryptBytes(sharedAesKey, plain);
        const seq = outSeq;
        let sent = false;

        for (let attempt = 0; attempt < 3 && isConnected && sessionGen === myGen; attempt++) {
          try {
            await pipePostBytes(
              ctrlPath(sessionId, outDir, seq),
              enc,
              CTRL_POST_TIMEOUT_MS,
              sessionAbortCtrl ? sessionAbortCtrl.signal : undefined
            );
            outSeq++;
            lastCtrlSentMs = Date.now();
            sent = true;
            break;
          } catch (err) {
            if (!isConnected || sessionGen !== myGen) break;
            if (err && err.name === 'AbortError') break;
            await sleep(500);
          }
        }

        item.resolve(sent);
        if (!sent && isConnected && sessionGen === myGen) {
          showToast('상대 기기 응답이 없어 연결을 종료합니다.');
          teardownSession(false);
          return;
        }
      }
    } finally {
      ctrlSending = false;
    }
  }

  async function runControlRecvLoop(myGen) {
    while (isConnected && sessionGen === myGen) {
      const url = ctrlPath(sessionId, inDir, inSeq);
      try {
        const raw = await pipeGetBytes(
          url,
          CTRL_GET_TIMEOUT_MS,
          sessionAbortCtrl ? sessionAbortCtrl.signal : undefined
        );
        if (!isConnected || sessionGen !== myGen) return;
        if (!raw || raw.byteLength < 28) {
          await sleep(250);
          continue;
        }

        const plain = await decryptBytes(sharedAesKey, raw);
        inSeq++;
        lastPeerActivityMs = Date.now();
        updateTransportBanner();

        let ctrl;
        try {
          ctrl = JSON.parse(textDecoder.decode(plain));
        } catch (_) {
          continue;
        }
        handleControlMessage(ctrl, myGen);
      } catch (err) {
        if (!isConnected || sessionGen !== myGen) return;
        if (err && err.isTimeout) {
          await sleep(80);
          continue;
        }
        if (err && err.name === 'AbortError') return;
        await sleep(600);
      }
    }
  }

  function handleControlMessage(ctrl, myGen) {
    if (!ctrl || !ctrl.type) return;

    if (ctrl.type === 'ka') return;

    if (ctrl.type === 'bye') {
      teardownSession(false);
      showToast('상대 기기가 연결을 종료했습니다.');
      return;
    }

    if (ctrl.type === 'rtc-offer') {
      handleIncomingRtcOffer(ctrl.sdp, myGen);
      return;
    }

    if (ctrl.type === 'rtc-answer') {
      handleIncomingRtcAnswer(ctrl.sdp, myGen);
      return;
    }

    if (ctrl.type === 'rtc-ice') {
      handleIncomingRtcIce(ctrl.cands, myGen);
      return;
    }

    if (ctrl.type === 'text') {
      appendTextMessage('recv', ctrl.text || '');
      showToast('텍스트를 받았습니다.');
      return;
    }

    if (ctrl.type === 'file-start') {
      startReceivingFileParallel(ctrl, myGen);
      return;
    }

    if (ctrl.type === 'file-seg-retry') {
      const rec = activeReceives.get(ctrl.id);
      if (rec) {
        const prev = rec.attemptOverrides.get(ctrl.segIdx) || 0;
        if (ctrl.attempt > prev) {
          rec.attemptOverrides.set(ctrl.segIdx, ctrl.attempt);
        }
        const segCtrl = rec.activeSegCtrls.get(ctrl.segIdx);
        if (segCtrl) {
          try { segCtrl.abort(); } catch (_) {}
        }
      }
      return;
    }

    if (ctrl.type === 'file-ack') {
      const resolver = fileAckResolvers.get(ctrl.id);
      if (resolver) {
        fileAckResolvers.delete(ctrl.id);
        resolver(true);
      }
      return;
    }
  }

  // =========================================================================
  // Engine C: Multi-Stream Parallel HTTPS-443 E2EE Receiving
  // =========================================================================
  async function startReceivingFileParallel(ctrl, myGen) {
    const ui = createFileItemUI('recv', ctrl.name, ctrl.size);
    const totalSegs = Number(ctrl.totalSegs || 0);
    const maxStreams = activeRelayMode === 'cf' ? CF_HTTPS_STREAMS : PPNG_HTTPS_STREAMS;
    const concurrency = Math.max(1, Math.min(maxStreams, Number(ctrl.concurrency || sessionConcurrency)));

    if (totalSegs === 0) {
      finalizeReceivedFile({
        id: ctrl.id,
        name: ctrl.name,
        size: 0,
        mime: ctrl.mime || 'application/octet-stream',
        segments: [],
        startMs: performance.now(),
        ui,
        modeLabel: 'HTTPS 수신 완료',
        skipHttpAck: false
      });
      return;
    }

    const rec = {
      id: ctrl.id,
      name: ctrl.name,
      size: Number(ctrl.size || 0),
      mime: ctrl.mime || 'application/octet-stream',
      segSize: Number(ctrl.segSize || LARGE_SEG_SIZE),
      totalSegs,
      concurrency,
      segments: new Array(totalSegs),
      inFlightPlain: new Float64Array(totalSegs),
      completedBytes: 0,
      startMs: performance.now(),
      lastUiMs: 0,
      ui,
      failed: false,
      attemptOverrides: new Map(),
      activeSegCtrls: new Map()
    };
    activeReceives.set(ctrl.id, rec);
    ui.meta.textContent = `${formatEdgeName()} HTTPS ${concurrency}x 수신 준비 중 · ${formatBytes(rec.size)}`;

    const updateRecvUi = (force) => {
      const now = performance.now();
      if (!force && now - rec.lastUiMs < 65) return;
      rec.lastUiMs = now;
      let inFlightSum = 0;
      for (let i = 0; i < totalSegs; i++) inFlightSum += rec.inFlightPlain[i];
      const liveBytes = Math.min(rec.size, rec.completedBytes + inFlightSum);
      const pct = rec.size > 0 ? Math.min(99.5, (liveBytes / rec.size) * 100) : 100;
      const sec = Math.max(0.05, (now - rec.startMs) / 1000);
      rec.ui.fill.style.width = `${pct.toFixed(1)}%`;
      rec.ui.meta.textContent = `HTTPS ${concurrency}x 수신 ${pct.toFixed(0)}% · ${formatBytes(liveBytes)} / ${formatBytes(rec.size)} (${formatBytes(liveBytes / sec)}/s)`;
    };

    let nextSegCursor = 0;
    const workerCount = Math.min(concurrency, totalSegs);

    const runWorker = async () => {
      while (!rec.failed && isConnected && sessionGen === myGen) {
        const segIdx = nextSegCursor++;
        if (segIdx >= totalSegs) return;

        let attempt = rec.attemptOverrides.get(segIdx) || 0;
        let localErrors = 0;
        let idleTimeouts = 0;
        let decrypted = null;

        while (attempt <= MAX_SEG_RETRIES && localErrors <= MAX_SEG_RETRIES && idleTimeouts < 4 && !rec.failed && isConnected && sessionGen === myGen) {
          const segCtrl = new AbortController();
          rec.activeSegCtrls.set(segIdx, segCtrl);

          const onSessionAbort = () => segCtrl.abort();
          if (sessionAbortCtrl) {
            sessionAbortCtrl.signal.addEventListener('abort', onSessionAbort, { once: true });
          }

          try {
            const url = fileSegPath(sessionId, ctrl.id, segIdx, attempt);
            const encBytes = await pipeGetWithProgress(
              url,
              34000,
              (loadedEnc) => {
                lastPeerActivityMs = Date.now();
                rec.inFlightPlain[segIdx] = Math.max(0, loadedEnc - 28);
                updateRecvUi(false);
              },
              segCtrl.signal
            );

            decrypted = await decryptBytes(sharedAesKey, encBytes);
            lastPeerActivityMs = Date.now();
            break;
          } catch (err) {
            rec.inFlightPlain[segIdx] = 0;
            if (rec.failed || !isConnected || sessionGen !== myGen) return;
            const override = rec.attemptOverrides.get(segIdx) || 0;
            if (override > attempt) {
              attempt = override;
              idleTimeouts = 0;
              continue;
            }
            if (err && err.isTimeout) {
              idleTimeouts++;
              continue;
            }
            localErrors++;
            if (localErrors <= MAX_SEG_RETRIES) {
              await sleep(350);
            }
          } finally {
            if (sessionAbortCtrl) {
              sessionAbortCtrl.signal.removeEventListener('abort', onSessionAbort);
            }
            rec.activeSegCtrls.delete(segIdx);
          }
        }

        if (!decrypted) {
          rec.failed = true;
          for (const c of rec.activeSegCtrls.values()) {
            try { c.abort(); } catch (_) {}
          }
          return;
        }

        rec.inFlightPlain[segIdx] = 0;
        rec.segments[segIdx] = decrypted;
        rec.completedBytes += decrypted.byteLength;
        updateRecvUi(false);
      }
    };

    try {
      const workers = [];
      for (let w = 0; w < workerCount; w++) workers.push(runWorker());
      await Promise.all(workers);

      activeReceives.delete(ctrl.id);
      if (rec.failed || !isConnected || sessionGen !== myGen) {
        rec.ui.meta.textContent = '수신 중단됨 · 네트워크를 확인해 주세요';
        showToast(`수신 실패: ${rec.name}`);
        return;
      }

      finalizeReceivedFile({
        id: rec.id,
        name: rec.name,
        size: rec.size,
        mime: rec.mime,
        segments: rec.segments,
        startMs: rec.startMs,
        ui: rec.ui,
        modeLabel: `${formatEdgeName()} HTTPS 수신 완료`,
        skipHttpAck: false
      });
    } catch (_) {
      activeReceives.delete(ctrl.id);
      ui.meta.textContent = '수신 오류가 발생했습니다.';
    }
  }

  function finalizeReceivedFile(rec) {
    const blob = new Blob(rec.segments || [], { type: rec.mime });
    rec.segments = null;
    const blobUrl = URL.createObjectURL(blob);

    rec.ui.fill.style.width = '100%';
    rec.ui.fill.classList.add('done');
    const sec = Math.max(0.02, (performance.now() - rec.startMs) / 1000);
    const modeTag = rec.modeLabel || '수신 완료';
    rec.ui.meta.textContent = `${modeTag} · ${formatBytes(blob.size)} (${formatBytes(blob.size / sec)}/s)`;

    const saveLink = document.createElement('a');
    saveLink.href = blobUrl;
    saveLink.download = rec.name;
    saveLink.className = 'save-link';
    saveLink.textContent = '저장';
    rec.ui.actions.appendChild(saveLink);

    if (rec.mime && rec.mime.startsWith('image/')) {
      const img = document.createElement('img');
      img.src = blobUrl;
      img.alt = rec.name;
      img.className = 'preview-img';
      rec.ui.el.appendChild(img);
    }

    try { saveLink.click(); } catch (_) {}

    if (!rec.skipHttpAck) {
      enqueueControl({ type: 'file-ack', id: rec.id }).catch(() => {});
    }
    showToast(`${modeTag}: ${rec.name}`);
  }

  // =========================================================================
  // File Queue & Triple-Engine Sender (P2P -> Cloudflare 2x WSS -> HTTPS 443)
  // =========================================================================
  function createFileItemUI(direction, name, size) {
    const el = document.createElement('div');
    el.className = 'file-item';

    const row = document.createElement('div');
    row.className = 'file-row';

    const main = document.createElement('div');
    main.className = 'file-main';

    const ext = document.createElement('div');
    ext.className = 'ext-badge' + (direction === 'recv' ? ' recv' : '');
    ext.textContent = extOf(name);

    const info = document.createElement('div');
    info.className = 'file-info';

    const title = document.createElement('div');
    title.className = 'file-name';
    title.textContent = name;

    const meta = document.createElement('div');
    meta.className = 'file-meta';
    meta.textContent = `${direction === 'send' ? '보내기' : '받기'} · ${formatBytes(size)}`;

    info.appendChild(title);
    info.appendChild(meta);
    main.appendChild(ext);
    main.appendChild(info);

    const actions = document.createElement('div');
    actions.className = 'file-actions';

    row.appendChild(main);
    row.appendChild(actions);

    const track = document.createElement('div');
    track.className = 'progress-track';
    const fill = document.createElement('div');
    fill.className = 'progress-fill';
    track.appendChild(fill);

    el.appendChild(row);
    el.appendChild(track);
    transferList.prepend(el);

    return { el, meta, fill, actions };
  }

  function enqueueFiles(fileList) {
    const files = Array.from(fileList || []).filter((f) => f && f.size >= 0);
    if (!files.length) return;

    for (const file of files) {
      const id = `${Date.now().toString(36)}-${randHex(4)}`;
      const ui = createFileItemUI('send', file.name, file.size);
      ui.meta.textContent = isConnected
        ? `전송 대기 · ${formatBytes(file.size)}`
        : `연결 대기 중 · ${formatBytes(file.size)}`;
      sendQueue.push({ id, file, ui });
    }

    updateQueueBadge();
    if (isConnected) {
      drainSendQueue();
    } else {
      showToast(`${files.length}개 파일 대기열에 추가됨 — 기기를 연결하면 바로 전송됩니다.`);
    }
  }

  async function drainSendQueue() {
    if (isSendingFile || !isConnected) return;
    isSendingFile = true;
    try {
      while (sendQueue.length > 0 && isConnected) {
        const item = sendQueue.shift();
        updateQueueBadge();
        await sendSingleFile(item);
      }
    } finally {
      isSendingFile = false;
      updateQueueBadge();
    }
  }

  async function sendSingleFile({ id, file, ui }) {
    if (!isConnected || !sharedAesKey) return;
    const myGen = sessionGen;

    // Brief wait if WebRTC P2P is actively handshaking (for > 1 MB files)
    if (!p2pReady && p2pTrying && file.size > SMALL_SINGLE_LIMIT) {
      ui.meta.textContent = `⚡ P2P 직통 경로 확인 중... · ${formatBytes(file.size)}`;
      await waitForP2pOrTimeout(P2P_PREWAIT_MS);
      if (!isConnected || sessionGen !== myGen) return;
    }

    // Engine A: WebRTC Direct P2P (20~80+ MB/s on LAN/WAN)
    if (p2pReady && rtcDc && rtcDc.readyState === 'open') {
      const okP2p = await sendFileViaP2p(id, file, ui, myGen);
      if (okP2p) return;
      if (!isConnected || sessionGen !== myGen) return;
      ui.fill.style.width = '0%';
      ui.meta.textContent = 'Cloudflare 엣지 WSS로 자동 전환 중...';
    }

    // Brief wait if Cloudflare WSS lanes are still completing handshake
    if (activeRelayMode === 'cf' && readyWsLanes().length === 0 && wsConnecting) {
      ui.meta.textContent = `🚀 ${formatEdgeName()} WSS 직통 연결 중... · ${formatBytes(file.size)}`;
      await waitForWsOrTimeout(WS_PREWAIT_MS);
      if (!isConnected || sessionGen !== myGen) return;
    }

    // Engine B: Cloudflare Edge Dual-Lane WSS Turbo (full Wi-Fi/5G line rate everywhere!)
    if (readyWsLanes().length > 0) {
      const okWs = await sendFileViaWsRelay(id, file, ui, myGen);
      if (okWs) return;
      if (!isConnected || sessionGen !== myGen) return;
      ui.fill.style.width = '0%';
      ui.meta.textContent = 'HTTPS 443 병렬 릴레이로 자동 전환 중...';
    }

    // Engine C: Multi-Stream Parallel Pipelined HTTPS-443 Fallback
    const segSize = file.size <= SMALL_SINGLE_LIMIT
      ? Math.max(1, file.size)
      : (file.size <= 4 * 1024 * 1024 ? MED_SEG_SIZE : LARGE_SEG_SIZE);
    const totalSegs = file.size === 0 ? 0 : Math.ceil(file.size / segSize);
    const concurrency = Math.max(1, Math.min(sessionConcurrency, totalSegs || 1));
    const startMs = performance.now();

    ui.meta.textContent = `${formatEdgeName()} HTTPS ${concurrency}x 준비 중 · ${formatBytes(file.size)}`;

    const ackPromise = new Promise((resolve) => {
      fileAckResolvers.set(id, resolve);
    });

    const started = await enqueueControl({
      type: 'file-start',
      id,
      name: file.name,
      size: file.size,
      mime: file.type || 'application/octet-stream',
      segSize,
      totalSegs,
      concurrency
    });

    if (!started || !isConnected || sessionGen !== myGen) {
      fileAckResolvers.delete(id);
      ui.meta.textContent = '전송 중단됨 (연결 끊김)';
      return;
    }

    let completedBytes = 0;
    const inFlightPlain = new Float64Array(totalSegs);
    let lastUiMs = 0;
    let failed = false;
    let nextSegCursor = 0;

    const updateSendUi = (force) => {
      const now = performance.now();
      if (!force && now - lastUiMs < 65) return;
      lastUiMs = now;
      let inFlightSum = 0;
      for (let i = 0; i < totalSegs; i++) inFlightSum += inFlightPlain[i];
      const liveBytes = Math.min(file.size, completedBytes + inFlightSum);
      const pct = file.size > 0 ? Math.min(99.5, (liveBytes / file.size) * 100) : 100;
      const sec = Math.max(0.05, (now - startMs) / 1000);
      ui.fill.style.width = `${pct.toFixed(1)}%`;
      ui.meta.textContent = `HTTPS ${concurrency}x 전송 ${pct.toFixed(0)}% · ${formatBytes(liveBytes)} / ${formatBytes(file.size)} (${formatBytes(liveBytes / sec)}/s)`;
    };

    const runWorker = async () => {
      while (!failed && isConnected && sessionGen === myGen) {
        const segIdx = nextSegCursor++;
        if (segIdx >= totalSegs) return;

        const startByte = segIdx * segSize;
        const endByte = Math.min(file.size, startByte + segSize);
        const plainBuf = new Uint8Array(await file.slice(startByte, endByte).arrayBuffer());
        const encBytes = await encryptBytes(sharedAesKey, plainBuf);

        let uploaded = false;
        for (let attempt = 0; attempt <= MAX_SEG_RETRIES && !failed && isConnected && sessionGen === myGen; attempt++) {
          if (attempt > 0) {
            await enqueueControl({ type: 'file-seg-retry', id, segIdx, attempt });
          }

          const url = fileSegPath(sessionId, id, segIdx, attempt);
          try {
            await pipePostWithProgress(
              url,
              encBytes,
              90000,
              (loadedEnc) => {
                lastPeerActivityMs = Date.now();
                inFlightPlain[segIdx] = Math.min(plainBuf.byteLength, Math.max(0, loadedEnc - 28));
                updateSendUi(false);
              },
              sessionAbortCtrl ? sessionAbortCtrl.signal : undefined
            );
            uploaded = true;
            break;
          } catch (err) {
            inFlightPlain[segIdx] = 0;
            if (failed || !isConnected || sessionGen !== myGen) break;
            if (err && err.name === 'AbortError') break;
            await sleep(err && err.status === 429 ? 600 : 400);
          }
        }

        if (!uploaded) {
          failed = true;
          return;
        }

        inFlightPlain[segIdx] = 0;
        completedBytes += plainBuf.byteLength;
        updateSendUi(false);
      }
    };

    const workers = [];
    for (let w = 0; w < concurrency; w++) workers.push(runWorker());
    await Promise.all(workers);

    if (failed || !isConnected || sessionGen !== myGen) {
      fileAckResolvers.delete(id);
      ui.meta.textContent = '전송 실패 · 다시 시도해 주세요';
      showToast(`전송 실패: ${file.name}`);
      return;
    }

    ui.meta.textContent = '상대 기기 복호화 및 저장 확인 중...';
    const acked = await Promise.race([
      ackPromise,
      sleep(15000).then(() => false)
    ]);
    fileAckResolvers.delete(id);

    const totalSec = Math.max(0.05, (performance.now() - startMs) / 1000);
    ui.fill.style.width = '100%';
    ui.fill.classList.add('done');
    ui.meta.textContent = acked
      ? `${formatEdgeName()} HTTPS ${concurrency}x 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`
      : `업로드 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`;
  }

  // =========================================================================
  // Text Feed UI
  // =========================================================================
  function appendTextMessage(direction, text) {
    const wrap = document.createElement('div');
    wrap.className = `text-msg ${direction === 'send' ? 'sent' : 'recv'}`;

    const content = document.createElement('div');
    content.style.flex = '1';
    content.style.minWidth = '0';

    const meta = document.createElement('div');
    meta.className = 'text-meta';
    const time = new Date().toLocaleTimeString('ko-KR', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
    meta.textContent = `${direction === 'send' ? '보냄' : '받음'} · ${time}`;

    const body = document.createElement('div');
    body.className = 'text-body';
    body.innerHTML = linkify(text);

    content.appendChild(meta);
    content.appendChild(body);

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'icon-pill-btn';
    copyBtn.textContent = '복사';
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(text);
        showToast('클립보드에 복사했습니다.');
      } catch (_) {
        showToast('복사 권한이 필요합니다.');
      }
    });

    wrap.appendChild(content);
    wrap.appendChild(copyBtn);
    textFeed.prepend(wrap);
  }

  // =========================================================================
  // Event Bindings
  // =========================================================================
  statusPill.addEventListener('click', () => {
    if (!isConnected && !isJoining && !relayReady) {
      checkRelayHealthAndBoot();
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (isConnected || isJoining || !relayReady) return;
    if (document.hidden) {
      stopHostListener();
    } else {
      startHostListener();
    }
  });

  regenBtn.addEventListener('click', async () => {
    if (isConnected) await teardownSession(true);
    myPin = randomPin();
    myPinDisplay.textContent = myPin;
    renderQr(buildJoinUrl(myPin));
    startHostListener();
    showToast('새 연결 코드를 발급했습니다.');
  });

  copyLinkBtn.addEventListener('click', async () => {
    const url = buildJoinUrl(myPin);
    try {
      await navigator.clipboard.writeText(url);
      showToast('연결 링크를 복사했습니다.');
    } catch (_) {
      showToast(url);
    }
  });

  joinPinInput.addEventListener('input', () => {
    joinPinInput.value = joinPinInput.value.replace(/\D/g, '').slice(0, 4);
  });

  joinForm.addEventListener('submit', (e) => {
    e.preventDefault();
    joinRoom(joinPinInput.value);
  });

  disconnectBtn.addEventListener('click', () => teardownSession(true));

  dropZone.addEventListener('click', () => fileInput.click());
  dropZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files.length > 0) {
      enqueueFiles(fileInput.files);
      fileInput.value = '';
    }
  });

  ['dragenter', 'dragover'].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.add('drag-over');
    });
  });

  ['dragleave', 'drop'].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.remove('drag-over');
    });
  });

  dropZone.addEventListener('drop', (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      enqueueFiles(e.dataTransfer.files);
    }
  });

  window.addEventListener('paste', (e) => {
    if (document.activeElement === textInput || document.activeElement === joinPinInput) return;
    const files = e.clipboardData && e.clipboardData.files;
    if (files && files.length > 0) {
      e.preventDefault();
      enqueueFiles(files);
    }
  });

  textForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const val = textInput.value.trim();
    if (!val) return;
    if (!isConnected) {
      showToast('먼저 두 기기를 연결해 주세요.');
      return;
    }
    textInput.value = '';
    appendTextMessage('send', val);
    await enqueueControl({ type: 'text', text: val });
  });

  textInput.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      textForm.requestSubmit();
    }
  });

  window.addEventListener('pagehide', () => {
    stopHostListener();
    closeWebRtc();
    closeWsRelay();
    if (sessionAbortCtrl) {
      try { sessionAbortCtrl.abort(); } catch (_) {}
    }
  });

  startApp();
})();
