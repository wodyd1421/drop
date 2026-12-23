(() => {
  'use strict';

  /**
   * Drop v3 — 100% Pure HTTPS (Port 443) End-to-End Encrypted File & Text Transfer
   *
   * Why v3 fixes POSTECH / Campus / Corporate Wi-Fi completely:
   * - ZERO non-standard ports (no 8084/8884 MQTT ports blocked by campus firewalls)
   * - ZERO WebSockets (works even through strict HTTP proxies that drop Upgrade headers)
   * - ZERO UDP / STUN / WebRTC P2P probes (immune to AP Isolation & Hairpin NAT)
   * - 100% standard HTTPS Port 443 GET/POST via Piping Server (https://ppng.io)
   * - Zero-preflight CORS simple requests (Content-Type: text/plain) for low latency
   * - Full browser-side ECDH P-256 + AES-256-GCM End-to-End Encryption (server sees only ciphertext)
   * - Adaptive 4 MB segmented streaming with live byte-level progress & automatic per-segment retry
   */

  const APP_VERSION = 'v3.0';
  const PIPE_BASE = 'https://ppng.io';
  const TOPIC_PREFIX = 'wodyd1421-drop-v3';
  const SMALL_SINGLE_LIMIT = 8 * 1024 * 1024; // <= 8 MB sent in 1 HTTPS stream for peak speed
  const FILE_SEG_SIZE = 4 * 1024 * 1024;      // 4 MB AES-GCM segments for large files (low RAM)
  const HOST_LISTEN_REFRESH_MS = 40000;       // Refresh idle pairing GET before campus 60s proxy timeout
  const CTRL_GET_TIMEOUT_MS = 32000;          // Refresh idle control GET cleanly
  const CTRL_POST_TIMEOUT_MS = 24000;
  const KEEPALIVE_INTERVAL_MS = 18000;        // Keeps every HTTPS hop < 20s (beats 30s/60s firewalls)
  const PEER_STALE_MS = 75000;
  const MAX_SEG_RETRIES = 3;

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
  // Crypto Helpers (ECDH P-256 + AES-256-GCM)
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
  // Pure HTTPS-443 Pipe Primitives (Zero CORS Preflight, Zero WebSockets)
  // =========================================================================
  function pairPath(pin) {
    return `${PIPE_BASE}/${TOPIC_PREFIX}-p-${pin}`;
  }

  function ackPath(pin, nonce) {
    return `${PIPE_BASE}/${TOPIC_PREFIX}-a-${pin}-${nonce}`;
  }

  function ctrlPath(sid, dir, seq) {
    return `${PIPE_BASE}/${TOPIC_PREFIX}-c-${sid}-${dir}-${seq}`;
  }

  function fileSegPath(sid, fileId, segIdx, attempt) {
    return `${PIPE_BASE}/${TOPIC_PREFIX}-f-${sid}-${fileId}-${segIdx}-${attempt}`;
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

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
      // Using Blob with text/plain avoids CORS OPTIONS preflight while preserving exact binary bytes
      const body = new Blob([bytes], { type: 'text/plain' });
      const res = await fetch(url, {
        method: 'POST',
        body,
        cache: 'no-store',
        signal: ctrl.signal
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      // Drain small response body so browser cleanly reuses the HTTPS keep-alive socket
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
          reject(new Error(`HTTP ${xhr.status}`));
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
  let relayReady = false;
  let relayRttMs = 0;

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

  // Transfer state
  let pendingAutoJoin = parseJoinFromHash();
  let isSendingFile = false;
  const sendQueue = []; // { id, file, ui }
  const activeReceives = new Map(); // fileId -> receive context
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

  function randomPin() {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return String(1000 + (arr[0] % 9000));
  }

  function parseJoinFromHash() {
    const hash = window.location.hash || '';
    const m = hash.match(/join=(\d{4})/);
    if (m) return { pin: m[1] };
    const params = new URLSearchParams(window.location.search);
    const q = params.get('join');
    return q && /^\d{4}$/.test(q) ? { pin: q } : null;
  }

  function buildJoinUrl(pin) {
    const base = window.location.origin + window.location.pathname;
    return `${base}#join=${pin}`;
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
  // Initialization & Port-443 Health Probe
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

  async function checkRelayHealthAndBoot() {
    setStatus('connecting', 'HTTPS 443 확인 중...');
    const t0 = performance.now();
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 6000);
      const res = await fetch(`${PIPE_BASE}/version`, {
        method: 'GET',
        cache: 'no-store',
        signal: ctrl.signal
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      relayRttMs = Math.max(1, Math.round(performance.now() - t0));
      relayReady = true;
      setStatus('ready', `대기 중 · 443 (${relayRttMs}ms)`);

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
      showToast('HTTPS 443 릴레이 응답 지연 — 3초 후 자동 재시도합니다.');
      setTimeout(() => {
        if (!isConnected && !isJoining) checkRelayHealthAndBoot();
      }, 3000);
    }
  }

  // =========================================================================
  // Host Pairing Listener (Pure HTTPS-443 GET with 40s Proxy-Safe Refresh)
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
    if (isConnected || isJoining || !myPin) return;

    const myEpoch = hostListenEpoch;
    const listenPin = myPin;

    while (myEpoch === hostListenEpoch && !isConnected && !isJoining) {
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

        // Valid joiner hello received! Derive shared AES-256-GCM key & send hello-ack
        setStatus('connecting', '암호화 키 교환 중...');
        const key = await deriveSharedAesKey(myEcdh.pair.privateKey, msg.pub);
        const ackPayload = textEncoder.encode(JSON.stringify({
          v: 3,
          t: 'hello-ack',
          from: myClientId,
          pub: myEcdh.pubJwk
        }));

        await pipePostBytes(ackPath(listenPin, msg.nonce), ackPayload, 12000, ctrl.signal);
        if (myEpoch !== hostListenEpoch || isConnected) return;

        sharedAesKey = key;
        enterSession({
          role: 'host',
          sid: msg.sid,
          label: `상대 기기가 코드 ${listenPin}로 연결됨`
        });
        return;
      } catch (err) {
        if (myEpoch !== hostListenEpoch || isConnected || isJoining) return;
        if (err && err.isTimeout) {
          // Normal 40s refresh to prevent campus Wi-Fi idle proxy drop
          await sleep(120);
          continue;
        }
        if (err && err.name === 'AbortError') return;
        await sleep(1000);
      }
    }
  }

  // =========================================================================
  // Joiner Pairing (Order-Independent Pure HTTPS-443 POST + GET)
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
      v: 3,
      t: 'hello',
      from: myClientId,
      nonce,
      sid,
      pub: myEcdh.pubJwk
    }));

    try {
      // Launch ack listener & hello post concurrently over standard HTTPS 443
      const ackPromise = pipeGetBytes(ackPath(clean, nonce), 14000, ctrl.signal);
      const helloPromise = pipePostBytes(pairPath(clean), helloPayload, 12000, ctrl.signal);

      // If hello POST fails with a real network error, abort waiting on ack early
      helloPromise.catch((e) => {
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
        label: `코드 ${clean} 기기와 연결됨`
      });
    } catch (err) {
      isJoining = false;
      joinAttemptCtrl = null;
      joinBtn.disabled = false;
      joinBtn.textContent = '연결';
      setStatus('ready', relayReady ? `대기 중 · 443 (${relayRttMs}ms)` : '대기 중');
      showToast('상대 화면의 4자리 코드가 열려 있는지 확인 후 다시 눌러 주세요.');
      startHostListener();
    }
  }

  // =========================================================================
  // Connected Session & Ordered Encrypted Control Channel (HTTPS 443)
  // =========================================================================
  function enterSession({ role, sid, label }) {
    stopHostListener();
    sessionGen++;
    const myGen = sessionGen;
    sessionAbortCtrl = new AbortController();

    isConnected = true;
    sessionRole = role;
    sessionId = sid;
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
    setStatus('connected', 'HTTPS 443 연결됨');
    pairingCard.classList.add('hidden');
    connectedBar.classList.remove('hidden');
    connectedLabel.textContent = label;
    transportBadge.textContent = 'HTTPS 443 직통 · E2EE';
    transportBadge.className = 'transport-badge p2p';
    connectedMeta.textContent = '표준 443 포트 전용 · AES-256-GCM 암호화 · 포스텍/학교 Wi-Fi 완벽 대응';

    updateQueueBadge();
    showToast('기기가 암호화 연결되었습니다!');

    // Start control channel receiver & keep-alive loop
    runControlRecvLoop(myGen);
    clearInterval(keepaliveTimer);
    keepaliveTimer = setInterval(() => {
      if (!isConnected || sessionGen !== myGen) return;
      const now = Date.now();
      if (now - lastCtrlSentMs >= KEEPALIVE_INTERVAL_MS && ctrlSendQueue.length === 0 && !ctrlSending) {
        enqueueControl({ type: 'ka' });
      }
      if (now - lastPeerActivityMs >= PEER_STALE_MS && activeReceives.size === 0 && !isSendingFile) {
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

    if (sessionAbortCtrl) {
      try { sessionAbortCtrl.abort(); } catch (_) {}
      sessionAbortCtrl = null;
    }

    for (const rec of activeReceives.values()) {
      if (rec.segAbortCtrl) {
        try { rec.segAbortCtrl.abort(); } catch (_) {}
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
    setStatus('ready', relayReady ? `대기 중 · 443 (${relayRttMs}ms)` : '대기 중');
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
          // Peer likely closed tab or lost network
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
        if (statusText.textContent !== 'HTTPS 443 연결됨') {
          setStatus('connected', 'HTTPS 443 연결됨');
        }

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
          // Normal idle refresh — retry exact same inSeq
          await sleep(100);
          continue;
        }
        if (err && err.name === 'AbortError') return;
        await sleep(600);
      }
    }
  }

  function handleControlMessage(ctrl, myGen) {
    if (!ctrl || !ctrl.type) return;

    if (ctrl.type === 'ka') {
      return;
    }

    if (ctrl.type === 'bye') {
      teardownSession(false);
      showToast('상대 기기가 연결을 종료했습니다.');
      return;
    }

    if (ctrl.type === 'text') {
      appendTextMessage('recv', ctrl.text || '');
      showToast('텍스트를 받았습니다.');
      return;
    }

    if (ctrl.type === 'file-start') {
      startReceivingFile(ctrl, myGen);
      return;
    }

    if (ctrl.type === 'file-seg-retry') {
      const rec = activeReceives.get(ctrl.id);
      if (rec) {
        const prev = rec.attemptOverrides.get(ctrl.segIdx) || 0;
        if (ctrl.attempt > prev) {
          rec.attemptOverrides.set(ctrl.segIdx, ctrl.attempt);
        }
        if (rec.currentSegIdx === ctrl.segIdx && ctrl.attempt > rec.currentAttempt && rec.segAbortCtrl) {
          try { rec.segAbortCtrl.abort(); } catch (_) {}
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
  // High-Speed Segmented E2EE File Receiving (Pure HTTPS 443)
  // =========================================================================
  async function startReceivingFile(ctrl, myGen) {
    const ui = createFileItemUI('recv', ctrl.name, ctrl.size);
    const totalSegs = Number(ctrl.totalSegs || 0);

    if (totalSegs === 0) {
      finalizeReceivedFile({
        id: ctrl.id,
        name: ctrl.name,
        size: 0,
        mime: ctrl.mime || 'application/octet-stream',
        segments: [],
        startMs: performance.now(),
        ui
      });
      return;
    }

    const rec = {
      id: ctrl.id,
      name: ctrl.name,
      size: ctrl.size,
      mime: ctrl.mime || 'application/octet-stream',
      segSize: ctrl.segSize || FILE_SEG_SIZE,
      totalSegs,
      segments: new Array(totalSegs),
      completedBytes: 0,
      startMs: performance.now(),
      ui,
      currentSegIdx: 0,
      currentAttempt: 0,
      attemptOverrides: new Map(),
      segAbortCtrl: null
    };
    activeReceives.set(ctrl.id, rec);
    ui.meta.textContent = `수신 준비 중 · ${formatBytes(ctrl.size)}`;

    try {
      for (let segIdx = 0; segIdx < totalSegs; segIdx++) {
        if (!isConnected || sessionGen !== myGen) {
          ui.meta.textContent = '수신 중단됨 (연결 끊김)';
          activeReceives.delete(ctrl.id);
          return;
        }

        rec.currentSegIdx = segIdx;
        let attempt = rec.attemptOverrides.get(segIdx) || 0;
        let localErrors = 0;
        let decrypted = null;

        while (attempt <= MAX_SEG_RETRIES && localErrors <= MAX_SEG_RETRIES && isConnected && sessionGen === myGen) {
          rec.currentAttempt = attempt;
          const segCtrl = new AbortController();
          rec.segAbortCtrl = segCtrl;

          // Tie to session abort too
          const onSessionAbort = () => segCtrl.abort();
          if (sessionAbortCtrl) {
            sessionAbortCtrl.signal.addEventListener('abort', onSessionAbort, { once: true });
          }

          try {
            const url = fileSegPath(sessionId, ctrl.id, segIdx, attempt);
            const encBytes = await pipeGetWithProgress(
              url,
              90000,
              (loadedEnc) => {
                lastPeerActivityMs = Date.now();
                const approxPlain = Math.max(0, loadedEnc - 28);
                const liveBytes = Math.min(rec.size, rec.completedBytes + approxPlain);
                const pct = rec.size > 0 ? Math.min(99.5, (liveBytes / rec.size) * 100) : 100;
                const sec = Math.max(0.05, (performance.now() - rec.startMs) / 1000);
                const speed = liveBytes / sec;
                rec.ui.fill.style.width = `${pct.toFixed(1)}%`;
                rec.ui.meta.textContent = `수신 중 ${pct.toFixed(0)}% · ${formatBytes(liveBytes)} / ${formatBytes(rec.size)} (${formatBytes(speed)}/s)`;
              },
              segCtrl.signal
            );

            decrypted = await decryptBytes(sharedAesKey, encBytes);
            lastPeerActivityMs = Date.now();
            break;
          } catch (err) {
            if (!isConnected || sessionGen !== myGen) return;
            const override = rec.attemptOverrides.get(segIdx) || 0;
            if (override > attempt) {
              attempt = override;
              rec.ui.meta.textContent = `구간 재전송 수신 중 (${attempt}/${MAX_SEG_RETRIES})...`;
              continue;
            }
            localErrors++;
            if (localErrors <= MAX_SEG_RETRIES) {
              rec.ui.meta.textContent = `구간 재연결 중 (${localErrors}/${MAX_SEG_RETRIES})...`;
              await sleep(400);
            }
          } finally {
            if (sessionAbortCtrl) {
              sessionAbortCtrl.signal.removeEventListener('abort', onSessionAbort);
            }
            rec.segAbortCtrl = null;
          }
        }

        if (!decrypted) {
          rec.ui.meta.textContent = '수신 실패 · 네트워크가 일시 중단되었습니다';
          activeReceives.delete(ctrl.id);
          showToast(`수신 실패: ${rec.name}`);
          return;
        }

        rec.segments[segIdx] = decrypted;
        rec.completedBytes += decrypted.byteLength;
        const pct = rec.size > 0 ? Math.min(100, (rec.completedBytes / rec.size) * 100) : 100;
        const sec = Math.max(0.05, (performance.now() - rec.startMs) / 1000);
        rec.ui.fill.style.width = `${pct.toFixed(1)}%`;
        rec.ui.meta.textContent = `수신 중 ${pct.toFixed(0)}% · ${formatBytes(rec.completedBytes)} / ${formatBytes(rec.size)} (${formatBytes(rec.completedBytes / sec)}/s)`;
      }

      activeReceives.delete(ctrl.id);
      finalizeReceivedFile(rec);
    } catch (_) {
      activeReceives.delete(ctrl.id);
      ui.meta.textContent = '수신 오류가 발생했습니다.';
    }
  }

  function finalizeReceivedFile(rec) {
    const blob = new Blob(rec.segments || [], { type: rec.mime });
    rec.segments = null; // Free segment array immediately
    const blobUrl = URL.createObjectURL(blob);

    rec.ui.fill.style.width = '100%';
    rec.ui.fill.classList.add('done');
    const sec = Math.max(0.05, (performance.now() - rec.startMs) / 1000);
    rec.ui.meta.textContent = `수신 완료 · ${formatBytes(blob.size)} (${formatBytes(blob.size / sec)}/s)`;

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

    enqueueControl({ type: 'file-ack', id: rec.id }).catch(() => {});
    showToast(`수신 완료: ${rec.name} (자동 저장 안 되면 '저장' 탭)`);
  }

  // =========================================================================
  // High-Speed Segmented E2EE File Sending (Pure HTTPS 443)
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

    const segSize = file.size <= SMALL_SINGLE_LIMIT ? Math.max(1, file.size) : FILE_SEG_SIZE;
    const totalSegs = file.size === 0 ? 0 : Math.ceil(file.size / segSize);
    const startMs = performance.now();

    ui.meta.textContent = `상대 연결 준비 중 · ${formatBytes(file.size)}`;

    // Prepare file-ack waiter BEFORE sending file-start (avoids any race on 0-byte / tiny files)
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
      totalSegs
    });

    if (!started || !isConnected || sessionGen !== myGen) {
      fileAckResolvers.delete(id);
      ui.meta.textContent = '전송 중단됨 (연결 끊김)';
      return;
    }

    let completedBytes = 0;
    for (let segIdx = 0; segIdx < totalSegs; segIdx++) {
      if (!isConnected || sessionGen !== myGen) {
        fileAckResolvers.delete(id);
        ui.meta.textContent = '전송 중단됨 (연결 끊김)';
        return;
      }

      const startByte = segIdx * segSize;
      const endByte = Math.min(file.size, startByte + segSize);
      const plainBuf = new Uint8Array(await file.slice(startByte, endByte).arrayBuffer());
      const encBytes = await encryptBytes(sharedAesKey, plainBuf);

      let uploaded = false;
      for (let attempt = 0; attempt <= MAX_SEG_RETRIES && isConnected && sessionGen === myGen; attempt++) {
        if (attempt > 0) {
          ui.meta.textContent = `구간 재전송 중 (${attempt}/${MAX_SEG_RETRIES})...`;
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
              const approxPlain = Math.min(plainBuf.byteLength, Math.max(0, loadedEnc - 28));
              const liveBytes = Math.min(file.size, completedBytes + approxPlain);
              const pct = file.size > 0 ? Math.min(99.5, (liveBytes / file.size) * 100) : 100;
              const sec = Math.max(0.05, (performance.now() - startMs) / 1000);
              const speed = liveBytes / sec;
              ui.fill.style.width = `${pct.toFixed(1)}%`;
              ui.meta.textContent = `HTTPS 전송 ${pct.toFixed(0)}% · ${formatBytes(liveBytes)} / ${formatBytes(file.size)} (${formatBytes(speed)}/s)`;
            },
            sessionAbortCtrl ? sessionAbortCtrl.signal : undefined
          );
          uploaded = true;
          break;
        } catch (err) {
          if (!isConnected || sessionGen !== myGen) break;
          if (err && err.name === 'AbortError') break;
          await sleep(450);
        }
      }

      if (!uploaded) {
        fileAckResolvers.delete(id);
        ui.meta.textContent = '전송 실패 · 다시 시도해 주세요';
        showToast(`전송 실패: ${file.name}`);
        return;
      }

      completedBytes += plainBuf.byteLength;
      const pct = file.size > 0 ? Math.min(99.5, (completedBytes / file.size) * 100) : 100;
      const sec = Math.max(0.05, (performance.now() - startMs) / 1000);
      ui.fill.style.width = `${pct.toFixed(1)}%`;
      ui.meta.textContent = `HTTPS 전송 ${pct.toFixed(0)}% · ${formatBytes(completedBytes)} / ${formatBytes(file.size)} (${formatBytes(completedBytes / sec)}/s)`;
    }

    // Wait for receiver's AES-GCM verified file-ack (up to 15s)
    ui.meta.textContent = `상대 기기 복호화 및 저장 확인 중...`;
    const acked = await Promise.race([
      ackPromise,
      sleep(15000).then(() => false)
    ]);
    fileAckResolvers.delete(id);

    const totalSec = Math.max(0.05, (performance.now() - startMs) / 1000);
    ui.fill.style.width = '100%';
    ui.fill.classList.add('done');
    ui.meta.textContent = acked
      ? `전송 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`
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
    if (sessionAbortCtrl) {
      try { sessionAbortCtrl.abort(); } catch (_) {}
    }
  });

  startApp();
})();
