(() => {
  'use strict';

  const PEER_PREFIX = 'wodyd1421-drop-v1-';
  const CHUNK_SIZE = 64 * 1024; // 64 KB chunks for stable mobile WebRTC streaming
  const MAX_BUFFERED = 4 * 1024 * 1024; // 4 MB backpressure ceiling

  const ICE_CONFIG = {
    iceCandidatePoolSize: 10,
    iceServers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' },
      { urls: 'stun:stun2.l.google.com:19302' },
      { urls: 'stun:stun.cloudflare.com:3478' }
    ]
  };

  // DOM elements
  const statusPill = document.getElementById('statusPill');
  const statusText = document.getElementById('statusText');
  const pairingCard = document.getElementById('pairingCard');
  const connectedBar = document.getElementById('connectedBar');
  const connectedLabel = document.getElementById('connectedLabel');
  const connectedMeta = document.getElementById('connectedMeta');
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

  // State
  let peer = null;
  let activeConn = null;
  let myPin = '';
  let pendingAutoJoinPin = parseJoinPinFromHash();
  let isSending = false;
  const sendQueue = []; // { id, file, ui }
  let activeReceive = null; // { id, name, size, mime, receivedBytes, chunks, startMs, ui }
  let pendingAckResolver = null;
  let toastTimer = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 2600);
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

  function parseJoinPinFromHash() {
    const hash = window.location.hash || '';
    const m = hash.match(/join=(\d{4})/);
    if (m) return m[1];
    const params = new URLSearchParams(window.location.search);
    const q = params.get('join');
    return q && /^\d{4}$/.test(q) ? q : null;
  }

  function buildJoinUrl(pin) {
    const base = window.location.origin + window.location.pathname;
    return `${base}#join=${pin}`;
  }

  function renderQr(url) {
    if (typeof window.qrcode !== 'function') {
      qrContainer.innerHTML = '<span style="color:#334155;font-size:11px;text-align:center;">QR 로드 중</span>';
      return;
    }
    try {
      const qr = window.qrcode(0, 'M');
      qr.addData(url);
      qr.make();
      qrContainer.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
    } catch (err) {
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
    const escaped = escapeHtml(text);
    return escaped.replace(/(https?:\/\/[^\s]+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');
  }

  function updateQueueBadge() {
    if (sendQueue.length > 0 && (!activeConn || !activeConn.open)) {
      queueCountBadge.textContent = `연결 대기 ${sendQueue.length}개`;
      queueCountBadge.classList.remove('hidden');
    } else {
      queueCountBadge.classList.add('hidden');
    }
  }

  // Initialize PeerJS
  function initPeer(retryCount = 0) {
    if (typeof window.Peer !== 'function') {
      if (retryCount < 25) {
        setTimeout(() => initPeer(retryCount + 1), 250);
        return;
      }
      setStatus('error', 'PeerJS 로드 실패');
      showToast('네트워크 연결을 확인하고 새로고침해 주세요.');
      return;
    }

    if (peer && !peer.destroyed) {
      try { peer.destroy(); } catch (_) {}
    }

    myPin = randomPin();
    myPinDisplay.textContent = myPin;
    renderQr(buildJoinUrl(myPin));
    setStatus('connecting', '서버 연결 중...');

    peer = new window.Peer(PEER_PREFIX + myPin, {
      debug: 0,
      config: ICE_CONFIG
    });

    peer.on('open', () => {
      setStatus('ready', '연결 대기 중');
      if (pendingAutoJoinPin) {
        const target = pendingAutoJoinPin;
        pendingAutoJoinPin = null;
        joinPinInput.value = target;
        // Clear hash cleanly so refresh does not loop
        history.replaceState(null, '', window.location.pathname);
        connectToPin(target);
      }
    });

    peer.on('connection', (conn) => {
      if (activeConn && activeConn.open) {
        conn.close();
        return;
      }
      setupConnection(conn, '상대 기기가 연결됨');
    });

    peer.on('error', (err) => {
      if (err && err.type === 'unavailable-id') {
        initPeer();
        return;
      }
      if (err && err.type === 'peer-unavailable') {
        setStatus('ready', '코드 없음');
        showToast('해당 4자리 코드의 기기를 찾을 수 없습니다.');
        joinBtn.disabled = false;
        joinBtn.textContent = '연결';
        return;
      }
      setStatus('error', '연결 오류');
      showToast('연결 오류: ' + (err?.type || '네트워크 확인'));
      joinBtn.disabled = false;
      joinBtn.textContent = '연결';
    });

    peer.on('disconnected', () => {
      if (peer && !peer.destroyed && (!activeConn || !activeConn.open)) {
        setStatus('connecting', '재연결 중...');
        setTimeout(() => {
          if (peer && !peer.destroyed && peer.disconnected) {
            try { peer.reconnect(); } catch (_) {}
          }
        }, 1200);
      }
    });
  }

  function connectToPin(pin) {
    const clean = (pin || '').replace(/\D/g, '');
    if (clean.length !== 4) {
      showToast('4자리 숫자를 입력해 주세요.');
      return;
    }
    if (clean === myPin) {
      showToast('자기 자신의 코드에는 연결할 수 없습니다.');
      return;
    }
    if (!peer || !peer.open) {
      pendingAutoJoinPin = clean;
      showToast('서버 준비 후 자동으로 연결합니다...');
      return;
    }

    joinBtn.disabled = true;
    joinBtn.textContent = '연결 중...';
    setStatus('connecting', `${clean} 연결 중...`);

    const conn = peer.connect(PEER_PREFIX + clean, {
      reliable: true,
      serialization: 'binary'
    });
    setupConnection(conn, `코드 ${clean} 기기와 연결됨`);
  }

  function setupConnection(conn, label) {
    activeConn = conn;

    const openTimeout = setTimeout(() => {
      if (activeConn === conn && !conn.open) {
        setStatus('error', '연결 시간 초과');
        showToast('연결 시간 초과 — 두 기기가 같은 Wi-Fi인지 확인해 주세요.');
        joinBtn.disabled = false;
        joinBtn.textContent = '연결';
        try { conn.close(); } catch (_) {}
      }
    }, 15000);

    conn.on('open', () => {
      clearTimeout(openTimeout);
      setStatus('connected', 'P2P 연결됨');
      pairingCard.classList.add('hidden');
      connectedBar.classList.remove('hidden');
      connectedLabel.textContent = label;
      connectedMeta.textContent = 'WebRTC 암호화 직접 연결 · 양방향 전송 가능';
      joinBtn.disabled = false;
      joinBtn.textContent = '연결';
      showToast('기기가 연결되었습니다!');
      updateQueueBadge();
      drainSendQueue();
    });

    conn.on('data', (data) => handleIncomingData(data));

    conn.on('close', () => {
      clearTimeout(openTimeout);
      if (activeConn === conn) {
        activeConn = null;
      }
      isSending = false;
      if (pendingAckResolver) {
        pendingAckResolver();
        pendingAckResolver = null;
      }
      activeReceive = null;
      pairingCard.classList.remove('hidden');
      connectedBar.classList.add('hidden');
      joinBtn.disabled = false;
      joinBtn.textContent = '연결';
      setStatus(peer && peer.open ? 'ready' : 'connecting', peer && peer.open ? '연결 대기 중' : '준비 중...');
      showToast('기기 연결이 종료되었습니다.');
      updateQueueBadge();
    });

    conn.on('error', () => {
      clearTimeout(openTimeout);
      showToast('전송 채널 오류가 발생했습니다.');
    });
  }

  // UI creation for file items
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

  // Enqueue files to send
  function enqueueFiles(fileList) {
    const files = Array.from(fileList || []).filter((f) => f && f.size >= 0);
    if (!files.length) return;

    for (const file of files) {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const ui = createFileItemUI('send', file.name, file.size);
      if (!activeConn || !activeConn.open) {
        ui.meta.textContent = `연결 대기 중 · ${formatBytes(file.size)}`;
      } else {
        ui.meta.textContent = `전송 대기 · ${formatBytes(file.size)}`;
      }
      sendQueue.push({ id, file, ui });
    }

    updateQueueBadge();
    if (activeConn && activeConn.open) {
      drainSendQueue();
    } else {
      showToast(`${files.length}개 파일 대기열에 추가됨 — 기기를 연결하면 바로 전송됩니다.`);
    }
  }

  async function waitForBufferDrain(dc) {
    while (dc && dc.bufferedAmount > MAX_BUFFERED && activeConn && activeConn.open) {
      await new Promise((resolve) => setTimeout(resolve, 16));
    }
  }

  async function drainSendQueue() {
    if (isSending || !activeConn || !activeConn.open) return;
    isSending = true;

    try {
      while (sendQueue.length > 0 && activeConn && activeConn.open) {
        const item = sendQueue.shift();
        updateQueueBadge();
        await sendSingleFile(item);
      }
    } finally {
      isSending = false;
      updateQueueBadge();
    }
  }

  async function sendSingleFile({ id, file, ui }) {
    const conn = activeConn;
    if (!conn || !conn.open) return;

    const startMs = performance.now();
    conn.send({
      type: 'file-start',
      id,
      name: file.name,
      size: file.size,
      mime: file.type || 'application/octet-stream'
    });

    const dc = conn.dataChannel;
    let offset = 0;

    while (offset < file.size && activeConn === conn && conn.open) {
      if (dc && dc.bufferedAmount > MAX_BUFFERED) {
        await waitForBufferDrain(dc);
      }
      const slice = file.slice(offset, offset + CHUNK_SIZE);
      const buf = await slice.arrayBuffer();
      conn.send(buf);
      offset += buf.byteLength;

      const pct = file.size > 0 ? Math.min(100, (offset / file.size) * 100) : 100;
      const elapsedSec = Math.max(0.05, (performance.now() - startMs) / 1000);
      const speed = offset / elapsedSec;
      ui.fill.style.width = `${pct.toFixed(1)}%`;
      ui.meta.textContent = `전송 중 ${pct.toFixed(0)}% · ${formatBytes(offset)} / ${formatBytes(file.size)} (${formatBytes(speed)}/s)`;
    }

    if (activeConn !== conn || !conn.open) {
      ui.meta.textContent = '전송 중단됨 (연결 끊김)';
      return;
    }

    conn.send({ type: 'file-end', id, size: file.size });

    // Wait briefly for receiver ack so sequential files stay cleanly ordered
    await new Promise((resolve) => {
      pendingAckResolver = resolve;
      setTimeout(() => {
        if (pendingAckResolver === resolve) {
          pendingAckResolver = null;
          resolve();
        }
      }, 4000);
    });

    const totalSec = Math.max(0.05, (performance.now() - startMs) / 1000);
    ui.fill.style.width = '100%';
    ui.fill.classList.add('done');
    ui.meta.textContent = `전송 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`;
  }

  // Handle incoming messages & binary chunks
  function handleIncomingData(data) {
    if (data instanceof ArrayBuffer || ArrayBuffer.isView(data) || data instanceof Blob) {
      if (!activeReceive) return;
      let byteLen = 0;
      if (data instanceof ArrayBuffer) {
        activeReceive.chunks.push(data);
        byteLen = data.byteLength;
      } else if (data instanceof Blob) {
        activeReceive.chunks.push(data);
        byteLen = data.size;
      } else {
        const chunk = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        activeReceive.chunks.push(chunk);
        byteLen = chunk.byteLength;
      }
      activeReceive.receivedBytes += byteLen;

      const pct = activeReceive.size > 0
        ? Math.min(100, (activeReceive.receivedBytes / activeReceive.size) * 100)
        : 100;
      const elapsedSec = Math.max(0.05, (performance.now() - activeReceive.startMs) / 1000);
      const speed = activeReceive.receivedBytes / elapsedSec;
      activeReceive.ui.fill.style.width = `${pct.toFixed(1)}%`;
      activeReceive.ui.meta.textContent = `수신 중 ${pct.toFixed(0)}% · ${formatBytes(activeReceive.receivedBytes)} / ${formatBytes(activeReceive.size)} (${formatBytes(speed)}/s)`;
      return;
    }

    if (!data || typeof data !== 'object') return;

    if (data.type === 'file-start') {
      const ui = createFileItemUI('recv', data.name, data.size);
      activeReceive = {
        id: data.id,
        name: data.name,
        size: data.size,
        mime: data.mime || 'application/octet-stream',
        receivedBytes: 0,
        chunks: [],
        startMs: performance.now(),
        ui
      };
      return;
    }

    if (data.type === 'file-end') {
      if (!activeReceive || activeReceive.id !== data.id) return;
      const rec = activeReceive;
      activeReceive = null;

      const blob = new Blob(rec.chunks, { type: rec.mime });
      const blobUrl = URL.createObjectURL(blob);

      rec.ui.fill.style.width = '100%';
      rec.ui.fill.classList.add('done');
      rec.ui.meta.textContent = `수신 완료 · ${formatBytes(blob.size)}`;

      const saveLink = document.createElement('a');
      saveLink.href = blobUrl;
      saveLink.download = rec.name;
      saveLink.className = 'save-link';
      saveLink.textContent = '저장';
      rec.ui.actions.appendChild(saveLink);

      if (rec.mime.startsWith('image/')) {
        const img = document.createElement('img');
        img.src = blobUrl;
        img.alt = rec.name;
        img.className = 'preview-img';
        rec.ui.el.appendChild(img);
      }

      // Attempt automatic download (works on desktop & most mobile browsers; button remains as backup)
      try { saveLink.click(); } catch (_) {}

      if (activeConn && activeConn.open) {
        activeConn.send({ type: 'file-ack', id: rec.id });
      }
      showToast(`수신 완료: ${rec.name}`);
      return;
    }

    if (data.type === 'file-ack') {
      if (pendingAckResolver) {
        const fn = pendingAckResolver;
        pendingAckResolver = null;
        fn();
      }
      return;
    }

    if (data.type === 'text') {
      appendTextMessage('recv', data.text || '');
      showToast('텍스트를 받았습니다.');
    }
  }

  function appendTextMessage(direction, text) {
    const wrap = document.createElement('div');
    wrap.className = `text-msg ${direction === 'send' ? 'sent' : 'recv'}`;

    const content = document.createElement('div');
    content.style.flex = '1';
    content.style.minWidth = '0';

    const meta = document.createElement('div');
    meta.className = 'text-meta';
    const time = new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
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

  // Event listeners
  regenBtn.addEventListener('click', () => {
    if (activeConn && activeConn.open) {
      activeConn.close();
    }
    initPeer();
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
    connectToPin(joinPinInput.value);
  });

  disconnectBtn.addEventListener('click', () => {
    if (activeConn) {
      activeConn.close();
    }
  });

  // Drop zone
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

  // Global clipboard paste for images / files (Cmd+V / Ctrl+V)
  window.addEventListener('paste', (e) => {
    if (document.activeElement === textInput || document.activeElement === joinPinInput) return;
    const files = e.clipboardData && e.clipboardData.files;
    if (files && files.length > 0) {
      e.preventDefault();
      enqueueFiles(files);
    }
  });

  // Text send
  textForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const val = textInput.value.trim();
    if (!val) return;
    if (!activeConn || !activeConn.open) {
      showToast('먼저 두 기기를 연결해 주세요.');
      return;
    }
    activeConn.send({ type: 'text', text: val });
    appendTextMessage('send', val);
    textInput.value = '';
  });

  textInput.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      textForm.requestSubmit();
    }
  });

  // Start
  initPeer();
})();
