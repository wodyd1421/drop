(() => {
  'use strict';

  /**
   * Drop v2 — Dual-Transport End-to-End Encrypted File & Text Transfer
   * 1) Instant Pairing & Wi-Fi-proof E2EE WSS Relay (MQTT 3.1.1 over TLS WebSocket + ECDH P-256 + AES-256-GCM)
   *    -> Works 100% behind University/Corporate Wi-Fi AP Isolation & Hairpin NAT (no UDP required!)
   * 2) Automatic Background WebRTC Direct P2P Upgrade (RTCPeerConnection signaled over E2EE channel)
   *    -> Automatically upgrades to direct P2P when network allows for max throughput on huge files.
   */

  const BROKERS = [
    'wss://broker.emqx.io:8084/mqtt',
    'wss://broker.hivemq.com:8884/mqtt'
  ];
  const TOPIC_ROOT = 'wodyd1421/drop/v2/';
  const RELAY_CHUNK_SIZE = 48 * 1024;   // 48 KB encrypted chunks for WSS relay
  const P2P_CHUNK_SIZE = 64 * 1024;     // 64 KB chunks for direct WebRTC P2P
  const RELAY_WINDOW = 6;               // 6 chunks (288 KB) pipelined before ACK
  const P2P_MAX_BUFFERED = 4 * 1024 * 1024;

  const ICE_CONFIG = {
    iceCandidatePoolSize: 8,
    iceServers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' },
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
  // Minimal Pure-JS MQTT 3.1.1 over WebSocket Client (Zero Dependencies)
  // =========================================================================
  class MiniMqttWs {
    constructor(url) {
      this.url = url;
      this.ws = null;
      this.buf = new Uint8Array(0);
      this.packetId = 1;
      this.pingTimer = null;
      this.closed = false;
      this.onOpen = null;
      this.onMessage = null;
      this.onClose = null;
      this.onError = null;
    }

    connect() {
      const ws = new WebSocket(this.url, 'mqtt');
      ws.binaryType = 'arraybuffer';
      this.ws = ws;

      ws.onopen = () => {
        const cid = 'drop_' + randHex(10);
        const cidBytes = textEncoder.encode(cid);
        const vh = new Uint8Array(10 + 2 + cidBytes.length);
        // Protocol Name "MQTT", Level 4 (3.1.1), CleanSession=1 (0x02), KeepAlive=45s
        vh.set([0, 4, 77, 81, 84, 84, 4, 2, 0, 45], 0);
        vh[10] = (cidBytes.length >> 8) & 0xff;
        vh[11] = cidBytes.length & 0xff;
        vh.set(cidBytes, 12);
        this._sendPacket(0x10, vh);
      };

      ws.onmessage = (ev) => {
        const incoming = new Uint8Array(ev.data);
        const merged = new Uint8Array(this.buf.length + incoming.length);
        merged.set(this.buf, 0);
        merged.set(incoming, this.buf.length);
        this.buf = merged;
        this._parseLoop();
      };

      ws.onerror = (err) => {
        if (this.onError) this.onError(err);
      };

      ws.onclose = () => {
        clearInterval(this.pingTimer);
        if (!this.closed && this.onClose) this.onClose();
      };
    }

    subscribe(topic) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const pid = this._nextId();
      const tBytes = textEncoder.encode(topic);
      const body = new Uint8Array(2 + 2 + tBytes.length + 1);
      body[0] = (pid >> 8) & 0xff;
      body[1] = pid & 0xff;
      body[2] = (tBytes.length >> 8) & 0xff;
      body[3] = tBytes.length & 0xff;
      body.set(tBytes, 4);
      body[4 + tBytes.length] = 0x00; // QoS 0
      this._sendPacket(0x82, body);
    }

    unsubscribe(topic) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const pid = this._nextId();
      const tBytes = textEncoder.encode(topic);
      const body = new Uint8Array(2 + 2 + tBytes.length);
      body[0] = (pid >> 8) & 0xff;
      body[1] = pid & 0xff;
      body[2] = (tBytes.length >> 8) & 0xff;
      body[3] = tBytes.length & 0xff;
      body.set(tBytes, 4);
      this._sendPacket(0xa2, body);
    }

    publish(topic, payloadBytes) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const tBytes = textEncoder.encode(topic);
      const payload = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
      const body = new Uint8Array(2 + tBytes.length + payload.length);
      body[0] = (tBytes.length >> 8) & 0xff;
      body[1] = tBytes.length & 0xff;
      body.set(tBytes, 2);
      body.set(payload, 2 + tBytes.length);
      this._sendPacket(0x30, body); // PUBLISH QoS 0 (flow-controlled by app window ACKs)
    }

    close() {
      this.closed = true;
      clearInterval(this.pingTimer);
      try {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(new Uint8Array([0xe0, 0x00])); // DISCONNECT
        }
        if (this.ws) this.ws.close();
      } catch (_) {}
    }

    _nextId() {
      this.packetId = (this.packetId % 65534) + 1;
      return this.packetId;
    }

    _sendPacket(typeByte, body) {
      const rem = encodeVarInt(body.length);
      const pkt = new Uint8Array(1 + rem.length + body.length);
      pkt[0] = typeByte;
      pkt.set(rem, 1);
      pkt.set(body, 1 + rem.length);
      this.ws.send(pkt);
    }

    _parseLoop() {
      while (this.buf.length >= 2) {
        const typeByte = this.buf[0];
        let mult = 1;
        let remLen = 0;
        let pos = 1;
        let done = false;
        while (pos < this.buf.length) {
          const b = this.buf[pos++];
          remLen += (b & 0x7f) * mult;
          if ((b & 0x80) === 0) {
            done = true;
            break;
          }
          mult *= 128;
          if (pos > 5) return;
        }
        if (!done || this.buf.length < pos + remLen) return;

        const packetBody = this.buf.subarray(pos, pos + remLen);
        this.buf = this.buf.subarray(pos + remLen);

        const pktType = typeByte & 0xf0;
        if (pktType === 0x20) {
          // CONNACK
          if (packetBody.length >= 2 && packetBody[1] === 0) {
            clearInterval(this.pingTimer);
            this.pingTimer = setInterval(() => {
              if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                this.ws.send(new Uint8Array([0xc0, 0x00])); // PINGREQ
              }
            }, 25000);
            if (this.onOpen) this.onOpen();
          }
        } else if (pktType === 0x30) {
          // PUBLISH
          const qos = (typeByte >> 1) & 0x03;
          if (packetBody.length < 2) continue;
          const tLen = (packetBody[0] << 8) | packetBody[1];
          let offset = 2 + tLen;
          if (offset > packetBody.length) continue;
          const topic = textDecoder.decode(packetBody.subarray(2, offset));
          if (qos > 0) {
            if (offset + 2 > packetBody.length) continue;
            const pid = (packetBody[offset] << 8) | packetBody[offset + 1];
            offset += 2;
            if (qos === 1) {
              this._sendPacket(0x40, new Uint8Array([(pid >> 8) & 0xff, pid & 0xff])); // PUBACK
            }
          }
          const payload = packetBody.slice(offset);
          if (this.onMessage) this.onMessage(topic, payload);
        }
      }
    }
  }

  function encodeVarInt(n) {
    const out = [];
    do {
      let b = n % 128;
      n = Math.floor(n / 128);
      if (n > 0) b |= 0x80;
      out.push(b);
    } while (n > 0);
    return out;
  }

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

  async function encryptFrame(aesKey, senderTag8, innerBytes) {
    const iv = randBytes(12);
    const cipher = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, innerBytes)
    );
    const out = new Uint8Array(8 + 12 + cipher.length);
    out.set(senderTag8, 0);
    out.set(iv, 8);
    out.set(cipher, 20);
    return out;
  }

  async function decryptFrame(aesKey, rawBytes) {
    if (rawBytes.length < 28) return null;
    const iv = rawBytes.subarray(8, 20);
    const cipher = rawBytes.subarray(20);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipher);
    return new Uint8Array(plain);
  }

  function bytesEqual8(a, b) {
    for (let i = 0; i < 8; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  // =========================================================================
  // App State
  // =========================================================================
  const myClientId = randHex(8);
  const mySenderTag = randBytes(8);
  let myEcdh = null;

  let mqtt = null;
  let brokerIdx = 0;
  let brokerReady = false;

  let myPin = '';
  let activeRoomPin = '';
  let subscribedTopics = [];

  let isConnected = false;
  let remoteClientId = null;
  let sharedAesKey = null;
  let isHostRole = false;

  // Background WebRTC P2P upgrade state
  let rtcPc = null;
  let rtcDc = null;
  let p2pOpen = false;

  // Join retry timer
  let joinRetryTimer = null;
  let joinTimeoutTimer = null;

  // Transfer state
  let pendingAutoJoin = parseJoinFromHash();
  let isSending = false;
  const sendQueue = []; // { id, file, ui }
  let activeReceive = null; // { id, name, size, mime, totalChunks, receivedCount, receivedBytes, chunks, startMs, ui }
  let windowAckResolver = null;
  let fileAckResolver = null;
  let activeSendContext = null; // { id, file, chunkSize, totalChunks, useP2p }
  let toastTimer = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 2800);
  }

  function setStatus(state, label) {
    statusPill.className = 'status-pill status-' + state;
    statusText.textContent = label;
  }

  function updateTransportUI() {
    if (p2pOpen) {
      transportBadge.textContent = 'P2P 직접 연결 · 초고속';
      transportBadge.className = 'transport-badge p2p';
      connectedMeta.textContent = 'WebRTC 직통 채널 활성 · 무제한 고속 양방향 전송';
    } else {
      transportBadge.textContent = '암호화 릴레이 · Wi-Fi 우회';
      transportBadge.className = 'transport-badge';
      connectedMeta.textContent = 'AES-256-GCM 종단간 암호화 · Wi-Fi/데이터 모두 안정 전송';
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
    const b = hash.match(/b=(\d)/);
    if (m) return { pin: m[1], broker: b ? Number(b[1]) : 0 };
    const params = new URLSearchParams(window.location.search);
    const q = params.get('join');
    return q && /^\d{4}$/.test(q) ? { pin: q, broker: 0 } : null;
  }

  function buildJoinUrl(pin) {
    const base = window.location.origin + window.location.pathname;
    return `${base}#join=${pin}&b=${brokerIdx}`;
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
    return escapeHtml(text).replace(/(https?:\/\/[^\s]+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');
  }

  function updateQueueBadge() {
    if (sendQueue.length > 0 && !isConnected) {
      queueCountBadge.textContent = `연결 대기 ${sendQueue.length}개`;
      queueCountBadge.classList.remove('hidden');
    } else {
      queueCountBadge.classList.add('hidden');
    }
  }

  function sigTopic(pin) { return TOPIC_ROOT + pin + '/sig'; }
  function datTopic(pin) { return TOPIC_ROOT + pin + '/dat'; }

  function subscribeRoom(pin) {
    if (!mqtt || !brokerReady) return;
    for (const t of subscribedTopics) {
      mqtt.unsubscribe(t);
    }
    const topics = [sigTopic(pin), datTopic(pin)];
    for (const t of topics) mqtt.subscribe(t);
    subscribedTopics = topics;
    activeRoomPin = pin;
  }

  function publishSig(pin, obj) {
    if (!mqtt || !brokerReady) return;
    mqtt.publish(sigTopic(pin), textEncoder.encode(JSON.stringify(obj)));
  }

  async function sendEncryptedControl(obj) {
    if (!isConnected || !sharedAesKey) return;
    const jsonBytes = textEncoder.encode(JSON.stringify(obj));
    const inner = new Uint8Array(1 + jsonBytes.length);
    inner[0] = 0x01;
    inner.set(jsonBytes, 1);

    if (p2pOpen && rtcDc && rtcDc.readyState === 'open') {
      rtcDc.send(inner);
    } else if (mqtt && brokerReady) {
      const enc = await encryptFrame(sharedAesKey, mySenderTag, inner);
      mqtt.publish(datTopic(activeRoomPin), enc);
    }
  }

  async function sendEncryptedControlViaRelay(obj) {
    if (!isConnected || !sharedAesKey || !mqtt || !brokerReady) return;
    const jsonBytes = textEncoder.encode(JSON.stringify(obj));
    const inner = new Uint8Array(1 + jsonBytes.length);
    inner[0] = 0x01;
    inner.set(jsonBytes, 1);
    const enc = await encryptFrame(sharedAesKey, mySenderTag, inner);
    mqtt.publish(datTopic(activeRoomPin), enc);
  }

  // =========================================================================
  // Broker Initialization with Automatic Failover
  // =========================================================================
  async function startApp() {
    myEcdh = await createEcdhPair();
    myPin = randomPin();
    if (pendingAutoJoin && pendingAutoJoin.broker < BROKERS.length) {
      brokerIdx = pendingAutoJoin.broker;
    }
    myPinDisplay.textContent = myPin;
    renderQr(buildJoinUrl(myPin));
    connectBroker(brokerIdx);
  }

  function connectBroker(idx) {
    brokerIdx = idx % BROKERS.length;
    brokerReady = false;
    if (mqtt) mqtt.close();

    setStatus('connecting', '릴레이 서버 연결 중...');
    const client = new MiniMqttWs(BROKERS[brokerIdx]);
    mqtt = client;

    let openGuard = setTimeout(() => {
      if (mqtt === client && !brokerReady) {
        client.close();
        connectBroker((brokerIdx + 1) % BROKERS.length);
      }
    }, 5500);

    client.onOpen = () => {
      clearTimeout(openGuard);
      brokerReady = true;
      renderQr(buildJoinUrl(myPin));
      if (!isConnected) {
        subscribeRoom(myPin);
        setStatus('ready', '연결 대기 중');
      } else if (activeRoomPin) {
        subscribeRoom(activeRoomPin);
      }

      if (pendingAutoJoin) {
        const targetPin = pendingAutoJoin.pin;
        pendingAutoJoin = null;
        joinPinInput.value = targetPin;
        history.replaceState(null, '', window.location.pathname);
        joinRoom(targetPin);
      }
    };

    client.onMessage = (topic, payload) => {
      if (topic === sigTopic(activeRoomPin)) {
        handleSignalMessage(payload);
      } else if (topic === datTopic(activeRoomPin)) {
        handleRelayDataFrame(payload);
      }
    };

    client.onClose = () => {
      clearTimeout(openGuard);
      brokerReady = false;
      if (mqtt === client) {
        setStatus('connecting', '재연결 중...');
        setTimeout(() => {
          if (mqtt === client) connectBroker(brokerIdx);
        }, 1500);
      }
    };

    client.onError = () => {
      // Handled by timeout / onClose
    };

    client.connect();
  }

  // =========================================================================
  // Pairing & ECDH Handshake
  // =========================================================================
  function joinRoom(pin) {
    const clean = (pin || '').replace(/\D/g, '');
    if (clean.length !== 4) {
      showToast('4자리 숫자를 입력해 주세요.');
      return;
    }
    if (clean === myPin) {
      showToast('자기 자신의 코드에는 연결할 수 없습니다.');
      return;
    }
    if (!brokerReady) {
      pendingAutoJoin = { pin: clean, broker: brokerIdx };
      showToast('서버 연결 직후 자동으로 연결합니다...');
      return;
    }

    clearJoinTimers();
    isHostRole = false;
    joinBtn.disabled = true;
    joinBtn.textContent = '연결 중...';
    setStatus('connecting', `${clean} 연결 중...`);
    subscribeRoom(clean);

    const sendHello = () => {
      if (isConnected) return;
      publishSig(clean, { t: 'hello', from: myClientId, pub: myEcdh.pubJwk });
    };
    sendHello();
    joinRetryTimer = setInterval(sendHello, 1100);
    joinTimeoutTimer = setTimeout(() => {
      clearJoinTimers();
      if (!isConnected) {
        subscribeRoom(myPin);
        joinBtn.disabled = false;
        joinBtn.textContent = '연결';
        setStatus('ready', '코드 응답 없음');
        showToast('상대 화면의 4자리 코드가 열려 있는지 확인해 주세요.');
      }
    }, 10000);
  }

  function clearJoinTimers() {
    clearInterval(joinRetryTimer);
    clearTimeout(joinTimeoutTimer);
    joinRetryTimer = null;
    joinTimeoutTimer = null;
  }

  async function handleSignalMessage(payloadBytes) {
    let msg;
    try {
      msg = JSON.parse(textDecoder.decode(payloadBytes));
    } catch (_) {
      return;
    }
    if (!msg || msg.from === myClientId) return;

    if (msg.t === 'hello' && !isConnected && activeRoomPin === myPin && msg.pub) {
      // Host received joiner's hello
      try {
        sharedAesKey = await deriveSharedAesKey(myEcdh.pair.privateKey, msg.pub);
        remoteClientId = msg.from;
        isHostRole = true;
        publishSig(myPin, {
          t: 'hello-ack',
          from: myClientId,
          to: msg.from,
          pub: myEcdh.pubJwk
        });
        onSessionEstablished(`상대 기기가 코드 ${myPin}로 연결됨`);
      } catch (_) {}
      return;
    }

    if (msg.t === 'hello-ack' && !isConnected && msg.to === myClientId && msg.pub) {
      // Joiner received host's hello-ack
      clearJoinTimers();
      try {
        sharedAesKey = await deriveSharedAesKey(myEcdh.pair.privateKey, msg.pub);
        remoteClientId = msg.from;
        isHostRole = false;
        onSessionEstablished(`코드 ${activeRoomPin} 기기와 연결됨`);
        // Attempt silent background WebRTC P2P upgrade (never blocks relay!)
        startBackgroundWebRtcUpgrade(true);
      } catch (_) {}
      return;
    }
  }

  function onSessionEstablished(label) {
    isConnected = true;
    p2pOpen = false;
    joinBtn.disabled = false;
    joinBtn.textContent = '연결';
    setStatus('connected', '암호화 연결됨');
    pairingCard.classList.add('hidden');
    connectedBar.classList.remove('hidden');
    connectedLabel.textContent = label;
    updateTransportUI();
    updateQueueBadge();
    showToast('기기가 연결되었습니다!');
    drainSendQueue();
  }

  function teardownSession(notifyPeer) {
    clearJoinTimers();
    if (notifyPeer && isConnected) {
      sendEncryptedControlViaRelay({ type: 'bye' }).catch(() => {});
    }
    closeRtc();
    isConnected = false;
    remoteClientId = null;
    sharedAesKey = null;
    isSending = false;
    activeReceive = null;
    if (windowAckResolver) { windowAckResolver(); windowAckResolver = null; }
    if (fileAckResolver) { fileAckResolver(); fileAckResolver = null; }

    pairingCard.classList.remove('hidden');
    connectedBar.classList.add('hidden');
    joinBtn.disabled = false;
    joinBtn.textContent = '연결';
    if (brokerReady) {
      subscribeRoom(myPin);
      setStatus('ready', '연결 대기 중');
    }
    updateQueueBadge();
  }

  // =========================================================================
  // Background Optional WebRTC Direct P2P Upgrade (Signaled over E2EE Relay)
  // =========================================================================
  function closeRtc() {
    p2pOpen = false;
    try { if (rtcDc) rtcDc.close(); } catch (_) {}
    try { if (rtcPc) rtcPc.close(); } catch (_) {}
    rtcDc = null;
    rtcPc = null;
  }

  async function startBackgroundWebRtcUpgrade(isInitiator) {
    if (typeof RTCPeerConnection === 'undefined') return;
    closeRtc();
    try {
      const pc = new RTCPeerConnection(ICE_CONFIG);
      rtcPc = pc;

      pc.onicecandidate = (ev) => {
        if (ev.candidate && isConnected) {
          sendEncryptedControlViaRelay({ type: 'rtc-ice', candidate: ev.candidate }).catch(() => {});
        }
      };

      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed' || pc.connectionState === 'disconnected' || pc.connectionState === 'closed') {
          if (rtcPc === pc) {
            p2pOpen = false;
            if (isConnected) updateTransportUI();
          }
        }
      };

      const wireDataChannel = (dc) => {
        rtcDc = dc;
        dc.binaryType = 'arraybuffer';
        dc.onopen = () => {
          p2pOpen = true;
          if (isConnected) {
            setStatus('connected', 'P2P 직통 연결됨');
            updateTransportUI();
          }
        };
        dc.onclose = () => {
          p2pOpen = false;
          if (isConnected) {
            setStatus('connected', '암호화 연결됨');
            updateTransportUI();
          }
        };
        dc.onmessage = (ev) => {
          handleDecryptedInnerFrame(new Uint8Array(ev.data));
        };
      };

      if (isInitiator) {
        const dc = pc.createDataChannel('drop-p2p', { ordered: true });
        wireDataChannel(dc);
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await sendEncryptedControlViaRelay({ type: 'rtc-offer', sdp: pc.localDescription });
      } else {
        pc.ondatachannel = (ev) => wireDataChannel(ev.channel);
      }
    } catch (_) {
      closeRtc();
    }
  }

  async function handleRtcControl(ctrl) {
    try {
      if (ctrl.type === 'rtc-offer') {
        await startBackgroundWebRtcUpgrade(false);
        if (!rtcPc) return;
        await rtcPc.setRemoteDescription(new RTCSessionDescription(ctrl.sdp));
        const answer = await rtcPc.createAnswer();
        await rtcPc.setLocalDescription(answer);
        await sendEncryptedControlViaRelay({ type: 'rtc-answer', sdp: rtcPc.localDescription });
      } else if (ctrl.type === 'rtc-answer' && rtcPc) {
        await rtcPc.setRemoteDescription(new RTCSessionDescription(ctrl.sdp));
      } else if (ctrl.type === 'rtc-ice' && rtcPc && ctrl.candidate) {
        await rtcPc.addIceCandidate(new RTCIceCandidate(ctrl.candidate));
      }
    } catch (_) {
      // Silently ignore WebRTC errors — E2EE WSS Relay remains active!
    }
  }

  // =========================================================================
  // Incoming Data Frame Handling (Both E2EE Relay & P2P DataChannel)
  // =========================================================================
  async function handleRelayDataFrame(rawBytes) {
    if (!isConnected || !sharedAesKey || rawBytes.length < 28) return;
    if (bytesEqual8(rawBytes, mySenderTag)) return; // Ignore own MQTT echo
    try {
      const inner = await decryptFrame(sharedAesKey, rawBytes);
      if (inner) handleDecryptedInnerFrame(inner);
    } catch (_) {
      // Ignore frames from mismatched keys
    }
  }

  function handleDecryptedInnerFrame(inner) {
    if (!inner || inner.length < 2) return;
    const frameType = inner[0];

    if (frameType === 0x01) {
      let ctrl;
      try {
        ctrl = JSON.parse(textDecoder.decode(inner.subarray(1)));
      } catch (_) {
        return;
      }
      handleControlMessage(ctrl);
      return;
    }

    if (frameType === 0x02) {
      if (!activeReceive || inner.length < 5) return;
      const view = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
      const chunkIdx = view.getUint32(1, false);
      const chunkData = inner.slice(5);

      if (chunkIdx < activeReceive.totalChunks && !activeReceive.chunks[chunkIdx]) {
        activeReceive.chunks[chunkIdx] = chunkData;
        activeReceive.receivedCount++;
        activeReceive.receivedBytes += chunkData.byteLength;

        const pct = activeReceive.size > 0
          ? Math.min(100, (activeReceive.receivedBytes / activeReceive.size) * 100)
          : 100;
        const elapsed = Math.max(0.05, (performance.now() - activeReceive.startMs) / 1000);
        const speed = activeReceive.receivedBytes / elapsed;
        activeReceive.ui.fill.style.width = `${pct.toFixed(1)}%`;
        activeReceive.ui.meta.textContent = `수신 중 ${pct.toFixed(0)}% · ${formatBytes(activeReceive.receivedBytes)} / ${formatBytes(activeReceive.size)} (${formatBytes(speed)}/s)`;

        if (activeReceive.useRelayAck && (activeReceive.receivedCount % RELAY_WINDOW === 0 || activeReceive.receivedCount === activeReceive.totalChunks)) {
          sendEncryptedControlViaRelay({
            type: 'chunk-ack',
            id: activeReceive.id,
            count: activeReceive.receivedCount
          }).catch(() => {});
        }

        if (activeReceive.receivedCount === activeReceive.totalChunks) {
          finalizeReceivedFile();
        }
      }
    }
  }

  function handleControlMessage(ctrl) {
    if (!ctrl || !ctrl.type) return;

    if (ctrl.type === 'rtc-offer' || ctrl.type === 'rtc-answer' || ctrl.type === 'rtc-ice') {
      handleRtcControl(ctrl);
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
      const ui = createFileItemUI('recv', ctrl.name, ctrl.size);
      activeReceive = {
        id: ctrl.id,
        name: ctrl.name,
        size: ctrl.size,
        mime: ctrl.mime || 'application/octet-stream',
        totalChunks: ctrl.totalChunks,
        useRelayAck: !!ctrl.useRelayAck,
        receivedCount: 0,
        receivedBytes: 0,
        chunks: new Array(ctrl.totalChunks),
        startMs: performance.now(),
        ui
      };
      if (ctrl.totalChunks === 0) {
        finalizeReceivedFile();
      }
      return;
    }

    if (ctrl.type === 'chunk-ack') {
      if (windowAckResolver) {
        const fn = windowAckResolver;
        windowAckResolver = null;
        fn(ctrl.count);
      }
      return;
    }

    if (ctrl.type === 'file-ack') {
      if (fileAckResolver) {
        const fn = fileAckResolver;
        fileAckResolver = null;
        fn();
      }
      return;
    }

    if (ctrl.type === 'file-end') {
      if (!activeReceive || activeReceive.id !== ctrl.id) return;
      if (activeReceive.receivedCount >= activeReceive.totalChunks) {
        finalizeReceivedFile();
      } else {
        const missing = [];
        for (let i = 0; i < activeReceive.totalChunks; i++) {
          if (!activeReceive.chunks[i]) missing.push(i);
        }
        sendEncryptedControlViaRelay({ type: 'need-chunks', id: activeReceive.id, missing: missing.slice(0, 12) }).catch(() => {});
      }
      return;
    }

    if (ctrl.type === 'need-chunks') {
      if (!activeSendContext || activeSendContext.id !== ctrl.id || !Array.isArray(ctrl.missing)) return;
      resendMissingChunks(activeSendContext, ctrl.missing).catch(() => {});
    }
  }

  function finalizeReceivedFile() {
    if (!activeReceive) return;
    const rec = activeReceive;
    activeReceive = null;

    const blob = new Blob(rec.chunks.filter(Boolean), { type: rec.mime });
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

    if (rec.mime.startsWith('image/')) {
      const img = document.createElement('img');
      img.src = blobUrl;
      img.alt = rec.name;
      img.className = 'preview-img';
      rec.ui.el.appendChild(img);
    }

    try { saveLink.click(); } catch (_) {}

    sendEncryptedControl({ type: 'file-ack', id: rec.id }).catch(() => {});
    showToast(`수신 완료: ${rec.name}`);
  }

  // =========================================================================
  // File Sending Pipeline (Auto-uses P2P if open, otherwise E2EE WSS Relay)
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
      const id = `${Date.now()}-${randHex(4)}`;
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
    if (isSending || !isConnected) return;
    isSending = true;
    try {
      while (sendQueue.length > 0 && isConnected) {
        const item = sendQueue.shift();
        updateQueueBadge();
        await sendSingleFile(item);
      }
    } finally {
      isSending = false;
      updateQueueBadge();
    }
  }

  async function sendOneChunk(ctx, idx) {
    if (!isConnected || !sharedAesKey) return 0;
    const slice = ctx.file.slice(idx * ctx.chunkSize, Math.min(ctx.file.size, (idx + 1) * ctx.chunkSize));
    const rawBuf = new Uint8Array(await slice.arrayBuffer());
    const inner = new Uint8Array(5 + rawBuf.length);
    inner[0] = 0x02;
    new DataView(inner.buffer).setUint32(1, idx, false);
    inner.set(rawBuf, 5);

    if (ctx.useP2p && rtcDc && rtcDc.readyState === 'open') {
      while (rtcDc.bufferedAmount > P2P_MAX_BUFFERED && isConnected) {
        await new Promise((r) => setTimeout(r, 16));
      }
      rtcDc.send(inner);
    } else {
      const enc = await encryptFrame(sharedAesKey, mySenderTag, inner);
      while (mqtt && mqtt.ws && mqtt.ws.bufferedAmount > 512 * 1024 && isConnected) {
        await new Promise((r) => setTimeout(r, 20));
      }
      mqtt.publish(datTopic(activeRoomPin), enc);
      await new Promise((r) => setTimeout(r, 20));
    }
    return rawBuf.length;
  }

  async function resendMissingChunks(ctx, missingIndices) {
    for (const idx of missingIndices) {
      if (!isConnected || activeSendContext !== ctx) return;
      await sendOneChunk(ctx, idx);
    }
    await sendEncryptedControlViaRelay({ type: 'file-end', id: ctx.id });
  }

  async function sendSingleFile({ id, file, ui }) {
    if (!isConnected || !sharedAesKey) return;

    const useP2p = p2pOpen && rtcDc && rtcDc.readyState === 'open';
    const chunkSize = useP2p ? P2P_CHUNK_SIZE : RELAY_CHUNK_SIZE;
    const totalChunks = file.size === 0 ? 0 : Math.ceil(file.size / chunkSize);
    const startMs = performance.now();
    const ctx = { id, file, chunkSize, totalChunks, useP2p };
    activeSendContext = ctx;

    const startMsg = {
      type: 'file-start',
      id,
      name: file.name,
      size: file.size,
      mime: file.type || 'application/octet-stream',
      totalChunks,
      useRelayAck: !useP2p
    };
    if (useP2p) {
      await sendEncryptedControl(startMsg);
    } else {
      await sendEncryptedControlViaRelay(startMsg);
    }

    let sentBytes = 0;
    for (let idx = 0; idx < totalChunks; idx++) {
      if (!isConnected) {
        ui.meta.textContent = '전송 중단됨 (연결 끊김)';
        activeSendContext = null;
        return;
      }

      const len = await sendOneChunk(ctx, idx);

      if (!useP2p && (idx + 1) % RELAY_WINDOW === 0 && idx + 1 < totalChunks) {
        await new Promise((resolve) => {
          windowAckResolver = resolve;
          setTimeout(() => {
            if (windowAckResolver === resolve) {
              windowAckResolver = null;
              resolve();
            }
          }, 4500);
        });
      }

      sentBytes += len;
      const pct = file.size > 0 ? Math.min(100, (sentBytes / file.size) * 100) : 100;
      const elapsed = Math.max(0.05, (performance.now() - startMs) / 1000);
      const speed = sentBytes / elapsed;
      ui.fill.style.width = `${pct.toFixed(1)}%`;
      const modeTag = useP2p ? 'P2P' : '릴레이';
      ui.meta.textContent = `${modeTag} 전송 ${pct.toFixed(0)}% · ${formatBytes(sentBytes)} / ${formatBytes(file.size)} (${formatBytes(speed)}/s)`;
    }

    // Send file-end and wait for final receiver file-ack (with automatic missing-chunk recovery)
    let acked = false;
    for (let attempt = 0; attempt < 3 && !acked && isConnected; attempt++) {
      await sendEncryptedControlViaRelay({ type: 'file-end', id });
      await new Promise((resolve) => {
        fileAckResolver = () => { acked = true; resolve(); };
        setTimeout(() => {
          if (fileAckResolver) {
            fileAckResolver = null;
            resolve();
          }
        }, 3500);
      });
    }

    activeSendContext = null;
    const totalSec = Math.max(0.05, (performance.now() - startMs) / 1000);
    ui.fill.style.width = '100%';
    ui.fill.classList.add('done');
    ui.meta.textContent = `전송 완료 · ${formatBytes(file.size)} (${formatBytes(file.size / totalSec)}/s)`;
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

  // =========================================================================
  // UI Event Bindings
  // =========================================================================
  regenBtn.addEventListener('click', () => {
    if (isConnected) teardownSession(true);
    myPin = randomPin();
    myPinDisplay.textContent = myPin;
    renderQr(buildJoinUrl(myPin));
    if (brokerReady) subscribeRoom(myPin);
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
    await sendEncryptedControl({ type: 'text', text: val });
    appendTextMessage('send', val);
    textInput.value = '';
  });

  textInput.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      textForm.requestSubmit();
    }
  });

  window.addEventListener('beforeunload', () => {
    if (isConnected) {
      sendEncryptedControlViaRelay({ type: 'bye' }).catch(() => {});
    }
  });

  startApp();
})();
