// app.js - SecureChat P2P Messenger

// Timer durations
const HANDSHAKE_DURATION = 600;    // 10 minutes
const CHAT_DURATION = 10800;       // 3 hours

// Timer handles
let CURRENT_HANDSHAKE_TIMER = null;
let CURRENT_CHAT_TIMER = null;

// Session state
let SESSION = null;

// --- Crypto Utilities ---
async function deriveAESKey(secret, salt, iterations = 100000) {
  const enc = new TextEncoder();
  const keyMaterial = enc.encode(secret);
  const importedKey = await crypto.subtle.importKey(
    "raw", keyMaterial, "PBKDF2", false, ["deriveKey"]
  );
  return await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    importedKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptAES(plaintext, secret) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveAESKey(secret, salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key, enc.encode(plaintext)
  );
  return {
    data: Array.from(new Uint8Array(encrypted)),
    iv: Array.from(iv),
    salt: Array.from(salt)
  };
}

async function decryptAES(encryptedObj, secret) {
  const { data, iv, salt } = encryptedObj;
  const key = await deriveAESKey(secret, new Uint8Array(salt));
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(iv) },
    key,
    new Uint8Array(data)
  );
  const dec = new TextDecoder();
  return dec.decode(decrypted);
}

async function sha256(str) {
  const buf = new TextEncoder().encode(str);
  const hash = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function generatePinHash(pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const timestamp = Math.floor(Date.now() / 1000);
  const dataStr = Array.from(salt).map(b => String.fromCharCode(b)).join('') + timestamp;
  const data = new TextEncoder().encode(dataStr);
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pin), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const hashBuf = await crypto.subtle.sign("HMAC", key, data);
  const hashHex = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
  return { hash: hashHex, salt, timestamp };
}

function beacon(url) {
  const img = new Image();
  img.src = url + '&_=' + Date.now();
}

// --- Timer Management ---
function startTimer(elementId, duration, onExpire) {
  let timeLeft = duration;
  const element = document.getElementById(elementId);

  const update = () => {
    if (timeLeft < 0) {
      element.classList.add('expired');
      element.textContent = "EXPIRED";
      if (onExpire) onExpire();
      return;
    }
    if (duration === CHAT_DURATION) {
      const hours = Math.floor(timeLeft / 3600);
      const mins = Math.floor((timeLeft % 3600) / 60);
      const secs = timeLeft % 60;
      element.textContent = `${hours}:${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
      if (timeLeft <= 600) element.classList.add('warning');
    } else {
      const mins = Math.floor(timeLeft / 60);
      const secs = timeLeft % 60;
      element.textContent = `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
      if (timeLeft <= 60) element.classList.add('warning');
    }
    timeLeft--;
  };

  update();
  const interval = setInterval(update, 1000);
  return () => clearInterval(interval);
}

function startHandshakeTimer(elementId, onExpire) {
  if (CURRENT_HANDSHAKE_TIMER) CURRENT_HANDSHAKE_TIMER();
  CURRENT_HANDSHAKE_TIMER = startTimer(elementId, HANDSHAKE_DURATION, onExpire);
}

function stopHandshakeTimer() {
  if (CURRENT_HANDSHAKE_TIMER) {
    CURRENT_HANDSHAKE_TIMER();
    CURRENT_HANDSHAKE_TIMER = null;
  }
}

function startChatTimer() {
  if (CURRENT_CHAT_TIMER) CURRENT_CHAT_TIMER();
  CURRENT_CHAT_TIMER = startTimer('chatTimer', CHAT_DURATION, () => {
    alert("Session expired due to inactivity");
    resetApp();
  });
}

function resetChatTimer() {
  startChatTimer();
}

// --- UI Utilities ---
function setupPinInputs(containerSelector) {
  const boxes = document.querySelectorAll(`${containerSelector} .pin-box`);
  boxes.forEach((box, i) => {
    box.addEventListener('input', (e) => {
      if (e.target.value.length === 1 && i < 5) {
        boxes[i + 1].focus();
      }
    });
    box.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !e.target.value && i > 0) {
        boxes[i - 1].focus();
      }
    });
  });

  return {
    getPin: () => Array.from(boxes).map(b => b.value).join(''),
    setPin: (pin) => {
      pin.split('').forEach((char, i) => {
        if (boxes[i]) boxes[i].value = char;
      });
    }
  };
}

function resetApp() {
  if (CURRENT_HANDSHAKE_TIMER) CURRENT_HANDSHAKE_TIMER();
  if (CURRENT_CHAT_TIMER) CURRENT_CHAT_TIMER();
  CURRENT_HANDSHAKE_TIMER = null;
  CURRENT_CHAT_TIMER = null;
  SESSION = null;
  document.querySelectorAll('.card').forEach(el => el.classList.add('hidden'));
  document.getElementById('roleSelection').classList.remove('hidden');
  document.querySelectorAll('.pin-box').forEach(b => b.value = '');
  document.getElementById('messages').innerHTML = '';
}

function addMessageToUI(text, hash) {
  const container = document.getElementById('messages');
  const isMe = text.startsWith("me:");
  const msg = text.replace(/^(me|peer):\s*/, "");

  const div = document.createElement('div');
  div.className = `message ${isMe ? 'me' : 'peer'}`;
  div.textContent = msg;
  if (hash) div.dataset.hash = hash;

  const exists = Array.from(container.children).some(child =>
    child.textContent === msg && child.classList.contains(isMe ? 'me' : 'peer')
  );

  if (!exists) {
    container.appendChild(div);
    container.scrollTop = container.scrollHeight;
  }
}

function showPasswordPrompt(onConfirm) {
  document.getElementById('responsePin').classList.add('hidden');
  document.getElementById('joinSession').classList.add('hidden');

  const passPrompt = document.getElementById('passwordPrompt');
  passPrompt.classList.remove('hidden');

  const passwordInput = document.getElementById('passwordInput');
  const lengthIndicator = document.getElementById('passwordLength');
  const errorEl = document.getElementById('passwordError');
  const confirmBtn = document.getElementById('confirmPasswordBtn');
  const backBtn = document.getElementById('backFromPasswordBtn');

  passwordInput.value = '';
  lengthIndicator.textContent = '0/8+';
  errorEl.classList.add('hidden');

  const updateLength = () => {
    const len = passwordInput.value.length;
    lengthIndicator.textContent = `${len}/8+`;
    lengthIndicator.style.color = len >= 8 ? 'var(--success)' : 'var(--text-secondary)';
    errorEl.classList.add('hidden');
  };

  passwordInput.addEventListener('input', updateLength);
  updateLength();

  const handleConfirm = () => {
    const password = passwordInput.value;
    if (password.trim() === '') {
      errorEl.textContent = "Password cannot be empty";
      errorEl.classList.remove('hidden');
      passwordInput.focus();
      return;
    }
    if (password.length < 8) {
      errorEl.textContent = "Password must be at least 8 characters";
      errorEl.classList.remove('hidden');
      passwordInput.focus();
      return;
    }
    onConfirm(password);
  };

  confirmBtn.replaceWith(confirmBtn.cloneNode(true));
  document.getElementById('confirmPasswordBtn').addEventListener('click', handleConfirm);

  backBtn.replaceWith(backBtn.cloneNode(true));
  document.getElementById('backFromPasswordBtn').addEventListener('click', () => {
    passPrompt.classList.add('hidden');
    if (document.getElementById('responsePin').dataset.from === 'new') {
      document.getElementById('responsePin').classList.remove('hidden');
    } else {
      document.getElementById('joinSession').classList.remove('hidden');
    }
  });

  passwordInput.focus();
}

// --- DOM Setup ---
document.getElementById('newSessionBtn').addEventListener('click', startNewSession);
document.getElementById('joinSessionBtn').addEventListener('click', () => {
  document.getElementById('roleSelection').classList.add('hidden');
  document.getElementById('joinSession').classList.remove('hidden');
  setupPinInputs('#joinSession');
  startHandshakeTimer('joinTimer', () => {
    alert("Handshake expired");
    resetApp();
  });
});

document.getElementById('cancelNewBtn').addEventListener('click', resetApp);
document.getElementById('backToRoleBtn').addEventListener('click', resetApp);
document.getElementById('endSessionBtn').addEventListener('click', resetApp);
document.getElementById('sendBtn').addEventListener('click', sendMessage);
document.getElementById('msgInput').addEventListener('keypress', (e) => {
  if (e.key === 'Enter') sendMessage();
});

// --- Session Flow ---
let NEW_PIN = null;
let NEW_HASH = null;

async function startNewSession() {
  document.getElementById('roleSelection').classList.add('hidden');
  document.getElementById('newSession').classList.remove('hidden');

  NEW_PIN = Math.floor(100000 + Math.random() * 900000).toString();
  document.getElementById('generatedPin').textContent = NEW_PIN;

  const hashObj = await generatePinHash(NEW_PIN);
  NEW_HASH = hashObj.hash;

  startHandshakeTimer('newTimer', () => {
    alert("Handshake expired");
    resetApp();
  });

  const pubSalt = crypto.getRandomValues(new Uint8Array(16));
  const params = new URLSearchParams();
  params.set('hash', NEW_HASH);
  params.set('pubkey_enc', 'init');
  params.set('salt', Array.from(hashObj.salt).map(b => b.toString(16).padStart(2, '0')).join(''));
  params.set('timestamp', hashObj.timestamp.toString());
  params.set('pub_salt', Array.from(pubSalt).map(b => b.toString(16).padStart(2, '0')).join(''));
  beacon(`/log?${params}`);

  waitForPeer();
}

async function waitForPeer() {
  const check = async () => {
    try {
      const res = await fetch(`/handshake/${NEW_HASH}.json`);
      if (res.ok) {
        document.getElementById('newSession').classList.add('hidden');
        document.getElementById('responsePin').classList.remove('hidden');
        document.getElementById('responsePin').dataset.from = 'new';
        setupPinInputs('#responsePin');
        document.getElementById('confirmPinBtn').onclick = confirmResponsePin;
        return;
      }
    } catch (e) {}
    setTimeout(check, 2000);
  };
  check();
}

async function confirmResponsePin() {
  const inputs = setupPinInputs('#responsePin');
  const pin = inputs.getPin();
  if (pin !== NEW_PIN) {
    alert("PIN mismatch!");
    return;
  }

  showPasswordPrompt(async (password) => {
    try {
      const { privateKey, publicKey } = await openpgp.generateKey({
        type: 'ecc',
        curve: 'curve25519',
        userIDs: [{ name: 'user' }]
      });

      const encryptedPriv = await encryptAES(privateKey.armor(), password);
      const encryptedPub = await encryptAES(publicKey.armor(), NEW_PIN);

      const params = new URLSearchParams();
      params.set('hash', NEW_HASH);
      params.set('pubkey_enc', btoa(JSON.stringify(encryptedPub)));
      beacon(`/log?${params}`);

      SESSION = {
        pin: NEW_PIN,
        password,
        encryptedPrivateKey: encryptedPriv,
        userRole: 1, // initiator
        lastFullPlaintext: null,
        processedMessageHashes: new Set() // For duplicate prevention
      };
      startChat();
    } catch (e) {
      alert("Key generation failed: " + e.message);
      resetApp();
    }
  });
}

document.getElementById('joinSubmitBtn').addEventListener('click', async () => {
  const inputs = setupPinInputs('#joinSession');
  const pin = inputs.getPin();
  if (pin.length !== 6) {
    alert("Enter a 6-digit PIN");
    return;
  }

  try {
    const hashObj = await generatePinHash(pin);
    const res = await fetch(`/handshake/${hashObj.hash}.json`);
    if (!res.ok) throw new Error("Invalid PIN or session expired");

    const handshake = await res.json();
    const now = Math.floor(Date.now() / 1000);
    if (now - handshake.timestamp > 600) throw new Error("Session expired");

    showPasswordPrompt(async (password) => {
      try {
        const { privateKey, publicKey } = await openpgp.generateKey({
          type: 'ecc',
          curve: 'curve25519',
          userIDs: [{ name: 'user' }]
        });

        const encryptedPriv = await encryptAES(privateKey.armor(), password);
        const encryptedPub = await encryptAES(publicKey.armor(), pin);

        const params = new URLSearchParams();
        params.set('hash', hashObj.hash);
        params.set('pubkey_enc', btoa(JSON.stringify(encryptedPub)));
        beacon(`/log?${params}`);

        SESSION = {
          pin,
          password,
          session_id: handshake.session_id,
          encryptedPrivateKey: encryptedPriv,
          userRole: 2, // responder
          lastFullPlaintext: null,
          processedMessageHashes: new Set() // For duplicate prevention
        };
        startChat();
      } catch (e) {
        alert("Key generation failed: " + e.message);
        resetApp();
      }
    });
  } catch (e) {
    alert("Error: " + e.message);
    resetApp();
  }
});

function startChat() {
  stopHandshakeTimer();
  document.getElementById('passwordPrompt').classList.add('hidden');
  document.getElementById('chat').classList.remove('hidden');
  startChatTimer();
  pollMessages();
}

// --- Messaging with Correct Routing and Duplicate Prevention ---
async function getPeerPublicKey() {
  const res1 = await fetch(`/sessions/session_${SESSION.session_id}_1.json`);
  const res2 = await fetch(`/sessions/session_${SESSION.session_id}_2.json`);
  const data1 = await res1.json();
  const data2 = await res2.json();

  let peerPubEnc = null;
  try {
    const pub1 = JSON.parse(atob(data1.publicKey));
    await decryptAES(pub1, SESSION.pin);
    peerPubEnc = pub1;
  } catch (e) {
    try {
      const pub2 = JSON.parse(atob(data2.publicKey));
      await decryptAES(pub2, SESSION.pin);
      peerPubEnc = pub2;
    } catch (e2) {}
  }

  if (!peerPubEnc) throw new Error("Peer public key not found");
  return await decryptAES(peerPubEnc, SESSION.pin);
}

async function sendMessage() {
  const text = document.getElementById('msgInput').value.trim();
  if (!text) return;

  try {
    let prevHash;
    if (SESSION.lastFullPlaintext === null) {
      prevHash = await sha256(SESSION.pin);
    } else {
      prevHash = await sha256(SESSION.lastFullPlaintext);
    }

    const fullPlaintext = text + "\n" + prevHash;
    const peerPubArmored = await getPeerPublicKey();
    const pubKey = await openpgp.readKey({ armoredKey: peerPubArmored });
    const msg = await openpgp.createMessage({ text: fullPlaintext });
    const encrypted = await openpgp.encrypt({ message: msg, encryptionKeys: pubKey });

    const params = new URLSearchParams();
    params.set('session_id', SESSION.session_id);
    params.set('msg', encrypted);
    params.set('from', SESSION.userRole.toString());
    beacon(`/log?${params}`);

    SESSION.lastFullPlaintext = fullPlaintext;
    addMessageToUI("me: " + text, prevHash);
    document.getElementById('msgInput').value = '';

    resetChatTimer();
  } catch (e) {
    alert("Send failed: " + e.message);
  }
}

async function pollMessages() {
  if (!SESSION) return;

  try {
    const fileSuffix = SESSION.userRole === 1 ? '1' : '2';
    const res = await fetch(`/sessions/session_${SESSION.session_id}_${fileSuffix}.json`);
    const data = await res.json();

    const messages = data.lastMessages || [];
    for (const encryptedMsg of messages) {
      // Deduplication: skip already processed messages
      const msgHash = await sha256(encryptedMsg);
      if (SESSION.processedMessageHashes.has(msgHash)) {
        continue;
      }

      try {
        const privArmored = await decryptAES(SESSION.encryptedPrivateKey, SESSION.password);
        const privKey = await openpgp.readPrivateKey({ armoredKey: privArmored });
        const message = await openpgp.readMessage({ armoredMessage: encryptedMsg });
        const { data: fullPlaintext } = await openpgp.decrypt({ message, decryptionKeys: privKey });

        const parts = fullPlaintext.split('\n');
        const receivedHash = parts.pop();
        const text = parts.join('\n');

        let expectedHash;
        if (SESSION.lastFullPlaintext === null) {
          expectedHash = await sha256(SESSION.pin);
        } else {
          expectedHash = await sha256(SESSION.lastFullPlaintext);
        }

        if (receivedHash !== expectedHash) {
          alert("🚨 INTRUSION DETECTED!\nMessage hash mismatch. Start a new session.");
          resetApp();
          return;
        }

        // Mark as processed BEFORE updating state
        SESSION.processedMessageHashes.add(msgHash);

        // Memory cleanup: keep only last 10 hashes
        if (SESSION.processedMessageHashes.size > 10) {
          const hashes = Array.from(SESSION.processedMessageHashes);
          SESSION.processedMessageHashes = new Set(hashes.slice(-10));
        }

        SESSION.lastFullPlaintext = fullPlaintext;
        addMessageToUI("peer: " + text, receivedHash);
        resetChatTimer();
      } catch (e) {
        console.warn("Decrypt failed", e);
        // Add to processed set to avoid retrying broken messages
        SESSION.processedMessageHashes.add(msgHash);
        if (SESSION.processedMessageHashes.size > 10) {
          const hashes = Array.from(SESSION.processedMessageHashes);
          SESSION.processedMessageHashes = new Set(hashes.slice(-10));
        }
      }
    }
  } catch (e) {
    // Handle errors
  }

  setTimeout(pollMessages, 2000);
}
