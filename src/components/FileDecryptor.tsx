/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useRef, useEffect } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { Upload, FileUp, Shield, ShieldAlert, Key, Download, Trash2, CheckCircle2, RefreshCw, Eye, EyeOff } from 'lucide-react';
import { encryptFileAESGCM, decryptFileAESGCM, bufToHex, hexToBuf } from '../utils/crypto';

interface FileDecryptorProps {
  autoDecryptFile?: File | null;
  autoDecryptKey?: string | null;
  onAutoDecryptHandled?: () => void;
}

export default function FileDecryptor({
  autoDecryptFile = null,
  autoDecryptKey = null,
  onAutoDecryptHandled = () => {}
}: FileDecryptorProps) {
  // Navigation State
  const [isEncryptMode, setIsEncryptMode] = useState<boolean>(true);

  // --- ENCRYPT PAGE STATES ---
  const [encryptFile, setEncryptFile] = useState<File | null>(null);
  const [encryptPassphrase, setEncryptPassphrase] = useState<string>('');
  const [showEncryptPassphrase, setShowEncryptPassphrase] = useState<boolean>(false);
  const [encryptIsDragging, setEncryptIsDragging] = useState<boolean>(false);
  const [encryptStatus, setEncryptStatus] = useState<'idle' | 'processing' | 'success' | 'error'>('idle');
  const [encryptErrorMessage, setEncryptErrorMessage] = useState<string>('');
  const [encryptProcessedFileUrl, setEncryptProcessedFileUrl] = useState<string | null>(null);
  const [encryptProcessedFileName, setEncryptProcessedFileName] = useState<string>('');
  const [capsuleUrl, setCapsuleUrl] = useState<string | null>(null);
  const [capsuleName, setCapsuleName] = useState<string>('');
  const [keyFileUrl, setKeyFileUrl] = useState<string | null>(null);
  const [keyFileName, setKeyFileName] = useState<string>('');

  // --- DECRYPT PAGE STATES ---
  const [decryptFile, setDecryptFile] = useState<File | null>(null);
  const [decryptPassphrase, setDecryptPassphrase] = useState<string>('');
  const [showDecryptPassphrase, setShowDecryptPassphrase] = useState<boolean>(false);
  const [decryptIsDragging, setDecryptIsDragging] = useState<boolean>(false);
  const [decryptStatus, setDecryptStatus] = useState<'idle' | 'processing' | 'success' | 'error'>('idle');
  const [decryptErrorMessage, setDecryptErrorMessage] = useState<string>('');
  const [decryptProcessedFileUrl, setDecryptProcessedFileUrl] = useState<string | null>(null);
  const [decryptProcessedFileName, setDecryptProcessedFileName] = useState<string>('');

  const encryptFileInputRef = useRef<HTMLInputElement>(null);
  const decryptFileInputRef = useRef<HTMLInputElement>(null);

  // Auto-decrypt handler listening to parent signals
  useEffect(() => {
    if (autoDecryptFile) {
      setDecryptFile(autoDecryptFile);
      if (autoDecryptKey) {
        setDecryptPassphrase(autoDecryptKey);
      }
      setIsEncryptMode(false); // Set to Decrypt page automatically
      setDecryptStatus('idle');
      setDecryptProcessedFileUrl(null);
      setDecryptErrorMessage('');

      // Automatically run decrypter on-the-spot
      const timer = setTimeout(() => {
        triggerAutoDecrypt(autoDecryptFile, autoDecryptKey || '');
      }, 350);

      onAutoDecryptHandled();
      return () => clearTimeout(timer);
    }
  }, [autoDecryptFile, autoDecryptKey]);

  // Decrypts incoming file payload directly (Auto-decrypt workflow)
  const triggerAutoDecrypt = async (targetFile: File, keyUsed: string) => {
    try {
      setDecryptStatus('processing');
      setDecryptErrorMessage('');

      const reader = new FileReader();
      const readPromise = new Promise<ArrayBuffer>((resolve, reject) => {
        reader.onload = () => resolve(reader.result as ArrayBuffer);
        reader.onerror = () => reject(new Error('Failed to read file locally.'));
      });
      
      reader.readAsArrayBuffer(targetFile);
      const fileBuffer = await readPromise;

      const resultBuffer = await decryptFileAESGCM(fileBuffer, keyUsed);
      let targetName = targetFile.name;
      if (targetFile.name.endsWith('.enc')) {
        targetName = targetFile.name.substring(0, targetFile.name.length - 4);
      } else if (targetFile.name.endsWith('.secure.html') || targetFile.name.endsWith('.html')) {
        targetName = targetFile.name.replace(/\.secure\.html$/, '').replace(/\.html$/, '');
      } else {
        targetName = 'decrypted_' + targetFile.name;
      }

      const blob = new Blob([resultBuffer], { type: 'application/octet-stream' });
      const downloadUrl = URL.createObjectURL(blob);
      
      setDecryptProcessedFileUrl(downloadUrl);
      setDecryptProcessedFileName(targetName);
      setDecryptStatus('success');
    } catch (e: any) {
      setDecryptStatus('error');
      if (e.name === 'OperationError' || e.message?.includes('decryption failed')) {
        setDecryptErrorMessage('Automatic decryption failed! Verify the security key is correct.');
      } else {
        setDecryptErrorMessage(e.message || 'Error occurred during automatic decryption.');
      }
    }
  };

  // Drag and drop event handlers - ENCRYPT
  const handleEncryptDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setEncryptIsDragging(true);
  };

  const handleEncryptDragLeave = () => {
    setEncryptIsDragging(false);
  };

  const handleSelectedEncryptFile = async (selectedFile: File) => {
    setEncryptFile(selectedFile);
    setEncryptStatus('idle');
    setEncryptProcessedFileUrl(null);
    setCapsuleUrl(null);
    setKeyFileUrl(null);
  };

  const handleEncryptDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setEncryptIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleSelectedEncryptFile(e.dataTransfer.files[0]);
    }
  };

  const handleEncryptFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      handleSelectedEncryptFile(e.target.files[0]);
    }
  };

  const triggerEncryptFileSelect = () => {
    encryptFileInputRef.current?.click();
  };

  const handleClearEncrypt = () => {
    setEncryptFile(null);
    setEncryptProcessedFileUrl(null);
    setCapsuleUrl(null);
    setKeyFileUrl(null);
    setEncryptStatus('idle');
    setEncryptErrorMessage('');
    if (encryptFileInputRef.current) {
      encryptFileInputRef.current.value = '';
    }
  };

  // Drag and drop event handlers - DECRYPT
  const handleDecryptDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setDecryptIsDragging(true);
  };

  const handleDecryptDragLeave = () => {
    setDecryptIsDragging(false);
  };

  const handleSelectedDecryptFile = async (selectedFile: File) => {
    // If user dropped their own custom HTML security capsule package
    if (selectedFile.name.endsWith('.secure.html') || selectedFile.name.endsWith('.html')) {
      try {
        const text = await selectedFile.text();
        const payloadMatch = text.match(/<textarea id="encryptedPayload"[^>]*>([\s\S]*?)<\/textarea>/);
        const nameMatch = text.match(/<input type="hidden" id="fileName" value="([^"]*)"/);
        const keyMatch = text.match(/<input type="hidden" id="privateKey" value="([^"]*)"/);
        
        if (payloadMatch && payloadMatch[1]) {
          const hexData = payloadMatch[1].trim();
          const fileName = nameMatch ? nameMatch[1] : 'decrypted_file';
          const embeddedKey = keyMatch ? keyMatch[1] : '';
          
          const arrayBuffer = hexToBuf(hexData);
          const reconstitutedFile = new File([arrayBuffer], fileName, { type: 'application/octet-stream' });
          
          setDecryptFile(reconstitutedFile);
          if (embeddedKey) {
            setDecryptPassphrase(embeddedKey);
          }
          setIsEncryptMode(false); // Make sure we are on the Decrypt view
          setDecryptStatus('idle');
          setDecryptProcessedFileUrl(null);
          return;
        }
      } catch (err) {
        console.error("Failed to parse secure html capsule file", err);
      }
    }

    setDecryptFile(selectedFile);
    setDecryptStatus('idle');
    setDecryptProcessedFileUrl(null);
  };

  const handleDecryptDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDecryptIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleSelectedDecryptFile(e.dataTransfer.files[0]);
    }
  };

  const handleDecryptFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      handleSelectedDecryptFile(e.target.files[0]);
    }
  };

  const triggerDecryptFileSelect = () => {
    decryptFileInputRef.current?.click();
  };

  const handleClearDecrypt = () => {
    setDecryptFile(null);
    setDecryptProcessedFileUrl(null);
    setDecryptStatus('idle');
    setDecryptErrorMessage('');
    if (decryptFileInputRef.current) {
      decryptFileInputRef.current.value = '';
    }
  };

  // Action Processors
  const handleEncryptProcess = async () => {
    if (!encryptFile) return;
    if (!encryptPassphrase.trim()) {
      setEncryptStatus('error');
      setEncryptErrorMessage('Passphrase or Password cannot be blank to encrypt files.');
      return;
    }

    try {
      setEncryptStatus('processing');
      setEncryptErrorMessage('');

      // Read file on-device as an ArrayBuffer
      const reader = new FileReader();
      const readPromise = new Promise<ArrayBuffer>((resolve, reject) => {
        reader.onload = () => resolve(reader.result as ArrayBuffer);
        reader.onerror = () => reject(new Error('Failed to read file locally.'));
      });
      
      reader.readAsArrayBuffer(encryptFile);
      const fileBuffer = await readPromise;

      const resultBuffer = await encryptFileAESGCM(fileBuffer, encryptPassphrase);
      const targetName = encryptFile.name + '.enc';

      // Prepare the static local blob link for standard browser download
      const blob = new Blob([resultBuffer], { type: 'application/octet-stream' });
      const downloadUrl = URL.createObjectURL(blob);
      
      setEncryptProcessedFileUrl(downloadUrl);
      setEncryptProcessedFileName(targetName);

      // Standalone HTML capsule
      const hexCiphertext = bufToHex(resultBuffer);
      const appOrigin = window.location.origin || "https://ais-pre-zjd7zi3zer36hxppcklbf2-957587635979.asia-east1.run.app";

      const htmlContent = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SafeByte Secure Capsule: ${encryptFile.name}</title>
  <style>
    :root {
      --bg: #09061c;
      --card-bg: rgba(13, 9, 39, 0.65);
      --border: rgba(236, 72, 153, 0.15);
      --accent-pink: #f43f5e;
      --accent-indigo: #6366f1;
      --text: #f8fafc;
      --text-muted: #94a3b8;
    }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: radial-gradient(circle at top left, #120b2d 0%, #060410 100%);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
      padding: 24px;
      box-sizing: border-box;
    }
    .wrapper {
      max-width: 520px;
      width: 100%;
    }
    .card {
      background: var(--card-bg);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
      border: 1px solid var(--border);
      border-radius: 32px;
      padding: 40px;
      text-align: center;
      box-shadow: 0 30px 60px rgba(0, 0, 0, 0.6), inset 0 1px 0 rgba(255, 255, 255, 0.1);
      position: relative;
      overflow: hidden;
    }
    .card::before {
      content: '';
      position: absolute;
      top: -150px;
      right: -150px;
      width: 300px;
      height: 300px;
      background: radial-gradient(circle, rgba(236, 72, 153, 0.08) 0%, transparent 70%);
      pointer-events: none;
    }
    .card::after {
      content: '';
      position: absolute;
      bottom: -150px;
      left: -150px;
      width: 300px;
      height: 300px;
      background: radial-gradient(circle, rgba(99, 102, 241, 0.08) 0%, transparent 70%);
      pointer-events: none;
    }
    .logo-container {
      position: relative;
      width: 80px;
      height: 80px;
      margin: 0 auto 24px;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .backglow {
      position: absolute;
      inset: 0;
      border-radius: 24px;
      background: linear-gradient(135deg, var(--accent-pink), var(--accent-indigo));
      opacity: 0.25;
      filter: blur(12px);
      animation: pulse 3s infinite ease-in-out;
    }
    .spinner-border {
      position: absolute;
      inset: -4px;
      border-radius: 28px;
      border: 2px dashed rgba(236, 72, 153, 0.3);
      animation: spin 20s linear infinite;
    }
    .logo-box {
      position: relative;
      width: 64px;
      height: 64px;
      border-radius: 20px;
      background: linear-gradient(135deg, #1f0b40 0%, #0d061c 100%);
      border: 1px solid rgba(255, 255, 255, 0.15);
      display: flex;
      align-items: center;
      justify-content: center;
      color: #ffd2e5;
      box-shadow: 0 10px 25px rgba(0,0,0,0.4);
    }
    h1 {
      font-size: 26px;
      font-weight: 900;
      letter-spacing: -0.025em;
      margin: 0 0 6px 0;
      background: linear-gradient(to right, #ffffff, #fbcfe8);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }
    .subtitle {
      font-size: 14px;
      color: var(--text-muted);
      margin: 0 0 24px 0;
      font-weight: 500;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: rgba(99, 102, 241, 0.12);
      border: 1px solid rgba(99, 102, 241, 0.25);
      color: #a5b4fc;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      padding: 6px 14px;
      border-radius: 9999px;
      margin-bottom: 24px;
    }
    .btn {
      background: linear-gradient(90deg, #6366f1, #a855f7, #ec4899);
      background-size: 200% auto;
      color: #ffffff;
      border: none;
      padding: 16px 32px;
      font-size: 14px;
      font-weight: 800;
      border-radius: 16px;
      cursor: pointer;
      transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
      text-decoration: none;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      margin-top: 16px;
      width: 100%;
      box-sizing: border-box;
      box-shadow: 0 12px 30px rgba(168, 85, 247, 0.35);
    }
    .btn:hover {
      background-position: right center;
      transform: translateY(-2px);
      box-shadow: 0 16px 36px rgba(168, 85, 247, 0.5);
    }
    .btn:active {
      transform: translateY(0);
    }
    .filename {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      font-weight: 600;
      color: #fca5a5;
      background: rgba(0, 0, 0, 0.45);
      padding: 12px 16px;
      border-radius: 12px;
      display: block;
      margin: 20px 0;
      word-break: break-all;
      border: 1px solid rgba(255, 255, 255, 0.06);
    }
    .alert-panel {
      background: rgba(244, 63, 94, 0.05);
      border: 1px solid rgba(244, 63, 94, 0.15);
      border-radius: 14px;
      padding: 12px 16px;
      text-align: left;
      font-size: 12px;
      color: #fda4af;
      margin: 20px 0 0 0;
      display: none;
    }
    .advanced-toggle {
      background: none;
      border: none;
      color: var(--text-muted);
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      margin-top: 24px;
      text-decoration: underline;
      transition: color 0.2s;
    }
    .advanced-toggle:hover {
      color: #ffffff;
    }
    .advanced-drawer {
      display: none;
      margin-top: 20px;
      text-align: left;
      border-top: 1px solid rgba(255, 255, 255, 0.08);
      padding-top: 20px;
    }
    .advanced-drawer h3 {
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #a5b4fc;
      margin-top: 0;
      margin-bottom: 12px;
    }
    .field-group {
      margin-bottom: 14px;
    }
    .field-label {
      font-size: 10px;
      text-transform: uppercase;
      font-weight: 800;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      margin-bottom: 4px;
      display: block;
    }
    .field-value-container {
      display: flex;
      gap: 6px;
    }
    .field-value {
      font-family: ui-monospace, monospace;
      font-size: 11px;
      background: rgba(0, 0, 0, 0.3);
      border: 1px solid rgba(255, 255, 255, 0.08);
      padding: 8px 12px;
      border-radius: 8px;
      color: #e2e8f0;
      flex-grow: 1;
      width: 100%;
      box-sizing: border-box;
      outline: none;
    }
    .copy-btn {
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 8px;
      color: #ffffff;
      font-weight: 700;
      font-size: 11px;
      padding: 0 12px;
      cursor: pointer;
      white-space: nowrap;
      transition: all 0.2s;
    }
    .copy-btn:hover {
      background: rgba(255, 255, 255, 0.15);
    }
    @keyframes pulse {
      0%, 100% { transform: scale(1); opacity: 0.25; }
      50% { transform: scale(1.05); opacity: 0.35; }
    }
    @keyframes spin {
      100% { transform: rotate(360deg); }
    }
  </style>
</head>
<body>
  <div class="wrapper">
    <div class="card">
      <div class="badge">
        <svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle;"><rect rx="2" ry="2" width="20" height="12" x="2" y="9"/><path d="M17 9V7a5 5 0 0 0-10 0v2"/></svg>
        SafeByte Secure Capsule
      </div>
      
      <div class="logo-container">
        <div class="backglow"></div>
        <div class="spinner-border"></div>
        <div class="logo-box">
          <svg xmlns="http://www.w3.org/2000/svg" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        </div>
      </div>

      <h1>Encrypted Payload</h1>
      <p class="subtitle">Protected with Military-Grade AES-256GCM cryptographic encapsulation.</p>
      
      <div class="filename">${encryptFile.name}</div>
      
      <p style="font-size: 13px; color: #cbd5e1; line-height: 1.6; margin: 20px 0;">This file capsule links directly to your workstation instance. Pressing decapsulate will securely target the hosted suite to deliver & unlock the payload entirely in browser memory.</p>
      
      <button id="decryptBtn" class="btn">
        <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>
        Unlock on Workstation
      </button>

      <div id="alertPanel" class="alert-panel">
        <strong>⚠️ Popup transfer alert:</strong> Delivering cryptographic sequence. Please ensure any blocked popup notifications are cleared in your browser toolbar to approve communication.
      </div>

      <button id="toggleAdvanced" class="advanced-toggle" type="button">Show cryptographic diagnostics / Manual Key</button>

      <div id="advancedDrawer" class="advanced-drawer">
        <h3>Encrypted Credentials Bundle</h3>
        
        <div class="field-group">
          <label class="field-label">Target Workstation Origin</label>
          <div class="field-value-container">
            <input type="text" readonly class="field-value" value="${appOrigin}">
            <button class="copy-btn" onclick="copyValue('${appOrigin}', this)">Copy</button>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label">Private Lock Key</label>
          <div class="field-value-container">
            <input type="text" readonly class="field-value" value="${encryptPassphrase}">
            <button class="copy-btn" onclick="copyValue('${encryptPassphrase}', this)">Copy</button>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label">Encrypted Data Stream Size</label>
          <div class="field-value-container">
            <input type="text" readonly class="field-value" value="${hexCiphertext.length} hex-encoded characters">
            <button class="copy-btn" onclick="copyValue(document.getElementById('encryptedPayload').value, this)">Copy Payload</button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <textarea id="encryptedPayload" style="display:none">${hexCiphertext}</textarea>
  <input type="hidden" id="fileName" value="${encryptFile.name}">
  <input type="hidden" id="privateKey" value="${encryptPassphrase}">

  <script>
    // Copy helper
    function copyValue(text, element) {
      navigator.clipboard.writeText(text).then(() => {
        const originalText = element.innerText;
        element.innerText = "Copied!";
        setTimeout(() => {
          element.innerText = originalText;
        }, 1500);
      });
    }

    // Toggle advanced drawer
    const toggleAdvanced = document.getElementById('toggleAdvanced');
    const advancedDrawer = document.getElementById('advancedDrawer');
    let isVisible = false;

    toggleAdvanced.addEventListener('click', () => {
      isVisible = !isVisible;
      advancedDrawer.style.display = isVisible ? 'block' : 'none';
      toggleAdvanced.innerText = isVisible ? 'Hide diagnostics' : 'Show cryptographic diagnostics / Manual Key';
    });

    const decryptBtn = document.getElementById('decryptBtn');
    const alertPanel = document.getElementById('alertPanel');
    
    decryptBtn.addEventListener('click', () => {
      const targetOrigin = "${appOrigin}";
      const encryptedData = document.getElementById('encryptedPayload').value;
      const fileName = document.getElementById('fileName').value;
      const key = document.getElementById('privateKey').value;

      const appUrl = targetOrigin + '/?action=auto_decrypt';
      
      // Update visual indicator
      decryptBtn.innerHTML = \`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="animate-spin" style="animation-duration: 1.5s;"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Connecting Station...\`;
      alertPanel.style.display = "block";

      const win = window.open(appUrl, '_blank');
      
      let attempts = 0;
      const interval = setInterval(() => {
        attempts++;
        if (attempts > 80) {
          clearInterval(interval);
          alertPanel.style.display = "none";
          decryptBtn.innerHTML = \`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg> Unlock on Workstation\`;
          alert("Connection timed out. To decrypt, simply load your workstation manually and drag this HTML file onto the File Locker drop zone!");
          return;
        }
        
        try {
          win.postMessage({
            type: 'CRYPTOSHEET_AUTO_DECRYPT',
            encryptedData: encryptedData,
            fileName: fileName,
            key: key
          }, targetOrigin);
        } catch(e) {}
      }, 500);

      window.addEventListener('message', (event) => {
        if (event.origin === targetOrigin && event.data === 'CRYPTOSHEET_READY') {
          clearInterval(interval);
          alertPanel.style.display = "none";
          decryptBtn.innerHTML = \`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg> Decrypted Successfully!\`;
          decryptBtn.style.background = "linear-gradient(90deg, #10b981, #059669)";
          decryptBtn.style.boxShadow = "none";
        }
      });
    });
  </script>
</body>
</html>`;

      const capsuleBlob = new Blob([htmlContent], { type: 'text/html' });
      setCapsuleUrl(URL.createObjectURL(capsuleBlob));
      setCapsuleName(encryptFile.name + '.secure.html');

      const keyBlob = new Blob([encryptPassphrase], { type: 'text/plain' });
      setKeyFileUrl(URL.createObjectURL(keyBlob));
      setKeyFileName(encryptFile.name + '_private_key.txt');

      setEncryptStatus('success');
    } catch (e: any) {
      setEncryptStatus('error');
      setEncryptErrorMessage(e.message || 'An error occurred during secure file encryption.');
    }
  };

  const handleDecryptProcess = async () => {
    if (!decryptFile) return;
    if (!decryptPassphrase.trim()) {
      setDecryptStatus('error');
      setDecryptErrorMessage('Passphrase or Password cannot be blank to decrypt files.');
      return;
    }

    try {
      setDecryptStatus('processing');
      setDecryptErrorMessage('');

      // Read file on-device as an ArrayBuffer
      const reader = new FileReader();
      const readPromise = new Promise<ArrayBuffer>((resolve, reject) => {
        reader.onload = () => resolve(reader.result as ArrayBuffer);
        reader.onerror = () => reject(new Error('Failed to read file locally.'));
      });
      
      reader.readAsArrayBuffer(decryptFile);
      const fileBuffer = await readPromise;

      const resultBuffer = await decryptFileAESGCM(fileBuffer, decryptPassphrase);
      let targetName = decryptFile.name;
      if (decryptFile.name.endsWith('.enc')) {
        targetName = decryptFile.name.substring(0, decryptFile.name.length - 4);
      } else {
        targetName = 'decrypted_' + decryptFile.name;
      }

      // Prepare the static local blob link for standard browser download
      const blob = new Blob([resultBuffer], { type: 'application/octet-stream' });
      const downloadUrl = URL.createObjectURL(blob);
      
      setDecryptProcessedFileUrl(downloadUrl);
      setDecryptProcessedFileName(targetName);
      setDecryptStatus('success');
    } catch (e: any) {
      setDecryptStatus('error');
      if (e.name === 'OperationError' || e.message?.includes('decryption failed')) {
        setDecryptErrorMessage('Failed to decrypt! This usually indicates an incorrect password or a corrupted file payload.');
      } else {
        setDecryptErrorMessage(e.message || 'An error occurred during secure file decryption.');
      }
    }
  };

  // Helper format sizing
  const formatSize = (bytes: number): string => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="bg-white border border-slate-200 rounded-3xl p-6 shadow-sm space-y-6 text-slate-800" id="file-decryptor-container">
      
      {/* Container Headers with Mode Switches */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-200 pb-5 gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-800 flex items-center gap-2">
            <Shield className="w-5 h-5 text-fuchsia-600" />
            Browser-Isolated File Locker
          </h2>
          <p className="text-sm text-slate-500 mt-1 font-medium">
            Standard Grade AES-GCM file encryption. Files are processed wholly inside your browser memory context safely.
          </p>
        </div>

        {/* Crypto Mode controls */}
        <div className="flex bg-slate-100 p-1 rounded-xl border border-slate-200 self-stretch sm:self-auto">
          <button
            onClick={() => {
              setIsEncryptMode(true);
            }}
            className={`flex-1 sm:flex-initial px-4 py-2 text-xs font-bold rounded-lg transition-all flex items-center justify-center gap-1.5 cursor-pointer ${
              isEncryptMode
                ? 'bg-gradient-to-r from-fuchsia-500 to-purple-600 text-white shadow-md shadow-fuchsia-500/20'
                : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            <Upload className="w-3.5 h-3.5" /> Encrypt
          </button>
          <button
            onClick={() => {
              setIsEncryptMode(false);
            }}
            className={`flex-1 sm:flex-initial px-4 py-2 text-xs font-bold rounded-lg transition-all flex items-center justify-center gap-1.5 cursor-pointer ${
              !isEncryptMode
                ? 'bg-gradient-to-r from-purple-600 to-blue-500 text-white shadow-md shadow-blue-500/20'
                : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            <Download className="w-3.5 h-3.5" /> Decrypt
          </button>
        </div>
      </div>

      <AnimatePresence mode="wait">
        {isEncryptMode ? (
          /* =================== ENCRYPT PAGE =================== */
          <motion.div
            key="encrypt-page"
            initial={{ opacity: 0, x: -10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 10 }}
            className="space-y-6"
          >
            {/* Drag & Drop Zone */}
            {!encryptFile ? (
              <div
                onDragOver={handleEncryptDragOver}
                onDragLeave={handleEncryptDragLeave}
                onDrop={handleEncryptDrop}
                onClick={triggerEncryptFileSelect}
                className={`border-2 border-dashed rounded-2xl p-8 text-center cursor-pointer transition-all flex flex-col items-center justify-center min-h-[220px] ${
                  encryptIsDragging
                    ? 'border-fuchsia-500 bg-fuchsia-500/10 shadow-[0_0_15px_rgba(217,70,239,0.2)]'
                    : 'border-slate-200 hover:border-fuchsia-400 bg-slate-50 hover:bg-fuchsia-500/5'
                }`}
                id="encrypt-drag-drop-zone"
              >
                <input
                  type="file"
                  ref={encryptFileInputRef}
                  onChange={handleEncryptFileChange}
                  className="hidden"
                />
                <div className="w-12 h-12 rounded-full bg-fuchsia-500/10 border border-fuchsia-500/20 flex items-center justify-center text-fuchsia-600 mb-4 shadow-inner">
                  <FileUp className="w-6 h-6 animate-pulse" />
                </div>
                <p className="text-sm font-semibold text-slate-800">
                  Drag and drop file here to <span className="text-fuchsia-600 hover:text-fuchsia-500 underline decoration-fuchsia-500/30 underline-offset-4">encrypt</span>
                </p>
                <p className="text-xs text-slate-500 mt-2">
                  Supports any file format. Processing runs entirely in sandboxed browser memory.
                </p>
              </div>
            ) : (
              <div
                className="bg-slate-50 p-4 border border-slate-200 rounded-xl flex items-center justify-between"
                id="encrypt-file-loaded-banner"
              >
                <div className="flex items-center gap-3 overflow-hidden">
                  <div className="w-10 h-10 rounded-lg bg-fuchsia-500/10 border border-fuchsia-500/20 flex items-center justify-center text-fuchsia-600 shrink-0">
                    <FileUp className="w-5 h-5" />
                  </div>
                  <div className="overflow-hidden">
                    <div className="text-xs font-semibold text-slate-800 truncate font-mono">{encryptFile.name}</div>
                    <div className="text-[10px] text-slate-500 font-mono mt-0.5">{formatSize(encryptFile.size)} &bull; {encryptFile.type || 'Binary Stream'}</div>
                  </div>
                </div>
                <button
                  onClick={handleClearEncrypt}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 hover:bg-slate-100 transition-colors shrink-0 cursor-pointer"
                  title="Remove File"
                  id="clear-encrypt-file-btn"
                >
                  <Trash2 className="w-4 h-4 text-red-500" />
                </button>
              </div>
            )}

            {/* Input Config Row */}
            {encryptFile && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end bg-slate-50 p-4 rounded-xl border border-slate-200">
                <div className="space-y-1.5">
                  <span className="text-xs text-slate-600 font-bold flex items-center gap-1">
                    <Key className="w-3.5 h-3.5 text-fuchsia-600" /> Private Lock Key / Passphrase
                  </span>
                  <div className="relative">
                    <input
                      type={showEncryptPassphrase ? 'text' : 'password'}
                      value={encryptPassphrase}
                      onChange={e => setEncryptPassphrase(e.target.value)}
                      className="w-full bg-white text-xs font-semibold text-slate-800 border border-slate-200 pl-3 pr-10 py-2.5 rounded-lg focus:outline-none focus:ring-1 focus:ring-fuchsia-500 placeholder-slate-400 shadow-sm"
                      placeholder="Provide lock key passphrase (do not lose it!)..."
                      id="encrypt-passphrase-input"
                    />
                    <button
                      type="button"
                      onClick={() => setShowEncryptPassphrase(!showEncryptPassphrase)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 focus:outline-none cursor-pointer"
                      title={showEncryptPassphrase ? 'Hide key' : 'Show key'}
                    >
                      {showEncryptPassphrase ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>

                <div className="flex gap-2">
                  <button
                    onClick={handleEncryptProcess}
                    disabled={encryptStatus === 'processing'}
                    className="flex-1 bg-gradient-to-r from-fuchsia-500 via-purple-600 to-blue-500 hover:opacity-90 disabled:opacity-40 disabled:cursor-not-allowed text-white font-extrabold text-xs py-2.5 px-4 rounded-lg flex items-center justify-center gap-2 transition-all shadow-lg cursor-pointer shadow-fuchsia-500/10"
                    id="run-encrypt-process"
                  >
                    {encryptStatus === 'processing' ? (
                      <>
                        <RefreshCw className="w-4 h-4 animate-spin" />
                        Encrypting...
                      </>
                    ) : (
                      <>
                        <Shield className="w-4 h-4" />
                        Encrypt
                      </>
                    )}
                  </button>
                </div>
              </div>
            )}

            {/* Results output section */}
            <AnimatePresence>
              {encryptStatus === 'success' && encryptProcessedFileUrl && (
                <motion.div
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 10 }}
                  className="p-4 bg-emerald-50 border border-emerald-200 rounded-xl space-y-3"
                  id="encrypt-success-feed"
                >
                  <div className="flex items-start gap-3">
                    <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                    <div>
                      <h4 className="text-sm font-bold text-emerald-800 font-sans">Encryption completed successfully!</h4>
                      <p className="text-xs text-emerald-700 leading-relaxed font-sans mt-0.5">
                        Download your secure encrypted file (.enc) and store the private key immediately.
                      </p>
                    </div>
                  </div>

                  <div className="space-y-2 mt-3">
                    {/* Primary output block */}
                    <div className="flex flex-col sm:flex-row sm:items-center gap-3 bg-white p-2.5 rounded border border-slate-200">
                      <div className="flex-1 min-w-0">
                        <span className="text-[10px] text-fuchsia-600 font-bold font-mono block">ENCRYPTED OUT</span>
                        <span className="text-xs text-slate-800 font-mono font-bold truncate block mt-0.5">{encryptProcessedFileName}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        <a
                          href={encryptProcessedFileUrl}
                          download={encryptProcessedFileName}
                          className="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold px-3 py-1.5 rounded flex items-center gap-1 shadow-sm transition cursor-pointer"
                          id="encrypt-file-out-btn"
                        >
                          <Download className="w-3.5 h-3.5" />
                          Download File (.enc)
                        </a>
                        <button
                          onClick={() => {
                            const blob = new Blob([encryptPassphrase], { type: 'text/plain;charset=utf-8' });
                            const url = URL.createObjectURL(blob);
                            const link = document.createElement('a');
                            link.href = url;
                            link.download = `${encryptFile?.name || 'file'}_key.txt`;
                            document.body.appendChild(link);
                            link.click();
                            document.body.removeChild(link);
                            URL.revokeObjectURL(url);
                          }}
                          className="bg-purple-600 hover:bg-purple-700 text-white text-xs font-bold px-3 py-1.5 rounded flex items-center gap-1 shadow-sm transition cursor-pointer"
                          title="Download key passphrase as text file"
                        >
                          <Key className="w-3.5 h-3.5" />
                          Download Key (.txt)
                        </button>
                      </div>
                    </div>

                    {/* Capsule option */}
                    {capsuleUrl && (
                      <div className="flex items-center gap-3 bg-white p-2.5 rounded border border-slate-200">
                        <span className="text-[10px] text-amber-600 font-extrabold font-mono shrink-0">CAPSULE:</span>
                        <span className="text-xs text-slate-800 font-mono font-semibold truncate flex-1">{capsuleName}</span>
                        <a
                          href={capsuleUrl}
                          download={capsuleName}
                          className="bg-amber-500 hover:bg-amber-600 text-stone-950 text-xs font-black px-3 py-1.5 rounded flex items-center gap-1 shadow-sm transition cursor-pointer shrink-0"
                          id="encrypt-capsule-out-btn"
                        >
                          <Download className="w-3.5 h-3.5" />
                          Download Capsule (.html)
                        </a>
                      </div>
                    )}
                  </div>
                </motion.div>
              )}

              {encryptStatus === 'error' && (
                <motion.div
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 10 }}
                  className="p-4 bg-amber-50 border border-amber-200 text-amber-900 rounded-xl flex items-start gap-3"
                  id="encrypt-error-feed"
                >
                  <ShieldAlert className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="text-sm font-bold text-amber-800">Cryptographical Alert</h4>
                    <p className="text-xs text-amber-700 mt-1 leading-relaxed font-semibold">
                      {encryptErrorMessage}
                    </p>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>
        ) : (
          /* =================== DECRYPT PAGE =================== */
          <motion.div
            key="decrypt-page"
            initial={{ opacity: 0, x: 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: -10 }}
            className="space-y-6"
          >
            {/* Drag & Drop Zone */}
            {!decryptFile ? (
              <div
                onDragOver={handleDecryptDragOver}
                onDragLeave={handleDecryptDragLeave}
                onDrop={handleDecryptDrop}
                onClick={triggerDecryptFileSelect}
                className={`border-2 border-dashed rounded-2xl p-8 text-center cursor-pointer transition-all flex flex-col items-center justify-center min-h-[220px] ${
                  decryptIsDragging
                    ? 'border-pink-500 bg-pink-500/10 shadow-[0_0_15px_rgba(236,72,153,0.2)]'
                    : 'border-slate-200 hover:border-pink-400 bg-slate-50 hover:bg-pink-500/5'
                }`}
                id="decrypt-drag-drop-zone"
              >
                <input
                  type="file"
                  ref={decryptFileInputRef}
                  onChange={handleDecryptFileChange}
                  className="hidden"
                />
                <div className="w-12 h-12 rounded-full bg-pink-500/10 border border-pink-500/20 flex items-center justify-center text-pink-600 mb-4 shadow-inner">
                  <FileUp className="w-6 h-6 animate-pulse" />
                </div>
                <p className="text-sm font-semibold text-slate-800">
                  Drag and drop secure file here to <span className="text-pink-600 hover:text-pink-500 underline decoration-pink-400/30 underline-offset-4">decrypt</span>
                </p>
                <p className="text-xs text-slate-500 mt-2">
                  Supports .enc encrypted payloads and secure .html capsule files.
                </p>
              </div>
            ) : (
              <div
                className="bg-slate-50 p-4 border border-slate-200 rounded-xl flex items-center justify-between"
                id="decrypt-file-loaded-banner"
              >
                <div className="flex items-center gap-3 overflow-hidden">
                  <div className="w-10 h-10 rounded-lg bg-pink-500/10 border border-pink-500/20 flex items-center justify-center text-pink-600 shrink-0">
                    <FileUp className="w-5 h-5" />
                  </div>
                  <div className="overflow-hidden">
                    <div className="text-xs font-semibold text-slate-800 truncate font-mono">{decryptFile.name}</div>
                    <div className="text-[10px] text-slate-500 font-mono mt-0.5">{formatSize(decryptFile.size)} &bull; {decryptFile.type || 'Binary Stream'}</div>
                  </div>
                </div>
                <button
                  onClick={handleClearDecrypt}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 hover:bg-slate-100 transition-colors shrink-0 cursor-pointer"
                  title="Remove File"
                  id="clear-decrypt-file-btn"
                >
                  <Trash2 className="w-4 h-4 text-red-500" />
                </button>
              </div>
            )}

            {/* Input Config Row */}
            {decryptFile && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end bg-slate-50 p-4 rounded-xl border border-slate-200">
                <div className="space-y-1.5">
                  <span className="text-xs text-slate-600 font-bold flex items-center gap-1">
                    <Key className="w-3.5 h-3.5 text-pink-600" /> Private Lock Key / Passphrase
                  </span>
                  <div className="relative">
                    <input
                      type={showDecryptPassphrase ? 'text' : 'password'}
                      value={decryptPassphrase}
                      onChange={e => setDecryptPassphrase(e.target.value)}
                      className="w-full bg-white text-xs font-semibold text-slate-800 border border-slate-200 pl-3 pr-10 py-2.5 rounded-lg focus:outline-none focus:ring-1 focus:ring-pink-500 placeholder-slate-400 shadow-sm"
                      placeholder="Provide unlock key passphrase..."
                      id="decrypt-passphrase-input"
                    />
                    <button
                      type="button"
                      onClick={() => setShowDecryptPassphrase(!showDecryptPassphrase)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 focus:outline-none cursor-pointer"
                      title={showDecryptPassphrase ? 'Hide key' : 'Show key'}
                    >
                      {showDecryptPassphrase ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>

                <div className="flex gap-2">
                  <button
                    onClick={handleDecryptProcess}
                    disabled={decryptStatus === 'processing'}
                    className="flex-1 bg-gradient-to-r from-pink-500 via-purple-600 to-blue-500 hover:opacity-90 disabled:opacity-40 disabled:cursor-not-allowed text-white font-extrabold text-xs py-2.5 px-4 rounded-lg flex items-center justify-center gap-2 transition-all shadow-lg cursor-pointer shadow-pink-500/10"
                    id="run-decrypt-process"
                  >
                    {decryptStatus === 'processing' ? (
                      <>
                        <RefreshCw className="w-4 h-4 animate-spin" />
                        Decrypting...
                      </>
                    ) : (
                      <>
                        <Download className="w-4 h-4" />
                        Decrypt
                      </>
                    )}
                  </button>
                </div>
              </div>
            )}

            {/* Results output section */}
            <AnimatePresence>
              {decryptStatus === 'success' && decryptProcessedFileUrl && (
                <motion.div
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 10 }}
                  className="p-4 bg-emerald-50 border border-emerald-200 rounded-xl space-y-3"
                  id="decrypt-success-feed"
                >
                  <div className="flex items-start gap-3">
                    <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                    <div>
                      <h4 className="text-sm font-bold text-emerald-800 font-sans">Decryption completed successfully!</h4>
                      <p className="text-xs text-emerald-700 leading-relaxed font-sans mt-0.5">
                        Your file has been restored to its original unencrypted state. Download the decrypted copy now.
                      </p>
                    </div>
                  </div>

                  <div className="space-y-2 mt-3">
                    <div className="flex items-center gap-3 bg-white p-2.5 rounded border border-slate-200">
                      <div className="flex-1 min-w-0">
                        <span className="text-[10px] text-pink-600 font-bold font-mono block">DECRYPTED COPY</span>
                        <span className="text-xs text-slate-800 font-mono font-bold truncate block mt-0.5">{decryptProcessedFileName}</span>
                      </div>
                      <a
                        href={decryptProcessedFileUrl}
                        download={decryptProcessedFileName}
                        className="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold px-3 py-1.5 rounded flex items-center gap-1 shadow-sm transition cursor-pointer shrink-0"
                        id="decrypt-file-out-btn"
                      >
                        <Download className="w-3.5 h-3.5" />
                        Download Decrypted File
                      </a>
                    </div>
                  </div>
                </motion.div>
              )}

              {decryptStatus === 'error' && (
                <motion.div
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 10 }}
                  className="p-4 bg-amber-50 border border-amber-200 text-amber-900 rounded-xl flex items-start gap-3"
                  id="decrypt-error-feed"
                >
                  <ShieldAlert className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="text-sm font-bold text-amber-800 font-sans">Cryptographical Alert</h4>
                    <p className="text-xs text-amber-700 mt-1 leading-relaxed font-semibold">
                      {decryptErrorMessage}
                    </p>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>
        )}
      </AnimatePresence>

    </div>
  );
}
