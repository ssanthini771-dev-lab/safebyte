/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect, ChangeEvent } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { 
  Lock, Unlock, Copy, Key, RefreshCw, Sparkles, 
  HelpCircle, Eye, EyeOff, FileLock2, Fingerprint, TextCursorInput, 
  Settings, CheckCircle, Smartphone, AlertCircle,
  Cloud, Database, LogOut, Trash2, User as UserIcon, Download,
  Upload
} from 'lucide-react';

import { CipherMethod, ActiveTab } from './types';
import { 
  encryptAESGCM, decryptAESGCM, 
  caesarEncrypt, caesarDecrypt, 
  vigenereEncrypt, vigenereDecrypt, 
  rot13, base64Encrypt, base64Decrypt, 
  hexEncrypt, hexDecrypt, 
  binaryEncrypt, binaryDecrypt, 
  morseEncrypt, morseDecrypt,
  hexToBuf
} from './utils/crypto';

import FileDecryptor from './components/FileDecryptor';
import { onAuthStateChanged, signOut, User as FirebaseUser } from 'firebase/auth';
import { auth } from './lib/firebase';
import AuthScreen from './components/AuthScreen';

export default function App() {
  // Authentication state
  const [user, setUser] = useState<FirebaseUser | null>(null);
  const [loadingAuth, setLoadingAuth] = useState<boolean>(true);

  const [activeTab, setActiveTab] = useState<ActiveTab>(ActiveTab.TEXT);
  const [isEncryptMode, setIsEncryptMode] = useState<boolean>(true);
  const [selectedMethod, setSelectedMethod] = useState<CipherMethod>(CipherMethod.AES_GCM);

  // Redirect-decrypt auto-fill states
  const [pendingAutoDecryptFile, setPendingAutoDecryptFile] = useState<File | null>(null);
  const [pendingAutoDecryptKey, setPendingAutoDecryptKey] = useState<string | null>(null);

  // Auto-decrypt postMessage redirect listeners
  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (event.data && event.data.type === 'CRYPTOSHEET_AUTO_DECRYPT') {
        const { encryptedData, fileName, key } = event.data;
        
        // Return verification signal back to launcher
        if (event.source) {
          try {
            (event.source as WindowProxy).postMessage('CRYPTOSHEET_READY', event.origin);
          } catch (e) {
            console.warn("Could not send ready confirmation back to launcher", e);
          }
        }

        try {
          // Reconstitute file package from embedded HEX string
          const bytes = hexToBuf(encryptedData);
          const reconstituted = new File([bytes], fileName || 'secure_file.bin', { type: 'application/octet-stream' });
          
          setPendingAutoDecryptFile(reconstituted);
          setPendingAutoDecryptKey(key || '');
          setActiveTab(ActiveTab.FILE);
        } catch (err) {
          console.error("Failed to parse auto-decrypt capsule structure", err);
        }
      }
    };

    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, []);

  // Listen to Auth stage changes
  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (currentUser) => {
      setUser(currentUser);
      setLoadingAuth(false);
    });
    return unsubscribe;
  }, []);

  // Text Cipher states - Divided into separate Encrypt and Decrypt inputs/outputs
  const [encryptInputText, setEncryptInputText] = useState<string>('');
  const [encryptOutputText, setEncryptOutputText] = useState<string>('');
  const [encryptErrorMessage, setEncryptErrorMessage] = useState<string>('');

  const [decryptInputText, setDecryptInputText] = useState<string>('');
  const [decryptOutputText, setDecryptOutputText] = useState<string>('');
  const [decryptErrorMessage, setDecryptErrorMessage] = useState<string>('');

  const [passphrase, setPassphrase] = useState<string>('');
  const [showPassphrase, setShowPassphrase] = useState<boolean>(false);
  const [caesarShift, setCaesarShift] = useState<number>(3);
  const [vigenereKey, setVigenereKey] = useState<string>('KEY');

  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Dynamic Password Strength Meter
  const [pwdStrength, setPwdStrength] = useState<{ score: number; label: string; color: string }>({
    score: 0,
    label: 'Weak',
    color: 'bg-red-500'
  });

  useEffect(() => {
    if (!passphrase) {
      setPwdStrength({ score: 0, label: 'None', color: 'bg-slate-800' });
      return;
    }
    let score = 0;
    if (passphrase.length >= 6) score++;
    if (passphrase.length >= 12) score++;
    if (/[A-Z]/.test(passphrase)) score++;
    if (/[a-z]/.test(passphrase)) score++;
    if (/[0-9]/.test(passphrase)) score++;
    if (/[^A-Za-z0-9]/.test(passphrase)) score++;

    let label = 'Weak';
    let color = 'bg-red-500';

    if (score >= 5) {
      label = 'Military Grade';
      color = 'bg-cyan-400Shadow';
    } else if (score >= 4) {
      label = 'Strong';
      color = 'bg-emerald-500';
    } else if (score >= 3) {
      label = 'Medium';
      color = 'bg-amber-500';
    }

    setPwdStrength({ score, label, color });
  }, [passphrase]);

  // Generate strong random password keys
  const generateStrongKey = () => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+';
    const arr = new Uint8Array(16);
    window.crypto.getRandomValues(arr);
    let strongPwd = '';
    for (let i = 0; i < arr.length; i++) {
      strongPwd += chars[arr[i] % chars.length];
    }
    setPassphrase(strongPwd);
    triggerToast('Strong cryptographic password generated!');
  };

  const triggerToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3000);
  };

  // Run encryption dynamically on encryptInputText
  const handleProcessEncrypt = async () => {
    setEncryptErrorMessage('');
    
    if (!encryptInputText.trim()) {
      setEncryptOutputText('');
      return;
    }

    try {
      switch (selectedMethod) {
        case CipherMethod.AES_GCM:
          if (!passphrase.trim()) {
            setEncryptErrorMessage('AES Secret Passphrase cannot be empty.');
            return;
          }
          const encryptedAes = await encryptAESGCM(encryptInputText, passphrase);
          setEncryptOutputText(encryptedAes);
          break;
        case CipherMethod.CAESAR:
          setEncryptOutputText(caesarEncrypt(encryptInputText, caesarShift));
          break;
        case CipherMethod.VIGENERE:
          if (!vigenereKey.trim()) {
            setEncryptErrorMessage('Vigenère requires an alphabetical key.');
            return;
          }
          setEncryptOutputText(vigenereEncrypt(encryptInputText, vigenereKey));
          break;
        case CipherMethod.ROT13:
          setEncryptOutputText(rot13(encryptInputText));
          break;
        case CipherMethod.BASE64:
          setEncryptOutputText(base64Encrypt(encryptInputText));
          break;
        case CipherMethod.HEX:
          setEncryptOutputText(hexEncrypt(encryptInputText));
          break;
        case CipherMethod.BINARY:
          setEncryptOutputText(binaryEncrypt(encryptInputText));
          break;
        case CipherMethod.MORSE:
          setEncryptOutputText(morseEncrypt(encryptInputText));
          break;
      }
    } catch (e: any) {
      setEncryptErrorMessage(e.message || 'Encryption failed. Review input format.');
      setEncryptOutputText('');
    }
  };

  // Run decryption dynamically on decryptInputText
  const handleProcessDecrypt = async () => {
    setDecryptErrorMessage('');
    
    if (!decryptInputText.trim()) {
      setDecryptOutputText('');
      return;
    }

    try {
      switch (selectedMethod) {
        case CipherMethod.AES_GCM:
          if (!passphrase.trim()) {
            setDecryptErrorMessage('Provide the passphrase to unlock details.');
            return;
          }
          const decryptedAes = await decryptAESGCM(decryptInputText, passphrase);
          setDecryptOutputText(decryptedAes);
          break;
        case CipherMethod.CAESAR:
          setDecryptOutputText(caesarDecrypt(decryptInputText, caesarShift));
          break;
        case CipherMethod.VIGENERE:
          if (!vigenereKey.trim()) {
            setDecryptErrorMessage('Vigenère requires an alphabetical key.');
            return;
          }
          setDecryptOutputText(vigenereDecrypt(decryptInputText, vigenereKey));
          break;
        case CipherMethod.ROT13:
          setDecryptOutputText(rot13(decryptInputText)); // symmetric
          break;
        case CipherMethod.BASE64:
          setDecryptOutputText(base64Decrypt(decryptInputText));
          break;
        case CipherMethod.HEX:
          setDecryptOutputText(hexDecrypt(decryptInputText));
          break;
        case CipherMethod.BINARY:
          setDecryptOutputText(binaryDecrypt(decryptInputText));
          break;
        case CipherMethod.MORSE:
          setDecryptOutputText(morseDecrypt(decryptInputText));
          break;
      }
    } catch (e: any) {
      if (e.name === 'OperationError' || e.message?.includes('decryption failed')) {
        setDecryptErrorMessage('Failed to decrypt. Double check passphrase or ciphertext integrity tags.');
      } else {
        setDecryptErrorMessage(e.message || 'Decryption failed. Review input format.');
      }
      setDecryptOutputText('');
    }
  };

  // Instant generation triggers when settings shift for ENCRYPT
  useEffect(() => {
    handleProcessEncrypt();
  }, [selectedMethod, caesarShift, vigenereKey, passphrase, encryptInputText]);

  // Instant generation triggers when settings shift for DECRYPT
  useEffect(() => {
    handleProcessDecrypt();
  }, [selectedMethod, caesarShift, vigenereKey, passphrase, decryptInputText]);

  const copyToClipboard = (text: string, label: string = 'Copy text') => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    triggerToast(`Copied ${label} to clipboard!`);
  };

  // Transfer ciphertext from encryption output directly into decryption input for immediate validation
  const handleTransmitToDecrypt = () => {
    if (!encryptOutputText) return;
    setDecryptInputText(encryptOutputText);
    setIsEncryptMode(false);
    triggerToast('Transmitted ciphertext payload to Decrypt Input!');
  };

  // Transfer decrypted text from decryption output back into encryption input
  const handleTransmitToEncrypt = () => {
    if (!decryptOutputText) return;
    setEncryptInputText(decryptOutputText);
    setIsEncryptMode(true);
    triggerToast('Transmitted decrypted plaintext back to Encrypt Input!');
  };

  // Download logic for Encrypt output
  const handleDownloadEncryptOutput = () => {
    if (!encryptOutputText) return;
    const blob = new Blob([encryptOutputText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `safebyte_encrypted_${selectedMethod.toLowerCase().replace(/[^a-z0-9]/g, '_')}.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    triggerToast('Secure encrypted payload downloaded as text file!');
  };

  // Download logic for Decrypt output
  const handleDownloadDecryptOutput = () => {
    if (!decryptOutputText) return;
    const blob = new Blob([decryptOutputText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `safebyte_decrypted_${selectedMethod.toLowerCase().replace(/[^a-z0-9]/g, '_')}.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    triggerToast('Decrypted plaintext downloaded as text file!');
  };

  // Download logic for active cipher key
  const handleDownloadKey = () => {
    let keyContent = '';
    let fileName = '';

    switch (selectedMethod) {
      case CipherMethod.AES_GCM:
        if (!passphrase.trim()) {
          triggerToast('Secret passphrase is empty! Cannot download.');
          return;
        }
        keyContent = passphrase;
        fileName = 'safebyte_aes_key.txt';
        break;
      case CipherMethod.CAESAR:
        keyContent = caesarShift.toString();
        fileName = 'safebyte_caesar_shift.txt';
        break;
      case CipherMethod.VIGENERE:
        if (!vigenereKey.trim()) {
          triggerToast('Vigenere key is empty! Cannot download.');
          return;
        }
        keyContent = vigenereKey;
        fileName = 'safebyte_vigenere_key.txt';
        break;
      default:
        triggerToast('No custom key required for this method');
        return;
    }

    const blob = new Blob([keyContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    triggerToast(`Key file (${fileName}) downloaded successfully!`);
  };

  // Upload handler to populate Encrypt Input
  const handleEncryptTextFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const text = event.target?.result;
      if (typeof text === 'string') {
        setEncryptInputText(text);
        triggerToast(`Loaded "${file.name}" into Encrypt Input (${text.length} chars)`);
      }
    };
    reader.onerror = () => {
      triggerToast('Failed to read the file stream');
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  // Upload handler to populate Decrypt Input
  const handleDecryptTextFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const text = event.target?.result;
      if (typeof text === 'string') {
        setDecryptInputText(text);
        triggerToast(`Loaded "${file.name}" into Decrypt Input (${text.length} chars)`);
      }
    };
    reader.onerror = () => {
      triggerToast('Failed to read the file stream');
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  if (loadingAuth) {
    return (
      <div className="min-h-screen bg-gradient-to-tr from-slate-50 via-zinc-100 to-indigo-50/50 text-slate-800 flex flex-col items-center justify-center p-6 font-sans select-none animate-fade-in" id="auth-loading-screen">
        <div className="space-y-4 text-center">
          <RefreshCw className="w-10 h-10 animate-spin text-fuchsia-500 mx-auto" />
          <p className="text-xs uppercase tracking-widest font-mono text-slate-500">
            Initializing Cryptographic Security Layers...
          </p>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-gradient-to-tr from-slate-50 via-zinc-100 to-indigo-50/50 text-slate-800 flex items-center justify-center p-6 font-sans relative overflow-hidden" id="auth-wrapper-screen">
        <div className="absolute top-[-10%] left-[-15%] w-[450px] h-[450px] bg-[#3b82f6]/10 rounded-full filter blur-[120px] pointer-events-none select-none"></div>
        <div className="absolute bottom-[-15%] right-[-10%] w-[500px] h-[500px] bg-[#ec4899]/15 rounded-full filter blur-[120px] pointer-events-none select-none"></div>
        <div className="absolute top-[40%] right-[15%] w-96 h-96 bg-[#8516aa]/10 rounded-full filter blur-[100px] pointer-events-none select-none"></div>
        <AuthScreen onSuccess={() => {}} />
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-tr from-slate-50 via-zinc-100 to-indigo-50/50 text-slate-800 flex flex-col font-sans selection:bg-pink-500/10 relative overflow-x-hidden" id="main-frame-root">
      
      {/* Decorative Spheres (Matching Image Aesthetics) */}
      <div className="absolute top-[-10%] left-[-15%] w-[450px] h-[450px] bg-[#3b82f6]/10 rounded-full filter blur-[120px] pointer-events-none select-none"></div>
      <div className="absolute bottom-[-15%] right-[-10%] w-[500px] h-[500px] bg-[#ec4899]/15 rounded-full filter blur-[120px] pointer-events-none select-none"></div>
      <div className="absolute top-[40%] right-[15%] w-96 h-96 bg-[#8516aa]/10 rounded-full filter blur-[100px] pointer-events-none select-none"></div>

      {/* Main Core Viewport */}
      <div className="max-w-7xl w-full mx-auto px-4 md:px-8 py-8 flex-1 flex flex-col gap-8 z-10 relative">
        
        {/* Elegant top branding header */}
        <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4 border-b border-slate-200 pb-6">
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <div className="w-12 h-12 rounded-2xl bg-gradient-to-tr from-[#3b82f6] via-[#8516aa] to-[#f43393] flex items-center justify-center text-white font-black shadow-lg shadow-fuchsia-500/20" id="app-launcher-logo">
              <Lock className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="text-2xl font-black text-slate-800 tracking-tight flex items-center gap-2">
                SAFEBYTE
                <span className="text-[10px] uppercase font-mono tracking-widest bg-pink-500/10 border border-pink-400/20 text-pink-600 font-extrabold px-2 py-0.5 rounded shadow-sm">
                  Secure Local v2.0
                </span>
              </h1>
              <p className="text-xs text-slate-500 font-semibold uppercase tracking-wider">
                Offline Symmetric Cipher Suite & Secure Lockers with Hardware Layer Isolation.
              </p>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 w-full lg:w-auto">
            {/* Navigation layout tabs */}
            <div className="flex bg-slate-200/50 backdrop-blur-md p-1.5 rounded-2xl border border-slate-300/40 w-full sm:w-auto overflow-x-auto gap-1 scrollbar-none" id="nav-tabs-container">
              {[
                { id: ActiveTab.TEXT, label: 'Text Ciphers', icon: TextCursorInput },
                { id: ActiveTab.FILE, label: 'File Locker', icon: FileLock2 }
              ].map(tab => {
                const Icon = tab.icon;
                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`px-3.5 py-2 rounded-xl font-bold text-xs flex items-center justify-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
                      activeTab === tab.id
                        ? 'bg-gradient-to-r from-[#d946ef] to-[#8b5cf6] text-white shadow-md'
                        : 'text-slate-600 hover:text-slate-900 hover:bg-slate-200/40 border border-transparent'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    {tab.label}
                  </button>
                );
              })}
            </div>

            {/* Logout Option and Display Name */}
            {user && (
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 bg-white/70 backdrop-blur-md p-2 rounded-2xl border border-slate-200 shadow-sm" id="user-logout-strip">
                
                {/* Elegant Profile Operator Card */}
                <div className="flex items-center gap-2.5 bg-slate-50 border border-slate-200 rounded-xl p-1 pr-3" id="profile-operator-badge">
                  {/* Animated rotating gradient avatar ring */}
                  <motion.div 
                    whileHover={{ rotate: 180, scale: 1.05 }}
                    transition={{ duration: 0.6, ease: 'easeOut' }}
                    className="w-8 h-8 rounded-lg bg-gradient-to-tr from-[#ec4899] via-[#8516aa] to-[#3b82f6] p-[2px] flex items-center justify-center shadow-md cursor-pointer"
                  >
                    <div className="w-full h-full rounded-md bg-white flex items-center justify-center text-slate-800 font-extrabold text-[11px]">
                      {(user.displayName || user.email || 'O')[0].toUpperCase()}
                    </div>
                  </motion.div>
                  
                  <div className="flex flex-col text-left select-none">
                    <div className="flex items-center gap-1.5">
                      <span className="font-bold text-xs text-slate-700 leading-tight truncate max-w-[110px]" title={user.displayName || user.email || 'Operator'}>
                        {user.displayName || user.email?.split('@')[0] || 'Operator'}
                      </span>
                      {/* Live heartbeat connection pulse */}
                      <span className="relative flex h-1.5 w-1.5">
                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-500 opacity-75"></span>
                        <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-emerald-500"></span>
                      </span>
                    </div>
                    <span className="text-[8px] font-black text-slate-500 uppercase tracking-widest font-mono leading-none mt-0.5">
                      SECURE OPERATOR
                    </span>
                  </div>
                </div>

                {/* Gesture Slider: Swipe right to lock session */}
                <div className="relative w-40 h-10 bg-slate-200/60 rounded-xl border border-slate-300/50 p-1 flex items-center overflow-hidden group select-none shadow-inner" id="slide-logout-track">
                  <div className="absolute inset-0 flex items-center justify-center pointer-events-none pr-3">
                    <span className="text-[8px] font-black tracking-wider uppercase text-fuchsia-600 group-hover:text-fuchsia-700 transition-colors animate-pulse select-none pl-6 font-mono">
                      Drag To Lock
                    </span>
                  </div>

                  <motion.div 
                    drag="x"
                    dragConstraints={{ left: 0, right: 94 }}
                    dragElastic={0.03}
                    dragMomentum={false}
                    onDragEnd={(event, info) => {
                      if (info.offset.x >= 80) {
                        signOut(auth);
                      }
                    }}
                    whileHover={{ scale: 1.04 }}
                    whileTap={{ cursor: 'grabbing' }}
                    className="w-8 h-8 rounded-lg bg-gradient-to-tr from-[#ec4899] via-[#8516aa] to-[#3b82f6] flex items-center justify-center text-white cursor-grab shadow-md hover:shadow-fuchsia-500/20 transition-shadow touch-none z-10 border border-white/10"
                    id="slide-logout-handle"
                  >
                    <Lock className="w-3.5 h-3.5" />
                  </motion.div>
                  
                  {/* Shortcut rapid logout trigger */}
                  <button 
                    onClick={() => signOut(auth)}
                    className="absolute right-2 text-slate-400 hover:text-red-500 p-1 rounded-md transition-all hover:bg-slate-200 cursor-pointer ml-auto"
                    title="Lock terminal instantly"
                    type="button"
                  >
                    <LogOut className="w-3 h-3" />
                  </button>
                </div>

              </div>
            )}
          </div>
        </div>

        {/* Modular Tabs content layout wrapper */}
        <div className="flex-1 flex flex-col justify-start">
          <AnimatePresence mode="wait">
            
            {/* TEXT CIPHERS TAB */}
            {activeTab === ActiveTab.TEXT && (
              <motion.div
                key="text-tab"
                initial={{ opacity: 0, y: 15 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -15 }}
                transition={{ duration: 0.25 }}
                className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start"
                id="text-cipher-pane"
              >
                {/* CONFIGURATION SIDEBAR (4 columns) */}
                <div className="lg:col-span-4 bg-white border border-slate-200 rounded-3xl p-5 space-y-5 shadow-sm text-slate-800 animate-fade-in">
                  <span className="text-[10px] font-bold tracking-widest text-fuchsia-600 uppercase block">
                    Cipher Controls
                  </span>

                  {/* ENCRYPT vs DECRYPT TOGGLE */}
                  <div className="grid grid-cols-2 bg-slate-100 rounded-xl p-1 border border-slate-200">
                    <button
                      onClick={() => setIsEncryptMode(true)}
                      className={`py-2 text-xs font-bold rounded-lg transition-all flex items-center justify-center gap-1.5 cursor-pointer select-none ${
                        isEncryptMode
                          ? 'bg-gradient-to-r from-fuchsia-500 to-purple-600 text-white font-extrabold shadow-md shadow-fuchsia-500/20'
                          : 'text-slate-500 hover:text-slate-800 font-semibold'
                      }`}
                    >
                      <Lock className="w-3.5 h-3.5" /> Encrypt
                    </button>
                    <button
                      onClick={() => setIsEncryptMode(false)}
                      className={`py-2 text-xs font-bold rounded-lg transition-all flex items-center justify-center gap-1.5 cursor-pointer select-none ${
                        !isEncryptMode
                          ? 'bg-gradient-to-r from-purple-600 to-blue-500 text-white font-extrabold shadow-md shadow-blue-500/20'
                          : 'text-slate-500 hover:text-slate-800 font-semibold'
                      }`}
                    >
                      <Unlock className="w-3.5 h-3.5" /> Decrypt
                    </button>
                  </div>

                  {/* ALGORITHM METHOD CHOOSER (COMPACTED TO DROPDOWN) */}
                  <div className="space-y-1.5">
                    <div className="flex justify-between items-center">
                      <label className="text-xs text-slate-600 font-bold">Cryptographic Algorithm:</label>
                      <span className="text-[9px] font-mono font-bold bg-pink-500/10 text-pink-700 border border-pink-400/20 px-1.5 py-0.5 rounded-full select-none uppercase">
                        Active
                      </span>
                    </div>
                    <div className="relative">
                      <select
                        value={selectedMethod}
                        onChange={e => setSelectedMethod(e.target.value as CipherMethod)}
                        className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-3.5 pr-8 py-2.5 text-xs font-bold text-slate-800 cursor-pointer focus:outline-none focus:ring-1 focus:ring-fuchsia-500 focus:border-transparent transition-all outline-none appearance-none shadow-sm"
                        id="algorithm-select-dropdown"
                      >
                        {Object.values(CipherMethod).map(method => (
                          <option key={method} value={method}>
                            {method}
                          </option>
                        ))}
                      </select>
                      <div className="absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none text-[8px] text-slate-500">
                        ▼
                      </div>
                    </div>
                  </div>

                  {/* CONDITIONAL DEPENDENT FIELDS (Passphrase / Shifts / Keys) */}
                  {selectedMethod === CipherMethod.AES_GCM && (
                    <motion.div
                      initial={{ scaleY: 0.9, opacity: 0 }}
                      animate={{ scaleY: 1, opacity: 1 }}
                      className="space-y-2 border-t border-slate-200 pt-4"
                    >
                      <div className="flex justify-between items-center text-xs text-slate-600">
                        <span>AES 256 Secret Key:</span>
                        <div className="flex items-center gap-2">
                          <button
                            onClick={generateStrongKey}
                            className="text-[10px] text-amber-600 hover:underline flex items-center gap-0.5 font-bold cursor-pointer"
                            title="Generate high entropy secure key"
                          >
                            <Sparkles className="w-3 h-3 text-amber-500 animate-pulse" /> Randomize Key
                          </button>
                          <button
                            onClick={handleDownloadKey}
                            disabled={!passphrase.trim()}
                            className="text-[10px] text-fuchsia-600 hover:underline flex items-center gap-0.5 font-bold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            title="Download AES passphrase as text file"
                          >
                            <Download className="w-3 h-3 text-fuchsia-500" /> Save Key
                          </button>
                        </div>
                      </div>
                      <div className="relative">
                        <input
                          type={showPassphrase ? 'text' : 'password'}
                          value={passphrase}
                          onChange={e => setPassphrase(e.target.value)}
                          className="w-full bg-slate-50 border border-slate-200 rounded-lg pl-3 pr-10 py-2.5 text-xs font-mono text-slate-800 focus:outline-none focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 placeholder-slate-400"
                          placeholder="Provide private locker secret..."
                          id="text-passphrase-field"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassphrase(!showPassphrase)}
                          className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 focus:outline-none cursor-pointer"
                          title={showPassphrase ? 'Hide key' : 'Show key'}
                        >
                          {showPassphrase ? (
                            <EyeOff className="w-4 h-4" />
                          ) : (
                            <Eye className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                      {/* Strength indicator visual */}
                      {passphrase && (
                        <div className="space-y-1 pt-1">
                          <div className="flex justify-between text-[10px] font-mono">
                            <span className="text-slate-500 text-[9px] uppercase">Passphrase Quality:</span>
                            <span className="text-slate-800 font-extrabold">{pwdStrength.label}</span>
                          </div>
                          <div className="h-1 bg-slate-100 rounded-full overflow-hidden flex gap-0.5">
                            {[1, 2, 3, 4, 5, 6].map(cell => (
                              <div
                                key={cell}
                                className={`h-full flex-1 ${
                                  cell <= pwdStrength.score ? 'bg-amber-500' : 'bg-slate-100'
                                }`}
                              ></div>
                            ))}
                          </div>
                        </div>
                      )}
                    </motion.div>
                  )}

                  {selectedMethod === CipherMethod.CAESAR && (
                    <motion.div
                      initial={{ scaleY: 0.9, opacity: 0 }}
                      animate={{ scaleY: 1, opacity: 1 }}
                      className="space-y-2 border-t border-slate-200 pt-4"
                    >
                      <div className="flex justify-between items-center text-xs text-slate-600">
                        <span>Caesar Shift rotation offset:</span>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-amber-600 font-bold">+{caesarShift} positions</span>
                          <button
                            onClick={handleDownloadKey}
                            className="text-[10px] text-fuchsia-600 hover:underline flex items-center gap-0.5 font-bold cursor-pointer"
                            title="Download Caesar shift value as text file"
                          >
                            <Download className="w-3 h-3 text-fuchsia-500" /> Save Key
                          </button>
                        </div>
                      </div>
                      <input
                        type="range"
                        min="0"
                        max="25"
                        value={caesarShift}
                        onChange={e => setCaesarShift(parseInt(e.target.value))}
                        className="w-full h-1 bg-slate-200 accent-fuchsia-500 rounded-lg appearance-none cursor-pointer"
                      />
                    </motion.div>
                  )}

                  {selectedMethod === CipherMethod.VIGENERE && (
                    <motion.div
                      initial={{ scaleY: 0.9, opacity: 0 }}
                      animate={{ scaleY: 1, opacity: 1 }}
                      className="space-y-2 border-t border-slate-200 pt-4"
                    >
                      <div className="flex justify-between items-center text-xs text-slate-600">
                        <span>Vigenère Shift Word Key:</span>
                        <button
                          onClick={handleDownloadKey}
                          disabled={!vigenereKey.trim()}
                          className="text-[10px] text-fuchsia-600 hover:underline flex items-center gap-0.5 font-bold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                          title="Download Vigenere word key as text file"
                        >
                          <Download className="w-3 h-3 text-fuchsia-500" /> Save Key
                        </button>
                      </div>
                      <input
                        type="text"
                        value={vigenereKey}
                        onChange={e => setVigenereKey(e.target.value.toUpperCase().replace(/[^A-Z]/g, ''))}
                        className="w-full bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-xs font-mono text-fuchsia-600 uppercase tracking-widest focus:outline-none focus:border-fuchsia-500 placeholder-slate-400"
                        placeholder="ALPHABETICAL KEY ONLY..."
                        id="vigenere-text-key"
                      />
                    </motion.div>
                  )}

                  {/* Informational description text layout */}
                  <div className="bg-slate-50 p-3.5 rounded-xl border border-slate-200 flex items-start gap-2">
                    <HelpCircle className="w-4 h-4 text-fuchsia-500/60 shrink-0 mt-0.5" />
                    <p className="text-[10px] text-slate-600 leading-normal font-sans">
                      {isEncryptMode 
                        ? 'Encrypt processes your plaintext input into secure cryptographic blocks locally. Use the buttons to save, copy, or download the ciphertext.'
                        : 'Decrypt restores standard text from ciphertext blocks. Provide the correct passcode/settings to instantly read plaintext nodes.'}
                    </p>
                  </div>
                </div>

                {/* TEXT INPUT / OUTPUT INTERACTIVE GRID PANEL (8 columns) */}
                <div className="lg:col-span-8 space-y-6">
                  
                  {isEncryptMode ? (
                    /* ENCRYPTION WORKSPACE */
                  <div className="bg-white border border-slate-200 rounded-3xl p-5 space-y-4 shadow-sm text-slate-800 animate-fade-in">
                    <div className="flex items-center justify-between border-b border-slate-200 pb-3">
                      <div className="flex items-center gap-2">
                        <Lock className="w-4 h-4 text-fuchsia-600" />
                        <h3 className="text-xs font-black text-slate-800 tracking-wider uppercase">
                          Encryption Suite
                        </h3>
                      </div>
                      <span className="text-[9px] font-bold text-pink-700 bg-pink-500/10 px-2.5 py-0.5 rounded-full uppercase border border-pink-400/20">
                        Plaintext ➔ Ciphertext
                      </span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                      {/* INPUT CARD */}
                      <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 flex flex-col h-[240px]">
                        <div className="flex justify-between items-center mb-2">
                          <span className="text-[9px] font-black tracking-wider text-slate-500 uppercase">
                            Source Plaintext
                          </span>
                          <div className="flex items-center gap-2">
                            <label 
                              htmlFor="encrypt-text-file-uploader" 
                              className="text-[9px] font-bold text-pink-700 hover:text-white hover:bg-pink-600 bg-pink-500/10 px-2 border border-pink-400/20 flex items-center gap-1 cursor-pointer select-none transition-all py-1.5 rounded-lg shadow-sm"
                              title="Import or upload a local word/text file to encrypt"
                            >
                              <Upload className="w-3 h-3 text-pink-600" />
                              <span>Upload Text File</span>
                            </label>
                            <input
                              type="file"
                              accept=".txt,.json,.xml,.csv,.enc,.log,.md,text/plain"
                              onChange={handleEncryptTextFileUpload}
                              className="hidden"
                              id="encrypt-text-file-uploader"
                            />
                            <span className="text-[9px] font-bold text-slate-400 font-mono">
                              {encryptInputText.length} chars
                            </span>
                          </div>
                        </div>
                        <textarea
                          value={encryptInputText}
                          onChange={e => setEncryptInputText(e.target.value)}
                          placeholder="Provide plaintext string here that you want to obscure..."
                          className="flex-1 bg-white border border-slate-200 rounded-xl p-3 text-xs font-mono text-slate-800 placeholder-slate-400 resize-none focus:outline-none focus:border-fuchsia-500 leading-relaxed shadow-sm"
                        />
                      </div>

                      {/* OUTPUT CARD */}
                      <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 flex flex-col h-[240px] relative overflow-hidden">
                        <div className="flex justify-between items-center mb-2">
                          <span className="text-[9px] font-black tracking-wider text-fuchsia-600 uppercase">
                            Generated Ciphertext Output
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              onClick={handleTransmitToDecrypt}
                              disabled={!encryptOutputText}
                              className="text-[9px] font-bold text-pink-700 hover:text-white hover:bg-pink-600 bg-pink-500/10 border border-pink-400/20 px-2 py-1.5 rounded-lg flex items-center gap-1 transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed shadow-sm"
                              title="Push this ciphertext immediately into the Decrypt workspace below"
                            >
                              <span>Push to Decrypt ➔</span>
                            </button>
                          </div>
                        </div>
                        
                        <div className="flex-1 bg-white border border-slate-200 rounded-xl p-3 text-xs font-mono text-pink-700 overflow-y-auto break-all font-bold leading-relaxed shadow-sm relative select-all scrollbar-none">
                          {encryptOutputText ? (
                            encryptOutputText
                          ) : (
                            <span className="text-slate-400 italic font-mono text-[10px] font-normal">
                              Scrambled ciphertext will be outputted automatically here...
                            </span>
                          )}
                        </div>

                        {encryptErrorMessage && (
                          <div className="absolute inset-x-4 bottom-14 p-2 bg-amber-50 border border-amber-200 text-amber-800 text-[10px] rounded-lg flex items-center gap-1.5 font-semibold animate-pulse shadow-sm z-10">
                            <AlertCircle className="w-3.5 h-3.5 shrink-0 text-amber-600" />
                            <span>{encryptErrorMessage}</span>
                          </div>
                        )}

                        <div className="flex gap-1.5 mt-2.5 justify-end items-center">
                          <button
                            onClick={() => copyToClipboard(encryptOutputText, 'Ciphertext')}
                            disabled={!encryptOutputText}
                            className="px-2.5 py-1.5 bg-slate-100 hover:bg-slate-200 border border-slate-250 font-bold text-[10px] text-slate-700 rounded-lg flex items-center gap-1 disabled:opacity-50 disabled:cursor-not-allowed transition cursor-pointer shadow-sm"
                            type="button"
                          >
                            <Copy className="w-3 h-3" />
                            Copy Output
                          </button>
                          <button
                            onClick={handleDownloadEncryptOutput}
                            disabled={!encryptOutputText}
                            className="px-2.5 py-1.5 bg-gradient-to-r from-fuchsia-500 to-purple-600 hover:opacity-90 font-bold text-[10px] text-white rounded-lg flex items-center gap-1 disabled:opacity-50 disabled:cursor-not-allowed transition cursor-pointer shadow-sm shadow-fuchsia-500/10"
                            type="button"
                            title="Download ciphertext block as text file"
                          >
                            <Download className="w-3 h-3" />
                            File Out
                          </button>
                          <button
                            onClick={handleDownloadKey}
                            disabled={
                              (selectedMethod === CipherMethod.AES_GCM && !passphrase.trim()) ||
                              (selectedMethod === CipherMethod.VIGENERE && !vigenereKey.trim())
                            }
                            className="px-2.5 py-1.5 bg-gradient-to-r from-purple-600 to-blue-500 hover:opacity-90 font-bold text-[10px] text-white rounded-lg flex items-center gap-1 disabled:opacity-50 disabled:cursor-not-allowed transition cursor-pointer shadow-sm shadow-blue-500/10"
                            type="button"
                            title="Download cryptographic key/passphrase"
                          >
                            <Key className="w-3 h-3" />
                            Download Key
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  /* DECRYPTION WORKSPACE */
                  <div className="bg-white border border-slate-200 rounded-3xl p-5 space-y-4 shadow-sm text-slate-800 animate-fade-in">
                    <div className="flex items-center justify-between border-b border-slate-200 pb-3">
                      <div className="flex items-center gap-2">
                        <Unlock className="w-4 h-4 text-purple-600" />
                        <h3 className="text-xs font-black text-slate-800 tracking-wider uppercase">
                          Decryption Suite
                        </h3>
                      </div>
                      <span className="text-[9px] font-bold text-purple-700 bg-purple-500/10 px-2.5 py-0.5 rounded-full uppercase border border-purple-400/20">
                        Ciphertext ➔ Plaintext
                      </span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                      {/* INPUT CARD */}
                      <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 flex flex-col h-[240px]">
                        <div className="flex justify-between items-center mb-2">
                          <span className="text-[9px] font-black tracking-wider text-slate-500 uppercase">
                            Ciphertext to Decrypt
                          </span>
                          <div className="flex items-center gap-2">
                            <label 
                              htmlFor="decrypt-text-file-uploader" 
                              className="text-[9px] font-bold text-purple-700 hover:text-white hover:bg-purple-600 bg-purple-500/10 px-2 border border-purple-400/20 flex items-center gap-1 cursor-pointer select-none transition-all py-1.5 rounded-lg shadow-sm"
                              title="Import or upload an encrypted file to decrypt"
                            >
                              <Upload className="w-3 h-3 text-purple-600" />
                              <span>Upload Cipher Text</span>
                            </label>
                            <input
                              type="file"
                              accept=".txt,.json,.xml,.csv,.enc,.log,.md,text/plain"
                              onChange={handleDecryptTextFileUpload}
                              className="hidden"
                              id="decrypt-text-file-uploader"
                            />
                            <span className="text-[9px] font-bold text-slate-400 font-mono">
                              {decryptInputText.length} chars
                            </span>
                          </div>
                        </div>
                        <textarea
                          value={decryptInputText}
                          onChange={e => setDecryptInputText(e.target.value)}
                          placeholder="Provide ciphertext block here to decrypt and decode instantly..."
                          className="flex-1 bg-white border border-slate-200 rounded-xl p-3 text-xs font-mono text-slate-800 placeholder-slate-400 resize-none focus:outline-none focus:border-purple-500 leading-relaxed shadow-sm"
                        />
                      </div>

                      {/* OUTPUT CARD */}
                      <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 flex flex-col h-[240px] relative overflow-hidden">
                        <div className="flex justify-between items-center mb-2">
                          <span className="text-[9px] font-black tracking-wider text-emerald-600 uppercase">
                            Decrypted Plaintext Output
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              onClick={handleTransmitToEncrypt}
                              disabled={!decryptOutputText}
                              className="text-[9px] font-bold text-purple-700 hover:text-white hover:bg-purple-600 bg-purple-500/10 border border-purple-400/20 px-2 py-1.5 rounded-lg flex items-center gap-1 transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed shadow-sm"
                              title="Push this decrypted plaintext back up into the Encrypt workspace"
                            >
                              <span>Push to Encrypt ➔</span>
                            </button>
                          </div>
                        </div>
                        
                        <div className="flex-1 bg-white border border-slate-200 rounded-xl p-3 text-xs font-mono text-emerald-700 overflow-y-auto break-all font-bold leading-relaxed shadow-sm relative select-all scrollbar-none">
                          {decryptOutputText ? (
                            decryptOutputText
                          ) : (
                            <span className="text-slate-400 italic font-mono text-[10px] font-normal">
                              Plaintext words will be restored dynamically...
                            </span>
                          )}
                        </div>

                        {decryptErrorMessage && (
                          <div className="absolute inset-x-4 bottom-14 p-2 bg-amber-50 border border-amber-200 text-amber-800 text-[10px] rounded-lg flex items-center gap-1.5 font-semibold animate-pulse shadow-sm z-10">
                            <AlertCircle className="w-3.5 h-3.5 shrink-0 text-amber-600" />
                            <span>{decryptErrorMessage}</span>
                          </div>
                        )}

                        <div className="flex gap-1.5 mt-2.5 justify-end items-center">
                          <button
                            onClick={() => copyToClipboard(decryptOutputText, 'Plaintext')}
                            disabled={!decryptOutputText}
                            className="px-2.5 py-1.5 bg-slate-100 hover:bg-slate-200 border border-slate-250 font-bold text-[10px] text-slate-700 rounded-lg flex items-center gap-1 disabled:opacity-50 disabled:cursor-not-allowed transition cursor-pointer shadow-sm"
                            type="button"
                          >
                            <Copy className="w-3 h-3" />
                            Copy Output
                          </button>
                          <button
                            onClick={handleDownloadDecryptOutput}
                            disabled={!decryptOutputText}
                            className="px-2.5 py-1.5 bg-gradient-to-r from-purple-600 to-pink-600 hover:opacity-90 font-bold text-[10px] text-white rounded-lg flex items-center gap-1 disabled:opacity-50 disabled:cursor-not-allowed transition cursor-pointer shadow-sm shadow-purple-500/10"
                            type="button"
                            title="Download decrypted text as standard text file"
                          >
                            <Download className="w-3 h-3" />
                            File Out
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                </div>
              </motion.div>
            )}

            {/* FILE LOCKER TAB */}
            {activeTab === ActiveTab.FILE && (
              <motion.div
                key="file-tab"
                initial={{ opacity: 0, y: 15 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -15 }}
                transition={{ duration: 0.25 }}
                className="max-w-4xl mx-auto w-full"
              >
                <FileDecryptor 
                  autoDecryptFile={pendingAutoDecryptFile}
                  autoDecryptKey={pendingAutoDecryptKey}
                  onAutoDecryptHandled={() => {
                    setPendingAutoDecryptFile(null);
                    setPendingAutoDecryptKey(null);
                  }}
                />
              </motion.div>
            )}

          </AnimatePresence>
        </div>

      </div>

      {/* Global alert Toast feed */}
      <AnimatePresence>
        {toastMessage && (
          <motion.div
            initial={{ opacity: 0, y: 40, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 20, scale: 0.95 }}
            className="fixed bottom-6 right-6 px-4 py-3 bg-white text-slate-800 font-bold rounded-xl text-xs flex items-center gap-2 shadow-2xl z-50 border border-slate-200"
            id="toast-notifications-banner"
          >
            <CheckCircle className="w-4 h-4 text-emerald-500 animate-pulse" />
            <span>{toastMessage}</span>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Humble Footer footer elements */}
      <footer className="border-t border-stone-200 py-6 text-center text-[10px] font-mono text-stone-400 mt-auto bg-stone-100/50">
        <p>
          &copy; {new Date().getFullYear()} SafeByte &bull; 256-Bit Local Layer Isolation &bull; Secured client-side cryptographic modules.
        </p>
      </footer>

    </div>
  );
}
