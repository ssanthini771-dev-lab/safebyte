import React, { useState } from 'react';
import { auth, db } from '../lib/firebase';
import { 
  signInWithPopup, 
  GoogleAuthProvider, 
  signInWithEmailAndPassword, 
  createUserWithEmailAndPassword,
  updateProfile
} from 'firebase/auth';
import { doc, getDoc, setDoc } from 'firebase/firestore';
import { 
  Lock, 
  AlertCircle, 
  Loader2, 
  User, 
  Mail, 
  Eye, 
  EyeOff,
  Shield,
  Zap,
  UserCheck,
  Triangle
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';

interface AuthScreenProps {
  onSuccess: () => void;
}

export default function AuthScreen({ onSuccess }: AuthScreenProps) {
  const [loginIdentifier, setLoginIdentifier] = useState(''); // Can be username or email
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [username, setUsername] = useState('');
  const [isRegister, setIsRegister] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [showTroubleshooter, setShowTroubleshooter] = useState(false);

  const triggerError = (msg: string, code: string | null = null) => {
    setError(msg);
    setErrorCode(code);
    setShowTroubleshooter(true);
  };

  const handleUsernameChange = (val: string) => {
    // Only allow lowercase alphanumeric and underscores
    const sanitized = val.toLowerCase().replace(/[^a-z0-9_]/g, '');
    setUsername(sanitized);
  };

  const handleGoogleLogin = async () => {
    setLoading(true);
    setError(null);
    setErrorCode(null);
    try {
      const provider = new GoogleAuthProvider();
      provider.setCustomParameters({
        prompt: 'select_account'
      });
      await signInWithPopup(auth, provider);
      onSuccess();
    } catch (err: any) {
      console.error(err);
      if (err.code === 'auth/popup-blocked') {
        triggerError('Popup was blocked by your browser. Please allow popups to select your Google Account.', err.code);
      } else {
        triggerError(err.message || 'Failed to authenticate via Google.', err.code);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleEmailAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setErrorCode(null);
    
    if (isRegister) {
      if (!email || !password || !displayName || !username) {
        return triggerError('Please fill in all core fields.');
      }
      if (username.length < 3) {
        return triggerError('Username must be at least 3 characters.');
      }
      if (!email.includes('@')) {
        return triggerError('Please enter a valid email address.');
      }

      setLoading(true);
      try {
        // Check if username is already taken in Firestore
        const usernameRef = doc(db, 'usernames', username);
        const usernameSnap = await getDoc(usernameRef);
        if (usernameSnap.exists()) {
          setLoading(false);
          return triggerError('This username is already taken. Please choose another.');
        }

        // Register user via Firebase Auth
        const userCred = await createUserWithEmailAndPassword(auth, email, password);
        await updateProfile(userCred.user, { displayName });

        // Save username map
        await setDoc(usernameRef, {
          email: email,
          uid: userCred.user.uid,
          createdAt: new Date().toISOString()
        });

        // Save user profile
        await setDoc(doc(db, 'users', userCred.user.uid), {
          username: username,
          displayName: displayName,
          email: email,
          createdAt: new Date().toISOString()
        });

        onSuccess();
      } catch (err: any) {
        console.error(err);
        let cleanMsg = err.message || 'Registration failed.';
        if (err.code === 'auth/email-already-in-use') {
          cleanMsg = 'This email is already registered.';
        } else if (err.code === 'auth/weak-password') {
          cleanMsg = 'Password is too weak. Must be at least 6 characters.';
        } else if (err.code === 'auth/operation-not-allowed') {
          cleanMsg = 'Email/Password authentication is disabled in your Firebase Console. Please enable it under Authentication > Sign-in method.';
        } else if (err.code === 'auth/invalid-email') {
          cleanMsg = 'Please provide a valid email address.';
        }
        triggerError(cleanMsg, err.code);
      } finally {
        setLoading(false);
      }
    } else {
      // Sign-in mode
      if (!loginIdentifier || !password) {
        return triggerError('Please fill in all credentials.');
      }

      setLoading(true);
      try {
        let targetEmail = loginIdentifier.trim();

        // Check if username is used (does not contain '@')
        if (!targetEmail.includes('@')) {
          const usernameRef = doc(db, 'usernames', targetEmail.toLowerCase());
          const usernameSnap = await getDoc(usernameRef);
          if (!usernameSnap.exists()) {
            setLoading(false);
            return triggerError('Username not found. Please register first or verify your username.', 'username-not-found');
          }
          targetEmail = usernameSnap.data().email;
        }

        // Sign in
        await signInWithEmailAndPassword(auth, targetEmail, password);
        onSuccess();
      } catch (err: any) {
        console.error(err);
        let cleanMsg = err.message || 'Authentication failed.';
        if (err.code === 'auth/invalid-credential' || err.code === 'auth/wrong-password') {
          cleanMsg = 'Incorrect username/email or password. Please verify your password.';
        } else if (err.code === 'auth/user-not-found') {
          cleanMsg = 'No account associated with this email or username.';
        } else if (err.code === 'auth/too-many-requests') {
          cleanMsg = 'Too many failed login attempts. Access is temporarily blocked. Try again later or reset password.';
        } else if (err.code === 'auth/operation-not-allowed') {
          cleanMsg = 'Email/Password authentication is disabled in your Firebase Console. Please enable it under Authentication > Sign-in method.';
        } else if (err.code === 'auth/invalid-email') {
          cleanMsg = 'Please enter a valid email format.';
        }
        triggerError(cleanMsg, err.code);
      } finally {
        setLoading(false);
      }
    }
  };

  const renderTroubleshooter = () => {
    if (!error) return null;

    // Detect common Firebase setup issues
    let title = "Step-by-Step Resolution Assistant";
    let steps: string[] = [];
    
    if (errorCode === 'auth/operation-not-allowed') {
      title = "Step-by-Step: Enabling Auth Providers in Firebase";
      steps = [
        "Open your Firebase Console: https://console.firebase.google.com",
        "Select your project named 'safebyte-4b529' (or the active project).",
        "On the left sidebar, click 'Authentication', then select the 'Sign-in method' tab.",
        "Under 'Native providers', find 'Email/Password' and click edit (pencil icon). Toggle 'Enable' and save.",
        "Under 'Additional providers', click 'Add new provider', choose 'Google', fill in project support email, toggle 'Enable' and save.",
        "Refresh this SafeByte page and try signing in or signing up again!"
      ];
    } else if (errorCode === 'auth/popup-blocked') {
      title = "Step-by-Step: Resolving Blocked Google Popup";
      steps = [
        "Look at your browser's address bar (on the right-hand side or left-hand side) for a 'Blocked Pop-up' icon or message.",
        "Click the pop-up blocked icon and choose 'Always allow pop-ups and redirects from this site'.",
        "Alternatively, go to browser settings > Privacy & Security > Site Settings > Pop-ups and redirects, and add this site to the Allow list.",
        "Click the Google login button again. It will now securely prompt you to select your Google account!"
      ];
    } else if (errorCode === 'auth/unauthorized-domain' || (error && error.includes('unauthorized domain'))) {
      title = "Step-by-Step: Authorizing App Domain in Firebase";
      steps = [
        "Go to your Firebase Console: https://console.firebase.google.com",
        "Select your project, click on 'Authentication' in the left menu.",
        "Go to the 'Settings' tab (next to 'Sign-in method' / 'Users').",
        "Scroll down to the 'Authorized domains' list and click 'Add domain'.",
        "Add 'ais-dev-zjd7zi3zer36hxppcklbf2-957587635979.asia-east1.run.app' and 'ais-pre-zjd7zi3zer36hxppcklbf2-957587635979.asia-east1.run.app' to the authorized list.",
        "Wait 10-20 seconds, reload this page and click login. The authorization will succeed perfectly!"
      ];
    } else if (errorCode === 'permission-denied' || (error && error.toLowerCase().includes('permission'))) {
      title = "Step-by-Step: Fixing Firestore Rules / Database Permissions";
      steps = [
        "Go to your Firebase Console > Firestore Database.",
        "Make sure you have clicked 'Create database' so a database actually exists for your project.",
        "Click the 'Rules' tab at the top.",
        "Ensure your security rules allow authenticated users to read/write under the 'vault', 'usernames', and 'users' collections (or use relaxed rules during testing). Example rules are deployed in the project.",
        "Reload the app and try saving/reading again!"
      ];
    } else if (errorCode === 'username-not-found') {
      title = "Step-by-Step: Login with Username/Email Resolution";
      steps = [
        "If you are logging in for the first time, you must create an account first. Click the 'Sign Up' link below.",
        "If you already signed up, verify you spelled the username correctly. It should match the username you selected.",
        "Alternatively, try logging in using the exact Email address you registered with (e.g., ssanthini771@gmail.com). Email login bypasses username lookups directly!"
      ];
    } else {
      // General troubleshooter
      title = "Troubleshooting Checklist for Project Firebase Connection";
      steps = [
        "Ensure the Firebase web app credentials (apiKey, authDomain, projectId, appId) match your Firebase project settings exactly.",
        "Verify your device is connected to the internet and Firebase servers are accessible.",
        "Check that you have created the Firestore Database (in default/production mode) in the Firebase console.",
        "Check browser developer console (F12) for detailed Network or CORS error details.",
        "If using Google Account login, verify that Google provider is fully enabled with correct support email in your Firebase dashboard."
      ];
    }

    return (
      <div className="mt-2 mb-4 bg-slate-50 border border-slate-200 rounded-xl overflow-hidden shadow-sm transition-all text-xs text-left" id="custom-auth-troubleshooter">
        <button
          type="button"
          onClick={() => setShowTroubleshooter(!showTroubleshooter)}
          className="w-full flex items-center justify-between px-3 py-2.5 bg-slate-100 hover:bg-slate-200/80 font-bold text-slate-700 transition-colors border-b border-slate-200 cursor-pointer text-[11px]"
        >
          <span className="flex items-center gap-1.5 text-fuchsia-700">
            <span className="flex h-2 w-2 relative">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-fuchsia-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-fuchsia-600"></span>
            </span>
            {title}
          </span>
          <span className="text-slate-400 font-mono text-[10px] uppercase">
            {showTroubleshooter ? "[ Hide Steps ]" : "[ View Steps ]"}
          </span>
        </button>
        
        {showTroubleshooter && (
          <div className="p-3.5 space-y-2.5 text-slate-600 leading-relaxed bg-white max-h-[220px] overflow-y-auto">
            <p className="font-semibold text-slate-800 text-[11px]">Follow these steps to resolve this error:</p>
            <ol className="list-decimal pl-4.5 space-y-2 font-medium">
              {steps.map((step, idx) => (
                <li key={idx} className="pl-1 text-[11px]">
                  {step.includes('https://') ? (
                    <span>
                      {step.split('https://')[0]}
                      <a 
                        href={'https://' + step.split('https://')[1].split(' ')[0]} 
                        target="_blank" 
                        rel="noopener noreferrer"
                        className="text-fuchsia-600 hover:underline font-bold"
                      >
                        {'https://' + step.split('https://')[1].split(' ')[0]}
                      </a>
                      {' ' + step.split('https://')[1].split(' ').slice(1).join(' ')}
                    </span>
                  ) : (
                    step
                  )}
                </li>
              ))}
            </ol>
            <div className="text-[10px] text-slate-400 pt-1 flex items-center gap-1">
              <span>Diagnostic Key:</span>
              <span className="font-mono bg-slate-100 text-slate-600 px-1 py-0.5 rounded font-bold">
                {errorCode || 'general-auth-issue'}
              </span>
            </div>
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="w-full max-w-6xl mx-auto px-4 py-8 select-none flex flex-col items-center justify-center min-h-[85vh]" id="auth-experience-split">
      
      <div className="grid grid-cols-1 md:grid-cols-12 gap-8 md:gap-12 w-full items-center">
        
        {/* LEFT COLUMN: Visual Brand elements, Glowing Portal, Features (Visible on Medium and Large Screens) */}
        <div className="md:col-span-6 flex flex-col text-left space-y-8 md:pr-6 hidden md:flex" id="auth-brand-pane">
          
          {/* Logo Branding Header */}
          <div className="flex items-center gap-3" id="auth-logo-header">
            <div className="relative w-10 h-10 flex items-center justify-center">
              <div className="absolute inset-0 bg-gradient-to-tr from-fuchsia-500 to-blue-500 rounded-lg blur-sm opacity-60 animate-pulse"></div>
              <div className="relative w-8 h-8 rounded-lg bg-white border border-slate-200 flex items-center justify-center">
                <Triangle className="w-4 h-4 text-fuchsia-500 fill-fuchsia-500/10 transform rotate-180" />
              </div>
            </div>
            <span className="text-xl font-bold tracking-tight text-slate-800 font-sans">
              Safe<span className="text-fuchsia-600 font-extrabold">Byte</span>
            </span>
          </div>

          {/* Dynamic Welcome text */}
          <div className="space-y-3">
            <h1 className="text-5xl font-black tracking-tight leading-tight bg-clip-text text-transparent bg-gradient-to-r from-fuchsia-400 via-pink-400 to-blue-400">
              Welcome Back!
            </h1>
            <p className="text-sm text-slate-600 leading-relaxed max-w-md">
              Sign in to continue your journey with <span className="text-fuchsia-600 font-bold">SafeByte</span> – Where Innovation Meets Style.
            </p>
          </div>

          {/* Cyber Circular City Portal Graphics */}
          <div className="flex flex-col items-center justify-center py-6 relative" id="portal-visualizer">
            {/* Ambient Background Glow behind Portal */}
            <div className="absolute w-72 h-72 bg-fuchsia-600/15 rounded-full blur-3xl pointer-events-none"></div>
            
            {/* The Neon Portal Ring */}
            <div className="w-64 h-64 rounded-full bg-slate-50 border-2 border-fuchsia-400 shadow-[0_0_20px_rgba(217,70,239,0.1),_inset_0_0_20px_rgba(59,130,246,0.1)] flex items-end justify-center relative overflow-hidden">
              {/* Grid Background in Portal */}
              <div className="absolute inset-0 opacity-10 bg-[linear-gradient(rgba(0,0,0,0.05)_1px,transparent_1px),linear-gradient(90deg,rgba(0,0,0,0.05)_1px,transparent_1px)] bg-[size:16px_16px]"></div>
              
              {/* Glowing Circle Accent inside */}
              <div className="absolute w-52 h-52 rounded-full border border-blue-400/20 top-6"></div>
              
              {/* Skyline SVG drawing */}
              <svg className="w-full h-36 opacity-85 z-10" viewBox="0 0 200 100" fill="none" xmlns="http://www.w3.org/2000/svg">
                <defs>
                  <linearGradient id="cityGrad1" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.8" />
                    <stop offset="100%" stopColor="#d946ef" stopOpacity="0" />
                  </linearGradient>
                  <linearGradient id="cityGrad2" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#d946ef" stopOpacity="0.8" />
                    <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <path d="M5 100 V60 H15 V75 H25 V50 H40 V65 H50 V30 H65 V55 H80 V20 H100 V60 H115 V35 H130 V70 H140 V45 H155 V65 H170 V30 H185 V50 H195 V100 Z" fill="url(#cityGrad1)" />
                <path d="M15 100 V75 H30 V85 H45 V65 H60 V80 H75 V50 H90 V70 H105 V45 H120 V75 H135 V55 H150 V80 H165 V60 H175 V75 H185 V100 Z" fill="url(#cityGrad2)" opacity="0.6" />
              </svg>
            </div>

            {/* Glowing Wet Reflection lines */}
            <div className="w-72 h-1 bg-gradient-to-r from-transparent via-fuchsia-500/50 to-transparent blur-[1.5px] mt-4"></div>
            <div className="w-60 h-1 bg-gradient-to-r from-transparent via-blue-500/40 to-transparent blur-[3px] mt-1"></div>
          </div>

          {/* Feature Row Badges */}
          <div className="grid grid-cols-3 gap-4 pt-4 border-t border-slate-200" id="feature-icons-grid">
            <div className="flex flex-col items-center text-center space-y-1">
              <div className="w-8 h-8 rounded-lg bg-fuchsia-500/5 border border-fuchsia-500/10 flex items-center justify-center text-fuchsia-500">
                <Shield className="w-4 h-4" />
              </div>
              <span className="text-xs font-bold text-slate-800">Secure</span>
              <span className="text-[10px] text-slate-500">Your data is safe with us.</span>
            </div>

            <div className="flex flex-col items-center text-center space-y-1">
              <div className="w-8 h-8 rounded-lg bg-blue-500/5 border border-blue-500/10 flex items-center justify-center text-blue-500">
                <Zap className="w-4 h-4" />
              </div>
              <span className="text-xs font-bold text-slate-800">Fast</span>
              <span className="text-[10px] text-slate-500">Experience ultra-fast speed.</span>
            </div>

            <div className="flex flex-col items-center text-center space-y-1">
              <div className="w-8 h-8 rounded-lg bg-purple-500/5 border border-purple-500/10 flex items-center justify-center text-purple-500">
                <UserCheck className="w-4 h-4" />
              </div>
              <span className="text-xs font-bold text-slate-800">User Friendly</span>
              <span className="text-[10px] text-slate-500">A simple and clean layout.</span>
            </div>
          </div>

        </div>

        {/* RIGHT COLUMN: Interactive Login/SignUp Card with Gradient Borders */}
        <div className="md:col-span-6 w-full flex justify-center" id="auth-interactive-pane">
          
          <AnimatePresence mode="wait">
            {!isRegister ? (
              /* LOGIN CARD (Matching the image) */
              <motion.div
                key="login-card"
                initial={{ opacity: 0, y: 30 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -30 }}
                transition={{ duration: 0.35 }}
                className="w-full max-w-md neon-gradient-card p-8 flex flex-col relative"
                id="login-ui-card"
              >
                {/* Mobile-only logo display */}
                <div className="flex items-center gap-2 mb-6 md:hidden justify-center">
                  <Triangle className="w-5 h-5 text-fuchsia-500 fill-fuchsia-500/10 transform rotate-180" />
                  <span className="text-lg font-bold tracking-tight text-slate-800 font-sans">
                    Safe<span className="text-fuchsia-600 font-extrabold">Byte</span>
                  </span>
                </div>

                <div className="text-center mb-6">
                  <h2 className="text-3xl font-bold tracking-tight text-slate-800 mb-1" id="login-heading">Login</h2>
                  <p className="text-xs text-slate-500">Enter your credentials to access your account</p>
                </div>

                {error && (
                  <div className="bg-amber-50 border border-amber-300 rounded-xl p-3 mb-4 flex flex-col gap-2 text-xs text-amber-800 shadow-sm" id="auth-error-banner">
                    <div className="flex gap-2 items-start">
                      <AlertCircle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                      <span className="font-semibold">{error}</span>
                    </div>
                  </div>
                )}

                {error && renderTroubleshooter()}

                <form onSubmit={handleEmailAuth} className="space-y-4">
                  {/* Email / Username field */}
                  <div className="space-y-1">
                    <label className="text-xs font-semibold text-slate-600">Username or Email</label>
                    <div className="relative">
                      <Mail className="absolute left-4 top-3.5 w-4 h-4 text-slate-400" />
                      <input
                        type="text"
                        value={loginIdentifier}
                        onChange={(e) => setLoginIdentifier(e.target.value)}
                        placeholder="Enter your username or email"
                        className="w-full bg-slate-50 border border-slate-200 focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 text-slate-800 placeholder-slate-400 rounded-xl pl-12 pr-4 py-3.5 text-xs font-medium focus:outline-none transition-all shadow-inner"
                        required
                        disabled={loading}
                        id="login-username-or-email"
                      />
                    </div>
                  </div>

                  {/* Password field */}
                  <div className="space-y-1">
                    <div className="flex justify-between items-center">
                      <label className="text-xs font-semibold text-slate-600">Password</label>
                    </div>
                    <div className="relative">
                      <Lock className="absolute left-4 top-3.5 w-4 h-4 text-slate-400" />
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Enter your password"
                        className="w-full bg-slate-50 border border-slate-200 focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 text-slate-800 placeholder-slate-400 rounded-xl pl-12 pr-12 py-3.5 text-xs font-medium focus:outline-none transition-all shadow-inner"
                        required
                        disabled={loading}
                        id="login-password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-4 top-3.5 text-stone-500 hover:text-stone-300 transition-colors focus:outline-none"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>

                  {/* Remember Me & Forgot Password Row */}
                  <div className="flex items-center justify-between pt-1">
                    <label className="flex items-center gap-2 cursor-pointer text-xs text-stone-400 select-none">
                      <input
                        type="checkbox"
                        checked={rememberMe}
                        onChange={(e) => setRememberMe(e.target.checked)}
                        className="rounded border-white/10 bg-[#0a0520] text-fuchsia-500 focus:ring-fuchsia-500 focus:ring-offset-0 w-4 h-4"
                      />
                      <span>Remember Me</span>
                    </label>
                    <button
                      type="button"
                      onClick={() => triggerError('Please contact administrators to unlock your encryption keys.')}
                      className="text-xs text-[#06b6d4] hover:text-[#22d3ee] font-medium"
                    >
                      Forgot Password?
                    </button>
                  </div>

                  {/* Action Button with dual neon gradient and glow */}
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-3.5 bg-gradient-to-r from-fuchsia-500 via-purple-600 to-blue-500 hover:from-fuchsia-600 hover:to-blue-600 text-white rounded-xl text-sm font-bold tracking-wide shadow-[0_0_20px_rgba(217,70,239,0.35)] hover:shadow-[0_0_28px_rgba(59,130,246,0.5)] transition duration-300 active:scale-[0.98] mt-6 flex items-center justify-center gap-2 cursor-pointer"
                    id="login-submit-btn"
                  >
                    {loading ? (
                      <Loader2 className="w-4 h-4 animate-spin text-white" />
                    ) : (
                      'Login'
                    )}
                  </button>
                </form>

                {/* Continue with section */}
                <div className="relative my-6 flex items-center justify-center">
                  <div className="absolute inset-0 flex items-center">
                    <div className="w-full border-t border-slate-200"></div>
                  </div>
                  <span className="relative bg-white px-3 text-[10px] font-bold uppercase tracking-widest text-slate-400">
                    or continue with
                  </span>
                </div>

                {/* Social Login Buttons centered (Facebook, GitHub removed) */}
                <div className="flex justify-center" id="google-login-row">
                  <button
                    onClick={handleGoogleLogin}
                    disabled={loading}
                    type="button"
                    title="Sign in with Google"
                    className="w-16 h-12 bg-white border border-slate-200 hover:border-blue-500/50 rounded-2xl flex items-center justify-center cursor-pointer shadow-md hover:shadow-[0_0_15px_rgba(59,130,246,0.1)] transition-all"
                    id="google-login-btn"
                  >
                    <svg className="w-5 h-5" viewBox="0 0 24 24">
                      <path fill="#EA4335" d="M12 5.04c1.66 0 3.2.57 4.38 1.69l3.27-3.27C17.67 1.48 14.98 0 12 0 7.35 0 3.37 2.67 1.48 6.56l3.86 3C6.26 6.94 8.91 5.04 12 5.04z" />
                      <path fill="#4285F4" d="M23.49 12.27c0-.81-.07-1.59-.2-2.34H12v4.43h6.46c-.28 1.47-1.11 2.71-2.36 3.55l3.66 2.84c2.14-1.97 3.37-4.87 3.37-8.48z" />
                      <path fill="#FBBC05" d="M5.34 14.04c-.23-.69-.36-1.43-.36-2.2s.13-1.51.36-2.2l-3.86-3C.56 8.21 0 10.05 0 12c0 1.95.56 3.79 1.48 5.36l3.86-3.32z" />
                      <path fill="#34A853" d="M12 23c3.24 0 5.97-1.07 7.96-2.91l-3.66-2.84c-1.01.68-2.31 1.09-3.9 1.09-3.09 0-5.74-1.9-6.68-4.52l-3.86 3C1.89 21.33 6.64 23 12 23z" />
                    </svg>
                  </button>
                </div>

                <div className="mt-8 text-center">
                  <span className="text-xs text-slate-500">
                    Don't have an account?{' '}
                    <button
                      onClick={() => {
                        setError(null);
                        setIsRegister(true);
                      }}
                      type="button"
                      className="text-fuchsia-600 font-bold hover:underline"
                    >
                      Sign Up
                    </button>
                  </span>
                </div>
              </motion.div>
            ) : (
              /* SIGN UP CARD */
              <motion.div
                key="signup-card"
                initial={{ opacity: 0, y: 30 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -30 }}
                transition={{ duration: 0.35 }}
                className="w-full max-w-md neon-gradient-card p-8 flex flex-col relative"
                id="signup-ui-card"
              >
                {/* Mobile-only logo display */}
                <div className="flex items-center gap-2 mb-6 md:hidden justify-center">
                  <Triangle className="w-5 h-5 text-fuchsia-500 fill-fuchsia-500/10 transform rotate-180" />
                  <span className="text-lg font-bold tracking-tight text-slate-800 font-sans">
                    Safe<span className="text-fuchsia-600 font-extrabold">Byte</span>
                  </span>
                </div>

                <div className="text-center mb-6">
                  <h2 className="text-3xl font-bold tracking-tight text-slate-800 mb-1" id="signup-heading">Sign Up</h2>
                  <p className="text-xs text-slate-500">Create an account to begin secure processes</p>
                </div>

                {error && (
                  <div className="bg-amber-50 border border-amber-300 rounded-xl p-3 mb-4 flex flex-col gap-2 text-xs text-amber-800 shadow-sm" id="auth-signup-error-banner">
                    <div className="flex gap-2 items-start">
                      <AlertCircle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                      <span className="font-semibold">{error}</span>
                    </div>
                  </div>
                )}

                {error && renderTroubleshooter()}

                <form onSubmit={handleEmailAuth} className="space-y-4">
                  {/* Name field */}
                  <div className="space-y-1">
                    <label className="text-xs font-semibold text-slate-600">Name</label>
                    <div className="relative">
                      <User className="absolute left-4 top-3.5 w-4 h-4 text-slate-400" />
                      <input
                        type="text"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        placeholder="Enter your name"
                        className="w-full bg-slate-50 border border-slate-200 focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 text-slate-800 placeholder-slate-400 rounded-xl pl-12 pr-4 py-3.5 text-xs font-medium focus:outline-none transition-all shadow-inner"
                        required
                        disabled={loading}
                        id="signup-fullname"
                      />
                    </div>
                  </div>

                  {/* Username field */}
                  <div className="space-y-1">
                    <label className="text-xs font-semibold text-slate-600">Username</label>
                    <div className="relative">
                      <span className="absolute left-4 top-3 text-slate-400 font-bold text-sm select-none">@</span>
                      <input
                        type="text"
                        value={username}
                        onChange={(e) => handleUsernameChange(e.target.value)}
                        placeholder="Choose a unique username"
                        className="w-full bg-slate-50 border border-slate-200 focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 text-slate-800 placeholder-slate-400 rounded-xl pl-10 pr-4 py-3.5 text-xs font-medium focus:outline-none transition-all shadow-inner"
                        required
                        disabled={loading}
                        id="signup-username"
                      />
                    </div>
                  </div>

                  {/* Email field */}
                  <div className="space-y-1">
                    <label className="text-xs font-semibold text-slate-600">Email</label>
                    <div className="relative">
                      <Mail className="absolute left-4 top-3.5 w-4 h-4 text-slate-400" />
                      <input
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="Enter your email"
                        className="w-full bg-slate-50 border border-slate-200 focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 text-slate-800 placeholder-slate-400 rounded-xl pl-12 pr-4 py-3.5 text-xs font-medium focus:outline-none transition-all shadow-inner"
                        required
                        disabled={loading}
                        id="signup-email"
                      />
                    </div>
                  </div>

                  {/* Password field */}
                  <div className="space-y-1">
                    <label className="text-xs font-semibold text-slate-600">Password</label>
                    <div className="relative">
                      <Lock className="absolute left-4 top-3.5 w-4 h-4 text-slate-400" />
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Create a password"
                        className="w-full bg-slate-50 border border-slate-200 focus:border-fuchsia-500 focus:ring-1 focus:ring-fuchsia-500 text-slate-800 placeholder-slate-400 rounded-xl pl-12 pr-12 py-3.5 text-xs font-medium focus:outline-none transition-all shadow-inner"
                        required
                        disabled={loading}
                        id="signup-password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-4 top-3.5 text-slate-400 hover:text-slate-600 transition-colors focus:outline-none"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-3.5 bg-gradient-to-r from-fuchsia-500 via-purple-600 to-blue-500 hover:from-fuchsia-600 hover:to-blue-600 text-white rounded-xl text-sm font-bold tracking-wide shadow-[0_0_20px_rgba(217,70,239,0.35)] hover:shadow-[0_0_28px_rgba(59,130,246,0.5)] transition duration-300 active:scale-[0.98] mt-6 flex items-center justify-center gap-2 cursor-pointer"
                    id="signup-submit-btn"
                  >
                    {loading ? (
                      <Loader2 className="w-4 h-4 animate-spin text-white" />
                    ) : (
                      'Sign Up'
                    )}
                  </button>
                </form>

                <div className="mt-8 text-center">
                  <span className="text-xs text-slate-500">
                    Already have an account?{' '}
                    <button
                      onClick={() => {
                        setError(null);
                        setIsRegister(false);
                      }}
                      type="button"
                      className="text-fuchsia-600 font-bold hover:underline"
                    >
                      Log In
                    </button>
                  </span>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

        </div>

      </div>

    </div>
  );
}
