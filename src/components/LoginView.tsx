import { useState } from 'react';
import { Loader2, Shield } from 'lucide-react';

interface LoginViewProps {
  onGoogleSignIn: () => Promise<void>;
  error: string | null;
}

export function LoginView({ onGoogleSignIn, error }: LoginViewProps) {
  const [signingIn, setSigningIn] = useState(false);

  const handleClick = async () => {
    setSigningIn(true);
    try {
      await onGoogleSignIn();
    } finally {
      setSigningIn(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060911] text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-[#0D1320] border border-slate-800/90 rounded-xl p-8 space-y-6">
        <div className="space-y-3">
          <div className="inline-flex items-center gap-2.5 text-cyan-400">
            <Shield className="w-6 h-6" aria-hidden="true" />
            <span className="font-display text-xl font-bold tracking-tight text-slate-100">
              ThreatLens AI
            </span>
          </div>
          <h1 className="text-lg font-semibold text-slate-100 leading-snug">
            Autonomous Cybersecurity Investigation Platform
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Intelligent Threat Detection. Autonomous Investigation. Human-Controlled Response.
          </p>
        </div>

        {error && (
          <div className="p-3.5 bg-red-950/50 border border-red-900/70 rounded-lg text-xs text-red-200">
            {error}
          </div>
        )}

        <div className="space-y-3 pt-2 border-t border-slate-800/80">
          <button
            type="button"
            onClick={handleClick}
            disabled={signingIn}
            className="w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors"
          >
            {signingIn && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>{signingIn ? 'Authenticating...' : 'Sign in with Google'}</span>
          </button>
          <p className="text-xs text-slate-500 leading-relaxed text-center">
            Protected by Firebase Authentication and PostgreSQL role-based access control. Every protective action requires human approval.
          </p>
        </div>
      </div>
    </div>
  );
}
