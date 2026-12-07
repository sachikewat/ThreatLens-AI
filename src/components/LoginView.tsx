import { FormEvent, useEffect, useState } from 'react';
import { KeyRound, Loader2, Shield } from 'lucide-react';
import { ReviewerAccessStatus } from '../types/threatlens';

interface LoginViewProps {
  onGoogleSignIn: () => Promise<void>;
  onReviewerSignIn: (email: string, password: string) => Promise<void>;
  onReviewerSetup: (email: string, password: string) => Promise<void>;
  error: string | null;
}

export function LoginView({
  onGoogleSignIn,
  onReviewerSignIn,
  onReviewerSetup,
  error,
}: LoginViewProps) {
  const [signingInGoogle, setSigningInGoogle] = useState(false);
  const [signingInReviewer, setSigningInReviewer] = useState(false);
  const [statusLoading, setStatusLoading] = useState(true);
  const [reviewerStatus, setReviewerStatus] = useState<ReviewerAccessStatus | null>(
    null
  );

  const [email, setEmail] = useState('reviewer@threatlens.ai');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/auth/reviewer-status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: ReviewerAccessStatus | null) => {
        if (!active || !data) return;
        setReviewerStatus(data);
        if (data.email) setEmail(data.email);
      })
      .catch(() => {
        // Keep fallback UI usable even if status request fails transiently
      })
      .finally(() => {
        if (active) setStatusLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleGoogleClick = async () => {
    setLocalError(null);
    setSigningInGoogle(true);
    try {
      await onGoogleSignIn();
    } finally {
      setSigningInGoogle(false);
    }
  };

  const handleReviewerSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);

    if (!email.trim() || !password) {
      setLocalError('Please enter both reviewer email and password.');
      return;
    }

    const needsSetup = reviewerStatus && !reviewerStatus.configured;
    if (needsSetup) {
      if (password.length < 8) {
        setLocalError('Password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setLocalError('Passwords do not match.');
        return;
      }
    }

    setSigningInReviewer(true);
    try {
      if (needsSetup) {
        await onReviewerSetup(email.trim(), password);
      } else {
        await onReviewerSignIn(email.trim(), password);
      }
    } catch (err) {
      setLocalError(
        err instanceof Error ? err.message : 'Reviewer authentication failed.'
      );
    } finally {
      setSigningInReviewer(false);
    }
  };

  const combinedError = localError || error;
  const busy = signingInGoogle || signingInReviewer;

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

        {combinedError && (
          <div className="p-3.5 bg-red-950/50 border border-red-900/70 rounded-lg text-xs text-red-200 leading-relaxed">
            {combinedError}
          </div>
        )}

        <div className="space-y-4 pt-2 border-t border-slate-800/80">
          <button
            type="button"
            onClick={handleGoogleClick}
            disabled={busy}
            className="w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors"
          >
            {signingInGoogle && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>{signingInGoogle ? 'Authenticating...' : 'Sign in with Google'}</span>
          </button>

          <div className="relative flex items-center py-1">
            <div className="flex-grow border-t border-slate-800" />
            <span className="mx-3 text-[11px] uppercase tracking-wider text-slate-500">
              Reviewer Access
            </span>
            <div className="flex-grow border-t border-slate-800" />
          </div>

          {statusLoading ? (
            <div className="flex items-center justify-center gap-2 py-3 text-xs text-slate-400">
              <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />
              <span>Checking reviewer access...</span>
            </div>
          ) : reviewerStatus && reviewerStatus.configured && !reviewerStatus.enabled ? (
            <div className="p-3 bg-[#090E19] border border-slate-800 rounded-lg text-xs text-slate-400 text-center">
              Reviewer credential login is currently disabled by an administrator.
            </div>
          ) : (
            <form onSubmit={handleReviewerSubmit} className="space-y-3">
              {reviewerStatus && !reviewerStatus.configured && (
                <div className="p-3 bg-[#090E19] border border-blue-900/50 rounded-lg text-xs text-slate-300 space-y-1">
                  <div className="font-semibold text-cyan-400 flex items-center gap-1.5">
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>First-Run Reviewer Password Setup</span>
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Set an initial password (8+ characters) for reviewer access, or configure{' '}
                    <span className="font-mono text-slate-200">REVIEWER_PASSWORD</span> on the server.
                  </p>
                </div>
              )}

              <div className="space-y-1.5">
                <label
                  htmlFor="reviewer-email"
                  className="block text-xs font-medium text-slate-300"
                >
                  Reviewer Email
                </label>
                <input
                  id="reviewer-email"
                  type="email"
                  autoComplete="username"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  disabled={busy}
                  required
                  className="w-full px-3 py-2 text-xs bg-[#060911] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg text-slate-100 placeholder-slate-500"
                  placeholder="reviewer@threatlens.ai"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="reviewer-password"
                  className="block text-xs font-medium text-slate-300"
                >
                  {reviewerStatus && !reviewerStatus.configured
                    ? 'Create Reviewer Password'
                    : 'Reviewer Password'}
                </label>
                <input
                  id="reviewer-password"
                  type="password"
                  autoComplete={
                    reviewerStatus && !reviewerStatus.configured
                      ? 'new-password'
                      : 'current-password'
                  }
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={busy}
                  required
                  minLength={reviewerStatus && !reviewerStatus.configured ? 8 : 1}
                  className="w-full px-3 py-2 text-xs bg-[#060911] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg text-slate-100 placeholder-slate-500"
                  placeholder={
                    reviewerStatus && !reviewerStatus.configured
                      ? 'Minimum 8 characters'
                      : 'Enter reviewer password'
                  }
                />
              </div>

              {reviewerStatus && !reviewerStatus.configured && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="reviewer-password-confirm"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Confirm Password
                  </label>
                  <input
                    id="reviewer-password-confirm"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    disabled={busy}
                    required
                    minLength={8}
                    className="w-full px-3 py-2 text-xs bg-[#060911] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg text-slate-100 placeholder-slate-500"
                    placeholder="Re-enter reviewer password"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-100 bg-[#131C30] hover:bg-[#19253F] border border-slate-700 disabled:opacity-50 rounded-lg transition-colors"
              >
                {signingInReviewer && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                <span>
                  {signingInReviewer
                    ? 'Signing in...'
                    : reviewerStatus && !reviewerStatus.configured
                    ? 'Save & Sign In as Reviewer'
                    : 'Sign in with Reviewer Credentials'}
                </span>
              </button>
            </form>
          )}

          <p className="text-xs text-slate-500 leading-relaxed text-center">
            Protected by Firebase Authentication, server-verified credentials, and PostgreSQL role-based access control.
          </p>
        </div>
      </div>
    </div>
  );
}
