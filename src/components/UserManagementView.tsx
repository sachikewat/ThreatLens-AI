import { useEffect, useState } from 'react';
import { Loader2, Shield, Users } from 'lucide-react';
import { AuthUser, UserRole, WorkspaceBootstrapResponse } from '../types/threatlens';

interface UserManagementViewProps {
  workspace: WorkspaceBootstrapResponse;
  fetchUsers: () => Promise<AuthUser[]>;
  onUpdateUser: (
    userId: number,
    patch: { role?: UserRole; isActive?: boolean }
  ) => Promise<AuthUser[]>;
}

export function UserManagementView({
  workspace,
  fetchUsers,
  onUpdateUser,
}: UserManagementViewProps) {
  const isAdmin = workspace.user.role === 'Admin';
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyUserId, setBusyUserId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isAdmin) return;
    let active = true;
    setLoading(true);
    setError(null);
    fetchUsers()
      .then((list) => {
        if (active) setUsers(list);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load users.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [isAdmin, fetchUsers]);

  const handleRoleChange = async (userId: number, role: UserRole) => {
    setBusyUserId(userId);
    setError(null);
    try {
      const updated = await onUpdateUser(userId, { role });
      setUsers(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update user role.');
    } finally {
      setBusyUserId(null);
    }
  };

  const handleToggleActive = async (userId: number, current: boolean) => {
    setBusyUserId(userId);
    setError(null);
    try {
      const updated = await onUpdateUser(userId, { isActive: !current });
      setUsers(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update user status.');
    } finally {
      setBusyUserId(null);
    }
  };

  if (!isAdmin) {
    return (
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-8 text-center space-y-2">
        <Shield className="w-7 h-7 text-amber-700 dark:text-amber-400 mx-auto" />
        <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Administrator Role Required
        </h1>
        <p className="text-xs text-slate-600 dark:text-slate-400 max-w-md mx-auto">
          Your current account ({workspace.user.email}) holds the Analyst role. Role-based access management and MCP server toggles are restricted to Admin accounts.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 flex items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            User Management & RBAC
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Manage ThreatLens AI operator roles (Admin vs Analyst) and account activation status stored in PostgreSQL.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 text-xs text-blue-700 dark:text-sky-400 font-mono font-medium">
          <Users className="w-4 h-4" />
          <span>{users.length} Users</span>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
          {error}
        </div>
      )}

      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-10 flex items-center justify-center gap-2 text-xs text-slate-600 dark:text-slate-400">
            <Loader2 className="w-4 h-4 animate-spin text-blue-600 dark:text-sky-400" />
            <span>Loading PostgreSQL user directory...</span>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  <th className="py-3 px-4">Operator</th>
                  <th className="py-3 px-4">Email</th>
                  <th className="py-3 px-4">Role</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Last Login</th>
                  <th className="py-3 px-4 text-right">Access Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {users.map((u) => (
                  <tr
                    key={u.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                  >
                    <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100">
                      {u.displayName}
                      {u.email === workspace.user.email && (
                        <span className="ml-2 text-[11px] text-blue-700 dark:text-sky-400">
                          (You)
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300">
                      {u.email}
                    </td>
                    <td className="py-3 px-4">
                      <select
                        value={u.role}
                        disabled={busyUserId === u.id || u.email === workspace.user.email}
                        onChange={(e) => handleRoleChange(u.id, e.target.value as UserRole)}
                        aria-label={`Role for ${u.email}`}
                        className="px-2.5 py-1 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100 disabled:opacity-50"
                      >
                        <option value="Admin">Admin</option>
                        <option value="Analyst">Analyst</option>
                      </select>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={
                          u.isActive
                            ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                            : 'text-red-700 dark:text-red-400 font-medium'
                        }
                      >
                        {u.isActive ? 'Active' : 'Suspended'}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {u.lastLoginAt
                        ? new Date(u.lastLoginAt).toISOString().replace('T', ' ').slice(0, 19)
                        : '—'}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        disabled={busyUserId === u.id || u.email === workspace.user.email}
                        onClick={() => handleToggleActive(u.id, u.isActive)}
                        className="px-3 py-1 text-xs bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded text-slate-800 dark:text-slate-200 disabled:opacity-40"
                      >
                        {u.isActive ? 'Suspend' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
