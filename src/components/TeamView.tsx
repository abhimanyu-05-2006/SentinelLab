import React, { useCallback, useEffect, useState } from 'react';
import { Copy, KeyRound, ShieldCheck, UserCheck, UserPlus, Users } from 'lucide-react';
import { labApi } from '../api';
import type { Permission, TeamInvitation, UserAccount, UserRole, UserStatus } from '../types';
import { ROLE_LABELS } from '../types';
import { LoadingSkeleton, Modal, useToast } from './ui';

interface TeamViewProps {
  currentUser: UserAccount;
}

const ALL_ROLES: UserRole[] = [
  'AI_ENGINEER',
  'SECURITY_REVIEWER',
  'AI_PRODUCT_MANAGER',
  'ADMINISTRATOR',
];

export const TeamView: React.FC<TeamViewProps> = ({ currentUser }) => {
  const { notify } = useToast();
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [invitations, setInvitations] = useState<TeamInvitation[]>([]);
  const [rolePermissions, setRolePermissions] = useState<Record<UserRole, Permission[]> | null>(
    null
  );
  const [loading, setLoading] = useState(true);

  // Create User Modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('AI_ENGINEER');
  const [submitting, setSubmitting] = useState(false);

  // Invite Modal
  const [inviteOpen, setInviteOpen] = useState(false);
  const [invName, setInvName] = useState('');
  const [invEmail, setInvEmail] = useState('');
  const [invRole, setInvRole] = useState<UserRole>('SECURITY_REVIEWER');
  const [generatedToken, setGeneratedToken] = useState<{
    kind: 'invite' | 'reset';
    email: string;
    token: string;
  } | null>(null);

  const loadTeam = useCallback(async () => {
    try {
      const res = await labApi.getTeamData();
      setUsers(res.users);
      setInvitations(res.invitations);
      setRolePermissions(res.rolePermissions);
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Failed to load team directory',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void loadTeam();
  }, [loadTeam]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await labApi.createTeamUser({
        name: newName,
        email: newEmail,
        password: newPassword,
        role: newRole,
      });
      setCreateOpen(false);
      setNewName('');
      setNewEmail('');
      setNewPassword('');
      notify({ tone: 'success', title: 'User provisioned', description: newEmail });
      await loadTeam();
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Provisioning failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleInviteUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await labApi.createInvitation({
        name: invName,
        email: invEmail,
        role: invRole,
      });
      setInviteOpen(false);
      setInvName('');
      setInvEmail('');
      setGeneratedToken({
        kind: 'invite',
        email: res.invitation.email,
        token: res.inviteToken,
      });
      notify({ tone: 'success', title: 'Invitation created', description: res.invitation.email });
      await loadTeam();
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Invitation failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleRoleChange = async (userId: string, role: UserRole) => {
    try {
      await labApi.updateTeamUserRole(userId, role);
      notify({ tone: 'success', title: 'Role updated', description: ROLE_LABELS[role] });
      await loadTeam();
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Role update failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  const handleStatusToggle = async (user: UserAccount) => {
    const nextStatus: UserStatus = user.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
    try {
      await labApi.updateTeamUserStatus(user.id, nextStatus);
      notify({
        tone: 'info',
        title: `${user.email} is now ${nextStatus}`,
      });
      await loadTeam();
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Status update failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  const handleIssueResetToken = async (user: UserAccount) => {
    try {
      const res = await labApi.issueUserResetToken(user.id);
      setGeneratedToken({
        kind: 'reset',
        email: res.userEmail,
        token: res.resetToken,
      });
      notify({ tone: 'success', title: 'One-time reset token generated' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Could not issue reset token',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  const copyToken = async (text: string) => {
    await navigator.clipboard.writeText(text);
    notify({ tone: 'success', title: 'Token copied to clipboard' });
  };

  if (loading) {
    return <LoadingSkeleton rows={4} />;
  }

  return (
    <div className="space-y-7">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
            Team & Access Governance
          </h1>
          <p className="text-sm text-[#64748B]">
            Manage stakeholder accounts, assign RBAC roles, invite members, suspend access, and
            issue one-time reset tokens.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setInviteOpen(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[13px] font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
          >
            <UserPlus className="w-3.5 h-3.5 text-[#2563EB]" />
            Invite Member
          </button>
          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-[13px] font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg cursor-pointer whitespace-nowrap"
          >
            <Users className="w-4 h-4" />
            Create User
          </button>
        </div>
      </div>

      {/* User Directory */}
      <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E5E7EB]">
          <h2 className="text-sm font-semibold text-[#172033]">
            Workspace Directory ({users.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#F8FAFC] border-b border-[#E5E7EB] text-[11px] font-semibold text-[#64748B]">
                <th className="py-2.5 px-4">Member</th>
                <th className="py-2.5 px-4">Role Assignment</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4">Last Sign-In</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E5E7EB] text-xs">
              {users.map((u) => {
                const isSelf = u.id === currentUser.id;
                return (
                  <tr key={u.id} className="hover:bg-[#F8FAFC]">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-[#172033]">
                        {u.name} {isSelf && <span className="text-[#2563EB]">(You)</span>}
                      </div>
                      <div className="font-mono text-[#64748B]">{u.email}</div>
                    </td>
                    <td className="py-3 px-4">
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u.id, e.target.value as UserRole)}
                        className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-2.5 py-1.5 text-xs text-[#172033]"
                      >
                        {ALL_ROLES.map((r) => (
                          <option key={r} value={r}>
                            {ROLE_LABELS[r]}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="py-3 px-4 font-mono">
                      <span
                        className={`inline-flex px-2 py-0.5 rounded-md border font-semibold ${
                          u.status === 'ACTIVE'
                            ? 'bg-[#F0FDF4] border-[#BBF7D0] text-[#166534]'
                            : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
                        }`}
                      >
                        {u.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#64748B] tabular-nums">
                      {u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleIssueResetToken(u)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-[#2563EB] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] rounded-md cursor-pointer whitespace-nowrap"
                        >
                          <KeyRound className="w-3 h-3" />
                          Reset Token
                        </button>
                        {!isSelf && (
                          <button
                            type="button"
                            onClick={() => handleStatusToggle(u)}
                            className={`px-2.5 py-1 text-xs font-semibold rounded-md border cursor-pointer whitespace-nowrap ${
                              u.status === 'ACTIVE'
                                ? 'text-[#991B1B] bg-[#FEF2F2] border-[#FECACA] hover:bg-[#FEE2E2]'
                                : 'text-[#166534] bg-[#F0FDF4] border-[#BBF7D0] hover:bg-[#DCFCE7]'
                            }`}
                          >
                            {u.status === 'ACTIVE' ? 'Suspend' : 'Activate'}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Pending Invitations & Role Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <UserCheck className="w-4 h-4" />
            </span>
            <h2 className="text-sm font-semibold text-[#172033]">
              Team Invitations ({invitations.length})
            </h2>
          </div>
          {invitations.length === 0 ? (
            <p className="text-xs text-[#64748B]">No invitations issued yet.</p>
          ) : (
            <div className="divide-y divide-[#E5E7EB] max-h-64 overflow-y-auto">
              {invitations.map((inv) => (
                <div key={inv.id} className="py-2.5 flex items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-semibold text-[#172033]">{inv.email}</div>
                    <div className="font-mono text-[#64748B]">{ROLE_LABELS[inv.role]}</div>
                  </div>
                  <span
                    className={`font-mono font-semibold ${
                      inv.accepted ? 'text-[#16A34A]' : 'text-[#2563EB]'
                    }`}
                  >
                    {inv.accepted ? 'ACCEPTED' : 'PENDING'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <ShieldCheck className="w-4 h-4" />
            </span>
            <h2 className="text-sm font-semibold text-[#172033]">Stakeholder RBAC Matrix</h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            {ALL_ROLES.map((role) => (
              <div
                key={role}
                className="rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] p-3.5 space-y-2"
              >
                <div className="font-semibold text-[#172033]">{ROLE_LABELS[role]}</div>
                <div className="text-[11px] font-mono text-[#64748B] leading-relaxed">
                  {(rolePermissions?.[role] ?? []).join(', ')}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Create User Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Provision Stakeholder Account"
        subtitle="Create a user with immediate workspace access."
      >
        <form onSubmit={handleCreateUser} className="space-y-4">
          <input
            type="text"
            required
            placeholder="Full name"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          />
          <input
            type="email"
            required
            placeholder="Work email"
            value={newEmail}
            onChange={(e) => setNewEmail(e.target.value)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          />
          <input
            type="password"
            required
            placeholder="Temporary password (min 8 chars, upper, lower, digit)"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          />
          <select
            value={newRole}
            onChange={(e) => setNewRole(e.target.value as UserRole)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          >
            {ALL_ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABELS[r]}
              </option>
            ))}
          </select>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-[#FFFFFF] text-[#172033] border border-[#E2E8F0] hover:bg-[#F1F5F9] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#2563EB] text-[#FFFFFF] hover:bg-[#1D4ED8] cursor-pointer"
            >
              {submitting ? 'Provisioning...' : 'Create User'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Invite Modal */}
      <Modal
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title="Invite Team Member"
        subtitle="Generates a 72-hour one-time onboarding token for the invited email."
      >
        <form onSubmit={handleInviteUser} className="space-y-4">
          <input
            type="text"
            required
            placeholder="Member name"
            value={invName}
            onChange={(e) => setInvName(e.target.value)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          />
          <input
            type="email"
            required
            placeholder="Work email"
            value={invEmail}
            onChange={(e) => setInvEmail(e.target.value)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          />
          <select
            value={invRole}
            onChange={(e) => setInvRole(e.target.value as UserRole)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          >
            {ALL_ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABELS[r]}
              </option>
            ))}
          </select>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setInviteOpen(false)}
              className="px-3.5 py-2 rounded-lg text-xs font-medium bg-[#FFFFFF] text-[#172033] border border-[#E2E8F0] hover:bg-[#F1F5F9] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#2563EB] text-[#FFFFFF] hover:bg-[#1D4ED8] cursor-pointer"
            >
              {submitting ? 'Generating...' : 'Generate Invite Token'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Generated Invite / Reset Token Display Modal */}
      <Modal
        open={Boolean(generatedToken)}
        onClose={() => setGeneratedToken(null)}
        title={
          generatedToken?.kind === 'invite'
            ? 'One-Time Invitation Token Ready'
            : 'One-Time Password Reset Token Ready'
        }
        subtitle={`Share securely with ${generatedToken?.email ?? ''}. Tokens are hashed at rest and cannot be viewed again.`}
      >
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-2 bg-[#EFF6FF] border border-[#BFDBFE] rounded-lg p-3">
            <code className="text-xs font-mono font-semibold text-[#1E40AF] break-all">
              {generatedToken?.token}
            </code>
            <button
              type="button"
              onClick={() => generatedToken && void copyToken(generatedToken.token)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-[#FFFFFF] hover:bg-[#F1F5F9] text-[#172033] border border-[#E2E8F0] shrink-0 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5 text-[#2563EB]" />
              Copy
            </button>
          </div>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => setGeneratedToken(null)}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#2563EB] text-[#FFFFFF] hover:bg-[#1D4ED8] cursor-pointer"
            >
              Done
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
};
