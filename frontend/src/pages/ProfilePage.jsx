import React, { useState, useEffect } from 'react';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/services/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  CheckCircle,
  AlertCircle,
  Bell,
} from 'lucide-react';

export default function ProfilePage() {
  const { user } = useAuth();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  // Notification preferences
  const [prefs, setPrefs] = useState(null);
  const [notifForm, setNotifForm] = useState({
    email: '',
    mobile_number: '',
    preferred_channel: 'BOTH',
    push_enabled: true,
    min_priority_for_push: 'MEDIUM',
  });
  const [savingNotif, setSavingNotif] = useState(false);
  const [notifMsg, setNotifMsg] = useState('');
  const [notifErr, setNotifErr] = useState('');

  useEffect(() => {
    api.getNotificationPreferences()
      .then((data) => {
        setPrefs(data);
        setNotifForm((prev) => ({
          ...prev,
          preferred_channel: data.preferred_channel || 'BOTH',
          push_enabled: data.push_enabled ?? true,
          min_priority_for_push: data.min_priority_for_push || 'MEDIUM',
        }));
      })
      .catch(() => {});
  }, []);

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    if (newPassword.length < 8) {
      setError('New password must be at least 8 characters in length.');
      return;
    }

    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }

    setLoading(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      setSuccess('Your password has been changed securely.');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setError(err.message || 'Failed to update password.');
    } finally {
      setLoading(false);
    }
  };

  const handleSaveNotifPrefs = async (e) => {
    e.preventDefault();
    setSavingNotif(true);
    setNotifMsg('');
    setNotifErr('');
    try {
      const payload = {
        preferred_channel: notifForm.preferred_channel,
        push_enabled: notifForm.push_enabled,
        min_priority_for_push: notifForm.min_priority_for_push,
        ...(notifForm.email.trim() ? { email: notifForm.email.trim() } : {}),
        ...(notifForm.mobile_number.trim() ? { mobile_number: notifForm.mobile_number.trim() } : {}),
      };
      const updated = await api.updateNotificationPreferences(payload);
      setPrefs(updated);
      setNotifForm((prev) => ({ ...prev, email: '', mobile_number: '' }));
      setNotifMsg('Security notification preferences encrypted and saved.');
    } catch (err) {
      setNotifErr(err.message || 'Failed to save notification preferences.');
    } finally {
      setSavingNotif(false);
    }
  };

  const getRoleVariant = (role) => {
    switch (role) {
      case 'Administrator':
        return 'admin';
      case 'Team Lead / Supervisor':
        return 'warning';
      case 'Security Analyst':
        return 'info';
      default:
        return 'secondary';
    }
  };

  return (
    <div className="space-y-5 max-w-5xl">
      {/* Top Header */}
      <div className="pb-3 border-b border-slate-200">
        <h1 className="text-lg font-semibold tracking-tight text-slate-900">
          Account
        </h1>
        <p className="text-xs text-slate-500 mt-0.5">
          Profile settings, authentication credentials, and offline alert notification channels
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Account Details Card */}
        <Card>
          <CardHeader className="pb-3 border-b border-slate-100">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider">
              Profile
            </CardTitle>
            <CardDescription>Your personal and role details</CardDescription>
          </CardHeader>

          <CardContent className="space-y-3 pt-4 text-xs">
            <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
              <span className="text-slate-500">Full Name</span>
              <strong className="text-slate-900 font-medium">{user?.full_name}</strong>
            </div>

            <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
              <span className="text-slate-500">Username</span>
              <span className="text-slate-800 font-mono">@{user?.username}</span>
            </div>

            <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
              <span className="text-slate-500">Email</span>
              <span className="text-slate-800 font-mono">{user?.email}</span>
            </div>

            <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
              <span className="text-slate-500">Role</span>
              <Badge variant={getRoleVariant(user?.role)}>
                {user?.role}
              </Badge>
            </div>

            <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
              <span className="text-slate-500">Assigned Team</span>
              <span className="text-slate-800 font-medium">
                {user?.team_name || 'No team assigned'}
              </span>
            </div>

            <div className="flex justify-between items-center py-1.5">
              <span className="text-slate-500">Account Status</span>
              <span className="text-emerald-600 flex items-center gap-1 font-medium text-[11px]">
                <CheckCircle className="w-3.5 h-3.5" />
                Active
              </span>
            </div>
          </CardContent>
        </Card>

        {/* Change Password Card */}
        <Card>
          <CardHeader className="pb-3 border-b border-slate-100">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider">
              Change Password
            </CardTitle>
            <CardDescription>Ensure your account uses a strong password</CardDescription>
          </CardHeader>

          <CardContent className="pt-4 space-y-3">
            {error && (
              <div className="p-3 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-700 flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {success && (
              <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-700 flex items-center gap-2">
                <CheckCircle className="w-4 h-4 shrink-0" />
                <span>{success}</span>
              </div>
            )}

            <form onSubmit={handleChangePassword} className="space-y-3">
              <div className="space-y-1">
                <Label>Current Password</Label>
                <Input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="••••••••••••"
                />
              </div>

              <div className="space-y-1">
                <Label>New Password (min 8 chars)</Label>
                <Input
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="••••••••••••"
                />
              </div>

              <div className="space-y-1">
                <Label>Confirm New Password</Label>
                <Input
                  type="password"
                  required
                  minLength={8}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                />
              </div>

              <Button
                type="submit"
                disabled={loading}
                className="w-full mt-2"
              >
                {loading ? 'Updating...' : 'Update Password'}
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Security Notification Channels Card */}
        <Card className="md:col-span-2">
          <CardHeader className="pb-3 border-b border-slate-100">
            <CardTitle className="text-xs font-semibold uppercase tracking-wider flex items-center gap-2">
              <Bell className="w-3.5 h-3.5 text-blue-600" />
              <span>Security Alert Notification Channels</span>
            </CardTitle>
            <CardDescription>
              Choose whether offline threat push notifications are sent to your email, mobile number, or both (stored encrypted)
            </CardDescription>
          </CardHeader>

          <CardContent className="pt-4 space-y-3 text-xs">
            {notifErr && (
              <div className="p-3 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-700 flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{notifErr}</span>
              </div>
            )}
            {notifMsg && (
              <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-700 flex items-center gap-2">
                <CheckCircle className="w-4 h-4 shrink-0" />
                <span>{notifMsg}</span>
              </div>
            )}

            <form onSubmit={handleSaveNotifPrefs} className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
              <div className="space-y-1">
                <Label className="text-xs">Preferred Channel</Label>
                <Select
                  value={notifForm.preferred_channel}
                  onValueChange={(val) => setNotifForm({ ...notifForm, preferred_channel: val })}
                >
                  <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="BOTH">Both Email & Mobile</SelectItem>
                    <SelectItem value="EMAIL">Email Only</SelectItem>
                    <SelectItem value="MOBILE">Mobile Only</SelectItem>
                    <SelectItem value="NONE">Disabled</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1">
                <Label className="text-xs">Email ({prefs?.masked_email || 'unset'})</Label>
                <Input
                  type="email"
                  value={notifForm.email}
                  onChange={(e) => setNotifForm({ ...notifForm, email: e.target.value })}
                  placeholder="Update email..."
                  className="h-8 text-xs"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-xs">Mobile ({prefs?.masked_mobile || 'unset'})</Label>
                <Input
                  type="text"
                  value={notifForm.mobile_number}
                  onChange={(e) => setNotifForm({ ...notifForm, mobile_number: e.target.value })}
                  placeholder="+1-555-0199"
                  className="h-8 text-xs font-mono"
                />
              </div>

              <Button type="submit" size="sm" disabled={savingNotif} className="h-8 text-xs">
                {savingNotif ? 'Saving...' : 'Save Notification Settings'}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
