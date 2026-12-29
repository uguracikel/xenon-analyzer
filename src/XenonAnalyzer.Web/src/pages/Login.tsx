import { useState, type FormEvent } from 'react';
import { api, type Me } from '../api';

export function Login({ onLogin, setupMode }: { onLogin: (me: Me) => void; setupMode: boolean }) {
  const [username, setUsername] = useState(setupMode ? 'admin' : '');
  const [password, setPassword] = useState('');
  const [password2, setPassword2] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [needCode, setNeedCode] = useState(false);
  const [code, setCode] = useState('');

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (setupMode && password !== password2) {
      setError('Şifreler eşleşmiyor.');
      return;
    }
    setBusy(true);
    try {
      if (setupMode) await api.post('/api/setup', { username, password });
      const me = await api.post<{ username: string; role: string; totpRequired?: boolean }>('/api/auth/login', { username, password, code: needCode ? code : undefined });
      if (me.totpRequired) { setNeedCode(true); return; }
      onLogin({ username: me.username, role: me.role });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="login" onSubmit={submit}>
        <div className="brand big"><span className="logo">X</span> Xenon Analyzer</div>
        {setupMode ? (
          <p className="muted">İlk kurulum: yönetici hesabını oluşturun. Şifre en az 10 karakter olmalı ve büyük/küçük harf, rakam, sembolden en az üçünü içermelidir.</p>
        ) : (
          <p className="muted">FortiGate log analiz paneli</p>
        )}
        <label>Kullanıcı adı<input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus autoComplete="username" required /></label>
        <label>Şifre<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={setupMode ? 'new-password' : 'current-password'} required /></label>
        {needCode && <label>Doğrulama kodu (2FA)<input value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} inputMode="numeric" autoComplete="one-time-code" autoFocus required placeholder="6 haneli kod" /></label>}
        {setupMode && <label>Şifre (tekrar)<input type="password" value={password2} onChange={(e) => setPassword2(e.target.value)} autoComplete="new-password" required /></label>}
        {error && <div className="error">{error}</div>}
        <button className="btn primary" disabled={busy} type="submit">{busy ? 'Lütfen bekleyin…' : setupMode ? 'Hesabı oluştur ve giriş yap' : needCode ? 'Doğrula' : 'Giriş yap'}</button>
      </form>
    </div>
  );
}
