'use strict';
// Files are AES-256-GCM encrypted. The key is made from the password with PBKDF2-SHA-256.
(async () => {
  const $ = id => document.getElementById(id), form = document.querySelector('#lock form'), btn = form.querySelector('button'), say = t => { $('msg').textContent = t; };
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)), KEY = 'family-site-key';
  if (!window.crypto?.subtle) { say('Questo browser non riesce ad aprire il sito. Usa un browser aggiornato e un indirizzo https.'); btn.disabled = true; return; }
  let meta;
  try { const r = await fetch('lock.json', { cache: 'no-store' }); if (!r.ok) throw 0; meta = await r.json(); } catch { say('Il sito non si è caricato. Controlla la connessione e ricarica la pagina.'); btn.disabled = true; return; }
  const net = window.fetch.bind(window);
  const open = async (key, name) => {
    const r = await net(meta.files[name] + '?v=' + meta.build); if (!r.ok) throw new Error('network');
    const d = new Uint8Array(await r.arrayBuffer());
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: d.subarray(0, 12), additionalData: new TextEncoder().encode(name) }, key, d.subarray(12));
  };
  const text = async (key, name) => new TextDecoder().decode(await open(key, name));
  const load = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  const start = async key => {
    const [body, data, app] = await Promise.all(['body.html', 'data.js', 'app.js'].map(n => text(key, n)));
    window.fetch = (u, o) => typeof u === 'string' && meta.files[u] ? open(key, u).then(b => new Response(b)) : net(u, o);
    $('lock').remove(); const s = $('site'); s.outerHTML = body; document.title = (body.match(/data-title="([^"]+)"/) || [, 'Sito di famiglia'])[1];
    for (const code of [data, app]) { const e = document.createElement('script'); e.textContent = code; document.body.append(e); }
  };
  try { const k = localStorage.getItem(KEY); if (k) { say('Apro il sito…'); btn.disabled = true; await start(await load(b64(k))); return; } } catch (e) { if (e.message !== 'network') localStorage.removeItem(KEY); say(''); }
  btn.disabled = false;
  $('see').onchange = e => { $('pw').type = e.target.checked ? 'text' : 'password'; };
  form.onsubmit = async ev => {
    ev.preventDefault(); btn.disabled = true; say('Apro il sito…');
    try {
      const base = await crypto.subtle.importKey('raw', new TextEncoder().encode($('pw').value.normalize('NFC').trim()), 'PBKDF2', false, ['deriveBits']);
      const raw = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(meta.salt), iterations: meta.iterations }, base, 256);
      const keep = $('keep').checked; await start(await load(raw));
      if (keep) try { localStorage.setItem(KEY, btoa(String.fromCharCode(...new Uint8Array(raw)))); } catch {}
    } catch (e) {
      btn.disabled = false; say(e.name === 'OperationError' ? 'La password non è giusta. Riprova.' : 'Il sito non si è caricato. Controlla la connessione e riprova.'); $('pw')?.focus();
    }
  };
})();
