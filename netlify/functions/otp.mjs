// Emails a 6-digit reset code. Keys and the recovery address live only in Netlify environment variables.
import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';

const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const sign = (key, exp, code) => createHmac('sha256', key).update(`mission2027-otp|${exp}|${code}`).digest('hex');

export default async (req) => {
  if (req.method !== 'POST') return reply(405, { error: 'Not allowed.' });
  const key = process.env.RESEND_API_KEY, owner = (process.env.RESET_EMAIL || '').trim().toLowerCase();
  if (!key || !owner) return reply(503, { error: 'Email reset is not set up yet.' });
  let body = {};
  try { body = await req.json(); } catch { return reply(400, { error: 'Bad request.' }); }

  if (body?.action === 'send') {
    if (String(body.email || '').trim().toLowerCase() !== owner) return reply(403, { error: 'That is not your recovery email.' });
    const code = String(randomInt(0, 1000000)).padStart(6, '0'), exp = Date.now() + 10 * 60 * 1000;
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({ from: 'MISSION2027 <onboarding@resend.dev>', to: [owner], subject: 'MISSION2027 reset code', text: `Your code is ${code}. It works for 10 minutes.\n\nIf you did not ask for it, ignore this email.` }),
    });
    if (!r.ok) return reply(502, { error: 'The email could not be sent. Try again later.' });
    return reply(200, { token: `${exp}.${sign(key, exp, code)}` });
  }

  if (body?.action === 'verify') {
    const [exp, mac = ''] = String(body.token || '').split('.');
    if (!(Number(exp) > Date.now())) return reply(410, { error: 'That code has expired. Ask for a new one.' });
    const good = Buffer.from(sign(key, exp, String(body.code || '').trim())), got = Buffer.from(mac);
    if (good.length !== got.length || !timingSafeEqual(good, got)) return reply(401, { error: 'Wrong code.' });
    return reply(200, { ok: true });
  }
  return reply(400, { error: 'Bad request.' });
};
