const crypto = require('crypto');

module.exports = (req, res) => {
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }
  if (req.method !== 'POST') {
    return res.status(405).json({ success: false, message: 'Method not allowed' });
  }

  const { email, otp, otpToken } = req.body || {};
  if (!email || !otp || !otpToken || !otpToken.includes('.')) {
    return res.status(400).json({ success: false, message: 'Invalid or missing OTP details.' });
  }

  const secret = process.env.SESSION_SECRET || process.env.EDIT_PASSWORD || process.env.SMTP_PASS;
  if (!secret) {
    return res.status(500).json({ success: false, message: 'Server not configured.' });
  }

  const [data, sig] = otpToken.split('.');
  const expectedSig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);

  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return res.status(401).json({ success: false, message: 'Invalid OTP token.' });
  }

  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (Date.now() > payload.exp) {
      return res.status(401).json({ success: false, message: 'OTP expired. Please request a new one.' });
    }
    if (payload.email !== email.toLowerCase().trim() || payload.otp !== String(otp).trim()) {
      return res.status(401).json({ success: false, message: 'Incorrect OTP.' });
    }
    return res.status(200).json({ success: true, message: 'Email verified successfully!' });
  } catch {
    return res.status(400).json({ success: false, message: 'Malformed OTP token.' });
  }
};
