const crypto = require('crypto');

const SESSION_DURATION_MS = 10 * 60 * 1000; // 10 minutes

function createToken(secret) {
  const payload = {
    iat: Date.now(),
    exp: Date.now() + SESSION_DURATION_MS,
  };
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  return { token: `${data}.${sig}`, expiresAt: payload.exp };
}

module.exports = (req, res) => {
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ success: false, error: 'Method not allowed' });
  }

  const editPassword = process.env.EDIT_PASSWORD;
  if (!editPassword) {
    return res.status(500).json({ success: false, error: 'Server not configured' });
  }

  const { password } = req.body || {};
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ success: false, error: 'Password is required' });
  }

  const inputBuf = Buffer.from(password);
  const expectedBuf = Buffer.from(editPassword);
  const isMatch =
    inputBuf.length === expectedBuf.length &&
    crypto.timingSafeEqual(inputBuf, expectedBuf);

  if (!isMatch) {
    return res.status(401).json({ success: false, error: 'Invalid password' });
  }

  const secret = process.env.SESSION_SECRET || editPassword;
  const { token, expiresAt } = createToken(secret);

  return res.status(200).json({
    success: true,
    token,
    expiresAt,
    expiresInSeconds: 600,
  });
};
