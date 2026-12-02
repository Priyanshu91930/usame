const crypto = require('crypto');

function verifyToken(token, secret) {
  if (!token || typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, error: 'Invalid token format' };
  }

  const [data, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', secret).update(data).digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return { valid: false, error: 'Invalid token signature' };
  }

  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    const remainingMs = payload.exp - Date.now();
    if (remainingMs <= 0) {
      return { valid: false, error: 'Session expired' };
    }
    return {
      valid: true,
      expiresAt: payload.exp,
      remainingSeconds: Math.ceil(remainingMs / 1000),
    };
  } catch {
    return { valid: false, error: 'Malformed token' };
  }
}

module.exports = (req, res) => {
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const editPassword = process.env.EDIT_PASSWORD;
  if (!editPassword) {
    return res.status(500).json({ valid: false, error: 'Server not configured' });
  }

  const authHeader = req.headers.authorization || '';
  const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const token = bearerToken || (req.body && req.body.token);

  const secret = process.env.SESSION_SECRET || editPassword;
  const result = verifyToken(token, secret);

  return res.status(result.valid ? 200 : 401).json(result);
};
