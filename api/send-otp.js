const crypto = require('crypto');
const nodemailer = require('nodemailer');

const OTP_EXPIRY_MS = 10 * 60 * 1000; // 10 minutes

function signOtpToken(email, otp, secret) {
  const payload = {
    email: email.toLowerCase().trim(),
    otp: String(otp),
    exp: Date.now() + OTP_EXPIRY_MS,
  };
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  return `${data}.${sig}`;
}

module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }
  if (req.method !== 'POST') {
    return res.status(405).json({ success: false, message: 'Method not allowed' });
  }

  const { email } = req.body || {};
  if (!email || typeof email !== 'string' || !email.includes('@')) {
    return res.status(400).json({ success: false, message: 'Valid email is required.' });
  }

  const smtpUser = process.env.SMTP_USER;
  const smtpPass = process.env.SMTP_PASS;
  if (!smtpUser || !smtpPass) {
    return res.status(500).json({ success: false, message: 'SMTP not configured on server.' });
  }

  const otp = Math.floor(100000 + Math.random() * 900000);
  const secret = process.env.SESSION_SECRET || process.env.EDIT_PASSWORD || smtpPass;
  const otpToken = signOtpToken(email, otp, secret);

  try {
    const transporter = nodemailer.createTransport({
      service: 'gmail',
      auth: { user: smtpUser, pass: smtpPass },
    });

    await transporter.sendMail({
      from: `"USAME Uttarakhand" <${smtpUser}>`,
      to: email.trim(),
      subject: 'USAME Registration Email OTP Verification',
      text: `Your 6-digit OTP for USAME registration is: ${otp}\n\nThis OTP is valid for 10 minutes.`,
    });

    return res.status(200).json({
      success: true,
      message: `OTP sent to ${email.trim()}`,
      otpToken,
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      message: 'Failed to send OTP email: ' + (err.message || 'SMTP error'),
    });
  }
};
