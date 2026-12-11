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

  const { email, purpose } = req.body || {};
  if (!email || typeof email !== 'string' || !email.includes('@')) {
    return res.status(400).json({ success: false, message: 'Valid email is required.' });
  }

  const templates = {
    login: {
      subject: 'Login Verification OTP - USAME',
      heading: 'Login Verification Code',
      desc: 'Use the following 6-digit OTP to verify your login to <strong>Uttarakhand State Authority for Minority Education</strong>:',
    },
    reset: {
      subject: 'Password Reset OTP - USAME',
      heading: 'Reset Your Password',
      desc: 'We received a request to reset your password for <strong>Uttarakhand State Authority for Minority Education</strong>. Use the following OTP to set a new password:',
    },
    register: {
      subject: 'Verify Your Email Address - USAME',
      heading: 'Verify Your Email Address',
      desc: 'Verify your email to finish signing up with <strong>Uttarakhand State Authority for Minority Education</strong>. Use the following verification code:',
    },
  };
  const tpl = templates[purpose] || templates.register;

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

    const htmlBody = `
      <div style="background:#f3f4f6; padding:30px 15px; font-family:Arial, sans-serif;">
        <div style="max-width:520px; margin:0 auto; background:#ffffff; border-radius:8px; overflow:hidden; box-shadow:0 4px 12px rgba(0,0,0,0.08);">
          <div style="background:#005a4e; padding:22px 20px; text-align:center; color:#ffffff;">
            <div style="font-size:16px; font-weight:700; letter-spacing:0.3px;">Uttarakhand State Authority for Minority Education</div>
          </div>
          <div style="padding:28px 24px; text-align:center; color:#1f2937;">
            <img src="https://usame.vercel.app/logo.jpeg" alt="USAME" style="height:56px; width:auto; margin-bottom:12px;">
            <h2 style="margin:0 0 18px 0; font-size:20px; font-weight:700; color:#111827;">${tpl.heading}</h2>
            <hr style="border:none; border-top:1px solid #e5e7eb; margin:16px 0 22px 0;">
            <p style="margin:0 0 18px 0; font-size:14px; color:#4b5563; line-height:1.6;">
              ${tpl.desc}
            </p>
            <div style="font-size:32px; font-weight:800; letter-spacing:6px; color:#005a4e; margin:18px 0;">${otp}</div>
            <p style="margin:14px 0 0 0; font-size:13px; color:#6b7280;">
              This verification code is valid for 10 minutes.
            </p>
          </div>
          <div style="background:#f9fafb; padding:14px 20px; text-align:center; font-size:12px; color:#6b7280; border-top:1px solid #e5e7eb;">
            For any further queries, visit <a href="https://usame.uk.gov.in/" style="color:#005a4e; text-decoration:none; font-weight:600;">usame.uk.gov.in</a>
          </div>
        </div>
      </div>
    `;

    await transporter.sendMail({
      from: `"Uttarakhand State Authority for Minority Education" <${smtpUser}>`,
      to: email.trim(),
      subject: tpl.subject,
      text: `Your 6-digit OTP for Uttarakhand State Authority for Minority Education is: ${otp}\n\nThis OTP is valid for 10 minutes.`,
      html: htmlBody,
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
