import jwt from 'jsonwebtoken';

const JWT_SECRET = process.env.JWT_SECRET as string;

// The "payload" is what we embed inside the token — keep it minimal.
// Never put passwords or sensitive data in a JWT: it's base64-encoded,
// NOT encrypted, so anyone can decode and read it (they just can't
// forge a valid signature without the secret).
export interface TokenPayload {
  userId: string;
  role: string;
}

export function signToken(payload: TokenPayload): string {
  // expiresIn: token becomes invalid after 7 days, forcing re-login.
  // Shorter-lived tokens are more secure; 7d is a reasonable dev default.
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
}

export function verifyToken(token: string): TokenPayload {
  // Throws an error if the token is invalid or expired —
  // we'll catch that in the middleware.
  return jwt.verify(token, JWT_SECRET) as TokenPayload;
}