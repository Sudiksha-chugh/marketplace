import { Request, Response, NextFunction } from 'express';
import { verifyToken, TokenPayload } from '../utils/jwt';

// Express doesn't know about our custom "user" field on Request by default,
// so we extend its type. This is what makes `req.user` type-safe and
// autocomplete-able everywhere downstream.
declare global {
  namespace Express {
    interface Request {
      user?: TokenPayload;
    }
  }
}

export function authenticate(req: Request, res: Response, next: NextFunction) {
  // Expect header format: "Authorization: Bearer <token>"
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const token = authHeader.split(' ')[1]; // strip "Bearer "

  try {
    const payload = verifyToken(token);
    req.user = payload; // attach decoded user info to the request
    next(); // proceed to the actual route handler
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// A second middleware, used AFTER authenticate, to restrict by role.
// Usage: router.post('/products', authenticate, requireRole('SELLER'), handler)
export function requireRole(...allowedRoles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}