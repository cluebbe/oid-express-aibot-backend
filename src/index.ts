import express, { Request, Response, NextFunction } from 'express';
import jwt, { JwtPayload } from 'jsonwebtoken';
import jwksRsa from 'jwks-rsa';
import cors from 'cors';

// Extend Express Request interface to include user property
interface AuthRequest extends Request {
  user?: JwtPayload | string;
}



const app = express();
const port = 3000;

// JWKS client configuration
const jwksClient = jwksRsa({
  cache: true,
  rateLimit: true,
  jwksRequestsPerMinute: 5,
  jwksUri: 'http://localhost:8080/realms/mydemo/protocol/openid-connect/certs'
});

app.use(cors()); // Enable CORS for all routes

// Middleware to parse JSON bodies
app.use(express.json());

// Function to get the signing key
function getKey(header: jwt.JwtHeader, callback: (err: Error | null, key?: string) => void): void {
  jwksClient.getSigningKey(header.kid, (err, key) => {
    if (err) {
      callback(err);
    } else {
      const signingKey = key?.getPublicKey();
      callback(null, signingKey);
    }
  });
}

// Middleware for local JWT validation
const validateJwt = async (req: AuthRequest, res: Response, next: NextFunction): Promise<void> => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'No token provided' });
    return;
  }

  const token = authHeader.split(' ')[1];

  try {
    // Decode token to get issuer and audience
    const decoded = jwt.decode(token, { complete: true }) as jwt.Jwt | null;

    if (!decoded) {
      res.status(401).json({ error: 'Invalid token' });
      return;
    }

    // Verify token
    const options: jwt.VerifyOptions = {
      algorithms: ['RS256'],
      issuer: 'http://localhost:8080/realms/mydemo',
      ignoreExpiration: false
    };

    jwt.verify(token, getKey, options, (err, verified) => {
      if (err) {
        res.status(401).json({ error: 'Token verification failed', details: err.message });
        return;
      }

      // Store verified token claims in request
      req.user = verified;
      next();
    });
  } catch (error) {
    res.status(401).json({ error: 'Token processing error', details: (error as Error).message });
  }
};

// Protected route
app.get('/api/protected', validateJwt, (req: AuthRequest, res: Response) => {
  res.json({
    message: 'Access granted to protected resource',
    user: req.user
  });
});

// Public route
app.get('/', (req: Request, res: Response) => {
  res.json({ message: 'Public endpoint' });
});

// Error handling
app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error' });
});

// Start server
app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}`);
});