import express, { Request, Response, NextFunction } from 'express';
import jwt, { JwtPayload } from 'jsonwebtoken';
import jwksRsa from 'jwks-rsa';
import cors from 'cors';
import axios from 'axios';
import * as dotenv from 'dotenv';
import { config } from 'dotenv';

config(); //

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
app.post('/send-message', validateJwt, async (req: AuthRequest, res: Response) => {
try {
    const apiKey:  string | undefined = process.env.GROK_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ message: 'API key not configured' });
    }

    const targetUrl = 'https://api.x.ai/v1/chat/completions'; // Replace with your protected API URL
    const response = await axios.post(targetUrl, req.body,{
      headers: {
        Authorization: 'Bearer ' + apiKey, // Use API key in a custom header
      },
    });

    res.json(
      response.data
    );
  } catch (error: any) {
    if (error.response) {
      console.log('Error response from target API:', error.response);
      return res.status(error.response.status).json({ message: error.response.data.message || 'Proxy error' });
    }
    console.error('Error proxying request:', error.message);
    res.status(500).json({ message: 'Internal server error'  });
  }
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