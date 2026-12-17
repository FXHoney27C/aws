import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 3000);
const IS_PROD = process.env.NODE_ENV === 'production';
const MAX_POST_LENGTH = 140;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const CODE_TTL_MS = 15 * 60 * 1000;
const MAX_CODE_ATTEMPTS = 5;
const MAX_SSE_PER_USER = 10;

interface UserRecord {
  userId: string;
  email: string;
  passwordSalt: string;
  passwordHash: string;
  verified: boolean;
  verificationCode: string | null;
  verificationExpiresAt: number;
  verificationAttempts: number;
  createdAt: string;
}

interface SessionRecord {
  userId: string;
  email: string;
  expiresAt: number;
}

interface PostRecord {
  id: string;
  content: string;
  authorEmail: string;
  owner: string;
  createdAt: string;
  updatedAt: string;
}

interface LikeRecord {
  id: string;
  postId: string;
  owner: string;
  createdAt: string;
}

interface AuthedRequest extends Request {
  user?: {
    userId: string;
    email: string;
    username: string;
  };
  tokenHash?: string;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

const usersByEmail = new Map<string, UserRecord>();
const sessionsByHash = new Map<string, SessionRecord>();
const posts = new Map<string, PostRecord>();
const likes = new Map<string, LikeRecord>();
const sseClients = new Set<{ userId: string; res: Response }>();
const rateBuckets = new Map<string, RateBucket>();

// Seed initial showcase posts from sample festival authors so builders immediately see
// a live wall and can test liking and row-level ownership (no password-bearing accounts seeded).
function seedInitialWall(): void {
  const now = Date.now();
  const seededPosts: PostRecord[] = [
    {
      id: 'post-seed-1',
      content: 'Built a solar-powered ESP32 air quality monitor that logs PM2.5 readings to DynamoDB every minute.',
      authorEmail: 'ananya.rao@techfest.dev',
      owner: 'sample-author-ananya',
      createdAt: new Date(now - 42 * 60 * 1000).toISOString(),
      updatedAt: new Date(now - 42 * 60 * 1000).toISOString(),
    },
    {
      id: 'post-seed-2',
      content: 'Shipped a live shuttle tracker for campus hostels with offline timetable caching and 2-tap stop search.',
      authorEmail: 'dev.kulkarni@techfest.dev',
      owner: 'sample-author-dev',
      createdAt: new Date(now - 29 * 60 * 1000).toISOString(),
      updatedAt: new Date(now - 29 * 60 * 1000).toISOString(),
    },
    {
      id: 'post-seed-3',
      content: 'Trained a compact finger-spelling classifier running directly in the browser via WebAssembly at 30 FPS.',
      authorEmail: 'meera.nair@techfest.dev',
      owner: 'sample-author-meera',
      createdAt: new Date(now - 18 * 60 * 1000).toISOString(),
      updatedAt: new Date(now - 18 * 60 * 1000).toISOString(),
    },
    {
      id: 'post-seed-4',
      content: 'Wired up an automated PCB trace verifier that flags missing pull-up resistors straight from KiCad exports.',
      authorEmail: 'rohan.sen@techfest.dev',
      owner: 'sample-author-rohan',
      createdAt: new Date(now - 9 * 60 * 1000).toISOString(),
      updatedAt: new Date(now - 9 * 60 * 1000).toISOString(),
    },
    {
      id: 'post-seed-5',
      content: 'Created a zero-latency shared whiteboard for robotics teams to sketch autonomous path waypoints.',
      authorEmail: 'tara.menon@techfest.dev',
      owner: 'sample-author-tara',
      createdAt: new Date(now - 3 * 60 * 1000).toISOString(),
      updatedAt: new Date(now - 3 * 60 * 1000).toISOString(),
    },
  ];

  for (const post of seededPosts) {
    posts.set(post.id, post);
  }

  const seededLikes: Array<[string, string]> = [
    ['post-seed-1', 'sample-author-dev'],
    ['post-seed-1', 'sample-author-meera'],
    ['post-seed-1', 'sample-author-tara'],
    ['post-seed-2', 'sample-author-ananya'],
    ['post-seed-3', 'sample-author-ananya'],
    ['post-seed-3', 'sample-author-dev'],
    ['post-seed-3', 'sample-author-rohan'],
    ['post-seed-3', 'sample-author-tara'],
    ['post-seed-4', 'sample-author-meera'],
    ['post-seed-5', 'sample-author-ananya'],
    ['post-seed-5', 'sample-author-rohan'],
  ];

  for (const [postId, owner] of seededLikes) {
    const id = `${postId}#${owner}`;
    likes.set(id, { id, postId, owner, createdAt: new Date(now - 2 * 60 * 1000).toISOString() });
  }
}

seedInitialWall();

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function hashPassword(password: string, salt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey.toString('hex'));
    });
  });
}

async function verifyPassword(password: string, salt: string, expectedHex: string): Promise<boolean> {
  const actualHex = await hashPassword(password, salt);
  const a = Buffer.from(actualHex, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function safeEqualStrings(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().toLowerCase();
  if (cleaned.length < 3 || cleaned.length > 254) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)) return null;
  return cleaned;
}

function validatePassword(raw: unknown): string | null {
  if (typeof raw !== 'string') return 'Password is required.';
  if (raw.length < 8) return 'Password must be at least 8 characters.';
  if (raw.length > 128) return 'Password must be 128 characters or fewer.';
  if (!/[a-z]/.test(raw)) return 'Password must include a lowercase letter.';
  if (!/[A-Z]/.test(raw)) return 'Password must include an uppercase letter.';
  if (!/[0-9]/.test(raw)) return 'Password must include a number.';
  if (!/[^A-Za-z0-9]/.test(raw)) return 'Password must include a symbol.';
  return null;
}

function generateVerificationCode(): string {
  return crypto.randomInt(100000, 1000000).toString();
}

function createSession(user: UserRecord): string {
  const token = crypto.randomBytes(32).toString('base64url');
  const digest = hashToken(token);
  sessionsByHash.set(digest, {
    userId: user.userId,
    email: user.email,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return token;
}

function authRateLimit(req: Request, res: Response, next: NextFunction): void {
  const key = req.ip ?? 'unknown';
  const now = Date.now();
  const existing = rateBuckets.get(key);
  if (!existing || existing.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
    next();
    return;
  }
  if (existing.count >= 40) {
    res.status(429).json({ error: 'Too many requests. Please wait a minute and try again.' });
    return;
  }
  existing.count += 1;
  next();
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Sign in required.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  if (!token || token.length > 256) {
    res.status(401).json({ error: 'Invalid session token.' });
    return;
  }
  const digest = hashToken(token);
  const session = sessionsByHash.get(digest);
  if (!session || session.expiresAt <= Date.now()) {
    sessionsByHash.delete(digest);
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
    return;
  }
  req.user = {
    userId: session.userId,
    email: session.email,
    username: session.email,
  };
  req.tokenHash = digest;
  next();
}

function getSnapshot(): { posts: PostRecord[]; likes: LikeRecord[] } {
  const sortedPosts = Array.from(posts.values()).sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
  );
  return {
    posts: sortedPosts,
    likes: Array.from(likes.values()),
  };
}

function broadcastSnapshot(): void {
  const payload = `event: snapshot\ndata: ${JSON.stringify(getSnapshot())}\n\n`;
  for (const client of sseClients) {
    try {
      client.res.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '16kb' }));

  // Auth routes (emulates Amazon Cognito email + password + 6-digit verification code for local preview)
  app.post('/api/auth/signup', authRateLimit, async (req: Request, res: Response) => {
    try {
      const body = req.body as Record<string, unknown> | undefined;
      const email = normalizeEmail(body?.email);
      if (!email) {
        res.status(400).json({ error: 'Enter a valid email address.' });
        return;
      }
      const passwordError = validatePassword(body?.password);
      if (passwordError) {
        res.status(400).json({ error: passwordError });
        return;
      }
      const existing = usersByEmail.get(email);
      if (existing) {
        res.status(409).json({ error: 'An account with this email already exists. Try signing in.' });
        return;
      }

      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = await hashPassword(body!.password as string, salt);
      const code = generateVerificationCode();

      const user: UserRecord = {
        userId: crypto.randomUUID(),
        email,
        passwordSalt: salt,
        passwordHash,
        verified: false,
        verificationCode: code,
        verificationExpiresAt: Date.now() + CODE_TTL_MS,
        verificationAttempts: 0,
        createdAt: new Date().toISOString(),
      };
      usersByEmail.set(email, user);

      res.status(201).json({
        needsVerification: true,
        email,
        // Local preview has no outbound email server; AWS Cognito emails this code once deployed.
        previewVerificationCode: code,
      });
    } catch {
      res.status(500).json({ error: 'Could not create account. Please try again.' });
    }
  });

  app.post('/api/auth/confirm', authRateLimit, (req: Request, res: Response) => {
    const body = req.body as Record<string, unknown> | undefined;
    const email = normalizeEmail(body?.email);
    const code = typeof body?.code === 'string' ? body.code.trim() : '';

    if (!email || !/^\d{6}$/.test(code)) {
      res.status(400).json({ error: 'Enter the 6-digit verification code.' });
      return;
    }

    const user = usersByEmail.get(email);
    if (!user || user.verified) {
      res.status(400).json({ error: 'Account not awaiting verification.' });
      return;
    }
    if (!user.verificationCode || user.verificationExpiresAt <= Date.now()) {
      res.status(400).json({ error: 'Verification code expired. Request a new code.' });
      return;
    }
    if (user.verificationAttempts >= MAX_CODE_ATTEMPTS) {
      res.status(429).json({ error: 'Too many invalid attempts. Request a new code.' });
      return;
    }
    if (!safeEqualStrings(code, user.verificationCode)) {
      user.verificationAttempts += 1;
      res.status(400).json({ error: 'Incorrect verification code.' });
      return;
    }

    user.verified = true;
    user.verificationCode = null;
    user.verificationAttempts = 0;

    const token = createSession(user);
    res.json({
      token,
      user: { userId: user.userId, email: user.email, username: user.email },
    });
  });

  app.post('/api/auth/resend', authRateLimit, (req: Request, res: Response) => {
    const body = req.body as Record<string, unknown> | undefined;
    const email = normalizeEmail(body?.email);
    if (!email) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    const user = usersByEmail.get(email);
    if (!user || user.verified) {
      res.status(400).json({ error: 'No unverified account found for this email.' });
      return;
    }
    const code = generateVerificationCode();
    user.verificationCode = code;
    user.verificationExpiresAt = Date.now() + CODE_TTL_MS;
    user.verificationAttempts = 0;
    res.json({ previewVerificationCode: code });
  });

  app.post('/api/auth/signin', authRateLimit, async (req: Request, res: Response) => {
    try {
      const body = req.body as Record<string, unknown> | undefined;
      const email = normalizeEmail(body?.email);
      const password = typeof body?.password === 'string' ? body.password : '';

      if (!email || !password) {
        res.status(400).json({ error: 'Enter both email and password.' });
        return;
      }

      const user = usersByEmail.get(email);
      if (!user) {
        res.status(401).json({ error: 'Incorrect email or password.' });
        return;
      }
      const valid = await verifyPassword(password, user.passwordSalt, user.passwordHash);
      if (!valid) {
        res.status(401).json({ error: 'Incorrect email or password.' });
        return;
      }
      if (!user.verified) {
        const code = generateVerificationCode();
        user.verificationCode = code;
        user.verificationExpiresAt = Date.now() + CODE_TTL_MS;
        user.verificationAttempts = 0;
        res.status(403).json({
          error: 'Please verify your email before signing in.',
          needsVerification: true,
          email: user.email,
          previewVerificationCode: code,
        });
        return;
      }

      const token = createSession(user);
      res.json({
        token,
        user: { userId: user.userId, email: user.email, username: user.email },
      });
    } catch {
      res.status(500).json({ error: 'Could not sign in. Please try again.' });
    }
  });

  app.post('/api/auth/signout', requireAuth, (req: AuthedRequest, res: Response) => {
    if (req.tokenHash) {
      sessionsByHash.delete(req.tokenHash);
    }
    res.status(204).end();
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res: Response) => {
    res.json({ user: req.user });
  });

  // Protected data routes (enforce allow.owner() + allow.authenticated().to(['read']))
  app.get('/api/wall', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json(getSnapshot());
  });

  app.get('/api/events', requireAuth, (req: AuthedRequest, res: Response) => {
    const userId = req.user!.userId;
    let countForUser = 0;
    for (const c of sseClients) {
      if (c.userId === userId) countForUser += 1;
    }
    if (countForUser >= MAX_SSE_PER_USER) {
      res.status(429).json({ error: 'Too many open live connections.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const client = { userId, res };
    sseClients.add(client);
    res.write(`event: snapshot\ndata: ${JSON.stringify(getSnapshot())}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(': keep-alive\n\n');
      } catch {
        clearInterval(keepAlive);
        sseClients.delete(client);
      }
    }, 25_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(client);
    });
  });

  app.post('/api/posts', requireAuth, (req: AuthedRequest, res: Response) => {
    const body = req.body as Record<string, unknown> | undefined;
    if (typeof body?.content !== 'string') {
      res.status(400).json({ error: 'Post content is required.' });
      return;
    }
    const content = body.content.trim();
    if (content.length === 0) {
      res.status(400).json({ error: 'Write one line about what you built.' });
      return;
    }
    if (content.length > MAX_POST_LENGTH) {
      res.status(400).json({ error: `Post must be ${MAX_POST_LENGTH} characters or fewer.` });
      return;
    }

    const now = new Date().toISOString();
    const post: PostRecord = {
      id: crypto.randomUUID(),
      content,
      // Always derive owner and authorEmail from the verified server session
      authorEmail: req.user!.email,
      owner: req.user!.userId,
      createdAt: now,
      updatedAt: now,
    };
    posts.set(post.id, post);
    broadcastSnapshot();
    res.status(201).json({ post });
  });

  app.patch('/api/posts/:id', requireAuth, (req: AuthedRequest, res: Response) => {
    const id = req.params.id;
    const existing = posts.get(id);
    if (!existing) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    if (existing.owner !== req.user!.userId) {
      res.status(403).json({
        error: 'Unauthorized: only the owner of this post can update it.',
      });
      return;
    }

    const body = req.body as Record<string, unknown> | undefined;
    if (typeof body?.content !== 'string') {
      res.status(400).json({ error: 'Post content is required.' });
      return;
    }
    const content = body.content.trim();
    if (content.length === 0) {
      res.status(400).json({ error: 'Post cannot be empty.' });
      return;
    }
    if (content.length > MAX_POST_LENGTH) {
      res.status(400).json({ error: `Post must be ${MAX_POST_LENGTH} characters or fewer.` });
      return;
    }

    const updated: PostRecord = {
      ...existing,
      content,
      updatedAt: new Date().toISOString(),
    };
    posts.set(id, updated);
    broadcastSnapshot();
    res.json({ post: updated });
  });

  app.delete('/api/posts/:id', requireAuth, (req: AuthedRequest, res: Response) => {
    const id = req.params.id;
    const existing = posts.get(id);
    if (!existing) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    if (existing.owner !== req.user!.userId) {
      res.status(403).json({
        error: 'Unauthorized: only the owner of this post can delete it.',
      });
      return;
    }

    posts.delete(id);
    for (const [likeId, like] of likes.entries()) {
      if (like.postId === id) likes.delete(likeId);
    }
    broadcastSnapshot();
    res.status(204).end();
  });

  // Separate Like model routes (unique postId#owner, never mutates Post)
  app.post('/api/posts/:id/like', requireAuth, (req: AuthedRequest, res: Response) => {
    const postId = req.params.id;
    if (!posts.has(postId)) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    const owner = req.user!.userId;
    const likeId = `${postId}#${owner}`;
    if (likes.has(likeId)) {
      res.status(409).json({ error: 'You have already liked this post.' });
      return;
    }
    const like: LikeRecord = {
      id: likeId,
      postId,
      owner,
      createdAt: new Date().toISOString(),
    };
    likes.set(likeId, like);
    broadcastSnapshot();
    res.status(201).json({ like });
  });

  app.delete('/api/posts/:id/like', requireAuth, (req: AuthedRequest, res: Response) => {
    const postId = req.params.id;
    const owner = req.user!.userId;
    const likeId = `${postId}#${owner}`;
    const existing = likes.get(likeId);
    if (!existing) {
      res.status(404).json({ error: 'Like not found.' });
      return;
    }
    if (existing.owner !== owner) {
      res.status(403).json({ error: 'Unauthorized: you can only remove your own like.' });
      return;
    }
    likes.delete(likeId);
    broadcastSnapshot();
    res.status(204).end();
  });

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  // Periodic cleanup of expired sessions and stale rate buckets
  setInterval(() => {
    const now = Date.now();
    for (const [digest, session] of sessionsByHash.entries()) {
      if (session.expiresAt <= now) sessionsByHash.delete(digest);
    }
    for (const [ip, bucket] of rateBuckets.entries()) {
      if (bucket.resetAt <= now) rateBuckets.delete(ip);
    }
  }, 5 * 60 * 1000).unref();

  if (IS_PROD && fs.existsSync(path.join(__dirname, 'dist', 'index.html'))) {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, host: '0.0.0.0', port: PORT },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Techfest Swag Wall server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
