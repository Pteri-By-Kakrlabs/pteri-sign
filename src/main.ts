import { createHash, timingSafeEqual } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { NestFactory } from '@nestjs/core';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import type { NextFunction, Request, Response } from 'express';
import { AppModule } from './app.module';

const envPath = join(process.cwd(), '.env');
if (existsSync(envPath)) {
  process.loadEnvFile(envPath);
}

const SWAGGER_PATH_PATTERN = /^\/docs(?:\/|(?:-json|-yaml)?(?:\/|$))/i;

function secureEqual(left: string, right: string): boolean {
  const leftHash = createHash('sha256').update(left).digest();
  const rightHash = createHash('sha256').update(right).digest();
  return timingSafeEqual(leftHash, rightHash);
}

function readBasicAuth(
  header: string | undefined,
): { user: string; password: string } | null {
  if (!header?.startsWith('Basic ')) {
    return null;
  }

  const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  if (separator === -1) {
    return null;
  }

  return {
    user: decoded.slice(0, separator),
    password: decoded.slice(separator + 1),
  };
}

function requireSwaggerAuth(user: string, password: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!SWAGGER_PATH_PATTERN.test(req.path)) {
      next();
      return;
    }

    res.setHeader('Cache-Control', 'no-store');

    const credentials = readBasicAuth(req.headers.authorization);
    if (credentials) {
      const userMatches = secureEqual(credentials.user, user);
      const passwordMatches = secureEqual(credentials.password, password);
      if (userMatches && passwordMatches) {
        next();
        return;
      }
    }

    res.setHeader(
      'WWW-Authenticate',
      'Basic realm="Pteri-Sign docs", charset="UTF-8"',
    );
    res.status(401).send('Unauthorized');
  };
}

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  const swaggerEnabled =
    process.env.SWAGGER === 'on' ||
    (process.env.NODE_ENV !== 'production' && process.env.SWAGGER !== 'off');

  if (swaggerEnabled) {
    const user = process.env.SWAGGER_USER;
    const password = process.env.SWAGGER_PASSWORD;

    if (!user || !password) {
      throw new Error(
        'SWAGGER_USER and SWAGGER_PASSWORD must be set when Swagger is enabled',
      );
    }

    app.use(requireSwaggerAuth(user, password));

    const config = new DocumentBuilder()
      .setTitle('Pteri-Sign')
      .setDescription(
        'Stateless, decentralized message verification (Ed25519, BIP39 wallets). ' +
          'The server never holds keys; signing happens on the user’s device.',
      )
      .setVersion('0.0.1')
      .build();
    SwaggerModule.setup('docs', app, SwaggerModule.createDocument(app, config));
  }

  await app.listen(process.env.PORT ?? 3000);
}
void bootstrap();
