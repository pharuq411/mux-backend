import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, UnauthorizedException } from '@nestjs/common';
import * as request from 'supertest';
import { ConfigModule } from '@nestjs/config';
import { CronSecretGuard } from '../src/common/cron/cron-secret.guard';
import { Controller, Post, UseGuards } from '@nestjs/common';

/**
 * E2E test for CronSecretGuard to verify fail-closed auth on cron endpoints.
 * Tests the guard behavior in a running NestJS application context.
 */

@Controller('test-cron')
@UseGuards(CronSecretGuard)
class TestCronController {
  @Post('endpoint')
  testEndpoint() {
    return { success: true };
  }
}

describe('CronSecretGuard E2E', () => {
  let app: INestApplication;

  beforeEach(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          envFilePath: '.env.test',
          // Set defaults for testing
          load: [
            () => ({
              CRON_SECRET: 'test-secret-from-env-12345',
            }),
          ],
        }),
      ],
      controllers: [TestCronController],
      providers: [CronSecretGuard],
    }).compile();

    app = moduleFixture.createNestApplication();
    await app.init();
  });

  afterEach(async () => {
    await app.close();
  });

  describe('POST /test-cron/endpoint', () => {
    it('should return 401 when X-Cron-Secret header is missing', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .send({});

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('X-Cron-Secret header is required');
    });

    it('should return 401 when X-Cron-Secret header is empty', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', '')
        .send({});

      expect(response.status).toBe(401);
    });

    it('should return 401 when X-Cron-Secret header value is invalid', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', 'wrong-secret')
        .send({});

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Invalid cron secret');
    });

    it('should return 200 when X-Cron-Secret header value is valid', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', 'test-secret-from-env-12345')
        .send({});

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });

    it('should be case-sensitive for secret validation', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', 'TEST-SECRET-FROM-ENV-12345')
        .send({});

      expect(response.status).toBe(401);
    });

    it('should reject request when secret has trailing whitespace', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', 'test-secret-from-env-12345 ')
        .send({});

      expect(response.status).toBe(401);
    });

    it('should reject request when secret has leading whitespace', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', ' test-secret-from-env-12345')
        .send({});

      expect(response.status).toBe(401);
    });

    it('should handle header name case-insensitively (Express standard)', async () => {
      // Express converts header names to lowercase
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('X-Cron-Secret', 'test-secret-from-env-12345')
        .send({});

      expect(response.status).toBe(200);
    });

    it('should return structured error response on unauthorized', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .send({});

      expect(response.status).toBe(401);
      expect(response.body).toHaveProperty('message');
      expect(response.body).toHaveProperty('statusCode', 401);
    });

    it('should accept multiple requests with valid credentials', async () => {
      for (let i = 0; i < 3; i++) {
        const response = await request(app.getHttpServer())
          .post('/test-cron/endpoint')
          .set('x-cron-secret', 'test-secret-from-env-12345')
          .send({});

        expect(response.status).toBe(200);
      }
    });

    it('should reject request with very long invalid secret', async () => {
      const longSecret = 'a'.repeat(10000);
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', longSecret)
        .send({});

      expect(response.status).toBe(401);
    });
  });

  describe('Security properties', () => {
    it('should not expose secret in error response', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', 'wrong-secret')
        .send({});

      const responseText = JSON.stringify(response.body);
      expect(responseText).not.toContain('wrong-secret');
      expect(responseText).not.toContain('test-secret-from-env-12345');
    });

    it('should not expose secret in error message', async () => {
      const response = await request(app.getHttpServer())
        .post('/test-cron/endpoint')
        .set('x-cron-secret', 'wrong-secret')
        .send({});

      expect(response.body.message).not.toContain('wrong-secret');
      expect(response.body.message).not.toContain('test-secret-from-env-12345');
    });
  });
});
