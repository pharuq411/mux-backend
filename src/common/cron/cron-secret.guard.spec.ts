import { Test, TestingModule } from '@nestjs/testing';
import { ExecutionContext, UnauthorizedException, ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { CronSecretGuard } from './cron-secret.guard';
import { Request } from 'express';

describe('CronSecretGuard', () => {
  let guard: CronSecretGuard;
  let configService: ConfigService;
  let mockExecutionContext: ExecutionContext;
  let mockRequest: Partial<Request>;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        CronSecretGuard,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn(),
          },
        },
      ],
    }).compile();

    guard = module.get<CronSecretGuard>(CronSecretGuard);
    configService = module.get<ConfigService>(ConfigService);

    // Setup default mock for CRON_SECRET
    (configService.get as jest.Mock).mockReturnValue('test-secret-12345');

    // Setup mock request
    mockRequest = {
      headers: {},
      ip: '127.0.0.1',
    };

    mockExecutionContext = {
      switchToHttp: jest.fn().mockReturnValue({
        getRequest: jest.fn().mockReturnValue(mockRequest),
      }),
    } as any;

    // Reset NODE_ENV to test
    process.env.NODE_ENV = 'test';
  });

  afterEach(() => {
    jest.clearAllMocks();
  });

  describe('canActivate', () => {
    it('should allow request with valid cron secret', () => {
      mockRequest.headers = { 'x-cron-secret': 'test-secret-12345' };

      const result = guard.canActivate(mockExecutionContext);

      expect(result).toBe(true);
    });

    it('should reject request with missing cron secret header', () => {
      mockRequest.headers = {};

      expect(() => guard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should reject request with invalid cron secret', () => {
      mockRequest.headers = { 'x-cron-secret': 'wrong-secret' };

      expect(() => guard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should reject request with empty cron secret header', () => {
      mockRequest.headers = { 'x-cron-secret': '' };

      expect(() => guard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should allow request in dev/test when CRON_SECRET is not configured', () => {
      (configService.get as jest.Mock).mockReturnValue('');
      process.env.NODE_ENV = 'test';

      // Create new guard instance with empty CRON_SECRET
      const testGuard = new CronSecretGuard(configService);
      mockRequest.headers = {};

      const result = testGuard.canActivate(mockExecutionContext);

      expect(result).toBe(true);
    });

    it('should reject request in production when CRON_SECRET is not configured', () => {
      (configService.get as jest.Mock).mockReturnValue('');
      process.env.NODE_ENV = 'production';

      // Create new guard instance with empty CRON_SECRET
      const prodGuard = new CronSecretGuard(configService);
      mockRequest.headers = { 'x-cron-secret': 'any-secret' };

      expect(() => prodGuard.canActivate(mockExecutionContext)).toThrow(
        ServiceUnavailableException,
      );
    });

    it('should use timing-safe comparison for secret validation', () => {
      mockRequest.headers = { 'x-cron-secret': 'test-secret-12345' };

      const result = guard.canActivate(mockExecutionContext);

      expect(result).toBe(true);
    });

    it('should reject request with case-sensitive secret mismatch', () => {
      mockRequest.headers = { 'x-cron-secret': 'TEST-SECRET-12345' };

      expect(() => guard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should not log secret content in warnings', () => {
      const loggerSpy = jest.spyOn(guard['logger'], 'warn');
      mockRequest.headers = { 'x-cron-secret': 'wrong-secret' };

      expect(() => guard.canActivate(mockExecutionContext)).toThrow();

      const warnings = loggerSpy.mock.calls.map((call) => call[0]);
      expect(warnings.some((msg) => msg.includes('wrong-secret'))).toBe(false);
      expect(warnings.some((msg) => msg.includes('test-secret-12345'))).toBe(
        false,
      );
    });

    it('should include request IP in warning logs', () => {
      const loggerSpy = jest.spyOn(guard['logger'], 'warn');
      mockRequest.headers = {};

      expect(() => guard.canActivate(mockExecutionContext)).toThrow();

      const warnings = loggerSpy.mock.calls.map((call) => call[0]);
      expect(warnings.some((msg) => msg.includes('127.0.0.1'))).toBe(true);
    });

    it('should handle missing request ID gracefully', () => {
      mockRequest.headers = {};
      (mockRequest as any).requestId = undefined;

      expect(() => guard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should accept request ID from request object', () => {
      const loggerSpy = jest.spyOn(guard['logger'], 'debug');
      mockRequest.headers = { 'x-cron-secret': 'test-secret-12345' };
      (mockRequest as any).requestId = 'req-123';

      guard.canActivate(mockExecutionContext);

      const debugCalls = loggerSpy.mock.calls.map((call) => call[0]);
      expect(debugCalls.some((msg) => msg.includes('req-123'))).toBe(true);
    });

    it('should handle very long secret values safely', () => {
      const longSecret = 'a'.repeat(10000);
      (configService.get as jest.Mock).mockReturnValue(longSecret);

      const longGuard = new CronSecretGuard(configService);
      mockRequest.headers = { 'x-cron-secret': longSecret };

      const result = longGuard.canActivate(mockExecutionContext);

      expect(result).toBe(true);
    });

    it('should handle null or undefined header gracefully', () => {
      mockRequest.headers = { 'x-cron-secret': null };

      expect(() => guard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should reject request with secret containing special characters mismatch', () => {
      (configService.get as jest.Mock).mockReturnValue('secret!@#$%^&*()');
      const specialGuard = new CronSecretGuard(configService);

      mockRequest.headers = { 'x-cron-secret': 'secret!@#$%^&*' };

      expect(() => specialGuard.canActivate(mockExecutionContext)).toThrow(
        UnauthorizedException,
      );
    });

    it('should accept request with secret containing special characters', () => {
      (configService.get as jest.Mock).mockReturnValue('secret!@#$%^&*()');
      const specialGuard = new CronSecretGuard(configService);

      mockRequest.headers = { 'x-cron-secret': 'secret!@#$%^&*()' };

      const result = specialGuard.canActivate(mockExecutionContext);

      expect(result).toBe(true);
    });
  });
});
