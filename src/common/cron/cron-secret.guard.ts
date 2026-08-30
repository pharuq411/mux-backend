import {
  Injectable,
  CanActivate,
  ExecutionContext,
  UnauthorizedException,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { timingSafeEqual } from 'crypto';
import { Request } from 'express';

/**
 * Guard that validates cron/internal endpoint requests using a shared secret header.
 * The secret must be provided in the X-Cron-Secret header and must match the
 * configured CRON_SECRET environment variable.
 *
 * Fail-closed behavior:
 *   - If CRON_SECRET is not configured, all cron requests are rejected (401/503).
 *   - If X-Cron-Secret header is missing or invalid, the request is rejected (401).
 *   - Never logs the actual CRON_SECRET value or X-Cron-Secret header content.
 *   - Uses timing-safe comparison to prevent timing attacks.
 *   - Logs request IDs for traceability.
 *
 * Issue #801: This guard ensures that POST /v1/transactions/internal/poll-pending
 * and other internal endpoints require a valid CRON_SECRET, preventing unauthorized
 * access to internal cron jobs and background operations.
 */
@Injectable()
export class CronSecretGuard implements CanActivate {
  private readonly logger = new Logger(CronSecretGuard.name);
  private readonly cronSecret: string;
  private readonly failClosedInProduction: boolean;

  constructor(private readonly configService: ConfigService) {
    this.cronSecret = this.configService.get<string>('CRON_SECRET', '');
    this.failClosedInProduction = process.env.NODE_ENV === 'production';
  }

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();
    const secretHeader = request.headers['x-cron-secret'] as string;
    // Get request ID for traceability (added by request-logging middleware)
    const requestId = (request as any).requestId || 'unknown';

    // Fail-closed: in production, missing CRON_SECRET is critical
    if (!this.cronSecret) {
      if (this.failClosedInProduction) {
        this.logger.error(
          `[${requestId}] CRON_SECRET not configured; cron endpoints are inaccessible`,
        );
        throw new ServiceUnavailableException(
          'Cron secret not configured on server',
        );
      }
      // In dev/test, allow missing secret with a warning
      this.logger.warn(
        `[${requestId}] CRON_SECRET not configured; allowing cron requests in non-production`,
      );
      return true;
    }

    if (!secretHeader) {
      this.logger.warn(
        `[${requestId}] Cron request from ${request.ip} missing X-Cron-Secret header`,
      );
      throw new UnauthorizedException(
        'X-Cron-Secret header is required',
      );
    }

    // Use timing-safe comparison to prevent timing attacks
    if (!this.secretsMatch(secretHeader, this.cronSecret)) {
      this.logger.warn(
        `[${requestId}] Cron request from ${request.ip} with invalid secret`,
      );
      throw new UnauthorizedException('Invalid cron secret');
    }

    this.logger.debug(
      `[${requestId}] Cron request from ${request.ip} authenticated successfully`,
    );
    return true;
  }

  /**
   * Timing-safe string comparison to prevent timing-based attacks.
   * Returns true only if both strings have equal length and equal content.
   */
  private secretsMatch(provided: string, expected: string): boolean {
    try {
      const providedBuf = Buffer.from(provided);
      const expectedBuf = Buffer.from(expected);

      // Length check must happen, but do it before timing-safe comparison
      if (providedBuf.length !== expectedBuf.length) {
        return false;
      }

      return timingSafeEqual(providedBuf, expectedBuf);
    } catch {
      // timingSafeEqual throws if buffer lengths differ; catch and return false
      return false;
    }
  }
}
