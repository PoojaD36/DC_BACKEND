import { Injectable, ExecutionContext } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../decorators/public.decorator';

/**
 * JWT Authentication Guard
 * Protects routes by requiring valid JWT access token
 * Routes marked with @Public() decorator bypass this guard
 *
 * @example
 * ```ts
 * // Apply globally in app.module.ts or use per-route
 * @UseGuards(JwtAuthGuard)
 * @Get('profile')
 * async getProfile() { ... }
 * ```
 */
@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {
  constructor(private reflector: Reflector) {
    super();
  }

  /**
   * Check if route is public (bypass JWT auth)
   * @param context Execution context
   * @returns true if route is public
   */
  canActivate(context: ExecutionContext) {
    // Check if route has @Public() decorator
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    if (isPublic) {
      return true;
    }

    // Proceed with standard JWT validation
    return super.canActivate(context);
  }
}
