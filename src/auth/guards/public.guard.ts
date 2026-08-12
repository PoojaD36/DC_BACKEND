import { Injectable, ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../decorators/public.decorator';

/**
 * Public Guard
 * Explicitly marks routes as public (bypasses authentication)
 * Use this when you want to explicitly allow public access
 *
 * Note: This guard is typically used with the @Public() decorator
 * The JwtAuthGuard already respects the @Public() decorator,
 * so this guard is mainly for explicit documentation or
 * when you need to invert guard logic
 *
 * @example
 * ```ts
 * @UseGuards(PublicGuard)
 * @Get('health')
 * async healthCheck() { ... }
 * ```
 */
@Injectable()
export class PublicGuard {
  constructor(private reflector: Reflector) {}

  /**
   * Always return true for public routes
   * @param context Execution context
   * @returns true
   */
  canActivate(context: ExecutionContext): boolean {
    // Check if route has @Public() decorator
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    // Allow access if marked as public
    return isPublic !== false; // Default to true if not explicitly set
  }
}
