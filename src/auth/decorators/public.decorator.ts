import { SetMetadata } from '@nestjs/common';

/**
 * Key for the public route metadata
 */
export const IS_PUBLIC_KEY = 'isPublic';

/**
 * Decorator to mark a route as public (bypasses JWT authentication)
 * Use this on routes that should be accessible without authentication
 *
 * @example
 * ```ts
 * @Public()
 * @Post('login')
 * async login() { ... }
 * ```
 */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);
