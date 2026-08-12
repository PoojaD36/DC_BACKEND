import { createParamDecorator, ExecutionContext } from '@nestjs/common';

/**
 * Decorator to extract the current authenticated user from the request
 * Use this in controller methods to get the user from JWT payload
 *
 * @example
 * ```ts
 * @Get('profile')
 * async getProfile(@CurrentUser() user: any) {
 *   return user;
 * }
 * ```
 *
 * The user object contains:
 * - userId: The user's ID from JWT sub claim
 * - email: The user's email from JWT
 * - type: The token type (should be 'access')
 */
export const CurrentUser = createParamDecorator(
  (data: unknown, ctx: ExecutionContext) => {
    const request = ctx.switchToHttp().getRequest();
    return request.user;
  },
);
