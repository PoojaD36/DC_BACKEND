import { Injectable, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { ConfigService } from '@nestjs/config';

/**
 * JWT Strategy for Passport
 * Validates JWT tokens and extracts user information
 */
@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(private configService: ConfigService) {
    super({
      // Extract JWT from Authorization header (Bearer token)
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      // Use the access token secret
      secretOrKey: configService.get<string>('JWT_SECRET') || 'dc-backend-super-secret-key-change-in-production',
      // Ignore expiration (Passport will handle this)
      ignoreExpiration: false,
    });
  }

  /**
   * Validate JWT payload
   * Called automatically by Passport after token verification
   * @param payload JWT payload
   * @returns User object to be attached to request
   */
  async validate(payload: any) {
    // Verify this is an access token (not a refresh token)
    if (payload.type !== 'access') {
      throw new UnauthorizedException('Invalid token type');
    }

    // Return user info that will be available in @CurrentUser() decorator
    return {
      userId: payload.sub,
      email: payload.email,
      type: payload.type,
    };
  }
}
