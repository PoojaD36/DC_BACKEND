/**
 * DTO for authentication response
 * Returns tokens and user information after successful login/register
 */
export class AuthResponseDto {
  /**
   * Short-lived JWT access token (15 minutes)
   * Used for authenticated requests
   */
  accessToken: string;

  /**
   * Long-lived refresh token (7 days)
   * Used to obtain new access tokens
   */
  refreshToken: string;

  /**
   * User information
   */
  user: {
    id: string;
    username: string;
    displayName: string | null;
    email: string;
    avatar: string | null;
    bio: string | null;
    status: string;
    isVerified: boolean;
    createdAt: Date;
  };

  /**
   * Token expiration time in seconds
   */
  expiresIn: number;
}

/**
 * DTO for refresh token request
 */
export class RefreshTokenDto {
  refreshToken!: string;
}

/**
 * DTO for token refresh response
 */
export class TokenResponseDto {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}
