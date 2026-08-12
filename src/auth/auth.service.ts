import {
  Injectable,
  UnauthorizedException,
  BadRequestException,
  ConflictException,
  NotFoundException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import { RegisterDto } from './dto/register.dto';
import { LoginDto } from './dto/login.dto';
import { RefreshTokenDto } from './dto/auth-response.dto';
import { UsersService } from '../users/users.service';
import { PrismaService } from '../database/prisma.service';
import { UserStatus } from '../database/generated/prisma/enums';
import * as bcrypt from 'bcrypt';

/**
 * Service for authentication operations
 * Handles user registration, login, token management, and sessions
 */
@Injectable()
export class AuthService {
  constructor(
    private usersService: UsersService,
    private jwtService: JwtService,
    private configService: ConfigService,
    private prisma: PrismaService,
  ) {}

  /**
   * Register a new user
   * @param registerDto Registration data
   * @returns AuthResponse with tokens and user data
   * @throws ConflictException if email/username exists
   */
  async register(registerDto: RegisterDto) {
    const { email, username, password } = registerDto;

    // Create user (UsersService handles uniqueness check and password hashing)
    const user = await this.usersService.create({
      email,
      username,
      password,
    });

    // Generate tokens
    const tokens = await this.generateTokens(user.id, user.email);

    // Create session with refresh token
    await this.createSession(user.id, tokens.refreshToken);

    // Return auth response
    return this.buildAuthResponse(user, tokens.accessToken, tokens.refreshToken);
  }

  /**
   * Login user with email and password
   * @param loginDto Login data
   * @returns AuthResponse with tokens and user data
   * @throws UnauthorizedException for invalid credentials or locked account
   */
  async login(loginDto: LoginDto) {
    const { email, password } = loginDto;

    // Find user with password
    const user = await this.usersService.findByEmail(email, true);

    if (!user) {
      throw new UnauthorizedException('Invalid email or password');
    }

    // Check if account is deleted
    if (user.isDeleted) {
      throw new UnauthorizedException('Account not found');
    }

    // Check account status
    if (user.status === UserStatus.BANNED) {
      throw new UnauthorizedException('Account has been banned');
    }

    if (user.status === UserStatus.SUSPENDED) {
      throw new UnauthorizedException('Account has been suspended');
    }

    if (user.status === UserStatus.INACTIVE) {
      throw new UnauthorizedException('Account is inactive');
    }

    // Check if account is locked
    const isLocked = await this.usersService.isAccountLocked(user.id);
    if (isLocked) {
      throw new UnauthorizedException('Account is temporarily locked due to too many failed attempts. Please try again later.');
    }

    // Verify password
    const isPasswordValid = await this.usersService.verifyPassword(password, user.password.passwordHash);

    if (!isPasswordValid) {
      // Record failed attempt
      const result = await this.usersService.recordFailedAttempt(user.id);

      if (result.isLocked) {
        throw new UnauthorizedException(
          'Too many failed login attempts. Account has been locked for 15 minutes.',
        );
      }

      throw new UnauthorizedException('Invalid email or password');
    }

    // Reset failed attempts on successful login
    await this.usersService.resetFailedAttempts(user.id);

    // Generate tokens
    const tokens = await this.generateTokens(user.id, user.email);

    // Create or update session
    await this.createOrUpdateSession(user.id, tokens.refreshToken);

    // Return auth response
    return this.buildAuthResponse(user, tokens.accessToken, tokens.refreshToken);
  }

  /**
   * Refresh access token using refresh token
   * @param refreshTokenDto Refresh token request
   * @returns New access and refresh tokens
   * @throws UnauthorizedException for invalid/revoked/expired refresh token
   */
  async refreshTokens(refreshTokenDto: RefreshTokenDto) {
    const { refreshToken } = refreshTokenDto;

    try {
      // Verify refresh token
      const payload = await this.jwtService.verifyAsync(refreshToken, {
        secret: this.configService.get<string>('JWT_REFRESH_SECRET') || 'dc-backend-refresh-secret-key-change-in-production',
      });

      if (!payload || !payload.sub || !payload.type || payload.type !== 'refresh') {
        throw new UnauthorizedException('Invalid refresh token');
      }

      // Find active session
      const session = await this.prisma.userSession.findUnique({
        where: { id: payload.jti },
        include: { user: true },
      });

      if (!session || session.revokedAt || session.expiresAt < new Date()) {
        throw new UnauthorizedException('Refresh token has been revoked or expired');
      }

      if (session.user.isDeleted || session.user.status !== UserStatus.ACTIVE) {
        throw new UnauthorizedException('User account is not active');
      }

      // Generate new tokens (token rotation)
      const tokens = await this.generateTokens(session.user.id, session.user.email);

      // Update session with new refresh token (revoke old one)
      await this.prisma.userSession.update({
        where: { id: payload.jti },
        data: {
          refreshTokenHash: await bcrypt.hash(tokens.refreshToken, 10),
          expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days
          revokedAt: new Date(), // Revoke old token
        },
      });

      // Create new session
      await this.createSession(session.user.id, tokens.refreshToken);

      return {
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
        expiresIn: this.getTokenExpirationSeconds(),
      };
    } catch (error) {
      if (error instanceof UnauthorizedException) {
        throw error;
      }
      throw new UnauthorizedException('Invalid refresh token');
    }
  }

  /**
   * Logout user (revoke refresh token)
   * @param refreshToken Token to revoke
   */
  async logout(refreshToken: string) {
    try {
      const payload = await this.jwtService.verifyAsync(refreshToken, {
        secret: this.configService.get<string>('JWT_REFRESH_SECRET') || 'dc-backend-refresh-secret-key-change-in-production',
      });

      if (payload && payload.jti) {
        // Revoke the session
        await this.prisma.userSession.update({
          where: { id: payload.jti },
          data: { revokedAt: new Date() },
        });
      }
    } catch {
      // If token is invalid/expired, just return (logout is idempotent)
      return;
    }
  }

  /**
   * Get current user profile from JWT payload
   * @param userId User ID from JWT
   * @returns User data without sensitive information
   */
  async getCurrentUser(userId: string) {
    const user = await this.usersService.findById(userId);

    if (user.isDeleted) {
      throw new UnauthorizedException('User not found');
    }

    return this.sanitizeUser(user);
  }

  /**
   * Revoke all sessions for a user (logout from all devices)
   * @param userId User ID
   */
  async logoutAll(userId: string) {
    await this.prisma.userSession.updateMany({
      where: {
        userId,
        revokedAt: null,
      },
      data: {
        revokedAt: new Date(),
      },
    });
  }

  /**
   * Generate access and refresh tokens
   * @param userId User ID
   * @param email User email
   * @returns Object with accessToken and refreshToken
   */
  private async generateTokens(userId: string, email: string) {
    const payload = {
      sub: userId,
      email,
      type: 'access',
    };

    // Get expiration times and convert to seconds
    const accessExpiration = this.configService.get<string>('JWT_EXPIRATION') || '15m';
    const refreshExpiration = this.configService.get<string>('JWT_REFRESH_EXPIRATION') || '7d';

    // Parse expiration strings like "15m", "7d" to seconds
    const accessExpiresInSec = this.parseExpirationToSeconds(accessExpiration);
    const refreshExpiresInSec = this.parseExpirationToSeconds(refreshExpiration);

    const [accessToken, refreshToken] = await Promise.all([
      this.jwtService.signAsync(payload, {
        secret: this.configService.get<string>('JWT_SECRET') || 'dc-backend-super-secret-key-change-in-production',
        expiresIn: accessExpiresInSec,
      }),
      this.jwtService.signAsync(
        {
          ...payload,
          type: 'refresh',
        },
        {
          secret: this.configService.get<string>('JWT_REFRESH_SECRET') || 'dc-backend-refresh-secret-key-change-in-production',
          expiresIn: refreshExpiresInSec,
          jwtid: this.generateSessionId(),
        },
      ),
    ]);

    return {
      accessToken,
      refreshToken,
    };
  }

  /**
   * Parse expiration string (e.g., "15m", "7d", "1h") to seconds
   * @param expiration Expiration string
   * @returns Number of seconds
   */
  private parseExpirationToSeconds(expiration: string): number {
    const match = expiration.match(/(\d+)([smhd])/i);
    if (!match) {
      return 900; // Default to 15 minutes
    }

    const value = parseInt(match[1], 10);
    const unit = match[2].toLowerCase();

    switch (unit) {
      case 's':
        return value;
      case 'm':
        return value * 60;
      case 'h':
        return value * 60 * 60;
      case 'd':
        return value * 24 * 60 * 60;
      default:
        return 900;
    }
  }

  /**
   * Create a new session with refresh token hash
   * @param userId User ID
   * @param refreshToken Refresh token to hash and store
   * @param ipAddress Optional IP address
   * @param userAgent Optional user agent
   */
  private async createSession(
    userId: string,
    refreshToken: string,
    ipAddress?: string,
    userAgent?: string,
  ) {
    const refreshTokenHash = await bcrypt.hash(refreshToken, 10);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days

    await this.prisma.userSession.create({
      data: {
        userId,
        refreshTokenHash,
        ipAddress,
        userAgent,
        expiresAt,
      },
    });
  }

  /**
   * Create or update existing session
   * @param userId User ID
   * @param refreshToken New refresh token
   */
  private async createOrUpdateSession(userId: string, refreshToken: string) {
    const refreshTokenHash = await bcrypt.hash(refreshToken, 10);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days

    // Check if there's an existing session (revoke old ones)
    await this.prisma.userSession.updateMany({
      where: {
        userId,
        revokedAt: null,
      },
      data: {
        revokedAt: new Date(),
      },
    });

    // Create new session
    await this.createSession(userId, refreshToken);
  }

  /**
   * Generate a unique session ID (for JWT jti claim)
   * @returns UUID string
   */
  private generateSessionId(): string {
    return crypto.randomUUID();
  }

  /**
   * Get token expiration time in seconds
   * @returns Expiration time (default: 900 = 15 minutes)
   */
  private getTokenExpirationSeconds(): number {
    const expiration = this.configService.get<string>('JWT_EXPIRATION') || '15m';
    const match = expiration.match(/(\d+)([smhd])/);
    if (match) {
      const value = parseInt(match[1], 10);
      const unit = match[2];
      switch (unit) {
        case 's':
          return value;
        case 'm':
          return value * 60;
        case 'h':
          return value * 60 * 60;
        case 'd':
          return value * 24 * 60 * 60;
      }
    }
    return 900; // Default 15 minutes
  }

  /**
   * Build authentication response
   * @param user User object
   * @param accessToken JWT access token
   * @param refreshToken JWT refresh token
   * @returns Formatted AuthResponse
   */
  private buildAuthResponse(user: any, accessToken: string, refreshToken: string) {
    return {
      accessToken,
      refreshToken,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        email: user.email,
        avatar: user.avatar,
        bio: user.bio,
        status: user.status,
        isVerified: user.isVerified,
        createdAt: user.createdAt,
      },
      expiresIn: this.getTokenExpirationSeconds(),
    };
  }

  /**
   * Remove sensitive data from user object
   * @param user User from database
   * @returns Sanitized user object
   */
  private sanitizeUser(user: any) {
    const { password, ...sanitized } = user;
    return sanitized;
  }

  // Placeholder methods for now (to be implemented if needed)
  create(createAuthDto: any) {
    return 'This action adds a new auth';
  }

  findAll() {
    return `This action returns all auth`;
  }

  findOne(id: number) {
    return `This action returns a #${id} auth`;
  }

  update(id: number, updateAuthDto: any) {
    return `This action updates a #${id} auth`;
  }

  remove(id: number) {
    return `This action removes the #${id} auth`;
  }
}
