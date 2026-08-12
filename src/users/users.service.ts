import { Injectable, ConflictException, NotFoundException, BadRequestException } from '@nestjs/common';
import { CreateUserDto } from './dto/create-user.dto';
import { UpdateUserDto } from './dto/update-user.dto';
import { PrismaService } from '../database/prisma.service';
import { UserStatus } from '../database/generated/prisma/enums';
import * as bcrypt from 'bcrypt';

/**
 * Service for managing users
 * Provides CRUD operations and authentication-related user queries
 */
@Injectable()
export class UsersService {
  private readonly SALT_ROUNDS = 12;

  constructor(private prisma: PrismaService) {}

  /**
   * Create a new user with password hashing
   * @param createUserDto User creation data (email, username, password)
   * @returns The created user without sensitive data
   * @throws ConflictException if email or username already exists
   */
  async create(createUserDto: CreateUserDto) {
    const { email, username, password } = createUserDto;

    // Check if email already exists
    const existingEmail = await this.findByEmail(email);
    if (existingEmail) {
      throw new ConflictException('Email already registered');
    }

    // Check if username already exists
    const existingUsername = await this.findByUsername(username);
    if (existingUsername) {
      throw new ConflictException('Username already taken');
    }

    // Hash the password
    const passwordHash = await bcrypt.hash(password, this.SALT_ROUNDS);

    // Create user with password in a transaction
    const user = await this.prisma.user.create({
      data: {
        email,
        username,
        password: {
          create: {
            passwordHash,
          },
        },
      },
      include: {
        password: false, // Never return password in response
      },
    });

    return this.sanitizeUser(user);
  }

  /**
   * Find a user by email
   * @param email User's email address
   * @param includePassword Whether to include password data (for auth)
   * @returns User or null
   */
  async findByEmail(email: string, includePassword = false): Promise<any> {
    return this.prisma.user.findUnique({
      where: { email },
      include: {
        password: includePassword,
        sessions: false,
      },
    });
  }

  /**
   * Find a user by username
   * @param username Username
   * @param includePassword Whether to include password data
   * @returns User or null
   */
  async findByUsername(username: string, includePassword = false): Promise<any> {
    return this.prisma.user.findUnique({
      where: { username },
      include: {
        password: includePassword,
        sessions: false,
      },
    });
  }

  /**
   * Find a user by ID
   * @param id User ID (UUID)
   * @param includePassword Whether to include password data
   * @returns User or null
   * @throws NotFoundException if user not found
   */
  async findById(id: string, includePassword = false): Promise<any> {
    const user = await this.prisma.user.findUnique({
      where: { id },
      include: {
        password: includePassword,
        sessions: false,
      },
    });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    return user;
  }

  /**
   * Verify user's password
   * @param password Plain text password
   * @param passwordHash Hashed password from database
   * @returns true if password matches
   */
  async verifyPassword(password: string, passwordHash: string): Promise<boolean> {
    return bcrypt.compare(password, passwordHash);
  }

  /**
   * Hash a plain text password
   * @param password Plain text password
   * @returns Hashed password
   */
  async hashPassword(password: string): Promise<string> {
    return bcrypt.hash(password, this.SALT_ROUNDS);
  }

  /**
   * Update user's password
   * @param userId User ID
   * @param newPassword New plain text password
   */
  async updatePassword(userId: string, newPassword: string): Promise<void> {
    const passwordHash = await this.hashPassword(newPassword);

    await this.prisma.userPassword.update({
      where: { userId },
      data: {
        passwordHash,
        passwordChangedAt: new Date(),
        failedAttempts: 0, // Reset failed attempts on password change
        lockedUntil: null, // Unlock account on password change
      },
    });
  }

  /**
   * Record a failed login attempt
   * @param userId User ID
   * @returns Updated failed attempts count and lockout status
   */
  async recordFailedAttempt(userId: string): Promise<{ failedAttempts: number; isLocked: boolean }> {
    const MAX_ATTEMPTS = 5;
    const LOCK_DURATION_MINUTES = 15;

    const password = await this.prisma.userPassword.findUnique({
      where: { userId },
    });

    if (!password) {
      throw new BadRequestException('User password record not found');
    }

    const failedAttempts = password.failedAttempts + 1;
    const updateData: any = { failedAttempts };

    // Lock account if max attempts reached
    if (failedAttempts >= MAX_ATTEMPTS) {
      const lockedUntil = new Date();
      lockedUntil.setMinutes(lockedUntil.getMinutes() + LOCK_DURATION_MINUTES);
      updateData.lockedUntil = lockedUntil;
    }

    await this.prisma.userPassword.update({
      where: { userId },
      data: updateData,
    });

    return {
      failedAttempts,
      isLocked: failedAttempts >= MAX_ATTEMPTS,
    };
  }

  /**
   * Reset failed login attempts (after successful login)
   * @param userId User ID
   */
  async resetFailedAttempts(userId: string): Promise<void> {
    await this.prisma.userPassword.update({
      where: { userId },
      data: {
        failedAttempts: 0,
        lockedUntil: null,
        lastLoginAt: new Date(),
      },
    });
  }

  /**
   * Check if user account is locked
   * @param userId User ID
   * @returns true if account is currently locked
   */
  async isAccountLocked(userId: string): Promise<boolean> {
    const password = await this.prisma.userPassword.findUnique({
      where: { userId },
      select: { lockedUntil: true },
    });

    if (!password || !password.lockedUntil) {
      return false;
    }

    // Check if lock has expired
    if (password.lockedUntil < new Date()) {
      await this.prisma.userPassword.update({
        where: { userId },
        data: { lockedUntil: null },
      });
      return false;
    }

    return true;
  }

  /**
   * Get all users (admin only, paginated)
   * @param page Page number (default: 1)
   * @param limit Items per page (default: 10)
   * @returns Paginated list of users
   */
  async findAll(page = 1, limit = 10) {
    const skip = (page - 1) * limit;

    const [users, total] = await Promise.all([
      this.prisma.user.findMany({
        skip,
        take: limit,
        where: {
          isDeleted: false,
        },
        select: {
          id: true,
          username: true,
          displayName: true,
          email: true,
          avatar: true,
          status: true,
          isVerified: true,
          createdAt: true,
        },
        orderBy: {
          createdAt: 'desc',
        },
      }),
      this.prisma.user.count({
        where: { isDeleted: false },
      }),
    ]);

    return {
      data: users,
      meta: {
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  /**
   * Update user profile
   * @param id User ID
   * @param updateUserDto Update data
   * @returns Updated user
   */
  async update(id: string, updateUserDto: UpdateUserDto) {
    const user = await this.findById(id);

    if (user.isDeleted) {
      throw new BadRequestException('Cannot update a deleted user');
    }

    const updated = await this.prisma.user.update({
      where: { id },
      data: updateUserDto,
      include: {
        password: false,
      },
    });

    return this.sanitizeUser(updated);
  }

  /**
   * Soft delete a user
   * @param id User ID
   */
  async remove(id: string) {
    await this.prisma.user.update({
      where: { id },
      data: {
        isDeleted: true,
        deletedAt: new Date(),
        status: UserStatus.INACTIVE,
      },
    });
  }

  /**
   * Update user status (admin only)
   * @param id User ID
   * @param status New status
   */
  async updateStatus(id: string, status: UserStatus) {
    return this.prisma.user.update({
      where: { id },
      data: { status },
      select: {
        id: true,
        username: true,
        status: true,
      },
    });
  }

  /**
   * Verify user email
   * @param id User ID
   */
  async verifyUser(id: string) {
    return this.prisma.user.update({
      where: { id },
      data: {
        isVerified: true,
        verifiedAt: new Date(),
      },
      select: {
        id: true,
        username: true,
        isVerified: true,
        verifiedAt: true,
      },
    });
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
}
