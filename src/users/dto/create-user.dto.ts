import { IsEmail, IsString, MinLength, Matches, MaxLength, IsOptional } from 'class-validator';

/**
 * DTO for creating a new user
 * Used internally by UsersService
 * For registration, use RegisterDto from auth module
 */
export class CreateUserDto {
  /**
   * User's email address (must be unique)
   * @example "user@example.com"
   */
  @IsEmail({}, { message: 'Please provide a valid email address' })
  @MaxLength(255, { message: 'Email cannot exceed 255 characters' })
  email!: string;

  /**
   * Unique username for the user
   * @example "johndoe"
   */
  @IsString({ message: 'Username must be a string' })
  @MinLength(3, { message: 'Username must be at least 3 characters long' })
  @MaxLength(50, { message: 'Username cannot exceed 50 characters' })
  @Matches(/^[a-zA-Z0-9_-]+$/, {
    message: 'Username can only contain letters, numbers, underscores, and hyphens',
  })
  username!: string;

  /**
   * User's password (will be hashed before storage)
   * Requirements: Min 8 chars, 1 uppercase, 1 number
   * @example "SecurePass123"
   */
  @IsString({ message: 'Password must be a string' })
  @MinLength(8, { message: 'Password must be at least 8 characters long' })
  @Matches(/[A-Z]/, {
    message: 'Password must contain at least one uppercase letter',
  })
  @Matches(/[0-9]/, {
    message: 'Password must contain at least one number',
  })
  password!: string;

  /**
   * Optional display name
   * @example "John Doe"
   */
  @IsOptional()
  @IsString()
  @MaxLength(100, { message: 'Display name cannot exceed 100 characters' })
  displayName?: string;
}
