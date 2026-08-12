import { IsEmail, IsString, MinLength } from 'class-validator';

/**
 * DTO for user login
 * Validates email and password credentials
 */
export class LoginDto {
  /**
   * User's email address for login
   * @example "user@example.com"
   */
  @IsEmail({}, { message: 'Please provide a valid email address' })
  @IsString({ message: 'Email must be a string' })
  email!: string;

  /**
   * User's password for authentication
   * @example "SecurePass123"
   */
  @IsString({ message: 'Password must be a string' })
  @MinLength(1, { message: 'Password is required' })
  password!: string;
}
