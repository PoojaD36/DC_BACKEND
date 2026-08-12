import { IsString, IsOptional, MaxLength, Matches, IsEmail } from 'class-validator';

/**
 * DTO for updating user profile
 * All fields are optional for partial updates
 */
export class UpdateUserDto {
  /**
   * Optional display name
   * @example "John Doe"
   */
  @IsOptional()
  @IsString()
  @MaxLength(100, { message: 'Display name cannot exceed 100 characters' })
  displayName?: string;

  /**
   * Optional avatar URL
   * @example "https://example.com/avatar.jpg"
   */
  @IsOptional()
  @IsString()
  @MaxLength(500, { message: 'Avatar URL cannot exceed 500 characters' })
  avatar?: string;

  /**
   * Optional banner URL
   * @example "https://example.com/banner.jpg"
   */
  @IsOptional()
  @IsString()
  @MaxLength(500, { message: 'Banner URL cannot exceed 500 characters' })
  banner?: string;

  /**
   * Optional bio text
   * @example "Software developer and coffee enthusiast"
   */
  @IsOptional()
  @IsString()
  @MaxLength(1000, { message: 'Bio cannot exceed 1000 characters' })
  bio?: string;
}
