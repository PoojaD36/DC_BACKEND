import { IsString, IsOptional, MaxLength } from 'class-validator';

/**
 * Placeholder DTO for auth operations
 * Note: For authentication, use RegisterDto or LoginDto instead
 */
export class CreateAuthDto {
  @IsOptional()
  @IsString()
  @MaxLength(255)
  name?: string;
}
