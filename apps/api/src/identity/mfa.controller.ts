import { Body, Controller, Get, HttpCode, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { parseBody } from '../common/validation.js';
import { AuthGuard, CurrentSession, requestMeta } from './auth.guard.js';
import type { ResolvedSession } from './auth.service.js';
import { codeSchema, MfaService, passwordSchema } from './mfa.service.js';

/** Two-factor sign-in management for the signed-in user. */
@Controller('me/mfa')
@UseGuards(AuthGuard)
export class MfaController {
  constructor(private readonly mfa: MfaService) {}

  @Get()
  async status(@CurrentSession() s: ResolvedSession) {
    return this.mfa.status(s.user.id);
  }

  @Post('setup')
  @HttpCode(200)
  async setup(@CurrentSession() s: ResolvedSession) {
    return this.mfa.setup(s);
  }

  @Post('confirm')
  @HttpCode(200)
  async confirm(@CurrentSession() s: ResolvedSession, @Body() body: unknown, @Req() req: Request) {
    return this.mfa.confirm(s, parseBody(codeSchema, body).code, requestMeta(req));
  }

  @Post('disable')
  @HttpCode(204)
  async disable(@CurrentSession() s: ResolvedSession, @Body() body: unknown, @Req() req: Request): Promise<void> {
    await this.mfa.disable(s, parseBody(passwordSchema, body).password, requestMeta(req));
  }

  @Post('recovery-codes')
  @HttpCode(200)
  async regenerate(@CurrentSession() s: ResolvedSession, @Body() body: unknown, @Req() req: Request) {
    return this.mfa.regenerateRecoveryCodes(s, parseBody(passwordSchema, body).password, requestMeta(req));
  }
}
