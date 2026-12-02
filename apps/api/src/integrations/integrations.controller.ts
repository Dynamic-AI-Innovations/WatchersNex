import { Body, Controller, Delete, Get, HttpCode, Param, Post, Put, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { parseBody } from '../common/validation.js';
import { ApiKeysService, createApiKeySchema } from '../identity/api-keys.service.js';
import { AuthGuard, CurrentSession, requestMeta } from '../identity/auth.guard.js';
import type { ResolvedSession } from '../identity/auth.service.js';
import { OrgsService } from '../tenancy/orgs.service.js';
import { ChannelsService, createChannelSchema, updateChannelSchema } from './channels.service.js';

const ADMINS = ['owner', 'admin'] as const;

/**
 * Alert channels and API keys. Both hold credentials, so every route needs an
 * owner or admin signed in to the web app: none accepts an API key.
 */
@Controller('orgs/:orgId')
@UseGuards(AuthGuard)
export class IntegrationsController {
  constructor(
    private readonly orgs: OrgsService,
    private readonly channels: ChannelsService,
    private readonly apiKeys: ApiKeysService,
  ) {}

  @Get('channels')
  async listChannels(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return { items: await this.channels.list(orgId) };
  }

  @Post('channels')
  @HttpCode(201)
  async createChannel(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.channels.create(orgId, s.user.id, parseBody(createChannelSchema, body), requestMeta(req));
  }

  @Put('channels/:id')
  async updateChannel(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.channels.update(orgId, s.user.id, id, parseBody(updateChannelSchema, body), requestMeta(req));
  }

  @Delete('channels/:id')
  @HttpCode(204)
  async deleteChannel(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request): Promise<void> {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    await this.channels.remove(orgId, s.user.id, id, requestMeta(req));
  }

  @Post('channels/:id/test')
  @HttpCode(200)
  async testChannel(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.channels.test(orgId, s.user.id, id, requestMeta(req));
  }

  @Post('channels/:id/rotate-secret')
  @HttpCode(200)
  async rotateSecret(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.channels.rotateSecret(orgId, s.user.id, id, requestMeta(req));
  }

  @Get('api-keys')
  async listKeys(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return { items: await this.apiKeys.list(orgId) };
  }

  @Post('api-keys')
  @HttpCode(201)
  async createKey(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    const me = await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.apiKeys.create(orgId, { id: s.user.id, role: me.role }, parseBody(createApiKeySchema, body), requestMeta(req));
  }

  @Delete('api-keys/:id')
  @HttpCode(204)
  async revokeKey(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request): Promise<void> {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    await this.apiKeys.revoke(orgId, s.user.id, id, requestMeta(req));
  }
}
