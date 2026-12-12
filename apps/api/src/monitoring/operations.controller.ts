import { Body, Controller, Delete, Get, HttpCode, Inject, Param, Post, Put, Req, Res, UseGuards } from '@nestjs/common';
import type { Request, Response } from 'express';
import { RATE_LIMIT_STORE, RateLimiter, type RateLimitStore } from '../common/rate-limit.js';
import { parseBody } from '../common/validation.js';
import { APP_CONFIG, AppConfig } from '../config/config.js';
import { ApiKeyAccess } from '../identity/api-keys.service.js';
import { AuthGuard, CurrentSession, requestMeta } from '../identity/auth.guard.js';
import type { ResolvedSession } from '../identity/auth.service.js';
import { OrgsService } from '../tenancy/orgs.service.js';
import { deleteOrgSchema, WorkspaceService } from '../tenancy/workspace.service.js';
import { domainSchema, DomainsService } from './domains.service.js';
import { MaintenanceService, maintenanceSchema } from './maintenance.service.js';
import { statusPageSchema, StatusPagesService } from './status-pages.service.js';

const ADMINS = ['owner', 'admin'] as const;

/** Domains, maintenance windows, status pages and organisation deletion. */
@Controller('orgs/:orgId')
@UseGuards(AuthGuard)
export class OperationsController {
  constructor(
    private readonly orgs: OrgsService,
    private readonly domains: DomainsService,
    private readonly maintenance: MaintenanceService,
    private readonly statusPages: StatusPagesService,
    private readonly workspace: WorkspaceService,
  ) {}

  @Delete()
  @HttpCode(204)
  async deleteOrg(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request): Promise<void> {
    await this.orgs.requireRole(s, orgId, ['owner']);
    await this.workspace.deleteOrg(orgId, s.user.id, parseBody(deleteOrgSchema, body).confirmName, requestMeta(req));
  }

  @ApiKeyAccess()
  @Get('domains')
  async listDomains(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireMembership(s, orgId);
    return { items: await this.domains.list(orgId) };
  }

  @Post('domains')
  @HttpCode(201)
  async addDomain(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.domains.add(orgId, s.user.id, parseBody(domainSchema, body).domain, requestMeta(req));
  }

  @Post('domains/:id/verify')
  @HttpCode(200)
  async verifyDomain(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.domains.verify(orgId, s.user.id, id, requestMeta(req));
  }

  @Delete('domains/:id')
  @HttpCode(204)
  async removeDomain(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request): Promise<void> {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    await this.domains.remove(orgId, s.user.id, id, requestMeta(req));
  }

  @ApiKeyAccess()
  @Get('maintenance-windows')
  async listMaintenance(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireMembership(s, orgId);
    return { items: await this.maintenance.list(orgId) };
  }

  @ApiKeyAccess()
  @Post('maintenance-windows')
  @HttpCode(201)
  async createMaintenance(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.maintenance.create(orgId, s.user.id, parseBody(maintenanceSchema, body), requestMeta(req));
  }

  @ApiKeyAccess()
  @Post('maintenance-windows/:id/cancel')
  @HttpCode(200)
  async cancelMaintenance(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.maintenance.cancel(orgId, s.user.id, id, requestMeta(req));
  }

  @ApiKeyAccess()
  @Get('status-pages')
  async listStatusPages(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireMembership(s, orgId);
    return { items: await this.statusPages.list(orgId) };
  }

  @Post('status-pages')
  @HttpCode(201)
  async createStatusPage(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.statusPages.create(orgId, s.user.id, parseBody(statusPageSchema, body), requestMeta(req));
  }

  @Put('status-pages/:id')
  async updateStatusPage(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.statusPages.update(orgId, s.user.id, id, parseBody(statusPageSchema, body), requestMeta(req));
  }

  @Delete('status-pages/:id')
  @HttpCode(204)
  async deleteStatusPage(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request): Promise<void> {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    await this.statusPages.remove(orgId, s.user.id, id, requestMeta(req));
  }
}

/** Public, unauthenticated status page data. */
@Controller('public/status')
export class PublicStatusController {
  private readonly limiter: RateLimiter;

  constructor(
    private readonly statusPages: StatusPagesService,
    @Inject(APP_CONFIG) config: AppConfig,
    @Inject(RATE_LIMIT_STORE) limits: RateLimitStore,
  ) {
    // Public pages get refreshed by many viewers; allow more than the auth limit.
    this.limiter = new RateLimiter(limits, 'public.status', Math.max(60, config.AUTH_RATE_LIMIT_PER_MINUTE * 6));
  }

  @Get(':slug')
  async view(@Param('slug') slug: string, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    await this.limiter.consume(req.ip ?? 'unknown');
    const view = await this.statusPages.publicView(slug.toLowerCase());
    res.setHeader('Cache-Control', 'public, max-age=30');
    return view;
  }
}
