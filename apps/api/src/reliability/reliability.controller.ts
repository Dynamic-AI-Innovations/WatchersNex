import { Body, Controller, Delete, Get, HttpCode, Param, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { parseBody } from '../common/validation.js';
import { ApiKeyAccess } from '../identity/api-keys.service.js';
import { AuthGuard, CurrentSession, requestMeta } from '../identity/auth.guard.js';
import type { ResolvedSession } from '../identity/auth.service.js';
import { OrgsService } from '../tenancy/orgs.service.js';
import { dependencySchema, reliabilityQuerySchema, ReliabilityService, sloSchema } from './reliability.service.js';

const ADMINS = ['owner', 'admin'] as const;

/** SLOs, incident-response metrics and service dependencies. */
@Controller('orgs/:orgId')
@UseGuards(AuthGuard)
@ApiKeyAccess()
export class ReliabilityController {
  constructor(
    private readonly orgs: OrgsService,
    private readonly reliability: ReliabilityService,
  ) {}

  @Get('slos')
  async listSlos(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireMembership(s, orgId);
    return this.reliability.listSlos(orgId);
  }

  @Post('slos')
  @HttpCode(201)
  async createSlo(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.reliability.createSlo(orgId, s.user.id, parseBody(sloSchema, body), requestMeta(req));
  }

  @Put('slos/:id')
  async updateSlo(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.reliability.updateSlo(orgId, s.user.id, id, parseBody(sloSchema, body), requestMeta(req));
  }

  @Delete('slos/:id')
  @HttpCode(204)
  async deleteSlo(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('id') id: string, @Req() req: Request): Promise<void> {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    await this.reliability.removeSlo(orgId, s.user.id, id, requestMeta(req));
  }

  @Get('reliability')
  async metrics(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Query() query: unknown) {
    await this.orgs.requireMembership(s, orgId);
    return this.reliability.metrics(orgId, parseBody(reliabilityQuerySchema, query).days);
  }

  @Get('dependencies')
  async graph(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string) {
    await this.orgs.requireMembership(s, orgId);
    return this.reliability.graph(orgId);
  }

  @Post('dependencies')
  @HttpCode(201)
  async addDependency(@CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Body() body: unknown, @Req() req: Request) {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    return this.reliability.addDependency(orgId, s.user.id, parseBody(dependencySchema, body), requestMeta(req));
  }

  @Delete('dependencies/:monitorId/:dependsOnId')
  @HttpCode(204)
  async removeDependency(
    @CurrentSession() s: ResolvedSession, @Param('orgId') orgId: string, @Param('monitorId') monitorId: string, @Param('dependsOnId') dependsOnId: string, @Req() req: Request,
  ): Promise<void> {
    await this.orgs.requireRole(s, orgId, [...ADMINS]);
    await this.reliability.removeDependency(orgId, s.user.id, monitorId, dependsOnId, requestMeta(req));
  }
}
