import { Controller, Get, HttpCode, Inject, Param, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { sql } from 'kysely';
import { ProblemException } from '../common/problem.filter.js';
import { RATE_LIMIT_STORE, RateLimiter, type RateLimitStore } from '../common/rate-limit.js';
import { Db, withAppRole } from '../db/database.js';
import { DB } from '../db/database.module.js';

const TOKEN = /^[A-Za-z0-9_-]{32,64}$/;

/**
 * Public ping endpoint for heartbeat monitors. The token in the path is the
 * only credential, so there is no session, cookie or CSRF check; GET and POST
 * both work so the call fits in any cron line (curl, wget, PowerShell).
 * Unknown, paused and deleted heartbeats all answer 404 alike.
 */
@Controller('heartbeat')
export class HeartbeatController {
  /** Per token: a job pinging more than once a second is misconfigured. */
  private readonly perToken: RateLimiter;
  /** Per address: bounds token guessing from one source. */
  private readonly perIp: RateLimiter;

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(RATE_LIMIT_STORE) limits: RateLimitStore,
  ) {
    this.perToken = new RateLimiter(limits, 'heartbeat.token', 60);
    this.perIp = new RateLimiter(limits, 'heartbeat.ip', 600);
  }

  @Get(':token')
  pingGet(@Param('token') token: string, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    return this.record(token, false, req, res);
  }

  @Post(':token')
  @HttpCode(200)
  pingPost(@Param('token') token: string, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    return this.record(token, false, req, res);
  }

  @Get(':token/fail')
  failGet(@Param('token') token: string, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    return this.record(token, true, req, res);
  }

  @Post(':token/fail')
  @HttpCode(200)
  failPost(@Param('token') token: string, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    return this.record(token, true, req, res);
  }

  private async record(token: string, failed: boolean, req: Request, res: Response) {
    await this.perIp.consume(req.ip ?? 'unknown');
    if (!TOKEN.test(token)) throw notFound();
    await this.perToken.consume(token);
    const found = await withAppRole(this.db, async (tx) =>
      (await sql<{ ok: boolean }>`SELECT wnx_record_heartbeat(${token}, ${failed}) AS ok`.execute(tx)).rows[0]?.ok === true,
    );
    if (!found) throw notFound();
    res.setHeader('Cache-Control', 'no-store');
    return { ok: true, recorded: failed ? 'failure' : 'success' };
  }
}

function notFound(): ProblemException {
  return new ProblemException(404, 'not-found', 'Not found', 'No active heartbeat uses this URL.');
}
