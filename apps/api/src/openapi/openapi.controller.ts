import { Controller, Get, Header } from '@nestjs/common';
import { buildOpenApi } from './spec.js';

const VERSION = '0.1.0';

/** Public, cacheable OpenAPI document for the API-key routes. Contains no tenant data. */
@Controller('openapi.json')
export class OpenApiController {
  private readonly document = buildOpenApi(VERSION);

  @Get()
  @Header('Cache-Control', 'public, max-age=300')
  spec() {
    return this.document;
  }
}
