import type { Request, RequestHandler, Response } from 'express';

export function liveness(_request: Request, response: Response): void {
  response.set('Cache-Control', 'no-store').json({ status: 'ok' });
}

export function readiness(isReady: () => boolean | Promise<boolean>): RequestHandler {
  return async (_request, response) => {
    const ready = await isReady();
    response
      .set('Cache-Control', 'no-store')
      .status(ready ? 200 : 503)
      .json({ status: ready ? 'ready' : 'not_ready' });
  };
}
