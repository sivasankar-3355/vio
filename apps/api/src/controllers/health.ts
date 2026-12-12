import type { Request, RequestHandler, Response } from 'express';

export function liveness(_request: Request, response: Response): void {
  response.set('Cache-Control', 'no-store').json({ status: 'ok' });
}

export function readiness(isReady: () => boolean): RequestHandler {
  return (_request, response) => {
    const ready = isReady();
    response
      .set('Cache-Control', 'no-store')
      .status(ready ? 200 : 503)
      .json({ status: ready ? 'ready' : 'not_ready' });
  };
}
