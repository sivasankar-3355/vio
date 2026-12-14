import { Router } from 'express';
import { liveness, readiness } from '../controllers/health';

export function createHealthRouter(isReady: () => boolean | Promise<boolean>): Router {
  const router = Router();
  router.get('/health/live', liveness);
  router.get('/health/ready', readiness(isReady));
  return router;
}
