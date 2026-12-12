/** Deterministic workers that produce security assessment results. */
export type ScannerId =
  | 'sast'
  | 'sca'
  | 'secrets'
  | 'api-security'
  | 'container'
  | 'iac'
  | 'ai-security';

/** Checkout produces a repository snapshot and has no vulnerability findings. */
export type RepositoryCheckoutWorkerId = 'repository-checkout';

export type WorkerId = RepositoryCheckoutWorkerId | ScannerId;

/** Common severity vocabulary, independent of any scanner's original severity. */
export type VulnerabilitySeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational';
