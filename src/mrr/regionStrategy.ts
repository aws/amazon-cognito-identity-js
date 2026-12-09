import { CognitoAuthError, type MRRConfig, type MRROperation } from '../types';
import { sdkError } from '../sdkError';

export class RegionStrategy {
  readonly primaryRegion: string;
  private readonly config?: MRRConfig;
  private readonly operations: ReadonlySet<MRROperation>;

  constructor(primaryRegion: string, config?: MRRConfig) {
    if (config && typeof config.failoverRegion !== 'function') {
      throw sdkError('mrrConfig.failoverRegion must be a function', 'ConfigurationException', 'Pass failoverRegion as a function that returns the region to retry in, for example () => \'us-west-2\'.');
    }
    if (config?.routeRegion !== undefined && typeof config.routeRegion !== 'function') {
      throw sdkError('mrrConfig.routeRegion must be a function', 'ConfigurationException', 'Pass routeRegion as a function that returns a region, or undefined to use the primary region.');
    }
    this.primaryRegion = primaryRegion;
    this.config = config;
    this.operations = new Set(config?.operations ?? []);
  }

  covers(operation: MRROperation): boolean {
    return this.config !== undefined && this.operations.has(operation);
  }

  async routeRegion(operation: MRROperation): Promise<string> {
    const region = await this.config?.routeRegion?.({ operation, primaryRegion: this.primaryRegion });
    return typeof region === 'string' && region !== '' ? region : this.primaryRegion;
  }

  async failoverRegion(operation: MRROperation, failedRegion: string, statusCode: number): Promise<string> {
    if (!this.config) {
      throw new CognitoAuthError('failoverRegion called without mrrConfig', 'ConfigurationException');
    }
    return this.config.failoverRegion({ operation, primaryRegion: this.primaryRegion, failedRegion, statusCode });
  }
}
