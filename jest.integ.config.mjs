export default {
  preset: 'ts-jest/presets/default-esm',
  testEnvironment: 'node',
  extensionsToTreatAsEsm: ['.ts'],
  setupFiles: ['<rootDir>/test/setup.ts'],
  roots: ['<rootDir>/integ'],
  testMatch: ['**/*.integ.test.ts'],
  moduleNameMapper: {
    '^(\\.{1,2}/.*)\\.js$': '$1',
  },
  transform: {
    '^.+\\.ts$': ['ts-jest', { useESM: true }],
  },
  // Real sign-ins, real network. A slow region should not look like a bug.
  testTimeout: 60000,
  maxWorkers: 4,
};
