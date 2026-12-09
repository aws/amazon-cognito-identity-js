import { CognitoAuth } from '../src/auth';
import { MRR_OPERATIONS, SignInRestartRequiredException } from '../src/types';
import type { MRRConfig, MRROperation, StorageAdapter } from '../src/types';
import { integEnv, memStore } from './support/env';
import { installOutage } from './support/outage';

const env = integEnv();
const PRIMARY = env.region;
const REPLICA = env.replicaRegion ?? 'us-west-2';

if (PRIMARY === REPLICA) {
  throw new Error('E2E_REPLICA_REGION must differ from the pool region');
}

const outage = installOutage();
afterAll(() => { outage.restore(); });
beforeEach(() => { outage.reset(); });

function make(options: {
  operations?: MRROperation[];
  routeRegion?: MRRConfig['routeRegion'];
  failoverRegion?: MRRConfig['failoverRegion'];
  storage?: StorageAdapter;
  threshold?: number;
} = {}) {
  const storage = options.storage ?? memStore();
  const auth = new CognitoAuth({
    userPoolId: env.userPoolId,
    clientId: env.clientId,
    region: PRIMARY,
    ...(options.threshold ? { tokenRefreshThreshold: options.threshold } : {}),
    mrrConfig: {
      operations: options.operations ?? [...MRR_OPERATIONS],
      failoverRegion: options.failoverRegion
        ?? (({ failedRegion }) => (failedRegion === REPLICA ? PRIMARY : REPLICA)),
      ...(options.routeRegion ? { routeRegion: options.routeRegion } : {}),
    },
  }, storage);
  return { auth, storage };
}

const user = () => ({ username: env.username, password: env.password });

describe('an endpoint function with multi-region failover against a real replica', () => {
  test('sign-in fails over through the URL the function builds for the replica', async () => {
    const asked: string[] = [];
    const storage = memStore();
    const auth = new CognitoAuth({
      userPoolId: env.userPoolId,
      clientId: env.clientId,
      region: PRIMARY,
      endpoint: (region) => {
        asked.push(region);
        return `https://cognito-idp.${region}.amazonaws.com/`;
      },
      mrrConfig: {
        operations: [...MRR_OPERATIONS],
        failoverRegion: ({ failedRegion }) => (failedRegion === REPLICA ? PRIMARY : REPLICA),
      },
    }, storage);
    outage.down(PRIMARY);

    const out = await auth.signIn(user());
    const attributes = await auth.fetchUserAttributes();

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(asked).toEqual([PRIMARY, REPLICA]);
    expect(outage.regionsUsed()).toEqual([PRIMARY, REPLICA]);
    expect(Object.keys(attributes).length).toBeGreaterThan(0);
  });
});

describe('multi-region replication against a real replica', () => {
  test('a healthy primary keeps every call at home', async () => {
    const { auth } = make();

    const out = await auth.signIn(user());

    expect(out.isSignedIn).toBe(true);
    expect(outage.reached(REPLICA)).toBe(false);
  });

  test('the primary going down mid-flight fails sign-in over to the replica', async () => {
    const { auth } = make();
    outage.down(PRIMARY);

    const out = await auth.signIn(user());

    expect(out.isSignedIn).toBe(true);
    expect(outage.reached(REPLICA)).toBe(true);
  });

  test('a token the replica issued is accepted by the primary', async () => {
    const { auth, storage } = make();
    outage.down(PRIMARY);
    await auth.signIn(user());
    outage.down(null);
    outage.reset();

    // Same session, primary healthy again: the replica-issued token has to work.
    const attributes = await make({ storage }).auth.fetchUserAttributes();

    expect(Object.keys(attributes).length).toBeGreaterThan(0);
    expect(outage.regionsUsed()).toEqual([PRIMARY]);
  });

  test('both regions issue tokens carrying the same issuer', async () => {
    const { auth: viaPrimary } = make();
    await viaPrimary.signIn(user());
    const primaryIss = (await viaPrimary.fetchAuthSession()).tokens!.accessToken.payload['iss'];

    outage.down(PRIMARY);
    const { auth: viaReplica } = make();
    await viaReplica.signIn(user());
    const replicaIss = (await viaReplica.fetchAuthSession()).tokens!.accessToken.payload['iss'];

    expect(replicaIss).toBe(primaryIss);
  });

  test('a refresh fails over and the replica accepts the primary refresh token', async () => {
    const { auth, storage } = make();
    await auth.signIn(user());
    outage.reset();
    outage.down(PRIMARY);

    const { tokens } = await make({ storage, threshold: 86400 }).auth.fetchAuthSession();

    expect(tokens).toBeDefined();
    expect(outage.reached(REPLICA)).toBe(true);
  });

  test('a wrong password is a 4xx, so it never leaves the primary', async () => {
    const { auth } = make();

    await expect(auth.signIn({ username: env.username, password: 'wrong-on-purpose' }))
      .rejects.toThrow();

    expect(outage.reached(REPLICA)).toBe(false);
  });

  test('an operation absent from mrrConfig surfaces the primary 503 unchanged', async () => {
    const { storage } = make();
    await make({ storage }).auth.signIn(user());
    outage.reset();
    outage.down(PRIMARY);

    const { auth } = make({ storage, operations: ['signIn'] });
    const error = await auth.fetchUserAttributes().then(() => null, (err: unknown) => err);

    expect((error as { statusCode?: number }).statusCode).toBe(503);
    expect(outage.reached(REPLICA)).toBe(false);
  });

  test('a write reaches the replica and fails there, carrying the primary error as cause', async () => {
    const { storage } = make();
    await make({ storage }).auth.signIn(user());
    outage.reset();
    outage.down(PRIMARY);

    const { auth } = make({ storage });
    const error = await auth
      .updateUserAttribute({ userAttribute: { attributeKey: 'nickname', value: 'mrr-integ' } })
      .then(() => null, (err: unknown) => err);

    expect(outage.reached(REPLICA)).toBe(true);
    expect((error as { name?: string }).name).toBe('OperationNotEnabledException');
    expect((error as { cause?: { statusCode?: number } }).cause?.statusCode).toBe(503);
  });

  test('a network error is not a 5xx, so it does not fail over', async () => {
    const { auth } = make();
    outage.unreachable(PRIMARY);

    await expect(auth.signIn(user())).rejects.toThrow();

    expect(outage.reached(REPLICA)).toBe(false);
    expect(outage.calls.length).toBeGreaterThan(1);
  });

  test('routeRegion sends a whole sign-in to the replica and keeps it there', async () => {
    const asked: MRROperation[] = [];
    const { auth } = make({
      routeRegion: ({ operation }) => { asked.push(operation); return REPLICA; },
    });

    const out = await auth.signIn(user());

    expect(out.isSignedIn).toBe(true);
    expect(outage.regionsUsed()).toEqual([REPLICA]);
    expect(asked).toEqual(['signIn']);
  });

  test('routeRegion can send one read to the replica and leave the rest at home', async () => {
    const { storage } = make();
    await make({ storage }).auth.signIn(user());
    outage.reset();

    const { auth } = make({
      storage,
      routeRegion: ({ operation }) => (operation === 'fetchUserAttributes' ? REPLICA : PRIMARY),
    });
    await auth.fetchUserAttributes();

    expect(outage.regionsUsed()).toEqual([REPLICA]);
  });

  test('the region routeRegion chose going down fails over to the other one', async () => {
    const { storage } = make();
    await make({ storage }).auth.signIn(user());
    outage.reset();
    outage.down(REPLICA);
    const failedRegions: string[] = [];

    const { auth } = make({
      storage,
      routeRegion: () => REPLICA,
      failoverRegion: ({ failedRegion }) => { failedRegions.push(failedRegion); return PRIMARY; },
    });
    const attributes = await auth.fetchUserAttributes();

    expect(Object.keys(attributes).length).toBeGreaterThan(0);
    expect(failedRegions).toEqual([REPLICA]);
  });

  test('a routeRegion that throws fails the call and sends nothing', async () => {
    const { auth } = make({
      routeRegion: () => { throw new Error('router is broken'); },
    });

    await expect(auth.signIn(user())).rejects.toThrow('router is broken');

    expect(outage.calls).toHaveLength(0);
  });

  test('a failoverRegion that throws leaves the replica untried', async () => {
    const { auth } = make({
      failoverRegion: () => { throw new Error('chooser is broken'); },
    });
    outage.down(PRIMARY);

    await expect(auth.signIn(user())).rejects.toThrow('chooser is broken');

    expect(outage.reached(REPLICA)).toBe(false);
  });

  test('a challenge failing in the primary asks for a restart, and the next sign-in starts in the replica', async () => {
    const { auth, storage } = make();
    const started = await auth.signIn({
      username: env.username,
      options: { authFlowType: 'USER_AUTH' },
    });
    expect(started.nextStep.signInStep).toBe('CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION');

    await auth.confirmSignIn({ challengeResponse: 'PASSWORD_SRP' });
    outage.down(PRIMARY);
    await expect(auth.confirmSignIn({ challengeResponse: env.password }))
      .rejects.toBeInstanceOf(SignInRestartRequiredException);

    outage.down(null);
    outage.reset();
    const restarted = await make({ storage }).auth.signIn(user());

    expect(restarted.isSignedIn).toBe(true);
    expect(outage.regionsUsed()).toEqual([REPLICA]);
  });
});
