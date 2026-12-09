import {
  AdminDeleteUserCommand,
  CognitoIdentityProviderClient,
  ListUsersCommand,
} from '@aws-sdk/client-cognito-identity-provider';

const PREFIX = 'v10-sdk-integ-';
const idp = new CognitoIdentityProviderClient({});

const list = (value) => (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);

export const handler = async () => {
  const poolIds = list(process.env.POOL_IDS);
  const keep = new Set(list(process.env.KEEP_USERS));
  const cutoff = Date.now() - Number(process.env.MAX_AGE_HOURS ?? '24') * 60 * 60 * 1000;
  const deleted = {};

  for (const UserPoolId of poolIds) {
    const stale = [];
    let PaginationToken;
    do {
      const page = await idp.send(new ListUsersCommand({ UserPoolId, Filter: `username ^= "${PREFIX}"`, PaginationToken }));
      for (const user of page.Users ?? []) {
        const created = user.UserCreateDate?.getTime() ?? Date.now();
        if (user.Username?.startsWith(PREFIX) && !keep.has(user.Username) && created < cutoff) stale.push(user.Username);
      }
      PaginationToken = page.PaginationToken;
    } while (PaginationToken);

    for (const Username of stale) {
      await idp.send(new AdminDeleteUserCommand({ UserPoolId, Username }));
    }
    deleted[UserPoolId] = stale;
  }

  console.log(JSON.stringify({ deleted }));
  return deleted;
};
