import { UserUnAuthenticatedException } from '../types';
import { cognitoFetch } from '../transport';

export async function globalSignOut(endpoint: string, accessToken: string): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  await cognitoFetch(endpoint, {
    operation: 'GlobalSignOut',
    body: { AccessToken: accessToken },
  });
}

export async function deleteUser(endpoint: string, accessToken: string): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  await cognitoFetch(endpoint, {
    operation: 'DeleteUser',
    body: { AccessToken: accessToken },
  });
}
