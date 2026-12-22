import type { AuthWebAuthnCredential, ListWebAuthnCredentialsInput, ListWebAuthnCredentialsOutput, DeleteWebAuthnCredentialInput } from '../types';
import { UserUnAuthenticatedException } from '../types';
import { cognitoFetch, type RequestTarget } from '../transport';
import { assertValidCredentialCreationOptions } from '../passkey/types';

export async function associateWebAuthnCredential(
  endpoint: RequestTarget, accessToken: string,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const startResponse = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'StartWebAuthnRegistration',
    body: { AccessToken: accessToken },
  });

  const { registerPasskey } = await import('../passkey/index');
  const options = startResponse['CredentialCreationOptions'];
  assertValidCredentialCreationOptions(options);
  const credential = await registerPasskey(options);

  await cognitoFetch(endpoint, {
    operation: 'CompleteWebAuthnRegistration',
    body: { AccessToken: accessToken, Credential: credential },
  });
}

export async function listWebAuthnCredentials(
  endpoint: RequestTarget, accessToken: string,
  input: ListWebAuthnCredentialsInput = {},
): Promise<ListWebAuthnCredentialsOutput> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'ListWebAuthnCredentials',
    body: { AccessToken: accessToken, MaxResults: input.pageSize, NextToken: input.nextToken },
  });

  const page = (response['Credentials'] ?? []) as Record<string, unknown>[];
  const credentials: AuthWebAuthnCredential[] = page.map((c) => ({
    credentialId: c['CredentialId'] as string | undefined,
    friendlyCredentialName: c['FriendlyCredentialName'] as string | undefined,
    relyingPartyId: c['RelyingPartyId'] as string | undefined,
    authenticatorAttachment: c['AuthenticatorAttachment'] as string | undefined,
    authenticatorTransports: c['AuthenticatorTransports'] as string[] | undefined,
    createdAt: c['CreatedAt'] ? new Date((c['CreatedAt'] as number) * 1000) : undefined,
  }));

  return { credentials, nextToken: response['NextToken'] as string | undefined };
}

export async function deleteWebAuthnCredential(
  endpoint: RequestTarget, accessToken: string,
  input: DeleteWebAuthnCredentialInput,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  await cognitoFetch(endpoint, {
    operation: 'DeleteWebAuthnCredential',
    body: { AccessToken: accessToken, CredentialId: input.credentialId },
  });
}
