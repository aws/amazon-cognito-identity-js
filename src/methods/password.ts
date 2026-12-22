import type { ResetPasswordOutput, CodeDeliveryDetails, ResetPasswordInput, ConfirmResetPasswordInput, UpdatePasswordInput } from '../types';
import { UserUnAuthenticatedException } from '../types';
import { cognitoFetch, type RequestTarget } from '../transport';
import type { UserContextData } from '../userContextData';

export function parseCodeDelivery(raw: unknown): CodeDeliveryDetails {
  if (!raw || typeof raw !== 'object') return {};
  const obj = raw as Record<string, unknown>;
  return {
    destination: obj['Destination'] as string | undefined,
    deliveryMedium: obj['DeliveryMedium'] as 'SMS' | 'EMAIL' | undefined,
    attributeName: obj['AttributeName'] as string | undefined,
  };
}

export async function resetPassword(
  endpoint: RequestTarget, clientId: string,
  input: ResetPasswordInput,
  secretHash: string | undefined,
  userContextData: UserContextData | undefined,
): Promise<ResetPasswordOutput> {
  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'ForgotPassword',
    body: {
      ClientId: clientId,
      Username: input.username,
      SecretHash: secretHash,
      ClientMetadata: input.options?.clientMetadata,
      UserContextData: userContextData,
    },
  });

  return {
    isPasswordReset: false,
    nextStep: {
      resetPasswordStep: 'CONFIRM_RESET_PASSWORD_WITH_CODE',
      codeDeliveryDetails: parseCodeDelivery(response['CodeDeliveryDetails']),
    },
  };
}

export async function confirmResetPassword(
  endpoint: RequestTarget, clientId: string,
  input: ConfirmResetPasswordInput,
  secretHash: string | undefined,
  userContextData: UserContextData | undefined,
): Promise<void> {
  await cognitoFetch(endpoint, {
    operation: 'ConfirmForgotPassword',
    body: {
      ClientId: clientId,
      Username: input.username,
      SecretHash: secretHash,
      ConfirmationCode: input.confirmationCode,
      Password: input.newPassword,
      ClientMetadata: input.options?.clientMetadata,
      UserContextData: userContextData,
    },
  });
}

export async function updatePassword(
  endpoint: RequestTarget, accessToken: string,
  input: UpdatePasswordInput,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  await cognitoFetch(endpoint, {
    operation: 'ChangePassword',
    body: {
      AccessToken: accessToken,
      PreviousPassword: input.oldPassword,
      ProposedPassword: input.newPassword,
    },
  });
}
