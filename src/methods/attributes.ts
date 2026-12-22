import type {
  UpdateUserAttributeOutput,
  UpdateUserAttributeInput,
  UpdateUserAttributesInput,
  UpdateUserAttributesOutput,
  DeleteUserAttributesInput,
  SendUserAttributeVerificationCodeInput,
  SendUserAttributeVerificationCodeOutput,
  ConfirmUserAttributeInput,
  FetchUserAttributesOutput,
} from '../types';
import { UserUnAuthenticatedException } from '../types';
import { cognitoFetch, type RequestTarget } from '../transport';
import { parseCodeDelivery } from './password';

export async function fetchUserAttributes(endpoint: RequestTarget, accessToken: string): Promise<FetchUserAttributesOutput> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'GetUser',
    body: { AccessToken: accessToken },
  });

  const attributes: FetchUserAttributesOutput = {};
  for (const { Name, Value } of (response['UserAttributes'] ?? []) as { Name?: string; Value?: string }[]) {
    if (Name) attributes[Name] = Value;
  }
  return attributes;
}

export async function updateUserAttribute(
  endpoint: RequestTarget, accessToken: string,
  input: UpdateUserAttributeInput,
): Promise<UpdateUserAttributeOutput> {
  const { attributeKey, value } = input.userAttribute;
  const result = await updateUserAttributes(endpoint, accessToken, {
    userAttributes: { [attributeKey]: value },
    options: input.options,
  });
  return result[attributeKey];
}

export async function updateUserAttributes(
  endpoint: RequestTarget, accessToken: string,
  input: UpdateUserAttributesInput,
): Promise<UpdateUserAttributesOutput> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'UpdateUserAttributes',
    body: {
      AccessToken: accessToken,
      UserAttributes: Object.entries(input.userAttributes).map(([Name, Value]) => ({ Name, Value })),
      ClientMetadata: input.options?.clientMetadata,
    },
  });

  const deliveries = (response['CodeDeliveryDetailsList'] ?? []) as Record<string, unknown>[];
  const deliveryByAttr = new Map<string, Record<string, unknown>>();
  for (const d of deliveries) deliveryByAttr.set(d['AttributeName'] as string, d);

  const result: UpdateUserAttributesOutput = {};
  for (const key of Object.keys(input.userAttributes)) {
    const delivery = deliveryByAttr.get(key);
    result[key] = delivery
      ? { isUpdated: false, nextStep: { updateAttributeStep: 'CONFIRM_ATTRIBUTE_WITH_CODE', codeDeliveryDetails: parseCodeDelivery(delivery) } }
      : { isUpdated: true, nextStep: { updateAttributeStep: 'DONE' } };
  }
  return result;
}

export async function deleteUserAttributes(
  endpoint: RequestTarget, accessToken: string,
  input: DeleteUserAttributesInput,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  await cognitoFetch(endpoint, {
    operation: 'DeleteUserAttributes',
    body: { AccessToken: accessToken, UserAttributeNames: input.userAttributeKeys },
  });
}

export async function sendUserAttributeVerificationCode(
  endpoint: RequestTarget, accessToken: string,
  input: SendUserAttributeVerificationCodeInput,
): Promise<SendUserAttributeVerificationCodeOutput> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'GetUserAttributeVerificationCode',
    body: { AccessToken: accessToken, AttributeName: input.userAttributeKey, ClientMetadata: input.options?.clientMetadata },
  });

  return parseCodeDelivery(response['CodeDeliveryDetails']);
}

export async function confirmUserAttribute(
  endpoint: RequestTarget, accessToken: string,
  input: ConfirmUserAttributeInput,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  await cognitoFetch(endpoint, {
    operation: 'VerifyUserAttribute',
    body: { AccessToken: accessToken, AttributeName: input.userAttributeKey, Code: input.confirmationCode },
  });
}
