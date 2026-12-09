import type { FetchMFAPreferenceOutput, UpdateMFAPreferenceInput, TOTPSetupDetails, VerifyTOTPSetupInput, MFAType, MFAPreference } from '../types';
import { UserUnAuthenticatedException, CodeMismatchException } from '../types';
import { cognitoFetch } from '../transport';

export async function fetchMFAPreference(
  endpoint: string, accessToken: string,
): Promise<FetchMFAPreferenceOutput> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'GetUser',
    body: { AccessToken: accessToken },
  });

  const mapType = (s: string): MFAType | undefined => {
    if (s === 'SMS_MFA') return 'SMS';
    if (s === 'SOFTWARE_TOKEN_MFA') return 'TOTP';
    if (s === 'EMAIL_OTP') return 'EMAIL';
    return undefined;
  };

  const preferredRaw = response['PreferredMfaSetting'] as string | undefined;
  const settingList = response['UserMFASettingList'] as string[] | undefined;

  return {
    preferred: preferredRaw ? mapType(preferredRaw) : undefined,
    enabled: settingList
      ? settingList.map(mapType).filter((t): t is MFAType => t !== undefined)
      : undefined,
  };
}

export async function updateMFAPreference(
  endpoint: string, accessToken: string,
  input: UpdateMFAPreferenceInput,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const mapPref = (pref?: MFAPreference) => {
    switch (pref) {
      case 'DISABLED': return { Enabled: false };
      case 'PREFERRED': return { Enabled: true, PreferredMfa: true };
      case 'ENABLED': return { Enabled: true };
      case 'NOT_PREFERRED': return { Enabled: true, PreferredMfa: false };
      default: return undefined;
    }
  };

  await cognitoFetch(endpoint, {
    operation: 'SetUserMFAPreference',
    body: {
      AccessToken: accessToken,
      SMSMfaSettings: mapPref(input.sms),
      SoftwareTokenMfaSettings: mapPref(input.totp),
      EmailMfaSettings: mapPref(input.email),
    },
  });
}

export function totpSetupDetails(sharedSecret: string, username?: string): TOTPSetupDetails {
  return {
    sharedSecret,
    getSetupUri(appName: string, accountName?: string): URL {
      const account = accountName ?? username ?? 'user';
      return new URL(`otpauth://totp/${encodeURIComponent(appName)}:${encodeURIComponent(account)}?secret=${sharedSecret}&issuer=${encodeURIComponent(appName)}`);
    },
  };
}

export async function setUpTOTP(
  endpoint: string, accessToken: string, username: string | undefined,
): Promise<TOTPSetupDetails> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'AssociateSoftwareToken',
    body: { AccessToken: accessToken },
  });

  return totpSetupDetails(response['SecretCode'] as string, username);
}

export async function verifyTOTPSetup(
  endpoint: string, accessToken: string,
  input: VerifyTOTPSetupInput,
): Promise<void> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'VerifySoftwareToken',
    body: {
      AccessToken: accessToken,
      UserCode: input.code,
      FriendlyDeviceName: input.options?.friendlyDeviceName,
    },
  });

  // Cognito returns HTTP 200 with { Status: 'SUCCESS' | 'ERROR' }, a 400 can incorrectly just be returned as a status
  if (response['Status'] !== 'SUCCESS') {
    throw new CodeMismatchException('TOTP code verification failed');
  }
}
