import type { FetchMFAPreferenceOutput, UpdateMFAPreferenceInput, TOTPSetupDetails, VerifyTOTPSetupInput, MFAType, MFAPreference } from '../types';
import { UserUnAuthenticatedException, CodeMismatchException } from '../types';
import { cognitoFetch, type RequestTarget } from '../transport';

export async function fetchMFAPreference(
  endpoint: RequestTarget, accessToken: string,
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
    // Passkey MFA is reported on its own, because it's on or off but never preferred. Like `enabled`, it's
    // undefined when the user has no MFA at all.
    webauthn: settingList ? (settingList.includes('WEB_AUTHN_MFA') ? 'ENABLED' : 'DISABLED') : undefined,
  };
}

/** `UserMFASettingList` names, and the SetUserMFAPreference setting each one belongs to. */
const MFA_SETTINGS: readonly [setting: string, bodyKey: string][] = [
  ['SMS_MFA', 'SMSMfaSettings'],
  ['SOFTWARE_TOKEN_MFA', 'SoftwareTokenMfaSettings'],
  ['EMAIL_OTP', 'EmailMfaSettings'],
];

export async function updateMFAPreference(
  endpoint: RequestTarget, accessToken: string,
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

  const body: Record<string, unknown> = {
    AccessToken: accessToken,
    SMSMfaSettings: mapPref(input.sms),
    SoftwareTokenMfaSettings: mapPref(input.totp),
    EmailMfaSettings: mapPref(input.email),
  };

  const webAuthn = input.webauthn === 'ENABLED' ? { Enabled: true } : input.webauthn === 'DISABLED' ? { Enabled: false } : undefined;
  if (webAuthn) {
    body['WebAuthnMfaSettings'] = webAuthn;
    // Cognito rejects a passkey MFA change that doesn't also carry another MFA method ("WebAuthn MFA requires
    // enabling an additional MFA setting"). Send the user's other methods as they are now, keeping which one is
    // preferred. Methods the caller set in this call keep the caller's value.
    const user = await cognitoFetch<Record<string, unknown>>(endpoint, {
      operation: 'GetUser',
      body: { AccessToken: accessToken },
    });
    const enabled = (user['UserMFASettingList'] as string[] | undefined) ?? [];
    const preferred = user['PreferredMfaSetting'] as string | undefined;
    for (const [setting, bodyKey] of MFA_SETTINGS) {
      if (body[bodyKey] === undefined && enabled.includes(setting)) {
        body[bodyKey] = { Enabled: true, PreferredMfa: preferred === setting };
      }
    }
  }

  await cognitoFetch(endpoint, { operation: 'SetUserMFAPreference', body });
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
  endpoint: RequestTarget, accessToken: string, username: string | undefined,
): Promise<TOTPSetupDetails> {
  if (!accessToken) throw new UserUnAuthenticatedException();

  const response = await cognitoFetch<Record<string, unknown>>(endpoint, {
    operation: 'AssociateSoftwareToken',
    body: { AccessToken: accessToken },
  });

  return totpSetupDetails(response['SecretCode'] as string, username);
}

export async function verifyTOTPSetup(
  endpoint: RequestTarget, accessToken: string,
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
