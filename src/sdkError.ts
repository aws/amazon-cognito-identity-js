import { CognitoAuthError, type CognitoAuthErrorName } from './types';

export function sdkError(message: string, name: CognitoAuthErrorName, recoverySuggestion: string): CognitoAuthError {
  const error = new CognitoAuthError(message, name);
  error.recoverySuggestion = recoverySuggestion;
  return error;
}

export const SERVER_ENTRY_SUGGESTION = "Create the client with createCognitoServerAuth from 'amazon-cognito-identity-js/server'.";
export const FOR_REQUEST_SUGGESTION = 'Create a storage adapter for each request, such as a CookieStorageAdapter, and call serverAuth.forRequest(storage) before each operation.';
export const PASSWORD_SUGGESTION = "Pass password to signIn, or sign in without one using authFlowType 'USER_AUTH' and a preferredChallenge such as 'EMAIL_OTP' or 'WEB_AUTHN'.";
export const PENDING_SIGN_IN_SUGGESTION = 'Call signIn first and answer its nextStep within 3 minutes. On a server, pass forRequest the cookies that the signIn response set.';
export const NETWORK_SUGGESTION = 'Check the network connection and that endpoint points at Cognito, then try again.';
