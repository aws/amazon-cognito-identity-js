export interface UserContextData {
  EncodedData?: string;
}

interface AdvancedSecurityDataCollector {
  getData(username: string, userPoolId: string, clientId: string): string | undefined;
}

export function getUserContextData(username: string, userPoolId: string, clientId: string): UserContextData | undefined {
  if (typeof window === 'undefined') return undefined;
  const collector = (window as { AmazonCognitoAdvancedSecurityData?: AdvancedSecurityDataCollector }).AmazonCognitoAdvancedSecurityData;
  if (collector === undefined) return undefined;
  let encodedData: string | undefined;
  try {
    encodedData = collector.getData(username, userPoolId, clientId);
  } catch {
    return undefined;
  }
  return encodedData ? { EncodedData: encodedData } : {};
}
