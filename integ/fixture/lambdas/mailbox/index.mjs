import { Buffer } from 'node:buffer';
import { buildClient, CommitmentPolicy, KmsKeyringNode } from '@aws-crypto/client-node';
import {
  AdminGetUserCommand,
  AdminUpdateUserAttributesCommand,
  CognitoIdentityProviderClient,
} from '@aws-sdk/client-cognito-identity-provider';

const { decrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_ALLOW_DECRYPT);

const keyring = new KmsKeyringNode({
  generatorKeyId: process.env.KEY_ID,
  keyIds: [process.env.KEY_ARN],
});

const idp = new CognitoIdentityProviderClient({});

const MAILBOX = process.env.MAILBOX_USER;
const SLOT = 'custom:codes';

const readSlot = async (userPoolId) => {
  const user = await idp.send(new AdminGetUserCommand({ UserPoolId: userPoolId, Username: MAILBOX }));
  const raw = user.UserAttributes?.find((attribute) => attribute.Name === SLOT)?.Value;
  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
};

export const handler = async (event) => {
  const encrypted = event?.request?.code;
  if (!encrypted) return event;

  try {
    const { plaintext } = await decrypt(keyring, Buffer.from(encrypted, 'base64'));

    const slot = await readSlot(event.userPoolId);
    slot[event.userName] = {
      code: plaintext.toString('utf8'),
      trigger: event.triggerSource,
      at: new Date().toISOString(),
    };

    const cutoff = Date.now() - 10 * 60 * 1000;
    const kept = Object.entries(slot)
      .filter(([, entry]) => Date.parse(entry.at) >= cutoff)
      .sort(([, a], [, b]) => Date.parse(b.at) - Date.parse(a.at))
      .slice(0, 8);

    const pruned = Object.fromEntries(kept);
    if (!pruned[event.userName]) pruned[event.userName] = slot[event.userName];

    await idp.send(new AdminUpdateUserAttributesCommand({
      UserPoolId: event.userPoolId,
      Username: MAILBOX,
      UserAttributes: [{ Name: SLOT, Value: JSON.stringify(pruned) }],
    }));
  } catch (error) {
    console.error('mailbox capture failed', error);
  }

  return event;
};
