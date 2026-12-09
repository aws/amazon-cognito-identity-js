const REQUIRED_PREFIX = 'v10-sdk-integ-';

export const handler = async (event) => {
  const username = event.userName ?? '';

  if (!username.startsWith(REQUIRED_PREFIX)) {
    throw new Error(`username must start with ${REQUIRED_PREFIX}`);
  }

  event.response.autoConfirmUser = true;
  event.response.autoVerifyEmail = true;

  return event;
};
