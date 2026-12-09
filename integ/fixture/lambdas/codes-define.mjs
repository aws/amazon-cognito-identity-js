const ALLOWED_PREFIX = 'v10-sdk-integ-customauth-';

export const handler = async (event) => {
  if (!(event.userName ?? '').startsWith(ALLOWED_PREFIX)) {
    event.response.issueTokens = false;
    event.response.failAuthentication = true;
    return event;
  }

  const sessions = event.request.session ?? [];

  if (sessions.length === 0) {
    event.response.challengeName = 'CUSTOM_CHALLENGE';
    event.response.issueTokens = false;
    event.response.failAuthentication = false;
    return event;
  }

  const last = sessions[sessions.length - 1];
  event.response.issueTokens = Boolean(last.challengeResult);
  event.response.failAuthentication = !last.challengeResult;
  return event;
};
