const ANSWER = 'v10-integ-answer';

export const handler = async (event) => {
  event.response.publicChallengeParameters = { question: 'what is the integ answer?' };
  event.response.privateChallengeParameters = { answer: ANSWER };
  event.response.challengeMetadata = 'V10_INTEG_CHALLENGE';
  return event;
};
