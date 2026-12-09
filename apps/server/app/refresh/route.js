import { handleForm } from '../../lib/auth.js';

export function POST(request) {
  return handleForm(request, (auth) => auth.fetchAuthSession({ forceRefresh: true }));
}
