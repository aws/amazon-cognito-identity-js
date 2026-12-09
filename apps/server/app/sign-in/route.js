import { handleForm } from '../../lib/auth.js';

export function POST(request) {
  return handleForm(request, async (auth, form) => {
    const out = await auth.signIn({ username: form.get('username'), password: form.get('password') });
    if (!out.isSignedIn) throw new Error(`Sign-in stopped at ${out.nextStep.signInStep}`);
  });
}
