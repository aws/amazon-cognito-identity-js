import { CookieStorageAdapter, createCognitoServerAuth } from 'amazon-cognito-identity-js/server';

let serverAuth;

function shared() {
  serverAuth ??= createCognitoServerAuth({
    userPoolId: process.env.E2E_POOL,
    clientId: process.env.E2E_SECRET_CLIENT,
    clientSecret: process.env.E2E_SECRET,
  });
  return serverAuth;
}

export function sessionFor(cookieHeader) {
  const storage = new CookieStorageAdapter(process.env.E2E_SECRET_CLIENT);
  storage.loadFromRequest(cookieHeader ?? '');
  return { storage, auth: shared().forRequest(storage) };
}

export async function handleForm(request, action) {
  const { storage, auth } = sessionFor(request.headers.get('cookie'));
  let location = '/';
  try {
    await action(auth, await request.formData());
  } catch (error) {
    location = `/?error=${encodeURIComponent(error.name)}`;
  }
  const response = new Response(null, { status: 303, headers: { location } });
  for (const header of storage.getSetCookieHeaders()) response.headers.append('set-cookie', header);
  return response;
}
