import { headers } from 'next/headers';
import { sessionFor } from '../lib/auth.js';

export const dynamic = 'force-dynamic';

export default async function Home({ searchParams }) {
  const { error } = await searchParams;
  const { auth } = sessionFor((await headers()).get('cookie'));
  const { tokens } = await auth.fetchAuthSession();

  if (!tokens) {
    return (
      <main>
        <p id="status">Signed out</p>
        <p id="error">{error ?? ''}</p>
        <form method="post" action="/sign-in">
          <input id="username" name="username" autoComplete="username" />
          <input id="password" name="password" type="password" autoComplete="current-password" />
          <button id="sign-in" type="submit">Sign in</button>
        </form>
      </main>
    );
  }

  return (
    <main>
      <p id="status">Signed in as {tokens.accessToken.payload.username}</p>
      <p id="error">{error ?? ''}</p>
      <p id="token">{String(tokens.accessToken.payload.jti)}</p>
      <form method="post" action="/refresh">
        <button id="refresh" type="submit">Refresh tokens</button>
      </form>
      <form method="post" action="/sign-out">
        <button id="sign-out" type="submit">Sign out</button>
      </form>
    </main>
  );
}
