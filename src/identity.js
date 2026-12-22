export function tokenIntrospector(settings, pseudonym, fetcher = fetch) {
  const { endpoint, clientId, clientSecret, audience, issuer } = settings;
  const url = new URL(endpoint);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash ||
      [clientId, clientSecret, audience, issuer].some(value => typeof value !== 'string' || !value)) {
    throw new Error('Introspection requires an HTTPS endpoint, client credentials, audience, and issuer');
  }
  const formEncode = value => new URLSearchParams([['', value]]).toString().slice(1);
  const credentials = Buffer.from(formEncode(clientId) + ':' + formEncode(clientSecret)).toString('base64');
  return async function identify(authorization) {
    const bearer = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i.exec(authorization ?? '');
    if (!bearer || bearer[1].length > 8192) return null;
    const response = await fetcher(url, {
      method: 'POST',
      headers: { authorization: 'Basic ' + credentials, accept: 'application/json' },
      body: new URLSearchParams({ token: bearer[1], token_type_hint: 'access_token' }),
      redirect: 'error',
      signal: AbortSignal.timeout(2500)
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('Introspection unavailable');
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
      size += chunk.length;
      if (size > 16_384) throw new Error('Invalid introspection response');
      chunks.push(chunk);
    }
    const claims = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    if (claims?.active !== true || claims.iss !== issuer ||
        !(claims.aud === audience || Array.isArray(claims.aud) && claims.aud.includes(audience)) ||
        typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 512 ||
        !Number.isSafeInteger(claims.exp) || claims.exp <= now ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > now))) {
      return null;
    }
    return {
      id: pseudonym(JSON.stringify(['oauth', issuer, claims.sub])),
      roles: Array.isArray(claims.roles) ? claims.roles.filter(role => typeof role === 'string') : []
    };
  };
}
