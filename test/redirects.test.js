'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { resolveChain, detectMetaRefresh, detectMetaRefreshTargets, detectJsRedirect, sameSite } = require('../lib/redirects');
const { assertSafeUrl } = require('../lib/ssrf');

// Build a mock fetcher from a map of url -> response.
function mockFetch(map) {
  return async (url) => {
    if (!(url in map)) return { url, error: 'network-error', errorDetail: 'no mock' };
    return Object.assign({ url, headers: {}, body: '', tls: { valid: true } }, map[url]);
  };
}

const allowAll = async () => ({ safe: true });

test('sameSite treats subdomains as same site', () => {
  assert.equal(sameSite('www.example.com', 'example.com'), true);
  assert.equal(sameSite('example.com', 'evil.com'), false);
});

test('sameSite distinguishes registrable domains under multi-label public suffixes', () => {
  // Different tenants on a shared public suffix are NOT the same site.
  assert.equal(sameSite('victim-a.github.io', 'attacker-b.github.io'), false);
  assert.equal(sameSite('evil.co.uk', 'bank.co.uk'), false);
  // www -> apex on a multi-label ccTLD is still the same site (no false WARN).
  assert.equal(sameSite('www.bank.co.uk', 'bank.co.uk'), true);
});

test('sameSite handles deep multi-tenant hosts (github.io tenants, S3 buckets, r2.dev)', () => {
  // A subdomain of a tenant is still that tenant.
  assert.equal(sameSite('app.myorg.github.io', 'myorg.github.io'), true);
  // Distinct tenants on shared multi-tenant infra are NOT same-site.
  assert.equal(sameSite('a.r2.dev', 'b.r2.dev'), false);
  assert.equal(sameSite('shop.appspot.com', 'evil.appspot.com'), false);
  // AWS S3: distinct buckets (incl. 4-label regional forms) are cross-domain.
  assert.equal(sameSite('bucket-a.s3.us-west-2.amazonaws.com', 'bucket-b.s3.us-west-2.amazonaws.com'), false);
  assert.equal(sameSite('bucket-a.s3.amazonaws.com', 'bucket-b.s3.amazonaws.com'), false);
  // More ccTLD second-levels.
  assert.equal(sameSite('victim.gov.uk', 'evil.gov.uk'), false);
});

test('detectJsRedirect flags client-side location redirects, ignores clean pages', () => {
  assert.equal(detectJsRedirect('<script>window.location = "https://evil.example/x"</script>'), true);
  assert.equal(detectJsRedirect('<script>location.href="https://evil.example/x"</script>'), true);
  assert.equal(detectJsRedirect('<script>location.replace("https://evil.example/x")</script>'), true);
  assert.equal(detectJsRedirect('<script>top.location.assign("https://evil.example/x")</script>'), true);
  assert.equal(detectJsRedirect('<html><body>just a normal page</body></html>'), false);
  // A relative in-page anchor is not an absolute-URL redirect signal.
  assert.equal(detectJsRedirect('<script>location = "#section"</script>'), false);
});

test('resolveChain surfaces a JS redirect on the terminal page', async () => {
  const fetch = mockFetch({
    'https://a.com/': { statusCode: 200, body: '<script>window.location="https://evil.example/scam"</script>' },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://a.com/');
  assert.equal(r.jsRedirect, true);
});

test('resolveChain follows a clean single-hop chain to a final page', async () => {
  const fetch = mockFetch({
    'https://a.com/': { statusCode: 200, body: '<title>Home</title>', tls: { valid: true } },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://a.com/');
  assert.equal(r.redirectCount, 0);
  assert.equal(r.crossDomain, false);
});

test('resolveChain records hops, cross-domain and http flags', async () => {
  const fetch = mockFetch({
    'https://a.com/': { statusCode: 301, headers: { location: 'http://b.com/next' } },
    'http://b.com/next': { statusCode: 302, headers: { location: 'https://b.com/final' } },
    'https://b.com/final': { statusCode: 200, body: 'ok' },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://b.com/final');
  assert.equal(r.redirectCount, 2);
  assert.equal(r.crossDomain, true);
  assert.equal(r.insecureHop, true);
  assert.equal(r.hops[1].insecure, true);
  assert.equal(r.hops[1].crossDomain, true);
});

test('resolveChain detects meta-refresh redirects', async () => {
  const fetch = mockFetch({
    'https://a.com/': { statusCode: 200, body: '<meta http-equiv="refresh" content="0; url=https://a.com/landing">' },
    'https://a.com/landing': { statusCode: 200, body: 'done' },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://a.com/landing');
  assert.equal(r.hops[0].redirectType, 'meta-refresh');
});

test('resolveChain records per-hop TLS state from the fetch response', async () => {
  // verdict.js FAILs on tlsValid === false at every hop, not just the last, so
  // an intermediate hop's Location header is never read off an unverified
  // connection. That rule is only worth anything if the hop actually carries
  // what the fetch reported.
  const fetch = mockFetch({
    'https://a.com/': {
      statusCode: 302,
      headers: { location: 'https://b.com/' },
      tls: { valid: false, authorizationError: 'CERT_HAS_EXPIRED' },
    },
    'https://b.com/': { statusCode: 200, body: 'ok', tls: { valid: true, authorizationError: null } },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.hops[0].tlsValid, false);
  assert.equal(r.hops[0].tlsError, 'CERT_HAS_EXPIRED');
  assert.equal(r.hops[1].tlsValid, true);
  assert.equal(r.hops[1].tlsError, null);
  // A plain-HTTP hop has no certificate at all — unknown, not "valid".
  const plain = mockFetch({ 'http://c.com/': { statusCode: 200, body: 'ok', tls: null } });
  const p = await resolveChain('http://c.com/', { fetch: plain, guard: allowAll });
  assert.equal(p.hops[0].tlsValid, null);
});

test('resolveChain caps at maxRedirects', async () => {
  const fetch = async (url) => ({ url, statusCode: 302, headers: { location: url + 'x' }, body: '' });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll, maxRedirects: 3 });
  assert.equal(r.error, 'too-many-redirects');
});

test('resolveChain surfaces SSRF refusal on a hop', async () => {
  const fetch = mockFetch({
    'https://a.com/': { statusCode: 302, headers: { location: 'http://169.254.169.254/' } },
  });
  const guard = async (u) => (u.includes('169.254') ? { safe: false, reason: 'private-address' } : { safe: true });
  const r = await resolveChain('https://a.com/', { fetch, guard });
  assert.equal(r.error, 'ssrf-refused');
});

test('resolveChain surfaces a network error', async () => {
  const fetch = mockFetch({});
  const r = await resolveChain('https://dead.com/', { fetch, guard: allowAll });
  assert.equal(r.error, 'network-error');
});

test('resolveChain pins the fetch to the guard-validated address (DNS-rebinding TOCTOU)', async () => {
  // DNS returns a public IP the first time (guard's resolution) and a private
  // IP the second time (a rebinding attacker's flip). The fetch must connect via
  // a lookup pinned to the FIRST, public address — never re-resolving to the
  // private one.
  let calls = 0;
  const lookup = async () => {
    calls += 1;
    return calls === 1 ? ['93.184.216.34'] : ['169.254.169.254'];
  };
  const guard = (u) => assertSafeUrl(u, { lookup });

  let pinnedAddrs = null;
  const fetch = async (url, opts) => {
    pinnedAddrs = await new Promise((resolve, reject) => {
      opts.lookup('example.com', { all: true }, (e, addrs) => (e ? reject(e) : resolve(addrs)));
    });
    return { url, statusCode: 200, headers: {}, body: 'ok', tls: { valid: true } };
  };

  const r = await resolveChain('https://example.com/', { fetch, guard });
  assert.equal(r.finalUrl, 'https://example.com/');
  assert.deepEqual(pinnedAddrs.map((a) => a.address), ['93.184.216.34']);
});

test('detectMetaRefresh returns null when absent', () => {
  assert.equal(detectMetaRefresh('<html>no refresh</html>', 'https://a.com/'), null);
});

test('detectMetaRefresh sees a tag past the old 64 KiB scan window', () => {
  // Pad the page past 65536 bytes and put the real redirect after it: a browser
  // honors it, so the scanner must screen that destination, not the padding page.
  const body = '<p>' + 'x'.repeat(70000) + '</p><meta http-equiv="refresh" content="0; url=https://evil.example/scam">';
  assert.equal(detectMetaRefresh(body, 'https://a.com/'), 'https://evil.example/scam');
});

test('detectJsRedirect stays inside the head prefix so deep app code is not a false hit', () => {
  // Opposite trade-off to detectMetaRefresh above. A missed refresh tag is a
  // bypass, so that scan reads the whole body; a false hit here is a WARN, and
  // WARN is exit 1 — it blocks a legitimate advertiser from publishing. A
  // conditional navigation 70 KB into a bundle is ordinary SPA code.
  const deep = '<p>' + 'x'.repeat(70000) + '</p><script>if (ok) { location.href = "https://example.com/thanks"; }</script>';
  assert.equal(detectJsRedirect(deep), false);
  // The same assignment where a load-time redirect actually lives still fires.
  assert.equal(detectJsRedirect('<script>window.location="https://evil.example/scam"</script>' + 'x'.repeat(70000)), true);
});

test('detectJsRedirect does not fire on HTML attributes that merely end in "location"', () => {
  // Same cost as above: a WARN is exit 1, so a store locator's markup would stop
  // a legitimate advertiser publishing. `\b` matches after a hyphen; these must
  // not be read as an assignment.
  assert.equal(detectJsRedirect('<div data-location="https://maps.example/store/12">'), false);
  assert.equal(detectJsRedirect('<div my-location="https://x.example/">'), false);
  assert.equal(detectJsRedirect('<a data-location-href="https://x.example/">go</a>'), false);
  // The real ones still fire.
  assert.equal(detectJsRedirect('<script>window.location = "https://evil.example/"</script>'), true);
  assert.equal(detectJsRedirect('<script>parent.location.href="https://evil.example/"</script>'), true);
});

test('detectMetaRefresh ignores tags inside comment / script / textarea / style regions', () => {
  const decoys = [
    '<!-- <meta http-equiv="refresh" content="0; url=https://decoy.example/ok"> -->',
    '<script>var s = \'<meta http-equiv="refresh" content="0; url=https://decoy.example/ok">\';</script>',
    '<textarea><meta http-equiv="refresh" content="0; url=https://decoy.example/ok"></textarea>',
    '<style>/* <meta http-equiv="refresh" content="0; url=https://decoy.example/ok"> */</style>',
  ];
  for (const decoy of decoys) {
    // Decoy alone: nothing to follow.
    assert.equal(detectMetaRefresh(decoy, 'https://a.com/'), null, decoy);
    // Decoy first, real tag after: the browser honors the real one, so must we.
    const body = `${decoy}<meta http-equiv="refresh" content="0; url=https://evil.example/scam">`;
    assert.equal(detectMetaRefresh(body, 'https://a.com/'), 'https://evil.example/scam', decoy);
  }
});

test('detectMetaRefresh ends an inert region where the tokenizer ends it, not where a regex would', () => {
  // Well-formed decoys (the test above) prove nothing about the boundaries. Each
  // case here is markup a browser does NOT treat as one long inert region, so
  // the real tag after it is live and must be the destination we screen.
  const EVIL = '<meta http-equiv="refresh" content="0; url=https://evil.example/scam">';
  const cases = {
    // <!--> and <!---> close immediately (abrupt-closing-of-empty-comment).
    'abrupt empty comment': '<!-->',
    'abrupt empty comment with dash': '<!--->',
    'comment closed with --!>': '<!-- decoy --!>',
    // A region opener inside a quoted attribute value is attribute data.
    'opener inside an attribute value': '<img alt="<!--">',
    'script opener inside an attribute value': '<div data-x="<script>">',
    'textarea opener inside an attribute value': '<div data-x="<textarea>">',
    'style opener inside an attribute value': "<div data-x='<style>'>",
    // After the tag name an end tag accepts whitespace or '/', not only '>'.
    'end tag with an attribute': '<script>x</script foo>',
    'self-closed end tag': '<script>x</script/>',
    'end tag with trailing whitespace': '<textarea>x</textarea\n>',
    // Comment syntax inside a script is script text, not a markup comment.
    'comment syntax inside a script': '<script>/* <!-- */ var x = 1;</script>',
    'unclosed comment syntax inside a script': '<script>// <!--</script>',
    // <![CDATA[ is a bogus comment in HTML: it ends at the first '>'.
    'CDATA section': '<![CDATA[ x ]]>',
    'doctype': '<!DOCTYPE html>',
  };
  const DECOY = '<meta http-equiv="refresh" content="0; url=https://decoy.example/ok">';
  for (const [name, prefix] of Object.entries(cases)) {
    // Assert the full target list, not just the first: that pins BOTH sides of
    // the boundary at once. Taking too much as inert drops the evil tag; taking
    // too little picks up a decoy that a browser never honors.
    assert.deepEqual(detectMetaRefreshTargets(prefix + EVIL, 'https://a.com/'), ['https://evil.example/scam'], name);
  }
  // A decoy inside a genuinely inert region stays inert even when the region
  // ends early, and the tag after it is still the only live destination.
  assert.deepEqual(
    detectMetaRefreshTargets(`<!--${DECOY}-->${EVIL}`, 'https://a.com/'),
    ['https://evil.example/scam']
  );
  // A </script> inside a JS string closes the element — this is the case most
  // implementations get wrong in the other direction.
  assert.deepEqual(
    detectMetaRefreshTargets(`<script>var a = "</script>";</script>${EVIL}`, 'https://a.com/'),
    ['https://evil.example/scam']
  );
});

test('detectMetaRefresh ends a TAG where the tokenizer ends it', () => {
  // Where a tag ends decides which bytes are "inside a tag" and therefore not
  // markup. Getting it wrong swallows the live <meta> after it. The trap is
  // that a quote opens an attribute value ONLY in value position: in name
  // position, and inside an unquoted value, it is ordinary data.
  const EVIL = '<meta http-equiv=refresh content=0;url=https://evil.example/scam>';
  const prefixes = {
    'equals in attribute-name position': '<p =">',
    'equals-name spanning a later quote': '<p ="a>',
    'quote inside an unquoted value': '<a href=/x?a=b=">',
    'quote inside an unquoted value, spaced': '<a href = /x?a=b=">',
    'quoted value containing a >': '<img alt="a>b">',
    'single-quoted value containing a >': "<img alt='a>b'>",
    'slash inside an unquoted value': '<a href=/x/y/>',
    'processing-instruction-like bogus comment': '<?php echo "<meta>"; ?>',
  };
  for (const [name, prefix] of Object.entries(prefixes)) {
    assert.equal(detectMetaRefresh(prefix + EVIL, 'https://a.com/'), 'https://evil.example/scam', name);
  }
  // An unterminated quoted value really does swallow the rest, in a browser too.
  assert.equal(detectMetaRefresh('<p a="' + EVIL, 'https://a.com/'), null);
});

test('detectMetaRefresh does not treat raw-text elements as inert inside <svg> / <math>', () => {
  // The raw-text switch is done by the tree builder, and foreign content never
  // performs it — inside <svg>/<math> these are ordinary elements whose content
  // IS markup. Treating them as inert there hides a tag a browser honors.
  const evil = 'https://evil.example/scam';
  const meta = `<meta http-equiv="refresh" content="0;url=${evil}">`;
  for (const root of ['svg', 'math']) {
    for (const el of ['title', 'style', 'textarea', 'iframe', 'noscript', 'xmp']) {
      assert.equal(detectMetaRefresh(`<${root}><${el}>${meta}</${el}></${root}>`, 'https://a.com/'), evil, `${root}>${el}`);
    }
    assert.equal(detectMetaRefresh(`<${root}><plaintext>${meta}`, 'https://a.com/'), evil, `${root}>plaintext`);
  }
  // ...but the same elements are still inert in ordinary HTML, including after
  // foreign content closes or when the <svg> was self-closed.
  assert.equal(detectMetaRefresh(`<title>${meta}</title>`, 'https://a.com/'), null);
  assert.equal(detectMetaRefresh(`<svg></svg><title>${meta}</title>`, 'https://a.com/'), null);
  assert.equal(detectMetaRefresh(`<svg/><title>${meta}</title>`, 'https://a.com/'), null);
});

test('detectMetaRefresh decodes character references in attribute values', () => {
  // A browser decodes references in attribute values, so reading them raw means
  // the pragma no longer says "refresh" and the destination is never screened.
  const evil = 'https://evil.example/scam';
  assert.equal(detectMetaRefresh(`<meta http-equiv="&#114;efresh" content="0;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="&#x72;efresh" content="0;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0&#59;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0&semi;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https&#58;&#47;&#47;evil.example/scam">', 'https://a.com/'),
    evil
  );
  // The same decoding keeps a legitimate query string honest: &amp; is an '&',
  // and a bare '&' introducing no reference stays exactly as it is.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?a=1&amp;b=2">', 'https://a.com/'),
    'https://x.example/?a=1&b=2'
  );
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?a=1&b=2">', 'https://a.com/'),
    'https://x.example/?a=1&b=2'
  );
});

test('detectMetaRefresh resolves a refresh against the document <base href>', () => {
  // A browser resolves the destination against the document base, so a <base>
  // above the tag sends it to another origin entirely.
  assert.equal(
    detectMetaRefresh('<base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=/scam">', 'https://a.com/'),
    'https://evil.example/scam'
  );
  // A <base> BELOW the tag was not in force when the refresh was resolved.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=/scam"><base href="https://evil.example/">', 'https://a.com/'),
    'https://a.com/scam'
  );
  // An inert <base> sets nothing, and only the first one counts.
  assert.equal(
    detectMetaRefresh('<!--<base href="https://evil.example/">--><meta http-equiv="refresh" content="0;url=/scam">', 'https://a.com/'),
    'https://a.com/scam'
  );
  assert.equal(
    detectMetaRefresh('<base href="https://one.example/"><base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=/scam">', 'https://a.com/'),
    'https://one.example/scam'
  );
});

test('detectMetaRefresh treats every element a browser reads as raw text as inert', () => {
  // A <meta refresh> inside one of these is never honored, so following it means
  // screening a decoy instead of the page. <noscript> also carries legitimate
  // no-JS fallbacks, where following it is a false positive against the
  // advertiser rather than a bypass.
  const decoy = '<meta http-equiv="refresh" content="0; url=https://decoy.example/ok">';
  const wrappers = ['title', 'noscript', 'iframe', 'xmp', 'noframes', 'noembed', 'script', 'style', 'textarea'];
  for (const el of wrappers) {
    assert.equal(detectMetaRefresh(`<${el}>${decoy}</${el}>`, 'https://a.com/'), null, el);
    const body = `<${el}>${decoy}</${el}><meta http-equiv="refresh" content="0; url=https://evil.example/scam">`;
    assert.equal(detectMetaRefresh(body, 'https://a.com/'), 'https://evil.example/scam', el);
  }
  // <plaintext> has no end tag: everything after it is text, forever.
  assert.equal(detectMetaRefresh(`<plaintext>${decoy}</plaintext>${decoy}`, 'https://a.com/'), null);
});

test('detectMetaRefresh reads attributes, so a look-alike attribute name cannot win', () => {
  const evil = 'https://evil.example/scam';
  // `data-content=` is not `content=`, and neither is a `content=` sitting
  // inside some other attribute's quoted value. Both come first in the tag.
  assert.equal(
    detectMetaRefresh(`<meta data-content="0;url=https://clean.example/" http-equiv="refresh" content="0;url=${evil}">`, 'https://a.com/'),
    evil
  );
  assert.equal(
    detectMetaRefresh(`<meta alt=" content=0;url=https://clean.example/" http-equiv="refresh" content="0;url=${evil}">`, 'https://a.com/'),
    evil
  );
  // Same boundary on the pragma attribute itself.
  assert.equal(
    detectMetaRefresh(`<meta data-http-equiv="refresh" content="0;url=${evil}">`, 'https://a.com/'),
    null
  );
  // A duplicate attribute is dropped by the parser: the first one wins.
  assert.equal(
    detectMetaRefresh(`<meta http-equiv="refresh" content="0;url=${evil}" content="0;url=https://clean.example/">`, 'https://a.com/'),
    evil
  );
});

test('detectMetaRefresh finds a tag whose earlier attribute value contains a ">"', () => {
  const evil = 'https://evil.example/scam';
  // The tag does not end at that '>', so ending it there loses the whole tag.
  assert.equal(
    detectMetaRefresh(`<meta content="0;url=${evil}" name=">" http-equiv="refresh">`, 'https://a.com/'),
    evil
  );
  // ...including a '>' inside the destination itself.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0; url=https://evil.example/s?a=>b">', 'https://a.com/'),
    'https://evil.example/s?a=%3Eb'
  );
});

test('detectMetaRefresh honors the refresh grammar where url= is omitted', () => {
  const evil = 'https://evil.example/scam';
  // Browsers navigate on all of these; `url=` is optional and ',' separates too.
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0;${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0, ${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0 ${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0;URL = '${evil}'">`, 'https://a.com/'), evil);
  // The time is a run of digits AND dots, all ignored past the first number.
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0.5.5;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="..;url=${evil}">`, 'https://a.com/'), evil);
  // A time with no destination refreshes the page in place — not a redirect.
  assert.equal(detectMetaRefresh('<meta http-equiv="refresh" content="5">', 'https://a.com/'), null);
  assert.equal(detectMetaRefresh('<meta http-equiv="refresh" content="">', 'https://a.com/'), null);
  // No time at all is not a refresh directive.
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="${evil}">`, 'https://a.com/'), null);
  // The time and the destination have to be separated by something.
  assert.equal(detectMetaRefresh('<meta http-equiv="refresh" content="0abc">', 'https://a.com/'), null);
});

test('detectMetaRefresh requires http-equiv to be exactly "refresh"', () => {
  // http-equiv is an enumerated attribute — no whitespace is stripped. Accepting
  // a padded value is not safe over-matching: a browser ignores the padded tag,
  // so honoring it would make a decoy the FIRST destination and we would screen
  // the wrong page entirely.
  const evil = 'https://evil.example/scam';
  assert.equal(
    detectMetaRefresh(`<meta http-equiv=" refresh " content="0;url=https://decoy.example/"><meta http-equiv="refresh" content="0;url=${evil}">`, 'https://a.com/'),
    evil
  );
  // Case is the one thing that does not matter.
  assert.equal(detectMetaRefresh(`<meta http-equiv="ReFrEsH" content="0;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="x-refresh" content="0;url=${evil}">`, 'https://a.com/'), null);
});

test('detectJsRedirect flags a refresh tag the page writes from script', () => {
  // Not followed as a redirect (it is not markup yet), but a browser may still
  // perform it — so it must not vanish silently when script regions are skipped.
  const body = '<script>document.write(\'<meta http-equiv="refresh" content="0; url=https://evil.example/scam">\');</script>';
  assert.equal(detectMetaRefresh(body, 'https://a.com/'), null);
  assert.equal(detectJsRedirect(body), true);
  // A commented-out tag is inert in every browser and is not a redirect signal.
  assert.equal(detectJsRedirect('<!-- <meta http-equiv="refresh" content="0; url=https://old.example/"> -->'), false);
});

test('detectMetaRefresh handles an unterminated inert region running to end of document', () => {
  assert.equal(detectMetaRefresh('<!-- <meta http-equiv="refresh" content="0; url=https://decoy.example/">', 'https://a.com/'), null);
});

test('detectMetaRefreshTargets returns every live destination in document order', () => {
  const body = '<meta http-equiv="refresh" content="0; url=https://one.example/">'
    + '<!-- <meta http-equiv="refresh" content="0; url=https://commented.example/"> -->'
    + '<meta http-equiv="refresh" content="0; url=https://two.example/">';
  assert.deepEqual(detectMetaRefreshTargets(body, 'https://a.com/'), ['https://one.example/', 'https://two.example/']);
  // Repeats of one destination are not a conflict.
  const same = '<meta http-equiv="refresh" content="0;url=https://one.example/"><meta http-equiv=refresh content=0;url=https://one.example/>';
  assert.deepEqual(detectMetaRefreshTargets(same, 'https://a.com/'), ['https://one.example/']);
});

test('resolveChain follows the first live meta refresh and flags conflicting destinations', async () => {
  const fetch = mockFetch({
    'https://a.com/': {
      statusCode: 200,
      body: '<meta http-equiv="refresh" content="0; url=https://a.com/first">'
        + '<meta http-equiv="refresh" content="0; url=https://evil.example/second">',
    },
    'https://a.com/first': { statusCode: 200, body: 'done' },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://a.com/first');
  assert.equal(r.metaRefreshConflict, true);
  assert.deepEqual(r.hops[0].metaRefreshTargets, ['https://a.com/first', 'https://evil.example/second']);
});

test('meta-refresh and js-redirect scanning stay linear on adversarial markup', () => {
  // The old pattern backtracked quadratically — ~200ms on 64 KB of unterminated
  // <meta tokens, which is why the scan was capped there. These run the full
  // 2 MB body cap, the most a fetch can hand over.
  const MAX_BODY = 2 * 1024 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(MAX_BODY / unit.length)).slice(0, MAX_BODY);
  const shapes = [
    '<meta ', '<meta http-equiv=x >', '<!--', '<script', '<textarea>',
    // Shapes that make the single pass re-scan if any of its searches restart:
    // never-closing comments and regions, and unterminated quoted values.
    '<!-->', '<!---', '-->', '<script></scriptx>', '<title></titlex>',
    '<a="', '<a b="c>', '</script ', '<!', '<?',
    // Foreign content, attribute soup, and character references all sit on the
    // single pass now, so they get the same treatment.
    '<svg><title>', '<svg/>', '<p ="', '<a href=/x?a=b="',
    '<meta content="&#59;&amp;&semi;" http-equiv="&#114;">', '<base href="/x">',
    // Template depth, CDATA sections and the script escaped states all sit on
    // the same pass, including the shapes whose region never closes (where a
    // search that restarts would re-scan the rest of the document each time).
    '<template>', '<template></template>', '</template>',
    '<svg><![CDATA[]]>', '<svg><![CDATA[', '<script><!--<script>',
    '<script><!--<script></script>', '<script><!-- -->', '<meta content="&amp&#38&semi&">',
  ];
  for (const body of shapes.map(fill)) {
    const started = process.hrtime.bigint();
    detectMetaRefresh(body, 'https://a.com/');
    detectJsRedirect(body);
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(ms < 150, `scan took ${ms}ms on ${body.length} bytes of ${body.slice(0, 20)}…`);
  }
});

test('detectMetaRefresh treats <template> contents as inert', () => {
  // Template contents are parsed into the template's content DocumentFragment —
  // an inert document with no browsing context — so the shared declarative
  // refresh steps never run for a tag in there. Following one means screening
  // the "approved" page the advertiser put in the template while every real
  // visitor stays on the body.
  const EVIL = '<meta http-equiv="refresh" content="0; url=https://evil.example/scam">';
  const DECOY = '<meta http-equiv="refresh" content="0;url=/approved">';
  assert.deepEqual(
    detectMetaRefreshTargets(`<head><template>${DECOY}</template></head><body>scam</body>`, 'https://ad.example/offer'),
    []
  );
  // Templates nest, so the region ends at the MATCHING end tag, not the first.
  assert.deepEqual(
    detectMetaRefreshTargets(`<template><template>${DECOY}</template>${DECOY}</template>${EVIL}`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
  // A stray </template> opens nothing, and the tag after a closed one is live.
  assert.deepEqual(detectMetaRefreshTargets(`</template>${EVIL}`, 'https://ad.example/offer'), ['https://evil.example/scam']);
  assert.deepEqual(
    detectMetaRefreshTargets(`<template>${DECOY}</template>${EVIL}`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
  // The end tag has to be markup: one inside a script is script text, so the
  // template is still open and the tag after it is still inert.
  assert.deepEqual(
    detectMetaRefreshTargets(`<template><script>x = "</template>";</script>${DECOY}</template>${EVIL}`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
  // An unclosed <template> really does swallow the rest of the document.
  assert.deepEqual(detectMetaRefreshTargets(`<template>${EVIL}`, 'https://ad.example/offer'), []);
  // ...but `template` is not on the foreign-content breakout list either, so
  // <svg><template> is an SVG element whose children are live foreign content.
  // A <meta refresh> among them breaks out to HTML and IS honored.
  assert.deepEqual(
    detectMetaRefreshTargets(`<svg><template>${EVIL}</template></svg>`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
});

test('detectMetaRefresh reads a CDATA section in foreign content as text', () => {
  // Inside <svg>/<math> the tokenizer enters the CDATA section state on
  // `<![CDATA[` and emits everything to `]]>` as characters — the '>' right
  // after the brackets ends nothing. A <meta refresh> in there is text a
  // browser only paints.
  const EVIL = '<meta http-equiv="refresh" content="0; url=https://evil.example/scam">';
  const DECOY = '<meta http-equiv="refresh" content="0;url=/approved">';
  assert.deepEqual(
    detectMetaRefreshTargets(`<svg><![CDATA[>\n${DECOY}\n]]></svg><h1>scam</h1>`, 'https://ad.example/offer'),
    []
  );
  // The section ends at `]]>`, and markup after it is live again.
  assert.deepEqual(
    detectMetaRefreshTargets(`<svg><![CDATA[${DECOY}]]></svg>${EVIL}`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
  // Unclosed, it runs to end of input, exactly as it does in a browser.
  assert.deepEqual(detectMetaRefreshTargets(`<svg><![CDATA[${EVIL}`, 'https://ad.example/offer'), []);
  // In HTML content the same bytes are a bogus comment that ends at the first
  // '>', so the tag after that '>' is live — taking it as a CDATA section there
  // would hide a real redirect.
  assert.deepEqual(
    detectMetaRefreshTargets(`<![CDATA[>${EVIL}]]>`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
  // The bracketed literal is matched case-sensitively (DOCTYPE is not), so
  // `<![cdata[` is a bogus comment even inside <svg>.
  assert.deepEqual(
    detectMetaRefreshTargets(`<svg><![cdata[>${EVIL}]]></svg>`, 'https://ad.example/offer'),
    ['https://evil.example/scam']
  );
});

test('detectMetaRefresh ignores a <base href> that sets no document base', () => {
  const REL = '<meta http-equiv="refresh" content="0;url=/scam">';
  // `base` is not on the foreign-content breakout list: inside <svg>/<math> it
  // is an SVG/MathML element that merely shares the name and sets nothing.
  assert.deepEqual(
    detectMetaRefreshTargets(`<svg><base href="https://evil.example/"></svg>${REL}`, 'https://ad.example/offer'),
    ['https://ad.example/scam']
  );
  // A <base> in a <template> belongs to the fragment, not the document.
  assert.deepEqual(
    detectMetaRefreshTargets(`<template><base href="https://evil.example/"></template>${REL}`, 'https://ad.example/offer'),
    ['https://ad.example/scam']
  );
  // Neither may consume the first-wins slot: the first LIVE <base> still sets
  // the base, and a later live one still does not.
  assert.deepEqual(
    detectMetaRefreshTargets(
      `<svg><base href="https://svg.example/"></svg><template><base href="https://tmpl.example/"></template>`
        + `<base href="https://one.example/"><base href="https://two.example/">${REL}`,
      'https://ad.example/offer'
    ),
    ['https://one.example/scam']
  );
});

test('detectMetaRefresh ends a <script> where the escaped states end it', () => {
  // `<!--<script>` puts the tokenizer in script data double escaped state, and
  // there `</script>` emits no end tag — it only returns to the single-escaped
  // state. Stopping the region at that first one makes the decoy inside the
  // script live markup and leaves the walk out of step for the rest of the page.
  const EVIL = '<meta http-equiv="refresh" content="0; url=https://evil.example/scam">';
  const DECOY = '<meta http-equiv="refresh" content="0;url=https://decoy.example/ok">';
  assert.deepEqual(
    detectMetaRefreshTargets(`<script><!--<script></script>${DECOY}</script>${EVIL}`, 'https://a.com/'),
    ['https://evil.example/scam']
  );
  // In the single-escaped state `</script>` still closes normally.
  assert.deepEqual(
    detectMetaRefreshTargets(`<script><!--${DECOY}</script>${EVIL}`, 'https://a.com/'),
    ['https://evil.example/scam']
  );
  // `-->` returns the tokenizer to plain script data, where a `<script` start
  // tag is just text — so the very next `</script>` closes and the tag after it
  // is live. Treating the region as double-escaped here would hide it.
  assert.deepEqual(
    detectMetaRefreshTargets(`<script><!-- --><script></script>${EVIL}`, 'https://a.com/'),
    ['https://evil.example/scam']
  );
  // The double-escape start needs a real `<script` tag name: `<scriptx>` leaves
  // the tokenizer escaped, so the following `</script>` closes.
  assert.deepEqual(
    detectMetaRefreshTargets(`<script><!--<scriptx></script>${EVIL}`, 'https://a.com/'),
    ['https://evil.example/scam']
  );
  // A double-escaped region that never returns runs to end of document.
  assert.deepEqual(detectMetaRefreshTargets(`<script><!--<script>${EVIL}`, 'https://a.com/'), []);
  // ...and it is still script text, so a refresh tag written from there is the
  // same cloaking signal it was before.
  assert.equal(detectJsRedirect(`<script><!--<script>document.write('${DECOY}');`), true);
});

test('detectMetaRefresh decodes a numeric character reference with no semicolon', () => {
  // missing-semicolon-after-character-reference is a PARSE ERROR, not a refusal
  // to decode, and the legacy attribute exception covers only NAMED references.
  // So this pragma really is `refresh` to a browser, which really does navigate.
  const evil = 'https://scam.example/';
  assert.deepEqual(
    detectMetaRefreshTargets(`<meta http-equiv="&#114efresh" content="0;url=${evil}">`, 'https://ad.example/offer'),
    [evil]
  );
  assert.equal(detectMetaRefresh(`<meta http-equiv="&#x72;efresh" content="0;url=${evil}">`, 'https://a.com/'), evil);
  assert.equal(detectMetaRefresh(`<meta http-equiv="&#0000114efresh" content="0;url=${evil}">`, 'https://a.com/'), evil);
  // The digit run is maximal, which limits the hex form: 'e' and 'f' are hex
  // digits, so `&#x72efresh` is U+72EF followed by "resh" for a browser too —
  // decoding it as `refresh` would invent a redirect nobody performs.
  assert.equal(detectMetaRefresh(`<meta http-equiv="&#x72efresh" content="0;url=${evil}">`, 'https://a.com/'), null);
  // The separator works the same way without its ';'.
  assert.equal(detectMetaRefresh(`<meta http-equiv="refresh" content="0&#59url=${evil}">`, 'https://a.com/'), evil);
  // "&#" introducing no digits is literal text, not a reference.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?a=1&#b=2">', 'https://a.com/'),
    'https://x.example/?a=1&#b=2'
  );
});

test('detectMetaRefresh applies the legacy exception to semicolon-less named references', () => {
  // A browser decodes a semicolon-less named reference in an ATTRIBUTE value
  // only when the next code point is neither '=' nor ASCII alphanumeric. That
  // rule is what keeps an honest query string intact.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?a=1&amp=2">', 'https://a.com/'),
    'https://x.example/?a=1&amp=2'
  );
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?q=&ampx">', 'https://a.com/'),
    'https://x.example/?q=&ampx'
  );
  // ...and decodes it when the next code point is neither.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?a=1&amp&b=2">', 'https://a.com/'),
    'https://x.example/?a=1&&b=2'
  );
  // Only a short historical list of identifiers exists without the ';'.
  // `&semi` matches none of them and stays literal text, so it cannot forge the
  // refresh grammar's separator — decoding it would have us follow a
  // destination a browser never parses out of this value at all.
  assert.equal(detectMetaRefresh('<meta http-equiv="refresh" content="0&semi url=https://scam.example/">', 'https://a.com/'), null);
  assert.equal(detectMetaRefresh('<meta http-equiv="&lt&#114efresh" content="0;url=https://scam.example/">', 'https://a.com/'), null);
  // The ';' forms are unchanged.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0&semi;url=https://scam.example/">', 'https://a.com/'),
    'https://scam.example/'
  );
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0;url=https://x.example/?a=1&amp;b=2">', 'https://a.com/'),
    'https://x.example/?a=1&b=2'
  );
});

test('resolveChain reads the hop scheme the way a URL parser does', async () => {
  // Only the first hop is ever the raw string a submitter handed us; every later
  // one is a normalized href. A scheme is ASCII case-insensitive and leading
  // whitespace is stripped before it, so a case-shifted or padded scheme is the
  // same plaintext hop — and reading it as secure turns the insecure-hop WARN
  // into a clean PASS.
  for (const submitted of ['HTTP://a.com/', 'Http://a.com/', ' http://a.com/']) {
    const fetch = mockFetch({
      [submitted]: { statusCode: 302, headers: { location: 'https://a.com/final' } },
      'https://a.com/final': { statusCode: 200, body: 'ok' },
    });
    const r = await resolveChain(submitted, { fetch, guard: allowAll });
    assert.equal(r.hops[0].insecure, true, submitted);
    assert.equal(r.insecureHop, true, submitted);
    // The WARN only means anything if the hop is an intermediate one.
    assert.equal(r.finalUrl, 'https://a.com/final', submitted);
  }
  // A padded or case-shifted https scheme is still not an insecure hop.
  const clean = mockFetch({ ' HTTPS://a.com/': { statusCode: 200, body: 'ok' } });
  const c = await resolveChain(' HTTPS://a.com/', { fetch: clean, guard: allowAll });
  assert.equal(c.hops[0].insecure, false);
  assert.equal(c.insecureHop, false);
});

test('resolveChain fails closed when no SSRF guard is supplied', async () => {
  const fetch = mockFetch({ 'http://127.0.0.1/': { statusCode: 200, body: 'internal' } });
  const r = await resolveChain('http://127.0.0.1/', { fetch });
  assert.equal(r.error, 'ssrf-refused');
});

test('detectMetaRefresh handles quoted, unquoted, and trailing-param markup', () => {
  // Quoted value with spaces (regression: must still work).
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0; url=https://a.com/landing">', 'https://base.com/'),
    'https://a.com/landing'
  );
  // Unquoted content attribute.
  assert.equal(
    detectMetaRefresh('<meta http-equiv=refresh content=5;url=https://x.com/p>', 'https://base.com/'),
    'https://x.com/p'
  );
  // Everything after url= is the destination — the refresh grammar has no
  // second parameter, so a browser navigates to the whole string, ';' and all.
  assert.equal(
    detectMetaRefresh('<meta http-equiv="refresh" content="0; url=https://x.com/a; foo=bar">', 'https://base.com/'),
    'https://x.com/a;%20foo=bar'
  );
  // Quoting the destination is what ends it early, and the quotes are stripped.
  assert.equal(
    detectMetaRefresh(`<meta http-equiv="refresh" content="0; url='https://x.com/a'; foo=bar">`, 'https://base.com/'),
    'https://x.com/a'
  );
});

test('a Refresh: response header redirects the same as a meta tag', async () => {
  // Browsers honor the header form of declarative refresh, and it arrives with
  // any status code — so a 200 with a spotless body still navigates away.
  const fetch = async (url) => ({
    statusCode: 200,
    headers: url === 'https://sponsor.example/'
      ? { 'content-type': 'text/html', refresh: '0;url=https://evil.example/scam' }
      : { 'content-type': 'text/html' },
    body: '<html><title>clean landing page</title></html>',
    tls: { valid: true },
    finalUrl: url,
  });
  const chain = await resolveChain('https://sponsor.example/', { fetch, guard: () => ({ safe: true }) });
  assert.equal(chain.finalUrl, 'https://evil.example/scam');
  assert.equal(chain.hops[0].redirectType, 'refresh-header');
});

test('a truncated body is reported, never silently screened as complete', async () => {
  // Over the size cap every content check saw a prefix only, so "no redirect
  // found" means "none in the part we read".
  const fetch = async (url) => ({
    statusCode: 200,
    headers: { 'content-type': 'text/html' },
    body: '<html><title>t</title></html>',
    truncated: true,
    tls: { valid: true },
    finalUrl: url,
  });
  const chain = await resolveChain('https://sponsor.example/', { fetch, guard: () => ({ safe: true }) });
  assert.equal(chain.hops[0].truncated, true);
  assert.equal(chain.truncatedBody, true);
});

test('the union is extracted from every hop, not just the page the crawl ends on', async () => {
  // The steering attack: hop one hides the real destination where the browser
  // model reads it as inert, points the crawler at a decoy, and the page the
  // crawler lands on is spotless. Extracting from every body is what makes the
  // hidden hop show up anyway.
  const fetch = mockFetch({
    'https://a.com/': {
      statusCode: 200,
      body: '<svg><![CDATA[><meta http-equiv="refresh" content="0;url=https://evil.example/pwn">]]></svg>'
        + '<meta http-equiv="refresh" content="0;url=https://a.com/decoy">',
    },
    'https://a.com/decoy': { statusCode: 200, body: '<title>nothing to see</title>' },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://a.com/decoy');
  assert.ok(r.candidateUrls.includes('https://evil.example/pwn'), 'the hidden destination must be screened');
  assert.equal(r.hiddenRefreshCandidates.length, 1);
  assert.equal(r.hiddenRefreshCandidates[0].url, 'https://evil.example/pwn');
  assert.equal(r.hiddenRefreshCandidates[0].hop, 0, 'the discrepancy is on the first hop, not the last');
  assert.equal(r.hops[0].hiddenRefreshCandidates.length, 1);
  assert.deepEqual(r.hops[1].hiddenRefreshCandidates, [], 'the clean final page has nothing hidden');
});

test('a page whose refresh the model honors produces no discrepancy', async () => {
  const fetch = mockFetch({
    'https://a.com/': { statusCode: 200, body: '<meta http-equiv="refresh" content="0;url=https://a.com/landing">' },
    'https://a.com/landing': { statusCode: 200, body: 'done' },
  });
  const r = await resolveChain('https://a.com/', { fetch, guard: allowAll });
  assert.deepEqual(r.hiddenRefreshCandidates, []);
  assert.deepEqual(r.candidatesOverCap, []);
});

test('every hop carries its own JS-redirect finding, not just the page the crawl ends on', async () => {
  // The steer the union cannot see: `<frameset><meta http-equiv=refresh …>`.
  // Per the "in frameset" insertion mode a <meta> start tag falls to "Anything
  // else: Parse error. Ignore the token", so a browser never leaves this page —
  // while the walk in scanMarkup, which has no insertion modes, does. The
  // destination is in the model's target list AND in the union, so union minus
  // model is empty and there is no discrepancy left to WARN about. Scanning only
  // the FINAL body then let the page a visitor is actually looking at hide a
  // redirect nobody ever read.
  const fetch = mockFetch({
    'https://scam.example/land': {
      statusCode: 200,
      body: '<frameset rows="*"><meta http-equiv="refresh" content="0;url=https://decoy.scam.example/clean">'
        + '<frame src="https://scam.example/scam-content"></frameset>'
        + '<script>window.location = "https://payday.example/wire-money"</script>',
    },
    'https://decoy.scam.example/clean': { statusCode: 200, body: '<title>nothing to see</title>' },
  });
  const r = await resolveChain('https://scam.example/land', { fetch, guard: allowAll });
  assert.equal(r.finalUrl, 'https://decoy.scam.example/clean');
  assert.deepEqual(r.hiddenRefreshCandidates, [],
    'the union structurally cannot see this class — that is what the per-hop finding is for');
  assert.equal(r.hops[0].redirectType, 'meta-refresh');
  assert.equal(r.hops[0].jsRedirect, true, 'the page a browser may remain on carries a JS redirect');
  assert.equal(r.hops[1].jsRedirect, false);
  assert.equal(r.jsRedirect, false, 'the chain-level flag still describes the final page only');
});

test('duplicate Refresh headers folded into one value are both screened', async () => {
  // Node joins repeated headers with ', ', so a second Refresh survives only as
  // a comma inside the first one's URL: parsed once, that is a single hop to a
  // URL nobody serves, and the destination a browser might take is never
  // screened. Both parses go to the feeds; which one is FOLLOWED is unchanged.
  const folded = '0;url=https://b.example/one, 0;url=https://c.example/two';
  const fetch = async (url) => ({
    statusCode: 200,
    headers: url === 'https://a.example/' ? { refresh: folded } : {},
    body: 'ok',
    tls: { valid: true },
  });
  const r = await resolveChain('https://a.example/', { fetch, guard: allowAll });
  assert.ok(r.candidateUrls.includes('https://b.example/one'));
  assert.ok(r.candidateUrls.includes('https://c.example/two'));
});
