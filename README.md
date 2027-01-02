# Componenta Auth HTTP

## Attempt limits

Install `componenta/rate-limiter ^1.1` to use `(new AttemptLimit($limiter))->check($key)`. Use a shared backend and a purpose-specific HMAC key. Each check debits once. Expose Retry-After only before the primary proof. Treat backend failures as unavailable without retrying the debit.

PSR-7/PSR-15 integration for Componenta Auth.

Version 2 uses `componenta/auth`, `componenta/identity` and `componenta/http`.

Owns HTTP payload extraction/storage, request-scoped credential publication,
generic authentication middleware and denial responses. Concrete authentication
mechanisms such as sessions, OTP, password, remember-me and JWT live in their
own packages.

`DeniedResponseFactory` reads the public denial code once. The same validated
value determines the status mapping and the JSON error field. Invalid codes
are replaced with `authentication_denied`.

## WWW-Authenticate on 401

Since 2.3, pass an `AuthenticationChallenge` to `DeniedResponseFactory` for
routes that require credentials. Configure the scheme the resource accepts.
This example assumes the API accepts Bearer tokens.

```php
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Http\DeniedResponseFactory;
use Componenta\Auth\Http\Middleware\RequireAuthenticationMiddleware;

$denied = new DeniedResponseFactory(
    $responses,
    ['rate_limited' => 429, 'user_disabled' => 403],
    wwwAuthenticate: new AuthenticationChallenge('Bearer', ['realm' => 'catalog']),
);
$requireAuthentication = new RequireAuthenticationMiddleware($denied);
```

The resolved 401 carries `WWW-Authenticate: Bearer realm="catalog"` and the
existing JSON denial code. Other statuses keep their headers, including
`Retry-After` on a rate limit. Configure a separate factory for the login form
if it handles errors locally.

Supply a scheme token and optional unquoted string parameters. The constructor
validates names, rejects control characters and duplicate names regardless of
case, and quotes and escapes parameter values. Use trusted configuration.
A scheme without parameters, such as `new AuthenticationChallenge('Bearer')`,
is also supported. Custom response factories can call `$challenge->apply($response)`
to set one challenge on 401. This only describes the authentication method.
Install the corresponding credential extractor and strategy separately.

For compatibility, omitting `wwwAuthenticate` leaves existing responses
unchanged. [RFC 9110 §15.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2)
requires an applicable challenge on every 401. Ensure the application supplies
one here or at its HTTP boundary.

## Credential publication lifecycle

`CredentialTransportState` belongs to one request. Authentication middleware
shares it with downstream components and the middleware that created it applies
the final decision to the response. Discard callbacks compensate credentials
that were issued but not successfully published.

When a credential candidate fails softly, authentication middleware cancels only
the pending work registered during that attempt. Nested authentication therefore
preserves an accepted outer credential while trying another candidate for the
same identity. Terminal denial, exhausted candidates and mismatched identities
still cancel all pending work. An explicit `discardQueued()` or `clear()` inside
an attempt also retains its global effect; fallback never restores cancelled work.

`discardQueued()` cancels pending work. During publication,
`ReplacingPayloadStorage` may discard newer pending work without cancelling the
batch already being published. `clear()` is a terminal removal decision: it also
cancels an in-flight batch if a storage or response callback requests logout.
The response then removes all registered credentials, and subsequent queueing
cannot restore them for that request.

Compensation callbacks run once in reverse registration order. All callbacks in
each compensation pass are attempted even when one fails; that pass's first
cleanup failure propagates, including when it supersedes a publication failure.
A later pass for the active batch can supersede a failure from a nested clear of
pending work. Successful publication releases the batch's compensation callbacks
without invoking them.

## JSON response bodies

`JsonResponseBody::create($responses, $status, $payload)` creates a response
with the supplied PSR-17 factory, writes the complete JSON body and then sets
`Content-Type: application/json`, `Cache-Control: no-store` and `Pragma: no-cache`.
Other headers from the factory are preserved. The caller can add headers such
as `Retry-After` to the returned response.

`JsonResponseBody::write(ResponseInterface $response, array $payload): void` is
shared by authentication mechanisms. It uses JSON_THROW_ON_ERROR and
componenta/stream-writer to complete the body at its current position. It does
not change headers or own the stream. Encoding and write failures raise a
sanitized RuntimeException without retaining potentially secret-bearing
exceptions. A failed response must be discarded and its credential publication
compensated by the calling mechanism.

## Credential cookies

`CredentialCookie` owns the shared host-only, Secure, HttpOnly cookie policy.
Construct it with a `__Host-` name, SameSite policy and optional header limits.
`extract($request): ?string` reads one nonempty logical value and rejects
ambiguous or malformed input. `store($response, $value, $expiresAt = null,
$maxAge = null): ResponseInterface` and `remove($response): ResponseInterface`
replace only the configured cookie and preserve unrelated fields. Credential
types, payload validation, expiration policy and publication compensation remain
with the concrete transports. Invalid cookie input and response conflicts are
reported as sanitized Auth HTTP exceptions. Unexpected PSR-7 request or response
failures are TransportException, including InvalidArgumentException raised by
the message adapter. Only malformed input detected by the Cookie parser maps
to InvalidPayloadException; adapter failures never become a client error.
CookieHeader::readValue and SetCookieHeaders::replaceExclusive remain the
shared parsing and scope policies, with separate message read/write boundaries.
The original exception is intentionally not chained because it may contain
secret-bearing headers or trace arguments.

`CredentialResponseHeaders::apply()`, `applyJson()` and `applyEmpty()` apply
no-store/no-cache response headers, retaining, setting or removing Content-Type
respectively. They leave the body, status and unrelated headers unchanged. A
PSR-7 header failure raises a sanitized TransportException without a chained
cause. Callers must discard the response and retain their existing compensation
policy for unpublished credentials.

Publication owns one batch. Reentrant `apply()` and new work left pending by
storage/header callbacks abort the publication and compensate both batches;
callbacks may still explicitly discard their new pending work before returning.
A compensation-only state is not empty: `apply()` compensates it rather than
silently releasing credentials that were never queued. During publication-failure
cleanup, newly registered compensation callbacks run immediately and their queued
work cannot escape cleanup. The existing checkpoint/single-pass discard semantics
remain unchanged outside terminal publication cleanup.

An authentication middleware that borrows request-scoped transport state rolls
back its own registrations if authentication, decoration or downstream handling
throws. This prevents a caught nested failure from publishing the failed inner
credential when an error handler returns a response to the outer owner. Existing
outer work remains pending; if the exception propagates to the owner, that owner
also rolls back its own scope. Terminal rollback compensates reentrant work from
cleanup immediately, unlike an ordinary candidate checkpoint.

Authentication candidate rollback and denial use terminal compensation. Work
registered by cleanup callbacks in a failed candidate or rejected authentication
is compensated immediately rather than published by a later successful candidate.
Ordinary `discardQueued()` still cancels one snapshot; use
`discardQueued(terminal: true)` to also compensate reentrant registrations.
Calling `apply()` from any compensation callback is rejected, so an outer batch
cannot be accidentally published by a nested rollback.

Borrowed authentication scopes start before payload extraction and also cover
pass-through handling when no payload is found or a denial attribute is already
present. Any exception in that scope compensates new work before returning to
an outer error handler. Successful pass-through still leaves queued work with
the existing owner; no transport state is allocated for a pass-through request
that had none.

Explicit replacement uses terminal cancellation of the pending queue. Work
registered by compensation callbacks cannot survive the replacement or a failed
replacement cleanup. An already active publication batch remains owned by its
original apply operation.

Queued payloads may supply a completion assertion (a closure that throws on
failure) and an optional validation scope. Assertions run after all staged
response mutations and cache headers, before compensation is released. The
last queued assertion in each scope replaces earlier assertions of that scope;
assertions without a scope remain independent. Rollback removes assertions
with their payloads. A failure aborts the batch and compensates unpublished
credentials, while terminal clear remains authoritative and skips later checks.
Assertions must not publish a response or leave additional pending work.
This checks the response-preparation boundary, not the later network emission.

A terminal clear is also authoritative for later AuthenticationMiddleware
processing in that request. A cleared shared transport does not extract or
attempt another credential, and cancellation during extraction, an attempt,
fallback compensation or request decoration cannot expose an authenticated
identity or a revoked authentication state to the downstream handler. The
middleware preserves an existing denial reason or supplies InvalidCredentials.
This differs from discardQueued(), which permits legitimate replacement and
fallback. It does not retroactively undo downstream application work that
already executed before a later logout.
