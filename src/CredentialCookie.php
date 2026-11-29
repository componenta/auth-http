<?php

declare(strict_types=1);

namespace Componenta\Auth\Http;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Http\Cookie\Cookie;
use Componenta\Http\Cookie\CookieDefinition;
use Componenta\Http\Cookie\CookieHeader;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Componenta\Http\Cookie\Psr7\ResponseCookies;
use Componenta\Http\Cookie\SameSite;
use Componenta\Http\Cookie\SetCookieHeaders;
use InvalidArgumentException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;
use Throwable;

/** The HTTP boundary for a single host-only authentication cookie. */
final readonly class CredentialCookie
{
    public SameSite $sameSite;
    private CookieDefinition $definition;

    public function __construct(
        public string $name,
        string $sameSite = 'Lax',
        private CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        if (!str_starts_with($name, '__Host-')) {
            throw new InvalidArgumentException('Authentication cookies must use a __Host- name.');
        }

        $this->sameSite = SameSite::fromString($sameSite);
        $this->definition = new CookieDefinition(
            $name,
            path: '/',
            domain: null,
            secure: true,
            httpOnly: true,
            sameSite: $this->sameSite,
        );
    }

    /**
     * Returns a nonempty logical cookie value, or null when absent.
     * Credential-specific parsing and type checks belong to the caller.
     *
     * @throws InvalidPayloadException If the cookie cannot be read unambiguously or is empty.
     * @throws TransportException If the request transport fails.
     */
    public function extract(#[SensitiveParameter] ServerRequestInterface $request): ?string
    {
        // Read the PSR-7 representation separately from Cookie validation.
        // An adapter failure is not evidence of malformed client credentials.
        try {
            $headers = $request->getHeader('Cookie');
            $parameters = $headers === [] && !$request->hasHeader('Cookie')
                ? $request->getCookieParams()
                : [];
        } catch (Throwable) {
            throw new TransportException('Could not read authentication cookie.');
        }

        try {
            $value = CookieHeader::readValue($headers, $parameters, $this->name, $this->limits);
        } catch (InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        } catch (Throwable) {
            throw new TransportException('Could not read authentication cookie.');
        }

        if ($value === '') {
            throw InvalidPayloadException::invalidField($this->name);
        }

        return $value;
    }

    /**
     * Publishes the logical value without altering unrelated cookie fields.
     * Null expiry fields produce a session cookie; expiry policy belongs to
     * the caller. Use remove() rather than storing an empty credential.
     *
     * @throws TransportException If the value or response cannot be represented safely.
     */
    public function store(
        #[SensitiveParameter] ResponseInterface $response,
        #[SensitiveParameter] string $value,
        ?int $expiresAt = null,
        ?int $maxAge = null,
    ): ResponseInterface {
        if ($value === '') {
            throw new TransportException('Credential cannot be represented by the configured cookie.');
        }

        try {
            $cookie = $this->definition->create($value, $expiresAt, $maxAge);
        } catch (InvalidArgumentException) {
            throw new TransportException('Credential cannot be represented by the configured cookie.');
        }

        return $this->replace($response, $cookie);
    }

    /** @throws TransportException If the response contains conflicting or malformed cookie fields or cannot be updated. */
    public function remove(#[SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        return $this->replace($response, $this->definition->expire());
    }

    private function replace(
        #[SensitiveParameter] ResponseInterface $response,
        #[SensitiveParameter] Cookie $cookie,
    ): ResponseInterface {
        try {
            $fields = ResponseCookies::all($response);
        } catch (Throwable) {
            throw new TransportException('Could not publish authentication cookie.');
        }

        try {
            $fields = SetCookieHeaders::replaceExclusive($fields, $cookie);
        } catch (InvalidArgumentException) {
            // Do not expose response fields or credential values via the cause.
            throw new TransportException('Conflicting or malformed response cookie fields.');
        } catch (Throwable) {
            throw new TransportException('Could not publish authentication cookie.');
        }

        try {
            return $response->withHeader('Set-Cookie', $fields);
        } catch (Throwable) {
            throw new TransportException('Could not publish authentication cookie.');
        }
    }
}
