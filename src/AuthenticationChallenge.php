<?php

declare(strict_types=1);

namespace Componenta\Auth\Http;

use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Http\Header;
use Componenta\Http\HttpToken;
use InvalidArgumentException;
use Psr\Http\Message\ResponseInterface;
use Throwable;

/** A configured WWW-Authenticate challenge for a protected resource. */
final readonly class AuthenticationChallenge
{
    private string $value;

    /** @param array<array-key, mixed> $parameters Unique HTTP parameter names and unquoted string values. */
    public function __construct(string $scheme, array $parameters = [])
    {
        if (!HttpToken::isValid($scheme)) {
            throw new InvalidArgumentException('Invalid HTTP authentication scheme.');
        }

        $fields = [];
        foreach ($parameters as $name => $value) {
            if (!is_string($name) || !HttpToken::isValid($name) || isset($fields[strtolower($name)])) {
                throw new InvalidArgumentException('Invalid or duplicate authentication parameter name.');
            }
            if (!is_string($value) || preg_match('/[\x00-\x1f\x7f]/', $value) !== 0) {
                throw new InvalidArgumentException('Invalid authentication parameter value.');
            }

            $fields[strtolower($name)] = $name . '="' . addcslashes($value, '"\\') . '"';
        }

        $this->value = $scheme . ($fields === [] ? '' : ' ' . implode(', ', $fields));
    }

    public function apply(#[\SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        try {
            return $response->getStatusCode() === 401
                ? $response->withHeader(Header::WWW_AUTHENTICATE, $this->value)
                : $response;
        } catch (Throwable) {
            throw new TransportException('Could not apply the HTTP authentication challenge.');
        }
    }
}
