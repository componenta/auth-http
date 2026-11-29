<?php

declare(strict_types=1);

namespace Componenta\Auth\Http;

use Componenta\Auth\Http\Exception\TransportException;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;
use Throwable;

/** Response header policy for authentication responses. */
final class CredentialResponseHeaders
{
    private function __construct() {}

    /** @throws TransportException If the response headers cannot be updated. */
    public static function apply(#[SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        try {
            return self::noStore($response);
        } catch (Throwable) {
            throw new TransportException('Could not apply authentication response headers.');
        }
    }

    /** @throws TransportException If the response headers cannot be updated. */
    public static function applyJson(#[SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        try {
            return self::noStore($response->withHeader('Content-Type', 'application/json'));
        } catch (Throwable) {
            throw new TransportException('Could not apply authentication response headers.');
        }
    }

    /** For a response whose body is already empty; does not modify the body. */
    public static function applyEmpty(#[SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        try {
            return self::noStore($response)->withoutHeader('Content-Type');
        } catch (Throwable) {
            throw new TransportException('Could not apply authentication response headers.');
        }
    }

    private static function noStore(#[SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        return $response->withHeader('Cache-Control', 'no-store')->withHeader('Pragma', 'no-cache');
    }
}
