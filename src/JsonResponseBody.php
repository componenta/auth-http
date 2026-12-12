<?php

declare(strict_types=1);

namespace Componenta\Auth\Http;

use Componenta\Stdlib\StreamWriter;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/** Completes a JSON response body before credential publication can succeed. */
final class JsonResponseBody
{
    private function __construct() {}

    /**
     * @param array<string, mixed> $payload
     * @throws RuntimeException If encoding, writing or setting headers fails.
     */
    public static function create(
        #[SensitiveParameter] ResponseFactoryInterface $responses,
        int $status,
        #[SensitiveParameter] array $payload,
    ): ResponseInterface {
        $response = $responses->createResponse($status);
        self::write($response, $payload);

        return CredentialResponseHeaders::applyJson($response);
    }

    /**
     * Writes the JSON bytes at the current stream position. Does not change
     * headers, rewind, truncate or close the caller-owned stream.
     *
     * @param array<string, mixed> $payload
     * @throws RuntimeException If encoding or writing fails. The response
     *         may contain a partial body and must not be published.
     */
    public static function write(
        #[SensitiveParameter] ResponseInterface $response,
        #[SensitiveParameter] array $payload,
    ): void {
        try {
            $json = json_encode($payload, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            // A custom serializer may expose credentials in its failure.
            throw new RuntimeException('Could not encode authentication response.');
        }

        try {
            StreamWriter::write($response->getBody(), $json);
        } catch (Throwable) {
            // Do not retain a stream exception or trace containing raw bytes.
            throw new RuntimeException('Could not write a complete authentication response.');
        }
    }
}
