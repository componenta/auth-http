<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\Exception\TransportException;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\Stream;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

final class CredentialResponseHeadersTest extends TestCase
{
    /** @return iterable<string, array{string, string}> */
    public static function policies(): iterable
    {
        yield 'cache policy' => ['apply', 'text/plain'];
        yield 'JSON policy' => ['applyJson', 'application/json'];
        yield 'empty response policy' => ['applyEmpty', ''];
    }

    #[DataProvider('policies')]
    public function testPolicyPreservesOriginalResponseAndUnrelatedFields(string $method, string $contentType): void
    {
        $cookie = '__Host-auth=synthetic; Path=/; Secure; HttpOnly';
        $body = Stream::create($method === 'applyEmpty' ? '' : 'original body');
        $original = new Response(200, [
            'Set-Cookie' => $cookie,
            'Content-Type' => 'text/plain',
            'Cache-Control' => 'public',
            'Pragma' => 'old',
            'X-Other' => 'keep',
        ], $body);

        $updated = CredentialResponseHeaders::$method($original);

        self::assertSame('no-store', $updated->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $updated->getHeaderLine('Pragma'));
        self::assertSame($contentType, $updated->getHeaderLine('Content-Type'));
        self::assertSame($contentType !== '', $updated->hasHeader('Content-Type'));
        self::assertSame([$cookie], $updated->getHeader('Set-Cookie'));
        self::assertSame('keep', $updated->getHeaderLine('X-Other'));
        self::assertSame(200, $updated->getStatusCode());
        self::assertSame($body, $updated->getBody());
        self::assertSame($method === 'applyEmpty' ? '' : 'original body', (string) $updated->getBody());
        self::assertSame('public', $original->getHeaderLine('Cache-Control'));
        self::assertSame('old', $original->getHeaderLine('Pragma'));
        self::assertSame('text/plain', $original->getHeaderLine('Content-Type'));
    }

    /** @return iterable<string, array{string, string}> */
    public static function failedFields(): iterable
    {
        foreach (['apply', 'applyJson', 'applyEmpty'] as $method) {
            foreach (['Cache-Control', 'Pragma'] as $header) {
                yield $method . ' ' . $header => [$method, $header];
            }
        }
        yield 'JSON content type' => ['applyJson', 'Content-Type'];
        yield 'remove content type' => ['applyEmpty', 'Content-Type'];
    }

    #[DataProvider('failedFields')]
    public function testFailureCannotExposeTheOriginalException(string $method, string $header): void
    {
        $response = $this->createStub(ResponseInterface::class);
        $response->method('withHeader')->willReturnCallback(
            static function (string $name, mixed $value) use ($response, $header): ResponseInterface {
                if ($name === $header) {
                    throw new \RuntimeException('synthetic-secret-marker');
                }

                return $response;
            },
        );
        $response->method('withoutHeader')->willThrowException(new \TypeError('synthetic-secret-marker'));

        try {
            CredentialResponseHeaders::$method($response);
            self::fail('A failed header operation must not report success.');
        } catch (TransportException $failure) {
            self::assertSame('Could not apply authentication response headers.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
        }
    }
}
