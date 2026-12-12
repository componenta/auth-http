<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Http\JsonResponseBody;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\Stream;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

final class JsonResponseBodyTest extends TestCase
{
    public function testCreateWritesThePayloadAndAppliesJsonHeadersToTheFactoryResponse(): void
    {
        $responses = $this->createMock(ResponseFactoryInterface::class);
        $responses->expects(self::once())->method('createResponse')->with(422)->willReturn(
            new Response(422, [
                'X-Request-Id' => 'kept',
                'Content-Type' => 'text/html',
                'Cache-Control' => 'public',
                'Pragma' => 'cache',
            ]),
        );

        $response = JsonResponseBody::create($responses, 422, ['errors' => ['field' => ['a/b', 'å']]]);

        self::assertSame(422, $response->getStatusCode());
        self::assertSame('{"errors":{"field":["a\/b","\u00e5"]}}', (string) $response->getBody());
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertSame('kept', $response->getHeaderLine('X-Request-Id'));
    }

    /** @return iterable<string, array{string, string}> */
    public static function creationFailures(): iterable
    {
        yield 'encoding' => ["\xff", 'Could not encode authentication response.'];
        yield 'writing' => ['synthetic-secret-marker', 'Could not write a complete authentication response.'];
    }

    #[DataProvider('creationFailures')]
    public function testCreateDiscardsFailedResponsesAndRedactsArguments(string $token, string $message): void
    {
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('isWritable')->willReturn(true);
        $stream->method('write')->willThrowException(new RuntimeException('synthetic-secret-marker'));
        $response = $this->createMock(ResponseInterface::class);
        $response->method('getBody')->willReturn($stream);
        $response->expects(self::never())->method('withHeader');
        $responses = $this->createStub(ResponseFactoryInterface::class);
        $responses->method('createResponse')->willReturn($response);

        $previous = ini_set('zend.exception_ignore_args', '0');
        self::assertNotFalse($previous);
        try {
            JsonResponseBody::create($responses, 200, ['token' => $token]);
            self::fail('Expected publication failure.');
        } catch (RuntimeException $failure) {
            self::assertSame($message, $failure->getMessage());
            self::assertNull($failure->getPrevious());
            $frame = array_find($failure->getTrace(), static fn (array $frame): bool =>
                ($frame['class'] ?? null) === JsonResponseBody::class && $frame['function'] === 'create');
            self::assertNotNull($frame);
            self::assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][0]);
            self::assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][2]);
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }

    /** @return iterable<string, array{int}> */
    public static function writeSizes(): iterable
    {
        yield 'single byte' => [1];
        yield 'small writes' => [7];
        yield 'chunk boundary' => [65536];
        yield 'full writes' => [PHP_INT_MAX];
    }

    #[DataProvider('writeSizes')]
    public function testCompleteNestedJsonAcrossDifferentWriteSizes(int $chunkBytes): void
    {
        $payload = ['token' => str_repeat('a', 70000), 'options' => ['x' => [1, true, null, 'å']]];
        $bytes = '';
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('isWritable')->willReturn(true);
        $stream->method('write')->willReturnCallback(
            static function (string $chunk) use (&$bytes, $chunkBytes): int {
                $written = min($chunkBytes, strlen($chunk));
                $bytes .= substr($chunk, 0, $written);
                return $written;
            },
        );

        JsonResponseBody::write(new Response(200, [], $stream), $payload);

        self::assertSame('{"token":"' . str_repeat('a', 70000) . '","options":{"x":[1,true,null,"\u00e5"]}}', $bytes);
    }

    public function testDoesNotOwnTheStreamOrChangeResponseHeaders(): void
    {
        $stream = Stream::create('prefix............suffix');
        $stream->seek(6);
        $response = new Response(201, ['Content-Type' => 'application/custom', 'X-Test' => 'retained'], $stream);

        JsonResponseBody::write($response, ['x' => 1]);

        self::assertSame(13, $stream->tell());
        self::assertTrue($stream->isWritable());
        self::assertSame('prefix{"x":1}.....suffix', (string) $stream);
        self::assertSame(201, $response->getStatusCode());
        self::assertSame('application/custom', $response->getHeaderLine('Content-Type'));
        self::assertSame('retained', $response->getHeaderLine('X-Test'));
    }

    /** @return iterable<string, array{int}> */
    public static function invalidWrites(): iterable
    {
        yield 'stall' => [0];
        yield 'negative' => [-1];
        yield 'overreport' => [PHP_INT_MAX];
    }

    #[DataProvider('invalidWrites')]
    public function testInvalidProgressCannotSucceed(int $result): void
    {
        $stream = $this->createMock(StreamInterface::class);
        $stream->method('isWritable')->willReturn(true);
        $stream->expects(self::once())->method('write')->willReturn($result);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Could not write a complete authentication response.');
        JsonResponseBody::write(new Response(200, [], $stream), ['token' => 'synthetic']);
    }

    public function testNonWritableStreamIsRejectedBeforeWrite(): void
    {
        $stream = $this->createMock(StreamInterface::class);
        $stream->method('isWritable')->willReturn(false);
        $stream->expects(self::never())->method('write');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Could not write a complete authentication response.');
        JsonResponseBody::write(new Response(200, [], $stream), ['token' => 'synthetic']);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function invalidPayloads(): iterable
    {
        yield 'invalid UTF-8' => [['token' => "\xff"]];
        yield 'nonfinite number' => [['number' => INF]];
        yield 'serializer throws' => [['token' => new class implements \JsonSerializable {
            public function jsonSerialize(): mixed
            {
                throw new RuntimeException('synthetic-secret-marker');
            }
        }]];
    }

    #[DataProvider('invalidPayloads')]
    public function testEncodingFailureDoesNotAccessStream(array $payload): void
    {
        $response = $this->createMock(ResponseInterface::class);
        $response->expects(self::never())->method('getBody');

        try {
            JsonResponseBody::write($response, $payload);
            self::fail('An invalid JSON payload must not be published.');
        } catch (RuntimeException $failure) {
            self::assertSame('Could not encode authentication response.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
        }
    }

    /** @return iterable<string, array{string}> */
    public static function bodyAccessFailures(): iterable
    {
        yield 'getBody' => ['getBody'];
        yield 'isWritable' => ['isWritable'];
    }

    #[DataProvider('bodyAccessFailures')]
    public function testBodyAccessFailureIsSanitized(string $stage): void
    {
        $cause = new RuntimeException('synthetic-secret-marker');
        $response = $this->createStub(ResponseInterface::class);
        if ($stage === 'getBody') {
            $response->method('getBody')->willThrowException($cause);
        } else {
            $stream = $this->createMock(StreamInterface::class);
            $stream->method('isWritable')->willThrowException($cause);
            $stream->expects(self::never())->method('write');
            $response->method('getBody')->willReturn($stream);
        }

        try {
            JsonResponseBody::write($response, ['token' => 'synthetic-secret-marker']);
            self::fail('A response body failure must not report success.');
        } catch (RuntimeException $failure) {
            self::assertSame('Could not write a complete authentication response.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
        }
    }

    public function testStreamFailureDoesNotRetainSecretBearingException(): void
    {
        $stream = $this->createMock(StreamInterface::class);
        $stream->method('isWritable')->willReturn(true);
        $stream->expects(self::once())->method('write')->willThrowException(
            new RuntimeException('synthetic-secret-marker'),
        );
        $previous = ini_set('zend.exception_ignore_args', '0');
        self::assertNotFalse($previous);
        try {
            try {
                JsonResponseBody::write(new Response(200, [], $stream), ['token' => 'synthetic-secret-marker']);
                self::fail('Expected publication failure.');
            } catch (RuntimeException $failure) {
                self::assertSame('Could not write a complete authentication response.', $failure->getMessage());
                self::assertNull($failure->getPrevious());
                self::assertStringNotContainsString('synthetic-secret-marker', $failure->getTraceAsString());
                $frames = array_values(array_filter($failure->getTrace(), static fn(array $frame): bool =>
                    ($frame['class'] ?? null) === JsonResponseBody::class && $frame['function'] === 'write'));
                self::assertCount(1, $frames);
                self::assertInstanceOf(\SensitiveParameterValue::class, $frames[0]['args'][0]);
                self::assertInstanceOf(\SensitiveParameterValue::class, $frames[0]['args'][1]);
            }
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }
}
