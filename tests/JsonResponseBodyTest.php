<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Http\JsonResponseBody;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

final class JsonResponseBodyTest extends TestCase
{
    public function testCompleteNestedJsonWithPartialWritesAndExistingPosition(): void
    {
        $payload = ['token' => str_repeat('a', 70000), 'options' => ['x' => [1, true, null, 'å']]];
        $bytes = 'prefix';
        $stream = $this->createMock(StreamInterface::class);
        $stream->expects(self::once())->method('isWritable')->willReturn(true);
        $stream->expects(self::atLeast(2))->method('write')->willReturnCallback(
            static function (string $chunk) use (&$bytes): int {
                $written = min(4096, strlen($chunk));
                $bytes .= substr($chunk, 0, $written);
                return $written;
            },
        );
        $stream->expects(self::never())->method('rewind');
        $stream->expects(self::never())->method('seek');
        $stream->expects(self::never())->method('close');

        JsonResponseBody::write(new Response(200, [], $stream), $payload);

        self::assertSame('prefix' . json_encode($payload, JSON_THROW_ON_ERROR), $bytes);
    }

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

    public function testEncodingFailureDoesNotAccessStream(): void
    {
        $stream = $this->createMock(StreamInterface::class);
        $stream->expects(self::never())->method('isWritable');
        $stream->expects(self::never())->method('write');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Could not encode authentication response.');
        JsonResponseBody::write(new Response(200, [], $stream), ['token' => "\xff"]);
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
