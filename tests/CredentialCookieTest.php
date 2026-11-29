<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Http\CredentialCookie;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Http\Cookie\SameSite;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class CredentialCookieTest extends TestCase
{
    public function testExtractsDecodedWireValueBeforeParsedParameters(): void
    {
        $cookie = new CredentialCookie('__Host-auth');
        $request = (new ServerRequest('GET', '/'))
            ->withCookieParams(['__Host-auth' => 'stale'])
            ->withHeader('Cookie', ['other=x', '__Host-auth=a%252Eb']);

        self::assertSame('a%2Eb', $cookie->extract($request));
        self::assertNull($cookie->extract($request->withHeader('Cookie', '')));
        self::assertSame('stale', $cookie->extract($request->withoutHeader('Cookie')));
        self::assertNull($cookie->extract(new ServerRequest('GET', '/')));
    }

    public static function invalidFields(): iterable
    {
        yield 'empty' => [['__Host-auth=']];
        yield 'duplicate' => [['__Host-auth=a', '__Host-auth=b']];
        yield 'malformed' => [['__Host-auth=a', 'broken']];
    }

    #[DataProvider('invalidFields')]
    public function testInvalidWireCookieNeverFallsBackToParsedParameters(array $fields): void
    {
        $cookie = new CredentialCookie('__Host-auth');
        $request = (new ServerRequest('GET', '/'))
            ->withCookieParams(['__Host-auth' => 'stale'])
            ->withHeader('Cookie', $fields);

        try {
            $cookie->extract($request);
            self::fail('Invalid credentials must not be accepted.');
        } catch (InvalidPayloadException $failure) {
            self::assertSame('__Host-auth', $failure->field);
            self::assertNull($failure->getPrevious());
        }
    }

    public function testPublishesAndRemovesOnlyItsOwnCookie(): void
    {
        $cookie = new CredentialCookie('__Host-auth', 'Strict');
        $other = 'other=x; Path=/; Extension=keep';
        $original = new Response(204, ['Set-Cookie' => [$other]]);
        $session = $cookie->store($original, 'a.b');
        $sessionField = '__Host-auth=a.b; Path=/; SameSite=Strict; Secure; HttpOnly';

        self::assertSame(SameSite::Strict, $cookie->sameSite);
        self::assertSame([$other, $sessionField], $session->getHeader('Set-Cookie'));
        self::assertSame([$other], $original->getHeader('Set-Cookie'));
        self::assertSame(204, $session->getStatusCode());

        $persistent = $cookie->store($session, 'next', 1893456000, 60);
        self::assertSame([$other, '__Host-auth=next; Path=/; SameSite=Strict; Secure; HttpOnly; Expires=Tue, 01 Jan 2030 00:00:00 GMT; Max-Age=60'], $persistent->getHeader('Set-Cookie'));

        $removed = $cookie->remove($persistent);
        self::assertSame([$other, '__Host-auth=; Path=/; SameSite=Strict; Secure; HttpOnly; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0'], $removed->getHeader('Set-Cookie'));
        self::assertSame([$other, $sessionField], $session->getHeader('Set-Cookie'));
    }

    public function testRejectsConflictingScopesWithoutPublishingOrRetainingCause(): void
    {
        $cookie = new CredentialCookie('__Host-auth');
        $field = '__Host-auth=secret; Path=/other; Secure; HttpOnly';
        $response = new Response(200, ['Set-Cookie' => [$field]]);

        try {
            $cookie->store($response, 'new-secret');
            self::fail('Conflicting scope must be rejected.');
        } catch (TransportException $failure) {
            self::assertSame('Conflicting or malformed response cookie fields.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
            self::assertSame([$field], $response->getHeader('Set-Cookie'));
        }
    }

    public function testEmptyValueMustNotBePublished(): void
    {
        $cookie = new CredentialCookie('__Host-auth');
        $this->expectException(TransportException::class);
        $cookie->store(new Response(), '');
    }

    public function testRequiresExactHostPrefix(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new CredentialCookie('__host-auth');
    }

    /** @return iterable<string, array{string, class-string<\Throwable>}> */
    public static function transportFailures(): iterable
    {
        foreach (['getHeader', 'hasHeader', 'getCookieParams'] as $method) {
            foreach ([\InvalidArgumentException::class, \RuntimeException::class, \TypeError::class] as $cause) {
                yield $method . ' ' . $cause => [$method, $cause];
            }
        }
    }

    #[DataProvider('transportFailures')]
    public function testRequestTransportFailureIsNotAClientErrorAndDoesNotExposeSecrets(string $method, string $cause): void
    {
        $request = $this->createMock(ServerRequestInterface::class);
        $failure = new $cause('synthetic-secret-marker');
        if ($method === 'getHeader') {
            $request->expects(self::once())->method('getHeader')->with('Cookie')->willThrowException($failure);
            $request->expects(self::never())->method('hasHeader');
            $request->expects(self::never())->method('getCookieParams');
        } else {
            $request->method('getHeader')->willReturn([]);
            if ($method === 'hasHeader') {
                $request->expects(self::once())->method('hasHeader')->with('Cookie')->willThrowException($failure);
                $request->expects(self::never())->method('getCookieParams');
            } else {
                $request->method('hasHeader')->willReturn(false);
                $request->expects(self::once())->method('getCookieParams')->willThrowException($failure);
            }
        }

        try {
            (new CredentialCookie('__Host-auth'))->extract($request);
            self::fail('A transport failure must not become an invalid or absent credential.');
        } catch (TransportException $observed) {
            self::assertSame('Could not read authentication cookie.', $observed->getMessage());
            self::assertNull($observed->getPrevious());
        }
    }

    public function testInvalidParsedCookieIsAClientError(): void
    {
        $request = (new ServerRequest('GET', '/'))->withCookieParams(['__Host-auth' => ['unexpected']]);
        try {
            (new CredentialCookie('__Host-auth'))->extract($request);
            self::fail('An array-valued parsed credential must be rejected.');
        } catch (InvalidPayloadException $failure) {
            self::assertSame('__Host-auth', $failure->field);
            self::assertNull($failure->getPrevious());
        }
    }

    public function testWirePresenceDoesNotConsultParsedCookieParameters(): void
    {
        $request = $this->createMock(ServerRequestInterface::class);
        $request->expects(self::once())->method('getHeader')->with('Cookie')->willReturn([]);
        $request->expects(self::once())->method('hasHeader')->with('Cookie')->willReturn(true);
        $request->expects(self::never())->method('getCookieParams');

        self::assertNull((new CredentialCookie('__Host-auth'))->extract($request));
    }

    /** @return iterable<string, array{string, string, class-string<\Throwable>}> */
    public static function responseFailures(): iterable
    {
        foreach (['store', 'remove'] as $operation) {
            foreach (['getHeader', 'withHeader'] as $method) {
                foreach ([\InvalidArgumentException::class, \RuntimeException::class, \TypeError::class] as $cause) {
                    yield $operation . ' ' . $method . ' ' . $cause => [$operation, $method, $cause];
                }
            }
        }
    }

    #[DataProvider('responseFailures')]
    public function testResponseTransportFailureDoesNotExposeCredentialOrCause(string $operation, string $method, string $cause): void
    {
        $cookie = new CredentialCookie('__Host-auth');
        $response = $this->createMock(ResponseInterface::class);
        $failure = new $cause('synthetic-secret-marker');
        if ($method === 'getHeader') {
            $response->expects(self::once())->method('getHeader')->with('Set-Cookie')->willThrowException($failure);
            $response->expects(self::never())->method('withHeader');
        } else {
            $response->method('getHeader')->willReturn([]);
            $response->expects(self::once())->method('withHeader')->willThrowException($failure);
        }
        $previous = ini_set('zend.exception_ignore_args', '0');
        self::assertNotFalse($previous);

        try {
            try {
                if ($operation === 'store') {
                    $cookie->store($response, 'synthetic-secret-marker');
                } else {
                    $cookie->remove($response);
                }
                self::fail('A failed response transport must not report success.');
            } catch (TransportException $failure) {
                self::assertSame('Could not publish authentication cookie.', $failure->getMessage());
                self::assertNull($failure->getPrevious());
                self::assertStringNotContainsString('synthetic-secret-marker', $failure->getTraceAsString());
                $frames = array_values(array_filter($failure->getTrace(), static fn(array $frame): bool =>
                    ($frame['class'] ?? null) === CredentialCookie::class && $frame['function'] === $operation));
                self::assertCount(1, $frames);
                self::assertInstanceOf(\SensitiveParameterValue::class, $frames[0]['args'][0]);
                if ($operation === 'store') {
                    self::assertInstanceOf(\SensitiveParameterValue::class, $frames[0]['args'][1]);
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }
}
