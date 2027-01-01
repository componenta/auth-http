<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Denied\Unauthorized;
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Http\DeniedResponseFactory;
use Componenta\Auth\Http\Exception\TransportException;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

final class AuthenticationChallengeTest extends TestCase
{
    public function testBareSchemeIsExplicitAndTheLegacyConstructorRemainsUnchanged(): void
    {
        $responses = new Psr17Factory();
        $legacy = (new DeniedResponseFactory($responses))->create(new Unauthorized());
        self::assertSame(401, $legacy->getStatusCode());
        self::assertFalse($legacy->hasHeader('WWW-Authenticate'));

        $challenge = new AuthenticationChallenge('Bearer');
        $factory = new DeniedResponseFactory($responses, wwwAuthenticate: $challenge);
        self::assertSame(['Bearer'], $factory->create(new Unauthorized())->getHeader('WWW-Authenticate'));
        self::assertSame(['Bearer'], $challenge->apply($legacy)->getHeader('WWW-Authenticate'));
        self::assertFalse($legacy->hasHeader('WWW-Authenticate'));
    }

    public function testParameterValuesAreQuotedEscapedAndSnapshotted(): void
    {
        $realm = 'Team "A" \ B';
        $challenge = new AuthenticationChallenge('Bearer', ['realm' => &$realm, 'scope' => 'read, write']);
        $realm = 'changed';

        $result = $challenge->apply(new Response(401, ['Set-Cookie' => ['a=1', 'b=2']]));
        self::assertSame('Bearer realm="Team \"A\" \\\\ B", scope="read, write"', $result->getHeaderLine('WWW-Authenticate'));
        self::assertSame(['a=1', 'b=2'], $result->getHeader('Set-Cookie'));
        $denied = new Response(403);
        self::assertSame($denied, $challenge->apply($denied));
    }

    public function testResponseAdapterFailureDoesNotLeakItsDiagnostics(): void
    {
        $response = $this->createStub(ResponseInterface::class);
        $response->method('getStatusCode')->willReturn(401);
        $response->method('withHeader')->willThrowException(new \RuntimeException('sensitive-adapter-details'));

        try {
            (new AuthenticationChallenge('Bearer'))->apply($response);
            self::fail('A failed header write must abort the response.');
        } catch (TransportException $failure) {
            self::assertNull($failure->getPrevious());
            self::assertStringNotContainsString('sensitive-adapter-details', $failure->getMessage());
        }
    }

    /** @return iterable<string, array{string, array<array-key, mixed>}> */
    public static function invalidConfiguration(): iterable
    {
        yield 'empty scheme' => ['', []];
        yield 'raw challenge' => ['Bearer realm="private"', []];
        yield 'line break in scheme' => ["Bearer\n", []];
        yield 'empty name' => ['Basic', ['' => 'value']];
        yield 'invalid name' => ['Basic', ['a,b' => 'value']];
        yield 'numeric index' => ['Bearer', ['value']];
        yield 'case-insensitive duplicate' => ['Bearer', ['realm' => 'a', 'Realm' => 'b']];
        yield 'non-string value' => ['Bearer', ['realm' => 42]];
        yield 'line break in value' => ['Session', ['realm' => "admin\r\nOther: value"]];
        yield 'null byte' => ['Session', ['realm' => "admin\0"]];
        yield 'delete' => ['Session', ['realm' => "\x7f"]];
    }

    /** @param array<array-key, mixed> $parameters */
    #[DataProvider('invalidConfiguration')]
    public function testInvalidConfigurationFailsBeforeServingRequests(string $scheme, array $parameters): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AuthenticationChallenge($scheme, $parameters);
    }
}
