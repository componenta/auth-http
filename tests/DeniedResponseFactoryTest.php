<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Denied\DeniedReason;
use Componenta\Auth\Denied\RateLimited;
use Componenta\Auth\Denied\Unauthorized;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Http\DeniedResponseFactory;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DeniedResponseFactoryTest extends TestCase
{
    public function testChallengeFollowsTheResolvedStatusWithoutChangingTheErrorContract(): void
    {
        $factory = new DeniedResponseFactory(
            new Psr17Factory(),
            ['unauthorized' => 401, 'rate_limited' => 429],
            defaultStatus: 403,
            wwwAuthenticate: new AuthenticationChallenge('Bearer', ['realm' => 'catalog']),
        );

        $response = $factory->create(new Unauthorized());
        self::assertSame(401, $response->getStatusCode());
        self::assertSame(['Bearer realm="catalog"'], $response->getHeader('WWW-Authenticate'));
        self::assertSame('{"error":"unauthorized"}', (string) $response->getBody());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($factory->create(new DeniedReason('disabled'))->hasHeader('WWW-Authenticate'));
        $limited = $factory->create(new RateLimited(37));
        self::assertFalse($limited->hasHeader('WWW-Authenticate'));
        self::assertSame('37', $limited->getHeaderLine('Retry-After'));
    }

    public function testRateLimitedDenialPreservesRetryAfterAndJsonHeaders(): void
    {
        $factory = new DeniedResponseFactory(new Psr17Factory(), ['rate_limited' => 429]);

        $response = $factory->create(new RateLimited(37));

        self::assertSame(429, $response->getStatusCode());
        self::assertSame('{"error":"rate_limited"}', (string) $response->getBody());
        self::assertSame('37', $response->getHeaderLine('Retry-After'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }

    /** @return iterable<string, array{string}> */
    public static function denialCodes(): iterable
    {
        yield 'zero' => ['0'];
        yield 'decimal code' => ['42'];
        yield 'leading zero' => ['042'];
        yield 'named code' => ['custom_denial'];
    }

    #[DataProvider('denialCodes')]
    public function testEveryValidCodeCanHaveACustomStatus(string $code): void
    {
        $reason = new DeniedReason($code);
        $factory = new DeniedResponseFactory(new Psr17Factory(), [$code => 429]);

        $response = $factory->create($reason);

        self::assertSame(429, $response->getStatusCode());
        self::assertSame(
            ['error' => $code],
            json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testStatusAndBodyUseTheSameDenialCodeSnapshot(): void
    {
        $reason = new class implements DeniedReasonInterface {
            public array $attributes = [];
            private int $reads = 0;
            public string $code {
                get => ++$this->reads === 1 ? 'unavailable' : 'retry';
            }
        };
        $factory = new DeniedResponseFactory(new Psr17Factory(), ['unavailable' => 503, 'retry' => 429]);

        $response = $factory->create($reason);

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"error":"unavailable"}', (string) $response->getBody());
    }

    public function testMappedStatusRemainsValidatedWhenInputReferenceChanges(): void
    {
        $status = 403;
        $factory = new DeniedResponseFactory(
            new Psr17Factory(),
            ['unauthorized' => &$status],
        );

        $status = 200;
        $response = $factory->create(new Unauthorized());

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('{"error":"unauthorized"}', (string) $response->getBody());
    }

    public function testSuccessfulStatusCannotBeConfiguredForDenial(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new DeniedResponseFactory(new Psr17Factory(), ['unauthorized' => 200]);
    }

    /** @return iterable<string, array{mixed}> */
    public static function nonIntegerStatuses(): iterable
    {
        yield 'numeric string' => ['403'];
        yield 'integral float' => [403.0];
    }

    #[DataProvider('nonIntegerStatuses')]
    public function testRejectsNonIntegerStatusDuringConfiguration(mixed $status): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid denial status mapping.');

        new DeniedResponseFactory(new Psr17Factory(), ['unauthorized' => $status]);
    }
}
