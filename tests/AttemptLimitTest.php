<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Http\AttemptLimit;
use Componenta\RateLimiter\RateLimiterInterface;
use Componenta\RateLimiter\RateLimitResult;
use Componenta\RateLimiter\RateLimitSnapshot;
use PHPUnit\Framework\TestCase;

final class AttemptLimitTest extends TestCase
{
    public function testDebitsOnceAndRoundsThePublicDelayUp(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter->expects(self::exactly(2))->method('consume')->with('login:abc', 1)->willReturn(
            new RateLimitResult(true, new RateLimitSnapshot(1, 0, 2000), 0),
            new RateLimitResult(false, new RateLimitSnapshot(1, 0, 1001), 1001),
        );
        $limit = new AttemptLimit($limiter);
        self::assertNull($limit->check('login:abc'));
        self::assertSame(2, $limit->check('login:abc')?->retryAfter);
    }
}
