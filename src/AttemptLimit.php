<?php

declare(strict_types=1);

namespace Componenta\Auth\Http;

use Componenta\Auth\Denied\RateLimited;
use Componenta\RateLimiter\RateLimiterInterface;

/** A single committed debit, independent of the authentication transaction. */
final readonly class AttemptLimit
{
    private RateLimiterInterface $limiter;

    public function __construct(?RateLimiterInterface $limiter = null)
    {
        $this->limiter = $limiter ?? throw new \LogicException(
            'AttemptLimit requires componenta/rate-limiter and a configured RateLimiterInterface.',
        );
    }

    public function check(#[\SensitiveParameter] string $key): ?RateLimited
    {
        $result = $this->limiter->consume($key, 1);

        return $result->accepted ? null : new RateLimited(
            1 + intdiv($result->retryAfterMilliseconds - 1, 1000),
        );
    }
}
