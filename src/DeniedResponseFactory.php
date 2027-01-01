<?php
declare(strict_types=1);
namespace Componenta\Auth\Http;
use Componenta\Auth\Denied\RateLimited;
use Componenta\Auth\DeniedReasonInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
final readonly class DeniedResponseFactory implements DeniedResponseFactoryInterface
{
    private const string FALLBACK_CODE = 'authentication_denied';
    /** @var array<array-key,int> */
    private array $statusMap;
    /** @param array<array-key, mixed> $statusMap Integer HTTP error statuses keyed by denial code. */
    public function __construct(
        private ResponseFactoryInterface $responseFactory,
        array $statusMap = [],
        private int $defaultStatus = 401,
        private ?AuthenticationChallenge $wwwAuthenticate = null,
    ) {
        if ($defaultStatus < 400 || $defaultStatus > 599) throw new \InvalidArgumentException('The default denial status must be an HTTP error status.');
        $validatedMap = [];
        foreach ($statusMap as $code => $status) {
            if (!self::validCode((string) $code) || !is_int($status) || $status < 400 || $status > 599) {
                throw new \InvalidArgumentException('Invalid denial status mapping.');
            }
            $validatedMap[$code] = $status;
        }
        $this->statusMap = $validatedMap;
    }
    public function create(#[\SensitiveParameter] DeniedReasonInterface $reason): ResponseInterface
    {
        $code = $reason->code;
        if (!self::validCode($code)) {
            $code = self::FALLBACK_CODE;
        }
        $response = JsonResponseBody::create(
            $this->responseFactory,
            $this->statusMap[$code] ?? $this->defaultStatus,
            ['error' => $code],
        );
        if ($this->wwwAuthenticate !== null) {
            $response = $this->wwwAuthenticate->apply($response);
        }

        return $reason instanceof RateLimited
            ? $response->withHeader('Retry-After', (string) $reason->retryAfter)
            : $response;
    }
    private static function validCode(string $code): bool { return preg_match('/\A[a-z0-9][a-z0-9._-]{0,127}\z/D',$code) === 1; }
}
