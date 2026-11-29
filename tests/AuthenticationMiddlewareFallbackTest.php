<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticationStateInterface;
use Componenta\Auth\AuthenticatorInterface;
use Componenta\Auth\ContextInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\Extractor\ChainedPayloadExtractor;
use Componenta\Auth\Http\Middleware\AuthenticationMiddleware;
use Componenta\Auth\Http\PayloadExtractorInterface;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class AuthenticationMiddlewareFallbackTest extends TestCase
{
    #[DataProvider('candidateWork')]
    public function testNestedFallbackPreservesAcceptedOuterCredentials(bool $tentativeWork): void
    {
        $observed = new FallbackObservation();
        $identity = $this->identity();

        $response = $this->processNested($observed, $identity,
            function (int $candidate, CredentialTransportState $state) use ($observed, $identity, $tentativeWork): AuthenticationResult {
                if ($candidate === 0) {
                    if ($tentativeWork) $this->tentative($state, $observed, 'failed');

                    return new AuthenticationResult(new InvalidCredentials(), continueOnFailure: true);
                }

                return $this->accepted($identity);
            },
        );

        self::assertSame(204, $response->getStatusCode());
        self::assertSame('outer', $response->getHeaderLine('X-Outer-Credential'));
        self::assertSame('', $response->getHeaderLine('X-Failed-Credential'));
        self::assertSame($tentativeWork ? ['failed'] : [], $observed->discarded);
        self::assertTrue($observed->session->active);
        self::assertSame($identity, $observed->request?->getAttribute(IdentityInterface::class));
        self::assertSame($observed->session, $observed->request?->getAttribute(AuthenticationStateInterface::class));
        self::assertSame($observed->session, $observed->request?->getAttribute(FallbackSession::class));
        self::assertSame($observed->transport, $observed->request?->getAttribute(CredentialTransportState::class));
    }

    /** @return iterable<string, array{bool}> */
    public static function candidateWork(): iterable
    {
        yield 'no tentative candidate work' => [false];
        yield 'tentative candidate credential' => [true];
    }

    #[DataProvider('terminalOutcomes')]
    public function testTerminalOutcomeStillCancelsAllPendingCredentials(string $outcome): void
    {
        $observed = new FallbackObservation();
        $response = $this->processNested($observed, $this->identity(),
            function (int $candidate, CredentialTransportState $state) use ($observed, $outcome): AuthenticationResult {
                $this->tentative($state, $observed, $candidate === 0 ? 'failed' : 'last');
                if ($candidate === 0) return new AuthenticationResult(new InvalidCredentials(), continueOnFailure: true);

                return $outcome === 'mismatched identity'
                    ? $this->accepted($this->identity('018f6d5d-3f7a-7a9b-8c2f-123456789abd'))
                    : new AuthenticationResult(new InvalidCredentials(), continueOnFailure: $outcome === 'exhausted fallback');
            },
        );

        self::assertEqualsCanonicalizing(['failed', 'last', 'outer'], $observed->discarded);
        self::assertFalse($observed->session->active);
        self::assertNull($observed->request?->getAttribute(IdentityInterface::class));
        self::assertNull($observed->request?->getAttribute(AuthenticationStateInterface::class));
        self::assertNull($observed->request?->getAttribute(FallbackSession::class));
        self::assertInstanceOf(InvalidCredentials::class, $observed->request?->getAttribute(DeniedReasonInterface::class));
        self::assertSame('', $response->getHeaderLine('X-Outer-Credential'));
        self::assertSame('', $response->getHeaderLine('X-Failed-Credential'));
        self::assertSame('', $response->getHeaderLine('X-Last-Credential'));
    }

    /** @return iterable<string, array{string}> */
    public static function terminalOutcomes(): iterable
    {
        foreach (['hard denial', 'exhausted fallback', 'mismatched identity'] as $outcome) yield $outcome => [$outcome];
    }

    /** @return iterable<string, array{string, bool}> */
    public static function cleanupRegistrations(): iterable
    {
        yield 'hard denial' => ['hard denial', false];
        yield 'exhausted fallback' => ['exhausted fallback', false];
        yield 'mismatched identity' => ['mismatched identity', false];
        yield 'accepted fallback' => ['accepted fallback', true];
    }

    #[DataProvider('cleanupRegistrations')]
    public function testCleanupOfFailedCandidateCannotPublishNewCredentials(string $outcome, bool $accept): void
    {
        $observed = new FallbackObservation();
        $identity = $this->identity();

        $response = $this->processNested($observed, $identity,
            function (int $candidate, CredentialTransportState $state) use ($observed, $identity, $outcome, $accept): AuthenticationResult {
                if ($candidate === 0 && $outcome !== 'hard denial') {
                    $state->onDiscard(function () use ($state, $observed): void {
                        $observed->discarded[] = 'first';
                        $this->tentative($state, $observed, 'late-first');
                    });
                    return new AuthenticationResult(new InvalidCredentials(), continueOnFailure: true);
                }
                if ($accept) return $this->accepted($identity);
                $state->onDiscard(function () use ($state, $observed): void {
                    $observed->discarded[] = 'last';
                    $this->tentative($state, $observed, 'late-last');
                });
                return $outcome === 'mismatched identity'
                    ? $this->accepted($this->identity('018f6d5d-3f7a-7a9b-8c2f-123456789abd'))
                    : new AuthenticationResult(new InvalidCredentials(), continueOnFailure: $outcome === 'exhausted fallback');
            },
        );

        $expected = match ($outcome) {
            'accepted fallback' => ['first', 'late-first'],
            'hard denial' => ['last', 'late-last', 'outer'],
            default => ['first', 'late-first', 'last', 'late-last', 'outer'],
        };
        self::assertSame($expected, $observed->discarded);
        self::assertSame($accept, $observed->session->active);
        self::assertSame($accept ? 'outer' : '', $response->getHeaderLine('X-Outer-Credential'));
        self::assertFalse($response->hasHeader('X-Late-first-Credential'));
        self::assertFalse($response->hasHeader('X-Late-last-Credential'));
        self::assertTrue($observed->transport?->empty);
    }

    public function testOwnerCompensatesAllRemainingWorkWhenLaterCandidateThrows(): void
    {
        $observed = new FallbackObservation();
        $failure = new \RuntimeException('Second attempt failed.');

        try {
            $this->processNested($observed, $this->identity(),
                function (int $candidate, CredentialTransportState $state) use ($observed, $failure): AuthenticationResult {
                    $this->tentative($state, $observed, $candidate === 0 ? 'failed' : 'last');
                    if ($candidate === 0) return new AuthenticationResult(new InvalidCredentials(), continueOnFailure: true);

                    throw $failure;
                },
            );
            self::fail('Attempt failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertNull($observed->request);
        self::assertEqualsCanonicalizing(['failed', 'last', 'outer'], $observed->discarded);
        self::assertFalse($observed->session->active);
        $observed->transport?->discardQueued();
        self::assertEqualsCanonicalizing(['failed', 'last', 'outer'], $observed->discarded);
    }

    #[DataProvider('globalCancellations')]
    public function testExplicitGlobalCancellationInsideCandidateIsNotUndone(bool $terminalClear): void
    {
        $observed = new FallbackObservation();
        $identity = $this->identity();
        $replacement = new FallbackSession();

        $response = $this->processNested($observed, $identity,
            function (int $candidate, CredentialTransportState $state) use ($observed, $identity, $replacement, $terminalClear): AuthenticationResult {
                if ($candidate === 0) {
                    if ($terminalClear) $state->clear(new FallbackStorage('X-Outer-Credential'));
                    else $state->discardQueued();
                    $this->tentative($state, $observed, 'failed');

                    return new AuthenticationResult(new InvalidCredentials(), continueOnFailure: true);
                }
                self::assertFalse($terminalClear, 'Terminal clear must stop fallback attempts.');
                $state->onDiscard(static function () use ($observed, $replacement): void {
                    $observed->discarded[] = 'replacement';
                    $replacement->active = false;
                });

                return new AuthenticationResult($identity,
                    transportPayload: new FallbackCredential('replacement'),
                    state: $replacement,
                    evidence: new AuthenticationEvidence(['test']),
                );
            },
        );

        self::assertSame(['outer', 'failed'], $observed->discarded);
        self::assertFalse($observed->session->active);
        if ($terminalClear) {
            self::assertNull($observed->request?->getAttribute(IdentityInterface::class));
            self::assertNull($observed->request?->getAttribute(AuthenticationStateInterface::class));
            self::assertNull($observed->request?->getAttribute(FallbackSession::class));
            self::assertInstanceOf(InvalidCredentials::class, $observed->request?->getAttribute(DeniedReasonInterface::class));
        } else {
            self::assertSame($identity, $observed->request?->getAttribute(IdentityInterface::class));
            self::assertSame($replacement, $observed->request?->getAttribute(AuthenticationStateInterface::class));
            self::assertTrue($replacement->active);
        }
        self::assertSame('', $response->getHeaderLine('X-Outer-Credential'));
        self::assertSame('', $response->getHeaderLine('X-Failed-Credential'));
        self::assertSame($terminalClear ? '' : 'replacement', $response->getHeaderLine('X-Inner-Credential'));
        self::assertSame($terminalClear, $observed->transport?->cleared);
    }

    /** @return iterable<string, array{bool}> */
    public static function globalCancellations(): iterable
    {
        yield 'replacement' => [false];
        yield 'terminal clear' => [true];
    }

    /** @return iterable<string, array{string}> */
    public static function clearBoundaries(): iterable
    {
        yield 'already cleared' => ['before'];
        yield 'clear during empty extraction' => ['empty'];
        yield 'clear during extraction with payload' => ['extract'];
        yield 'clear during successful attempt' => ['attempt'];
        yield 'clear during fallback compensation' => ['cleanup'];
        yield 'clear during request decoration' => ['decorate'];
    }

    #[DataProvider('clearBoundaries')]
    public function testTerminalClearNeverExposesAuthenticatedIdentityDownstream(string $boundary): void
    {
        $state = new CredentialTransportState();
        $session = new FallbackSession();
        $identity = $this->identity();
        $storage = new FallbackStorage('X-Credential');
        $compensated = 0;
        $state->onDiscard(static function () use ($session, &$compensated): void {
            $session->active = false;
            ++$compensated;
        });
        $state->queue($storage, new FallbackCredential('old'));
        if ($boundary === 'before') {
            $state->clear($storage);
        }

        $extractor = $this->createMock(PayloadExtractorInterface::class);
        $extractor->expects($boundary === 'before' ? self::never() : self::once())->method('extract')
            ->willReturnCallback(static function () use ($state, $storage, $boundary): ?object {
                if ($boundary === 'extract' || $boundary === 'empty') {
                    $state->clear($storage);
                }

                return $boundary === 'empty' ? null : new FallbackCandidate(0);
            });
        $authenticator = $this->createMock(AuthenticatorInterface::class);
        $authenticator->expects(in_array($boundary, ['attempt', 'cleanup', 'decorate'], true) ? self::once() : self::never())
            ->method('attempt')->willReturnCallback(
                static function () use ($state, $storage, $boundary, $identity, $session): AuthenticationResult {
                    if ($boundary === 'attempt') {
                        $state->clear($storage);
                    }
                    if ($boundary === 'cleanup') {
                        $state->onDiscard(static fn() => $state->clear($storage));

                        return new AuthenticationResult(new InvalidCredentials(), continueOnFailure: true);
                    }

                    return new AuthenticationResult($identity, new FallbackCredential('new'), $session, evidence: new AuthenticationEvidence(['test']));
                },
            );
        $request = new class($state, $storage, $boundary === 'decorate') extends ServerRequest {
            public function __construct(
                private CredentialTransportState $transport,
                private PayloadStorageInterface $storage,
                private bool $cancelDuringDecoration,
            ) {
                parent::__construct('GET', '/');
            }

            public function withoutAttribute($name): ServerRequestInterface
            {
                if ($this->cancelDuringDecoration && $name === IdentityInterface::class) {
                    $this->cancelDuringDecoration = false;
                    $this->transport->clear($this->storage);
                }

                return parent::withoutAttribute($name);
            }
        };
        $request = $request
            ->withAttribute(CredentialTransportState::class, $state)
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthenticationStateInterface::class, $session)
            ->withAttribute(FallbackSession::class, $session);

        $endpoint = $this->createMock(RequestHandlerInterface::class);
        $endpoint->expects(self::once())->method('handle')->willReturnCallback(
            static function (ServerRequestInterface $request) use ($state): ResponseInterface {
                self::assertNull($request->getAttribute(IdentityInterface::class));
                self::assertNull($request->getAttribute(AuthenticationStateInterface::class));
                self::assertNull($request->getAttribute(FallbackSession::class));
                self::assertInstanceOf(InvalidCredentials::class, $request->getAttribute(DeniedReasonInterface::class));
                self::assertSame($state, $request->getAttribute(CredentialTransportState::class));

                return new Response(401, ['X-Credential' => 'stale']);
            },
        );

        $response = (new AuthenticationMiddleware($extractor, $authenticator, $storage))->process($request, $endpoint);
        $response = $state->apply($request, $response);
        self::assertSame(401, $response->getStatusCode());
        self::assertFalse($response->hasHeader('X-Credential'));
        self::assertTrue($state->cleared);
        self::assertFalse($session->active);
        self::assertSame(1, $compensated);
    }

    /** @param \Closure(int, CredentialTransportState): AuthenticationResult $attempt */
    private function processNested(FallbackObservation $observed, IdentityInterface $identity, \Closure $attempt): ResponseInterface
    {
        $outerAuth = $this->createStub(AuthenticatorInterface::class);
        $outerAuth->method('attempt')->willReturnCallback(
            static function (object $payload, ContextInterface $context) use ($observed, $identity): AuthenticationResult {
                $state = $context->getAttribute(CredentialTransportState::class);
                self::assertInstanceOf(CredentialTransportState::class, $state);
                $observed->transport = $state;
                $state->onDiscard(static function () use ($observed): void {
                    $observed->session->active = false;
                    $observed->discarded[] = 'outer';
                });

                return new AuthenticationResult($identity,
                    transportPayload: new FallbackCredential('outer'),
                    state: $observed->session,
                    evidence: new AuthenticationEvidence(['test']),
                );
            },
        );
        $outer = new AuthenticationMiddleware($this->extractor(0), $outerAuth, new FallbackStorage('X-Outer-Credential'));
        $innerAuth = $this->createStub(AuthenticatorInterface::class);
        $innerAuth->method('attempt')->willReturnCallback(
            static function (object $payload, ContextInterface $context) use ($observed, $attempt): AuthenticationResult {
                self::assertInstanceOf(FallbackCandidate::class, $payload);
                $state = $context->getAttribute(CredentialTransportState::class);
                self::assertInstanceOf(CredentialTransportState::class, $state);
                self::assertSame($observed->transport, $state);

                return $attempt($payload->index, $state);
            },
        );
        $inner = new AuthenticationMiddleware(
            new ChainedPayloadExtractor($this->extractor(0), $this->extractor(1)),
            $innerAuth,
            new FallbackStorage('X-Inner-Credential'),
        );
        $endpoint = $this->createStub(RequestHandlerInterface::class);
        $endpoint->method('handle')->willReturnCallback(
            static function (ServerRequestInterface $request) use ($observed): ResponseInterface {
                $observed->request = $request;

                return new Response(204);
            },
        );
        $nested = $this->createStub(RequestHandlerInterface::class);
        $nested->method('handle')->willReturnCallback(
            static fn(ServerRequestInterface $request): ResponseInterface => $inner->process($request, $endpoint),
        );

        return $outer->process(new ServerRequest('GET', '/'), $nested);
    }

    private function tentative(CredentialTransportState $state, FallbackObservation $observed, string $name): void
    {
        $state->queue(new FallbackStorage('X-' . ucfirst($name) . '-Credential'), new FallbackCredential($name));
        $state->onDiscard(static function () use ($observed, $name): void { $observed->discarded[] = $name; });
    }

    private function accepted(IdentityInterface $identity): AuthenticationResult
    {
        return new AuthenticationResult($identity, evidence: new AuthenticationEvidence(['test']));
    }

    private function extractor(int $index): PayloadExtractorInterface
    {
        $extractor = $this->createStub(PayloadExtractorInterface::class);
        $extractor->method('extract')->willReturn(new FallbackCandidate($index));

        return $extractor;
    }

    private function identity(string $uuid = '018f6d5d-3f7a-7a9b-8c2f-123456789abc'): IdentityInterface
    {
        return new readonly class(Uuid::fromString($uuid)) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
    }
}

final class FallbackObservation
{
    public FallbackSession $session;
    public ?CredentialTransportState $transport = null;
    public ?ServerRequestInterface $request = null;
    /** @var list<string> */
    public array $discarded = [];
    public function __construct() { $this->session = new FallbackSession(); }
}

final class FallbackSession implements AuthenticationStateInterface
{
    public bool $active = true;
}

final readonly class FallbackCandidate
{
    public function __construct(public int $index) {}
}

final readonly class FallbackCredential
{
    public function __construct(public string $value) {}
}

final readonly class FallbackStorage implements PayloadStorageInterface
{
    public function __construct(private string $header) {}
    public function store(ServerRequestInterface $request, ResponseInterface $response, object $payload): ResponseInterface
    {
        if (!$payload instanceof FallbackCredential) throw new \InvalidArgumentException('Unsupported credential.');

        return $response->withHeader($this->header, $payload->value);
    }
    public function remove(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $response->withoutHeader($this->header);
    }
}
