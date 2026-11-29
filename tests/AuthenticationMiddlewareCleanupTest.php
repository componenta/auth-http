<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticatorInterface;
use Componenta\Auth\ContextInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\CredentialTransportState;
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

final class AuthenticationMiddlewareCleanupTest extends TestCase
{
    public function testOwnerCompensatesWhenRequestDecorationFailsAfterAuthentication(): void
    {
        $observed = new MiddlewareCleanupObservation();
        $middleware = $this->middleware(
            fn(object $payload, ContextInterface $context): AuthenticationResult =>
                $this->issuedResult($context, $observed),
        );
        $failure = new \RuntimeException('Request decoration failed.');
        $request = new FailingDecorationRequest(static fn(): bool => true, $failure);

        try {
            $middleware->process($request, $this->unreachedHandler());
            self::fail('Request decoration failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertSame(1, $observed->discarded);
        self::assertInstanceOf(CredentialTransportState::class, $observed->state);
        self::assertTrue($observed->state->empty);
        $observed->state->discardQueued();
        self::assertSame(1, $observed->discarded);
    }

    public function testBorrowerCompensatesItsFailedScopeWithoutDiscardingOuterWork(): void
    {
        $observed = new MiddlewareCleanupObservation();
        $state = new CredentialTransportState();
        $outerDiscarded = 0;
        $state->onDiscard(static function () use (&$outerDiscarded): void { ++$outerDiscarded; });
        $outerStorage = $this->createStub(PayloadStorageInterface::class);
        $outerStorage->method('store')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface =>
                $response->withHeader('X-Outer', 'accepted'),
        );
        $state->queue($outerStorage, new \stdClass());
        $middleware = $this->middleware(
            fn(object $payload, ContextInterface $context): AuthenticationResult =>
                $this->issuedResult($context, $observed),
        );
        $failure = new \RuntimeException('Request decoration failed.');
        $request = (new FailingDecorationRequest(static fn(): bool => true, $failure))
            ->withAttribute(CredentialTransportState::class, $state);

        try {
            $middleware->process($request, $this->unreachedHandler());
            self::fail('Request decoration failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertSame($state, $observed->state);
        self::assertSame(1, $observed->discarded);
        self::assertSame(0, $outerDiscarded);
        $response = $state->apply(new ServerRequest('GET', '/'), new Response());
        self::assertSame('accepted', $response->getHeaderLine('X-Outer'));
        self::assertSame(0, $outerDiscarded);
        self::assertTrue($state->empty);
        $state->discardQueued();
        self::assertSame(1, $observed->discarded);
    }

    public function testOuterOwnerCompensatesNestedFailureExactlyOnce(): void
    {
        $outerObserved = new MiddlewareCleanupObservation();
        $innerObserved = new MiddlewareCleanupObservation();
        $failDecoration = false;
        $outer = $this->middleware(
            fn(object $payload, ContextInterface $context): AuthenticationResult =>
                $this->issuedResult($context, $outerObserved),
        );
        $inner = $this->middleware(
            function (object $payload, ContextInterface $context) use ($innerObserved, &$failDecoration): AuthenticationResult {
                $failDecoration = true;

                return $this->issuedResult($context, $innerObserved);
            },
        );
        $failure = new \RuntimeException('Nested request decoration failed.');
        $request = new FailingDecorationRequest(
            static function () use (&$failDecoration): bool { return $failDecoration; },
            $failure,
        );
        $downstream = $this->unreachedHandler();
        $nested = $this->createStub(RequestHandlerInterface::class);
        $nested->method('handle')->willReturnCallback(
            static fn(ServerRequestInterface $request) => $inner->process($request, $downstream),
        );

        try {
            $outer->process($request, $nested);
            self::fail('Nested request decoration failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertSame(1, $outerObserved->discarded);
        self::assertSame(1, $innerObserved->discarded);
        self::assertInstanceOf(CredentialTransportState::class, $outerObserved->state);
        self::assertSame($outerObserved->state, $innerObserved->state);
        self::assertTrue($outerObserved->state->empty);
        $outerObserved->state->discardQueued();
        self::assertSame(1, $outerObserved->discarded);
        self::assertSame(1, $innerObserved->discarded);
    }

    public function testCaughtNestedFailureCannotPublishTheInnerCredential(): void
    {
        $outerObserved = new MiddlewareCleanupObservation();
        $innerObserved = new MiddlewareCleanupObservation();
        $outerStorage = $this->createStub(PayloadStorageInterface::class);
        $outerStorage->method('store')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface =>
                $response->withHeader('X-Outer', 'accepted'),
        );
        $outer = $this->middleware(
            fn(object $payload, ContextInterface $context): AuthenticationResult =>
                $this->issuedResult($context, $outerObserved),
            $outerStorage,
        );
        $inner = $this->middleware(
            fn(object $payload, ContextInterface $context): AuthenticationResult =>
                $this->issuedResult($context, $innerObserved),
        );
        $failure = new \RuntimeException('Inner request failed.');
        $failing = $this->createStub(RequestHandlerInterface::class);
        $failing->method('handle')->willThrowException($failure);
        $recovering = $this->createStub(RequestHandlerInterface::class);
        $recovering->method('handle')->willReturnCallback(
            static function (ServerRequestInterface $request) use ($inner, $failing, $failure): ResponseInterface {
                try {
                    return $inner->process($request, $failing);
                } catch (\RuntimeException $observed) {
                    self::assertSame($failure, $observed);
                    return new Response(400);
                }
            },
        );

        $response = $outer->process(new ServerRequest('GET', '/'), $recovering);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('accepted', $response->getHeaderLine('X-Outer'));
        self::assertSame(0, $outerObserved->discarded);
        self::assertSame(1, $innerObserved->discarded);
        self::assertSame($outerObserved->state, $innerObserved->state);
        self::assertTrue($outerObserved->state->empty);
    }

    /** @return iterable<string, array{string}> */
    public static function bypassFailures(): iterable
    {
        yield 'no payload' => ['no payload'];
        yield 'preexisting denial' => ['preexisting denial'];
        yield 'extractor failure' => ['extractor failure'];
    }

    #[DataProvider('bypassFailures')]
    public function testCaughtFailureInBorrowedPassThroughScopeCannotPublishFailedWork(string $mode): void
    {
        $outerObserved = new MiddlewareCleanupObservation();
        $discarded = 0;
        $failure = new \RuntimeException('Nested scope failed.');
        $outerStorage = $this->createStub(PayloadStorageInterface::class);
        $outerStorage->method('store')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface =>
                $response->withHeader('X-Outer', 'accepted'),
        );
        $outer = $this->middleware(
            fn(object $payload, ContextInterface $context): AuthenticationResult =>
                $this->issuedResult($context, $outerObserved),
            $outerStorage,
        );
        $failedStorage = $this->createMock(PayloadStorageInterface::class);
        $failedStorage->expects(self::never())->method('store');
        $fail = static function (ServerRequestInterface $request) use ($failedStorage, $failure, &$discarded): never {
            $state = $request->getAttribute(CredentialTransportState::class);
            self::assertInstanceOf(CredentialTransportState::class, $state);
            $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
            $state->queue($failedStorage, new \stdClass());
            throw $failure;
        };
        $extractor = $this->createMock(PayloadExtractorInterface::class);
        $extractor->expects($mode === 'preexisting denial' ? self::never() : self::once())->method('extract')
            ->willReturnCallback(static function (ServerRequestInterface $request) use ($mode, $fail): ?object {
                if ($mode === 'extractor failure') {
                    $fail($request);
                }
                return null;
            });
        $authenticator = $this->createMock(AuthenticatorInterface::class);
        $authenticator->expects(self::never())->method('attempt');
        $inner = new AuthenticationMiddleware($extractor, $authenticator);
        $endpoint = $this->createMock(RequestHandlerInterface::class);
        $endpoint->expects($mode === 'extractor failure' ? self::never() : self::once())->method('handle')
            ->willReturnCallback($fail);
        $recovering = $this->createStub(RequestHandlerInterface::class);
        $recovering->method('handle')->willReturnCallback(
            static function (ServerRequestInterface $request) use ($inner, $endpoint, $mode, $failure): ResponseInterface {
                if ($mode === 'preexisting denial') {
                    $request = $request->withAttribute(DeniedReasonInterface::class, new InvalidCredentials());
                }
                try {
                    return $inner->process($request, $endpoint);
                } catch (\RuntimeException $observed) {
                    self::assertSame($failure, $observed);
                    return new Response(400);
                }
            },
        );

        $response = $outer->process(new ServerRequest('GET', '/'), $recovering);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('accepted', $response->getHeaderLine('X-Outer'));
        self::assertSame(1, $discarded);
        self::assertSame(0, $outerObserved->discarded);
        self::assertTrue($outerObserved->state?->empty);
    }

    public function testSuccessfulPassThroughPreservesWorkForExistingOwner(): void
    {
        $state = new CredentialTransportState();
        $discarded = 0;
        $storage = $this->createStub(PayloadStorageInterface::class);
        $storage->method('store')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface =>
                $response->withHeader('X-Deferred', 'accepted'),
        );
        $extractor = $this->createStub(PayloadExtractorInterface::class);
        $extractor->method('extract')->willReturn(null);
        $authenticator = $this->createMock(AuthenticatorInterface::class);
        $authenticator->expects(self::never())->method('attempt');
        $endpoint = $this->createStub(RequestHandlerInterface::class);
        $endpoint->method('handle')->willReturnCallback(
            static function (ServerRequestInterface $request) use ($state, $storage, &$discarded): ResponseInterface {
                self::assertSame($state, $request->getAttribute(CredentialTransportState::class));
                $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
                $state->queue($storage, new \stdClass());
                return new Response(204);
            },
        );
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);
        $response = (new AuthenticationMiddleware($extractor, $authenticator))->process($request, $endpoint);

        self::assertFalse($response->hasHeader('X-Deferred'));
        self::assertFalse($state->empty);
        $published = $state->apply($request, $response);
        self::assertSame('accepted', $published->getHeaderLine('X-Deferred'));
        self::assertSame(0, $discarded);
        self::assertTrue($state->empty);
    }

    /** @param \Closure(object, ContextInterface): AuthenticationResult $attempt */
    private function middleware(\Closure $attempt, ?PayloadStorageInterface $storage = null): AuthenticationMiddleware
    {
        $extractor = $this->createStub(PayloadExtractorInterface::class);
        $extractor->method('extract')->willReturn(new \stdClass());
        $authenticator = $this->createStub(AuthenticatorInterface::class);
        $authenticator->method('attempt')->willReturnCallback($attempt);
        if ($storage === null) {
            $storage = $this->createMock(PayloadStorageInterface::class);
            $storage->expects(self::never())->method('store');
        }

        return new AuthenticationMiddleware($extractor, $authenticator, $storage);
    }

    private function issuedResult(
        ContextInterface $context,
        MiddlewareCleanupObservation $observed,
    ): AuthenticationResult {
        $state = $context->getAttribute(CredentialTransportState::class);
        self::assertInstanceOf(CredentialTransportState::class, $state);
        $observed->state = $state;
        $state->onDiscard(static function () use ($observed): void { ++$observed->discarded; });
        $identity = new readonly class(Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        )) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };

        return new AuthenticationResult(
            $identity,
            transportPayload: new \stdClass(),
            evidence: new AuthenticationEvidence(['test']),
        );
    }

    private function unreachedHandler(): RequestHandlerInterface
    {
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        return $handler;
    }
}

final class MiddlewareCleanupObservation
{
    public int $discarded = 0;
    public ?CredentialTransportState $state = null;
}

final class FailingDecorationRequest extends ServerRequest
{
    /** @param \Closure(): bool $shouldFail */
    public function __construct(
        private readonly \Closure $shouldFail,
        private readonly \RuntimeException $failure,
    ) {
        parent::__construct('GET', '/');
    }

    public function withoutAttribute($name): ServerRequestInterface
    {
        if (($this->shouldFail)()) {
            throw $this->failure;
        }

        return parent::withoutAttribute($name);
    }
}
