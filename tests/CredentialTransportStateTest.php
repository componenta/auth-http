<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Tests;

use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\Http\ReplacingPayloadStorage;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class CredentialTransportStateTest extends TestCase
{
    public function testOnlyLatestValidationInEachScopeRunsAfterStorageAndHeaders(): void
    {
        $state = new CredentialTransportState();
        $events = [];
        $storage = $this->createStub(PayloadStorageInterface::class);
        $storage->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response, object $payload) use (&$events): ResponseInterface {
                self::assertInstanceOf(HeaderPayloadFixture::class, $payload);
                $events[] = 'store ' . $payload->value;
                return $response->withHeader('X-Credential', $payload->value);
            },
        );
        $state->queue($storage, new HeaderPayloadFixture('old'), static function (): void {
            self::fail('A superseded assertion must not run.');
        }, 'session');
        $state->queue($storage, new HeaderPayloadFixture('independent'), static function () use (&$events): void {
            $events[] = 'validate independent';
        });
        $state->queue($storage, new HeaderPayloadFixture('new'), static function () use (&$events): void {
            $events[] = 'validate new';
        }, 'session');
        $state->onDiscard(static function (): void { self::fail('Successful publication must not compensate.'); });
        $response = new class(static function () use (&$events): void { $events[] = 'headers'; }) extends Response {
            public function __construct(private \Closure $record) { parent::__construct(); }
            public function withHeader($name, $value): ResponseInterface
            {
                if ($name === 'Pragma') ($this->record)();
                return parent::withHeader($name, $value);
            }
        };

        $published = $state->apply(new ServerRequest('GET', '/'), $response);

        self::assertSame(['store old', 'store independent', 'store new', 'headers', 'validate independent', 'validate new'], $events);
        self::assertSame('new', $published->getHeaderLine('X-Credential'));
        self::assertTrue($state->empty);
    }

    public function testCheckpointRemovesOnlyItsOwnPublicationAssertion(): void
    {
        $state = new CredentialTransportState();
        $storage = new HeaderStorageFixture();
        $validated = [];
        $state->queue($storage, new HeaderPayloadFixture('outer'), static function () use (&$validated): void {
            $validated[] = 'outer';
        }, 'session');
        $rollback = $state->checkpoint(terminal: true);
        $state->queue($storage, new HeaderPayloadFixture('inner'), static function (): void {
            self::fail('Rolled-back validation must not run.');
        }, 'session');
        $rollback();
        $response = $state->apply(new ServerRequest('GET', '/'), new Response());

        self::assertSame(['outer'], $validated);
        self::assertSame('outer', $response->getHeaderLine('X-Credential'));
        self::assertTrue($state->empty);
    }

    public function testValidationFailureCompensatesAllStagedCredentialsExactlyOnce(): void
    {
        $state = new CredentialTransportState();
        $storage = new HeaderStorageFixture();
        $failure = new \RuntimeException('Stale credential.');
        $discarded = [];
        $state->queue($storage, new HeaderPayloadFixture('first'), static function () use ($failure): void { throw $failure; });
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'first'; });
        $state->queue($storage, new HeaderPayloadFixture('second'), static function (): void { self::fail('Validation must stop after failure.'); });
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'second'; });
        $original = new Response();

        try {
            $state->apply(new ServerRequest('GET', '/'), $original);
            self::fail('A stale credential must abort publication.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertSame(['second', 'first'], $discarded);
        self::assertFalse($original->hasHeader('X-Credential'));
        self::assertTrue($state->empty);
        $state->discardQueued();
        self::assertSame(['second', 'first'], $discarded);
    }

    public function testClearDuringValidationCancelsTheBatchAndSkipsLaterAssertions(): void
    {
        $state = new CredentialTransportState();
        $storage = new HeaderStorageFixture();
        $discarded = 0;
        $state->queue($storage, new HeaderPayloadFixture('first'), static function () use ($state, $storage): void {
            $state->clear($storage);
        });
        $state->queue($storage, new HeaderPayloadFixture('second'), static function (): void { self::fail('Cancelled validation must not run.'); });
        $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
        $response = $state->apply(new ServerRequest('GET', '/'), new Response());

        self::assertSame(1, $discarded);
        self::assertFalse($response->hasHeader('X-Credential'));
        self::assertTrue($state->cleared);
    }

    public function testClearFromRemovalIncludesTheNewlyRegisteredTransport(): void
    {
        $state = new CredentialTransportState();
        $credentialStorage = new HeaderStorageFixture();
        $initialStorage = $this->createMock(PayloadStorageInterface::class);
        $initialStorage->expects(self::once())->method('remove')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($state, $credentialStorage): ResponseInterface {
                $state->clear($credentialStorage);

                return $response;
            },
        );
        $state->clear($initialStorage);

        $response = $state->apply(new ServerRequest('GET', '/'), new Response(200, ['X-Credential' => 'stale']));

        self::assertSame('', $response->getHeaderLine('X-Credential'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testClearFromRemovalHeadersIncludesTheNewlyRegisteredTransport(): void
    {
        $state = new CredentialTransportState();
        $credentialStorage = new HeaderStorageFixture();
        $initialStorage = $this->createMock(PayloadStorageInterface::class);
        $initialStorage->expects(self::once())->method('remove')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface => $response,
        );
        $state->clear($initialStorage);
        $response = new class($state, $credentialStorage) extends Response {
            public function __construct(
                private readonly CredentialTransportState $state,
                private readonly PayloadStorageInterface $storage,
            ) {
                parent::__construct(200, ['X-Credential' => 'stale']);
            }

            public function withHeader($name, $value): ResponseInterface
            {
                if ($name === 'Cache-Control') $this->state->clear($this->storage);

                return parent::withHeader($name, $value);
            }
        };

        $response = $state->apply(new ServerRequest('GET', '/'), $response);

        self::assertSame('', $response->getHeaderLine('X-Credential'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testClearDuringStorageCancelsThePublishingBatch(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $storage = new HeaderStorageFixture();
        $clearingStorage = $this->createStub(PayloadStorageInterface::class);
        $clearingStorage->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response, object $payload) use ($state, $storage): ResponseInterface {
                $state->clear($storage);

                return $storage->store($request, $response, $payload);
            },
        );
        $clearingStorage->method('remove')->willReturnCallback($storage->remove(...));
        $laterStorage = $this->createMock(PayloadStorageInterface::class);
        $laterStorage->expects(self::never())->method('store');
        $laterStorage->method('remove')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface => $response,
        );
        $state->queue($clearingStorage, new HeaderPayloadFixture('cancelled'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'first'; });
        $state->queue($laterStorage, new HeaderPayloadFixture('also-cancelled'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'second'; });
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);

        $response = $state->apply($request, new Response());

        self::assertSame(['second', 'first'], $discarded);
        self::assertSame('', $response->getHeaderLine('X-Credential'));
        self::assertTrue($state->cleared);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $state->discardQueued();
        self::assertSame(['second', 'first'], $discarded);
    }

    public function testClearDuringCacheHeaderPublicationCancelsTheCredential(): void
    {
        $state = new CredentialTransportState();
        $storage = new HeaderStorageFixture();
        $discarded = 0;
        $state->queue($storage, new HeaderPayloadFixture('cancelled'));
        $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
        $response = new class($state, $storage) extends Response {
            public function __construct(
                private readonly CredentialTransportState $state,
                private readonly PayloadStorageInterface $storage,
            ) {
                parent::__construct();
            }

            public function withHeader($name, $value): ResponseInterface
            {
                if ($name === 'Cache-Control') $this->state->clear($this->storage);

                return parent::withHeader($name, $value);
            }
        };
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);

        $response = $state->apply($request, $response);

        self::assertSame(1, $discarded);
        self::assertSame('', $response->getHeaderLine('X-Credential'));
        self::assertTrue($state->cleared);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $state->discardQueued();
        self::assertSame(1, $discarded);
    }

    public function testReentrantClearDuringCompensationAndRemovalDoesNotRepeatCallbacks(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $storage = $this->createStub(PayloadStorageInterface::class);
        $storage->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($state, $storage): ResponseInterface {
                $state->clear($storage);

                return $response->withHeader('X-Credential', 'cancelled');
            },
        );
        $storage->method('remove')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($state, $storage): ResponseInterface {
                $state->clear($storage);

                return $response->withoutHeader('X-Credential');
            },
        );
        $state->queue($storage, new HeaderPayloadFixture('cancelled'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'first'; });
        $state->onDiscard(static function () use ($state, $storage, &$discarded): void {
            $discarded[] = 'second';
            $state->clear($storage);
        });

        $response = $state->apply(new ServerRequest('GET', '/'), new Response());

        self::assertSame(['second', 'first'], $discarded);
        self::assertSame('', $response->getHeaderLine('X-Credential'));
        $state->discardQueued();
        self::assertSame(['second', 'first'], $discarded);
    }

    public function testCleanupFailureTakesPrecedenceAndEveryCallbackStillRunsOnce(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $failure = new \RuntimeException('Revocation failed.');
        $state->queue(new HeaderStorageFixture(new TransportException('Publication failed.')), new HeaderPayloadFixture('cancelled'));
        $state->onDiscard(static function () use (&$discarded): void {
            $discarded[] = 'first';
            throw new \RuntimeException('Older credential revocation failed.');
        });
        $state->onDiscard(static function () use ($failure, &$discarded): void {
            $discarded[] = 'second';
            throw $failure;
        });

        try {
            $state->apply(new ServerRequest('GET', '/'), new Response());
            self::fail('Failed cleanup must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }
        $state->discardQueued();

        self::assertSame(['second', 'first'], $discarded);
        self::assertTrue($state->empty);
    }

    public function testRemovalFailureAfterClearDoesNotRepeatBatchCompensation(): void
    {
        $state = new CredentialTransportState();
        $discarded = 0;
        $failure = new TransportException('Removal failed.');
        $storage = $this->createStub(PayloadStorageInterface::class);
        $storage->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($state, $storage): ResponseInterface {
                $state->clear($storage);

                return $response;
            },
        );
        $storage->method('remove')->willThrowException($failure);
        $state->queue($storage, new HeaderPayloadFixture('cancelled'));
        $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });

        try {
            $state->apply(new ServerRequest('GET', '/'), new Response());
            self::fail('Removal failure must propagate.');
        } catch (TransportException $exception) {
            self::assertSame($failure, $exception);
        }
        self::assertSame(1, $discarded);
        $state->discardQueued();

        self::assertSame(1, $discarded);
    }

    public function testClearingOneRequestDoesNotDiscardAnotherRequestsCredential(): void
    {
        $storage = new HeaderStorageFixture();
        $first = new CredentialTransportState();
        $second = new CredentialTransportState();
        $discarded = [];
        $first->queue($storage, new HeaderPayloadFixture('first'));
        $first->onDiscard(static function () use (&$discarded): void { $discarded[] = 'first'; });
        $second->queue($storage, new HeaderPayloadFixture('second'));
        $second->onDiscard(static function () use (&$discarded): void { $discarded[] = 'second'; });

        $first->clear($storage);
        $firstResponse = $first->apply(new ServerRequest('GET', '/first'), new Response());
        $secondResponse = $second->apply(new ServerRequest('GET', '/second'), new Response());

        self::assertSame(['first'], $discarded);
        self::assertSame('', $firstResponse->getHeaderLine('X-Credential'));
        self::assertSame('second', $secondResponse->getHeaderLine('X-Credential'));
    }

    public function testQueuedReplacementCommitsWithoutDiscardingItsOwnCredential(): void
    {
        $state = new CredentialTransportState();
        $discarded = false;
        $state->queue(new ReplacingPayloadStorage(new HeaderStorageFixture()), new HeaderPayloadFixture('successor'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded = true; });
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);

        $response = $state->apply($request, new Response(200, ['X-Credential' => 'previous']));

        self::assertFalse($discarded, 'Publishing a queued credential must not compensate it as discarded.');
        self::assertSame('successor', $response->getHeaderLine('X-Credential'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertTrue($state->empty);
    }

    public function testDirectReplacementStillDiscardsEarlierQueuedCredential(): void
    {
        $state = new CredentialTransportState();
        $discarded = 0;
        $storage = new HeaderStorageFixture();
        $state->queue($storage, new HeaderPayloadFixture('queued'));
        $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);

        $response = (new ReplacingPayloadStorage($storage))->store(
            $request,
            new Response(),
            new HeaderPayloadFixture('replacement'),
        );
        $response = $state->apply($request, $response);

        self::assertSame(1, $discarded);
        self::assertSame('replacement', $response->getHeaderLine('X-Credential'));
        self::assertTrue($state->empty);
    }

    /** @return iterable<string, array{bool}> */
    public static function replacementCompensationFailures(): iterable
    {
        yield 'successful cleanup' => [false];
        yield 'failing cleanup' => [true];
    }

    #[DataProvider('replacementCompensationFailures')]
    public function testReplacementCompensatesReentrantWorkBeforePublishing(bool $cleanupFails): void
    {
        $state = new CredentialTransportState();
        $storage = new HeaderStorageFixture();
        $late = $this->createMock(PayloadStorageInterface::class);
        $late->expects(self::never())->method('store');
        $failure = new \RuntimeException('Replacement cleanup failed.');
        $discarded = [];
        $state->queue($storage, new HeaderPayloadFixture('previous'));
        $state->onDiscard(static function () use ($state, $late, $failure, $cleanupFails, &$discarded): void {
            $discarded[] = 'previous';
            $state->queue($late, new HeaderPayloadFixture('late'));
            $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'late'; });
            if ($cleanupFails) {
                throw $failure;
            }
        });
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);
        $response = new Response();

        try {
            $response = (new ReplacingPayloadStorage($storage))->store(
                $request, $response, new HeaderPayloadFixture('replacement'),
            );
            self::assertFalse($cleanupFails, 'A failed cleanup must prevent replacement.');
        } catch (\RuntimeException $observed) {
            self::assertTrue($cleanupFails);
            self::assertSame($failure, $observed);
        }

        self::assertSame(['previous', 'late'], $discarded);
        self::assertTrue($state->empty);
        $published = $state->apply($request, $response);
        self::assertSame($cleanupFails ? '' : 'replacement', $published->getHeaderLine('X-Credential'));
        $state->discardQueued();
        self::assertSame(['previous', 'late'], $discarded);
    }

    public function testFailedQueuedReplacementCompensatesEachCredentialOnceInReverseOrder(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $failure = new TransportException('Storage failed.');
        $state->queue(new ReplacingPayloadStorage(new HeaderStorageFixture($failure)), new HeaderPayloadFixture('successor'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'first'; });
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'second'; });
        $request = (new ServerRequest('GET', '/'))->withAttribute(CredentialTransportState::class, $state);

        try {
            $state->apply($request, new Response());
            self::fail('Storage failure must propagate.');
        } catch (TransportException $exception) {
            self::assertSame($failure, $exception);
        }
        $state->discardQueued();

        self::assertSame(['second', 'first'], $discarded);
        self::assertTrue($state->empty);
    }

    public function testCacheHeaderFailureCompensatesTheStoredCredentialExactlyOnce(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $writtenHeaders = [];
        $failure = new \RuntimeException('Cache header failed.');
        $response = $this->createStub(ResponseInterface::class);
        $response->method('withHeader')->willReturnCallback(
            static function (string $name, mixed $value) use ($response, $failure, &$writtenHeaders): ResponseInterface {
                if ($name === 'Cache-Control') throw $failure;
                $writtenHeaders[$name] = $value;

                return $response;
            },
        );
        $state->queue(new HeaderStorageFixture(), new HeaderPayloadFixture('successor'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'first'; });
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'second'; });

        try {
            $state->apply(new ServerRequest('GET', '/'), $response);
            self::fail('Cache header failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertInstanceOf(TransportException::class, $exception);
            self::assertSame('Could not apply authentication response headers.', $exception->getMessage());
            self::assertNull($exception->getPrevious());
        }
        $state->discardQueued();

        self::assertSame(['X-Credential' => 'successor'], $writtenHeaders);
        self::assertSame(['second', 'first'], $discarded);
        self::assertTrue($state->empty);
    }
    public function testCompensationWithoutAQueuedCredentialIsNotSilentlyReleased(): void
    {
        $state = new CredentialTransportState();
        $discarded = 0;
        $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
        self::assertFalse($state->empty);
        $response = new Response();

        self::assertSame($response, $state->apply(new ServerRequest('GET', '/'), $response));
        self::assertSame(1, $discarded);
        self::assertTrue($state->empty);
        $state->discardQueued();
        self::assertSame(1, $discarded);
    }

    /** @return iterable<string, array{string}> */
    public static function lateRegistrations(): iterable
    {
        yield 'during storage' => ['storage'];
        yield 'during header preparation' => ['header'];
        yield 'compensation without payload' => ['callback-only'];
    }

    #[DataProvider('lateRegistrations')]
    public function testUnpublishedLateWorkAbortsEntirePublication(string $stage): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $late = $this->createMock(PayloadStorageInterface::class);
        $late->expects(self::never())->method('store');
        $register = static function () use ($state, $late, $stage, &$discarded): void {
            $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'late'; });
            if ($stage !== 'callback-only') {
                $state->queue($late, new HeaderPayloadFixture('late'));
            }
        };
        $active = $this->createStub(PayloadStorageInterface::class);
        $active->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($stage, $register): ResponseInterface {
                if ($stage !== 'header') {
                    $register();
                }
                return $response->withHeader('X-Credential', 'active');
            },
        );
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'active'; });
        $state->queue($active, new HeaderPayloadFixture('active'));
        $response = new class($stage, $register) extends Response {
            public function __construct(private string $stage, private \Closure $register)
            {
                parent::__construct();
            }
            public function withHeader($name, $value): ResponseInterface
            {
                if ($this->stage === 'header' && $name === 'Pragma') {
                    ($this->register)();
                }
                return parent::withHeader($name, $value);
            }
        };

        try {
            $state->apply(new ServerRequest('GET', '/'), $response);
            self::fail('Unpublished late work must not be lost behind a successful response.');
        } catch (TransportException $failure) {
            self::assertSame('Credential work was registered during publication.', $failure->getMessage());
        }

        self::assertSame(['late', 'active'], $discarded);
        self::assertTrue($state->empty);
        self::assertFalse($response->hasHeader('X-Credential'));
        $state->discardQueued();
        self::assertSame(['late', 'active'], $discarded);
    }

    public function testReentrantPublicationCannotPublishASecondBatchBehindTheOwner(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $request = new ServerRequest('GET', '/');
        $late = $this->createMock(PayloadStorageInterface::class);
        $late->expects(self::never())->method('store');
        $active = $this->createStub(PayloadStorageInterface::class);
        $active->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($state, $late, &$discarded): ResponseInterface {
                $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'late'; });
                $state->queue($late, new HeaderPayloadFixture('late'));
                return $state->apply($request, $response);
            },
        );
        $state->queue($active, new HeaderPayloadFixture('active'));
        $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'active'; });

        try {
            $state->apply($request, new Response());
            self::fail('Reentrant publication must fail.');
        } catch (TransportException $failure) {
            self::assertSame('Credential publication is already in progress.', $failure->getMessage());
        }
        self::assertSame(['late', 'active'], $discarded);
        self::assertTrue($state->empty);
    }

    public function testFailureCompensationDoesNotLeaveWorkRegisteredByCleanup(): void
    {
        $state = new CredentialTransportState();
        $discarded = [];
        $storage = new HeaderStorageFixture(new TransportException('Publication failed.'));
        $late = $this->createMock(PayloadStorageInterface::class);
        $late->expects(self::never())->method('store');
        $state->queue($storage, new HeaderPayloadFixture('active'));
        $state->onDiscard(static function () use ($state, $late, &$discarded): void {
            $discarded[] = 'active';
            $state->onDiscard(static function () use (&$discarded): void { $discarded[] = 'late'; });
            $state->queue($late, new HeaderPayloadFixture('late'));
        });

        try {
            $state->apply(new ServerRequest('GET', '/'), new Response());
            self::fail('Publication must fail.');
        } catch (TransportException $failure) {
            self::assertSame('Publication failed.', $failure->getMessage());
        }
        self::assertSame(['active', 'late'], $discarded);
        self::assertTrue($state->empty);
        $state->discardQueued();
        self::assertSame(['active', 'late'], $discarded);
    }

}

final readonly class HeaderPayloadFixture
{
    public function __construct(public string $value) {}
}

final readonly class HeaderStorageFixture implements PayloadStorageInterface
{
    public function __construct(private ?TransportException $failure = null) {}

    public function store(ServerRequestInterface $request, ResponseInterface $response, object $payload): ResponseInterface
    {
        if ($this->failure !== null) throw $this->failure;
        if (!$payload instanceof HeaderPayloadFixture) throw new \InvalidArgumentException('Unexpected payload.');

        return $response->withHeader('X-Credential', $payload->value);
    }

    public function remove(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $response->withoutHeader('X-Credential');
    }
}
