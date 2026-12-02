<?php

declare(strict_types=1);

namespace Componenta\Auth\Http\Middleware;

use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticationStateInterface;
use Componenta\Auth\AuthenticatorInterface;
use Componenta\Auth\Context;
use Componenta\Auth\ContextInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\Extractor\ChainedPayloadExtractor;
use Componenta\Auth\Http\PayloadExtractorInterface;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** Authenticates and commits one shared request-scoped transport decision. */
final readonly class AuthenticationMiddleware implements MiddlewareInterface
{
    public function __construct(
        private PayloadExtractorInterface $extractor,
        private AuthenticatorInterface $authenticator,
        private ?PayloadStorageInterface $storage = null,
    ) {}

    #[\Override]
    public function process(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        $existingTransportState = $request->getAttribute(
            CredentialTransportState::class,
        );
        $transportState = $existingTransportState instanceof CredentialTransportState
            ? $existingTransportState
            : null;
        $ownsTransportState = $transportState === null;
        // A borrower owns its entire nested scope, including extraction and
        // pass-through branches that do not attempt authentication.
        $rollbackScope = $transportState?->checkpoint(terminal: true);

        try {
            // Extraction can change the shared state carried by the request.
            $clearedBeforeExtraction = $transportState?->cleared;
            if ($transportState !== null && $clearedBeforeExtraction === true) {
                return $handler->handle($this->clearedRequest($request, $transportState));
            }

            if ($request->getAttribute(DeniedReasonInterface::class) instanceof DeniedReasonInterface) {
                return $handler->handle($request);
            }

            $payloads = $this->payloads($request);
            if ($transportState?->cleared === true) {
                return $handler->handle($this->clearedRequest($request, $transportState));
            }

            if ($payloads === []) {
                return $handler->handle($request);
            }

            $existingIdentity = $request->getAttribute(IdentityInterface::class);
            $existingAuthState = $request->getAttribute(AuthenticationStateInterface::class);
            if ($transportState === null) {
                $transportState = new CredentialTransportState();
                $rollbackScope = $transportState->checkpoint(terminal: true);
            }
            $result = null;

            if ($this->storage !== null) {
                $transportState->register($this->storage);
            }

            $request = $request->withAttribute(
                CredentialTransportState::class,
                $transportState,
            );

            foreach ($payloads as $payload) {
                if ($transportState->cleared) {
                    $result = new AuthenticationResult(new InvalidCredentials());
                    break;
                }

                $rollbackCandidate = $transportState->checkpoint(terminal: true);
                $candidate = $this->authenticator->attempt(
                    $payload,
                    new Context([
                        ServerRequestInterface::class => $request,
                        ContextInterface::EXTRACTOR => $this->extractor,
                        CredentialTransportState::class => $transportState,
                    ]),
                );
                $result = $candidate;

                /** @var bool $clearedAfterAttempt The authenticator can clear the shared state through its context. */
                $clearedAfterAttempt = $transportState->cleared;
                if ($clearedAfterAttempt) {
                    $result = new AuthenticationResult(new InvalidCredentials());
                    break;
                }

                if ($candidate->subject instanceof IdentityInterface) {
                    break;
                }

                if (!$candidate->continueOnFailure) {
                    break;
                }

                // Cancel this candidate's tentative work without revoking an
                // accepted outer credential during nested authentication.
                $rollbackCandidate();
            }

            if (
                $transportState->cleared
                || (
                    $result->subject instanceof IdentityInterface
                    && $existingIdentity instanceof IdentityInterface
                    && !$result->subject->uuid->equals($existingIdentity->uuid)
                )
            ) {
                $result = new AuthenticationResult(new InvalidCredentials());
            }

            if ($result->subject instanceof DeniedReasonInterface) {
                $transportState->discardQueued(terminal: true);
            } elseif ($result->transportPayload !== null) {
                if ($this->storage === null) {
                    $transportState->discardQueued(terminal: true);

                    throw new \LogicException(
                        'Authentication credential mutation requires a PayloadStorageInterface before downstream execution.',
                    );
                }

                $transportState->queue(
                    $this->storage,
                    $result->transportPayload,
                );
            }

            $request = $request
                ->withoutAttribute(IdentityInterface::class)
                ->withoutAttribute(DeniedReasonInterface::class)
                ->withoutAttribute(AuthenticationStateInterface::class);

            if ($existingAuthState instanceof AuthenticationStateInterface) {
                $request = $request->withoutAttribute(
                    $existingAuthState::class,
                );
            }

            if ($result->subject instanceof IdentityInterface) {
                $request = $request->withAttribute(
                    IdentityInterface::class,
                    $result->subject,
                );
                $state = $result->state;

                if (
                    $state === null
                    && $existingIdentity instanceof IdentityInterface
                    && $existingIdentity->uuid->equals($result->subject->uuid)
                    && $existingAuthState instanceof AuthenticationStateInterface
                ) {
                    $state = $existingAuthState;
                }

                if ($state !== null) {
                    $request = $request
                        ->withAttribute(AuthenticationStateInterface::class, $state)
                        ->withAttribute($state::class, $state);
                }
            } else {
                $request = $request->withAttribute(
                    DeniedReasonInterface::class,
                    $result->subject,
                );
            }

            if ($transportState->cleared) {
                $request = $this->clearedRequest($request, $transportState);
            }

            $response = $handler->handle($request);
        } catch (\Throwable $exception) {
            $rollbackScope?->__invoke();

            throw $exception;
        }

        if (!$ownsTransportState || $transportState->empty) {
            return $response;
        }

        return $transportState->apply($request, $response);
    }

    /**
     * Terminal removal is also a denial for subsequent authentication in
     * this request. Do not expose a revoked grant as an authenticated state.
     */
    private function clearedRequest(
        #[\SensitiveParameter] ServerRequestInterface $request,
        CredentialTransportState $transportState,
    ): ServerRequestInterface {
        if ($this->storage !== null) {
            $transportState->register($this->storage);
        }

        $authState = $request->getAttribute(AuthenticationStateInterface::class);
        $denial = $request->getAttribute(DeniedReasonInterface::class);
        $request = $request
            ->withoutAttribute(IdentityInterface::class)
            ->withoutAttribute(AuthenticationStateInterface::class);
        if ($authState instanceof AuthenticationStateInterface) {
            $request = $request->withoutAttribute($authState::class);
        }

        return $request->withAttribute(
            DeniedReasonInterface::class,
            $denial instanceof DeniedReasonInterface ? $denial : new InvalidCredentials(),
        );
    }

    /** @return list<object> */
    private function payloads(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): array {
        if ($this->extractor instanceof ChainedPayloadExtractor) {
            return $this->extractor->candidates($request);
        }

        $payload = $this->extractor->extract($request);

        return $payload === null ? [] : [$payload];
    }
}
