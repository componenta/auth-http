<?php
declare(strict_types=1);
namespace Componenta\Auth\Http;
use Componenta\Auth\Http\Exception\TransportException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
final class CredentialTransportState
{
    /** @var array<int, PayloadStorageInterface> */
    private array $storages = [];
    /** @var array<int, array{storage: PayloadStorageInterface, payload: object, validation: (\Closure(): void)|null, scope: string|null}> */
    private array $queued = [];
    /** @var array<int, \Closure(): void> */
    private array $discardCallbacks = [];
    private int $lastRegistrationId = 0;
    private bool $clear = false;
    private bool $applying = false;
    private bool $discardingPublication = false;
    private bool $compensating = false;
    public bool $empty { get => !$this->clear && $this->queued === [] && $this->discardCallbacks === []; }
    public bool $cleared { get => $this->clear; }
    /** @return array{storages:string, queued:string, discardCallbacks:string, cleared:bool} */
    public function __debugInfo(): array
    {
        return [
            'storages' => '[REDACTED]',
            'queued' => '[REDACTED]',
            'discardCallbacks' => '[REDACTED]',
            'cleared' => $this->clear,
        ];
    }
    public function register(#[\SensitiveParameter] PayloadStorageInterface $storage): void { $this->storages[spl_object_id($storage)] = $storage; }
    /**
     * Stage a payload and an optional assertion of its validity at response
     * completion. The assertion must throw on failure. When several queued
     * assertions share a non-null scope, only the last one is evaluated.
     * Pending rollback removes assertions together with their payloads.
     *
     * @param (\Closure(): void)|null $validation
     */
    public function queue(
        #[\SensitiveParameter] PayloadStorageInterface $storage,
        #[\SensitiveParameter] object $payload,
        #[\SensitiveParameter] ?\Closure $validation = null,
        ?string $validationScope = null,
    ): void {
        if ($validationScope !== null && ($validation === null || $validationScope === '')) {
            throw new \InvalidArgumentException('A publication validation scope requires an assertion and a non-empty name.');
        }
        $this->register($storage);
        if (!$this->clear && !$this->discardingPublication) {
            $this->queued[++$this->lastRegistrationId] = [
                'storage' => $storage,
                'payload' => $payload,
                'validation' => $validation,
                'scope' => $validationScope,
            ];
        }
    }
    public function onDiscard(#[\SensitiveParameter] \Closure $callback): void
    {
        if ($this->clear || $this->discardingPublication) { $callback(); return; }
        $this->discardCallbacks[++$this->lastRegistrationId] = $callback;
    }
    /**
     * Captures a one-shot rollback of later registrations still pending here.
     * Explicit global cancellation and in-flight publication remain authoritative.
     * Terminal rollback also prevents newly registered compensation work from
     * escaping the failed scope.
     *
     * @internal Used to isolate a soft-failed authentication candidate.
     * @return \Closure(): void
     */
    public function checkpoint(bool $terminal = false): \Closure
    {
        $watermark = $this->lastRegistrationId;
        $used = false;

        return function () use ($watermark, &$used, $terminal): void {
            if ($used) return;
            $used = true;
            if ($terminal) $this->discardUnpublished($watermark);
            else $this->discardAfter($watermark);
        };
    }
    /** Cancel pending work; terminal cancellation also compensates new registrations from callbacks. */
    public function discardQueued(bool $terminal = false): void
    {
        if ($terminal) $this->discardUnpublished();
        else $this->discardAfter(0);
    }
    private function discardAfter(int $watermark): void
    {
        foreach ($this->queued as $id => $entry) {
            if ($id > $watermark) unset($this->queued[$id]);
        }
        $callbacks = [];
        foreach ($this->discardCallbacks as $id => $callback) {
            if ($id <= $watermark) continue;
            $callbacks[] = $callback;
            unset($this->discardCallbacks[$id]);
        }
        // Detach all selected work before callbacks can queue or cancel more work.
        $failure = null;
        $previous = $this->compensating;
        $this->compensating = true;
        try {
            foreach (array_reverse($callbacks) as $callback) {
                try { $callback(); } catch (\Throwable $exception) { $failure ??= $exception; }
            }
        } finally {
            $this->compensating = $previous;
        }
        if ($failure !== null) throw $failure;
    }
    /** Compensate work left by a failed or incomplete publication, including reentrant registrations. */
    private function discardUnpublished(int $watermark = 0): void
    {
        $previous = $this->discardingPublication;
        $this->discardingPublication = true;
        try {
            $this->discardAfter($watermark);
        } finally {
            $this->discardingPublication = $previous;
        }
    }
    /** Makes credential removal terminal for this request, including in-flight publication. */
    public function clear(#[\SensitiveParameter] PayloadStorageInterface $storage): void
    {
        $this->register($storage); $this->clear = true; $this->discardQueued();
    }
    public function apply(
        #[\SensitiveParameter] ServerRequestInterface $request,
        #[\SensitiveParameter] ResponseInterface $response,
    ): ResponseInterface {
        if ($this->applying) {
            throw new TransportException('Credential publication is already in progress.');
        }
        if ($this->compensating) {
            throw new TransportException('Credential publication is not allowed during compensation.');
        }
        $this->applying = true;
        try {
            return $this->applyPending($request, $response);
        } finally {
            $this->applying = false;
        }
    }
    private function applyPending(
        #[\SensitiveParameter] ServerRequestInterface $request,
        #[\SensitiveParameter] ResponseInterface $response,
    ): ResponseInterface {
        if ($this->clear) {
            $removed = [];
            do {
                foreach ($this->storages as $id => $storage) {
                    if (isset($removed[$id])) continue;
                    $removed[$id] = true;
                    $response = $storage->remove($request, $response);
                }
                $response = CredentialResponseHeaders::apply($response);
                // Removal and header callbacks may register another transport.
            } while (count($removed) !== count($this->storages));

            return $response;
        }
        if ($this->queued === []) {
            $this->discardUnpublished();
            return $this->cleared ? $this->applyPending($request, $response) : $response;
        }
        // Once publication starts, replacement concerns pending work, not
        // the batch currently being committed and its compensation callbacks.
        $queued = $this->queued;
        $discardCallbacks = $this->discardCallbacks;
        $this->queued = [];
        $this->discardCallbacks = [];
        try {
            $validations = [];
            foreach ($queued as $id => $entry) {
                $response = $entry['storage']->store($request, $response, $entry['payload']);
                if ($this->cleared) break;
                if ($entry['validation'] !== null) {
                    $key = $entry['scope'] === null ? $id : 'scope:' . $entry['scope'];
                    // Replacing a scoped assertion also moves it to the end
                    // of the validation order, matching publication order.
                    unset($validations[$key]);
                    $validations[$key] = $entry['validation'];
                }
            }
            if (!$this->cleared) $response = CredentialResponseHeaders::apply($response);
            foreach ($validations as $validate) {
                if ($this->cleared) break;
                $validate();
            }
            if (!$this->cleared && ($this->queued !== [] || $this->discardCallbacks !== [])) {
                throw new TransportException('Credential work was registered during publication.');
            }
        } catch (\Throwable $exception) {
            $this->discardCallbacks = $discardCallbacks + $this->discardCallbacks;
            $this->discardUnpublished();
            throw $exception;
        }
        // A terminal clear may arrive through a storage or response callback.
        // It cancels the active batch too, unlike replacement of pending work.
        if ($this->cleared) {
            $this->discardCallbacks = $discardCallbacks + $this->discardCallbacks;
            $this->discardUnpublished();

            return $this->applyPending($request, $response);
        }

        return $response;
    }
}
