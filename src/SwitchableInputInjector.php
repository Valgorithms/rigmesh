<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use Valgorithms\Rigmesh\Peripherals\Driver\BatchInputInjectorInterface;
use Valgorithms\Rigmesh\Peripherals\Driver\InputInjectorInterface;
use Valgorithms\Rigmesh\Peripherals\Driver\NativeBridgeInjector;
use Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector;
use Valgorithms\Rigmesh\Peripherals\Model\HidEvent;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Runtime-switchable HID injector wrapper that cleanly transitions between
 * dry-run and live OS input modes without restarting the Rigmesh node.
 */
final class SwitchableInputInjector implements BatchInputInjectorInterface
{
    private ?NativeBridgeInjector $native = null;
    private ?VirtualInputInjector $virtual = null;
    private bool $liveMode;

    public function __construct(
        private readonly ?string $binaryPath,
        bool $liveMode = false,
    ) {
        $this->liveMode = $liveMode;
    }

    public function hasNativeBinary(): bool
    {
        return $this->binaryPath !== null && $this->binaryPath !== '' && is_file($this->binaryPath);
    }

    public function isLiveMode(): bool
    {
        return $this->liveMode && $this->hasNativeBinary();
    }

    public function modeLabel(): string
    {
        if (!$this->hasNativeBinary()) {
            return 'virtual-simulated';
        }

        return $this->liveMode ? 'native-live' : 'native-dry-run';
    }

    public function setLiveMode(bool $live): bool
    {
        $this->releaseAll();
        $this->close();
        $this->liveMode = $live;
        $this->native = null;

        return $this->isLiveMode();
    }

    public function driverName(): string
    {
        if ($this->isLiveMode()) {
            return 'native-hid-bridge';
        }
        if ($this->hasNativeBinary()) {
            return 'native-hid-bridge-dry-run';
        }

        return 'virtual-memory';
    }

    public function provenance(): Provenance
    {
        return $this->isLiveMode() ? Provenance::Measured : Provenance::Simulated;
    }

    public function inject(HidEvent $event): void
    {
        $this->activeInjector()->inject($event);
    }

    /**
     * @param list<HidEvent> $events
     */
    public function injectBatch(array $events): void
    {
        if ($events === []) {
            return;
        }
        $active = $this->activeInjector();
        if ($active instanceof BatchInputInjectorInterface) {
            $active->injectBatch($events);

            return;
        }
        foreach ($events as $event) {
            $active->inject($event);
        }
    }

    public function releaseAll(): void
    {
        if ($this->native !== null) {
            $this->native->releaseAll();
        }
        if ($this->virtual !== null) {
            $this->virtual->releaseAll();
        }
    }

    public function close(): void
    {
        if ($this->native !== null) {
            $this->native->close();
            $this->native = null;
        }
        if ($this->virtual !== null) {
            $this->virtual->close();
        }
    }

    private function activeInjector(): InputInjectorInterface
    {
        if ($this->hasNativeBinary()) {
            if ($this->native === null) {
                $this->native = new NativeBridgeInjector((string) $this->binaryPath, dryRun: !$this->liveMode);
            }

            return $this->native;
        }

        if ($this->virtual === null) {
            $this->virtual = new VirtualInputInjector();
        }

        return $this->virtual;
    }
}
