<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use Monolog\Level;
use Monolog\Logger;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Discord\CommandRouter;
use Valgorithms\Rigmesh\Discord\DiscordLogSink;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Protocol\Dto\ControlAction;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

use function React\Promise\resolve;

/**
 * Top-level local-first rigmesh Node facade composing protocol, env, hardware, and DiscordPHP management
 * on a single shared ReactPHP EventLoop. Nothing is exposed to the network by default.
 */
final class Node
{
    public readonly LoopInterface $loop;
    public readonly OsEnvironment $osEnv;
    public readonly Logger $logger;
    public readonly CommandRouter $commands;
    private bool $stopped = false;

    public function __construct(
        private readonly EnvDoctor $doctor,
        private readonly HardwareRegistry $hardware,
        ?AuthorizationGate $gate = null,
        ?MessagePublisherInterface $logPublisher = null,
        ?string $logChannelId = null,
        ?LoopInterface $loop = null,
        ?OsEnvironment $osEnv = null,
        private readonly Provenance $provenance = Provenance::Measured,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
        $this->logger = new Logger('rigmesh');

        if ($logPublisher !== null && $logChannelId !== null && $logChannelId !== '') {
            $this->logger->pushHandler(new DiscordLogSink($logPublisher, $logChannelId, Level::Info));
        }

        $this->commands = new CommandRouter($gate ?? new AuthorizationGate());
        $this->registerDefaultControlActions();
    }

    public static function localOnly(EnvDoctor $doctor, ?LoopInterface $loop = null): self
    {
        $osEnv = HostOsDetector::detect();

        return new self(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend($osEnv)]),
            gate: new AuthorizationGate(),
            loop: $loop,
            osEnv: $osEnv,
        );
    }

    public function isStopped(): bool
    {
        return $this->stopped;
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function status(): PromiseInterface
    {
        return resolve([
            'schema' => 'rigmesh.node.status.v1',
            'os_env' => $this->osEnv->value,
            'provenance' => $this->provenance->value,
            'network_exposed' => false,
            'stopped' => $this->stopped,
            'php_version' => PHP_VERSION,
        ]);
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function inventory(): PromiseInterface
    {
        return $this->hardware->inventoryReport($this->osEnv, $this->provenance);
    }

    /**
     * @return array<string, mixed>
     */
    public function doctorReport(): array
    {
        return $this->doctor->run();
    }

    public function stop(): void
    {
        $this->stopped = true;
        $this->logger->info('Node graceful stop triggered.');
    }

    private function registerDefaultControlActions(): void
    {
        $this->commands->registerHandler('node.status', fn (ControlAction $a): PromiseInterface => $this->status());
        $this->commands->registerHandler('node.inventory', fn (ControlAction $a): PromiseInterface => $this->inventory());
        $this->commands->registerHandler('node.doctor', fn (ControlAction $a): PromiseInterface => resolve($this->doctorReport()));
        $this->commands->registerHandler('node.stop', function (ControlAction $a): PromiseInterface {
            $this->stop();

            return resolve(['stopped' => true]);
        });
    }
}
