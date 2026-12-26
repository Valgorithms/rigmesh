<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use Valgorithms\Rigmesh\Agent\AgentAuditLogger;
use Valgorithms\Rigmesh\Doctor\Adapter\CrossOsFilesystemInspector;
use Valgorithms\Rigmesh\Doctor\Adapter\CrossOsFirewallInspector;
use Valgorithms\Rigmesh\Doctor\Adapter\CrossOsProcessInspector;
use Valgorithms\Rigmesh\Doctor\Adapter\FilesystemInspectorInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\FirewallInspectorInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\PortProbeInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\ProcessInspectorInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\SocketPortProbe;
use Valgorithms\Rigmesh\Doctor\Check\AuditChainCheck;
use Valgorithms\Rigmesh\Doctor\Check\FirewallRulesCheck;
use Valgorithms\Rigmesh\Doctor\Check\GitHygieneCheck;
use Valgorithms\Rigmesh\Doctor\Check\NativeBinariesCheck;
use Valgorithms\Rigmesh\Doctor\Check\PortBindingsCheck;
use Valgorithms\Rigmesh\Doctor\Check\StaleLocksCheck;
use Valgorithms\Rigmesh\Doctor\Check\StateIntegrityCheck;
use Valgorithms\Rigmesh\Doctor\Check\ToolchainsCheck;
use Valgorithms\Rigmesh\Doctor\Check\VendorMirrorsCheck;
use Valgorithms\Rigmesh\Doctor\DoctorRunner;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ComposerToolchainProvider;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Env\Toolchain\ProcOpenCommandRunner;
use Valgorithms\Rigmesh\Env\Toolchain\PythonToolchainProvider;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Umbrella composition root assembling the 9-check rigmesh-doctor DoctorRunner.
 */
final class DoctorFactory
{
    public static function createDefaultEnvDoctor(?CommandRunnerInterface $commandRunner = null): EnvDoctor
    {
        $runner = $commandRunner ?? new ProcOpenCommandRunner();
        $pythonCmd = PHP_OS_FAMILY === 'Windows' ? ['py', '-3', '--version'] : ['python3', '--version'];

        return new EnvDoctor([
            new PhpToolchainProvider(),
            new ComposerToolchainProvider($runner),
            new PythonToolchainProvider($runner, $pythonCmd),
        ]);
    }

    /**
     * Build a callback suitable for NativeBinariesCheck that delegates to NativeBinaryUpdater::sync().
     *
     * @return callable(bool, list<string>): array{applied: bool, actions: list<string>, message: string}
     */
    public static function buildNativeBinarySyncCallback(NativeBinaryUpdater $updater): callable
    {
        return static function (bool $dryRun, array $missingIds) use ($updater): array {
            $filtered = $updater->targetsForIds($missingIds, includeVgpuIcd: false);
            if ($filtered === []) {
                return [
                    'applied' => false,
                    'actions' => [],
                    'message' => 'No matching prebuilt release targets found for missing binaries.',
                ];
            }

            $res = $updater->sync(
                includeVgpuIcd: false,
                dryRun: $dryRun,
                targetsOverride: $filtered,
            );

            $actions = [];
            $applied = false;
            $updatedCount = 0;
            $items = is_array($res['results'] ?? null) ? $res['results'] : [];
            foreach ($items as $id => $entry) {
                if (!is_array($entry)) {
                    continue;
                }
                $key = (string) $id;
                $status = (string) ($entry['status'] ?? 'unknown');
                $msg = (string) ($entry['message'] ?? '');
                $actions[] = "{$key}: {$status}" . ($msg !== '' ? " ({$msg})" : '');
                if (($entry['applied'] ?? false) === true) {
                    $applied = true;
                    $updatedCount++;
                }
            }

            return [
                'applied' => !$dryRun && $applied,
                'actions' => $actions,
                'message' => $dryRun
                    ? 'Dry run evaluated ' . count($filtered) . ' missing native binary target(s).'
                    : "Synced {$updatedCount} of " . count($filtered) . ' missing native binary target(s).',
            ];
        };
    }

    /**
     * @param array<int, string> $expectedBoundPorts Map of port => owner label (e.g. [45120 => 'desktop_host'])
     * @param (callable(bool, list<string>): array{applied?: bool, actions?: list<string>, message?: string})|null $nativeBinarySync
     * @param (callable(string): array<string, mixed>)|null $auditVerifier
     * @param (callable(bool, list<string>): array{applied?: bool, actions?: list<string>, message?: string})|null $mirrorSyncCallback
     * @param (callable(bool, list<array{name: string, protocol: string, port: int}>): array{applied?: bool, actions?: list<string>, message?: string})|null $firewallApplyCallback
     */
    public static function createRunner(
        string $repoRoot,
        PersistentNodeState $state,
        ?EnvDoctor $envDoctor = null,
        ?OsEnvironment $osEnv = null,
        ?callable $nativeBinarySync = null,
        ?AgentAuditLogger $auditLogger = null,
        ?callable $auditVerifier = null,
        array $expectedBoundPorts = [],
        ?CommandRunnerInterface $commandRunner = null,
        ?ProcessInspectorInterface $processInspector = null,
        ?FilesystemInspectorInterface $fsInspector = null,
        ?PortProbeInterface $portProbe = null,
        ?FirewallInspectorInterface $firewallInspector = null,
        ?callable $mirrorSyncCallback = null,
        ?callable $firewallApplyCallback = null,
        Provenance $provenance = Provenance::Measured,
    ): DoctorRunner {
        $resolvedOs = $osEnv ?? HostOsDetector::detect();
        $runner = $commandRunner ?? new ProcOpenCommandRunner();
        $resolvedEnvDoctor = $envDoctor ?? self::createDefaultEnvDoctor($runner);
        $resolvedProc = $processInspector ?? new CrossOsProcessInspector($runner, $resolvedOs);
        $resolvedFs = $fsInspector ?? new CrossOsFilesystemInspector($runner, $resolvedOs);
        $resolvedPortProbe = $portProbe ?? new SocketPortProbe($resolvedOs);
        $resolvedFirewall = $firewallInspector ?? new CrossOsFirewallInspector($runner);
        $auditTarget = $auditLogger !== null ? $auditLogger->filePath() : $state->stateDir;

        return new DoctorRunner(
            checks: [
                new ToolchainsCheck($resolvedEnvDoctor),
                new StaleLocksCheck($state->stateDir, $repoRoot, $resolvedProc),
                new VendorMirrorsCheck($repoRoot, $resolvedFs, mirrorSyncCallback: $mirrorSyncCallback),
                new NativeBinariesCheck($repoRoot, $resolvedOs, syncCallback: $nativeBinarySync),
                new PortBindingsCheck($resolvedPortProbe, $expectedBoundPorts, $resolvedOs),
                new FirewallRulesCheck($resolvedFirewall, $resolvedOs, elevatedApplyCallback: $firewallApplyCallback),
                new StateIntegrityCheck($state->stateDir),
                new AuditChainCheck($auditTarget, $auditVerifier),
                new GitHygieneCheck($repoRoot, $runner),
            ],
            osEnv: $resolvedOs,
            provenance: $provenance,
        );
    }
}
