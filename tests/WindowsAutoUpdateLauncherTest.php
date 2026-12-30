<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;

final class WindowsAutoUpdateLauncherTest extends TestCase
{
    public function testScheduledAutoUpdateUsesHiddenWscriptLauncher(): void
    {
        $root = dirname(__DIR__);
        $install = file_get_contents($root . '/scripts/install-windows.ps1');
        self::assertIsString($install);
        self::assertStringContainsString("Execute 'wscript.exe'", $install);
        self::assertStringContainsString('launch-update.vbs', $install);

        $launcher = file_get_contents($root . '/scripts/launch-update.vbs');
        self::assertIsString($launcher);
        self::assertStringContainsString('shell.Run(cmd, 0, True)', $launcher);
        self::assertStringContainsString('update-windows.ps1', $launcher);

        $update = file_get_contents($root . '/scripts/update-windows.ps1');
        self::assertIsString($update);
        self::assertStringContainsString('Repair-AutoUpdateTaskLauncher', $update);
        self::assertStringContainsString("Execute 'wscript.exe'", $update);
    }
}
