<?php
#-------------------------------------------------------
# Copyright (C) 2019 The Trustees of Indiana University
# SPDX-License-Identifier: BSD-3-Clause
#-------------------------------------------------------

namespace IU\RedCapEtlModule;

use PHPUnit\Framework\TestCase;

class ServerConfigTest extends TestCase
{
    public function testCreate()
    {
        $serverConfig = new ServerConfig('test');
        $this->assertNotNull($serverConfig, 'Object creation test');
    }

    public function testIsActive()
    {
        $serverConfig = new ServerConfig('test');

        # isActive should have a default setting of false
        $isActive = $serverConfig->getIsActive();
        $this->assertFalse($isActive, 'Default isActive test');

        $serverConfig->setIsActive(true);
        $isActive = $serverConfig->getIsActive();
        $this->assertTrue($isActive, 'isActive set to true test');
    }

    public function testNameValidation()
    {
        $serverConfig = new ServerConfig('test');

        $valid = $serverConfig->validateName('local');
        $this->assertTrue($valid, 'Valid name test');

        $exceptionCaught = false;
        try {
            $valid = $serverConfig->validateName([123]);
        } catch (\Exception $exception) {
            $exceptionCaught = true;
        }
        $this->assertTrue($exceptionCaught, 'Invalid type test');

        $exceptionCaught = false;
        try {
            $valid = $serverConfig->validateName('<script>alert(123);</script>');
        } catch (\Exception $exception) {
            $exceptionCaught = true;
        }
        $this->assertTrue($exceptionCaught, 'Invalid character test');
    }

    public function testRun()
    {
        $serverConfig = new ServerConfig('test');

        $etlConfig = null;
        $exceptionCaught = false;
        try {
            $serverConfig->run($etlConfig);
        } catch (\Exception $exception) {
            $exceptionCaught = true;
        }
        $this->assertTrue($exceptionCaught, 'Unset ETL config exception test');

        $etlConfigMock = $this->createMock(Configuration::class);
        $exceptionCaught = false;
        try {
            $serverConfig->run($etlConfigMock);
        } catch (\Exception $exception) {
            $exceptionCaught = true;
        }
        $this->assertTrue($exceptionCaught, 'Inactive server exception test');
    }

    public function testBuildSshCommandValidAndEscaped()
    {
        $cmd = ServerConfig::buildSshCommand(
            'nohup',
            '/usr/bin/php /opt/etl/bin/etl.php --flag=val',
            '/etc/etl/cfg_1.json',
            '> /dev/null 2>&1 &'
        );
        $this->assertEquals(
            "'nohup' '/usr/bin/php' '/opt/etl/bin/etl.php' '--flag=val' '/etc/etl/cfg_1.json' > /dev/null 2>&1 &",
            $cmd
        );
    }

    public function testBuildSshCommandRejectsInjectionAndControlChars()
    {
        $badCases = [
            ['nohup', '/usr/bin/php; id', '/etc/etl/cfg.json', ''],
            ['nohup', '/usr/bin/php && id', '/etc/etl/cfg.json', ''],
            ['nohup', '/usr/bin/php | cat', '/etc/etl/cfg.json', ''],
            ['nohup', '/usr/bin/php `id`', '/etc/etl/cfg.json', ''],
            ['nohup', '$(whoami)', '/etc/etl/cfg.json', ''],
            ['nohup', "/usr/bin/php\nid", '/etc/etl/cfg.json', ''],
            ['nohup', "/usr/bin/php\rid", '/etc/etl/cfg.json', ''],
            ['nohup', "/usr/bin/php\0id", '/etc/etl/cfg.json', ''],
            ['nohup', '/usr/bin/php', '/etc/etl/../cfg.json', ''],
            ['nohup', '/usr/bin/../bin/php', '/etc/etl/cfg.json', ''],
            ['evil', '/usr/bin/php', '/etc/etl/cfg.json', ''],
            ['nohup', '/usr/bin/php', '/etc/etl/cfg.json', '; rm -rf /'],
            ["nohup\n", '/usr/bin/php', '/etc/etl/cfg.json', ''],
            ['nohup', '/usr/bin/php', '/etc/etl/cfg.json', "> /dev/null 2>&1 &\n"],
        ];

        foreach ($badCases as $case) {
            $threw = false;
            try {
                ServerConfig::buildSshCommand($case[0], $case[1], $case[2], $case[3]);
            } catch (\Exception $exception) {
                $threw = true;
            }
            $this->assertTrue($threw, 'Expected rejection for: ' . json_encode($case));
        }
    }

    public function testValidateSshKeyFilePathAndDirectoryConfinement()
    {
        $badPaths = [
            '',
            '/tmp/../etc/passwd',
            'php://filter/resource=/etc/passwd',
            'file:///etc/passwd',
            'phar:///tmp/evil.phar',
            "/tmp/key\n",
            "/tmp/key\r",
            "/tmp/key\0",
        ];

        foreach ($badPaths as $badPath) {
            $threw = false;
            try {
                ServerConfig::validateSshKeyFilePath($badPath, false);
            } catch (\Exception $exception) {
                $threw = true;
            }
            $this->assertTrue($threw, 'Expected key path rejection for: ' . json_encode($badPath));
        }

        $baseDir = sys_get_temp_dir() . '/etl_key_test_' . uniqid();
        $allowedDir = $baseDir . '/allowed';
        $outsideDir = $baseDir . '/outside';
        mkdir($allowedDir, 0700, true);
        mkdir($outsideDir, 0700, true);

        $allowedKey = $allowedDir . '/id_rsa';
        $outsideKey = $outsideDir . '/id_rsa';
        $escapeLink = $allowedDir . '/link_out';
        file_put_contents($allowedKey, 'dummy-allowed');
        file_put_contents($outsideKey, 'dummy-outside');
        symlink($outsideKey, $escapeLink);

        try {
            $this->assertEquals(realpath($allowedKey), ServerConfig::validateSshKeyFilePath($allowedKey, true));

            $serverConfigPath = realpath(__DIR__ . '/../../classes/ServerConfig.php');
            $script = sprintf(
                'define("REDCAP_ETL_SSH_KEY_DIR", %s); require %s; '
                . '$c = "IU\\RedCapEtlModule\\ServerConfig"; '
                . '$res = []; '
                . 'foreach ([%s, %s, %s] as $i => $p) { '
                . '  try { $c::validateSshKeyFilePath($p, true); $res[$i] = "ok"; } '
                . '  catch (Exception $e) { $res[$i] = "err"; } '
                . '} '
                . 'echo json_encode($res);',
                var_export($allowedDir, true),
                var_export($serverConfigPath, true),
                var_export($allowedKey, true),
                var_export($outsideKey, true),
                var_export($escapeLink, true)
            );
            $output = [];
            $exitCode = 0;
            exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=0 -r ' . escapeshellarg($script), $output, $exitCode);
            $this->assertEquals(0, $exitCode, 'Confinement subprocess exited cleanly');
            $this->assertEquals(['ok', 'err', 'err'], json_decode(implode('', $output), true));
        } finally {
            @unlink($escapeLink);
            @unlink($allowedKey);
            @unlink($outsideKey);
            @rmdir($allowedDir);
            @rmdir($outsideDir);
            @rmdir($baseDir);
        }
    }
}
