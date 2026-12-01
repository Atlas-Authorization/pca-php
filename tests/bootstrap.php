<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

/*
 * Per-test guard for the mutation job (env PCA_TEST_DEADLINE = seconds; unset or 0 = off). A mutant that makes a loop stop advancing
 * would otherwise hang PHPUnit until Infection's timeout, or grow memory (every PHP warning adds a PHPUnit Issue) until the
 * memory_limit fatal ends the process: both are reported as run errors that no test decided.
 *  - Deadline: one SIGALRM per test, re-armed every second while the test still runs; the running test throws when it fires and so
 *    FAILS (the mutant is killed by it), even if a catch swallows the first throw.
 *  - Memory (Linux): a watchdog child process reads this process's resident set from /proc ten times a second and, only while it is above
 *    PCA_TEST_MEMORY_MB (default 2400), sends SIGUSR1 at every poll; the handler throws, so the running test fails the same way even
 *    if a catch swallows the first throw. Nothing is signalled in a normal run (a periodic tick would cut short the sleeps of the
 *    timing tests). The clean suite peaks at about 970 MB (about 1.2 GB resident in Infection's coverage run) under a 3072 MB memory_limit.
 *  - Per-test limits (env PCA_TEST_LIMITS = JSON file {"limits": {"Class::method": seconds}}, written from the coverage run's JUnit times by
 *    .github/scripts/infection-pertest.py): a test gets ITS limit instead of the flat one (a test with no entry gets PCA_TEST_DEADLINE and is
 *    listed in PCA_TEST_LIMITS_LOG). The failure then starts with "[pertest-timeout]": infection-retime.py runs such a mutant again at a
 *    larger multiple and only a second overrun leaves it a timeout (the solo pass then decides it under the flat deadline).
 */
(static function (): void {
    $seconds = (int)getenv('PCA_TEST_DEADLINE');
    $limits = [];
    $limitsFile = (string)getenv('PCA_TEST_LIMITS');
    if ($limitsFile !== '' && is_readable($limitsFile)) {
        $decoded = json_decode((string)file_get_contents($limitsFile), true);
        $limits = is_array($decoded) && is_array($decoded['limits'] ?? null) ? $decoded['limits'] : [];
    }
    $marker = $limits !== [] ? '[pertest-timeout] ' : '';
    // the coverage run (Infection's initial run, pcov on) is the unmutated suite several times slower; mutants run without coverage
    if ($seconds > 0 && extension_loaded('pcov') && filter_var(ini_get('pcov.enabled'), FILTER_VALIDATE_BOOLEAN)) {
        $seconds *= 5;
    }
    if ($seconds <= 0 || !function_exists('pcntl_alarm') || !function_exists('pcntl_async_signals')) {
        return;
    }
    pcntl_async_signals(true);
    // What a stuck test was waiting on: its child processes (state, what each sleeps in), how many descriptors and processes this user
    // holds against the limits. Without it a deadline only says that something did not end.
    $snapshot = static function (): string {
        if (PHP_OS_FAMILY === 'Windows' || !function_exists('shell_exec')) {
            return '';
        }
        $me = getmypid();
        $kids = (string)@shell_exec('ps -axo pid=,ppid=,stat=,wchan=,etime=,command= 2>&1 | awk -v p=' . (int)$me . ' \'$2 == p\' | cut -c1-160 | head -20');
        $fds = trim((string)@shell_exec('ls /dev/fd 2>&1 | wc -l'));
        $procs = trim((string)@shell_exec('ps -x 2>&1 | wc -l'));
        $lim = trim((string)@shell_exec('ulimit -n; ulimit -u 2>&1'));
        return "\n[snapshot] pid $me; open descriptors $fds; processes of this user $procs; limits (files, processes) " . str_replace("\n", ' / ', $lim)
            . "\n[snapshot] children of this process:\n" . ($kids === '' ? "(none)\n" : $kids);
    };
    // firings of the deadline in the running test: reset when a test is prepared
    $fired = new \ArrayObject(['n' => 0, 'limit' => $seconds]);
    pcntl_signal(SIGALRM, static function () use ($marker, $snapshot, $fired): void {
        pcntl_alarm(1);   // a catch that swallows this throw must meet the next one a second later, not wait for the process timeout
        // A loop over cases that catches every exception swallows each throw and goes on to the next case, which loops too: the
        // test never ends and the run only stops at Infection's process limit (30 min a mutant). The third firing in one test
        // ends the process as a FAILED run (exit 1, no PHPUnit "OK" summary: the deadline decided it, as an unswallowed throw does).
        if (++$fired['n'] >= 3) {
            fwrite(STDOUT, "\n{$marker}[deadline] test deadline of {$fired['limit']} s exceeded and its failure was swallowed twice: the run ends as failed\n");
            exit(1);
        }
        throw new \RuntimeException("{$marker}test deadline of {$fired['limit']} s exceeded (a loop that does not end)" . $snapshot());
    });
    $memoryMb = (int)(getenv('PCA_TEST_MEMORY_MB') ?: 2400);
    if (function_exists('pcntl_fork') && function_exists('posix_kill') && is_readable('/proc/self/statm')) {
        pcntl_signal(SIGUSR1, static function () use ($memoryMb): void {
            throw new \RuntimeException("test memory above $memoryMb MB (a loop that grows without end)");
        });
        $parent = getmypid();
        $pid = pcntl_fork();
        if ($pid === 0) {
            // watchdog: never runs PHPUnit or shutdown code; ends with the parent. It lets go of the inherited stdio first, so a
            // reader waiting for the end of the parent's output (Infection) is not held up by it.
            foreach (['STDIN', 'STDOUT', 'STDERR'] as $h) {
                if (defined($h)) { // not defined when this file is loaded by `php` reading code from stdin
                    @fclose(constant($h));
                }
            }
            while (posix_getppid() === $parent) {
                usleep(100000);
                $statm = @file_get_contents("/proc/$parent/statm");
                if ($statm === false) {
                    break;
                }
                $pages = (int)(explode(' ', $statm)[1] ?? 0);
                if ($pages * 4 / 1024 > $memoryMb) {
                    posix_kill($parent, SIGUSR1);
                }
            }
            posix_kill(posix_getpid(), SIGKILL);
            exit(0);
        }
    }
    $facade = \PHPUnit\Event\Facade::instance();
    $facade->registerSubscriber(new class ($seconds, $fired, $limits, (string)getenv('PCA_TEST_LIMITS_LOG')) implements \PHPUnit\Event\Test\PreparedSubscriber {
        /** @param array<string, float|int> $limits */
        public function __construct(private readonly int $seconds, private readonly \ArrayObject $fired, private readonly array $limits, private readonly string $log)
        {
        }

        public function notify(\PHPUnit\Event\Test\Prepared $event): void
        {
            $this->fired['n'] = 0;
            $s = $this->seconds;
            $test = $event->test();
            if ($this->limits !== [] && $test->isTestMethod()) {
                $k = $test->className() . '::' . $test->methodName();
                if (isset($this->limits[$k])) {
                    $s = max(1, (int)ceil((float)$this->limits[$k]));
                } elseif ($this->log !== '') {
                    @file_put_contents($this->log, "no baseline: $k, default $s s\n", FILE_APPEND);
                }
            }
            $this->fired['limit'] = $s;
            pcntl_alarm($s);
        }
    });
    $facade->registerSubscriber(new class implements \PHPUnit\Event\Test\FinishedSubscriber {
        public function notify(\PHPUnit\Event\Test\Finished $event): void
        {
            pcntl_alarm(0);
        }
    });
})();

/*
 * Where CI promises a post-quantum backend (PCA_REQUIRE_PQ=1: OpenSSL >= 3.5 over FFI) a test that SKIPS because ML-DSA / ML-KEM / SLH-DSA / the
 * hybrid suite is missing would turn the coverage into a silent pass. Every such skip is recorded and ends the run as failed. A skip that says
 * the scenario does not apply (a pre-3.5 libcrypto the test needs, a lane that was not configured, a Windows-only branch) is not a missing backend.
 */
if (getenv('PCA_REQUIRE_PQ') === '1' && class_exists(\PHPUnit\Event\Facade::class)) {
    $pqSkips = new \ArrayObject();
    \PHPUnit\Event\Facade::instance()->registerSubscriber(new class($pqSkips) implements \PHPUnit\Event\Test\SkippedSubscriber {
        public function __construct(private \ArrayObject $skips)
        {
        }

        public function notify(\PHPUnit\Event\Test\Skipped $event): void
        {
            $m = $event->message();
            if (preg_match('/ML-DSA|ML-KEM|SLH-DSA|OpenSSL >= 3\.5|hybrid suite/i', $m) === 1
                && preg_match('/libcrypto candidate|libcrypto 3\.0|distro OpenSSL|configured|PCA_REQUIRE_MLDSA|Windows appends/i', $m) !== 1) {
                $this->skips[] = $event->test()->id() . ': ' . $m;
            }
        }
    });
    register_shutdown_function(static function () use ($pqSkips): void {
        if (count($pqSkips) > 0) {
            fwrite(STDERR, "\n::error::PCA_REQUIRE_PQ=1 but " . count($pqSkips) . " test(s) skipped for a missing post-quantum backend:\n  " . implode("\n  ", array_slice($pqSkips->getArrayCopy(), 0, 40)) . "\n");
            exit(1);
        }
    });
}
