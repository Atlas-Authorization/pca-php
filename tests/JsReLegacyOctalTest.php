<?php

declare(strict_types=1);

namespace Atlas\Pca\Tests;

use Atlas\Pca\JsRe;
use PHPUnit\Framework\TestCase;

/** A JS legacy octal escape is the leading 0 plus at most two more octal digits (ECMAScript Annex B); any further digit is literal text. */
final class JsReLegacyOctalTest extends TestCase
{
    private static function m(string $pat, string $s): bool
    {
        return JsRe::test(JsRe::compile($pat), $s);
    }

    public function testLegacyOctalIsTheLeadingZeroPlusTwoDigits(): void
    {
        $cases = ['^\\0123$' => "\n3", '^\\0377$' => "\x1f7", '^\\0777$' => '?7', '^[\\0123]$' => '3', '^\\012$' => "\n", '^\\08$' => "\x008", '^\\0$' => "\x00"];
        foreach ($cases as $pat => $s) {
            self::assertTrue(self::m((string) $pat, $s), (string) $pat);
        }
        self::assertFalse(self::m('^\\0123$', 'S'));
        self::assertTrue(self::m('^[\\0123]$', "\n"));
        self::assertFalse(self::m('^[\\0123]$', 'S'));
    }
}
