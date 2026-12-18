<?php
/**
 * Integration smoke: Sanitizer against a real WordPress, not the simplified Unit stubs.
 *
 * Run from ANY WordPress project where wonderwp/sanitizer is installed, e.g.:
 *
 *   wp eval-file vendor/wonderwp/sanitizer/tests/Integration/smoke-sanitizer.php
 *   ddev wp eval-file vendor/wonderwp/sanitizer/tests/Integration/smoke-sanitizer.php
 */

use WonderWp\Component\Sanitizer\Sanitizer;

if (PHP_SAPI !== 'cli') {
    exit;
}

if (!defined('ABSPATH')) {
    fwrite(STDERR, "WordPress is not loaded. Run via WP-CLI from a project that requires wonderwp/sanitizer.\n");
    exit(1);
}

$autoloadCandidates = [
    dirname(__DIR__, 4) . '/autoload.php',        // {project}/vendor/autoload.php
    dirname(__DIR__, 2) . '/vendor/autoload.php', // package-local vendor/
];
foreach ($autoloadCandidates as $autoload) {
    if (is_file($autoload)) {
        require_once $autoload;
        break;
    }
}

if (!class_exists(Sanitizer::class)) {
    fwrite(STDERR, "wonderwp/sanitizer is not autoloadable from this WordPress project.\n");
    exit(1);
}

$failed = 0;

function wwp_sanitizer_smoke_check(bool $ok, string $label): int
{
    if ($ok) {
        fwrite(STDOUT, "PASS {$label}\n");
        return 0;
    }
    fwrite(STDERR, "FAIL {$label}\n");
    return 1;
}

// SAN-001/D5: array keys are cleaned, null/bool/objects never crash.
$keyed = Sanitizer::sanitizeData(['"><img src=x onerror=alert(1)>' => 'v', 'en_IE' => 'w']);
$failed += wwp_sanitizer_smoke_check(
    !str_contains((string) implode('', array_keys($keyed)), '<'),
    'sanitizeData() strips "<" from array keys'
);
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeData(new DateTimeImmutable()) instanceof DateTimeImmutable,
    'sanitizeData() does not throw on an object'
);
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeData(null) === null,
    'sanitizeData() does not warn on null'
);

// SAN-002/D3: no catastrophic backtracking, plain text with a dot stays text, javascript: stays text.
$start = microtime(true);
Sanitizer::sanitizeData('a.bc/' . str_repeat('a', 20) . '!');
$elapsedMs = (microtime(true) - $start) * 1000;
$failed += wwp_sanitizer_smoke_check($elapsedMs < 50.0, "isUrl() does not backtrack ({$elapsedMs}ms)");
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeData('readme.txt') === 'readme.txt',
    'plain text with a dot stays text'
);
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeData('javascript:alert(1)') === 'javascript:alert(1)',
    'javascript: link is never treated as a URL'
);

// SAN-003/D1: sign and leading zeros survive; PHP_INT_MIN does not throw.
$failed += wwp_sanitizer_smoke_check(Sanitizer::sanitizeData('-5') === -5, 'numeric sign is kept');
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeData('0612345678') === '0612345678',
    'leading zeros are kept (phone number stays text)'
);
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeInteger('-9223372036854775808') === PHP_INT_MAX,
    'sanitizeInteger() does not throw on PHP_INT_MIN'
);

// SAN-004/D2: sanitizeText()/sanitizeUrl() no longer encode for HTML (real sanitize_text_field()/sanitize_url()).
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeText('Tom & Jerry') === 'Tom & Jerry',
    'sanitizeText() does not HTML-encode "&"'
);
$failed += wwp_sanitizer_smoke_check(
    !str_contains(Sanitizer::sanitizeUrl('https://example.com/?a=1&b=2'), '&#038;'),
    'sanitizeUrl() does not display-encode "&" (uses sanitize_url(), not esc_url())'
);

// D4: sanitizeTextarea() keeps line breaks, unlike sanitizeText().
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeTextarea("line 1\nline 2") === "line 1\nline 2",
    'sanitizeTextarea() keeps line breaks'
);

// SAN-005: the sanitizer itself never strips backslashes.
$failed += wwp_sanitizer_smoke_check(
    Sanitizer::sanitizeText('C:\\temp') === 'C:\\temp',
    'sanitizeText() keeps backslashes'
);

if ($failed > 0) {
    exit(1);
}

fwrite(STDOUT, "OK wonderwp/sanitizer Integration smoke-sanitizer\n");
